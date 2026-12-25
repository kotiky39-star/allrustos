#!/usr/bin/env python3
"""Смоук Legacy BIOS загрузки QAH (15.5 строка 1).

Проверяет на SeaBIOS, что образ `make legacy`:
1. доходит через MBR+stage2 (E820/VBE/FAT32) до shell, ядро честно
   пишет `boot: legacy BIOS`, корень смонтирован, SMP поднят;
2. shell отвечает на команду по serial;
3. рабочий стол реально нарисован (screendump 1024x768, не чёрный);
4. без kernel.elf загрузчик даёт понятный отказ, а не тройной сбой;
5. на CPU без long mode — понятный отказ.

UEFI-путь проверяет штатный `make test`; этот скрипт его не заменяет.
"""
import argparse
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

PROMPT = re.compile(r"(?:qah|cos):/\$")


class Machine:
    def __init__(self, qemu, image, mem, smp, bios, cpu="qemu64,+smep,+smap,+rdrand"):
        self.dir = tempfile.mkdtemp(prefix="qah-legacy-smoke-")
        self.disk = os.path.join(self.dir, "disk.img")
        shutil.copyfile(image, self.disk)
        self.serial_path = os.path.join(self.dir, "serial.sock")
        self.monitor_path = os.path.join(self.dir, "monitor.sock")
        args = [
            qemu, "-machine", "pc", "-m", mem, "-smp", str(smp), "-cpu", cpu,
            "-boot", "order=c",
            "-device", "ich9-ahci,id=ahci",
            "-drive", f"file={self.disk},format=raw,if=none,id=sata0",
            "-device", "ide-hd,bus=ahci.0,drive=sata0",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-no-reboot", "-display", "none",
            "-serial", f"unix:{self.serial_path},server=on,wait=on",
            "-monitor", f"unix:{self.monitor_path},server=on,wait=off",
        ]
        if bios:
            args += ["-bios", bios]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.buf = b""
        self.sock = self._connect(self.serial_path)
        self.sock.settimeout(0.5)

    def _connect(self, path):
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.connect(path)
                return sock
            except OSError:
                time.sleep(0.2)
        raise RuntimeError(f"cannot connect to {path}")

    def text(self):
        return re.sub(r"\x1b\[[0-9;]*m", "", self.buf.decode("utf-8", "replace"))

    def wait_for(self, pattern, timeout=150):
        """Ждёт regex в serial (без ANSI); возвращает True/False."""
        regex = re.compile(pattern) if isinstance(pattern, str) else pattern
        deadline = time.time() + timeout
        while time.time() < deadline:
            if regex.search(self.text()):
                return True
            if self.proc.poll() is not None:
                return False
            try:
                data = self.sock.recv(65536)
                if data:
                    self.buf += data
            except socket.timeout:
                pass
        return regex.search(self.text()) is not None

    def send(self, text):
        self.sock.sendall(text.encode())

    def screendump(self):
        path = os.path.join(self.dir, "screen.ppm")
        mon = self._connect(self.monitor_path)
        mon.settimeout(10)
        mon.recv(4096)
        mon.sendall(f"screendump {path}\n".encode())
        time.sleep(1.0)
        mon.close()
        with open(path, "rb") as fh:
            data = fh.read()
        # P6 PPM: заголовок из 4 токенов, затем RGB-пиксели.
        tokens = []
        pos = 0
        while len(tokens) < 4:
            while data[pos:pos + 1].isspace():
                pos += 1
            start = pos
            while not data[pos:pos + 1].isspace():
                pos += 1
            tokens.append(data[start:pos])
        pos += 1
        width, height = int(tokens[1]), int(tokens[2])
        pixels = data[pos:pos + width * height * 3]
        colors = set()
        non_black = 0
        for i in range(0, len(pixels) - 2, 3):
            px = pixels[i:i + 3]
            if len(colors) <= 4096:
                colors.add(px)
            if px != b"\x00\x00\x00":
                non_black += 1
        return width, height, len(colors), non_black

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


def rename_kernel_away(image, out):
    """Копия образа, где запись KERNEL.ELF в корне помечена удалённой."""
    data = bytearray(open(image, "rb").read())
    part = 2048 * 512
    bpb = data[part:part + 512]
    spc = bpb[13]
    reserved, nfats = struct.unpack_from("<H", bpb, 14)[0], bpb[16]
    fatsz, root_cluster = struct.unpack_from("<I", bpb, 36)[0], struct.unpack_from("<I", bpb, 44)[0]
    data_lba = 2048 + reserved + nfats * fatsz
    root_off = (data_lba + (root_cluster - 2) * spc) * 512
    for i in range(256):
        off = root_off + i * 32
        if data[off] == 0:
            break
        if bytes(data[off:off + 11]) == b"KERNEL  ELF":
            data[off] = 0xE5
            open(out, "wb").write(data)
            return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--image", required=True)
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--bios", default="")
    args = ap.parse_args()

    results = []

    def report(name, ok, detail=""):
        results.append(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] legacy: {name}" + (f" ({detail})" if detail else ""))

    # 1-3: обычная загрузка до shell + рабочий стол.
    machine = Machine(args.qemu, args.image, args.mem, args.smp, args.bios)
    try:
        ok = machine.wait_for(PROMPT)
        log = machine.text()
        report("boot to shell prompt", ok)
        report("MBR+stage2 banner", "QAH legacy BIOS loader" in log)
        report("kernel.elf loaded from FAT32", "kernel.elf:" in log and "loading done" in log)
        report("VBE framebuffer 1024x768", "vbe lfb: 1024x768" in log)
        report("kernel reports legacy BIOS boot", "boot: legacy BIOS" in log)
        report("root FAT32 partition mounted", "Mounted FAT32 volume" in log)
        report("SMP online", f"SMP: {args.smp} CPUs online" in log)
        if ok:
            machine.send("echo legacy-shell-ok\n")
            report("shell answers over serial", machine.wait_for(r"legacy-shell-ok", timeout=60))
            width, height, colors, non_black = machine.screendump()
            report(
                "desktop drawn (screendump)",
                (width, height) == (1024, 768) and colors > 4 and non_black > 100_000,
                f"{width}x{height}, {colors} colors, {non_black} non-black pixels",
            )
    finally:
        machine.close()

    # 4: нет kernel.elf — понятный отказ загрузчика.
    with tempfile.TemporaryDirectory(prefix="qah-legacy-nokernel-") as tmp:
        broken = os.path.join(tmp, "legacy-nokernel.img")
        if rename_kernel_away(args.image, broken):
            machine = Machine(args.qemu, broken, args.mem, args.smp, args.bios)
            try:
                ok = machine.wait_for(r"FATAL: kernel\.elf not found", timeout=60)
                log = machine.text()
                report("missing kernel.elf is a clear refusal", ok and "kernel entry" not in log)
            finally:
                machine.close()
        else:
            report("missing kernel.elf is a clear refusal", False, "KERNEL.ELF entry not found to rename")

    # 5: CPU без long mode — понятный отказ.
    machine = Machine(args.qemu, args.image, args.mem, 1, args.bios, cpu="qemu32")
    try:
        ok = machine.wait_for(r"FATAL: CPU has no (long mode|CPUID)", timeout=60)
        log = machine.text()
        report("CPU without long mode is a clear refusal", ok and "kernel entry" not in log)
    finally:
        machine.close()

    passed = sum(results)
    print(f"legacy smoke: {passed}/{len(results)} PASS")
    print("RESULT: OK" if passed == len(results) else "RESULT: FAIL")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
