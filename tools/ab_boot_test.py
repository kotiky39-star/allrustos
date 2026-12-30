#!/usr/bin/env python3
"""Guest A/B boot test: loader slot selection on a real GPT disk.

Builds a GPT disk (ESP + QAH-SYSTEM-A + QAH-SYSTEM-B + QAH-DATA +
QAH-BOOTCTRL) from the current build/root tree, with a distinguishable
slot-B kernel (QAH_SLOT_MARKER=slot-b) and per-slot /slot-id.txt, then
boots it in one QEMU instance and switches slots by real guest reboots:

  A known-good -> stage B -> trial B (try consumed by loader) ->
  confirm B -> B known-good -> manual rollback A -> manual rollback B ->
  manual rollback A -> stage B tries=1 -> trial B unconfirmed ->
  auto-rollback A -> A again (no loop) -> stage B, confirm B ->
  stage A tries=1 -> trial A unconfirmed -> auto-rollback B ->
  manual rollback A -> A known-good.

/data/keep.txt written in slot A must read back in every slot.
After shutdown the host re-reads BOOTCTRL from the image
(mk_gpt_ab_image.py --check, same format as guest stage-ab --check)
and compares it with the last guest boot-status.

Requires a prior `make build`. The marker kernel build touches
kernel/src/main.rs to force recompilation and restores the normal
kernel afterwards.
"""
import argparse
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shell_prompt import ROOT_PROMPT_EXPECT  # noqa: E402

ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
KEYS = {" ": "spc", "\n": "ret", "-": "minus", "=": "equal", ".": "dot",
        "/": "slash", ",": "comma", ";": "semicolon", "'": "apostrophe",
        "[": "bracket_left", "]": "bracket_right", "\\": "backslash",
        "`": "grave_accent", "\t": "tab"}
SHIFTED = {"!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6",
           "&": "7", "*": "8", "(": "9", ")": "0", "_": "minus",
           "+": "equal", ">": "dot", "<": "comma", "?": "slash",
           ":": "semicolon", '"': "apostrophe", "{": "bracket_left",
           "}": "bracket_right", "|": "backslash", "~": "grave_accent"}


class Machine:
    def __init__(self, qemu, firmware, image, workdir, mem, smp, extra=""):
        self.log_path = os.path.join(workdir, "serial.log")
        self.sock_path = os.path.join(workdir, "monitor.sock")
        cmd = [qemu, "-machine", "pc", "-m", mem, "-smp", str(smp),
               "-cpu", "qemu64,+smep,+smap,+rdrand"] + extra.split() \
            + firmware.split() + [
            "-device", "ich9-ahci,id=ahci",
            "-drive", f"file={image},format=raw,if=none,id=sata0",
            "-device", "ide-hd,bus=ahci.0,drive=sata0,bootindex=1",
            "-netdev", "user,id=net0", "-device", "e1000,netdev=net0",
            "-display", "none",
            "-serial", f"file:{self.log_path}",
            "-monitor", f"unix:{self.sock_path},server,nowait",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.05)
        self.mon = socket.socket(socket.AF_UNIX)
        self.mon.connect(self.sock_path)
        self.mon.settimeout(0.5)
        self._drain()
        self.offset = 0

    def _drain(self):
        try:
            while self.mon.recv(65536):
                pass
        except (socket.timeout, BlockingIOError):
            pass

    def text(self):
        try:
            with open(self.log_path, "rb") as f:
                return ANSI.sub(b"", f.read()).decode("utf-8", "replace")
        except FileNotFoundError:
            return ""

    def type(self, text, delay=0.025):
        for ch in text:
            if ch.isalpha() and ch.isupper():
                key = "shift-" + ch.lower()
            elif ch in SHIFTED:
                key = "shift-" + SHIFTED[ch]
            else:
                key = KEYS.get(ch, ch)
            self.mon.sendall(f"sendkey {key}\n".encode())
            time.sleep(delay)
        self._drain()

    def mark(self):
        self.offset = len(self.text())

    def wait_for(self, pattern, timeout=60.0):
        regex = re.compile(pattern[3:], re.M) if pattern.startswith("re:") else None
        deadline = time.time() + timeout
        while time.time() < deadline:
            text = self.text()[self.offset:]
            if (regex.search(text) if regex else pattern in text):
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.1)
        return False

    def stop(self):
        try:
            self.mon.sendall(b"quit\n")
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def build_marker_kernel(root, workdir):
    """Slot-B kernel with a serial marker; restores the normal kernel."""
    env = dict(os.environ, QAH_SLOT_MARKER="slot-b")
    main_rs = root / "kernel/src/main.rs"
    kernel_elf = root / "target/x86_64-cos-kernel/release/kernel"
    out = pathlib.Path(workdir) / "kernel-b.elf"
    main_rs.touch()
    subprocess.run(["make", "kernel"], cwd=root, env=env,
                   check=True, capture_output=True)
    shutil.copyfile(kernel_elf, out)
    # Same kallsyms stamping the image rule applies to build/kernel.elf.
    sysroot = subprocess.run(["rustc", "--print", "sysroot"],
                             capture_output=True, text=True).stdout.strip()
    host = subprocess.run(["rustc", "-vV"], capture_output=True,
                          text=True).stdout
    host = [l.split()[1] for l in host.splitlines()
            if l.startswith("host:")][0]
    llvm_nm = f"{sysroot}/lib/rustlib/{host}/bin/llvm-nm"
    subprocess.run(["python3", "tools/kallsyms.py", llvm_nm, str(out)],
                   cwd=root, check=True, capture_output=True)
    main_rs.touch()
    env.pop("QAH_SLOT_MARKER")
    subprocess.run(["make", "kernel"], cwd=root, env=env,
                   check=True, capture_output=True)
    return out


def assemble_image(root, workdir):
    kernel_b = build_marker_kernel(root, workdir)
    trees = {}
    for slot in ("a", "b"):
        tree = pathlib.Path(workdir) / f"root-{slot}"
        shutil.copytree(root / "build/root", tree)
        (tree / "slot-id.txt").write_text(f"slot-{slot}\n")
        (tree / "data").mkdir(exist_ok=True)
        if slot == "b":
            shutil.copyfile(kernel_b, tree / "kernel.elf")
        trees[slot] = tree
    esp = pathlib.Path(workdir) / "esp"
    (esp / "EFI/BOOT").mkdir(parents=True)
    shutil.copyfile(root / "build/root/EFI/BOOT/BOOTX64.EFI",
                    esp / "EFI/BOOT/BOOTX64.EFI")
    shutil.copyfile(root / "build/root/kernel.elf", esp / "kernel.elf")
    data = pathlib.Path(workdir) / "data"
    data.mkdir()
    (data / "data-id.txt").write_text("qah-data\n")
    mkimage = next(p for p in (root / "target").glob("*/release/mkimage")
                   if "linux" in p.parent.parent.name)
    image = pathlib.Path(workdir) / "gpt-ab.img"
    subprocess.run(
        ["python3", "tools/mk_gpt_ab_image.py", "--out", str(image),
         "--esp-tree", str(esp), "--root-a", str(trees["a"]),
         "--root-b", str(trees["b"]), "--data-tree", str(data),
         "--mkimage", str(mkimage)],
        cwd=root, check=True)
    return image


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--keep-log", default="build/ab-boot-serial.log")
    ap.add_argument("--keep-image")
    ap.add_argument("--extra", default="",
                    help="extra QEMU args, e.g. '-enable-kvm -cpu host'")
    args = ap.parse_args()
    root = pathlib.Path(__file__).resolve().parent.parent
    if not (root / "build/root/kernel.elf").exists():
        print("ab-boot: build/root missing; run make build first")
        return 2

    results = []

    def record(name, ok, detail=""):
        results.append((name, ok))
        print(f"{'PASS' if ok else 'FAIL'}: {name}" +
              (f" ({detail})" if detail and not ok else ""), flush=True)

    # Under build/, not /tmp: the GPT image is ~200 MiB and /tmp may be a
    # small tmpfs.
    workdir = str(root / "build/ab-boot-work")
    shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir)
    image = assemble_image(root, workdir)
    m = Machine(args.qemu, args.firmware, str(image), workdir,
                args.mem, args.smp, args.extra)
    boots = 0

    def boot(label, expect):
        nonlocal boots
        boots += 1
        ok = m.wait_for(ROOT_PROMPT_EXPECT, 120)
        record(f"boot {boots} {label}: shell prompt", ok)
        for pattern in expect:
            record(f"boot {boots} {label}: {pattern}",
                   m.wait_for(pattern, 30))

    def cmd(command, expect, label):
        m.mark()
        m.type(command + "\n")
        record(label, m.wait_for(expect, 60), expect)
        m.wait_for(ROOT_PROMPT_EXPECT, 30)

    def reboot(label, expect):
        m.mark()
        m.type("reboot\n")
        boot(label, expect)

    try:
        boot("A known-good", [
            "boot-slot: slot=A decision=known-good",
            "boot-control: known-good slot A reason=none",
            "Mounted FAT32 volume",
            "slot A root lba",
            "mount: QAH-DATA on /data",
        ])
        cmd("cat /slot-id.txt", "slot-a", "A: root is slot A")
        cmd("write /data/keep.txt saved-in-a", "write: 11 bytes -> /data/keep.txt",
            "A: write /data/keep.txt")
        cmd("boot-status",
            "re:boot-status: confirmed=A pending=none tries-left=0 previous=none "
            "reason=none generation=1 selected=A booted=A source=bootctrl",
            "A: boot-status agrees with loader")
        cmd("boot-stage B 2",
            "boot-stage: pending=B tries=2 confirmed=A (trial on next boot)",
            "A: stage trial B")
        reboot("B trial", [
            "boot-slot: slot=B decision=trial",
            "kernel-marker: slot-b",
            "boot-control: trial boot slot B tries-left=1 confirmed=A",
            "slot B root lba",
        ])
        cmd("cat /slot-id.txt", "slot-b", "B trial: root is slot B")
        cmd("cat /data/keep.txt", "saved-in-a", "B trial: /data preserved")
        cmd("boot-status",
            "re:confirmed=A pending=B tries-left=1 .* selected=B booted=B",
            "B trial: boot-status selected=B")
        cmd("boot-confirm",
            "boot-confirm: slot B confirmed known-good previous=A",
            "B trial: confirm B")
        cmd("boot-status",
            "re:confirmed=B pending=none .* selected=B booted=B",
            "B confirmed: selected=B after confirm")
        reboot("B known-good", [
            "boot-slot: slot=B decision=known-good",
            "kernel-marker: slot-b",
            "boot-control: known-good slot B reason=none",
        ])
        cmd("cat /data/keep.txt", "saved-in-a", "B: /data preserved")
        cmd("boot-rollback",
            "boot-rollback: known-good slot A restored reason=manual",
            "B: manual rollback to A")
        reboot("A after manual rollback", [
            "boot-slot: slot=A decision=known-good",
            "boot-control: known-good slot A reason=manual",
        ])
        cmd("cat /slot-id.txt", "slot-a", "A: root is slot A again")
        cmd("boot-rollback",
            "boot-rollback: known-good slot B restored reason=manual",
            "A: manual rollback back to B")
        reboot("B after manual rollback", [
            "boot-slot: slot=B decision=known-good",
            "kernel-marker: slot-b",
        ])
        cmd("boot-rollback",
            "boot-rollback: known-good slot A restored reason=manual",
            "B: manual rollback to A again")
        reboot("A known-good again", [
            "boot-slot: slot=A decision=known-good",
        ])
        # Automatic rollback A<-B: one try, no confirm.
        cmd("boot-stage B 1",
            "boot-stage: pending=B tries=1 confirmed=A (trial on next boot)",
            "A: stage B with one try")
        reboot("B trial unconfirmed", [
            "boot-slot: slot=B decision=trial",
            "boot-control: trial boot slot B tries-left=0 confirmed=A",
        ])
        reboot("A auto-rollback", [
            "boot-slot: slot=A decision=rolled-back",
            "boot-control: rolled back B -> A reason=trial-exhausted",
            "recovery: known good restored",
        ])
        cmd("cat /data/keep.txt", "saved-in-a", "A auto: /data preserved")
        reboot("A no loop", [
            "boot-slot: slot=A decision=known-good",
            "boot-control: known-good slot A reason=trial-exhausted",
        ])
        # Automatic rollback B<-A: confirm B first, then trial A.
        cmd("boot-stage B 2",
            "boot-stage: pending=B tries=2 confirmed=A (trial on next boot)",
            "A: stage B again")
        reboot("B trial again", [
            "boot-slot: slot=B decision=trial",
            "kernel-marker: slot-b",
        ])
        cmd("boot-confirm",
            "boot-confirm: slot B confirmed known-good previous=A",
            "B: confirm B again")
        reboot("B known-good again", [
            "boot-slot: slot=B decision=known-good",
        ])
        cmd("boot-stage A 1",
            "boot-stage: pending=A tries=1 confirmed=B (trial on next boot)",
            "B: stage A with one try")
        reboot("A trial unconfirmed", [
            "boot-slot: slot=A decision=trial",
            "boot-control: trial boot slot A tries-left=0 confirmed=B",
        ])
        reboot("B auto-rollback", [
            "boot-slot: slot=B decision=rolled-back",
            "kernel-marker: slot-b",
            "boot-control: rolled back A -> B reason=trial-exhausted",
        ])
        cmd("cat /data/keep.txt", "saved-in-a", "B auto: /data preserved")
        cmd("boot-rollback",
            "boot-rollback: known-good slot A restored reason=manual",
            "B: manual rollback to A final")
        reboot("A final", [
            "boot-slot: slot=A decision=known-good",
            "boot-control: known-good slot A reason=manual",
        ])
        cmd("cat /slot-id.txt", "slot-a", "A final: root is slot A")
        cmd("cat /data/keep.txt", "saved-in-a", "A final: /data preserved")
        cmd("boot-status",
            "re:confirmed=A pending=none tries-left=0 previous=B "
            "reason=manual generation=\\d+ selected=A booted=A",
            "A final: selected=A after confirm/rollback cycle")
        m.mark()
        m.type("shutdown\n")
        try:
            m.proc.wait(timeout=60)
            record("shutdown: QEMU exited", True)
        except subprocess.TimeoutExpired:
            record("shutdown: QEMU exited", False)
    finally:
        m.stop()
        shutil.copyfile(m.log_path, root / args.keep_log)
        print(f"serial log: {args.keep_log}")
        if args.keep_image:
            shutil.copyfile(image, args.keep_image)

    # Host reading of BOOTCTRL must agree with the guest's last status:
    # selected=A after the confirm/rollback cycle (the --check bug).
    check = subprocess.run(
        ["python3", "tools/mk_gpt_ab_image.py", "--check", str(image)],
        cwd=root, capture_output=True, text=True)
    print(check.stdout.strip())
    record("host --check: active=A selected=A",
           check.returncode == 0
           and "active=A" in check.stdout
           and "selected=A" in check.stdout
           and "trial=none" in check.stdout,
           check.stdout + check.stderr)
    failed = [name for name, ok in results if not ok]
    print(f"ab-boot: {len(results) - len(failed)}/{len(results)} PASS, "
          f"{boots} boots")
    if failed:
        print("failed:", "; ".join(failed))
        return 1
    print("ab-boot: RESULT OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
