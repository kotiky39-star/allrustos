#!/usr/bin/env python3
"""WP16.9.2 targeted acceptance: natively built candidate, verified apart.

Stage 1 boots a copy of the built disk image and, inside QAH only:
writes an app source, builds it with `native-build build --run
--pack-image` (qcc -> qasm -c -> qasld, run check, then mkimage
candidate image from the externally built kernel, BOOTX64.EFI, /bin
and /lib), and proves a broken source blocks packaging (error with a
line number, no image). The host then only extracts the candidate
image, its sha256 manifest and the native-build report (host mkimage
cat), reconciles every manifest entry against the image contents,
checks the report hash against the image, and proves a tampered
manifest hash is detected (red hash blocks). Stage 2 boots the
candidate in a separate QEMU instance up to the shell and runs the
natively built app from its /bin: `native: candidate booted`.

The kernel in the candidate is built externally (no Rust toolchain
in QAH); the candidate is unsigned and not installed. Not part of
make unit/test (needs QEMU + OVMF); run via
`make wp169-candidate-check` or directly. Standard library only.
"""
import argparse
import glob
import hashlib
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time

KEYS = {
    " ": "spc", "\n": "ret", "-": "minus", "=": "equal", ".": "dot",
    "/": "slash", ",": "comma", ";": "semicolon", "'": "apostrophe",
    "[": "bracket_left", "]": "bracket_right", "\\": "backslash",
    "`": "grave_accent", "\t": "tab",
}
SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7",
    "*": "8", "(": "9", ")": "0", "_": "minus", "+": "equal", ">": "dot",
    "<": "comma", "?": "slash", ":": "semicolon", '"': "apostrophe",
    "{": "bracket_left", "}": "bracket_right", "|": "backslash",
    "~": "grave_accent",
}
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
PROMPT = r"(?<![\w-])(?:qah|cos):/[$](?=[ \t]|$)"


class Machine:
    def __init__(self, qemu, firmware, image, workdir, tag):
        self.log_path = os.path.join(workdir, f"{tag}-serial.log")
        self.sock_path = os.path.join(workdir, f"{tag}-monitor.sock")
        cmd = [
            qemu, "-machine", "pc", "-m", "256M", "-smp", "2",
            "-cpu", "qemu64,+smep,+smap,+rdrand",
        ] + shlex.split(firmware) + [
            "-device", "ich9-ahci,id=ahci",
            "-drive", f"file={image},format=raw,if=none,id=sata0",
            "-device", "ide-hd,bus=ahci.0,drive=sata0,bootindex=1",
            "-nic", "none", "-no-reboot", "-display", "none",
            "-serial", f"file:{self.log_path}",
            "-monitor", f"unix:{self.sock_path},server,nowait",
        ]
        self.proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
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

    def wait_for(self, pattern, timeout, what):
        regex = re.compile(pattern, re.M)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if regex.search(self.text()[self.offset:]):
                self.offset = len(self.text())
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        tail = self.text()[-3000:]
        raise SystemExit(
            f"wp169 candidate check: timeout waiting for {what} "
            f"({pattern!r}); serial tail:\n{tail}")

    def command(self, line, pattern, timeout, what):
        self.type(line + "\n")
        self.wait_for(pattern, timeout, what)

    def stop(self):
        try:
            self.mon.sendall(b"quit\n")
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def find_host_mkimage(explicit):
    if explicit:
        return explicit
    candidates = sorted(glob.glob("target/*/release/mkimage"))
    if not candidates:
        raise SystemExit(
            "wp169 candidate check: host mkimage not found; "
            "run `make tools` first")
    return candidates[0]


def extract(host_mkimage, image, guest_path):
    result = subprocess.run([host_mkimage, "cat", image, guest_path],
                            stdout=subprocess.PIPE, check=True)
    return result.stdout


def parse_manifest(text):
    lines = text.splitlines()
    if not lines or lines[0] != "# qah-image-manifest v1":
        raise SystemExit("wp169 candidate check: bad manifest header")
    entries = {}
    for line in lines[1:]:
        if not line:
            continue
        digest, size, path = line.split(" ", 2)
        entries[path] = (digest, int(size))
    return entries


def reconcile(host_mkimage, image, entries):
    """Every manifest entry must match the image bytes exactly."""
    problems = []
    for path, (digest, size) in sorted(entries.items()):
        data = extract(host_mkimage, image, path)
        if len(data) != size:
            problems.append(f"{path}: size {len(data)} != manifest {size}")
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            problems.append(f"{path}: sha256 {actual} != manifest {digest}")
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True,
                    help="firmware args, e.g. '-bios /path/OVMF.fd'")
    ap.add_argument("--image", default="build/disk.img")
    ap.add_argument("--size-mib", type=int, default=16)
    ap.add_argument("--host-mkimage", default=None)
    ap.add_argument("--keep", action="store_true",
                    help="keep the temp workdir with logs and candidate")
    args = ap.parse_args()

    host_mkimage = find_host_mkimage(args.host_mkimage)
    workdir = tempfile.mkdtemp(prefix="wp169-candidate-")
    print(f"wp169 candidate check: workdir {workdir}")
    try:
        guest_img = os.path.join(workdir, "guest.img")
        shutil.copyfile(args.image, guest_img)

        print("wp169 candidate check: stage 1, guest builds app + candidate")
        machine = Machine(args.qemu, args.firmware, guest_img, workdir, "stage1")
        try:
            machine.wait_for(PROMPT, 120, "shell prompt (stage 1)")
            # App source on disk inside QAH; prints the acceptance
            # marker when run from the candidate in stage 2.
            # Single quotes keep the source literal for shell write.
            machine.command(
                "write /nb-app.qc 'i64 main() { "
                'print_str("native: candidate booted\\n"); return 0; }\'',
                PROMPT, 30, "write app source")
            machine.command(
                "native-build build /nb-app.qc -o /bin/nbapp.elf --run "
                f"--pack-image /nbcand.img --size-mib {args.size_mib} "
                "--manifest /nbcand.manifest --report /nbcand.report",
                r"^native-build: candidate image /nbcand\.img \("
                + str(args.size_mib)
                + r" MiB, [0-9]+ files, sha256 [0-9a-f]{64}\)$",
                300, "native-build build + pack inside guest")
            # Broken source blocks packaging: line error, no image.
            machine.command(
                "write /nb-bad.qc i64 main() {",
                PROMPT, 30, "write broken source")
            machine.command("append /nb-bad.qc return 1 +;", PROMPT, 30,
                            "append broken line")
            machine.command("append /nb-bad.qc }", PROMPT, 30,
                            "append broken close")
            machine.command(
                "native-build build /nb-bad.qc -o /bin/nbbad.elf "
                "--pack-image /nbbad.img",
                r"^native-build: /nb-bad\.qc: line 2: expected an expression$",
                60, "broken source error with line")
            machine.command("ls / | grep nbbad", r"\[exit code 1\]", 30,
                            "broken source produced no image")
            machine.command("sync", PROMPT, 30, "sync")
        finally:
            machine.stop()

        cand_img = os.path.join(workdir, "nbcand.img")
        with open(cand_img, "wb") as out:
            out.write(extract(host_mkimage, guest_img, "/nbcand.img"))
        size = os.path.getsize(cand_img)
        expected = args.size_mib * 1024 * 1024
        if size != expected:
            raise SystemExit(
                f"wp169 candidate check: candidate is {size} bytes, "
                f"want {expected}")
        digest = hashlib.sha256(open(cand_img, "rb").read()).hexdigest()
        print(f"wp169 candidate check: candidate extracted, {size} bytes, "
              f"sha256 {digest}")

        manifest = parse_manifest(
            extract(host_mkimage, guest_img, "/nbcand.manifest")
            .decode("utf-8"))
        for required in ("/kernel.elf", "/EFI/BOOT/BOOTX64.EFI",
                         "/bin/nbapp.elf", "/bin/native-build.elf"):
            if required not in manifest:
                raise SystemExit(
                    f"wp169 candidate check: manifest lacks {required}")
        problems = reconcile(host_mkimage, cand_img, manifest)
        if problems:
            raise SystemExit(
                "wp169 candidate check: manifest mismatch blocks: "
                + "; ".join(problems))
        print(f"wp169 candidate check: manifest reconciled "
              f"({len(manifest)} files, sha256 all match)")

        # Red hash blocks: a tampered manifest entry must be caught
        # by the same reconciliation, not waved through.
        tampered = dict(manifest)
        path = "/bin/nbapp.elf"
        tampered[path] = ("0" * 64, tampered[path][1])
        if not reconcile(host_mkimage, cand_img, tampered):
            raise SystemExit(
                "wp169 candidate check: tampered manifest hash NOT detected")
        print("wp169 candidate check: tampered hash detected (blocks)")

        report = extract(host_mkimage, guest_img, "/nbcand.report") \
            .decode("utf-8")
        for needle in ("# qah-native-build-report v1", "unsigned: yes",
                       "installed: no", "kernel: built externally",
                       "result: ok", digest):
            if needle not in report:
                raise SystemExit(
                    f"wp169 candidate check: report lacks {needle!r}:\n{report}")
        print("wp169 candidate check: report boundaries + image hash ok")

        print("wp169 candidate check: stage 2, candidate boots apart")
        machine = Machine(args.qemu, args.firmware, cand_img, workdir, "stage2")
        try:
            machine.wait_for(PROMPT, 120, "shell prompt (candidate)")
            machine.command("/bin/nbapp.elf",
                            r"^native: candidate booted$", 30,
                            "natively built app runs in candidate")
            machine.command("ls /bin | grep native-build",
                            r"^native-build\.elf\r?$", 30,
                            "candidate /bin contents")
            machine.command("echo wp169-candidate-ok",
                            r"^wp169-candidate-ok$", 30,
                            "candidate shell echo")
        finally:
            machine.stop()
        print("wp169 candidate check: PASS "
              "(native: candidate booted on a separate instance)")
    finally:
        if args.keep:
            print(f"wp169 candidate check: kept {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
