#!/usr/bin/env python3
"""WP16.1 preview-boot: Notes save, clean shutdown, two reboots of the SAME
disk image (never recreated between boots), byte read-back each time.

Usage: python3 tools/preview_boot.py --firmware "-bios /usr/share/ovmf/OVMF.fd"
Copies --source to --image once (fresh test copy, so create-only Notes save
has a free name), then boots that copy three times. Prints exactly
"preview: data preserved" and exits 0 only if every boot read back the
saved bytes and shut down cleanly through the shell.
"""
import argparse
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shell_prompt import ROOT_PROMPT_EXPECT
from smoketest import Machine

CONTENTS = "preview preserved line"
NAME = "preview.txt"


def boot(args):
    workdir = tempfile.mkdtemp(prefix="cos-preview-")
    machine = Machine(args, workdir, netdev=None)
    if not machine.wait_for(ROOT_PROMPT_EXPECT, 90):
        machine.stop()
        raise SystemExit("preview: no shell prompt")
    return machine


def shutdown(machine):
    machine.mark()
    machine.type("shutdown\n")
    announced = machine.wait_for("Powering off...", 30)
    try:
        machine.proc.wait(timeout=30)
        exited = True
    except Exception:
        exited = False
        machine.stop()
    if not (announced and exited):
        raise SystemExit("preview: clean shutdown failed "
                         f"(announced={announced} exited={exited})")


def read_back(machine):
    machine.mark()
    machine.type(f"cat /docs/{NAME}\n")
    return machine.wait_for("re:^" + re.escape(CONTENTS) + "$", 30)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--source", default="build/disk.img")
    ap.add_argument("--image", default="build/preview.img")
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--extra", default="")
    args = ap.parse_args()

    shutil.copyfile(args.source, args.image)

    # Boot 1: save through Notes (create-only syscall), read back, shutdown.
    machine = boot(args)
    machine.mark()
    machine.type("/bin/notes.elf --smoke-save &\n")
    if not machine.wait_for("notes: drag=select", 30):
        machine.stop(); raise SystemExit("preview: notes did not open")
    machine.chord("alt-tab")
    machine.type(CONTENTS)
    machine.mark()
    machine.chord("ctrl-s")
    if not machine.wait_for("notes: smoke save dialog ready", 15):
        machine.stop(); raise SystemExit("preview: save dialog did not open")
    machine.mark()
    machine.type(NAME + "\n")
    if not machine.wait_for(f"notes: smoke save complete ({len(CONTENTS)} bytes)", 30):
        machine.stop(); raise SystemExit("preview: notes save failed")
    machine.mark()
    machine.chord("esc")
    if not machine.wait_for("notes: done", 15):
        machine.stop(); raise SystemExit("preview: notes did not quit")
    if not read_back(machine):
        machine.stop(); raise SystemExit("preview: read-back failed on boot 1")
    shutdown(machine)
    print("preview: boot 1 saved and shut down cleanly")

    # Boots 2 and 3: same image file, no recreation, bytes must survive.
    for n in (2, 3):
        machine = boot(args)
        if not read_back(machine):
            machine.stop()
            raise SystemExit(f"preview: read-back failed on boot {n}")
        shutdown(machine)
        print(f"preview: boot {n} read back saved bytes, clean shutdown")

    print("preview: data preserved")


if __name__ == "__main__":
    main()
