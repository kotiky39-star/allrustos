#!/usr/bin/env python3
"""WP10.3.4 приёмка KASLR: две загрузки — разные базы ядра.

Загружает один и тот же образ диска в QEMU дважды (третий раз, если
первые две базы совпали: при ~32 700 слотах совпадение ~3e-5, скрипт
честно показывает все базы, а не прячет совпадение), в каждой
загрузке спрашивает shell `kaslr` и проверяет: KASLR включён
(источник rdrand/rdseed), база в окне верхних 2 ГиБ, slide кратен
64 КиБ. Выход 0 только при разных базах; без энтропии на хосте
(enabled: no) — честный FAIL, а не PASS.

Использование:
  python3 tools/kaslr_two_boot.py --firmware "-bios /path/OVMF.fd" \
      [--image build/test.img] [--smp 2] [--extra "-enable-kvm -cpu host"]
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

KASLR_RE = re.compile(
    r"kaslr: base (0x[0-9a-f]+) slide (0x[0-9a-f]+) span (\d+) slots (\d+) "
    r"entropy (\d+) bits enabled: (yes|no) source: (rdrand|rdseed|none|kernel) "
    r"forced: (yes|no)"
)
KERNEL_VIRT_BASE = 0xFFFF_FFFF_8000_0000
SLIDE_ALIGN = 64 * 1024


def boot_base(args, number):
    workdir = tempfile.mkdtemp(prefix=f"cos-kaslr{number}-")
    machine = Machine(args, workdir, netdev=None)
    try:
        if not machine.wait_for(ROOT_PROMPT_EXPECT, 120):
            raise SystemExit(f"kaslr two-boot: no shell prompt on boot {number}")
        machine.mark()
        machine.type("kaslr\n")
        if not machine.wait_for("re:kaslr: base 0x[0-9a-f]+ slide", 30):
            raise SystemExit(f"kaslr two-boot: no kaslr line on boot {number}")
        match = KASLR_RE.search(machine.text())
        if not match:
            raise SystemExit(f"kaslr two-boot: unparsable kaslr line on boot {number}")
        base, slide = int(match.group(1), 16), int(match.group(2), 16)
        enabled, source, forced = match.group(6), match.group(7), match.group(8)
        if forced != "no":
            raise SystemExit(
                "kaslr two-boot: FAIL - forced-slide test build, "
                "bases are not randomized")
        print(f"boot {number}: base {base:#x} slide {slide:#x} "
              f"enabled: {enabled} source: {source}")
        if enabled != "yes" or source not in ("rdrand", "rdseed"):
            raise SystemExit(
                "kaslr two-boot: FAIL - KASLR disabled (no rdrand/rdseed "
                "entropy on this host), bases are not randomized")
        if not (KERNEL_VIRT_BASE <= base < 1 << 64):
            raise SystemExit(f"kaslr two-boot: base {base:#x} outside kernel window")
        if slide % SLIDE_ALIGN != 0 or base - KERNEL_VIRT_BASE != slide:
            raise SystemExit(f"kaslr two-boot: slide {slide:#x} misaligned or inconsistent")
        return base
    finally:
        machine.stop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--image", default="build/test.img")
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--extra", default="")
    args = ap.parse_args()

    # Каждая загрузка — свежая копия образа: приёмка про базу ядра,
    # а не про состояние диска после предыдущей загрузки.
    bases = []
    for number in (1, 2, 3):
        copy = f"{args.image}.kaslr{number}"
        shutil.copyfile(args.image, copy)
        boot_args = argparse.Namespace(**{**vars(args), "image": copy})
        try:
            bases.append(boot_base(boot_args, number))
        finally:
            os.unlink(copy)
        if len(set(bases)) >= 2:
            break
    if len(set(bases)) < 2:
        raise SystemExit(f"kaslr two-boot: FAIL - same base on every boot: "
                         f"{[hex(b) for b in bases]}")
    print(f"kaslr two-boot: PASS - {len(bases)} boot(s), "
          f"{len(set(bases))} different kernel bases")


if __name__ == "__main__":
    main()
