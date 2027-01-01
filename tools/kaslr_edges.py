#!/usr/bin/env python3
"""WP10.3.5: краевые загрузки KASLR и потребители под slide.

Одна загрузка образа в QEMU с ожиданием одного из режимов:

  --expect forced-zero   stub собран QAH_KASLR_FORCED_SLIDE=0
  --expect forced-max    stub собран QAH_KASLR_FORCED_SLIDE=max
  --expect forced-tlb    stub собран QAH_KASLR_FORCED_SLIDE=tlb
  --expect disabled      CPU без rdrand/rdseed (--extra '-cpu ...,-rdrand')
  --expect random        штатный stub, энтропия CPU есть

Проверяет: строку журнала загрузки (FORCED/DISABLED/enabled), shell
`kaslr` (база/slide точно по режиму, forced yes/no), `/proc/kaslr`
(redacted, без hex базы и slide), отсутствие hex базы/slide в журнале
загрузки до shell-команды (негативный смоук утечки), и потребителей
под этим slide: insmod/rmmod модуля с импортами ядра, livepatch
apply/revert, kexec --stage. Выход 0 только если всё совпало.

Использование:
  python3 tools/kaslr_edges.py --firmware "-bios /path/OVMF.fd" \
      --image build/test.img --expect forced-max [--smp 2] [--extra ...]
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
TLB_SLIDE = 0x4000_0000


def fail(msg):
    raise SystemExit(f"kaslr edges: FAIL - {msg}")


def run(machine, command, expect, timeout=30):
    machine.mark()
    machine.type(command)
    if not machine.wait_for(expect, timeout):
        fail(f"command {command.strip()!r}: no {expect!r} in output:\n"
             f"{machine.text()[machine.offset:][-2000:]}")
    # Только вывод этой команды: text() — весь журнал, включая shell
    # `kaslr` с точной базой оператору.
    return machine.text()[machine.offset:]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--image", default="build/test.img")
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--extra", default="")
    ap.add_argument("--expect", required=True,
                    choices=["forced-zero", "forced-max", "forced-tlb",
                             "disabled", "random"])
    args = ap.parse_args()

    workdir = tempfile.mkdtemp(prefix="cos-kaslr-edges-")
    copy = os.path.join(workdir, "disk.img")
    shutil.copyfile(args.image, copy)
    boot_args = argparse.Namespace(**{**vars(args), "image": copy})
    machine = Machine(boot_args, workdir, netdev=None)
    try:
        if not machine.wait_for(ROOT_PROMPT_EXPECT, 180):
            fail("no shell prompt")
        boot_log = machine.text()

        journal = {
            "forced-zero": "kaslr: FORCED slide (test build)",
            "forced-max": "kaslr: FORCED slide (test build)",
            "forced-tlb": "kaslr: FORCED slide (test build)",
            "disabled": "kaslr: DISABLED (no rdrand/rdseed entropy)",
            "random": "re:kaslr: enabled \\((rdrand|rdseed)\\)",
        }[args.expect]
        if journal.startswith("re:"):
            if not re.search(journal[3:], boot_log):
                fail(f"boot journal has no {journal!r}")
        elif journal not in boot_log:
            fail(f"boot journal has no {journal!r}")

        out = run(machine, "kaslr\n", "re:kaslr: base 0x[0-9a-f]+ slide")
        match = KASLR_RE.search(out)
        if not match:
            fail(f"unparsable kaslr line: {out[-500:]}")
        base, slide = int(match.group(1), 16), int(match.group(2), 16)
        slots = int(match.group(4))
        enabled, source, forced = match.group(6), match.group(7), match.group(8)
        print(f"kaslr edges: base {base:#x} slide {slide:#x} slots {slots} "
              f"enabled {enabled} source {source} forced {forced} "
              f"(expect {args.expect})")

        if base - KERNEL_VIRT_BASE != slide or slide % SLIDE_ALIGN != 0:
            fail("base/slide inconsistent or misaligned")
        if args.expect == "forced-zero":
            if slide != 0 or forced != "yes":
                fail("forced-zero: slide != 0 or forced != yes")
        elif args.expect == "forced-max":
            if slide != (slots - 1) * SLIDE_ALIGN or forced != "yes":
                fail("forced-max: slide is not the last slot or forced != yes")
        elif args.expect == "forced-tlb":
            if slide != TLB_SLIDE or forced != "yes":
                fail("forced-tlb: slide != 0x40000000 or forced != yes")
        elif args.expect == "disabled":
            if slide != 0 or enabled != "no" or source != "none" or forced != "no":
                fail("disabled: not slide 0 / enabled no / source none")
        elif args.expect == "random":
            if enabled != "yes" or source not in ("rdrand", "rdseed") or forced != "no":
                fail("random: not enabled from rdrand/rdseed")

        # Негативный смоук: точная база (и ненулевой slide) не должны
        # встречаться в журнале загрузки — только shell оператору.
        for value, name in [(base, "base"), (slide, "slide")]:
            if value and f"{value:#x}" in boot_log:
                fail(f"boot journal leaks exact {name} {value:#x}")

        proc = run(machine, "cat /proc/kaslr\n", "slide: redacted")
        want_forced = "yes" if args.expect.startswith("forced") else "no"
        if f"forced: {want_forced}" not in proc:
            fail(f"/proc/kaslr forced != {want_forced}: {proc[-500:]}")
        for value, name in [(base, "base"), (slide, "slide")]:
            if value and f"{value:#x}" in proc:
                fail(f"/proc/kaslr leaks exact {name} {value:#x}")

        # Потребители под этим slide.
        run(machine, "insmod /lib/modules/hello.ko\n",
            "hello.ko: init (kernel symbols", 30)
        run(machine, "rmmod hello\n", "hello unloaded: freed", 30)
        run(machine, "insmod /lib/modules/lpfix.ko\n", "lpfix.ko: hotfix", 30)
        run(machine, "livepatch apply lpfix\n",
            "lp_demo_answer -> lpfix:lp_demo_answer_v2", 30)
        run(machine, "livepatch revert lp_demo_answer\n",
            "re:entry byte 0x0f on \\d+ CPU\\(s\\)", 30)
        run(machine, "livepatch revert mouse::sensitivity\n",
            "kernel::mouse::sensitivity reverted", 30)
        run(machine, "rmmod lpfix\n", "lpfix unloaded: freed", 30)
        run(machine, "kexec --stage /kernel.elf\n",
            "re:kexec: staged image phys .*rolled back", 90)
    finally:
        machine.stop()
        shutil.rmtree(workdir, ignore_errors=True)
    print(f"kaslr edges: PASS - {args.expect} boot, consumers ok, no base leak")


if __name__ == "__main__":
    main()
