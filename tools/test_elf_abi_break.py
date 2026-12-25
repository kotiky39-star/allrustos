#!/usr/bin/env python3
"""15.5 строка 7: хост-тест tools/elf_abi_break.py на build/so/libdemo.so.

Каждый режим обязан внести ровно заявленную порчу в копию, исходник не
трогается (make unit собирает libdemo.so раньше этого теста).
"""

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "build" / "so" / "libdemo.so"
TOOL = ROOT / "tools" / "elf_abi_break.py"


def dynamic_tags(data: bytes) -> dict:
    (e_phoff,) = struct.unpack_from("<Q", data, 32)
    (e_phentsize,) = struct.unpack_from("<H", data, 54)
    (e_phnum,) = struct.unpack_from("<H", data, 56)
    for i in range(e_phnum):
        at = e_phoff + i * e_phentsize
        p_type, _flags, p_offset, _vaddr, _paddr, p_filesz, _memsz, _align = (
            struct.unpack_from("<IIQQQQQQ", data, at)
        )
        if p_type == 2:  # PT_DYNAMIC
            tags = {}
            for off in range(p_offset, p_offset + p_filesz, 16):
                d_tag, d_val = struct.unpack_from("<qQ", data, off)
                if d_tag == 0:
                    break
                tags[d_tag] = d_val
            return tags
    raise AssertionError("no PT_DYNAMIC")


def main() -> int:
    original = SRC.read_bytes()
    checks = {
        "osabi": lambda d: d[7] == 9,
        "flags1": lambda d: dynamic_tags(d)[0x6FFFFFFB] & 0x8,
        "symbolic": lambda d: dynamic_tags(d)[30] & 0x2,
        "verneed": lambda d: 0x6FFFFFFE in dynamic_tags(d) and 14 not in dynamic_tags(d),
        "textrel": lambda d: 22 in dynamic_tags(d) and 14 not in dynamic_tags(d),
        "relr": lambda d: 36 in dynamic_tags(d) and 14 not in dynamic_tags(d),
        "rpath": lambda d: 15 in dynamic_tags(d) and 14 not in dynamic_tags(d),
    }
    with tempfile.TemporaryDirectory() as tmp:
        for mode, check in checks.items():
            dst = Path(tmp) / f"libbadabi-{mode}.so"
            shutil.copyfile(SRC, dst)
            subprocess.run([sys.executable, str(TOOL), mode, str(dst)], check=True)
            assert check(dst.read_bytes()), f"mode {mode} did not apply"
        # execstack: PT_GNU_STACK получает PF_X.
        dst = Path(tmp) / "libbadabi-execstack.so"
        shutil.copyfile(SRC, dst)
        subprocess.run([sys.executable, str(TOOL), "execstack", str(dst)], check=True)
        data = dst.read_bytes()
        (e_phoff,) = struct.unpack_from("<Q", data, 32)
        (e_phentsize,) = struct.unpack_from("<H", data, 54)
        (e_phnum,) = struct.unpack_from("<H", data, 56)
        found = False
        for i in range(e_phnum):
            at = e_phoff + i * e_phentsize
            p_type, p_flags = struct.unpack_from("<II", data, at)
            if p_type == 0x6474E551:
                found = bool(p_flags & 1)
        assert found, "execstack mode did not set PF_X"
        # hidden: ровно один байт st_other отличается от исходника.
        dst = Path(tmp) / "libbadabi-hidden.so"
        shutil.copyfile(SRC, dst)
        subprocess.run([sys.executable, str(TOOL), "hidden", str(dst)], check=True)
        data = dst.read_bytes()
        diffs = [i for i, (a, b) in enumerate(zip(original, data)) if a != b]
        assert len(diffs) == 1 and data[diffs[0]] == 2, f"hidden diffs: {diffs}"
    assert SRC.read_bytes() == original, "source libdemo.so was modified"
    print("elf_abi_break: all modes OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
