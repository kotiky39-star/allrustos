#!/usr/bin/env python3
"""WP11.2.1: хост-тест tools/pie_break.py (make unit).

build/pie/pietest.elf обязан быть ET_DYN без DT_NEEDED и с DT_RELA;
после порчи DT_RELA равен BROKEN_RELA, остальные байты не тронуты,
повторная порча ET_EXEC-программы запрещена.
"""

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import pie_break  # noqa: E402


def dynamic_tags(data: bytes) -> dict[int, int]:
    (e_phoff,) = struct.unpack_from("<Q", data, 32)
    (e_phentsize,) = struct.unpack_from("<H", data, 54)
    (e_phnum,) = struct.unpack_from("<H", data, 56)
    dynamic = None
    for i in range(e_phnum):
        p_type, _f, p_offset, _v, _p, p_filesz, _m, _a = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == pie_break.PT_DYNAMIC:
            dynamic = (p_offset, p_filesz)
    assert dynamic is not None
    tags = {}
    for at in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, at)
        if d_tag == pie_break.DT_NULL:
            break
        tags[d_tag] = d_val
    return tags


def main() -> int:
    src = ROOT / "build/pie/pietest.elf"
    assert src.exists(), "build/pie/pietest.elf (make unit builds it first)"
    original = src.read_bytes()
    (e_type,) = struct.unpack_from("<H", original, 16)
    assert e_type == pie_break.ET_DYN, "pietest.elf обязан быть ET_DYN (PIE)"
    tags = dynamic_tags(original)
    assert pie_break.DT_NEEDED not in tags, "pietest.elf обязан быть без DT_NEEDED"
    assert pie_break.DT_RELA in tags

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "piebad.elf"
        shutil.copyfile(src, bad)
        subprocess.run(
            [sys.executable, str(ROOT / "tools/pie_break.py"), str(bad)],
            check=True,
        )
        broken = bad.read_bytes()
        assert len(broken) == len(original)
        assert dynamic_tags(broken)[pie_break.DT_RELA] == pie_break.BROKEN_RELA
        diffs = [i for i, (a, b) in enumerate(zip(original, broken)) if a != b]
        assert diffs, "порча не изменила файл"
        assert max(diffs) - min(diffs) < 8, f"изменено больше DT_RELA: {diffs}"

        # ET_EXEC портить нельзя: скрипт обязан отказать.
        exec_src = ROOT / "build/so/libdemo.so"
        assert exec_src.exists(), "build/so/libdemo.so (make unit builds it first)"
        not_pie = Path(tmp) / "notpie.elf"
        data = bytearray(exec_src.read_bytes())
        struct.pack_into("<H", data, 16, 2)  # ET_EXEC
        not_pie.write_bytes(data)
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools/pie_break.py"), str(not_pie)],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0, "pie_break принял ET_EXEC"
    print("test_pie_break: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
