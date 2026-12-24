#!/usr/bin/env python3
"""WP11.1.2: хост-тест tools/gnu_hash_break.py (make unit).

libgnu.so обязана быть gnu-only (DT_GNU_HASH есть, DT_HASH нет); после
порчи первая ненулевая корзина .gnu.hash равна BROKEN_BUCKET, остальные
байты не тронуты, повторная порча sysv-библиотеки запрещена.
"""

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gnu_hash_break  # noqa: E402


def dynamic_tags(data: bytes) -> dict[int, int]:
    (e_phoff,) = struct.unpack_from("<Q", data, 32)
    (e_phentsize,) = struct.unpack_from("<H", data, 54)
    (e_phnum,) = struct.unpack_from("<H", data, 56)
    loads = []
    dynamic = None
    for i in range(e_phnum):
        p_type, _f, p_offset, p_vaddr, _p, p_filesz, _m, _a = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == gnu_hash_break.PT_LOAD:
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == gnu_hash_break.PT_DYNAMIC:
            dynamic = (p_offset, p_filesz)
    assert dynamic is not None
    tags = {}
    for at in range(dynamic[0], dynamic[0] + dynamic[1], 16):
        d_tag, d_val = struct.unpack_from("<qQ", data, at)
        if d_tag == gnu_hash_break.DT_NULL:
            break
        tags[d_tag] = d_val
    return tags, loads


def main() -> int:
    src = ROOT / "build/so/libgnu.so"
    assert src.exists(), "build/so/libgnu.so (make unit builds it first)"
    original = src.read_bytes()
    tags, loads = dynamic_tags(original)
    assert gnu_hash_break.DT_HASH not in tags, "libgnu.so обязана быть gnu-only"
    assert gnu_hash_break.DT_GNU_HASH in tags

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "libgnubad.so"
        shutil.copyfile(src, bad)
        subprocess.run(
            [sys.executable, str(ROOT / "tools/gnu_hash_break.py"), str(bad)],
            check=True,
        )
        broken = bad.read_bytes()
        assert len(broken) == len(original)
        diffs = [i for i, (a, b) in enumerate(zip(original, broken)) if a != b]
        assert diffs, "порча не изменила файл"
        assert max(diffs) - min(diffs) < 4, f"изменено больше одной корзины: {diffs}"
        at = min(diffs) - min(diffs) % 4
        (bucket,) = struct.unpack_from("<I", broken, at)
        assert bucket == gnu_hash_break.BROKEN_BUCKET, hex(bucket)

        # SysV-библиотеку портить нельзя: скрипт обязан отказать.
        sysv = Path(tmp) / "libdemo.so"
        shutil.copyfile(ROOT / "build/so/libdemo.so", sysv)
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools/gnu_hash_break.py"), str(sysv)],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0, "gnu_hash_break принял sysv-библиотеку"
    print("test_gnu_hash_break: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
