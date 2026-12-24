#!/usr/bin/env python3
"""WP11.1.3: хост-тест tools/tls_break.py (make unit).

libtls.so обязана иметь валидный PT_TLS с данными; после порчи режимом
filesz поле p_filesz больше p_memsz, режимом align p_align не степень
двойки, остальные байты не тронуты; библиотеку без PT_TLS портить нельзя.
"""

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import tls_break  # noqa: E402


def tls_phdr(data: bytes):
    (e_phoff,) = struct.unpack_from("<Q", data, 32)
    (e_phentsize,) = struct.unpack_from("<H", data, 54)
    (e_phnum,) = struct.unpack_from("<H", data, 56)
    for i in range(e_phnum):
        fields = tls_break.PHDR.unpack_from(data, e_phoff + i * e_phentsize)
        if fields[0] == tls_break.PT_TLS:
            return fields
    return None


def main() -> int:
    src = ROOT / "build/so/libtls.so"
    assert src.exists(), "build/so/libtls.so (make unit builds it first)"
    original = src.read_bytes()
    phdr = tls_phdr(original)
    assert phdr is not None, "libtls.so обязана иметь PT_TLS"
    _t, _f, _o, _v, _p, filesz, memsz, align = phdr
    assert 0 < filesz <= memsz, (filesz, memsz)
    assert align <= 1 or align & (align - 1) == 0, align

    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("filesz", "align"):
            bad = Path(tmp) / f"libtlsbad-{mode}.so"
            shutil.copyfile(src, bad)
            subprocess.run(
                [sys.executable, str(ROOT / "tools/tls_break.py"), mode, str(bad)],
                check=True,
            )
            broken = bad.read_bytes()
            assert len(broken) == len(original)
            diffs = [i for i, (a, b) in enumerate(zip(original, broken)) if a != b]
            assert diffs and max(diffs) - min(diffs) < 8, (mode, diffs)
            _t, _f, _o, _v, _p, b_filesz, b_memsz, b_align = tls_phdr(broken)
            if mode == "filesz":
                assert b_filesz > b_memsz, (b_filesz, b_memsz)
                assert b_align == align
            else:
                assert b_align == 24 and b_align & (b_align - 1)
                assert b_filesz == filesz

        # Библиотеку без PT_TLS портить нельзя: скрипт обязан отказать.
        plain = Path(tmp) / "libdemo.so"
        shutil.copyfile(ROOT / "build/so/libdemo.so", plain)
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools/tls_break.py"), "filesz", str(plain)],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0, "tls_break принял библиотеку без PT_TLS"
    print("test_tls_break: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
