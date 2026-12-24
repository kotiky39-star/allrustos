#!/usr/bin/env python3
"""Хост-тест tools/stamp_patch.py (WP9.2): штамп build-id в .cos_patch."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_ID = bytes.fromhex("0123456789abcdef")


def record(build_id=b"COSBUILD"):
    rec = bytearray(160)
    rec[0:8] = b"COSPATCH"
    struct.pack_into("<II", rec, 8, 1, 160)
    rec[16:16 + 9] = b"kernel::x"
    rec[72:72 + 2] = b"v2"
    rec[136:144] = build_id
    return bytes(rec)


def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "tools" / "stamp_patch.py"), *args],
                          capture_output=True, text=True)


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        kernel = td / "kernel.elf"
        # Заголовок KSYMTAB2: магия, count/names_off/names_len, fnv, build-id.
        header = b"KSYMTAB2" + struct.pack("<III", 1, 56, 4) + b"\0" * 4 + BUILD_ID
        kernel.write_bytes(b"\0" * 64 + header + b"\0" * 32)

        module = td / "lpfix.ko"
        module.write_bytes(b"ELF" + record() + record() + b"tail")
        r = run(str(kernel), str(module))
        assert r.returncode == 0, r.stderr
        data = module.read_bytes()
        assert data.count(BUILD_ID) == 2, "both records stamped"
        assert b"COSBUILD" not in data
        # Повторный штамп идемпотентен.
        r = run(str(kernel), str(module))
        assert r.returncode == 0 and module.read_bytes() == data

        # Модуль без .cos_patch — ошибка, а не молчаливый пропуск.
        plain = td / "hello.ko"
        plain.write_bytes(b"ELF no metadata")
        r = run(str(kernel), str(plain))
        assert r.returncode != 0 and "no .cos_patch" in r.stderr

        # Ядро без kallsyms-заголовка — ошибка.
        bare = td / "bare.elf"
        bare.write_bytes(b"ELF")
        r = run(str(bare), str(module))
        assert r.returncode != 0 and "KSYMTAB2" in r.stderr

        # Битая версия записи — ошибка.
        bad = td / "bad.ko"
        rec = bytearray(record())
        struct.pack_into("<I", rec, 8, 2)
        bad.write_bytes(bytes(rec))
        r = run(str(kernel), str(bad))
        assert r.returncode != 0 and "unsupported" in r.stderr
    print("test_stamp_patch: OK")


if __name__ == "__main__":
    main()
