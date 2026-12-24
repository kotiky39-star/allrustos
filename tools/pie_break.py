#!/usr/bin/env python3
"""WP11.2.1: портит копию pietest.elf в piebad.elf — негативный стенд.

Значение DT_RELA перезаписывается адресом далеко за образом
(0x00FFF000): загрузчик PIE обязан отклонить такой ET_DYN с ENOEXEC
при проверке таблицы релокаций, а не паниковать и не запускать
программу с неприменёнными релокациями. Скрипт заодно проверяет, что
исходник — ET_DYN с DT_RELA и без DT_NEEDED (стенд WP11.2.1 без
зависимостей; зависимости — WP11.2.2).
"""

import struct
import sys

ET_DYN = 3
DT_NULL = 0
DT_NEEDED = 1
DT_RELA = 7
PT_DYNAMIC = 2
BROKEN_RELA = 0x00FFF000


def fail(msg: str) -> "SystemExit":
    return SystemExit(f"pie_break: {msg}")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise fail("usage: pie_break.py <piebad.elf>")
    path = argv[1]
    with open(path, "r+b") as f:
        data = bytearray(f.read())
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise fail(f"{path}: not ELF64 little-endian")
        (e_type,) = struct.unpack_from("<H", data, 16)
        if e_type != ET_DYN:
            raise fail(f"{path}: e_type {e_type}, стенд обязан быть ET_DYN (PIE)")
        (e_phoff,) = struct.unpack_from("<Q", data, 32)
        (e_phentsize,) = struct.unpack_from("<H", data, 54)
        (e_phnum,) = struct.unpack_from("<H", data, 56)
        dynamic = None
        for i in range(e_phnum):
            at = e_phoff + i * e_phentsize
            p_type, _flags, p_offset, _vaddr, _paddr, p_filesz, _memsz, _align = (
                struct.unpack_from("<IIQQQQQQ", data, at)
            )
            if p_type == PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
        if dynamic is None:
            raise fail(f"{path}: no PT_DYNAMIC")
        dyn_off, dyn_filesz = dynamic
        rela_at = None
        for at in range(dyn_off, dyn_off + dyn_filesz, 16):
            d_tag, _d_val = struct.unpack_from("<qQ", data, at)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_NEEDED:
                raise fail(f"{path}: has DT_NEEDED, стенд обязан быть без зависимостей")
            if d_tag == DT_RELA:
                rela_at = at + 8
        if rela_at is None:
            raise fail(f"{path}: no DT_RELA")
        struct.pack_into("<Q", data, rela_at, BROKEN_RELA)
        f.seek(0)
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
