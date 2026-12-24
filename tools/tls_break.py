#!/usr/bin/env python3
"""WP11.1.3: портит копию libtls.so в негативный стенд PT_TLS.

Режимы:
  filesz — p_filesz = p_memsz + 8 (шаблон длиннее блока);
  align  — p_align = 24 (не степень двойки; заодно больше исходного).

Загрузчик обязан отклонить такую библиотеку с ENOEXEC при валидации
PT_TLS, а не паниковать и не компоновать молча. Скрипт проверяет, что у
исходника PT_TLS есть и он валиден (filesz <= memsz, align — степень
двойки), иначе стенд перестанет быть негативом именно по этому полю.
"""

import struct
import sys

PT_TLS = 7
PHDR = struct.Struct("<IIQQQQQQ")


def fail(msg: str) -> "SystemExit":
    return SystemExit(f"tls_break: {msg}")


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in ("filesz", "align"):
        raise fail("usage: tls_break.py <filesz|align> <libtlsbad.so>")
    mode, path = argv[1], argv[2]
    with open(path, "r+b") as f:
        data = bytearray(f.read())
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise fail(f"{path}: not ELF64 little-endian")
        (e_phoff,) = struct.unpack_from("<Q", data, 32)
        (e_phentsize,) = struct.unpack_from("<H", data, 54)
        (e_phnum,) = struct.unpack_from("<H", data, 56)
        for i in range(e_phnum):
            at = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                PHDR.unpack_from(data, at)
            )
            if p_type != PT_TLS:
                continue
            if p_memsz == 0 or p_filesz > p_memsz:
                raise fail(f"{path}: исходный PT_TLS уже битый (filesz/memsz)")
            if p_align > 1 and p_align & (p_align - 1):
                raise fail(f"{path}: исходный PT_TLS уже битый (align)")
            if mode == "filesz":
                p_filesz = p_memsz + 8
            else:
                p_align = 24
            PHDR.pack_into(
                data, at, p_type, p_flags, p_offset, p_vaddr, p_paddr,
                p_filesz, p_memsz, p_align,
            )
            f.seek(0)
            f.write(data)
            return 0
        raise fail(f"{path}: no PT_TLS")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
