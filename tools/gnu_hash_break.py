#!/usr/bin/env python3
"""WP11.1.2: портит копию libgnu.so в libgnubad.so — негативный стенд.

Первая ненулевая корзина `.gnu.hash` перезаписывается индексом символа
далеко за концом `.dynsym` (0x00FFFFFF). Загрузчик обязан отклонить такую
библиотеку с ENOEXEC при валидации таблицы, а не паниковать и не читать
память за образом. Скрипт заодно проверяет, что у исходника есть
DT_GNU_HASH и нет SysV DT_HASH (иначе стенд перестанет быть gnu-only).
"""

import struct
import sys

DT_NULL = 0
DT_HASH = 4
DT_GNU_HASH = 0x6FFFFEF5
PT_LOAD = 1
PT_DYNAMIC = 2
BROKEN_BUCKET = 0x00FFFFFF


def fail(msg: str) -> "SystemExit":
    return SystemExit(f"gnu_hash_break: {msg}")


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        raise fail("usage: gnu_hash_break.py <libgnubad.so>")
    path = argv[1]
    with open(path, "r+b") as f:
        data = bytearray(f.read())
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise fail(f"{path}: not ELF64 little-endian")
        (e_phoff,) = struct.unpack_from("<Q", data, 32)
        (e_phentsize,) = struct.unpack_from("<H", data, 54)
        (e_phnum,) = struct.unpack_from("<H", data, 56)
        loads = []
        dynamic = None
        for i in range(e_phnum):
            at = e_phoff + i * e_phentsize
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
                struct.unpack_from("<IIQQQQQQ", data, at)
            )
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
        if dynamic is None:
            raise fail(f"{path}: no PT_DYNAMIC")

        def file_offset(vaddr: int) -> int:
            for seg_vaddr, seg_offset, seg_filesz in loads:
                if seg_vaddr <= vaddr < seg_vaddr + seg_filesz:
                    return seg_offset + (vaddr - seg_vaddr)
            raise fail(f"{path}: vaddr {vaddr:#x} outside PT_LOAD")

        gnu_hash = None
        dyn_off, dyn_filesz = dynamic
        for at in range(dyn_off, dyn_off + dyn_filesz, 16):
            d_tag, d_val = struct.unpack_from("<qQ", data, at)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_HASH:
                raise fail(f"{path}: has DT_HASH, стенд обязан быть gnu-only")
            if d_tag == DT_GNU_HASH:
                gnu_hash = d_val
        if gnu_hash is None:
            raise fail(f"{path}: no DT_GNU_HASH")

        at = file_offset(gnu_hash)
        nbuckets, _symoffset, bloom_size, _bloom_shift = struct.unpack_from(
            "<IIII", data, at
        )
        buckets = at + 16 + bloom_size * 8  # заголовок + bloom (u64 на ELF64)
        for i in range(nbuckets):
            (bucket,) = struct.unpack_from("<I", data, buckets + i * 4)
            if bucket != 0:
                struct.pack_into("<I", data, buckets + i * 4, BROKEN_BUCKET)
                break
        else:
            raise fail(f"{path}: all GNU hash buckets are empty")
        f.seek(0)
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
