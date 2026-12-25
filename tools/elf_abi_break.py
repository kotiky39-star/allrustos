#!/usr/bin/env python3
"""15.5 строка 7: портит копию libdemo.so в негативный стенд ABI.

Режимы (каждый — неподдерживаемая семантика, загрузчик обязан дать
ENOEXEC, а не молча скомпоновать образ неверно):
  osabi     EI_OSABI = 9 (FreeBSD)
  flags1    DT_FLAGS_1 |= DF_1_NODELETE
  symbolic  DT_FLAGS |= DF_SYMBOLIC
  verneed   DT_SONAME -> DT_VERNEED (версионные символы)
  textrel   DT_SONAME -> DT_TEXTREL (релокации в .text)
  relr      DT_SONAME -> DT_RELR (упакованные релокации)
  rpath     DT_SONAME -> DT_RPATH (поиск зависимостей по путям)
  execstack PT_GNU_STACK |= PF_X (исполняемый стек против W^X)
  hidden    st_other символа cos_add = STV_HIDDEN (не экспортируется:
            библиотека грузится, но dlsym(cos_add) обязан дать ESRCH)
"""

import struct
import sys

PT_LOAD = 1
PT_DYNAMIC = 2
PT_GNU_STACK = 0x6474E551
DT_NULL = 0
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SONAME = 14
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
TAG_MODES = {
    "verneed": 0x6FFFFFFE,
    "textrel": 22,
    "relr": 36,
    "rpath": 15,
}
MODES = ["osabi", "flags1", "symbolic", "execstack", "hidden", *TAG_MODES]


def fail(msg: str) -> "SystemExit":
    return SystemExit(f"elf_abi_break: {msg}")


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[1] not in MODES:
        raise fail(f"usage: elf_abi_break.py <{'|'.join(MODES)}> <lib.so>")
    mode, path = argv[1], argv[2]
    with open(path, "r+b") as f:
        data = bytearray(f.read())
        if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
            raise fail(f"{path}: not ELF64 little-endian")
        if mode == "osabi":
            data[7] = 9  # EI_OSABI = FreeBSD
            f.seek(0)
            f.write(data)
            return 0
        (e_phoff,) = struct.unpack_from("<Q", data, 32)
        (e_phentsize,) = struct.unpack_from("<H", data, 54)
        (e_phnum,) = struct.unpack_from("<H", data, 56)
        loads = []
        dynamic = None
        for i in range(e_phnum):
            at = e_phoff + i * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = (
                struct.unpack_from("<IIQQQQQQ", data, at)
            )
            if p_type == PT_LOAD:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == PT_DYNAMIC:
                dynamic = (p_offset, p_filesz)
            elif p_type == PT_GNU_STACK and mode == "execstack":
                struct.pack_into("<I", data, at + 4, p_flags | 1)  # PF_X
        if mode == "execstack":
            f.seek(0)
            f.write(data)
            return 0
        if dynamic is None:
            raise fail(f"{path}: no PT_DYNAMIC")

        def file_offset(vaddr: int) -> int:
            for seg_vaddr, seg_offset, seg_filesz in loads:
                if seg_vaddr <= vaddr < seg_vaddr + seg_filesz:
                    return seg_offset + (vaddr - seg_vaddr)
            raise fail(f"{path}: vaddr {vaddr:#x} outside PT_LOAD")

        dyn_off, dyn_filesz = dynamic
        tags = {}
        for at in range(dyn_off, dyn_off + dyn_filesz, 16):
            d_tag, d_val = struct.unpack_from("<qQ", data, at)
            if d_tag == DT_NULL:
                break
            tags.setdefault(d_tag, (at, d_val))
        if mode == "flags1":
            if DT_FLAGS_1 not in tags:
                raise fail(f"{path}: no DT_FLAGS_1 (стенд обязан быть -z now)")
            at, val = tags[DT_FLAGS_1]
            struct.pack_into("<Q", data, at + 8, val | 0x8)  # DF_1_NODELETE
        elif mode == "symbolic":
            if DT_FLAGS not in tags:
                raise fail(f"{path}: no DT_FLAGS (стенд обязан быть -z now)")
            at, val = tags[DT_FLAGS]
            struct.pack_into("<Q", data, at + 8, val | 0x2)  # DF_SYMBOLIC
        elif mode in TAG_MODES:
            if DT_SONAME not in tags:
                raise fail(f"{path}: no DT_SONAME to replace")
            at, _val = tags[DT_SONAME]
            struct.pack_into("<q", data, at, TAG_MODES[mode])
        elif mode == "hidden":
            for need in (DT_SYMTAB, DT_STRTAB, DT_STRSZ, DT_HASH):
                if need not in tags:
                    raise fail(f"{path}: no tag {need} for hidden mode")
            symtab = file_offset(tags[DT_SYMTAB][1])
            strtab = file_offset(tags[DT_STRTAB][1])
            strsz = tags[DT_STRSZ][1]
            hash_off = file_offset(tags[DT_HASH][1])
            (_nbucket, nchain) = struct.unpack_from("<II", data, hash_off)
            for i in range(nchain):
                at = symtab + i * 24
                (st_name,) = struct.unpack_from("<I", data, at)
                if st_name >= strsz:
                    continue
                end = data.index(b"\0", strtab + st_name)
                if data[strtab + st_name : end] == b"cos_add":
                    data[at + 5] = 2  # st_other = STV_HIDDEN
                    break
            else:
                raise fail(f"{path}: cos_add not in .dynsym")
        f.seek(0)
        f.write(data)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
