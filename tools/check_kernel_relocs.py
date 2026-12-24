#!/usr/bin/env python3
"""WP10.3.2: проверка полноты релокаций перемещаемого образа ядра.

Запуск: check_kernel_relocs.py <kernel.elf>

Образ обязан быть ET_DYN с PT_DYNAMIC и непустой .rela.dyn только из
R_X86_64_RELATIVE. Главный инвариант: в загружаемых сегментах не должно
остаться абсолютных указателей на образ (0xFFFFFFFF8…) вне слотов
релокаций — такой указатель при slide != 0 указывал бы на старую базу.
Исключения, где link-time адреса законны: сама таблица .rela.dyn
(r_offset/addend) и .dynamic (DT_* читает загрузчик из файла, ядро не
использует). Таблица kallsyms с WP10.3.3 хранит offset от link-base
(KSYMTAB3) и из проверки НЕ исключена: абсолютный указатель в ней —
такой же непокрытый указатель, как везде.

Исполняемый сегмент сканируется иначе, чем данные: сырой поиск
8-байтовых значений в потоке инструкций даёт ложные срабатывания на
границах инструкций (например `movq $-1, -0x80(%rbp)` читается как
указатель 0xffffffff8045c748). В коде абсолютный адрес образа может
жить только как imm64 инструкции movabs (REX.W + B8..BF) — её и ищем;
ссылки на символы при PIC rip-relative, а imm32-константы вида
link-base в сравнениях сканер не отличает от адресов символов и не
проверяет (slide-aware потребители — код 10.3.3, не сканер).
Только стандартная библиотека.
"""
import struct
import sys

ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL = 0
DT_RELA = 7
DT_RELASZ = 8
R_X86_64_RELATIVE = 8


def check(data):
    """(число RELATIVE, список (va, value) непокрытых абсолютных указателей)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file")
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type != ET_DYN:
        raise ValueError(f"kernel image is not ET_DYN (e_type={e_type})")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    loads = []
    dynamic = None
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, _align = \
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * 56)
        if p_type == PT_LOAD:
            loads.append((p_offset, p_vaddr, p_filesz, p_memsz, p_flags))
        elif p_type == PT_DYNAMIC:
            dynamic = (p_offset, p_vaddr, p_filesz)
    if not loads or dynamic is None:
        raise ValueError("kernel image has no PT_LOAD/PT_DYNAMIC")
    vmin = min(v for _o, v, _f, _m, _fl in loads)
    vmax = max(v + m for _o, v, _f, m, _fl in loads)

    def va_to_off(va, length):
        for p_offset, p_vaddr, p_filesz, _m, _fl in loads:
            if p_vaddr <= va and va + length <= p_vaddr + p_filesz:
                return p_offset + (va - p_vaddr)
        return None

    rela = relasz = None
    dyn_off, dyn_va, dyn_sz = dynamic
    for at in range(dyn_off, dyn_off + dyn_sz, 16):
        tag, val = struct.unpack_from("<qQ", data, at)
        if tag == DT_NULL:
            break
        if tag == DT_RELA:
            rela = val
        elif tag == DT_RELASZ:
            relasz = val
    if rela is None or not relasz or relasz % 24:
        raise ValueError("kernel image has no valid DT_RELA/DT_RELASZ")
    rela_off = va_to_off(rela, relasz)
    if rela_off is None:
        raise ValueError(".rela.dyn outside PT_LOAD file bytes")

    slots = set()
    for at in range(rela_off, rela_off + relasz, 24):
        r_offset, r_info, _addend = struct.unpack_from("<QQq", data, at)
        if r_info & 0xFFFFFFFF != R_X86_64_RELATIVE or r_info >> 32:
            raise ValueError(f"non-RELATIVE relocation at {r_offset:#x}")
        slots.add(r_offset)
    if not slots:
        raise ValueError("kernel image has no RELATIVE relocations")

    # Диапазоны VA, где link-time адреса законны.
    excluded = [(rela, rela + relasz), (dyn_va, dyn_va + dyn_sz)]

    hits = []
    for p_offset, p_vaddr, p_filesz, _m, p_flags in loads:
        seg = data[p_offset:p_offset + p_filesz]
        if p_flags & 1:  # PF_X: код — только movabs imm64 (см. заголовок)
            for idx in range(len(seg) - 9):
                if seg[idx] in (0x48, 0x49) and 0xB8 <= seg[idx + 1] <= 0xBF:
                    value = struct.unpack_from("<Q", seg, idx + 2)[0]
                    if vmin <= value < vmax:
                        hits.append((p_vaddr + idx, value))
            continue
        start = 0
        while True:
            idx = seg.find(b"\xff\xff\xff\xff", start)
            if idx < 0:
                break
            start = idx + 1
            if idx < 4 or idx + 4 > len(seg):
                continue
            value = struct.unpack_from("<Q", seg, idx - 4)[0]
            if not vmin <= value < vmax:
                continue
            va = p_vaddr + idx - 4
            if va in slots or any(a <= va < b for a, b in excluded):
                continue
            hits.append((va, value))
    return len(slots), hits


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    try:
        count, hits = check(data)
    except ValueError as e:
        sys.exit(f"check_kernel_relocs: {path}: {e}")
    if hits:
        for va, value in hits[:20]:
            print(f"check_kernel_relocs: absolute pointer {value:#x} at {va:#x} "
                  "is not covered by a RELATIVE relocation", file=sys.stderr)
        sys.exit(f"check_kernel_relocs: {path}: {len(hits)} uncovered absolute pointer(s)")
    print(f"kernel relocations: {count} RELATIVE, "
          "0 absolute pointers outside relocation slots")


if __name__ == "__main__":
    main()
