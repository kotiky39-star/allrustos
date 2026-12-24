#!/usr/bin/env python3
"""WP4.8/WP10.3.3: встраивает таблицу символов в собранное ядро (kallsyms).

Запуск: kallsyms.py <llvm-nm> <kernel.elf>

Берёт функции ядра из `llvm-nm -C -n -S --defined-only`, строит таблицу в
формате `kernel/src/kallsyms.rs` (KSYMTAB3: offset символа от link-base
`KERNEL_BASE`, не абсолютный адрес — таблица slide-aware и не содержит
указателей на образ) и записывает её на место заполнителя
(маркер `COSKSYM_EMPTY___` + размер области) прямо в файл ELF. Перелинковка
не нужна, адреса функций не меняются. Схема build-id прежняя: первые
8 байт SHA-256 ELF с нулевыми FNV и build-id. Только стандартная
библиотека Python.
"""
import hashlib
import re
import struct
import subprocess
import sys

MARKER = b"COSKSYM_EMPTY___"
MAGIC = b"KSYMTAB3"
HEADER = 32
ENTRY = 24
KERNEL_BASE = 0xFFFFFFFF80000000
LLVM_SUFFIX = re.compile(r" \(\.llvm\.\d+\)$")


def fnv1a(data):
    h = 0x811C9DC5
    for b in data:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def symbols(nm, elf):
    out = subprocess.run([nm, "-C", "-n", "-S", "--defined-only", elf],
                         check=True, capture_output=True, text=True).stdout
    seen = set()
    result = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        # Без размера: "адрес тип имя"; с размером (16 hex-цифр): "адрес размер тип имя".
        if len(parts) >= 3 and len(parts[1]) == 1:
            addr, size, kind, name = int(parts[0], 16), 0, parts[1], line.split(None, 2)[2]
        elif len(parts) == 4 and len(parts[2]) == 1:
            addr, size, kind, name = int(parts[0], 16), int(parts[1], 16), parts[2], parts[3]
        else:
            continue
        if kind not in "tTwW" or addr < KERNEL_BASE or addr in seen:
            continue
        if addr - KERNEL_BASE >= 1 << 31:
            sys.exit(f"kallsyms: symbol {name} at {addr:#x} outside kernel window")
        seen.add(addr)
        result.append((addr - KERNEL_BASE, min(size, 0xFFFFFFFF), LLVM_SUFFIX.sub("", name)))
    result.sort()
    return result


def build(syms):
    names = bytearray()
    entries = bytearray()
    for addr, size, name in syms:
        raw = name.encode("utf-8")
        entries += struct.pack("<QIIII", addr, size, len(names), len(raw), 0)
        names += raw
    names_off = HEADER + len(entries)
    body = bytes(entries) + bytes(names)
    header = MAGIC + struct.pack("<III", len(syms), names_off, len(names)) + bytes(12)
    assert len(header) == HEADER
    return header + body


def main():
    nm, elf = sys.argv[1], sys.argv[2]
    data = bytearray(open(elf, "rb").read())
    at = data.find(MARKER)
    if at < 0 or data.find(MARKER, at + 1) >= 0:
        sys.exit(f"kallsyms: marker not found exactly once in {elf}")
    area = struct.unpack_from("<I", data, at + len(MARKER))[0]
    syms = symbols(nm, elf)
    blob = build(syms)
    if len(blob) > area:
        sys.exit(f"kallsyms: table {len(blob)} B does not fit the {area} B area (kernel/src/kallsyms.rs)")
    data[at:at + area] = blob + bytes(area - len(blob))
    build_id = hashlib.sha256(data).digest()[:8]
    data[at + 24:at + HEADER] = build_id
    struct.pack_into("<I", data, at + 20, fnv1a(build_id + blob[HEADER:]))
    print(f"kernel build-id: {build_id.hex()}")
    open(elf, "wb").write(data)
    print(f"kallsyms: {len(syms)} symbols, {len(blob)} of {area} B embedded into {elf} (KSYMTAB3 offsets)")


if __name__ == "__main__":
    main()
