#!/usr/bin/env python3
"""WP10.3.2: тесты tools/check_kernel_relocs.py на синтетическом образе."""
import struct
import sys

sys.path.insert(0, "tools")
from check_kernel_relocs import check

B = 0xFFFFFFFF80000000


def image(extra=None):
    """ET_DYN: PT_LOAD [B, B+0x2000) @0x1000, PT_DYNAMIC @B+0x100,
    .rela.dyn @B+0x200 (1 RELATIVE, слот B+0x1000)."""
    data = bytearray(0x3000)
    data[:4] = b"\x7fELF"
    struct.pack_into("<H", data, 16, 3)          # ET_DYN
    struct.pack_into("<Q", data, 32, 64)         # e_phoff
    struct.pack_into("<H", data, 56, 2)          # e_phnum
    struct.pack_into("<IIQQQQQQ", data, 64, 1, 5, 0x1000, B, B, 0x2000, 0x2000, 0x1000)
    struct.pack_into("<IIQQQQQQ", data, 64 + 56, 2, 4, 0x1100, B + 0x100, B + 0x100, 48, 48, 8)
    for i, (tag, val) in enumerate([(7, B + 0x200), (8, 24), (0, 0)]):
        struct.pack_into("<qQ", data, 0x1100 + i * 16, tag, val)
    struct.pack_into("<QQQ", data, 0x1200, B + 0x1000, 8, B + 0x40)
    if extra:
        extra(data)
    return bytes(data)


def main():
    count, hits = check(image())
    assert (count, hits) == (1, []), (count, hits)

    # Абсолютный указатель вне слота обязан находиться.
    def plant(data):
        struct.pack_into("<Q", data, 0x1800, B + 0x1234)
    count, hits = check(image(plant))
    assert hits == [(B + 0x800, B + 0x1234)], hits

    # Таблица kallsyms (абсолютные адреса до WP10.3.3) исключена.
    def ksym(data):
        data[0x1800:0x1808] = b"KSYMTAB2"
        struct.pack_into("<III", data, 0x1808, 1, 56, 0)  # count, names_off, names_len
        struct.pack_into("<Q", data, 0x1820, B + 0x40)
    count, hits = check(image(ksym))
    assert hits == [], hits

    # ET_EXEC и не-RELATIVE отклоняются.
    def exec_type(data):
        struct.pack_into("<H", data, 16, 2)
    for bad in (exec_type, lambda d: struct.pack_into("<Q", d, 0x1208, 6)):
        try:
            check(image(bad))
        except ValueError:
            pass
        else:
            raise AssertionError("bad image accepted")
    print("test_check_kernel_relocs: OK")


if __name__ == "__main__":
    main()
