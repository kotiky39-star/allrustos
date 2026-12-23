#!/usr/bin/env python3
"""Write new synthetic GPT image fixtures; never open backing block devices."""
import pathlib
import struct
import sys
import uuid
import zlib

SECTOR = 512
SECTORS = 300
COUNT = 128
ENTRY = 128
N_TABLE = COUNT * ENTRY // SECTOR
A = "a2d48e30-ca98-4114-98f0-13206087c3ef"
B = "bfd17249-c405-45ac-913f-35ab58dbf210"
DATA = "c1697495-cb5b-4d7d-9894-ddb5517c2504"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
DISK = uuid.UUID("cc4f53ae-4608-4647-a422-668a084c8fb0").bytes_le


def entry(typ, sequence, first, last, name):
    id_ = uuid.UUID(int=(1 << 127) | (4 << 76) | (2 << 62) | sequence)
    return struct.pack('<16s16sQQQ72s', uuid.UUID(typ).bytes_le, id_.bytes_le,
                       first, last, 0, name.encode('utf-16le'))


def header(at, other, array_at, array):
    sector = bytearray(struct.pack(
        '<8sIIIIQQQQ16sQIII', b"EFI PART", 0x10000, 92, 0, 0, at, other,
        34, SECTORS - N_TABLE - 2, DISK, array_at, COUNT, ENTRY, zlib.crc32(array)))
    struct.pack_into('<I', sector, 16, zlib.crc32(sector))
    return sector.ljust(SECTOR, b'\0')


def image(*, overlap=False, omit_data=False, mismatched_copy=False):
    first = entry(A, 1, 40, 95, "QAH-SYSTEM-A")
    second = entry(B, 2, 95 if overlap else 96, 155, "QAH-SYSTEM-B")
    data = entry(DATA, 3, 156, 220, "QAH-DATA")
    esp = entry(ESP, 4, 240, 260, "fixture ESP")
    table = bytearray(COUNT * ENTRY)
    for i, record in ((0, first), (7, second), (63, data), (127, esp)):
        if not (i == 63 and omit_data):
            table[i * ENTRY:(i + 1) * ENTRY] = record
    mbr = bytearray(SECTOR)
    struct.pack_into('<B3sB3sII', mbr, 446, 0, b'\x00\x02\x00', 0xee,
                     b'\xff'*3, 1, SECTORS - 1)
    mbr[-2:] = b'\x55\xaa'
    alternate_table = table.copy()
    if mismatched_copy:
        # Valid primary CRC, dirty alternate array. No partition contents change.
        alternate_table[0] ^= 1
    gap = bytearray((SECTORS - 2 * N_TABLE - 3) * SECTOR)
    # Opaque caller/user data examples: parser must not even read these ranges.
    gap[519:531] = b'active bytes'
    gap[SECTOR*120:SECTOR*120+15] = b'user data bytes'
    return bytes(mbr + header(1, SECTORS - 1, 2, table) + table + gap + alternate_table +
                 header(SECTORS - 1, 1, SECTORS - N_TABLE - 1, table))


if __name__ == '__main__':
    dst = pathlib.Path(sys.argv[1])
    dst.mkdir(parents=True, exist_ok=True)
    for name, blob in (("layout.img", image()), ("overlap.img", image(overlap=True)),
                       ("missing.img", image(omit_data=True)), ("copybad.img", image(mismatched_copy=True))):
        assert len(blob) == SECTORS * SECTOR
        (dst / name).write_bytes(blob)
    print("4 synthetic regular-file GPT images; metadata CRC computed by Python zlib")
