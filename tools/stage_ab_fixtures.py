#!/usr/bin/env python3
"""Write synthetic WP16.3 stage-ab fixtures; never open backing devices.

disk.img: 300-sector GPT image in the slot_layout profile plus a
QAH-BOOTCTRL partition. Slot A holds recognizable active bytes, DATA holds
user bytes, slot B holds stale bytes, and boot-control copy 0 is a valid
generation-1 record (active=A sequence=41, no trial) while copy 1 is zero.
payload.bin: 20000 deterministic bytes; big.bin: 40000 bytes, larger
than slot B, for the insufficient-space refusal. SHA-256 of both is
printed so smoketest expectations cannot drift from the generator.
"""
import hashlib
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
BOOTCTRL = "eab8b62f-534b-5bc7-a49f-94811b83375e"
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
DISK = uuid.UUID("cc4f53ae-4608-4647-a422-668a084c8fb0").bytes_le

# Region map (LBA, inclusive): A 40..95, B 96..155, DATA 156..220,
# BOOTCTRL 221..222, ESP 240..260.
REGIONS = [
    (0, A, 1, 40, 95, "QAH-SYSTEM-A"),
    (7, B, 2, 96, 155, "QAH-SYSTEM-B"),
    (63, DATA, 3, 156, 220, "QAH-DATA"),
    (64, BOOTCTRL, 4, 221, 222, "QAH-BOOTCTRL"),
    (127, ESP, 5, 240, 260, "fixture ESP"),
]


def entry(typ, sequence, first, last, name):
    ident = uuid.UUID(int=(1 << 127) | (4 << 76) | (2 << 62) | sequence)
    return struct.pack("<16s16sQQQ72s", uuid.UUID(typ).bytes_le,
                       ident.bytes_le, first, last, 0,
                       name.encode("utf-16le"))


def header(at, other, array_at, array):
    sector = bytearray(struct.pack(
        "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, at, other,
        34, SECTORS - N_TABLE - 2, DISK, array_at, COUNT, ENTRY,
        zlib.crc32(array)))
    struct.pack_into("<I", sector, 16, zlib.crc32(sector))
    return sector.ljust(SECTOR, b"\0")


def boot_control_gen1():
    """abi::boot_control record: generation 1, active A seq 41, no trial."""
    record = bytearray(SECTOR)
    record[0:8] = b"QAHBC001"
    struct.pack_into("<IIQ", record, 8, 1, 256, 1)
    record[24] = 1  # active A; trial none, zero components
    struct.pack_into("<QQ", record, 32, 41, 0)
    struct.pack_into("<I", record, 252, zlib.crc32(record[:252]))
    return bytes(record)


def fill(img, first, last, pattern):
    for lba in range(first, last + 1):
        sector = (pattern * (SECTOR // len(pattern) + 1))[:SECTOR]
        img[lba * SECTOR:(lba + 1) * SECTOR] = sector


def disk_image():
    table = bytearray(COUNT * ENTRY)
    for index, typ, seq, first, last, name in REGIONS:
        table[index * ENTRY:(index + 1) * ENTRY] = entry(typ, seq, first, last, name)
    img = bytearray(SECTORS * SECTOR)
    mbr = bytearray(SECTOR)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\x00\x02\x00", 0xEE,
                     b"\xff" * 3, 1, SECTORS - 1)
    mbr[-2:] = b"\x55\xaa"
    img[0:SECTOR] = mbr
    img[SECTOR:2 * SECTOR] = header(1, SECTORS - 1, 2, table)
    img[2 * SECTOR:34 * SECTOR] = table
    backup = SECTORS - N_TABLE - 1
    img[backup * SECTOR:(backup + N_TABLE) * SECTOR] = table
    img[(SECTORS - 1) * SECTOR:] = header(SECTORS - 1, 1, backup, table)
    fill(img, 40, 95, b"QAH-ACTIVE-A-SYSTEM-BYTES;")
    fill(img, 96, 155, b"stale-slot-b-bytes;")
    fill(img, 156, 220, b"user data bytes - do not touch;")
    img[221 * SECTOR:222 * SECTOR] = boot_control_gen1()
    # Boot-control copy 1 (LBA 222) stays all zero.
    return bytes(img)


def payload(size=20000):
    out = bytearray()
    counter = 0
    while len(out) < size:
        out += hashlib.sha256(b"qah-stage-ab-payload" + counter.to_bytes(4, "little")).digest()
        counter += 1
    return bytes(out[:size])


if __name__ == "__main__":
    dst = pathlib.Path(sys.argv[1])
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "disk.img").write_bytes(disk_image())
    blob = payload()
    (dst / "payload.bin").write_bytes(blob)
    big = payload(40000)
    (dst / "big.bin").write_bytes(big)
    print(f"stageimg fixtures: disk.img {SECTORS * SECTOR} bytes, "
          f"payload.bin {len(blob)} bytes sha256={hashlib.sha256(blob).hexdigest()}, "
          f"big.bin {len(big)} bytes sha256={hashlib.sha256(big).hexdigest()}")
