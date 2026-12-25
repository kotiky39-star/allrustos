#!/usr/bin/env python3
"""Собирает Legacy BIOS образ QAH (15.5 строка 1).

Раскладка диска: сектор 0 — MBR (boot/mbr.S), с LBA 1 — stage2
(legacy-stub, до раздела), с LBA 2048 — FAT32-раздел с тем же корнем,
что UEFI-образ (kernel.elf, /bin, ...). MBR грузит stage2, stage2 читает
kernel.elf с раздела; ядро монтирует тот же раздел как корень (fat умеет
MBR-разделы). Таблица разделов: один активный раздел типа 0x0C.
"""
import argparse
import struct
import sys

PART_LBA = 2048
SECTOR = 512
STAGE2_MAX_SECTORS = PART_LBA - 1
MAGIC = b"QAHSTG2!"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mbr", required=True, help="бинарь MBR (<=446 байт кода)")
    ap.add_argument("--stage2", required=True, help="бинарь stage2 (legacy-stub)")
    ap.add_argument("--part", required=True, help="образ FAT32-раздела")
    ap.add_argument("--out", required=True, help="итоговый образ диска")
    args = ap.parse_args()

    mbr = open(args.mbr, "rb").read()
    stage2 = open(args.stage2, "rb").read()
    part = open(args.part, "rb").read()
    if len(mbr) > 446:
        print(f"mklegacy: MBR code is {len(mbr)} bytes, limit is 446", file=sys.stderr)
        return 1
    if len(part) % SECTOR:
        print("mklegacy: partition image size is not a multiple of 512", file=sys.stderr)
        return 1
    stage2_sectors = (len(stage2) + SECTOR - 1) // SECTOR
    if stage2_sectors > STAGE2_MAX_SECTORS:
        print(
            f"mklegacy: stage2 is {stage2_sectors} sectors, "
            f"only {STAGE2_MAX_SECTORS} fit before the partition",
            file=sys.stderr,
        )
        return 1
    at = mbr.find(MAGIC)
    if at < 0:
        print("mklegacy: stage2 sector count magic not found in MBR", file=sys.stderr)
        return 1
    mbr = bytearray(mbr)
    struct.pack_into("<H", mbr, at + len(MAGIC), stage2_sectors)

    part_sectors = len(part) // SECTOR
    disk = bytearray((PART_LBA + part_sectors) * SECTOR)
    disk[: len(mbr)] = mbr
    # Таблица разделов: активный FAT32 LBA, CHS-заглушки 0xFEFFFF.
    entry = struct.pack(
        "<B3sB3sII", 0x80, b"\x00\x02\x00", 0x0C, b"\xfe\xff\xff", PART_LBA, part_sectors
    )
    disk[446:462] = entry
    disk[510:512] = b"\x55\xaa"
    disk[SECTOR : SECTOR + len(stage2)] = stage2
    disk[PART_LBA * SECTOR :] = part
    with open(args.out, "wb") as fh:
        fh.write(disk)
    print(
        f"mklegacy: {args.out}: MBR {len(mbr)} B, stage2 {len(stage2)} B "
        f"({stage2_sectors} sectors), FAT32 partition at LBA {PART_LBA} "
        f"({part_sectors} sectors), disk {len(disk) // (1024 * 1024)} MiB"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
