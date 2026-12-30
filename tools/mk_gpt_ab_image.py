#!/usr/bin/env python3
"""Build a GPT A/B boot disk for QAH, or check its BOOTCTRL record.

Layout (all positions read from the GPT by the loader; nothing here is
compiled into the loader or kernel):

    ESP            FAT, \\EFI\\BOOT\\BOOTX64.EFI (+ kernel.elf recovery copy)
    QAH-SYSTEM-A   FAT root tree of slot A (kernel.elf at the root)
    QAH-SYSTEM-B   FAT root tree of slot B
    QAH-DATA       FAT, mounted by the kernel at /data in both slots
    QAH-BOOTCTRL   raw, unified boot-control record in first/last sector

The GPT follows the strict profile abi::gpt_geometry verifies:
protective MBR, mirrored headers and 128x128 entry tables, CRC32s,
role type GUID + name agreement. Unique GUIDs are deterministic
(uuid5 of fixed names) so two builds from the same trees are identical.

`--check IMAGE` prints the BOOTCTRL record in the same field format as
guest `stage-ab --check`, so host and guest readings can be compared
after a run. It only reads the image file; never a backing device.
"""
import argparse
import pathlib
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib

SECTOR = 512
COUNT = 128
ENTRY = 128
N_TABLE = COUNT * ENTRY // SECTOR
ALIGN = 2048  # 1 MiB partition alignment

TYPE_GUIDS = {
    "esp": "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    "a": "a2d48e30-ca98-4114-98f0-13206087c3ef",
    "b": "bfd17249-c405-45ac-913f-35ab58dbf210",
    "data": "c1697495-cb5b-4d7d-9894-ddb5517c2504",
    "bootctrl": "eab8b62f-534b-5bc7-a49f-94811b83375e",
}
NAMES = {
    "esp": "QAH-ESP",
    "a": "QAH-SYSTEM-A",
    "b": "QAH-SYSTEM-B",
    "data": "QAH-DATA",
    "bootctrl": "QAH-BOOTCTRL",
}
NS = uuid.UUID("7c9e6679-7425-40de-944b-e07fc1f90ae7")
DISK_GUID = uuid.uuid5(NS, "qah-ab-disk")


def unique_guid(role):
    return uuid.uuid5(NS, f"qah-ab-{role}")


def entry(role, first, last):
    return struct.pack(
        "<16s16sQQQ72s",
        uuid.UUID(TYPE_GUIDS[role]).bytes_le,
        unique_guid(role).bytes_le,
        first,
        last,
        0,
        NAMES[role].encode("utf-16le"),
    )


def header(at, other, array_at, table, total_sectors):
    sector = bytearray(struct.pack(
        "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, at, other,
        ALIGN, total_sectors - N_TABLE - 2, DISK_GUID.bytes_le, array_at,
        COUNT, ENTRY, zlib.crc32(table)))
    struct.pack_into("<I", sector, 16, zlib.crc32(sector))
    return bytes(sector).ljust(SECTOR, b"\0")


def bootctrl_record(active="A", sequence=41):
    """abi::stage_control v2 record: generation 1, no trial."""
    record = bytearray(SECTOR)
    record[0:8] = b"QAHBC001"
    struct.pack_into("<IIQ", record, 8, 2, 256, 1)
    record[24] = 1 if active == "A" else 2
    struct.pack_into("<QQ", record, 32, sequence, 0)
    struct.pack_into("<I", record, 252, zlib.crc32(record[:252]))
    return bytes(record)


def fat_image(tree, mib, label, mkimage, workdir, name):
    img = pathlib.Path(workdir) / f"{name}.img"
    # FAT32 below 64 MiB leaves a root directory too small for the ESP
    # tree; small partitions are FAT16 (firmware and kernel read both).
    fat = "32" if mib >= 64 else "16"
    subprocess.run(
        ["mkfs.fat", "-F", fat, "-n", label, "-i", "51414831",
         "-C", str(img), str(mib * 1024)],
        check=True, capture_output=True)
    if tree is not None:
        subprocess.run([mkimage, "put", str(img), str(tree)],
                       check=True, capture_output=True)
    return img.read_bytes()


def build(args):
    parts = [
        ("esp", args.esp_tree, args.esp_mib, "QAHESP"),
        ("a", args.root_a, args.slot_mib, "QAHSYSA"),
        ("b", args.root_b, args.slot_mib, "QAHSYSB"),
        ("data", args.data_tree, args.data_mib, "QAHDATA"),
        ("bootctrl", None, 1, None),
    ]
    out_dir = pathlib.Path(args.out).resolve().parent
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="qah-gpt-ab-", dir=out_dir) as workdir:
        blobs = {}
        for role, tree, mib, label in parts:
            if role == "bootctrl":
                blob = bytearray(mib * 1024 * 1024)
                blob[:SECTOR] = bootctrl_record(args.active, args.sequence)
                blobs[role] = bytes(blob)
            else:
                blobs[role] = fat_image(tree, mib, label, args.mkimage,
                                        workdir, role)
    regions = []
    lba = ALIGN
    for role, _tree, mib, _label in parts:
        sectors = mib * 1024 * 1024 // SECTOR
        regions.append((role, lba, lba + sectors - 1))
        lba += sectors
        lba = (lba + ALIGN - 1) // ALIGN * ALIGN
    total = lba + N_TABLE + 1
    table = bytearray(COUNT * ENTRY)
    for i, (role, first, last) in enumerate(regions):
        table[i * ENTRY:(i + 1) * ENTRY] = entry(role, first, last)
    out = pathlib.Path(args.out)
    with open(out, "wb") as f:
        f.truncate(total * SECTOR)
        mbr = bytearray(SECTOR)
        struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\x00\x02\x00", 0xEE,
                         b"\xff" * 3, 1, total - 1)
        mbr[-2:] = b"\x55\xaa"
        f.seek(0)
        f.write(mbr)
        f.seek(SECTOR)
        f.write(header(1, total - 1, 2, table, total))
        f.seek(2 * SECTOR)
        f.write(table)
        backup = total - N_TABLE - 1
        f.seek(backup * SECTOR)
        f.write(table)
        f.seek((total - 1) * SECTOR)
        f.write(header(total - 1, 1, backup, table, total))
        for role, first, _last in regions:
            f.seek(first * SECTOR)
            f.write(blobs[role])
    for role, first, last in regions:
        print(f"gpt-ab: {NAMES[role]} lba {first}..{last}")
    print(f"gpt-ab: {out} {total * SECTOR} bytes active={args.active} "
          f"sequence={args.sequence}")


REASONS = {0: "none", 1: "trial-exhausted", 2: "manual", 3: "health-failed"}


def decode_record(raw):
    if raw[:8] != b"QAHBC001":
        return None
    version, length, generation = struct.unpack_from("<IIQ", raw, 8)
    if version not in (1, 2) or length != 256:
        return None
    if zlib.crc32(raw[:252]) != struct.unpack_from("<I", raw, 252)[0]:
        return None
    slot = {1: "A", 2: "B"}
    active = slot.get(raw[24])
    trial = slot.get(raw[25]) if raw[25] else None
    if active is None or (raw[25] and trial is None):
        return None
    active_seq, trial_seq = struct.unpack_from("<QQ", raw, 32)
    tries = raw[27] if version == 2 else (2 if trial else 0)
    previous = slot.get(raw[29]) if version == 2 and raw[29] else None
    reason = REASONS.get(raw[28], "?") if version == 2 else "none"
    selected = trial if (trial and tries > 0) else active
    return {
        "generation": generation, "active": active,
        "active_sequence": active_seq, "trial": trial,
        "trial_sequence": trial_seq, "selected": selected,
        "tries_left": tries, "previous": previous, "reason": reason,
    }


def check(path):
    data = pathlib.Path(path).read_bytes()
    if data[SECTOR:SECTOR + 8] != b"EFI PART":
        print("stage-ab: no GPT header", file=sys.stderr)
        return 2
    array_at, count, size = struct.unpack_from("<QII", data, SECTOR + 72)
    bootctrl = None
    for i in range(count):
        at = array_at * SECTOR + i * size
        type_guid = data[at:at + 16]
        if type_guid == uuid.UUID(TYPE_GUIDS["bootctrl"]).bytes_le:
            first, last = struct.unpack_from("<QQ", data, at + 32)
            bootctrl = (first, last)
    if bootctrl is None:
        print("stage-ab: no QAH-BOOTCTRL partition", file=sys.stderr)
        return 2
    records = []
    for lba in bootctrl:
        raw = data[lba * SECTOR:(lba + 1) * SECTOR]
        records.append((decode_record(raw), raw))
    valid = [r for r, _ in records if r]
    if not valid:
        if all(not any(raw) for _, raw in records):
            print("stage-ab: boot-control uninitialized; no slot selected by record")
            return 0
        print("stage-ab: boot-control ambiguous/torn; no slot selected by record")
        return 2
    record = max(valid, key=lambda r: r["generation"])
    print(
        "stage-ab: boot-control generation={generation} active={active} "
        "active-sequence={active_sequence} trial={trial} "
        "trial-sequence={trial_sequence} selected={selected} "
        "tries-left={tries_left} previous={previous} reason={reason}".format(
            **{**record,
               "trial": record["trial"] or "none",
               "previous": record["previous"] or "none"}))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", metavar="IMAGE")
    ap.add_argument("--out")
    ap.add_argument("--esp-tree")
    ap.add_argument("--root-a")
    ap.add_argument("--root-b")
    ap.add_argument("--data-tree")
    ap.add_argument("--mkimage", default="mkimage")
    ap.add_argument("--esp-mib", type=int, default=32)
    ap.add_argument("--slot-mib", type=int, default=64)
    ap.add_argument("--data-mib", type=int, default=32)
    ap.add_argument("--active", choices="AB", default="A")
    ap.add_argument("--sequence", type=int, default=41)
    args = ap.parse_args()
    if args.check:
        return check(args.check)
    if not (args.out and args.esp_tree and args.root_a and args.root_b):
        ap.error("--out, --esp-tree, --root-a and --root-b are required")
    build(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
