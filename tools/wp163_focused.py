#!/usr/bin/env python3
"""WP16.3 PARTIAL focused guest check: GPT/A-B observation + stage-ab writer.

There is no WP16.2 signed package yet, so component hashes reach stage-ab
from the command line (the manifest integration point), and the writer
binds to a GPT image file, not the real boot disk. This tool proves what
exists, on disposable image copies (never a backing block device):

  VOLUME_INVENTORY=1 KERNEL_FEATURES="wp163-boot-origin wp163-root-observation wp163-gpt-metadata" make image
  make unit   # builds build/gpt-geometry-test
  python3 tools/wp163_focused.py --image build/disk.img \
      --firmware "-bios /usr/share/ovmf/OVMF.fd" --smp 2
  # KVM on the owner's machine: add --extra "-enable-kvm -cpu host"

Boots:
  1. root/AHCI whole-disk FAT copy: boot-source line (active-slot=unknown),
     QAHROOT/1 in /proc/volumes, no QAHGPTMETA (mount succeeded), guest
     slot-preview accept/refuse cases, stage-ab arm trial B on the
     disposable /stageimg/disk.img, write+sync, clean shutdown, reboot of
     the same copy: boot-control generation 2 still selects trial B, a
     wrong-digest restage disarms it back to A, user file intact.
  2. GPT/NVMe: the same FAT filesystem as ESP partition 1 plus SYSTEM-A,
     SYSTEM-B and DATA entries. EFI boots the ESP; the kernel cannot mount
     the whole disk as FAT, so QAHGPTMETA/1 observed + boot-source
     efi-kernel-gpt-read partition=1, shell still reached, no panic.
  3. Boundary corruption of disposable GPT copies (overlapping A/B entries
     with resealed CRCs, hybrid protective MBR): QAHGPTMETA refused with
     the exact reason, the ESP still boots (active system intact), shell
     reached. Alternate-table corruption is repaired by OVMF before the
     kernel runs (observed in TCG), so gpt-copy-mismatch is covered by the
     host tests and guest slot-preview instead. Interrupting the writer
     itself at every commit boundary is modeled by the host fault-
     injection matrix (tools/stage_ab_test.rs, in make unit); a guest
     power cut mid-write on a real GPT disk remains unproven until the
     kernel/stub select slots from boot control (WP16.4).
  4. Host: generated 135168-block single-ESP GPT image fed to
     build/gpt-geometry-test via QAH_GPT_FROM_MOUNT_BOUNDARY (the case
     `make unit` skips without that env var).
"""
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shell_prompt import ROOT_PROMPT_EXPECT
from smoketest import Machine

SECTOR = 512
ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
SYSTEM_A = "a2d48e30-ca98-4114-98f0-13206087c3ef"
SYSTEM_B = "bfd17249-c405-45ac-913f-35ab58dbf210"
USER_DATA = "c1697495-cb5b-4d7d-9894-ddb5517c2504"
DISK_GUID = uuid.UUID("cc4f53ae-4608-4647-a422-668a084c8fb0").bytes_le


def entry(typ, sequence, first, last, name):
    ident = uuid.UUID(int=(1 << 127) | (4 << 76) | (2 << 62) | sequence)
    return struct.pack("<16s16sQQQ72s", uuid.UUID(typ).bytes_le,
                       ident.bytes_le, first, last, 0,
                       name.encode("utf-16le"))


def gpt_image(total_sectors, entries):
    """entries: list of (index, record). Returns bytearray(total*512)."""
    table = bytearray(128 * 128)
    for index, record in entries:
        table[index * 128:(index + 1) * 128] = record
    img = bytearray(total_sectors * SECTOR)
    mbr = bytearray(SECTOR)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\x00\x02\x00", 0xEE,
                     b"\xff" * 3, 1, total_sectors - 1)
    mbr[-2:] = b"\x55\xaa"
    img[0:SECTOR] = mbr

    def header(at, other, array_at):
        sector = bytearray(struct.pack(
            "<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, at, other,
            34, total_sectors - 34, DISK_GUID, array_at, 128, 128,
            zlib.crc32(table)))
        struct.pack_into("<I", sector, 16, zlib.crc32(sector))
        return sector.ljust(SECTOR, b"\0")

    img[SECTOR:2 * SECTOR] = header(1, total_sectors - 1, 2)
    img[2 * SECTOR:34 * SECTOR] = table
    backup = total_sectors - 33
    img[backup * SECTOR:(backup + 32) * SECTOR] = table
    img[(total_sectors - 1) * SECTOR:] = header(
        total_sectors - 1, 1, backup)
    return img


def build_gpt_esp(fat_path, out_path):
    fat = open(fat_path, "rb").read()
    assert len(fat) % SECTOR == 0, "source FAT image not sector aligned"
    esp_first, esp_sectors = 2048, len(fat) // SECTOR
    esp_last = esp_first + esp_sectors - 1
    a_first, slot_sectors = esp_last + 1, 4096
    b_first = a_first + slot_sectors
    data_first = b_first + slot_sectors
    total = data_first + slot_sectors + 34
    img = gpt_image(total, [
        (0, entry(ESP, 1, esp_first, esp_last, "QAH-ESP")),
        (1, entry(SYSTEM_A, 2, a_first, a_first + slot_sectors - 1,
                  "QAH-SYSTEM-A")),
        (2, entry(SYSTEM_B, 3, b_first, b_first + slot_sectors - 1,
                  "QAH-SYSTEM-B")),
        (3, entry(USER_DATA, 4, data_first, data_first + slot_sectors - 1,
                  "QAH-DATA")),
    ])
    img[esp_first * SECTOR:(esp_last + 1) * SECTOR] = fat
    # Opaque slot/data bytes: observation must not need to read them.
    img[a_first * SECTOR:a_first * SECTOR + 12] = b"active bytes"
    img[data_first * SECTOR:data_first * SECTOR + 15] = b"user data bytes"
    with open(out_path, "wb") as f:
        f.write(img)
    return total, esp_first, esp_last


def build_host_esp(out_path):
    total = 135168
    img = gpt_image(total, [
        (0, entry(ESP, 1, 2048, total - 34, "fixture ESP")),
    ])
    with open(out_path, "wb") as f:
        f.write(img)


def boot(args, image, disk, work):
    q = SimpleNamespace(qemu=args.qemu, firmware=args.firmware, mem="256M",
                        smp=args.smp, image=image, extra=args.extra)
    return Machine(q, work, disk=disk, netdev=None)


def expect(machine, pattern, label, timeout=90):
    ok = machine.wait_for(pattern, timeout)
    print(f"{'PASS' if ok else 'FAIL'} {label}: {pattern}")
    assert ok, f"{label}: not seen: {pattern}\n--- serial tail ---\n" + \
        "\n".join(machine.text().splitlines()[-40:])
    return ok


def command(machine, cmd, pattern, label, timeout=30):
    machine.mark()
    machine.type(cmd + "\n")
    return expect(machine, pattern, label, timeout)


def shutdown(machine, label):
    machine.mark()
    machine.type("shutdown\n")
    expect(machine, "Powering off...", label + " shutdown announced", 30)
    try:
        machine.proc.wait(timeout=30)
    except Exception:
        machine.stop()
        raise AssertionError(label + ": QEMU did not exit after shutdown")


def no_panic(machine, label):
    text = machine.text()
    bad = [w for w in ("KERNEL PANIC", "CPU EXCEPTION") if w in text]
    print(f"{'PASS' if not bad else 'FAIL'} {label}: no panic/exception")
    assert not bad, f"{label}: {bad} in serial log"


def root_boot(args, work):
    image = os.path.join(work, "root.img")
    shutil.copyfile(args.image, image)
    # Guest slot-preview fixtures live in tools/fixtures (make test puts them
    # into its test image); inject them into this disposable copy only.
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    mkimage = args.mkimage
    if not mkimage:
        import glob
        found = sorted(glob.glob(os.path.join(
            repo, "target", "*", "release", "mkimage")))
        assert found, "no mkimage binary: run make tools first"
        mkimage = found[0]
    run = subprocess.run([mkimage, "put", image,
                          os.path.join(repo, "tools", "fixtures")],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    for round_no in (1, 2):
        m = boot(args, image, "ahci", work)
        try:
            expect(m, ROOT_PROMPT_EXPECT, f"root{round_no} shell")
            expect(m, "re:boot-source: .*active-slot=unknown",
                   f"root{round_no} boot-source observation", 5)
            assert "QAHGPTMETA" not in m.text(), \
                "GPT metadata observed despite successful FAT mount"
            print(f"PASS root{round_no}: no QAHGPTMETA on FAT mount")
            command(m, "cat /proc/volumes",
                    r"re:^QAHROOT/1 transport=ahci address=[0-9a-f]+ unit=\d+ "
                    r".*data=not-mounted efi=unbound$",
                    f"root{round_no} QAHROOT")
            command(m, "slot-preview /slotimg/layout.img A 42 30720",
                    "slot-preview: raw-fit surplus=0; not filesystem free "
                    "space; read-only; no install",
                    f"root{round_no} slot-preview exact B")
            command(m, "slot-preview /slotimg/copybad.img A 42 1",
                    "slot-preview: refused gpt-copy-mismatch; read-only; "
                    "no install", f"root{round_no} slot-preview copybad")
            command(m, "slot-preview /slotimg/overlap.img A 42 1",
                    "slot-preview: refused partition-overlap; read-only; "
                    "no install", f"root{round_no} slot-preview overlap")
            command(m, "slot-preview /slotimg/missing.img A 42 1",
                    "slot-preview: refused slot-roles; read-only; no install",
                    f"root{round_no} slot-preview missing data")
            payload_sha = ("1c64f512d33dc329d5630f2166ea02cec7f25db05837b"
                           "87f662a31be13aa99a5")
            if round_no == 1:
                command(m, "stage-ab --check /stageimg/disk.img",
                        "stage-ab: boot-control generation=1 active=A "
                        "active-sequence=41 trial=none trial-sequence=0 "
                        "selected=A", "root1 stage-ab initial")
                command(m, f"stage-ab /stageimg/disk.img A 42 "
                        f"/stageimg/payload.bin {payload_sha}",
                        "stage: active slot intact", "root1 stage-ab arm B")
                command(m, "stage-ab --check /stageimg/disk.img",
                        "stage-ab: boot-control generation=2 active=A "
                        "active-sequence=41 trial=B trial-sequence=42 "
                        "selected=B", "root1 stage-ab trial armed")
                command(m, "write /wp163.txt wp163-user-bytes",
                        ROOT_PROMPT_EXPECT, "root1 write user file")
                command(m, "sync", "sync: done (device flush)", "root1 sync")
            else:
                command(m, "stage-ab --check /stageimg/disk.img",
                        "stage-ab: boot-control generation=2 active=A "
                        "active-sequence=41 trial=B trial-sequence=42 "
                        "selected=B",
                        "root2 stage-ab trial survives reboot")
                command(m, "stage-ab /stageimg/disk.img A 43 "
                        "/stageimg/payload.bin " + "11" * 32,
                        "stage-ab: refused source-digest component=1; "
                        "no trial committed", "root2 stage-ab wrong digest")
                command(m, "stage-ab --check /stageimg/disk.img",
                        "stage-ab: boot-control generation=3 active=A "
                        "active-sequence=41 trial=none trial-sequence=0 "
                        "selected=A",
                        "root2 stage-ab unfinished B not selected")
                command(m, "cat /wp163.txt", "re:^wp163-user-bytes$",
                        "root2 user file intact after reboot")
            no_panic(m, f"root{round_no}")
            shutdown(m, f"root{round_no}")
        finally:
            m.stop()
            shutil.copyfile(m.log_path,
                            os.path.join(work, f"root{round_no}.log"))


def gpt_boot(args, work, name, mutate, meta_pattern):
    image = os.path.join(work, name + ".img")
    total, esp_first, esp_last = build_gpt_esp(args.image, image)
    if mutate:
        with open(image, "r+b") as f:
            mutate(f, total)
    def outside_esp(path):
        data = open(path, "rb").read()
        # OVMF itself writes MTC/boot-attempt variables into the ESP FAT;
        # the kernel observation must not touch GPT metadata or A/B/DATA.
        return hashlib.sha256(
            data[:esp_first * SECTOR] + data[(esp_last + 1) * SECTOR:]
        ).hexdigest(), data

    before, _ = outside_esp(image)
    m = boot(args, image, "nvme", work)
    try:
        expect(m, ROOT_PROMPT_EXPECT, name + " shell")
        expect(m, rf"re:boot-source: efi-kernel-gpt-read partition=1 "
                  rf"lba={esp_first}\.\.{esp_last} .*active-slot=unknown",
               name + " boot-source ESP partition", 5)
        expect(m, meta_pattern, name + " QAHGPTMETA", 5)
        expect(m, "File system unavailable", name + " root not mounted", 5)
        no_panic(m, name)
        # No root volume is mounted, so the kernel refuses clean shutdown;
        # the harness then stops the VM. The hash check below proves the
        # observation path wrote nothing to the disposable image.
        command(m, "shutdown",
                "shutdown cancelled: no root filesystem is mounted",
                name + " shutdown refused without root")
    finally:
        m.stop()
        shutil.copyfile(m.log_path, os.path.join(work, name + ".log"))
    after, data = outside_esp(image)
    print(f"{'PASS' if before == after else 'FAIL'} {name}: "
          f"GPT metadata + A/B/DATA unchanged sha256={after[:16]} "
          f"(ESP FAT may carry OVMF variable writes)")
    assert before == after, name + ": observation modified GPT/A/B/DATA"
    assert b"active bytes" in data and b"user data bytes" in data
    print(f"PASS {name}: opaque A/DATA bytes intact")
    return total


def host_esp(args, work):
    image = os.path.join(work, "host-esp.img")
    build_host_esp(image)
    env = dict(os.environ, QAH_GPT_FROM_MOUNT_BOUNDARY=image)
    run = subprocess.run([args.gpt_geometry_test], env=env,
                         capture_output=True, text=True)
    print(run.stdout.strip())
    assert run.returncode == 0, run.stdout + run.stderr
    assert "8 passed" in run.stdout, run.stdout
    print("PASS host-esp: gpt-geometry-test 8 passed with ESP image")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="build/disk.img")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--extra", default="")
    ap.add_argument("--gpt-geometry-test", default="build/gpt-geometry-test")
    ap.add_argument("--mkimage", default="",
                    help="default: target/*/release/mkimage")
    ap.add_argument("--keep-dir", default="build/wp163-focused")
    args = ap.parse_args()
    assert os.path.isfile(args.image), f"no image: {args.image}"
    assert os.path.isfile(args.gpt_geometry_test), \
        f"no {args.gpt_geometry_test}: run make unit first"
    # Disposable images are ~70 MiB each; keep them on the build disk, not
    # in a small tmpfs /tmp. Removed again after the serial logs are copied.
    os.makedirs("build", exist_ok=True)
    work = tempfile.mkdtemp(prefix="wp163-focused-work-", dir="build")
    try:
        root_boot(args, work)
        total = gpt_boot(
            args, work, "gpt-nvme", None,
            r"re:QAHGPTMETA/1 result=observed transport=nvme bar=[0-9a-f]+ "
            r"nsid=1 logical-bytes=512 blocks=\d+ entries=4 "
            r"usable-start=34 usable-end=\d+ root=not-mounted efi=unbound "
            r"active-slot=unknown data=not-mounted")
        print(f"gpt-nvme total sectors={total}")

        def overlap_slots(f, total_sectors):
            # SYSTEM-B (entry 2) starts inside SYSTEM-A; reseal table and
            # header CRCs in both copies so only the overlap is wrong.
            f.seek(2 * SECTOR)
            table = bytearray(f.read(32 * SECTOR))
            a_first = struct.unpack_from("<Q", table, 1 * 128 + 32)[0]
            struct.pack_into("<Q", table, 2 * 128 + 32, a_first + 1)
            for array_at in (2, total_sectors - 33):
                f.seek(array_at * SECTOR)
                f.write(table)
            for header_at in (1, total_sectors - 1):
                f.seek(header_at * SECTOR)
                header = bytearray(f.read(SECTOR))
                struct.pack_into("<I", header, 88, zlib.crc32(table))
                struct.pack_into("<I", header, 16, 0)
                struct.pack_into("<I", header, 16,
                                 zlib.crc32(header[:92]))
                f.seek(header_at * SECTOR)
                f.write(header)

        gpt_boot(args, work, "gpt-nvme-overlap", overlap_slots,
                 r"re:QAHGPTMETA/1 result=refused reason=partition-overlap "
                 r"transport=nvme .*root=not-mounted efi=unbound "
                 r"active-slot=unknown data=not-mounted")

        def hybrid_pmbr(f, _total):
            f.seek(462 + 4)
            f.write(b"\x0c")

        gpt_boot(args, work, "gpt-nvme-hybrid", hybrid_pmbr,
                 r"re:QAHGPTMETA/1 result=refused reason=protective-mbr "
                 r"transport=nvme .*root=not-mounted efi=unbound "
                 r"active-slot=unknown data=not-mounted")
        host_esp(args, work)
    finally:
        os.makedirs(args.keep_dir, exist_ok=True)
        for name in os.listdir(work):
            if name.endswith(".log"):
                shutil.copyfile(os.path.join(work, name),
                                os.path.join(args.keep_dir, name))
        print(f"serial logs: {args.keep_dir}")
        shutil.rmtree(work, ignore_errors=True)
    print("WP163-FOCUSED PASS (observation + stage-ab on image files; "
          "writer interruption modeled host-side, real-disk boot "
          "selection and WP16.2 package NOT proven)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
