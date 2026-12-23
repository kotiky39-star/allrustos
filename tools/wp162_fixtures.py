"""Generate/check independent, synthetic WP16.2 preflight inputs.

No signing, real loader/kernel bits, publisher keys, install target or I/O to
anything except the explicitly chosen fixture directory. hashlib is the
independent reference for the Rust stream verifier.
"""
import argparse
import hashlib
from pathlib import Path
import struct

POLICY, MANIFEST, PREFIX = b"QAHCK001", b"QAHMF001", b"QAHPT001"
ABI = hashlib.sha256(b"fixture-only, no native ABI binding").digest()
BASE = hashlib.sha256(b"fixture-only, not a released image").digest()
REV = bytes.fromhex("4b03f65b4dc5d538cfe535ac6f5adc2edc572f09")
DEPS = ((7, 4), (19, 9))
PARTS = (
    b"test bytes; not an EFI image\n",
    bytes((i * 13 + 19) % 256 for i in range(310)),
    bytes((i * 71 + (i // 17)) % 256 for i in range(4350)),
)
PAYLOAD = b"".join(PARTS)


def digest(bytes_):
    return hashlib.sha256(bytes_).digest()


def manifest(sequence=42, platform=1, revision=REV, abi=ABI, base=BASE, depends=DEPS,
             roles=(1, 2, 3), lengths=None, count=3):
    lengths = lengths or tuple(map(len, PARTS))
    return (MANIFEST + struct.pack("<IQ", platform, sequence) + revision + abi + base
            + bytes((len(depends), count))
            + b"".join(struct.pack("<IQ", key, version) for key, version in depends)
            + b"".join(struct.pack("<BI", role, length) + digest(part)
                       for role, length, part in zip(roles, lengths, PARTS)))


def policy(pin, installed=41, platform=1, abi=ABI, base=BASE, depends=((7, 4), (19, 10))):
    return (POLICY + struct.pack("<IQ", platform, installed) + pin + abi + base + bytes((len(depends),))
            + b"".join(struct.pack("<IQ", key, version) for key, version in depends))


def package(meta, data=PAYLOAD):
    return PREFIX + struct.pack("<I", len(meta)) + meta + data


def recipes():
    good = manifest()
    yield "good.qrf", package(good)
    yield "good.chk", policy(digest(good))
    yield "change.qrf", package(good, PAYLOAD[:-1] + bytes((PAYLOAD[-1] ^ 1,)))
    yield "short.qrf", package(good, PAYLOAD[:-1])
    yield "extra.qrf", package(good, PAYLOAD + b"x")
    yield "wrong.chk", policy(digest(b"independent wrong pin"))
    yield "base.chk", policy(digest(good), base=digest(b"other base"))
    yield "abi.chk", policy(digest(good), abi=digest(b"other ABI"))
    yield "deps.chk", policy(digest(good), depends=((7, 4), (19, 8)))
    yield "badpol.chk", policy(digest(good), depends=((19, 8), (19, 9)))
    for name, metadata in (
        ("old", manifest(sequence=40)),
        ("equal", manifest(sequence=41)),
        ("platform", manifest(platform=2)),
        ("badrole", manifest(roles=(1, 1, 3))),
        ("dupdep", manifest(depends=((7, 4), (7, 6)))),
        ("bigpart", manifest(lengths=(16 << 20, len(PARTS[1]), len(PARTS[2])))),
        ("nohash", manifest(count=2)),
        ("zerorev", manifest(revision=bytes(20))),
    ):
        yield f"{name}.qrf", package(metadata)
        yield f"{name}.chk", policy(digest(metadata))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    parser.add_argument("fixture_directory", type=Path)
    args = parser.parse_args()
    expected = dict(recipes())
    folder = args.fixture_directory
    if args.write:
        folder.mkdir(parents=True, exist_ok=True)
        for name, value in expected.items():
            (folder / name).write_bytes(value)
    else:
        for name, value in expected.items():
            if (folder / name).read_bytes() != value:
                raise SystemExit(f"fixture differs: {name}")
    print(f"WP16.2 synthetic fixtures: {len(expected)} byte-identical inputs")


if __name__ == "__main__":
    main()
