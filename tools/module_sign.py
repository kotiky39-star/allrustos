#!/usr/bin/env python3
"""WP10.4 host-side kernel module signer.

Appends the signature trailer abi::module_sig verifies:
  "QAHKSIG1" | key_id u32 LE | reserved u32 (=0) | sha256(elf) 32
  | Ed25519(DOMAIN || key_id LE || sha256(elf)) 64

Ed25519 signing is the pure-Python RFC 8032 code from release_sign.py
(not constant-time): it must never hold a real module-signing key on a
build host without thought. The --test-key seed is published TEST ONLY
and exists so smokes can prove enforce mode. A production key is
generated offline by the owner (tools/key_provision.py,
docs/key-provisioning.md); only its public half enters the repository,
as the built-in anchor kernel/module-trust-anchor.conf. The owner seed
is supplied offline via --seed-file (64 hex chars) at signing time;
this tool never writes seeds anywhere.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from release_sign import public_key, sign  # noqa: E402

MAGIC = b"QAHKSIG1"
DOMAIN = b"QAH-MODULE-SIG-V1\0"
TRAILER_LEN = 8 + 4 + 4 + 32 + 64
TEST_KEY_ID = 104
# TEST ONLY seed. Published on purpose; never sign a real module with it.
TEST_SEED = hashlib.sha256(b"QAH WP10.4 TEST ONLY module key - not a real key").digest()


def strip_trailer(data: bytes) -> bytes:
    if len(data) > TRAILER_LEN and data[-TRAILER_LEN:-TRAILER_LEN + 8] == MAGIC:
        return data[:-TRAILER_LEN]
    return data


def sign_module(data: bytes, seed: bytes, key_id: int) -> bytes:
    elf = strip_trailer(data)
    digest = hashlib.sha256(elf).digest()
    message = DOMAIN + struct.pack("<I", key_id) + digest
    trailer = MAGIC + struct.pack("<II", key_id, 0) + digest + sign(seed, message)
    assert len(trailer) == TRAILER_LEN
    return elf + trailer


def test_config() -> str:
    return (
        "# WP10.4 module signing policy (generated for the test image).\n"
        "# TEST ONLY key: published seed in tools/module_sign.py; a real\n"
        "# deployment replaces this file with the owner's key and mode.\n"
        "mode warn\n"
        f"key {TEST_KEY_ID} {public_key(TEST_SEED).hex()} test-only\n"
    )


def selftest() -> None:
    signed = sign_module(b"fake elf bytes", TEST_SEED, TEST_KEY_ID)
    assert len(signed) == len(b"fake elf bytes") + TRAILER_LEN
    assert strip_trailer(signed) == b"fake elf bytes"
    # Re-signing replaces the trailer instead of stacking a second one.
    assert sign_module(signed, TEST_SEED, TEST_KEY_ID) == signed
    print("module_sign selftest: trailer round-trip OK (TEST ONLY key)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_sign = sub.add_parser("sign", help="sign IN.ko into OUT.ko")
    p_sign.add_argument("src", type=Path)
    p_sign.add_argument("dst", type=Path)
    key = p_sign.add_mutually_exclusive_group(required=True)
    key.add_argument("--test-key", action="store_true",
                     help="published TEST ONLY key (smokes only)")
    key.add_argument("--seed-file", type=Path,
                     help="file with 64 hex chars of the owner's seed (offline)")
    p_sign.add_argument("--key-id", type=int, default=TEST_KEY_ID)
    p_tamper = sub.add_parser("tamper", help="flip one ELF byte of a signed module")
    p_tamper.add_argument("src", type=Path)
    p_tamper.add_argument("dst", type=Path)
    sub.add_parser("write-test-config").add_argument("dst", type=Path)
    sub.add_parser("print-test-key")
    sub.add_parser("selftest")
    args = parser.parse_args()

    if args.cmd == "selftest":
        selftest()
    elif args.cmd == "print-test-key":
        print(TEST_KEY_ID, "public", public_key(TEST_SEED).hex(), "TEST ONLY")
    elif args.cmd == "write-test-config":
        args.dst.parent.mkdir(parents=True, exist_ok=True)
        args.dst.write_text(test_config())
        print(f"module_sign: wrote TEST ONLY config {args.dst} (mode warn)")
    elif args.cmd == "tamper":
        data = bytearray(args.src.read_bytes())
        assert len(data) > TRAILER_LEN and data[-TRAILER_LEN:-TRAILER_LEN + 8] == MAGIC, \
            "tamper expects a signed module"
        data[-TRAILER_LEN - 1] ^= 1  # last ELF byte, before the trailer
        args.dst.write_bytes(bytes(data))
        print(f"module_sign: tampered copy {args.dst} (one ELF byte flipped)")
    elif args.cmd == "sign":
        if args.test_key:
            seed, key_id = TEST_SEED, TEST_KEY_ID
        else:
            seed = bytes.fromhex(args.seed_file.read_text().strip())
            assert len(seed) == 32, "seed file must hold 64 hex chars"
            key_id = args.key_id
        args.dst.write_bytes(sign_module(args.src.read_bytes(), seed, key_id))
        print(f"module_sign: signed {args.dst} key_id={key_id}"
              + (" TEST ONLY" if args.test_key else ""))


if __name__ == "__main__":
    main()
