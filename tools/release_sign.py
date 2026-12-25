"""WP16.2 host-side release package signer / fixture generator (TEST ONLY).

Pure-Python Ed25519 signing (RFC 8032) using only hashlib for SHA-256/512:
the build host has no nacl/cryptography module, and this tool must stay
dependency-free. It is NOT constant-time and must never hold a real release
key. The seeds below are published test seeds; the corresponding public keys
are the only keys the synthetic fixtures trust. A real release key is a
decision for the project owner and does not live in this repository.

Package format v2 (all integers little-endian, deterministic):
  container: "QAHREL02" | manifest_len u32 | manifest | signature 64 | payload
  manifest:  "QAHMF002" | key_id u32 | platform u32 | sequence u64
             | version major/minor/patch/reserved u16 x4
             | source_revision 20 | abi_digest 32 | base_digest 32
             | dep_count u8 | component_count u8 (=3)
             | deps (id u32, min_sequence u64) strictly increasing id
             | components (role u8 in 1..=3, size u32, sha256 32)
  signature: Ed25519 over b"QAH-RELEASE-MANIFEST-V2\\0" || manifest
  policy:    "QAHRT002" | platform u32 | installed_sequence u64
             | abi_digest 32 | base_digest 32 | dep_count u8 | key_count u8
             | deps (id u32, available_sequence u64)
             | keys (id u32, status u8: 1=active 2=revoked, public_key 32)
"""
import argparse
import hashlib
from pathlib import Path
import struct

# --- Ed25519 (RFC 8032), pure python, test use only -------------------------
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = pow((_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _P - 2, _P) % _P, (_P + 3) // 8, _P)
if (_BX * _BX - (_BY * _BY - 1) * pow(_D * _BY * _BY + 1, _P - 2, _P)) % _P:
    _BX = _BX * pow(2, (_P - 1) // 4, _P) % _P
if _BX & 1:
    _BX = _P - _BX
_B = (_BX, _BY)


def _add(p, q):
    x1, y1 = p
    x2, y2 = q
    t = _D * x1 * x2 * y1 * y2 % _P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P,
            (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P)


def _mul(s, p):
    q = (0, 1)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _sha512(data):
    return hashlib.sha512(data).digest()


def public_key(seed):
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_mul(a, _B))


def sign(seed, message):
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _encode_point(_mul(a, _B))
    r = int.from_bytes(_sha512(h[32:] + message), "little") % _L
    r_enc = _encode_point(_mul(r, _B))
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


# --- Package / policy construction ------------------------------------------
CONTAINER, MANIFEST, POLICY = b"QAHREL02", b"QAHMF002", b"QAHRT002"
DOMAIN = b"QAH-RELEASE-MANIFEST-V2\0"
# TEST ONLY seeds. Published on purpose; never use for a real release.
TEST_SEED_1 = hashlib.sha256(b"QAH WP16.2 TEST ONLY release key 1 - not a real key").digest()
TEST_SEED_2 = hashlib.sha256(b"QAH WP16.2 TEST ONLY release key 2 - not a real key").digest()
TEST_SEED_WRONG = hashlib.sha256(b"QAH WP16.2 TEST ONLY wrong key - not a real key").digest()
ABI = hashlib.sha256(b"fixture-only, no native ABI binding").digest()
BASE = hashlib.sha256(b"fixture-only, not a released image").digest()
REV = bytes.fromhex("c19d7cb000000000000000000000000000000000")
DEPS = ((7, 4), (19, 9))
PARTS = (
    b"test bytes; not an EFI image\n",
    bytes((i * 13 + 19) % 256 for i in range(310)),
    bytes((i * 71 + (i // 17)) % 256 for i in range(4350)),
)
PAYLOAD = b"".join(PARTS)


def manifest(key_id=1, platform=1, sequence=42, version=(0, 16, 2), revision=REV,
             abi=ABI, base=BASE, depends=DEPS, parts=PARTS):
    return (MANIFEST + struct.pack("<IIQHHHH", key_id, platform, sequence,
                                   version[0], version[1], version[2], 0)
            + revision + abi + base + bytes((len(depends), len(parts)))
            + b"".join(struct.pack("<IQ", k, v) for k, v in depends)
            + b"".join(struct.pack("<BI", role, len(part)) + hashlib.sha256(part).digest()
                       for role, part in enumerate(parts, 1)))


def package(meta, seed=TEST_SEED_1, data=PAYLOAD):
    return CONTAINER + struct.pack("<I", len(meta)) + meta + sign(seed, DOMAIN + meta) + data


def policy(installed=41, platform=1, abi=ABI, base=BASE, depends=((7, 4), (19, 10)),
           keys=((1, 1, TEST_SEED_1),)):
    return (POLICY + struct.pack("<IQ", platform, installed) + abi + base
            + bytes((len(depends), len(keys)))
            + b"".join(struct.pack("<IQ", k, v) for k, v in depends)
            + b"".join(struct.pack("<IB", kid, status) + public_key(seed)
                       for kid, status, seed in keys))


def recipes():
    good = manifest()
    yield "signed-good.qrp", package(good)
    yield "signed-good.rtp", policy()
    # One flipped payload byte: signature still valid, component hash fails.
    yield "signed-flip.qrp", package(good, data=PAYLOAD[:-1] + bytes((PAYLOAD[-1] ^ 1,)))
    # One flipped manifest byte (sequence): signature fails.
    tampered = bytearray(good)
    tampered[16] ^= 1
    yield "signed-tampered.qrp", (CONTAINER + struct.pack("<I", len(good)) + bytes(tampered)
                                  + sign(TEST_SEED_1, DOMAIN + good) + PAYLOAD)
    # Manifest claims key 1 but is signed by an untrusted key.
    yield "signed-wrongkey.qrp", package(good, seed=TEST_SEED_WRONG)
    # Unknown key id 99, self-consistently signed by the wrong key.
    yield "signed-unknownkey.qrp", package(manifest(key_id=99), seed=TEST_SEED_WRONG)
    # Validly signed but not newer than installed (anti-downgrade).
    yield "signed-old.qrp", package(manifest(sequence=41))
    yield "signed-older.qrp", package(manifest(sequence=40))
    # Incomplete and trailing packages.
    yield "signed-short.qrp", package(good)[:-1]
    yield "signed-extra.qrp", package(good) + b"x"
    # Key rotation: package signed by key 2, policy trusts both keys.
    yield "signed-rotated.qrp", package(manifest(key_id=2), seed=TEST_SEED_2)
    yield "signed-rotated.rtp", policy(keys=((1, 1, TEST_SEED_1), (2, 1, TEST_SEED_2)))
    # Revocation: key 1 revoked, key 2 active; good package must be refused.
    yield "signed-revoked.rtp", policy(keys=((1, 2, TEST_SEED_1), (2, 1, TEST_SEED_2)))
    # Incompatible base / ABI / dependency context.
    yield "signed-base.rtp", policy(base=hashlib.sha256(b"other base").digest())
    yield "signed-abi.rtp", policy(abi=hashlib.sha256(b"other ABI").digest())
    yield "signed-deps.rtp", policy(depends=((7, 4), (19, 8)))


def selftest():
    # RFC 8032 section 7.1, TEST 1: independent check of this signer.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert public_key(seed).hex() == \
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert sign(seed, b"").hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    print("release_sign selftest: RFC 8032 TEST 1 reproduced (pure python, TEST ONLY)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--selftest", action="store_true")
    mode.add_argument("--print-test-keys", action="store_true")
    parser.add_argument("fixture_directory", type=Path, nargs="?")
    args = parser.parse_args()
    if args.selftest:
        selftest()
        return
    if args.print_test_keys:
        for name, seed in (("key1", TEST_SEED_1), ("key2", TEST_SEED_2),
                           ("wrong", TEST_SEED_WRONG)):
            print(name, "seed", seed.hex(), "public", public_key(seed).hex())
        return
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
    print(f"WP16.2 signed fixtures: {len(expected)} byte-identical inputs (TEST ONLY keys)")


if __name__ == "__main__":
    main()
