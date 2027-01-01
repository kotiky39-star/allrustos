#!/usr/bin/env python3
"""Offline provisioning for QAH production signing keys (WP10.4/WP16.2).

This tool is meant to run on the owner's offline machine, never in CI and
never as part of a build. It generates a fresh Ed25519 seed with the OS
CSPRNG, writes the seed (64 hex chars) to a new file with mode 0600
outside this repository, and prints only the public key, its fingerprint
and the public trust-anchor snippet. The seed is never printed.

Safety rails, all fail-closed:
  * the seed file must not exist yet (no overwrite, ever);
  * the seed file must not be inside this repository checkout;
  * the parent directory must already exist (the owner chooses where the
    offline backup lives; the tool invents no location);
  * module and release keys are separate purposes with separate key ids:
    generate one key per purpose, never reuse a seed across purposes.

Public-key derivation reuses the pure-Python RFC 8032 code from
release_sign.py. It is not constant-time; run it offline, and prefer a
standard Ed25519 tool / hardware key for routine signing when available.
The seed file format (64 hex chars) matches module_sign.py --seed-file.
"""
import argparse
import hashlib
import os
import secrets
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from release_sign import public_key  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
PURPOSES = ("module", "release")


def fingerprint(pub: bytes) -> str:
    digest = hashlib.sha256(pub).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def anchor_snippet(purpose: str, key_id: int, pub: bytes) -> str:
    if purpose == "module":
        return (
            "# kernel/module-trust-anchor.conf (public key only):\n"
            "mode enforce\n"
            f"key {key_id} {pub.hex()}\n"
        )
    return (
        "# release policy key entry (public key only; status 1 = active):\n"
        f"key_id={key_id} status=active public_key={pub.hex()}\n"
    )


def write_seed_file(path: Path, seed: bytes) -> None:
    resolved = path.expanduser().resolve()
    if resolved == REPO or REPO in resolved.parents:
        raise SystemExit(f"refusing to write a private seed inside the repository: {resolved}")
    if not resolved.parent.is_dir():
        raise SystemExit(f"seed directory does not exist: {resolved.parent}")
    fd = os.open(resolved, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, (seed.hex() + "\n").encode("ascii"))
        os.fsync(fd)
    finally:
        os.close(fd)
    # O_EXCL + 0600 above; verify rather than trust umask/filesystem.
    mode = stat.S_IMODE(resolved.stat().st_mode)
    if mode != 0o600:
        raise SystemExit(f"seed file mode is {mode:04o}, expected 0600: {resolved}")


def read_seed_file(path: Path) -> bytes:
    seed = bytes.fromhex(path.expanduser().read_text().strip())
    if len(seed) != 32:
        raise SystemExit("seed file must hold 64 hex chars")
    return seed


def cmd_generate(args) -> None:
    if args.key_id <= 0 or args.key_id > 0xFFFFFFFF:
        raise SystemExit("key id must be a nonzero u32")
    seed = secrets.token_bytes(32)
    write_seed_file(args.seed_out, seed)
    pub = public_key(seed)
    print(f"purpose: {args.purpose}")
    print(f"key_id: {args.key_id}")
    print(f"public_key: {pub.hex()}")
    print(f"fingerprint (sha256 of public key, first 16 bytes): {fingerprint(pub)}")
    print("seed written to the file you named (mode 0600); it was not printed.")
    print("Back it up offline now, then verify the backup with:")
    print(f"  python3 tools/key_provision.py public --seed-file <backup> --purpose {args.purpose} --key-id {args.key_id}")
    print()
    print(anchor_snippet(args.purpose, args.key_id, pub), end="")


def cmd_public(args) -> None:
    pub = public_key(read_seed_file(args.seed_file))
    print(f"purpose: {args.purpose}")
    print(f"key_id: {args.key_id}")
    print(f"public_key: {pub.hex()}")
    print(f"fingerprint (sha256 of public key, first 16 bytes): {fingerprint(pub)}")
    print()
    print(anchor_snippet(args.purpose, args.key_id, pub), end="")


def selftest() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        seed_path = Path(tmp) / "module.seed"
        seed = bytes(range(32))
        write_seed_file(seed_path, seed)
        assert stat.S_IMODE(seed_path.stat().st_mode) == 0o600
        assert read_seed_file(seed_path) == seed
        # No overwrite, ever.
        try:
            write_seed_file(seed_path, seed)
        except FileExistsError:
            pass
        else:
            raise AssertionError("seed file was overwritten")
        # Never inside the repository.
        try:
            write_seed_file(REPO / "must-not-exist.seed", seed)
        except SystemExit:
            pass
        else:
            raise AssertionError("seed inside repository was accepted")
        assert not (REPO / "must-not-exist.seed").exists()
        # Public derivation is the RFC 8032 one release_sign selftests.
        assert public_key(seed).hex() != seed.hex()
        snippet = anchor_snippet("module", 7, public_key(seed))
        assert "mode enforce" in snippet and seed.hex() not in snippet
    print("key_provision selftest: seed file 0600, no overwrite, repo refused, public-only output OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_gen = sub.add_parser("generate", help="generate a fresh key offline; seed to a new 0600 file outside the repo")
    p_gen.add_argument("--purpose", choices=PURPOSES, required=True)
    p_gen.add_argument("--key-id", type=int, required=True)
    p_gen.add_argument("--seed-out", type=Path, required=True,
                       help="new file for the private seed (outside the repository)")
    p_pub = sub.add_parser("public", help="derive public key/fingerprint from an existing seed file (seed not printed)")
    p_pub.add_argument("--purpose", choices=PURPOSES, required=True)
    p_pub.add_argument("--key-id", type=int, required=True)
    p_pub.add_argument("--seed-file", type=Path, required=True)
    sub.add_parser("selftest")
    args = parser.parse_args()
    if args.cmd == "generate":
        cmd_generate(args)
    elif args.cmd == "public":
        cmd_public(args)
    else:
        selftest()


if __name__ == "__main__":
    main()
