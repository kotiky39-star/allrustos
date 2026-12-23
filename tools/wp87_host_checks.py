#!/usr/bin/env python3
"""Малые проверки WP8.7. Не запускают QEMU, линковку ядра или make test."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def run(*cmd, env=None):
    subprocess.run(cmd, check=True, cwd=ROOT, env=env)


def user_abi(temp):
    # Проверяем именно инструкции одного блока asm в pmsleep, а не модель
    # расстояний RIP. Отдельный объект без компоновки и запуска программы.
    text = (ROOT / "userland/src/bin/pmsleep.rs").read_text()
    start = text.index("        // SAFETY:")
    stop = text.index("        if result", start)
    constants = (ROOT / "abi/src/sys.rs").read_text() + (ROOT / "abi/src/pm_sleep_plan.rs").read_text()

    def value(key):
        raw = re.search(rf"pub const {key}: u64 = ([0-9a-fA-F_x]+);", constants)
        if not raw:
            raise ValueError(f"cannot find {key}")
        return int(raw[1].replace("_", ""), 0)
    src = temp / "entry.rs"
    obj = temp / "entry.o"
    declarations = "".join(f"const {k}: u64 = {value(k)};\n" for k in ("SYS_GETPID", "SYS_SLEEP", "TAG"))
    src.write_text("#![no_std]\n" + declarations +
                   "#[unsafe(no_mangle)] pub fn edges(ms:u64, i:usize)->(u64,i64){let pid:u64;let result:i64;\n"
                   + text[start:stop] + "(pid,result)}\n")
    run("rustc", "--edition=2024", "-D", "warnings", "--crate-type=lib", "--emit=obj",
        "--target=x86_64-unknown-none", "-Copt-level=2", src, "-o", obj)
    seq = (b"\xcd\x80\xb8" + value("SYS_SLEEP").to_bytes(4, "little") + b"\xcd\x80\x49\x89\xc0\xb8"
           + value("SYS_GETPID").to_bytes(4, "little") + b"\xcd\x80")
    if obj.read_bytes().count(seq) != 1:
        raise ValueError("pmsleep: unexpected system call sequence")
    print("pmsleep: int 0x80, RIP +7, +10", seq.hex(), flush=True)


def main():
    if not __debug__:
        raise ValueError("Python -O отключает проверки")
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("WP87_HOST_SCENARIO", None)
    with tempfile.TemporaryDirectory(prefix="wp87-host-") as work:
        temp = Path(work)
        user_abi(temp)
        for binary, source, flags in (
            ("fadt", "fadt", []), ("policy", "host", []),
            ("boot-exact", "boot", ["wp87-witness"]),
            ("boot-rollback", "boot", ["wp87-witness", "wp87-rollback"]),
        ):
            cfg = [arg for feature in flags for arg in ("--cfg", f'feature="{feature}"')]
            run("rustc", "--edition=2024", "-D", "warnings", "--test", *cfg,
                f"tools/wp87_{source}.rs", "-o", temp / binary, env=env)
            run(temp / binary, "--test-threads=1", "--nocapture", env=env)
        run(sys.executable, "-B", "tools/wp87_native.py", "--mutate", env=env)
        env["WP87_MODEL_BIN"] = str(temp)
        run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tools", "-p",
            "test_wp87*.py", "-v", env=env)
        run(sys.executable, "-B", "tools/check_safety.py", env=env)
    print("WP8.7 HOST ONLY: OK")


if __name__ == "__main__":
    main()
