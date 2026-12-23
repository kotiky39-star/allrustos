#!/usr/bin/env python3
"""WP8.7. По умолчанию только план. Реальный прогон требует --run-after-queue."""
import argparse
import fcntl
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import traceback

from wp87_archive import PROFILES, cpu_model, digest, load, store, verify_guest
from wp87_regression import (ATTEST, FEATURES, PHASES, REPORT, inspect_image, regression,
                             source_index, tree_id)
from wp87_trace import need

ROOT = Path(__file__).resolve().parents[1]
BASE = "79a26c3280edf0d298f0726bb3ec33241e955538"
FORMAT = "qah.wp87.smp-matrix.v1"
COUNTS = (2, 4)
ALL = ("default", "production", "exact", "periodic", "rollback")
BUILDS = ("exact", "rollback", "default", "production")
MARKER = "WP8.7 HOST ONLY: OK"


def tag(p, n):
    return f"{p}-{n}"


def build_key(p):
    return "exact" if p == "periodic" else p


def check_exclusive():
    # Не посылаем сигналов чужим процессам. Даже неизвестный гость блокирует старт.
    for comm in Path("/proc").glob("[0-9]*/comm"):
        try:
            name = comm.read_text().strip()
        except (FileNotFoundError, ProcessLookupError):
            continue
        need(not name.startswith(("qemu-system", "qemu-kvm")) and name != "kvm",
             f"QEMU already present: PID {comm.parent.name}")


def preflight(args):
    check_exclusive()
    need(os.access("/dev/kvm", os.R_OK | os.W_OK), "KVM inaccessible")
    for tool in ("rustc", "cargo", "make", "mkfs.fat", "fsck.fat", "python3"):
        need(shutil.which(tool), f"missing {tool}")
    need(args.qemu.is_file() and os.access(args.qemu, os.X_OK) and args.firmware.is_file(),
         "QEMU or firmware missing")
    for p in (args.qemu, args.firmware, ROOT):
        need(re.fullmatch(r"[a-zA-Z0-9_+./-]+", str(p)), "unsupported make path")
    need(len(str(args.temp / "cos-crash-exception-12345678/monitor.sock").encode()) < 108,
         "Unix socket path too long")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        with socket.create_connection(sock.getsockname(), timeout=2):
            pass
    need(sys.version_info >= (3, 11) and __debug__, "use Python >=3.11 without -O")


def environment(root, scratch):
    # Единственный импорт в отдельный CARGO_HOME — кэш публичных crates.io.
    cache = root / "cargo"
    cache.mkdir()
    for part in ("index", "cache"):
        for package in (Path.home() / ".cargo/registry" / part).glob("index.crates.io-*"):
            shutil.copytree(package, cache / "registry" / part / package.name)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "RUSTUP_HOME", "USER", "LANG")
           if k in os.environ}
    env.update(TMPDIR=str(scratch), CARGO_HOME=str(cache), CARGO_BUILD_JOBS="1",
               CARGO_NET_OFFLINE="true", PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1",
               RUSTUP_TOOLCHAIN="nightly-2026-11-14-x86_64-unknown-linux-gnu")
    return env


def invoke(cwd, argv, logfile, env):
    check_exclusive()
    print(f"[{cwd.name}] {argv!r} -> {logfile}", flush=True)
    with logfile.open("xb") as f:
        proc = subprocess.run(argv, cwd=cwd, env=env, stdout=f, stderr=subprocess.STDOUT)
    store(logfile.with_suffix(".status.json"), dict(argv=argv, returncode=proc.returncode,
                                                   sha256=digest(logfile)))
    need(proc.returncode == 0, f"failed: see {logfile}")


def common_make(args, p):
    return [f"KERNEL_FEATURES={FEATURES[p]}", "VOLUME_INVENTORY=0", "ONLY=", "KVM=1",
            f"QEMU={args.qemu}", f"OVMF={args.firmware}",
            f"QEMU_EXTRA=-enable-kvm -cpu {cpu_model(p)}", "MEM=256M"]


def stage_build(args, out, env, source, p):
    folder = out / "images" / p
    folder.mkdir(parents=True)
    stage = out / "stages" / p
    shutil.copytree(ROOT, stage, ignore=shutil.ignore_patterns(".git", "build", "target", "__pycache__"))
    need(tree_id(source_index(stage)) == source, "copy differs from intended source")
    argv = ["make", "-j1", "build", *common_make(args, p)]
    invoke(stage, argv, folder / "build.log", env)
    need(tree_id(source_index(stage)) == source, "build changed source")
    image = stage / "build/disk.img"
    hashes = inspect_image(stage, image, p in PROFILES)
    hashes.update(qemu_sha256=digest(args.qemu), firmware_sha256=digest(args.firmware),
                  source_sha256=source)
    shutil.copyfile(image, folder / "disk.img")
    shutil.copyfile(stage / "build/kernel.elf", folder / "kernel.elf")
    shutil.copyfile(stage / "build/root/EFI/BOOT/BOOTX64.EFI", folder / "BOOTX64.EFI")
    if p in PROFILES:
        shutil.copyfile(stage / "build/root/bin/pmsleep.elf", folder / "pmsleep.elf")
    store(folder / "artifacts.json", hashes)
    return hashes


def copy_logs(stage, folder):
    for name in (ATTEST, REPORT, *(f"test-serial{s}.log" for s in PHASES)):
        p = stage / "build" / name
        if p.is_file():
            shutil.copyfile(p, folder / name)


def run_full(args, out, env, p, n, artifacts):
    folder = out / "full" / tag(p, n)
    folder.mkdir(parents=True)
    stage = out / "stages" / build_key(p)
    job = folder / "config.json"
    store(job, dict(smp=n, profile=p, artifacts=artifacts, witness=str(out / "guest" / tag(p, n))))
    # make test создаёт test.img заново. Предыдущие журналы оставляем в
    # архиве следующей ячейки, вне хешируемых исходников сборки.
    for name in (ATTEST, REPORT, *(f"test-serial{s}.log" for s in PHASES)):
        old = stage / "build" / name
        if old.exists():
            target = folder / "previous-build-logs"
            target.mkdir(exist_ok=True, parents=True)
            old.rename(target / name)
    try:
        invoke(stage, ["make", "-j1", "test", f"SMP={n}", *common_make(args, p)],
               folder / "test.log", {**env, "QAH_WP87_MATRIX": str(job)})
    finally:
        copy_logs(stage, folder)
    need(tree_id(source_index(stage)) == artifacts["source_sha256"], "tests changed staged source")
    result = regression(folder, n, p, artifacts)
    print(tag(p, n), result["passed"], "PASS", flush=True)


def check_run(log, task, p=None, n=None):
    status = load(log.with_suffix(".status.json"))
    argv = status["argv"]
    need(status["returncode"] == 0 and digest(log) == status["sha256"], f"unchecked {log}")
    if task == "host":
        need(argv[-2:] == ["-B", "tools/wp87_host_checks.py"] and
             log.read_text().splitlines()[-1] == MARKER, "host regression")
        return
    need(argv[:3] == ["make", "-j1", task], "unexpected make invocation")
    if task == "test":
        need(argv[3] == f"SMP={n}", "wrong regression topology")
    suffix = argv[4 if task == "test" else 3:]
    need(len(suffix) == 8 and suffix[0] == f"KERNEL_FEATURES={FEATURES[p]}"
         and suffix[1:4] == ["VOLUME_INVENTORY=0", "ONLY=", "KVM=1"]
         and suffix[4].startswith("QEMU=/") and suffix[5].startswith("OVMF=/")
         and suffix[6:] == [f"QEMU_EXTRA=-enable-kvm -cpu {cpu_model(p)}", "MEM=256M"],
         "unexpected make flags")


def image_proof(out, p, source):
    folder = out / "images" / p
    check_run(folder / "build.log", "build", p)
    a = load(folder / "artifacts.json")
    need(a["source_sha256"] == source and all(re.fullmatch("[0-9a-f]{64}", v) for v in a.values()),
         "wrong source digest")
    for file, key in (("disk.img", "disk"), ("kernel.elf", "kernel"), ("BOOTX64.EFI", "efi"),
                      *([("pmsleep.elf", "pmsleep")] if p in PROFILES else [])):
        need(digest(folder / file) == a[key + "_sha256"], f"archived {file} changed")
    return a


def archived_hashes(out):
    index = {}
    for stem in ("images", "guest", "full"):
        for p in (out / stem).rglob("*"):
            if p.is_file():
                index[str(p.relative_to(out))] = digest(p)
    for name in ("source.json", "host.log", "host.status.json", "machine.json"):
        index[name] = digest(out / name)
    return dict(sorted(index.items()))


def replay(out):
    """Только чтение файлов. Никаких subprocess, доступа к KVM и сокетов."""
    manifest = load(out / "manifest.json")
    need(manifest["schema"] == FORMAT and manifest["base"] == BASE, "wrong matrix")
    need(manifest["files"] == archived_hashes(out), "archive changed or incomplete")
    check_run(out / "host.log", "host")
    index = load(out / "source.json")
    source = tree_id(index)
    need(manifest["source_sha256"] == source and source_index(ROOT) == index,
         "replay from exactly the measured source")
    machine = load(out / "machine.json")
    images = {p: image_proof(out, p, source) for p in BUILDS}
    need(len({x["kernel_sha256"] for x in images.values()}) == len(BUILDS), "unseparated builds")
    for a in images.values():
        for key in ("qemu_sha256", "firmware_sha256"):
            need(a[key] == machine[key], "host binary changed")
    need(images["exact"]["pmsleep_sha256"] == images["rollback"]["pmsleep_sha256"],
         "different sleep fixtures")
    result = dict(source_sha256=source, base=BASE, guest={}, full={})
    tickets = set()
    for n in COUNTS:
        ids = None
        for p in PROFILES:
            cell = tag(p, n)
            folder = out / "guest" / cell
            ticket = load(folder / "observation.json")["ticket"]
            need(ticket not in tickets, "session ticket reused")
            tickets.add(ticket)
            report = verify_guest(folder, n, p, images[build_key(p)])
            identity = {r["slot"]: r["apic"] for r in report["commands"]}
            need(ids is None or ids == identity, "different APIC topology between controls")
            ids = identity
            result["guest"][cell] = report
        baseline = None
        for p in ALL:
            cell = tag(p, n)
            folder = out / "full" / cell
            check_run(folder / "test.log", "test", p, n)
            report = regression(folder, n, p, images[build_key(p)])
            if p == "default":
                baseline = report["stock"]
            need(report.pop("stock") == baseline, "changed stock step list")
            result["full"][cell] = report
    return result


def execute(args, out):
    from wp87_guest import run_guest

    env = environment(out, args.temp)
    index = source_index(ROOT)
    sha = tree_id(index)
    store(out / "source.json", index)
    store(out / "machine.json", dict(qemu=str(args.qemu), firmware=str(args.firmware),
                                     firmware_sha256=digest(args.firmware), qemu_sha256=digest(args.qemu)))
    invoke(ROOT, [sys.executable, "-B", "tools/wp87_host_checks.py"], out / "host.log", env)
    check_run(out / "host.log", "host")
    (out / "guest").mkdir()
    images = {}
    for n in COUNTS:
        for p in PROFILES:
            key = build_key(p)
            if key not in images:
                images[key] = stage_build(args, out, env, sha, key)
            check_exclusive()
            image = out / "images" / key / "disk.img"
            need(digest(args.qemu) == images[key]["qemu_sha256"]
                 and digest(args.firmware) == images[key]["firmware_sha256"], "machine changed")
            print("Observation", tag(p, n), flush=True)
            run_guest(args, out / "guest" / tag(p, n), n, p, image, images[key])
    for p in ALL:
        key = build_key(p)
        if key not in images:
            images[key] = stage_build(args, out, env, sha, key)
        for n in COUNTS:
            run_full(args, out, env, p, n, images[key])
    need(source_index(ROOT) == index, "source changed during run")
    store(out / "manifest.json", dict(schema=FORMAT, base=BASE, source_sha256=sha, files=archived_hashes(out)))
    report = replay(out)
    store(out / "recomputed.json", report)
    return report


def print_results(results):
    for cell, report in results["guest"].items():
        for row in report["commands"]:
            if row["kind"] == "sleep":
                s = row["samples"]
                print(cell, row["slot"], "sleep", len(s), "bounds ns",
                      min(x["lower_ns"] for x in s), max(x["upper_ns"] for x in s))
            else:
                print(cell, row["slot"], "idle", [x["irq"] for x in row["windows"]], row["host"])
    for cell, report in results["full"].items():
        print(cell, report["passed"], "PASS")
    print("WP8.7 full matrix verified, pending human review")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--run-after-queue", action="store_true")
    action.add_argument("--replay", type=Path)
    action.add_argument("--plan", action="store_true")
    parser.add_argument("--firmware", type=Path, default=Path("/usr/share/edk2/x64/OVMF.4m.fd"))
    parser.add_argument("--qemu", type=Path)
    args = parser.parse_args()
    if args.replay:
        print_results(replay(args.replay.resolve()))
        return
    if not args.run_after_queue:
        print("PLAN ONLY; no build or guest")
        print("base", BASE, "source", tree_id(source_index(ROOT)))
        print("observations", [tag(p, n) for n in COUNTS for p in PROFILES])
        print("full make test", [tag(p, n) for p in ALL for n in COUNTS])
        return
    os.umask(0o077)
    qemu = args.qemu or shutil.which("qemu-system-x86_64")
    need(qemu, "QEMU missing")
    args.qemu = Path(qemu).resolve(strict=True)
    args.firmware = args.firmware.resolve(strict=True)
    # Отдельная копия без рабочего индекса. Никакой очистки общей сборки.
    need((ROOT.parent / "BASE").read_text().strip() == BASE and not (ROOT / ".git").exists(),
         "run from the isolated wp87 source bundle")
    args.temp = ROOT.parent / "t"
    with (ROOT.parent / "matrix.lock").open("a") as mutex:
        fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        args.temp.mkdir(exist_ok=True)
        need(args.temp.is_dir() and not args.temp.is_symlink(), "invalid scratch")
        preflight(args)
        out = Path(tempfile.mkdtemp(prefix="accept-", dir=ROOT.parent))
        print("Logs:", out, flush=True)
        try:
            print_results(execute(args, out))
        except BaseException:
            (out / "FAILED.txt").write_text(traceback.format_exc())
            raise


if __name__ == "__main__":
    main()
