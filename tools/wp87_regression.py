"""Проверки штатного make test и привязка журналов к фактическому образу."""
import hashlib
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from wp87_archive import (PROMPT, PROFILES, cpu_model, digest, integer, load, store, verify_guest)
from wp87_trace import admission, clean, need
from wp87_verify import plan

FEATURES = {"default": "", "production": "wp87-exact", "exact": "wp87-witness",
            "periodic": "wp87-witness", "rollback": "wp87-rollback"}
PHASES = ("", "-crash-panic", "-crash-dumpcat", "-crash-exception", "-virtio",
          "-nvme", "-tcp", "-virtio-net")
MINIMUM = {2: 196, 4: 204}
FATAL = re.compile(r"(?m)^\s*(KERNEL PANIC|CPU EXCEPTION|\*\*\* nested kernel panic)")
MAIN = "test-serial.log"
REPORT = "test-report.json"
ATTEST = "wp87-input.json"
SHARED = "WP8.7 verified ELF and eight boot modes"


def source_index(root):
    root = Path(root)
    from os import walk
    rows = {}
    for folder, dirs, names in walk(root):
        if Path(folder) == root:
            dirs[:] = [d for d in dirs if d not in (".git", "build", "target")]
        dirs[:] = [d for d in dirs if d != "__pycache__"]
        for name in sorted(names):
            p = Path(folder) / name
            need(p.is_file() and not p.is_symlink(), f"unexpected source file {p}")
            rows[str(p.relative_to(root))] = digest(p)
    return dict(sorted(rows.items()))


def tree_id(index):
    h = hashlib.sha256()
    for path in sorted(index):
        h.update(path.encode("utf-8") + b"\0" + index[path].encode("ascii") + b"\n")
    return h.hexdigest()


def inspect_image(root, image, witness):
    # mkimage открывает образ на запись. Проверяем только отдельный дубль.
    build = root / "build"
    binary = root / "target/x86_64-unknown-linux-gnu/release/mkimage"
    kernel = digest(build / "kernel.elf")
    need(kernel == digest(build / "root/kernel.elf"), "root/kernel.elf")
    need((build / "root/bin/pmsleep.elf").is_file() == witness, "unexpected pmsleep inclusion")
    hashes = {"kernel_sha256": kernel, "disk_sha256": digest(image)}
    with tempfile.TemporaryDirectory(prefix="img-") as work:
        copy = Path(work) / "check.img"
        shutil.copyfile(image, copy)
        need(digest(copy) == hashes["disk_sha256"], "disk copy")
        subprocess.run(["fsck.fat", "-n", str(copy)], check=True)
        for file in ("kernel.elf", "EFI/BOOT/BOOTX64.EFI", *(["bin/pmsleep.elf"] if witness else [])):
            data = subprocess.check_output([str(binary), "cat", str(copy), "/" + file])
            sha = hashlib.sha256(data).hexdigest()
            need(sha == digest(build / "root" / file), f"packed {file} mismatch")
            if file == "bin/pmsleep.elf":
                hashes["pmsleep_sha256"] = sha
            if file.startswith("EFI/"):
                hashes["efi_sha256"] = sha
        need(digest(copy) == hashes["disk_sha256"], "unexpected FAT mutation")
    return hashes


def before_smoke(args, config):
    """Вызов из штатного smoketest до первой загрузки изменяемого test.img."""
    cfg = load(config)
    root = Path.cwd()
    n, p, artifacts = cfg["smp"], cfg["profile"], cfg["artifacts"]
    need(n in MINIMUM and p in FEATURES and args.smp == n and not args.only
         and not args.volume_inventory and args.mem == "256M", "full stock suite required")
    need(Path(args.image).resolve() == root / "build/test.img"
         and Path(args.keep_log).resolve() == root / "build" / MAIN
         and Path(args.report).resolve() == root / "build" / REPORT, "smoke output location")
    need(shlex.split(args.extra) == ["-enable-kvm", "-cpu", cpu_model(p)], "requested CPU profile")
    fw = shlex.split(args.firmware)
    need(len(fw) == 2 and fw[0] == "-bios" and digest(fw[1]) == artifacts["firmware_sha256"]
         and digest(args.qemu) == artifacts["qemu_sha256"], "firmware or QEMU changed")
    need(tree_id(source_index(root)) == artifacts["source_sha256"], "staged source changed")
    actual = inspect_image(root, root / args.image, p in PROFILES)
    need(all(k == "disk_sha256" or v == artifacts[k] for k, v in actual.items()),
         "different build used in normal regression")
    store(root / "build" / ATTEST, dict(smp=n, profile=p, artifacts=artifacts, test_image=actual))
    return cfg


def phases(directory, n, p):
    reports = {}
    for phase in PHASES:
        path = directory / f"test-serial{phase}.log"
        raw = path.read_bytes()
        text = clean(raw)
        prompt = PROMPT.search(text)
        first = prompt.start() if prompt else -1
        need(first > 0 and text.count(" CPUs online") == 1
             and "LAPIC timer: 100 Hz periodic, vector 0x30" in text[:first]
             and "IPI self-test: OK" in text[:first] and "reschedule IPI: AP ack OK" in text[:first]
             and all(f"AP {i} online (parked)" in text[:first] for i in range(1, n)),
             f"lost startup or CPU in {path.name}")
        fatal = list(FATAL.finditer(text))
        expected = {"-crash-panic": "KERNEL PANIC", "-crash-dumpcat": "CPU EXCEPTION"}.get(phase)
        need(not any(x in text for x in ("wp87: QUARANTINE", "wp87: UNOBSERVED")),
             "guest veto")
        if expected:
            need(len(fatal) == 1 and fatal[0].start() > first and fatal[0][1] == expected,
                 "missing or wrong deliberate crash")
        else:
            need(not fatal, f"unexpected fatal in {path.name}")
        reports[path.name] = admission(text[:first].encode(), n, p)
    return reports


def smoke_steps(n, p):
    yield SHARED
    if p in PROFILES:
        for i, (kind, slot) in enumerate(plan(n), 1):
            yield f"WP8.7 {p} {i} {kind} cpu={slot}"


def after_smoke(cfg, record):
    """Добавляет отдельные PASS только при повторной проверке сырых данных."""
    n, p = cfg["smp"], cfg["profile"]
    phases(Path("build"), n, p)
    record(SHARED, True, "smp")
    if p in PROFILES:
        result = verify_guest(Path(cfg["witness"]), n, p, cfg["artifacts"])
        for name, row in zip(list(smoke_steps(n, p))[1:], result["commands"], strict=True):
            record(name, True, "smp", f"PM {row['counts_lo']}..{row['counts_hi']}")


def full_report(summary, log, n, p):
    need(n in MINIMUM and p in FEATURES, "unexpected full suite")
    rows = summary["steps"]
    total = summary["total"]
    need(summary["ok"] is True and summary["only"] == "" and integer(total)
         and MINIMUM[n] <= len(rows) == total == summary["passed"]
         and all(integer(summary[k]) and summary[k] == 0 for k in ("skipped", "failed", "failures")),
         "incomplete normal regression")
    need(all(row["status"] == "PASS" for row in rows), "non-PASS step")
    names = [row["name"] for row in rows]
    need([s for s in log.splitlines() if s.startswith("RESULT:")] == ["RESULT: OK"]
         and re.findall(r"(?m)^\[PASS\] (.+)$", log) == names
         and not re.search(r"(?m)^\[(?:FAIL|SKIP)\]", log), "log and report disagree")
    extras = list(smoke_steps(n, p))
    need(names[-len(extras):] == extras, "missing WP8.7 evidence")
    stock = names[:-len(extras)]
    need(len(stock) >= MINIMUM[n] and all(x in stock for x in (
        "boot to shell prompt", "demo threads", "sigtest signals", "sigtest v2 delivery",
        "sigtest v2 alarm and EINTR", "sigtest v2 SA_RESTART", "sigtest v2 SA_NODEFER",
        "pipes after migration", "dumpcat after clear", "irq timer remains on bsp")),
        "missing signal, scheduling, IRQ or crash coverage")
    need(all(f"smp ap {slot} {key}" in stock for slot in range(1, n)
             for key in ("online", "tables", "gs self_ptr", "ipi ack")), "missing AP steps")
    return stock


def regression(folder, n, p, artifacts):
    cfg = load(folder / ATTEST)
    need(cfg["smp"] == n and cfg["profile"] == p and cfg["artifacts"] == artifacts,
         "unrelated regression input")
    image = cfg["test_image"]
    for k in ("kernel_sha256", "efi_sha256", *(["pmsleep_sha256"] if p in PROFILES else [])):
        need(image[k] == artifacts[k], f"regression {k}")
    need(re.fullmatch(r"[a-f0-9]{64}", image["disk_sha256"]), "missing pre-boot test.img hash")
    report = load(folder / REPORT)
    names = full_report(report, (folder / "test.log").read_text(), n, p)
    logs = phases(folder, n, p)
    return dict(passed=report["passed"], stock=names, logs=logs)
