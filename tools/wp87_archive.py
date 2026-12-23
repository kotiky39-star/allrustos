"""Independent offline verifier for the WP8.7 console and vCPU observations."""
import hashlib
import json
from pathlib import Path
import re

from wp87_trace import HZ, NS, U32, Invalid, admission, clean, need
from wp87_verify import Session, command, fits, plan

SCHEMA = "qah.wp87.smp-observation.v1"
# Match only the current image's prompt at the start of a cleaned line.
PROMPT = re.compile(r"^qah:/\$(?= |$)", re.M)
MS = 1_000_000
STOP = re.compile(rb"(?m)^wp87end: [^\r\n]+ raw=true\r?\n")
ALERT = re.compile(r"KERNEL PANIC|CPU EXCEPTION|nested kernel panic|QUARANTINE|UNOBSERVED|REFUSED")
PROFILES = ("periodic", "exact", "rollback")
QMP_PROPS = ("apic-id", "invtsc", "tsc-deadline")


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pairs(items):
    d = dict(items)
    need(len(d) == len(items), "duplicate JSON key")
    return d


def load(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=pairs,
                      parse_constant=lambda x: (_ for _ in ()).throw(Invalid(x)))


def store(path, value):
    with Path(path).open("x", encoding="utf-8") as f:
        json.dump(value, f, indent=2, allow_nan=False)
        f.write("\n")


def cpu_model(profile):
    need(profile in (*PROFILES, "production", "default"), "profile")
    return "host,+invtsc," + ("-" if profile == "periodic" else "+") + "tsc-deadline"


def integer(v):
    return type(v) is int and 0 <= v < (1 << 64) - 1


def topology(history, n, profile):
    """Derive APIC -> host TID from raw QMP replies, never from CPU index."""
    records = iter(history)

    def answer(name, **args):
        row = next(records, None)
        need(isinstance(row, dict) and row["execute"] == name and row["arguments"] == args
             and set(row) == {"execute", "arguments", "return"}, "QMP order or response")
        return row["return"]

    kvm = answer("query-kvm")
    need(kvm["enabled"] is True and kvm["present"] is True, "KVM not enabled")
    state = answer("query-status")
    need(state["running"] is True and state["status"] == "running", "guest not running")
    cpus = answer("query-cpus-fast")
    need(len(cpus) == n, "QMP CPU count")
    ids, paths, indexes = {}, set(), set()
    for cpu in cpus:
        path, tid, index = cpu["qom-path"], cpu["thread-id"], cpu["cpu-index"]
        need(isinstance(path, str) and path.startswith("/machine/") and path not in paths
             and integer(index) and index < n and index not in indexes and integer(tid)
             and 0 < tid <= U32 and tid not in ids.values(), "duplicate vCPU/host thread")
        paths.add(path)
        indexes.add(index)
        apic, invtsc, deadline = (answer("qom-get", path=path, property=p) for p in QMP_PROPS)
        need(integer(apic) and apic < U32 and apic not in ids and invtsc is True
             and deadline is (profile != "periodic"), "QMP CPU feature mismatch")
        ids[apic] = tid
    need(next(records, None) is None and len(history) == 3 + n * 3, "extra QMP replies")
    return ids


def thread_proof(row, report, tid, exact, raw):
    obs = row["cpu"]
    samples = obs["samples"]
    pre, post = obs["pre"], obs["post"]
    window = report["id"]
    marker = b"wp87window: id=%d " % window
    left, right = [re.search(rb"(?m)^" + marker + tag + rb"\r?\n", raw)
                   for tag in (b"start", b"stop")]
    need(left and right and left.end() <= right.start(), "idle markers")
    polls = row["polls"]
    seen = min(t1 for t0, t1, size in polls if size >= left.end())
    live = max(t0 for t0, t1, size in polls if size <= right.start())
    earliest = max(t0 for t0, t1, size in polls if size <= left.start())
    latest = min(t1 for t0, t1, size in polls if size >= right.end())
    fits(report["counts_hi"], latest - earliest)
    need(earliest <= seen < live <= latest and live - seen >= 440 * MS
         and (live - seen - 10 * MS) * HZ <= report["counts_hi"] * NS,
         "host/PM idle window disagreement")
    need(18 <= len(samples) <= 100 and samples[-1]["a"] - samples[0]["b"] >= 240 * MS,
         "insufficient physical idle coverage")
    need(0 < pre["a"] <= pre["b"] <= row["start"] <= seen < live <= row["end"]
         <= post["a"] <= post["b"] < row["end"] + 100 * MS, "vCPU pre/post placement")
    need(row["start"] - pre["a"] <= 100 * MS, "stale vCPU observation")
    last_time, run = 0, 0
    for s in [pre, *samples, post]:
        need(set(s) == {"a", "b", "birth", "tid", "state", "runtime"} and
             all(integer(s[k]) for k in ("a", "b", "birth", "tid", "runtime")),
             "vCPU sample format")
        need(s["tid"] == tid and 0 < pre["birth"] == s["birth"] and s["state"] in ("R", "S")
             and last_time <= s["a"] <= s["b"] < s["a"] + 10 * MS
             and run <= s["runtime"], "host task identity, order or accounting")
        last_time, run = s["b"], s["runtime"]
    need(seen + 35 * MS <= samples[0]["a"] <= seen + 90 * MS
         and samples[-1]["b"] < live - 10 * MS, "host sample outside guest idle interior")
    changes = 0
    for a, b in zip(samples, samples[1:]):
        need(b["a"] - a["b"] <= 35 * MS, "missing scheduler sample")
        changes += int(a["runtime"] < b["runtime"])
    need(pre["runtime"] < samples[0]["runtime"] and samples[-1]["runtime"] < post["runtime"],
         "inactive or unobservable vCPU before/after idle")
    if exact:
        need(all(s["state"] == "S" for s in samples) and changes == 0,
             "vCPU running or charged CPU time in disarmed idle")
    else:
        need(changes >= 12, "missing positive host periodic control")
    return dict(tid=tid, count=len(samples), span_ns=samples[-1]["a"] - samples[0]["b"],
                runtime_ns=samples[-1]["runtime"] - samples[0]["runtime"], advances=changes)


def validate_polls(row, raw):
    need(1 <= len(row["polls"]) <= 240, "poll count")
    t, pos = row["enter"], 0
    for a, b, size in row["polls"]:
        need(integer(a) and integer(b) and integer(size)
             and t <= a <= b <= t + 60 * MS and pos <= size <= len(raw), "serial poll order")
        t, pos = b, size
    markers = list(STOP.finditer(raw))
    need(len(markers) == 1 and t == row["end"] and pos == len(raw)
         and all(p[2] < markers[0].end() for p in row["polls"][:-1]),
         "terminal poll not tied to complete fresh marker")


def session(raw, meta, n, profile):
    need(meta["schema"] == SCHEMA and profile in PROFILES and meta["n"] == n
         and meta["profile"] == profile and integer(meta["ticket"]) and meta["returncode"] == 0,
         "wrong session or abnormal QEMU exit")
    need(hashlib.sha256(raw).hexdigest() == meta["serial_sha256"], "serial hash mismatch")
    argv = meta["argv"]
    need(argv[-5:-2] == ["-enable-kvm", "-cpu", cpu_model(profile)] and argv[-2] == "-qmp"
         and argv[-1].startswith("unix:") and "-icount" not in argv and "-netdev" not in argv
         and argv[argv.index("-nic") + 1] == "none" and argv[argv.index("-smp") + 1] == str(n),
         "unexpected QEMU options")
    ids = topology(meta["before"], n, profile)
    need(ids == topology(meta["after"], n, profile), "CPU assignment changed")
    rows = meta["commands"]
    need(len(rows) == len(list(plan(n))), "incomplete session")
    text = clean(raw)
    need(not ALERT.search(text) and len(PROMPT.findall(text)) == len(rows) + 1
         and text.count("SMP: ") >= 1 and text.count(" CPUs online") == 1, "fatal or extra boot")
    boot_raw = raw[:rows[0]["lo"]]
    need("LAPIC timer: 100 Hz periodic, vector 0x30" in clean(boot_raw), "missing periodic baseline")
    boot = admission(boot_raw, n, profile)
    s = Session(boot, meta["ticket"], ids)
    prev, last_time = 0, 0
    for row, (kind, slot) in zip(rows, plan(n)):
        lo, hi = row["lo"], row["hi"]
        need(all(integer(row[k]) for k in ("lo", "hi", "start", "enter", "end"))
             and 0 <= prev <= lo < hi <= len(raw) and last_time < row["start"], "command order")
        if prev:
            between(raw[prev:lo])
        part = raw[lo:hi]
        cmd = command(kind, slot, meta["ticket"])
        need(row["command"] == cmd and clean(part).lstrip().startswith(cmd + "\n")
             and len(re.findall(r"^qah:/\$ " + re.escape(cmd) + "\n", text, re.M)) == sum(1 for x in rows if x["command"] == cmd),
             "shell command echo")
        validate_polls(row, part)
        result = s.accept(part, row["start"], row["enter"], row["end"])
        last_time = row["end"]
        if kind == "idle":
            proof = thread_proof(row, result, ids[result["apic"]], profile == "exact", part)
            result["host"] = proof
            last_time = row["cpu"]["post"]["b"]
        else:
            need("cpu" not in row, "unexpected sleep probes")
        prev = hi
    between(raw[prev:])
    return dict(n=n, profile=profile, boot=boot, commands=s.finish())


def between(raw):
    need("wp87" not in clean(raw).lower(), "out-of-window evidence")


def verify_guest(folder, n, profile, expected):
    folder = Path(folder)
    meta = load(folder / "observation.json")
    need(meta["artifacts"] == expected, "mismatched source, image, ELF, QEMU or firmware")
    need(meta["stderr_sha256"] == digest(folder / "qemu.stderr"), "stderr changed")
    return session((folder / "serial.log").read_bytes(), meta, n, profile)
