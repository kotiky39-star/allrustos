"""One private future guest, called only by wp87_qualify after queue checks."""
import json
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import time
from types import SimpleNamespace

from smoketest import Machine
from wp86_observer import Observer
from wp87_archive import (PROMPT, ALERT, MS, NS, QMP_PROPS, SCHEMA, STOP, cpu_model, digest, store,
                          topology, verify_guest)
from wp87_trace import admission, clean, need
from wp87_verify import Session, command, plan


def clock():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


class Inspector(Observer):
    """No monitor writes between the two topology snapshots."""

    def inspect(self):
        history = []

        def query(name, **args):
            request = {"execute": name, "arguments": args, "id": f"wp87-{len(history)}"}
            self.sock.sendall(json.dumps(request).encode() + b"\n")
            deadline = time.monotonic() + 4
            while True:
                result = self._get(deadline)
                if "event" in result:
                    need(result["event"] not in ("RESET", "STOP", "RESUME", "SHUTDOWN",
                                                "SUSPEND", "GUEST_PANICKED", "WATCHDOG"),
                         f"QMP event {result['event']}")
                    continue
                need(result.get("id") == request["id"] and "return" in result and "error" not in result,
                     f"QMP response {result}")
                history.append({"execute": name, "arguments": args, "return": result["return"]})
                return result["return"]

        query("query-kvm")
        query("query-status")
        for cpu in query("query-cpus-fast"):
            for key in QMP_PROPS:
                query("qom-get", path=cpu["qom-path"], property=key)
        return history


def task(pid, tid):
    root = Path("/proc") / str(pid) / "task" / str(tid)
    a = clock()
    stat = (root / "stat").read_text().rsplit(") ", 1)[1].split()
    usage = (root / "schedstat").read_text().split()
    return dict(a=a, b=clock(), tid=tid, state=stat[0], birth=int(stat[19]), runtime=int(usage[0]))


def observe(m, row, ident, tid=None):
    """Record each serial read length so replay can bracket the markers."""
    path = Path(m.log_path)
    row["lo"] = path.stat().st_size
    row["polls"] = []
    mark = b"wp87window: id=%d " % ident
    seen = None
    if tid is not None:
        row["cpu"] = dict(pre=task(m.proc.pid, tid), samples=[])
    row["start"] = clock()
    for ch in row["command"]:
        key = "spc" if ch == " " else ch
        m.mon.sendall(f"sendkey {key} 20\n".encode("ascii"))
        time.sleep(0.044)
    row["enter"] = clock()
    m.mon.sendall(b"sendkey ret 20\n")
    with path.open("rb") as f:
        f.seek(row["lo"])
        part = b""
        while True:
            t0 = clock()
            part += f.read()
            t1 = clock()
            row["polls"].append([t0, t1, len(part)])
            need(t1 - row["start"] < 2 * NS and m.proc.poll() is None, "command timeout or exit")
            need(not ALERT.search(clean(part)), "guest rejected measurement")
            if STOP.search(part):
                row.update(hi=row["lo"] + len(part), end=t1)
                if tid is not None:
                    row["cpu"]["post"] = task(m.proc.pid, tid)
                return part
            if tid is not None and mark + b"start" in part and mark + b"stop" not in part:
                if seen is None and re.search(rb"(?m)^" + mark + rb"start\r?\n", part):
                    seen = t1
                if seen is not None and 50 * MS <= t1 - seen <= 410 * MS:
                    row["cpu"]["samples"].append(task(m.proc.pid, tid))
            time.sleep(0.010)


def finish(m, folder):
    """Stop only the child owned by this invocation, even after partial init."""
    if not hasattr(m, "proc"):
        return None
    proc = m.proc
    if proc.poll() is None and hasattr(m, "mon"):
        try:
            m.stop()
        except (OSError, subprocess.SubprocessError):
            pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
    if hasattr(m, "mon"):
        m.mon.close()
    with proc.stderr:
        (folder / "qemu.stderr").write_bytes(proc.stderr.read())
    if Path(m.log_path).is_file():
        shutil.copyfile(m.log_path, folder / "serial.log")
    return proc.returncode


def run_guest(args, folder, n, profile, image, artifacts):
    folder.mkdir()
    ticket = secrets.randbelow(90_000_000) + 10_000_000
    meta = dict(schema=SCHEMA, n=n, profile=profile, ticket=ticket,
                commands=[], artifacts=artifacts)
    with tempfile.TemporaryDirectory(prefix="v-", dir=args.temp) as td:
        tmp = Path(td)
        need(len(str(tmp / "monitor.sock").encode()) < 106 and "," not in str(tmp),
             "need short local scratch path for Unix socket")
        disk, qmp = tmp / "disk.img", tmp / "qmp"
        shutil.copyfile(image, disk)
        need(digest(disk) == artifacts["disk_sha256"], "private disk copy mismatch")
        options = SimpleNamespace(
            qemu=str(args.qemu), firmware="-bios " + shlex.quote(str(args.firmware)),
            mem="256M", smp=n, image=str(disk),
            extra=shlex.join(["-enable-kvm", "-cpu", cpu_model(profile),
                              "-qmp", f"unix:{qmp},server=on,wait=off"]))
        m = Machine.__new__(Machine)
        observer = None
        ok = False
        try:
            Machine.__init__(m, options, tmp, netdev=None)
            meta["argv"] = m.proc.args
            need(m.wait_for("re:" + PROMPT.pattern, 90), "no shell prompt")
            boot = admission(Path(m.log_path).read_bytes(), n, profile)
            observer = Inspector(qmp)
            meta["before"] = observer.inspect()
            ids = topology(meta["before"], n, profile)
            s = Session(boot, ticket, ids)
            for i, (kind, slot) in enumerate(plan(n), 1):
                m.mark()
                row = {"command": command(kind, slot, ticket)}
                meta["commands"].append(row)
                tid = ids[s.apic[slot]] if kind == "idle" else None
                raw = observe(m, row, i, tid)
                s.accept(raw, row["start"], row["enter"], row["end"])
                need(m.wait_for("re:" + PROMPT.pattern, 3), "missing post-command prompt")
                m._drain()
            s.finish()
            meta["after"] = observer.inspect()
            need(ids == topology(meta["after"], n, profile), "changed vCPU mapping")
            ok = True
        finally:
            if observer:
                observer.close()
            meta["returncode"] = finish(m, folder)
            for name, key in (("serial.log", "serial_sha256"), ("qemu.stderr", "stderr_sha256")):
                if (folder / name).is_file():
                    meta[key] = digest(folder / name)
            store(folder / ("observation.json" if ok else "partial.json"), meta)
    result = verify_guest(folder, n, profile, artifacts)
    store(folder / "computed.json", result)
    return result
