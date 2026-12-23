"""Exercise the actual console recorder with a fake clock and PS/2 monitor."""
from copy import deepcopy
import hashlib
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_wp87_trace import IDS, TICKET, synthetic
import wp87_guest as guest
from wp87_archive import MS, NS, SCHEMA, QMP_PROPS, cpu_model, session, topology
from wp87_trace import Invalid
from wp87_verify import plan, command


def qmp(n, profile):
    def answer(name, out, **args):
        return {"execute": name, "arguments": args, "return": out}
    cpus = [{"qom-path": f"/machine/unattached/device[{i}]", "cpu-index": i,
             "thread-id": 901 + 17 * i} for i in reversed(range(n))]
    result = [answer("query-kvm", dict(enabled=True, present=True)),
              answer("query-status", dict(status="running", running=True)),
              answer("query-cpus-fast", cpus)]
    for cpu in cpus:
        for key, value in zip(QMP_PROPS, [IDS[cpu["cpu-index"]], True, profile != "periodic"]):
            result.append(answer("qom-get", value, path=cpu["qom-path"], property=key))
    return result


class Console:
    def __init__(self, path, boot, profile):
        self.now = 10 * NS
        self.proc = SimpleNamespace(pid=9010, poll=lambda: None)
        self.mon = self
        self.log_path = path
        self.profile = profile
        self.events = []
        self.idle = False
        path.write_bytes(boot + b"LAPIC timer: 100 Hz periodic, vector 0x30\nqah:/$ ")
        self.typed = ""

    def sendall(self, packet):
        name = packet.decode().split()[1]
        if name != "ret":
            self.typed += " " if name == "spc" else name
            return
        text = self.typed.encode() + b"\r\n"
        self.typed = ""
        if self.idle:
            pos = self.raw.index(b"wp87window:")
            stop = self.raw.index(b"wp87window:", pos + 1)
            self.events = [(self.now + 12 * MS, text + self.raw[:pos]),
                           (self.now + 90 * MS, self.raw[pos:stop]),
                           (self.now + 590 * MS, self.raw[stop:])]
        else:
            self.events = [(self.now + 160 * MS, text + self.raw)]

    def sleep(self, seconds):
        self.now += round(seconds * NS)
        while self.events and self.events[0][0] <= self.now:
            with self.log_path.open("ab") as f:
                f.write(self.events.pop(0)[1])

    def sample(self, pid, tid):
        usage = self.now // (10 * MS) if self.profile != "exact" else (
            100 if self.typed else (250 if self.events else self.now // NS))
        if self.profile == "exact" and not self.events and self.raw in self.log_path.read_bytes():
            usage = 300
        return dict(a=self.now, b=self.now, tid=tid, state="S", runtime=usage * 1000, birth=123)

    def simulate(self, meta, commands, n):
        ids = topology(meta["before"], n, self.profile)
        with patch.object(guest, "clock", lambda: self.now), \
                patch.object(guest.time, "sleep", self.sleep), patch.object(guest, "task", self.sample):
            for i, (kind, slot) in enumerate(plan(n), 1):
                self.idle = kind == "idle"
                self.raw = commands[i - 1]
                row = {"command": command(kind, slot, TICKET)}
                meta["commands"].append(row)
                guest.observe(self, row, i, ids[IDS[slot]] if self.idle else None)
                with self.log_path.open("ab") as f:
                    f.write(b"qah:/$ ")
                self.sleep(.5)
        return self.log_path.read_bytes()


def fixture(n=2, profile="exact"):
    boot, commands = synthetic(n, profile)
    meta = dict(schema=SCHEMA, ticket=TICKET, n=n, profile=profile, commands=[], returncode=0,
                argv=["fixture", "-smp", str(n), "-nic", "none", "-enable-kvm", "-cpu",
                      cpu_model(profile), "-qmp", "unix:mock"],
                before=qmp(n, profile), after=qmp(n, profile))
    with tempfile.TemporaryDirectory() as work:
        console = Console(Path(work) / "serial", boot, profile)
        raw = console.simulate(meta, commands, n)
    meta["serial_sha256"] = hashlib.sha256(raw).hexdigest()
    return raw, meta


class ConsoleTest(unittest.TestCase):
    def test_prompt_must_belong_to_current_shell(self):
        raw, meta = fixture()
        for replacement in (b"cos:/$ ", b" qah:/$", b"qah:/$x"):
            with self.subTest(replacement=replacement):
                altered = raw.replace(b"qah:/$ ", replacement, 1)
                self.assertNotEqual(altered, raw)
                meta["serial_sha256"] = hashlib.sha256(altered).hexdigest()
                with self.assertRaises(Invalid):
                    session(altered, meta, 2, "exact")

    def test_synthetic_six_cells(self):
        for profile in ("exact", "periodic", "rollback"):
            for n in (2, 4):
                with self.subTest(n=n, profile=profile):
                    result = session(*fixture(n, profile), n, profile)
                    self.assertEqual(len(result["commands"]), 3 * n - 2)
                    self.assertEqual(result["commands"][2]["host"]["tid"], 918)

    def test_wrong_profile_or_topology(self):
        raw, meta = fixture()
        for bad in [
            lambda m: m["before"][3].update({"return": 7}),
            lambda m: m["after"][5].update({"return": False}),
            lambda m: m["before"][0]["return"].update({"enabled": False}),
            lambda m: m["after"][2]["return"][0].update({"thread-id": 9001}),
            lambda m: m["before"][2]["return"][0].update({"thread-id": 901}),
            lambda m: m["before"].pop(),
            lambda m: m.update({"serial_sha256": "0" * 64}),
            lambda m: m["argv"].insert(1, "-icount"),
            lambda m: m["commands"][1].update(lo=10),
            lambda m: m["commands"][0].update(hi=100),
            lambda m: m["commands"][2]["polls"].pop(),
            lambda m: m["commands"][2]["polls"][0].__setitem__(2, 200_000),
            lambda m: m["commands"][2]["polls"].__delitem__(slice(4, 17)),
        ]:
            broken = deepcopy(meta)
            bad(broken)
            with self.assertRaises((Invalid, ValueError)):
                session(raw, broken, 2, "exact")

    def test_physical_idle_rejections(self):
        raw, meta = fixture()
        for bad in [
            lambda r: r["samples"][3].update(tid=999),
            lambda r: r["samples"][3].update(state="R"),
            lambda r: r["samples"][3].update(birth=125),
            lambda r: r["samples"][3].update(runtime=1_000_000_000),
            lambda r: r["pre"].update(runtime=r["samples"][0]["runtime"]),
            lambda r: r["post"].update(runtime=r["samples"][0]["runtime"]),
            lambda r: r["samples"][0].update(a=1),
            lambda r: r["samples"].__delitem__(slice(4, 27)),
            lambda r: r["samples"].__delitem__(slice(6, 12)),
        ]:
            broken = deepcopy(meta)
            bad(broken["commands"][2]["cpu"])
            with self.assertRaises(Invalid):
                session(raw, broken, 2, "exact")

    def test_static_host_control_is_inconclusive(self):
        raw, meta = fixture(profile="periodic")
        samples = meta["commands"][2]["cpu"]["samples"]
        for s in samples:
            s.update(runtime=samples[0]["runtime"])
        with self.assertRaises(Invalid):
            session(raw, meta, 2, "periodic")

    def test_trailing_stale_marker(self):
        raw, meta = fixture()
        for extra in (b"\nwp87end: raw=true\n", b"\nKERNEL PANIC\n", b"\nSMP: 2 CPUs online\n"):
            meta["serial_sha256"] = hashlib.sha256(raw + extra).hexdigest()
            with self.assertRaises(Invalid):
                session(raw + extra, meta, 2, "exact")
