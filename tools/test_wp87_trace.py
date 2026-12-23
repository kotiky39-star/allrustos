"""Synthetic fixtures only. These tests do not attest a guest or any timing."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from wp87_trace import HZ, NS, Invalid, admission
from wp87_verify import REQUESTS, Session, envelope, plan

TICKET = 87654321
IDS = [7, 43, 320, 515]
START = 10 * NS
ENTER = START + 900_000_000
END = ENTER + 770_000_000


def simulated_boot(profile, n):
    if profile == "periodic":
        return f"wp87retain: deadline=false local=true\nSMP: {n} CPUs online\n".encode()
    return _model(profile, n)


def _model(profile, n):
    # Переиспользуем готовый Rust-стенд или компилируем только его хостовую часть.
    key = profile, n
    if key not in _models:
        with tempfile.TemporaryDirectory() as work:
            folder = os.environ.get("WP87_MODEL_BIN")
            if folder:
                exe = Path(folder).absolute() / f"boot-{profile}"
            else:
                exe = Path(work).absolute() / "simulate"
                flags = ["--cfg", 'feature="wp87-witness"']
                if profile == "rollback":
                    flags.extend(("--cfg", 'feature="wp87-rollback"'))
                subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "--test",
                                *flags, str(Path(__file__).with_name("wp87_boot.rs")),
                                "-o", str(exe)], check=True)
            for slots in (2, 4):
                _models[profile, slots] = subprocess.check_output(
                    [str(exe), "--nocapture", "--exact", "independent_timer_boot"],
                    env={**os.environ, "WP87_HOST_SCENARIO": f"{slots}/exact"})
    return _models[key]


_models = {}


def synthetic(n=2, profile="exact", bits=24):
    boot = simulated_boot(profile, n)
    facts = admission(boot, n, profile)
    exact, epoch = profile == "exact", facts["epoch"]
    src = (bits << 16) | 0xb008
    if facts["pm"]:
        src = facts["pm"]
        bits = src >> 16
    mode = "exact" if exact else "periodic"
    cap = 1 << bits
    t, now = (facts.get("bsp", 360) if exact else 360), 1_000_000_000
    seq = [50] * n
    commands = []
    for ident, (kind, slot) in enumerate(plan(n), 1):
        apic = IDS[slot]
        pid = ident + 33
        feature = "false" if profile == "periodic" else "true"
        lines = [f"wp87begin: id={ident} ticket={TICKET} kind={kind} mode={mode} epoch={epoch} "
                 f"slot={slot} apic={apic} online={hex((1 << n) - 1)} feature={feature} "
                 f"source={src} bits={bits}"]
        a = cap - 2000
        if kind == "sleep":
            for i, ms in enumerate(REQUESTS):
                ticks = 0 if exact else (ms + 9) // 10
                span = int((ms if exact else ticks * 10) * HZ / 1000)
                c = (a + span + 50) % cap
                n0 = seq[slot]
                if exact:
                    seq[slot] += 1
                elif slot:
                    seq[slot] += ticks
                now += HZ * (ms + 2)
                windows = [[a-4, a-2, a], [a+25, a+27, a+29],
                           [c-4, c-2, c], [c+20, c+22, c+24]]
                raw = " ".join(f"{key}{j}={value%cap}" for key, group in zip("abcd", windows)
                               for j, value in enumerate(group))
                lines.append(
                    f"wp87sleep: id={ident} pid={pid} i={i} ms={ms} ring3=1 waiting=1 "
                    f"switched=1 elapsed=1 cpu0={slot} cpu1={slot} e0={epoch} e1={epoch} "
                    f"src0={src} src1={src} bits0={bits} bits1={bits} "
                    f"a={a} b={(a+25)%cap} c={c} d={(c+20)%cap} t0={t} t1={t+ticks} "
                    f"n0={n0} n1={seq[slot]} wake={slot if exact else 0} "
                    f"irq={seq[slot] if exact else 0} due={now-100 if exact else 0} "
                    f"now={now if exact else 0} entry={now-150-HZ*ms if exact else 0} "
                    f"armed={now-100 if exact else 0} arrived={now-50 if exact else 0} "
                    f"exit={now+50 if exact else 0} rip0=4000 rip1=4007 rip2=4007 rip3=4017 rsp=8192 {raw}")
                t += ticks
                a = (c + 42) % cap
        else:
            lines.extend(f"wp87window: id={ident} {tag}" for tag in ("start", "stop"))
            for i in range(3):
                delta = 0 if exact else i * 25
                packed = ((20 + delta) << 32) + 10 + delta
                lines.append(
                    f"wp87idle: id={ident} i={i} epoch={epoch} slot={slot} apic={apic} "
                    f"source={src} bits={bits} a={a} b={a+22} t0={t+delta} t1={t+delta} "
                    f"pid={slot} idle={slot} switches=6 entered={70+delta} exited={69+delta} "
                    f"disarmed={int(exact)} normal={seq[slot]+delta} packed={packed} other=0")
                a = (a + HZ // 4) % cap
            seq[slot] += delta
            t += delta
            if exact:
                lines += [f"wp87wake: id={ident} prior=69 pre0=6 pre1=7 post0=7 post1=8 rip_hlt=70 resumed=71",
                          f"wp87work: id={ident} pid={pid} ran={pid} cpu={slot} queued=1 "
                          f"ack=8 generation=70 normal={seq[slot]}"]
            else:
                lines.append(f"wp87wake: id={ident} prior=68 pre0=0 pre1=0 post0=0 post1=0 rip_hlt=0 resumed=121")
        lines.append(f"wp87end: id={ident} ticket={TICKET} epoch={epoch} slot={slot} "
                     f"online={hex((1 << n) - 1)} mode={mode} raw=true")
        commands.append(("\r\n".join(lines) + "\r\n").encode())
    return boot, commands


def mutation(raw, key, new, occurrence=0):
    pattern = rb"\b" + key.encode() + rb"=([^ \r\n]+)"
    match = list(re.finditer(pattern, raw))[occurrence]
    assert match[1] != str(new).encode()
    return raw[:match.start(1)] + str(new).encode() + raw[match.end(1):]


def replay(boot, commands, n=2, profile="exact", enter=ENTER, end=END):
    s = Session(admission(boot, n, profile), TICKET, IDS[:n])
    for raw in commands:
        s.accept(raw, START, enter, end)
    return s.finish()


class BootTest(unittest.TestCase):
    def test_four_host_boot_models(self):
        for p in ("exact", "rollback"):
            for n in (2, 4):
                raw = simulated_boot(p, n)
                facts = admission(raw, n, p)
                self.assertEqual(list(facts["apic"].values()), IDS[:n])

    def test_broken_admission(self):
        raw = simulated_boot("exact", 2)
        for key, new, i in [("i", 1, 0), ("source", 1, 2), ("per_ms", 3, 0), ("a", 0, 0),
                            ("t1", 1, 1), ("round", 0, 3), ("local", 4, 1), ("token", 258, 0),
                            ("phase", "Trial", 2), ("h0", 0, 0), ("start", 0, 0),
                            ("due", 1, 1), ("observed", 1, 3), ("good", "false", 0),
                            ("closed", "false", 0), ("period_fs", 100, 0), ("p1", 1, 0),
                            ("epoch", 0, 0), ("slots", "0x1", 0), ("ack", 0, 1),
                            ("delivered", 11, 0), ("apic", 7, 1), ("normal", 0, 1)]:
            with self.subTest(key=key):
                with self.assertRaises(Invalid):
                    admission(mutation(raw, key, new, i), 2, "exact")
        for bad in (raw + raw, raw + b"wp87: QUARANTINE\n", raw.replace(b"wp87watch", b"watch")):
            with self.assertRaises(Invalid):
                admission(bad, 2, "exact")

    def test_false_rollback(self):
        raw = simulated_boot("rollback", 4)
        for key, new, i in [("after", 10, 0), ("before", 0, 2), ("valid", "false", 3),
                            ("result", "Exact", 0), ("ack", 0, 3), ("epoch", 3, 0)]:
            with self.assertRaises(Invalid):
                admission(mutation(raw, key, new, i), 4, "rollback")
        with self.assertRaises(Invalid):
            admission(raw.replace(b"wp87: injected rejection after local normal IRQs\n", b""), 4, "rollback")
        with self.assertRaises(Invalid):
            admission(raw, 4, "exact")


class SessionTest(unittest.TestCase):
    def test_complete_matrix_and_pm_wrap(self):
        for n in (2, 4):
            for p in ("exact", "periodic", "rollback"):
                results = replay(*synthetic(n, p), n=n, profile=p)
                self.assertEqual(len(results), 3 * n - 2)
                self.assertEqual(sum("windows" in q for q in results), n - 1)
        replay(*synthetic(2, "periodic", 32), profile="periodic")

    def test_boundary_uncertainty(self):
        self.assertEqual(envelope(HZ // 1000, HZ // 1000, 2)["outcome"], "BoundaryUncertain")
        self.assertEqual(envelope(25, 30, 2)["outcome"], "Early")
        self.assertEqual(envelope(30_000, 30_005, 2)["outcome"], "Late")

    def test_missing_and_replayed_commands(self):
        boot, cmd = synthetic()
        for bad in (cmd[:-1], cmd + cmd[1:], cmd[1:], cmd[:1] + cmd):
            with self.assertRaises(Invalid):
                replay(boot, bad)
        for end in (START + 2 * NS, ENTER + 25_000_000):
            with self.assertRaises(Invalid):
                replay(boot, cmd, end=end)

    def test_sleep_rejections(self):
        boot, cmd = synthetic()
        for k, v in [("ticket", 1), ("source", 0), ("id", 99), ("mode", "periodic"),
                     ("feature", "false"), ("slot", 3), ("online", "0x1"), ("epoch", 0),
                     ("e0", 0), ("ms", 4), ("ring3", 0), ("waiting", 0), ("switched", 0),
                     ("elapsed", 0), ("cpu1", 1), ("bits0", 32), ("d", 0), ("c", 1 << 24),
                     ("a", 0), ("t1", 361), ("irq", 0), ("due", 0), ("now", 1),
                     ("entry", 5), ("armed", 0), ("arrived", 1), ("exit", 0), ("rip3", 4023), ("rsp", 0), ("src0", 7), ("pid", 0), ("raw", "false"),
                     ("a", "00"), ("b", "-1"), ("n1", 1 << 64)]:
            with self.subTest(key=k):
                with self.assertRaises(Invalid):
                    replay(boot, [mutation(cmd[0], k, v)] + cmd[1:])
        for bad in (cmd[0].replace(b"raw=true", b"raw=true raw=true"),
                    cmd[0].replace(b"wp87sleep", b"missing", 1),
                    cmd[0] + b"wp87: UNOBSERVED\n",
                    mutation(mutation(cmd[0], "c", 12000), "d", 12001)):
            with self.assertRaises(Invalid):
                replay(boot, [bad] + cmd[1:])

    def test_idle_rejections(self):
        boot, cmd = synthetic()
        for k, v, i in [("pid", 4, 0), ("entered", 71, 2), ("exited", 70, 2),
                        ("disarmed", 0, 0), ("switches", 7, 1), ("packed", (21 << 32) + 10, 1),
                        ("other", 1, 1), ("normal", 59, 2), ("pre1", 6, 0), ("prior", 70, 0),
                        ("post1", 7, 0), ("rip_hlt", 69, 0), ("resumed", 70, 0),
                        ("generation", 22, 0), ("ran", 1, 0), ("ack", 0, 0), ("queued", 0, 0),
                        ("cpu", 0, 0), ("b", 50, 1), ("a", 500, 2)]:
            with self.subTest(key=k):
                with self.assertRaises(Invalid):
                    replay(boot, cmd[:2] + [mutation(cmd[2], k, v, i)] + cmd[3:])

    def test_control_rejections(self):
        boot, cmd = synthetic(profile="periodic")
        for k, v in [("normal", 1), ("packed", 0), ("entered", 999), ("t1", 0)]:
            with self.assertRaises(Invalid):
                replay(boot, cmd[:2] + [mutation(cmd[2], k, v, 1)] + cmd[3:], profile="periodic")
        with self.assertRaises(Invalid):
            replay(boot, cmd, profile="exact")


class CausalSleepBounds(unittest.TestCase):
    def test_nested_interval_after_pm_wrap(self):
        from wp87_trace import PM

        for bits in (24, 32):
            pm = PM((bits << 16) | 0xb008, bits)
            for origin in (0, pm.mod - 4, pm.mod - 5199):
                rel = [0, 20, 40, 100, 120, 140, 5000, 5020, 5040, 5080, 5100, 5120]
                ticks = [(origin+t) % pm.mod for t in rel]
                row = {f"{g}{k}": ticks[j*3+k] for j, g in enumerate("abcd") for k in range(3)}
                row.update(dict(zip("abcd", (ticks[2], ticks[3], ticks[8], ticks[9]))))
                lo, hi = pm.sleep_span(row, HZ // 4000)
                for start in range(rel[2], rel[3]+1):
                    for stop in range(rel[8], rel[9]+1):
                        self.assertLessEqual(lo, stop-start)
                        self.assertLessEqual(stop-start, hi)
                # Исходные показания обязательны. Серия из трёх отсчётов,
                # превысившая тот же предел, не засчитывается.
                self.assertEqual((lo, hi), (4940, 5040))

    def test_exact_250_microsecond_limit_not_relaxed(self):
        from wp87_trace import PM

        pm = PM((24 << 16) | 0xb008, 24)
        cap = HZ // 4000
        self.assertEqual(cap, 894)
        for width in (cap, cap+1):
            ticks = [1, 2, 3, 3+width, 5+width, 6+width, 4998, 4999, 5000, 5040, 5041, 5042]
            row = {f"{g}{k}": ticks[j*3+k] for j, g in enumerate("abcd") for k in range(3)}
            row.update(dict(zip("abcd", (ticks[2], ticks[3], ticks[8], ticks[9]))))
            if width == cap:
                pm.sleep_span(row, cap)
            else:
                with self.assertRaisesRegex(Invalid, "wide/reversed PM edge"):
                    pm.sleep_span(row, cap)
