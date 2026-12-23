"""Independent, integer-only decoder of WP8.7 boot records. No guest launch."""
import re

HZ = 3_579_545
NS = 1_000_000_000
U32 = (1 << 32) - 1
U64 = (1 << 64) - 1
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
INJECT = "wp87: injected rejection after local normal IRQs"
SCHEMAS = {
    "retain": "deadline local",
    "cal": "i source bits a b c d t0 t1 per_ms",
    "clock": "round slot token left local right",
    "probe": "phase slot token start stop h0 h1 due observed",
    "restore": "slot a b c d h0 h1 before after valid",
    "watch": "id period_fs owned first masked last p0 p1 good closed",
    "boot": "result slots epoch per_ms pm bits token bsp",
    "cpu": "slot apic ack delivered normal",
    "begin": "id ticket kind mode epoch slot apic online feature source bits",
    "end": "id ticket epoch slot online mode raw",
    "sleep": ("id pid i ms ring3 waiting switched elapsed cpu0 cpu1 e0 e1 src0 src1 bits0 bits1 "
              "a b c d t0 t1 n0 n1 wake irq due now entry armed arrived exit rip0 rip1 rip2 rip3 rsp "
              "a0 a1 a2 b0 b1 b2 c0 c1 c2 d0 d1 d2"),
    "idle": ("id i epoch slot apic source bits a b t0 t1 pid idle switches entered exited "
             "disarmed normal packed other"),
    "wake": "id prior pre0 pre1 post0 post1 rip_hlt resumed",
    "work": "id pid ran cpu queued ack generation normal",
}
FLAGS = {"deadline", "good", "closed", "owned", "valid", "feature", "raw"}
WORDS = {"phase", "result", "kind", "mode"}


class Invalid(ValueError):
    """Missing, contradictory or insufficient evidence."""


def need(ok, what):
    if not ok:
        raise Invalid(what)


def same(row, **expected):
    for k, v in expected.items():
        need(row[k] == v and type(row[k]) == type(v), f"{k}: got {row[k]!r}, expected {v!r}")


def clean(raw):
    return ANSI.sub(b"", raw).decode("utf-8", errors="replace")


def evidence(raw):
    lines = []
    for line in clean(raw).split("\n"):
        if "wp87" not in line.lower():
            continue
        if line == INJECT:
            lines.append(("inject", {}))
            continue
        win = re.fullmatch(r"wp87window: id=([1-9][0-9]{0,18}) (start|stop)", line)
        if win:
            lines.append((win[2], {"id": int(win[1])}))
            continue
        tag, _, body = line.partition(": ")
        name = tag.removeprefix("wp87")
        need(tag == "wp87" + name and name in SCHEMAS, f"unrecognized WP8.7 marker {line[:128]!r}")
        keys = SCHEMAS[name].split()
        parts = body.split(" ")
        need(len(parts) == len(keys), f"{name}: partial/extra fields")
        row = {}
        for key, part in zip(keys, parts):
            k, _, value = part.partition("=")
            need(k == key and value, f"{name}: expected {key}")
            if k in FLAGS or (name == "retain" and k == "local"):
                need(value in ("true", "false"), f"{k}: bad bool")
                row[k] = value == "true"
            elif k in WORDS:
                need(re.fullmatch("[a-zA-Z]+", value), f"{k}: bad name")
                row[k] = value
            elif k in ("online", "slots"):
                need(re.fullmatch(r"0x[1-9a-f][0-9a-f]{0,15}", value), f"{k}: bad mask")
                row[k] = int(value, 16)
            else:
                need(re.fullmatch(r"0|[1-9][0-9]{0,19}", value), f"{k}: bad unsigned integer")
                row[k] = int(value)
                need(row[k] < U64, f"{k}: saturated/overflow")
        lines.append((name, row))
    return lines


class Rows:
    def __init__(self, raw):
        self.rows = evidence(raw)

    def pop(self, tag, **fields):
        need(self.rows and self.rows[0][0] == tag, f"missing or misplaced {tag}")
        row = self.rows.pop(0)[1]
        same(row, **fields)
        return row

    def done(self):
        need(not self.rows, "extra or replayed evidence")


class PM:
    def __init__(self, source, bits):
        port = source & 0xffff
        need(bits in (24, 32) and source >> 16 == bits and 0x100 <= port <= 0xfffc
             and port % 4 == 0, "invalid PM source")
        self.source, self.bits, self.mod = source, bits, 1 << bits

    def delta(self, a, b):
        need(0 <= a < self.mod and 0 <= b < self.mod, "PM value outside width")
        return (b - a) % self.mod

    def span(self, a, b, c, d, edge):
        x, y, z = self.delta(a, b), self.delta(b, c), self.delta(c, d)
        need(x <= edge and z <= edge and x + y + z == self.delta(a, d), "wide/reversed PM edge")
        return y, x + y + z

    def sleep_span(self, row, edge):
        readings = [row[f"{group}{i}"] for group in "abcd" for i in range(3)]
        ordered = [self.delta(readings[0], tick) for tick in readings]
        need(ordered == sorted(ordered) and ordered[-1] <= HZ // 5, "invalid raw PM sleep order")
        need(all(ordered[i+2] - ordered[i] <= edge for i in (0, 3, 6, 9)), "wide raw PM triplet")
        # Фиксированные причинные границы: последний отсчёт на выходе из GETPID
        # до вызова и первый отсчёт уже на входе в SYS_SLEEP;
        # вторая пара вокруг возврата подчиняется тому же правилу.
        same(row, a=readings[2], b=readings[3], c=readings[8], d=readings[9])
        return self.span(*(row[k] for k in "abcd"), edge)


def cadence(count, lo, hi):
    need(count >= 20 and hi * 75 <= count * HZ <= lo * 125, "ordinary IRQ cadence")


def consistent(counts, ns):
    need(0 <= ns < 1_500_000_000 and abs(counts * NS // HZ - ns) <= 1_000_000 + ns // 1000,
         "independent clocks disagree")


def calibration(r, pm):
    freq = []
    last = 0
    for i in range(3):
        q = r.pop("cal", i=i, source=pm.source, bits=pm.bits)
        a, b, c, d = (q[k] for k in "abcd")
        pm.span(a, b, c, d, HZ * 75 // 1_000_000)
        t0, t1 = q["t0"], q["t1"]
        span = pm.delta((a + pm.delta(a, b) // 2) % pm.mod, (c + pm.delta(c, d) // 2) % pm.mod)
        need(HZ // 50 <= span <= HZ * 80 // 1000 and last < t0 < t1, "calibration interval")
        rate = ((t1 - t0) * HZ + span * 500) // (span * 1000)
        need(1_000 <= rate <= 16_000_000 and q["per_ms"] == rate, "raw TSC rate")
        freq.append(rate)
        last = t1
    low, rate, high = sorted(freq)
    need(high - low <= rate // 500, "calibration spread")
    return rate, last


def sync(r, n, rate, last):
    seq = 1
    for j in (0, 1):
        for slot in range(n):
            q = r.pop("clock", round=j, slot=slot)
            if slot == 0:
                a, b, token = q["left"], q["right"], q["token"]
                need(token % 256 == 2 and seq < token // 256 <= seq + 8, "clock round receipt")
                seq = token // 256
                need(last < a <= b and b - a <= rate // 10, "TSC cross-CPU span")
                need(j == 0 or a - last >= rate * 19, "no separated TSC round")
            same(q, left=a, right=b, token=token)
            need(max(abs(q["local"] - t) for t in (a, b)) <= rate // 10, "TSC skew")
            if slot == 0:
                need(a <= q["local"] <= b, "BSP TSC outside bounds")
        last = b
    return seq, last


def watchdog(w, pm):
    cap, fs = w["id"], w["period_fs"]
    need(cap <= U32 and cap & 0x6000 == 0x2000 and cap & 255 and 0 < cap >> 16 < 65535
         and 1 <= fs <= 100_000_000, "HPET capabilities")
    need(not w["owned"] or 3 <= 1 + ((cap >> 8) & 31) <= 24, "HPET comparators")
    first = w["first"]

    def ns(t0, t1):
        need(first <= t0 <= t1 <= w["last"], "HPET range")
        return (t1 - t0) * fs // 1_000_000

    need(50_000 <= ns(first, w["masked"]) <= 2_000_000, "HPET progression with IF clear")
    consistent(pm.delta(w["p0"], w["p1"]), ns(first, w["last"]))
    same(w, good=True, closed=True)
    return ns


def admission(raw, n, profile):
    """Check a complete boot prefix, before any measurement command."""
    need(n in (2, 4) and profile in ("exact", "rollback", "periodic", "production", "default"),
         "unknown matrix cell")
    need(re.findall(r"SMP: ([0-9]+) CPUs online\b", clean(raw)) == [str(n)], "SMP inventory")
    r = Rows(raw)
    if profile in ("default", "periodic"):
        if profile == "periodic":
            r.pop("retain", deadline=False, local=True)
        r.done()
        return dict(n=n, profile=profile, epoch=0, apic={}, normal={}, rate=0, pm=None)

    heads = [x for t, x in r.rows if t == "boot"]
    need(len(heads) == 1, "unique boot attestation")
    boot = heads[0]
    pm = PM(boot["pm"], boot["bits"])
    injected = profile == "rollback"
    last_tsc, normal_token = 0, 0
    restored = {}
    if profile != "production":
        rate, last_tsc = calibration(r, pm)
        seq, last_tsc = sync(r, n, rate, last_tsc)
        watches = [x for t, x in r.rows if t == "watch"]
        need(len(watches) == 1, "independent observer")
        w = watches[0]
        ns = watchdog(w, pm)
        hprev, pprev = w["masked"], w["p0"]
        for phase, op in (("Trial", 3), ("Normal", 4)):
            seq += 1
            normal_token = seq * 256 + op
            observed = 0
            for slot in range(n):
                q = r.pop("probe", phase=phase, slot=slot, token=normal_token)
                if slot == 0:
                    h0, h1, a, b = (q[k] for k in ("h0", "h1", "start", "stop"))
                    need(hprev <= h0 < h1 and pm.delta(pprev, a) <= HZ // 5, "phase order")
                    counts = pm.delta(a, b)
                    need(HZ * 2 // 1000 <= counts <= HZ * 90 // 1000, "probe window")
                    consistent(counts, ns(h0, h1))
                    consistent(pm.delta(w["p0"], a), ns(w["first"], h0))
                    consistent(pm.delta(w["p0"], b), ns(w["first"], h1))
                    hprev, pprev = h1, b
                same(q, h0=h0, h1=h1, start=a, stop=b)
                need(last_tsc < q["due"] <= q["observed"] <= q["due"] + 90 * rate,
                     "early, stale or missing local deadline interrupt")
                observed = max(observed, q["observed"])
            last_tsc = observed
        if injected:
            r.pop("inject")
            for slot in range(n):
                q = r.pop("restore", slot=slot, valid=True)
                if slot == 0:
                    a, b, c, d, h0, h1 = (q[k] for k in ("a", "b", "c", "d", "h0", "h1"))
                    lo, hi = pm.span(a, b, c, d, HZ // 1000)
                    need(hprev <= h0 < h1 and pm.delta(pprev, a) <= HZ // 5
                         and HZ // 5 <= lo <= hi <= HZ // 4, "restoration interval")
                    consistent(hi, ns(h0, h1))
                    consistent(pm.delta(w["p0"], a), ns(w["first"], h0))
                    consistent(pm.delta(w["p0"], d), ns(w["first"], h1))
                same(q, a=a, b=b, c=c, d=d, h0=h0, h1=h1)
                cadence(q["after"] - q["before"], lo, hi)
                restored[slot] = q["after"]
        final = (seq + (3 if injected else 1)) * 256 + (8 if injected else 5)
    else:
        final = boot["token"]
        rate = boot["per_ms"]
        normal_token = final - 257
        need(final % 256 == 5 and 6 <= final // 256 <= 20, "production disarm")
        need(1_000 <= rate <= 16_000_000, "production rate")
    watchdog(r.pop("watch"), pm)
    r.pop("boot", result="Restored" if injected else "Exact",
          per_ms=rate, slots=(1 << n) - 1, token=final)
    epoch = boot["epoch"]
    need(epoch == 0 if injected else epoch > last_tsc, "invalid epoch")
    apic, normal = {}, {}
    for slot in range(n):
        q = r.pop("cpu", slot=slot, ack=final, delivered=normal_token)
        ident = q["apic"]
        need(ident < U32 and ident not in apic.values(), "APIC mapping")
        need(q["normal"] >= max(1, restored.get(slot, 0) if slot else 0), "normal counter")
        apic[slot], normal[slot] = ident, q["normal"]
    r.done()
    return dict(n=n, profile=profile, epoch=epoch, apic=apic, normal=normal, rate=rate,
                pm=pm.source, restore=restored, bsp=boot["bsp"])
