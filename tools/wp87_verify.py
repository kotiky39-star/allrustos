"""Replay a single WP8.7 console session. Never trust a guest pass/fail flag."""
from wp87_trace import HZ, NS, U32, PM, Rows, cadence, need, same

REQUESTS = (1, 2, 7, 10, 23, 41, 1, 7)


def plan(n):
    need(n in (2, 4), "only SMP2 or SMP4")
    yield "sleep", 0
    for ap in range(1, n):
        yield "sleep", ap
        yield "idle", ap
        yield "sleep", ap


def command(kind, slot, ticket):
    name = {"idle": "idleirqcheck", "sleep": "pmsleepcheck"}[kind]
    return f"{name} {slot} {ticket}"


def envelope(lo, hi, ms):
    # Дискретность счётчика PM может сместить границу на один отсчёт. Округляем
    # нижнюю ошибку вниз, верхнюю вверх. Не округляем в сторону диапазона ±1 мс.
    lower, upper = max(0, lo - 1), hi + 1
    early, late = (ms - 1) * HZ, (ms + 1) * HZ
    if lower * 1000 >= early and upper * 1000 <= late:
        result = "InRange"
    elif upper * 1000 < early:
        result = "Early"
    elif lower * 1000 > late:
        result = "Late"
    else:
        result = "BoundaryUncertain"
    base = ms * 1_000_000
    return dict(ms=ms, lower_ns=lower * NS // HZ - base,
                upper_ns=(upper * NS + HZ - 1) // HZ - base, outcome=result)


def fits(counts, ns):
    # Запас учитывает различные генераторы и время чтения последовательного вывода.
    # При расчёте envelope() этот запас не применяется.
    need(0 < ns < 2 * NS and max(0, counts - 1) * NS <= HZ * (ns + 1_000_000 + ns // 1000),
         "PM elapsed longer than external wall time")


class Session:
    def __init__(self, boot, ticket, qmp_ids):
        self.profile = boot["profile"]
        need(self.profile in ("exact", "periodic", "rollback"), "non-witness image")
        self.exact = self.profile == "exact"
        self.n = n = boot["n"]
        self.tasks = list(plan(n))
        self.epoch = boot["epoch"]
        self.rate = boot["rate"]
        self.normal, self.apic = boot["normal"].copy(), boot["apic"].copy()
        self.ids = set(qmp_ids)
        need(len(self.ids) == n and (not self.apic or self.ids == set(self.apic.values())),
             "QMP/guest topology mismatch")
        need(10_000_000 <= ticket < 100_000_000, "session ticket")
        self.ticket = ticket
        self.source = boot["pm"]
        self.ticks = boot.get("bsp")
        self.pid = 0
        self.last_tsc = self.epoch
        self.results = []

    def next_pid(self, pid):
        need(self.pid < pid < U32, "PID reuse or regression")
        self.pid = pid

    def progression(self, slot, a, b, x, y):
        need(a <= b and self.normal.get(slot, 0) <= x <= y, "counter regression")
        if self.ticks is not None:
            need(self.ticks <= a and (not self.exact or self.ticks == a), "BSP IRQ discontinuity")
        need(not self.exact or a == b, "periodic BSP IRQ while exact")
        self.ticks, self.normal[slot] = b, y

    def sleep(self, r, ident, slot):
        pm = self.pm
        rows, total, last = [], 0, None
        for i, ms in enumerate(REQUESTS):
            x = r.pop("sleep", id=ident, i=i, ms=ms, ring3=1, waiting=1, switched=1, elapsed=1,
                      cpu0=slot, cpu1=slot, e0=self.epoch, e1=self.epoch, src0=pm.source,
                      src1=pm.source, bits0=pm.bits, bits1=pm.bits)
            if i == 0:
                self.next_pid(x["pid"])
            same(x, pid=self.pid)
            need(0 < x["rip0"] < (1 << 47) - 17 and 0 < x["rsp"] < 1 << 47
                 and x["rip0"] + 7 == x["rip1"] == x["rip2"] == x["rip3"] - 10,
                 "missing user boundary")
            a, b, c, d = (x[k] for k in "abcd")
            lo, hi = pm.sleep_span(x, HZ // 4000)
            need(0 < lo <= hi <= HZ // 5, "invalid sleep interval")
            if last is None:
                first_edge = pm.delta(a, b)
            else:
                total += pm.delta(last, a)
            total += hi
            last = d
            t0, t1, n0, n1 = (x[k] for k in ("t0", "t1", "n0", "n1"))
            self.progression(slot, t0, t1, n0, n1)
            row = envelope(lo, hi, ms)
            if self.exact:
                same(x, wake=slot)
                need(n0 < x["irq"] <= n1 and self.last_tsc < x["due"] <= x["now"]
                     and x["now"] - x["due"] <= self.rate, "wrong local deadline or IRQ")
                # Независимое измерение Late/Early означает отказ, а не неясную границу.
                # Дополнительные условия по TSC всё равно обязательны
                # для каждой строки InRange.
                need(row["outcome"] == "InRange", f"SYS_SLEEP slot {slot} sample {i}: {row}")
                cycles = ms * self.rate
                need(self.last_tsc < x["entry"] < x["armed"] <= x["due"]
                     and x["armed"] <= x["arrived"] <= x["now"] <= x["exit"]
                     and cycles <= x["due"] - x["entry"] <= cycles + self.rate
                     and x["exit"] - x["entry"] <= cycles + self.rate,
                     "unattributed hardware expiration or syscall frame order")
                self.last_tsc = x["exit"]
            else:
                same(x, wake=0, irq=0, due=0, now=0, entry=0, armed=0, arrived=0, exit=0)
                need(1 <= t1 - t0 <= 22 and abs((t1 - t0) * HZ - hi * 100) <= 2 * HZ,
                     "control lacks periodic expiration")
            rows.append(row)
        need(self.exact or any(x["outcome"] in ("Late", "Early") for x in rows),
             "periodic control indistinguishable")
        return dict(samples=rows, counts_lo=total - first_edge - pm.delta(c, d), counts_hi=total)

    def idle(self, r, ident, slot):
        r.pop("start", id=ident)
        r.pop("stop", id=ident)
        pm, endpoints = self.pm, []
        for i in range(3):
            x = r.pop("idle", id=ident, i=i, epoch=self.epoch, slot=slot, apic=self.apic[slot],
                      source=pm.source, bits=pm.bits, disarmed=int(self.exact))
            need(0 < x["idle"] == x["pid"] < U32 and x["entered"] > 0
                 and x["exited"] <= x["entered"] <= x["exited"] + 1, "AP is not idle")
            need(pm.delta(x["a"], x["b"]) <= HZ // 2000, "wide idle endpoint")
            self.progression(slot, x["t0"], x["t1"], x["normal"], x["normal"])
            x["irq"], x["hlt"] = divmod(x["packed"], 1 << 32)
            need(x["hlt"] <= x["irq"] < U32 and x["irq"] <= x["normal"], "packed IRQ counter")
            if i:
                stable = ["pid", "idle", "switches", "other"]
                if self.exact:
                    stable.extend(("entered", "exited", "packed", "normal"))
                same(x, **{k: endpoints[0][k] for k in stable})
            if self.exact:
                need(x["entered"] == x["exited"] + 1, "no open HLT")
            endpoints.append(x)
        windows = []
        for a, b in zip(endpoints, endpoints[1:]):
            lo, hi = pm.span(a["a"], a["b"], b["a"], b["b"], HZ // 2000)
            need(240 * HZ <= 1000 * lo <= 1000 * hi <= 420 * HZ, "idle duration")
            irq, hlt = b["irq"] - a["irq"], b["hlt"] - a["hlt"]
            need(0 <= hlt <= irq == b["normal"] - a["normal"], "missing or unattributed IRQ")
            if self.exact:
                need(irq == 0, "idle AP received a timer IRQ")
            else:
                cadence(irq, lo, hi)
                need(4 * hlt >= 3 * irq and b["entered"] - a["entered"] >= hlt - 1
                     and b["exited"] - a["exited"] >= hlt - 1, "periodic IRQs outside HLT")
                ticks = b["t0"] - a["t1"]
                need(abs(ticks * HZ - lo * 100) <= 3 * HZ, "periodic BSP cadence")
            windows.append(dict(irq=irq, hlt=hlt, counts_lo=lo, counts_hi=hi))
        a, b, c = endpoints
        lo, hi = pm.span(a["a"], a["b"], c["a"], c["b"], HZ // 2000)
        need(lo == sum(t["counts_lo"] for t in windows) + pm.delta(b["a"], b["b"]),
             "idle window gap or duplicate")
        w = r.pop("wake", id=ident)
        if self.exact:
            gen = a["entered"]
            need(0 < w["prior"] < gen == w["rip_hlt"] < w["resumed"]
                 and w["pre0"] + 1 == w["pre1"] == w["post0"]
                 and w["post0"] + 1 == w["post1"], "HLT reschedule receipt")
            x = r.pop("work", id=ident, cpu=slot, queued=1, generation=gen, ack=w["post1"],
                      normal=c["normal"])
            self.next_pid(x["pid"])
            need(x["ran"] == self.pid != a["idle"], "worker did not run")
        else:
            same(w, pre0=0, pre1=0, post0=0, post1=0)
        return dict(windows=windows, counts_lo=lo, counts_hi=hi)

    def accept(self, raw, start_ns, enter_ns, end_ns):
        ident = len(self.results) + 1
        need(0 < start_ns < enter_ns < end_ns < start_ns + 2 * NS, "console duration")
        need(ident <= len(self.tasks), "extra command")
        kind, slot = self.tasks[ident - 1]
        mode = "exact" if self.exact else "periodic"
        r = Rows(raw)
        fields = dict(id=ident, ticket=self.ticket, slot=slot, epoch=self.epoch,
                      mode=mode, online=(1 << self.n) - 1)
        header = r.pop("begin", **fields, kind=kind, feature=self.profile != "periodic")
        pm = self.pm = PM(header["source"], header["bits"])
        if self.source is None:
            self.source = pm.source
        need(pm.source == self.source, "PM source changed")
        apic = self.apic.setdefault(slot, header["apic"])
        need(apic == header["apic"] and apic in self.ids
             and len(set(self.apic.values())) == len(self.apic), "APIC binding")
        report = getattr(self, kind)(r, ident, slot)
        r.pop("end", **fields, raw=True)
        r.done()
        fits(report["counts_hi"], end_ns - enter_ns)
        self.results.append(dict(id=ident, kind=kind, slot=slot, apic=apic, **report))
        return self.results[-1]

    def finish(self):
        need(len(self.results) == len(self.tasks) and set(self.apic.values()) == self.ids,
             "missing topology coverage or post-idle sleep")
        return self.results
