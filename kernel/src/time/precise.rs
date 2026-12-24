//! Допуск до запуска задач. Каждый CPU меняет своё состояние при IF=0.
//! AP опрашивают транзакцию с меткой, а BSP наблюдает независимые HPET и PM.
use super::{
    guard::{Guard, Phase},
    protocol::{self, Command, Decision, Fabric},
    reference::{self, Budget, Reference},
};
use crate::arch::{cpu, percpu};
use crate::interrupts::{
    self,
    apic::{self, oneshot},
};
use abi::cpuset::CpuSet;
use core::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

static FENCED: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static BASE: AtomicU64 = AtomicU64::new(0);
static BASE_MS: AtomicU64 = AtomicU64::new(0);
static LAST_MS: AtomicU64 = AtomicU64::new(0);
static RATE: AtomicU64 = AtomicU64::new(0);
static REQUEST: AtomicU64 = AtomicU64::new(0);
static PERIODIC: AtomicU64 = AtomicU64::new(0);
static PIT: AtomicU64 = AtomicU64::new(0);

struct Local {
    ack: AtomicU64,
    valid: AtomicBool,
    tsc: AtomicU64,
    probe: AtomicU64,
    due: AtomicU64,
    observed: AtomicU64,
    delivered: AtomicU64,
    normal: AtomicU64,
    #[cfg(feature = "wp87-witness")]
    programmed: AtomicU64,
    #[cfg(feature = "wp87-witness")]
    fired: AtomicU64,
    #[cfg(feature = "wp87-witness")]
    arrival: AtomicU64,
    before: AtomicU64,
    after: AtomicU64,
}
static S: [Local; percpu::CPU_SLOTS] = [const {
    Local {
        ack: AtomicU64::new(0),
        valid: AtomicBool::new(false),
        tsc: AtomicU64::new(0),
        probe: AtomicU64::new(0),
        due: AtomicU64::new(0),
        observed: AtomicU64::new(0),
        delivered: AtomicU64::new(0),
        normal: AtomicU64::new(0),
        #[cfg(feature = "wp87-witness")]
        programmed: AtomicU64::new(0),
        #[cfg(feature = "wp87-witness")]
        fired: AtomicU64::new(0),
        #[cfg(feature = "wp87-witness")]
        arrival: AtomicU64::new(0),
        before: AtomicU64::new(0),
        after: AtomicU64::new(0),
    }
}; percpu::CPU_SLOTS];
pub(crate) fn active() -> bool {
    ACTIVE.load(Acquire)
}
pub(crate) fn fenced() -> bool {
    FENCED.load(Acquire)
}
pub(crate) fn per_ms() -> u64 {
    RATE.load(Acquire)
}
pub(crate) fn epoch() -> u64 {
    BASE.load(Acquire)
}
pub(crate) fn normal_irqs(slot: u32) -> u64 {
    S[slot as usize].normal.load(Acquire)
}
#[cfg(test)]
pub(crate) use crate::arch::cpu::simulated_tsc as tsc;
#[cfg(not(test))]
pub(crate) fn tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: RDTSC выполняется после локальной проверки CPUID. Барьеры
    // процессора и компилятора упорядочивают чтение счётчика с обеих сторон.
    unsafe {
        core::arch::asm!("lfence","rdtsc","lfence",out("eax")lo,out("edx")hi,options(nostack,preserves_flags))
    };
    u64::from(hi) << 32 | u64::from(lo)
}
pub(crate) fn uptime() -> u64 {
    let t = BASE_MS
        .load(Relaxed)
        .saturating_add(tsc().saturating_sub(epoch()) / per_ms());
    t.max(LAST_MS.fetch_max(t, Relaxed))
}
pub(crate) fn after_ms(ms: u64) -> u64 {
    tsc().saturating_add(ms.saturating_mul(per_ms()))
}
pub(crate) fn tick_deadline(tick: u64) -> u64 {
    let offset = tick
        .saturating_mul(1000 / super::HZ)
        .saturating_sub(BASE_MS.load(Relaxed));
    epoch().saturating_add(offset.saturating_mul(per_ms()))
}
pub(crate) fn arm(when: Option<u64>) {
    if !oneshot::rearm(when) {
        panic!("lost local deadline ownership");
    }
    #[cfg(feature = "wp87-witness")]
    S[percpu::current().cpu_id as usize]
        .programmed
        .store(when.unwrap_or(0), Release);
}
/// Пара значений на текущем ядре. Записывает обработчик 0x44 до входа в
/// планировщик, читает тот же обработчик с выключенными прерываниями.
#[cfg(feature = "wp87-witness")]
pub(crate) fn arrival(slot: u32) -> (u64, u64) {
    let m = &S[slot as usize];
    (m.fired.load(Acquire), m.arrival.load(Acquire))
}
pub(crate) fn quarantine() -> ! {
    crate::serial_println!("wp87: QUARANTINE unconfirmed boot timer state");
    cpu::halt_forever()
}

fn estimate(d: Reference, _i: u8) -> Option<u64> {
    // Report the first rejected sample only. Do not retry or discard an edge.
    let edge = |end: bool| {
        d.calibration_edge(|| d.read(), tsc).map_err(|raw| {
            crate::serial_println!(
                "wp87calfail: i={} end={} bits={} raw={:?} span={} limit={}",
                _i, end, d.bits, raw, d.delta(raw[0], raw[3]), reference::HZ * 75 / 1_000_000
            );
        }).ok()
    };
    let (_a, _b, p0, t0) = edge(false)?;
    let mut budget = Budget::new(d, p0, 80, 500_000);
    loop {
        let now = d.read();
        let Some(elapsed) = budget.observe(now) else {
            crate::serial_println!("wp87calfail: i={} budget p0={} now={}", _i, p0, now);
            return None;
        };
        if elapsed >= reference::HZ / 50 {
            break;
        }
        core::hint::spin_loop();
    }
    let (_c, _e, p1, t1) = edge(true)?;
    let Some(rate) = reference::rate(t0, t1, d.delta(p0, p1)) else {
        crate::serial_println!(
            "wp87calfail: i={} rate p0={} p1={} t0={} t1={}", _i, p0, p1, t0, t1
        );
        return None;
    };
    #[cfg(feature = "wp87-witness")]
    crate::serial_println!(
        "wp87cal: i={} source={} bits={} a={} b={} c={} d={} t0={} t1={} per_ms={}",
        _i,
        d.source(),
        d.bits,
        _a,
        _b,
        _c,
        _e,
        t0,
        t1,
        rate
    );
    Some(rate)
}

fn service(token: u64, saved: &mut Option<oneshot::Saved>) {
    let irq = cpu::irq_save();
    let pc = percpu::current();
    let slot = pc.cpu_id;
    let m = &S[slot as usize];
    let ok = (|| -> Option<bool> {
        if !fenced() || token != REQUEST.load(Acquire) || apic::id() != pc.apic_id() {
            return None;
        }
        let op = Command::decode(token)?;
        if op == Command::Snapshot {
            *saved = oneshot::snapshot(slot);
            return Some(saved.is_some());
        }
        let image = (*saved)?;
        match op {
            Command::Snapshot => None,
            Command::Sample => {
                m.tsc.store(tsc(), Relaxed);
                Some(true)
            }
            Command::Trial | Command::Normal => {
                let due = after_ms(3);
                m.due.store(due, Relaxed);
                m.probe.store(token, Release);
                Some(image.probe(op == Command::Trial, due))
            }
            Command::Disarm | Command::Restore => {
                m.probe.store(0, Release);
                Some(if op == Command::Disarm {
                    image.disarm()
                } else {
                    image.restore()
                })
            }
            Command::Drain | Command::Confirm => Some(image.periodic()),
        }
    })()
    .unwrap_or(false);
    m.valid.store(ok, Relaxed);
    m.ack.store(token, Release);
    cpu::irq_restore(irq);
}
pub(crate) fn poll_command(last: &mut u64, saved: &mut Option<oneshot::Saved>) {
    let token = REQUEST.load(Acquire);
    if token != *last {
        service(token, saved);
        *last = token;
    }
}
pub(crate) fn ap_fence() {
    if !fenced() {
        return;
    }
    cpu::enable_interrupts();
    let mut saved = None;
    let mut last = 0;
    while fenced() {
        poll_command(&mut last, &mut saved);
        core::hint::spin_loop();
    }
}
pub(crate) fn periodic_irq() {
    if percpu::current().cpu_id == 0 {
        PERIODIC.fetch_add(1, Release);
    }
}
pub(crate) fn pit_irq() {
    if percpu::current().cpu_id == 0 {
        PIT.fetch_add(1, Release);
    }
}
pub(crate) fn bsp_irqs() -> u64 {
    PERIODIC.load(Acquire).saturating_add(PIT.load(Acquire))
}
pub(crate) fn vector(vector: u8) -> bool {
    let slot = percpu::current().cpu_id;
    let m = &S[slot as usize];
    let normal = vector == interrupts::VECTOR_TIMER_AP;
    if normal {
        m.normal.fetch_add(1, Release);
    }
    if fenced() {
        let token = m.probe.load(Acquire);
        if token == 0 {
            return true;
        }
        let op = if normal {
            Command::Normal
        } else {
            Command::Trial
        };
        let now = tsc();
        if token == REQUEST.load(Acquire)
            && Command::decode(token) == Some(op)
            && now >= m.due.load(Relaxed)
            && oneshot::delivered(vector)
        {
            m.observed.store(now, Relaxed);
            m.delivered.store(token, Release);
        }
        return true;
    }
    if !normal {
        return true;
    }
    if !active() {
        return false;
    }
    #[cfg(feature = "wp87-witness")]
    {
        let when = m.programmed.swap(0, Acquire);
        let stamp = tsc();
        // Нельзя зачесть старое прерывание после перевзвода или вызов
        // обработчика без истечения проверенного аппаратного дедлайна.
        let confirmed = when != 0 && stamp >= when && oneshot::delivered(vector);
        m.fired.store(if confirmed { when } else { 0 }, Release);
        m.arrival.store(stamp, Release);
    }
    crate::scheduler::on_deadline(normal_irqs(slot));
    true
}
fn count(s: u32) -> u64 {
    if s == 0 {
        PERIODIC.load(Acquire)
    } else {
        normal_irqs(s)
    }
}
struct Boot {
    d: Reference,
    slots: CpuSet,
    watch: Guard,
    saved: Option<oneshot::Saved>,
    token: u64,
    start: u32,
    start_h: u64,
    pit: u64,
    left: u64,
    right: u64,
}
impl Boot {
    fn topology(&self) -> bool {
        if self.slots != crate::scheduler::online_mask() || self.pit != PIT.load(Acquire) {
            return false;
        }
        let Some(info) = crate::acpi::info() else {
            return false;
        };
        let ids = info.cpus.as_slice();
        !info.cpus.truncated
            && ids.len() == self.slots.iter().count()
            && self
                .slots
                .iter()
                .all(|s| percpu::apic_for_slot(s).is_some_and(|id| ids.contains(&id)))
    }
    fn round(&mut self, _index: u8) -> bool {
        for _ in 0..8 {
            if !self.exchange(Command::Sample) {
                return false;
            }
            if self.slots.iter().all(|s| {
                protocol::same_domain(
                    self.left,
                    S[s as usize].tsc.load(Acquire),
                    self.right,
                    per_ms(),
                )
            }) {
                #[cfg(feature = "wp87-witness")]
                for s in self.slots.iter() {
                    crate::serial_println!(
                        "wp87clock: round={} slot={} token={} left={} local={} right={}",
                        _index,
                        s,
                        self.token,
                        self.left,
                        S[s as usize].tsc.load(Acquire),
                        self.right
                    );
                }
                return true;
            }
        }
        false
    }
    fn wait(&mut self, ns: u64, phase: Phase) -> bool {
        let Some(start) = self.watch.poll(phase) else {
            return false;
        };
        loop {
            let Some(now) = self.watch.poll(phase) else {
                return false;
            };
            if now - start >= ns {
                return now - start <= ns + 25_000_000;
            }
            cpu::watchdog_pause();
        }
    }
}
impl Fabric for Boot {
    fn exchange(&mut self, op: Command) -> bool {
        if !fenced() || !cpu::interrupts_enabled() || percpu::current().cpu_id != 0 {
            return false;
        }
        let Some(token) = protocol::next(self.token, op) else {
            return false;
        };
        let restore = op == Command::Restore;
        // Не задерживаем восстановление ради наблюдателя, который сам мог отказать.
        // Потерянный наблюдатель не может разрешить снятие барьера.
        let start = if restore {
            None
        } else {
            self.watch.checkpoint(Phase::Before(op))
        };
        if !restore && (start.is_none() || !self.topology()) {
            return false;
        }
        self.token = token;
        self.start_h = self.watch.raw();
        if !restore {
            self.start = self.d.read();
        }
        self.left = tsc();
        REQUEST.store(token, Release);
        service(token, &mut self.saved);
        let mut valid = false;
        for i in 0..1_000_000 {
            if self
                .slots
                .iter()
                .all(|s| S[s as usize].ack.load(Acquire) == token)
            {
                self.right = tsc();
                valid = self.slots.iter().all(|s| S[s as usize].valid.load(Relaxed));
                break;
            }
            if !restore
                && i % 128 == 127
                && self
                    .watch
                    .poll(Phase::Acknowledging(op))
                    .is_none_or(|t| t - start.unwrap() > 90_000_000)
            {
                return false;
            }
            core::hint::spin_loop();
        }
        let Some(end) = self.watch.checkpoint(Phase::After(op)) else {
            return false;
        };
        valid && start.is_none_or(|t| end - t <= 90_000_000) && self.topology()
    }
    fn common_clock(&mut self) -> bool {
        self.round(0) && self.wait(20_000_000, Phase::ClockRounds) && self.round(1)
    }
    fn delivered(&mut self, op: Command) -> bool {
        if Command::decode(self.token) != Some(op) {
            return false;
        }
        let Some(start) = self.watch.poll(Phase::Delivery(op)) else {
            return false;
        };
        loop {
            let Some(t) = self.watch.poll(Phase::Delivery(op)) else {
                return false;
            };
            if t - start > 45_000_000 {
                return false;
            }
            if self
                .slots
                .iter()
                .all(|s| S[s as usize].delivered.load(Acquire) == self.token)
            {
                break;
            }
            cpu::watchdog_pause();
        }
        let p = self.d.read();
        let delta = self.d.delta(self.start, p);
        if !(reference::HZ * 2 / 1000..=reference::HZ * 90 / 1000).contains(&delta)
            || self.watch.checkpoint(Phase::DeliveryChecked(op)).is_none()
        {
            return false;
        }
        #[cfg(feature = "wp87-witness")]
        for s in self.slots.iter() {
            let m = &S[s as usize];
            crate::serial_println!(
                "wp87probe: phase={:?} slot={} token={} start={} stop={} h0={} h1={} due={} observed={}",
                op,
                s,
                self.token,
                self.start,
                p,
                self.start_h,
                self.watch.raw(),
                m.due.load(Acquire),
                m.observed.load(Acquire)
            );
        }
        if cfg!(feature = "wp87-rollback") && op == Command::Normal {
            crate::serial_println!("wp87: injected rejection after local normal IRQs");
            return false;
        }
        self.topology()
    }
    fn periodic_verified(&mut self) -> bool {
        // На каждом CPU дожидаемся очистки проверенных ISR и IRR, подтверждаем восстановленные регистры.
        // После этого считаем прерывания на одном общем интервале.
        let h0 = self.watch.raw();
        let a = self.d.read();
        for s in self.slots.iter() {
            S[s as usize].before.store(count(s), Relaxed);
        }
        let b = self.d.read();
        if !self.wait(220_000_000, Phase::RestoredCadence) {
            return false;
        }
        let c = self.d.read();
        for s in self.slots.iter() {
            S[s as usize].after.store(count(s), Relaxed);
        }
        let e = self.d.read();
        if self
            .watch
            .checkpoint(Phase::RestoredCadenceChecked)
            .is_none()
        {
            return false;
        }
        let lo = self.d.delta(b, c);
        let hi = self.d.delta(a, e);
        let valid = self.d.delta(a, b) + lo + self.d.delta(c, e) == hi
            && lo >= reference::HZ / 5
            && hi <= reference::HZ / 4
            && self.topology()
            && self.slots.iter().all(|s| {
                let m = &S[s as usize];
                m.after
                    .load(Relaxed)
                    .checked_sub(m.before.load(Relaxed))
                    .is_some_and(|n| protocol::periodic(n, lo, hi, reference::HZ))
            });
        for s in self.slots.iter() {
            let m = &S[s as usize];
            crate::serial_println!(
                "wp87restore: slot={} a={} b={} c={} d={} h0={} h1={} before={} after={} valid={}",
                s,
                a,
                b,
                c,
                e,
                h0,
                self.watch.raw(),
                m.before.load(Relaxed),
                m.after.load(Relaxed),
                valid
            );
        }
        valid
    }
}
/// Вызывается только при инициализации планировщика BSP, до публикации задач.
pub(crate) fn before_tasks() {
    #[cfg(feature = "wp87-witness")]
    if cpu::cpuid(1, 0).ecx & (1 << 24) == 0 {
        crate::serial_println!(
            "wp87retain: deadline=false local={}",
            interrupts::timer_source() == interrupts::TimerSource::LocalApic
        );
    }
    if !oneshot::supported()
        || interrupts::timer_source() != interrupts::TimerSource::LocalApic
        || !crate::scheduler::boot_idle_only()
    {
        return;
    }
    let Some(d) = Reference::open() else { return };
    let Some(rate) =
        (|| {
            let rates = [estimate(d, 0)?, estimate(d, 1)?, estimate(d, 2)?];
            let rate = reference::consensus(rates);
            if rate.is_none() {
                crate::serial_println!("wp87calfail: inconsistent rates={:?}", rates);
            }
            rate
        })()
    else {
        crate::log_warn!("wp87: rejected calibration, retaining periodic");
        return;
    };
    RATE.store(rate, Release);
    FENCED.store(true, Release);
    cpu::enable_interrupts();
    crate::smp::admit();
    let slots = crate::scheduler::online_mask();
    let Some(watch) = Guard::open(d) else {
        cpu::disable_interrupts();
        crate::log_warn!("wp87: no continuous independent clock, retaining periodic");
        return;
    };
    let mut b = Boot {
        d,
        slots,
        watch,
        saved: None,
        token: 0,
        start: 0,
        start_h: 0,
        pit: PIT.load(Acquire),
        left: 0,
        right: 0,
    };
    let decision = if b.topology() && crate::scheduler::boot_idle_only() {
        protocol::transact(&mut b)
    } else {
        Decision::Unchanged
    };
    cpu::disable_interrupts();
    let (observed, closed) = b.watch.finish();
    let admissible = observed && closed && b.topology();
    if decision == Decision::Exact && !admissible {
        // Успели отключить периодику, но потеряли наблюдателя уже после
        // Disarm. Дать владельцам восстановить регистры и остаться за
        // барьером. Без независимых показаний нельзя отпускать задачи.
        cpu::enable_interrupts();
        let _ = b.exchange(Command::Restore);
        cpu::disable_interrupts();
        quarantine();
    }
    if decision == Decision::Quarantine
        || !closed
        || (decision == Decision::Restored && !admissible)
    {
        quarantine();
    }
    if decision == Decision::Exact {
        BASE_MS.store(
            super::periodic_ticks().saturating_mul(1000 / super::HZ),
            Relaxed,
        );
        BASE.store(tsc(), Release);
        ACTIVE.store(true, Release);
    }
    crate::serial_println!(
        "wp87boot: result={:?} slots={:#x} epoch={} per_ms={} pm={} bits={} token={} bsp={}",
        decision,
        slots,
        epoch(),
        rate,
        d.source(),
        d.bits,
        b.token,
        bsp_irqs()
    );
    for s in slots.iter() {
        let m = &S[s as usize];
        crate::serial_println!(
            "wp87cpu: slot={} apic={} ack={} delivered={} normal={}",
            s,
            percpu::apic_for_slot(s).unwrap_or(u32::MAX),
            m.ack.load(Acquire),
            m.delivered.load(Acquire),
            m.normal.load(Acquire)
        );
    }
}
pub(crate) fn release() {
    // Начальные службы BSP уже в очереди; первый запуск планировщика в idle их подхватит.
    // Не оставляем устаревший локальный запрос перепланирования во время загрузочных проверок.
    percpu::current().need_resched.store(false, Relaxed);
    FENCED.store(false, Release);
}
