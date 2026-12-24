//! Внешние границы охватывают вызов и реальный возврат в ring 3; внутренние
//! лежат в SYS_SLEEP. PM читаем при IF=0, данные выводим только после завершения ожидания дочерней задачи.
use super::*;
use crate::arch::idt::TrapFrame;
use crate::sync::SpinLock;
use abi::{
    pm_sleep_plan::{REQUESTS_MS, TAG},
    sys::{SYS_GETPID, SYS_SLEEP},
};
const N: usize = REQUESTS_MS.len();
static OWNER: AtomicU32 = AtomicU32::new(0);
static TARGET: AtomicU32 = AtomicU32::new(u32::MAX);
static INDEX: AtomicU64 = AtomicU64::new(0);
static EVENTS: AtomicU64 = AtomicU64::new(0);
static IRQ: AtomicU64 = AtomicU64::new(0);
static ARMED: AtomicU64 = AtomicU64::new(0);
static ARRIVED: AtomicU64 = AtomicU64::new(0);
static DUE: AtomicU64 = AtomicU64::new(0);
static OBSERVED: AtomicU64 = AtomicU64::new(0);
static WAKE_CPU: AtomicU32 = AtomicU32::new(u32::MAX);
static BAD: AtomicBool = AtomicBool::new(false);
#[derive(Clone, Copy)]
struct Stamp {
    d: Reference,
    pc: u32,
    apic: u32,
    epoch: u64,
    mode: bool,
    cycle: u64,
    tick: u64,
    normal: u64,
    rip: u64,
    rsp: u64,
}
#[derive(Clone, Copy)]
struct Row {
    stamps: [Option<Stamp>; 4],
    irq: u64,
    armed: u64,
    arrived: u64,
    due: u64,
    now: u64,
    cpu: u32,
}
const EMPTY: Row = Row {
    stamps: [None; 4],
    irq: 0,
    armed: 0,
    arrived: 0,
    due: 0,
    now: 0,
    cpu: 0,
};
static ROWS: SpinLock<[Row; N]> = SpinLock::new("wp87-rows", [EMPTY; N]);

// Ровно одна активная дочерняя задача закреплена за выбранным слотом.
// До публикации метки сохраняем метаданные строки, а проверка порядка
// не допускает дубликаты. Сбрасываем данные, только если прежняя задача
// уже не владеет замером; читаем после сбора её статуса завершения.
// Флаг с порядком Release/Acquire публикует все три исходных слова вместе.
// Перед возвратом после чтения PM нет замков, работы планировщика или ввода-вывода.
struct Endpoint {
    pair: AtomicU64,
    third: AtomicU32,
    ready: AtomicBool,
}
impl Endpoint {
    const fn new() -> Self {
        Self { pair: AtomicU64::new(0), third: AtomicU32::new(0), ready: AtomicBool::new(false) }
    }
    fn publish(&self, [a, b, c]: [u32; 3]) {
        self.pair.store(u64::from(a) | (u64::from(b) << 32), Relaxed);
        self.third.store(c, Relaxed);
        self.ready.store(true, Release);
    }
    fn raw(&self) -> Option<[u32; 3]> {
        if !self.ready.load(Acquire) {
            return None;
        }
        let pair = self.pair.load(Relaxed);
        Some([pair as u32, (pair >> 32) as u32, self.third.load(Relaxed)])
    }
}
static PM_ROWS: [[Endpoint; 4]; N] = [const { [const { Endpoint::new() }; 4] }; N];

#[cfg(feature = "wp87-edge-late")]
fn inject_late(d: Reference) -> Option<()> {
    // Внутри SYS_SLEEP: после получения реального результата, но до возврата в ring 3.
    // Записанные IRQ и дедлайн не меняем. Ограничиваем и время по PM,
    // и число итераций; при нарушении замер недействителен.
    let mut budget = Budget::new(d, d.read(), 30, 200_000);
    loop {
        if budget.observe(d.read())? * 1000 >= 3 * HZ {
            return Some(());
        }
        core::hint::spin_loop();
    }
}
pub(crate) fn bind(pid: u32, slot: u32) -> bool {
    pid != 0
        && BUSY.load(Acquire)
        && slot == TARGET.load(Acquire)
        && OWNER.compare_exchange(0, pid, AcqRel, Acquire).is_ok()
}
fn belongs(pid: u32) -> bool {
    pid != 0 && pid == OWNER.load(Acquire)
}
fn edge(f: &TrapFrame, i: usize) -> Option<()> {
    let n = INDEX.load(Acquire) as usize;
    let pc = percpu::current();
    if n >= N || f.rsi != n as u64 || f.rdi != REQUESTS_MS[n]
        || pc.cpu_id != TARGET.load(Acquire)
        || cpu::interrupts_enabled() || !f.from_user()
    {
        return None;
    }
    let d = Reference::open()?;
    // При входе читаем PM сразу после проверки контекста, до учёта событий и строк.
    let early = if i == 1 || i == 3 { Some(d.triplet(|| d.read())?) } else { None };
    if i == 2 && (EVENTS.load(Acquire) != 3 || f.rax != 0) {
        return None;
    }
    #[cfg(feature = "wp87-edge-late")]
    if i == 2 && n == 0 {
        inject_late(d)?;
    }

    let stamp = Stamp {
        d,
        pc: pc.cpu_id,
        apic: pc.apic_id(),
        epoch: precise::epoch(),
        mode: precise::active(),
        cycle: if precise::active() { precise::tsc() } else { 0 },
        tick: precise::bsp_irqs(),
        normal: precise::normal_irqs(pc.cpu_id),
        rip: f.rip,
        rsp: f.rsp,
    };
    {
        let mut store = ROWS.lock();
        let row = &mut store[n];
        if row.stamps[i].is_some() || (i > 0 && row.stamps[i - 1].is_none()) {
            return None;
        }
        row.stamps[i] = Some(stamp);
        if i == 0 {
            EVENTS.store(0, Release);
        }
        if i == 2 {
            row.irq = IRQ.load(Relaxed);
            row.armed = ARMED.load(Relaxed);
            row.arrived = ARRIVED.load(Relaxed);
            row.due = DUE.load(Relaxed);
            row.now = OBSERVED.load(Relaxed);
            row.cpu = WAKE_CPU.load(Relaxed);
        }
    }
    // Обработчик выхода — последнее действие trap_dispatch. До чтения освобождаем
    // замок метаданных; перед эпилогом только публикуем атомарные поля.
    let raw = match early {
        Some(raw) => raw,
        None => d.triplet(|| d.read())?,
    };
    PM_ROWS[n][i].publish(raw);
    if i == 3 {
        INDEX.store(n as u64 + 1, Release);
    }
    Some(())
}
fn save(f: &TrapFrame, i: usize) {
    if edge(f, i).is_none() {
        BAD.store(true, Release);
    }
}
pub(crate) fn trap_in(f: &TrapFrame) -> Option<u64> {
    if f.rdx != TAG || !belongs(scheduler::current_pid()) || !f.from_user() {
        return None;
    }
    match (f.rax, f.r8) {
        (SYS_GETPID, u64::MAX) => {}
        (SYS_SLEEP, u64::MAX) => save(f, 1),
        (SYS_GETPID, 0) => save(f, 3),
        _ => return None,
    }
    Some(f.rax)
}
pub(crate) fn trap_out(f: &TrapFrame, nr: u64) {
    if f.rdx != TAG || !belongs(scheduler::current_pid()) || !f.from_user() {
        BAD.store(true, Release);
        return;
    }
    if nr == SYS_SLEEP {
        save(f, 2);
    }
    if nr == SYS_GETPID && f.r8 == u64::MAX {
        if f.rax != u64::from(scheduler::current_pid()) {
            BAD.store(true, Release);
        }
        save(f, 0);
    }
}
// SCHED уже может быть захвачен. Здесь не выделяем память, не берём замки и не пишем в журнал.
pub(crate) fn waiting(pid: u32) {
    if belongs(pid) {
        let _ = EVENTS.compare_exchange(0, 1, AcqRel, Acquire);
    }
}
pub(crate) fn switched(pid: u32) {
    if belongs(pid) {
        let _ = EVENTS.compare_exchange(1, 2, AcqRel, Acquire);
    }
}
pub(crate) fn expired(pid: u32, cpu: u32, seq: u64, due: u64, now: u64) {
    if !belongs(pid) || EVENTS.load(Acquire) != 2 {
        return;
    }
    let (armed, arrived) = if seq == 0 {
        (0, 0)
    } else {
        precise::arrival(cpu)
    };
    ARMED.store(armed, Relaxed);
    ARRIVED.store(arrived, Relaxed);
    IRQ.store(seq, Relaxed);
    DUE.store(due, Relaxed);
    OBSERVED.store(now, Relaxed);
    WAKE_CPU.store(cpu, Relaxed);
    EVENTS.store(3, Release);
}
/// Ждём обычным путём родителя. Опрос через yield постоянно перезаряжал
/// таймер BSP и вносил нагрузку в измерение. Общий предел контролирует
/// независимый CLOCK_BOOTTIME хоста, включая случай потери всех IRQ.
pub(super) fn supervise(c: Context, pid: u32, start: u32, limit_ms: u64) -> Checked<()> {
    let (who, code) = crate::process::wait(Some(pid)).map_err(|_| "lost child")?;
    if who != pid || code != 0 || c.d.delta(start, c.now()) * 1000 > HZ * limit_ms {
        return Err("child deadline or exit status");
    }
    Ok(())
}
pub(super) fn run(c: Context) -> Checked<()> {
    #[cfg(any(feature = "wp87-edge-wide", feature = "wp87-edge-late"))]
    if !c.exact || c.slot != 0 || cfg!(all(feature = "wp87-edge-wide", feature = "wp87-edge-late")) {
        return Err("select one private exact BSP control");
    }
    #[cfg(feature = "wp87-edge-wide")]
    if cpu::read_cr4() & (1 << 2) != 0 {
        return Err("private outside control requires user TSC");
    }
    for endpoint in PM_ROWS.iter().flatten() {
        endpoint.ready.store(false, Relaxed);
    }
    TARGET.store(c.slot, Release);
    INDEX.store(0, Release);
    BAD.store(false, Release);
    *ROWS.lock() = [EMPTY; N];
    let start = c.now();
    let pid = crate::process::spawn_pm_sleep(c.slot).map_err(|_| "ring3 spawn failed")?;
    if let Err(why) = supervise(c, pid, start, 800) {
        if scheduler::task_kind(pid).is_some() {
            let _ = crate::process::kill(pid);
        }
        return Err(why);
    }
    if OWNER.swap(0, AcqRel) != pid || INDEX.load(Acquire) != N as u64 || BAD.load(Acquire) {
        return Err("incomplete syscall path");
    }
    for (i, ms) in REQUESTS_MS.iter().enumerate() {
        let r = ROWS.lock()[i];
        let [Some(a), Some(b), Some(e), Some(z)] = r.stamps else {
            return Err("missing PM edge");
        };
        if [a, b, e, z].iter().any(|s| {
            s.d != c.d
                || s.pc != c.slot
                || s.apic != c.apic
                || s.epoch != c.epoch
                || s.mode != c.exact
                || s.rsp != a.rsp
        }) || b.rip != a.rip + 7
            || b.rip != e.rip
            || z.rip != e.rip + 10
        {
            return Err("syscall frame changed");
        }
        if c.exact
            && !(a.tick == z.tick
                && a.normal < r.irq
                && r.irq <= z.normal
                && r.cpu == c.slot
                && b.cycle > c.epoch
                && r.due >= b.cycle.saturating_add(ms.saturating_mul(precise::per_ms()))
                && b.cycle < r.armed
                && r.armed <= r.due
                && r.armed <= r.arrived
                && r.arrived <= r.now
                && r.now >= r.due
                && r.now <= e.cycle)
        {
            return Err("unattributed deadline");
        }
        if !c.exact && (r.cpu != 0 || r.irq != 0 || r.due != 0 || z.tick <= a.tick) {
            return Err("no periodic expiration");
        }
        let [Some(a_raw), Some(b_raw), Some(c_raw), Some(d_raw)] =
            core::array::from_fn(|edge| PM_ROWS[i][edge].raw())
        else {
            return Err("missing PM triplet");
        };
        // Используем фиксированные причинные границы, не подбирая удобное показание.
        // Метка a предшествует SYS_SLEEP из ring 3, b стоит после входа, c — до выхода,
        // d — после реального возврата и нового входа через GETPID.
        crate::serial_println!(
            "wp87sleep: id={} pid={} i={} ms={} ring3=1 waiting=1 switched=1 elapsed=1 cpu0={} cpu1={} e0={} e1={} src0={} src1={} bits0={} bits1={} a={} b={} c={} d={} t0={} t1={} n0={} n1={} wake={} irq={} due={} now={} entry={} armed={} arrived={} exit={} rip0={} rip1={} rip2={} rip3={} rsp={} a0={} a1={} a2={} b0={} b1={} b2={} c0={} c1={} c2={} d0={} d1={} d2={}",
            c.id,
            pid,
            i,
            ms,
            a.pc,
            z.pc,
            a.epoch,
            z.epoch,
            a.d.source(),
            z.d.source(),
            a.d.bits,
            z.d.bits,
            a_raw[2],
            b_raw[0],
            c_raw[2],
            d_raw[0],
            a.tick,
            z.tick,
            a.normal,
            z.normal,
            r.cpu,
            r.irq,
            r.due,
            r.now,
            b.cycle,
            r.armed,
            r.arrived,
            e.cycle,
            a.rip,
            b.rip,
            e.rip,
            z.rip,
            a.rsp,
            a_raw[0], a_raw[1], a_raw[2],
            b_raw[0], b_raw[1], b_raw[2],
            c_raw[0], c_raw[1], c_raw[2],
            d_raw[0], d_raw[1], d_raw[2],
        );
    }
    Ok(())
}
