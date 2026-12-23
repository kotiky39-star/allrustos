//! Хостовая проверка фактических функций time::audit с подставным оборудованием.
//! Привилегированные инструкции и реальный планировщик здесь не исполняются.
#![allow(dead_code, unused_imports)]
extern crate self as abi;
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;
mod audit;
mod cpuset;
mod pm_sleep_plan;
mod reference;
mod sys;

#[macro_export]
macro_rules! serial_println {
    ($($arg:tt)*) => { println!($($arg)*) };
}

static MODE: OnceLock<String> = OnceLock::new();
static FAULT: OnceLock<String> = OnceLock::new();
static N: AtomicU32 = AtomicU32::new(0);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static START_TICKS: AtomicU64 = AtomicU64::new(0);
static NOW: AtomicU64 = AtomicU64::new(0);
static NORMAL: [AtomicU64; 4] = [const { AtomicU64::new(60) }; 4];
static ACK: [AtomicU64; 4] = [const { AtomicU64::new(10) }; 4];
static PID: AtomicU32 = AtomicU32::new(21);
static OWNER: AtomicU32 = AtomicU32::new(0);
static ALARM: AtomicU64 = AtomicU64::new(0);
static ACTIVE_AP: AtomicU32 = AtomicU32::new(0);
static WINDOW: AtomicU64 = AtomicU64::new(0);
static FIRED: AtomicBool = AtomicBool::new(false);
thread_local! {
    static CURRENT:Cell<u32>=const{Cell::new(0)};
    static IF:Cell<bool>=const{Cell::new(true)};
    static ACTOR:Cell<u32>=const{Cell::new(8)};
}
fn mode() -> &'static str {
    MODE.get().unwrap().as_str()
}
fn fault(name: &str) -> bool {
    FAULT.get().is_some_and(|x| x == name)
}
fn wall() -> u64 {
    NOW.load(SeqCst)
}
fn model_enter_hlt(slot: u32, allow_disarm: bool) {
    // Для каждого смоделированного HLT используем реальное условие входа в idle.
    // Проверка отказа может дополнительно указать, что точный таймер остался взведён.
    let disarmed = allow_disarm && precise::active() && interrupts::apic::oneshot::disarmed();
    audit::idle::model_halt(slot, disarmed);
}
fn advance(counts: u64) {
    let before = NOW.fetch_add(counts, SeqCst);
    let s = ACTIVE_AP.load(SeqCst);
    if s == 0 {
        return;
    }
    let periodic = mode() != "exact"
        && before * 100 / reference::HZ != (before + counts) * 100 / reference::HZ;
    if periodic
        || (fault("stray")
            && before >= WINDOW.load(SeqCst) + reference::HZ / 8
            && !FIRED.swap(true, SeqCst))
    {
        irq(s, 0x44, true);
        model_enter_hlt(s, true);    }
}
fn irq(slot: u32, v: u8, correct: bool) {
    let save = CURRENT.replace(slot);
    if v == 0x43 {
        ACK[slot as usize].fetch_add(1, SeqCst);
    }
    if v == 0x44 {
        NORMAL[slot as usize].fetch_add(1, SeqCst);
    }
    audit::note_irq(slot, v, if correct { audit::idle::model_rip() } else { 0 });
    CURRENT.set(save);
}
impl reference::Reference {
    pub fn open() -> Option<Self> {
        Some(Self {
            port: 0xb008,
            bits: 24,
        })
    }
    pub fn read(self) -> u32 {
        advance(25);
        (wall() as u32).wrapping_add(self.mask() - 1800) & self.mask()
    }
}
mod sync {
    pub struct SpinLock<T>(std::sync::Mutex<T>);
    impl<T> SpinLock<T> {
        pub const fn new(_name: &str, t: T) -> Self {
            Self(std::sync::Mutex::new(t))
        }
        pub fn lock(&self) -> std::sync::MutexGuard<'_, T> {
            self.0.lock().unwrap()
        }
    }
}
mod arch {
    pub mod cpu {
        use super::super::*;
        pub struct Leaf {
            pub ecx: u32,
        }
        pub fn cpuid(_: u32, _: u32) -> Leaf {
            Leaf {
                ecx: if mode() == "periodic" { 0 } else { 1 << 24 },
            }
        }
        pub fn irq_save() -> bool {
            IF.replace(false)
        }
        pub fn irq_restore(v: bool) {
            IF.set(v)
        }
        pub fn interrupts_enabled() -> bool {
            IF.get()
        }
        pub fn disable_interrupts() {
            IF.set(false)
        }
    }
    pub mod idt {
        #[derive(Default)]
        pub struct TrapFrame {
            pub rsi: u64,
            pub rdi: u64,
            pub rdx: u64,
            pub r8: u64,
            pub rax: u64,
            pub rip: u64,
            pub rsp: u64,
            pub kernel: bool,
        }
        impl TrapFrame {
            pub fn from_user(&self) -> bool {
                !self.kernel
            }
        }
    }
    pub mod percpu {
        use super::super::*;
        pub const CPU_SLOTS: usize = 4;
        pub struct PerCpu {
            pub cpu_id: u32,
            pub current_pid: AtomicU32,
            pub idle_pid: AtomicU32,
            pub context_switches: AtomicU64,
        }
        impl PerCpu {
            const fn slot(n: u32) -> Self {
                Self {
                    cpu_id: n,
                    current_pid: AtomicU32::new(n),
                    idle_pid: AtomicU32::new(n),
                    context_switches: AtomicU64::new(6),
                }
            }
            pub fn apic_id(&self) -> u32 {
                [7, 43, 320, 515][self.cpu_id as usize]
            }
        }
        static S: [PerCpu; 4] = [
            PerCpu::slot(0),
            PerCpu::slot(1),
            PerCpu::slot(2),
            PerCpu::slot(3),
        ];
        pub fn current() -> &'static PerCpu {
            &S[CURRENT.get() as usize]
        }
        pub fn apic_for_slot(slot: u32) -> Option<u32> {
            S.get(slot as usize).map(PerCpu::apic_id)
        }
        pub fn for_each_cpu(mut f: impl FnMut(&'static PerCpu)) {
            for pc in &S[..N.load(SeqCst) as usize] {
                f(pc)
            }
        }
    }
}
mod precise {
    use super::*;
    pub fn active() -> bool {
        mode() == "exact"
    }
    pub fn fenced() -> bool {
        false
    }
    pub fn epoch() -> u64 {
        EPOCH.load(SeqCst)
    }
    pub fn per_ms() -> u64 {
        reference::HZ
    }
    pub fn tsc() -> u64 {
        epoch() + wall() * 1000
    }
    pub fn normal_irqs(slot: u32) -> u64 {
        NORMAL[slot as usize].load(SeqCst)
    }
    pub fn bsp_irqs() -> u64 {
        START_TICKS.load(SeqCst)
            + if active() {
                0
            } else {
                wall() * 100 / reference::HZ
            }
    }
    pub fn arrival(_: u32) -> (u64, u64) {
        (
            if fault("unarmed") {
                0
            } else {
                ALARM.load(SeqCst)
            },
            tsc(),
        )
    }
}
mod interrupts {
    use super::*;
    pub const VECTOR_RESCHED: u8 = 0x43;
    pub const VECTOR_TIMER_AP: u8 = 0x44;
    pub const VECTOR_DEADLINE_TRIAL: u8 = 0x4a;
    pub const VECTOR_TIMER: u8 = 0x30;
    pub const IRQ_BASE: u8 = 0x20;
    pub fn resched_seen(s: u32) -> u64 {
        ACK[s as usize].load(SeqCst)
    }
    pub mod apic {
        pub mod oneshot {
            pub fn disarmed() -> bool {
                true
            }
        }
    }
}
mod smp {
    use super::*;
    pub fn is_ap_irq_ready(slot: u32) -> bool {
        slot > 0 && slot < N.load(SeqCst)
    }
    pub fn reschedule_cpu(slot: u32) {
        irq(slot, 0x43, true);
        model_enter_hlt(slot, !fault("armed-idle"));
        WINDOW.store(wall(), SeqCst);
        ACTIVE_AP.store(slot, SeqCst);
    }
}

mod scheduler {
    use super::*;
    pub use cpuset::CpuSet;
    pub fn online_mask() -> CpuSet {
        let mut m = CpuSet::EMPTY;
        for i in 0..N.load(SeqCst) {
            m.insert(i).unwrap();
        }
        m
    }
    pub fn current_pid() -> u32 {
        ACTOR.get()
    }
    pub fn task_kind(_: u32) -> Option<u8> {
        None
    }
    type Handle = (mpsc::Sender<()>, std::thread::JoinHandle<()>);
    static WORKER: Mutex<Option<Handle>> = Mutex::new(None);
    static WAIT_KEY: AtomicU64 = AtomicU64::new(0);
    thread_local! {
        static WAKE:Cell<Option<mpsc::Receiver<()>>>=const{Cell::new(None)};
        static PARK:Cell<Option<mpsc::Sender<()>>>=const{Cell::new(None)};
    }
    pub fn spawn_kernel_pinned(
        s: u32,
        _: &str,
        worker: extern "C" fn(u64),
        arg: u64,
    ) -> Result<u32, i64> {
        let (resume, rx) = mpsc::channel();
        let (parked, start) = mpsc::channel();
        let pid = PID.fetch_add(1, SeqCst);
        OWNER.store(pid, SeqCst);
        let join = std::thread::spawn(move || {
            CURRENT.set(s);
            ACTOR.set(pid);
            WAKE.set(Some(rx));
            PARK.set(Some(parked));
            worker(arg);
        });
        *WORKER.lock().unwrap() = Some((resume, join));
        start.recv_timeout(Duration::from_secs(2)).unwrap();
        Ok(pid)
    }
    pub fn wait_on(key: u64, still: impl FnOnce() -> bool) {
        assert!(still());
        WAIT_KEY.store(key, SeqCst);
        model_enter_hlt(CURRENT.get(), true);
        PARK.take().unwrap().send(()).unwrap();
        WAKE.take()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        if fault("wrong-worker") {
            ACTOR.set(500);
        }
    }
    pub fn wake_on_count(key: u64) -> usize {
        assert_eq!(key, WAIT_KEY.load(SeqCst));
        let s = ACTIVE_AP.swap(0, SeqCst);
        let (resume, join) = WORKER.lock().unwrap().take().unwrap();
        if s != 0 {
            irq(s, 0x43, !fault("no-hlt-return"));
        }
        resume.send(()).unwrap();
        join.join().unwrap();
        if s != 0 {
            model_enter_hlt(s, true);
        }
        if fault("multiple") { 2 } else { 1 }
    }
    pub fn wake_on(key: u64) {
        wake_on_count(key);
    }
}
mod process {
    use super::*;
    use arch::idt::TrapFrame;
    use sys::{SYS_GETPID, SYS_SLEEP};
    pub fn spawn_pm_sleep(s: u32) -> Result<u32, i64> {
        let pid = PID.fetch_add(1, SeqCst);
        if !audit::bind(pid, s) {
            return Err(1);
        }
        OWNER.store(pid, SeqCst);
        let prior = CURRENT.replace(s);
        let before = IF.replace(false);
        ACTOR.set(pid);
        for (i, ms) in pm_sleep_plan::REQUESTS_MS.into_iter().enumerate() {
            let mut f = TrapFrame {
                rsi: i as u64,
                rdi: ms,
                rdx: pm_sleep_plan::TAG,
                r8: u64::MAX,
                rax: SYS_GETPID,
                rip: 4000,
                rsp: 0x400000,
                kernel: fault("ring0"),
            };
            if fault("unrelated-user") {
                ACTOR.set(pid+1);
                assert!(audit::trap_in(&f).is_none());
                ACTOR.set(pid);
            }
            if let Some(nr) = audit::trap_in(&f) {
                f.rax = u64::from(pid);
                audit::trap_out(&f, nr);
            }
            advance(10);
            if i == 0 && fault("outside-wide-edge") {
                // В детерминированной модели это происходит после выхода из GETPID,
                // до самого входа в ловушку SYS_SLEEP.
                advance(reference::HZ / 1000);
            }
            f.rax = SYS_SLEEP;
            f.rip += 7;
            if fault("migrated-owner-frame") {
                CURRENT.set(s ^ 1);
            }
            let sleep = audit::trap_in(&f);
            CURRENT.set(s);
            if !fault("no-publish") {
                audit::waiting(pid);
            }
            if !fault("no-switch") {
                audit::switched(pid);
            }
            if precise::active() {
                let due = precise::tsc() + ms * precise::per_ms();
                ALARM.store(due, SeqCst);
                advance((ms * reference::HZ).div_ceil(1000) + 40);
                if !fault("no-irq") {
                    NORMAL[s as usize].fetch_add(1, SeqCst);
                }
                let w = if fault("wrong-cpu") { s ^ 1 } else { s };
                audit::expired(pid, w, precise::normal_irqs(s), due, precise::tsc());
            } else {
                advance((ms.div_ceil(10) * reference::HZ).div_ceil(100));
                audit::expired(pid, 0, 0, 0, 0);
            }
            if fault("no-return") {
                advance(reference::HZ / 500);
            }
            f.rax = if fault("eintr") { u64::MAX - 3 } else { 0 };
            if let Some(nr) = sleep {
                audit::trap_out(&f, nr);
            }
            advance(10);
            f.r8 = f.rax;
            f.rax = SYS_GETPID;
            f.rip += if fault("wrong-rip") { 11 } else { 10 };
            if fault("different-stack") {
                f.rsp += 32;
            }
            if !fault("no-reentry") {
                if let Some(nr) = audit::trap_in(&f) {
                    f.rax = u64::from(pid);
                    audit::trap_out(&f, nr);
                }
            }
        }
        ACTOR.set(8);
        IF.set(before);
        CURRENT.set(prior);
        Ok(pid)
    }
    pub fn wait(pid: Option<u32>) -> Result<(u32, i32), i64> {
        let who = OWNER.load(SeqCst);
        assert_eq!(Some(who), pid);
        Ok((who, if fault("exit") { 1 } else { 0 }))
    }
    pub fn kill(_: u32) -> Result<(), i64> {
        Ok(())
    }
}
#[test]
fn instrument() {
    let cfg = std::env::var("WP87_FIXTURE").unwrap();
    let mut parts = cfg.split('/');
    MODE.set(parts.next().unwrap().to_string()).unwrap();
    N.store(parts.next().unwrap().parse().unwrap(), SeqCst);
    EPOCH.store(parts.next().unwrap().parse().unwrap(), SeqCst);
    START_TICKS.store(parts.next().unwrap().parse().unwrap(), SeqCst);
    FAULT.set(parts.next().unwrap().to_string()).unwrap();
    for s in 1..N.load(SeqCst) {
        model_enter_hlt(s, true);
    }
    let commands = vec![(0, false)];
    #[cfg(not(feature = "wp87-edge-late"))]
    let commands = {
        let mut expanded = commands;
        for s in 1..N.load(SeqCst) {
            expanded.extend([(s, false), (s, true), (s, false)]);
        }
        expanded
    };
    for (s, idle) in commands {
        if idle && !precise::active() {
            ACTIVE_AP.store(s, SeqCst);
        }
        let result = audit::run(s, 87654321, idle);
        ACTIVE_AP.store(0, SeqCst);
        if let Err(reason) = result {
            println!("MODEL_REJECTION {reason}");
            assert!(audit::run(s, 87654321, idle).is_err());
            return;
        }
    }
    println!("MODEL_COMPLETE");
}
