//! Хостовая модель регистров, используемая и при полном моделировании загрузки.
//! Код ядра работает с моделями портов, CPUID, LAPIC и HPET.
#![allow(dead_code)]
extern crate self as abi;
use std::cell::{Cell, RefCell};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, Ordering},
};
#[path = "../abi/src/cpuset.rs"]
pub mod cpuset;
#[path = "../kernel/src/time/guard.rs"]
mod guard;
#[path = "../kernel/src/acpi/hpet.rs"]
pub mod hpet;
#[path = "../kernel/src/time/precise.rs"]
pub mod precise;
#[path = "../kernel/src/time/protocol.rs"]
mod protocol;
#[path = "../kernel/src/time/reference.rs"]
pub mod reference;
#[path = "../kernel/src/interrupts/apic/oneshot.rs"]
pub(crate) mod timer;
mod time {
    pub use crate::precise;
}
const HZ: u64 = 100;
const APICS: [u32; 4] = [7, 43, 320, 515];
const REG_LVT_TIMER: u64 = 0x320;
const REG_TIMER_INITIAL: u64 = 0x380;
const REG_TIMER_DIVIDE: u64 = 0x3e0;
const LVT_MASKED: u32 = 1 << 16;
const TIMER_PERIODIC: u32 = 1 << 17;
const DEADLINE: u32 = 2 << 17;
const CAP: u32 = 0x8086_a201;
const EXPECT_BOUNDED_RECAPTURE: bool = true;
#[macro_export]
macro_rules! serial_println{($($arg:tt)*)=>{{println!($($arg)*);}};}
#[macro_export]
macro_rules! log_warn{($($arg:tt)*)=>{{println!($($arg)*);}};}
struct Cfg {
    n: usize,
    case: String,
}
static CONFIG: OnceLock<Cfg> = OnceLock::new();
fn count() -> usize {
    CONFIG.get().map_or(2, |c| c.n)
}
fn fault(name: &str) -> bool {
    CONFIG.get().is_some_and(|c| c.case == name)
}
#[derive(Clone, Copy)]
struct Local {
    lvt: u32,
    divider: u32,
    initial: u32,
    due: u64,
    last: u64,
    saved: Option<timer::Saved>,
    writes: u32,
    pending: u32,
}
impl Local {
    fn new(i: usize) -> Self {
        Self {
            lvt: TIMER_PERIODIC | if i == 0 { 0x30 } else { 0x44 },
            divider: 3,
            initial: 120000,
            due: 0,
            last: 0,
            saved: None,
            writes: 0,
            pending: 0,
        }
    }
}
thread_local! {
    static LOCAL:RefCell<[Local;4]>=RefCell::new(std::array::from_fn(Local::new));
    static CPU:Cell<usize>=const{Cell::new(0)};
    static IF:Cell<bool>=const{Cell::new(false)};
    static PM:Cell<u64>=Cell::new((1<<24)-50000
        + if fault("shared-capture-pm-wrap") { (1<<24)-3000-533_141 } else { 0 });
    static CLOCK:Cell<u64>=const{Cell::new(0)};
    static HP:Cell<u64>=const{Cell::new(0xfffff000)};
    static CFG:Cell<u32>=Cell::new(u32::from(fault("running-hpet")));
    static SAW_NORMAL:Cell<bool>=const{Cell::new(false)};
    static RESTORED_READS:Cell<u32>=const{Cell::new(0)};
    static CAPTURE_PERTURBATION:Cell<u8>=const{Cell::new(0)};
    static CAPTURE_APPLICATIONS:Cell<u32>=const{Cell::new(0)};
    static FAKE_PM_ADVANCE:Cell<u64>=const{Cell::new(0)};
    static LAST_HPET_LOW:Cell<u64>=const{Cell::new(0)};
    static WIDE_LOWER:Cell<u64>=const{Cell::new(0)};
    static WIDE_UPPER:Cell<u64>=const{Cell::new(0)};
    static WIDE_PM:Cell<u32>=const{Cell::new(0)};
    static RETRY_LOWER:Cell<u64>=const{Cell::new(0)};
    static RETRY_PM:Cell<u32>=const{Cell::new(0)};
    static NEXT:Cell<u64>=const{Cell::new(35_800_000)};
    static TICKS:Cell<u64>=const{Cell::new(12)};
}
fn id() -> u32 {
    APICS[CPU.get()]
}
fn local<T>(f: impl FnOnce(&mut Local) -> T) -> T {
    LOCAL.with_borrow_mut(|v| f(&mut v[CPU.get()]))
}
fn periodic_ticks() -> u64 {
    TICKS.get()
}
#[derive(Clone, Copy)]
struct Lapic;
fn lapic() -> Option<Lapic> {
    Some(Lapic)
}
impl Lapic {
    fn read32(self, r: u64) -> u32 {
        local(|m| match r {
            REG_LVT_TIMER => m.lvt,
            REG_TIMER_DIVIDE => m.divider,
            REG_TIMER_INITIAL => m.initial,
            0x120 | 0x110 | 0x210 | 0x220 => m.pending,
            _ => panic!("reserved register {r:x}"),
        })
    }
    fn write32(self, r: u64, v: u32) {
        assert!(!IF.get());
        local(|m| {
            m.writes += 1;
            if fault("broken-restore") && CPU.get() == 1 && v == 120000 {
                return;
            }
            match r {
                REG_LVT_TIMER => m.lvt = v,
                REG_TIMER_DIVIDE => m.divider = v,
                REG_TIMER_INITIAL => m.initial = v,
                _ => unreachable!(),
            }
        });
    }
}
mod arch {
    pub mod cpu {
        use super::super::*;
        pub fn watchdog_pause() {
            // The model advances on register reads, not host wall time.
            assert!(IF.get() && precise::fenced() && CPU.get() == 0);
        }
        pub fn irq_save() -> bool {
            IF.replace(false)
        }
        pub fn irq_restore(v: bool) {
            IF.set(v);
            if v && CPU.get() == 0 && precise::fenced() {
                service_aps();
            }
        }
        pub fn interrupts_enabled() -> bool {
            IF.get()
        }
        pub fn enable_interrupts() {
            IF.set(true);
        }
        pub fn disable_interrupts() {
            IF.set(false);
        }
        pub fn halt_forever() -> ! {
            panic!("quarantine");
        }
        pub fn simulated_tsc() -> u64 {
            CLOCK.get()
                + if CPU.get() == 1 && fault("skew") {
                    2_000_000
                } else {
                    0
                }
        }
        #[derive(Default)]
        pub struct Leaf {
            pub eax: u32,
            pub ebx: u32,
            pub ecx: u32,
            pub edx: u32,
        }
        pub fn cpuid(leaf: u32, _: u32) -> Leaf {
            let cap = !(fault("unsupported") && CPU.get() == 1 || fault("forced-periodic"));
            match leaf {
                1 => Leaf {
                    ecx: (u32::from(cap) << 24) | (1 << 31),
                    edx: (1 << 4) | (1 << 5) | (1 << 9),
                    ..Leaf::default()
                },
                0x40000000 => Leaf {
                    ebx: 0x4b4d564b,
                    ecx: 0x564b4d56,
                    edx: 77,
                    ..Leaf::default()
                },
                0x80000000 => Leaf {
                    eax: 0x80000007,
                    ..Leaf::default()
                },
                0x80000007 => Leaf {
                    edx: 1 << 8,
                    ..Leaf::default()
                },
                _ => unreachable!(),
            }
        }
        /// # Safety
        /// Смоделированный регистр — локальное для потока число. Вызывающий код должен владеть моделью CPU.
        pub unsafe fn rdmsr(r: u32) -> u64 {
            assert_eq!(r, 0x6e0);
            local(|m| m.due)
        }
        /// # Safety
        /// Код должен владеть моделью таймера при IF=0. Инструкция работы с MSR не выполняется.
        pub unsafe fn wrmsr(r: u32, v: u64) {
            assert!(!IF.get() && r == 0x6e0);
            local(|m| {
                assert_eq!(m.lvt & (3 << 17), DEADLINE);
                m.writes += 1;
                if !(CPU.get() == 1 && fault("ignored-msr")) {
                    m.due = v;
                }
            })
        }
    }
    pub mod percpu {
        use super::super::*;
        pub const CPU_SLOTS: usize = 4;
        pub struct Pc {
            pub cpu_id: u32,
            pub need_resched: AtomicBool,
        }
        impl Pc {
            const fn new(i: u32) -> Self {
                Self {
                    cpu_id: i,
                    need_resched: AtomicBool::new(true),
                }
            }
            pub fn apic_id(&self) -> u32 {
                APICS[self.cpu_id as usize]
            }
        }
        static P: [Pc; 4] = [Pc::new(0), Pc::new(1), Pc::new(2), Pc::new(3)];
        pub fn current() -> &'static Pc {
            &P[CPU.get()]
        }
        pub fn apic_for_slot(s: u32) -> Option<u32> {
            APICS.get(s as usize).copied()
        }
    }
}
mod scheduler {
    use super::*;
    pub fn online_mask() -> cpuset::CpuSet {
        let mut s = cpuset::CpuSet::EMPTY;
        for i in 0..count() {
            s.insert(i as u32).unwrap();
        }
        s
    }
    pub fn boot_idle_only() -> bool {
        true
    }
    pub fn on_deadline(_: u64) {
        panic!("dispatch while fenced")
    }
}
mod interrupts {
    pub const VECTOR_TIMER: u8 = 0x30;
    pub const VECTOR_TIMER_AP: u8 = 0x44;
    pub const VECTOR_DEADLINE_TRIAL: u8 = 0x4a;
    #[derive(PartialEq)]
    pub enum TimerSource {
        LocalApic,
    }
    pub fn timer_source() -> TimerSource {
        TimerSource::LocalApic
    }
    pub mod apic {
        pub(crate) use crate::timer as oneshot;
        pub fn id() -> u32 {
            crate::id()
        }
    }
}
mod smp {
    pub fn admit() {
        assert!(crate::precise::fenced());
        println!("SMP: {} CPUs online", crate::count());
    }
}
mod acpi {
    use super::*;
    pub(crate) use crate::hpet;
    pub struct Cpus {
        pub truncated: bool,
    }
    impl Cpus {
        pub fn as_slice(&self) -> &[u32] {
            &APICS[..count()]
        }
    }
    pub struct Info {
        pub cpus: Cpus,
        pub oem: [u8; 6],
        pub hpet: Option<Result<hpet::Descriptor, hpet::Reject>>,
    }
    pub fn info() -> Option<Info> {
        let mut t = [0u8; 56];
        t[..4].copy_from_slice(b"HPET");
        t[4] = 56;
        t[8] = 1;
        t[36..40].copy_from_slice(&CAP.to_le_bytes());
        t[44..52].copy_from_slice(&hpet::PC_BASE.to_le_bytes());
        Some(Info {
            cpus: Cpus { truncated: false },
            oem: *b"BOCHS ",
            hpet: Some(hpet::descriptor(&t)),
        })
    }
}
mod memory {
    pub mod paging {
        pub fn boot_uc_hhdm_window(base: u64, len: u64) -> Option<u64> {
            assert_eq!(len, 0x400);
            (!crate::fault("no-uc")).then_some(base)
        }
    }
}
mod volatile {
    use super::*;
    pub struct Mmio;
    impl Mmio {
        /// # Safety
        /// Допустим только адрес модели HPET. Указатель не создаётся и не разыменовывается.
        pub unsafe fn new(base: u64) -> Self {
            assert_eq!(base, hpet::PC_BASE);
            Self
        }
        pub fn read32(&self, off: u64) -> u32 {
            assert_eq!(CPU.get(), 0);
            if off == 0xf0 {
                let v = CAPTURE_PERTURBATION.replace(0);
                if v != 0 {
                    if v != 7 {
                        CAPTURE_APPLICATIONS.set(CAPTURE_APPLICATIONS.get() + 1);
                    }
                    match v {
                        // После уже возвращённого PM обе модели часов идут вперёд.
                        1 | 5 => {
                            let traced = v == 5
                                || fault("shared-capture-pause")
                                || fault("shared-capture-pm-wrap");
                            if traced {
                                WIDE_LOWER.set(LAST_HPET_LOW.get());
                                WIDE_PM.set((PM.get() as u32) & ((1 << 24) - 1));
                            }
                            HP.set(HP.get() + 150_000);
                            PM.set(PM.get() + 5_369);
                            CLOCK.set(CLOCK.get() + 5_369_000);
                            if traced {
                                WIDE_UPPER.set(HP.get());
                                CAPTURE_PERTURBATION.set(if v == 5 { 6 } else { 7 });
                            }
                        }
                        // Постоянный сдвиг только HPET: узкая перепроверка
                        // не должна замаскировать испорченные часы.
                        2 => HP.set(HP.get() + 150_000),
                        // Непрерывный счётчик HPET пошёл назад.
                        3 => HP.set(HP.get() - 20_000),
                        // Пара настолько широка, что новый захват запрещён.
                        4 => {
                            HP.set(HP.get() + 250_000);
                            PM.set(PM.get() + 8_949);
                            CLOCK.set(CLOCK.get() + 8_949_000);
                        }
                        6 => {
                            // Откат между захватами: новая нижняя граница
                            // ещё выше прежнего принятого HPET, но ниже
                            // уже наблюдённой верхней границы широкой пары.
                            HP.set(HP.get() - 40_000);
                            RETRY_LOWER.set(HP.get());
                        }
                        7 => RETRY_LOWER.set(HP.get()),
                        _ => unreachable!(),
                    }
                }
            }
            if off == 0xf0 && !IF.get() && !fault("stopped-hpet") {
                HP.set(HP.get() + 1000);
                PM.set(PM.get() + 36);
                CLOCK.set(CLOCK.get() + 36_000);
            }
            match off {
                0 => CAP,
                4 => 10_000_000,
                0x10 => CFG.get(),
                0x20 => 0,
                0xf0 => {
                    let h = HP.get();
                    LAST_HPET_LOW.set(h);
                    h as u32
                }
                0xf4 => (HP.get() >> 32) as u32,
                0x100 | 0x120 | 0x140 => {
                    if fault("busy-hpet") {
                        4
                    } else {
                        0
                    }
                }
                _ => panic!("HPET register {off:x}"),
            }
        }
        pub fn write32(&self, off: u64, val: u32) {
            assert_eq!(off, 0x10);
            assert!(val <= 1 && CPU.get() == 0 && precise::fenced());
            assert!(!fault("busy-hpet") && !fault("running-hpet"));
            if !(val == 0 && fault("close-denied")) {
                CFG.set(val);
            }
        }
    }
}

fn service_aps() {
    assert!(IF.get() && CPU.get() == 0);
    let mode = local(|m| m.lvt);
    for i in 1..count() {
        if i == 1 && fault("ack-timeout") && mode == DEADLINE | 0x44 {
            continue;
        }
        CPU.set(i);
        let (mut last, mut saved) = local(|m| (m.last, m.saved));
        precise::poll_command(&mut last, &mut saved);
        local(|m| {
            m.last = last;
            m.saved = saved;
        });
        CPU.set(0);
    }
}
impl reference::Reference {
    pub fn open() -> Option<Self> {
        Some(Self {
            port: 0xb008,
            bits: 24,
        })
    }
    pub fn read(self) -> u32 {
        assert_eq!(CPU.get(), 0);
        CLOCK.set(CLOCK.get() + 5000);
        let mode = local(|m| m.lvt);
        let trial = mode == DEADLINE | 0x4a;
        let mut delayed = false;
        let experimental = [
            "shared-capture-pause",
            "shared-capture-pm-wrap",
            "hpet-only-step",
            "hpet-backwards",
            "two-capture-pauses",
            "pm-large-gap",
            "capture-too-wide",
            "narrow-rate-drift",
            "definite-wide-disagreement",
            "uncertain-then-pm-regresses",
            "spaced-capture-pauses",
            "uncertain-then-hpet-backwards",
        ]
        .into_iter()
        .any(fault);
        let mut extra_rate = 0;
        if fault("rollback-capture-gap") || experimental {
            if mode == DEADLINE | 0x44 {
                SAW_NORMAL.set(true);
            }
            if SAW_NORMAL.get() && mode == TIMER_PERIODIC | 0x30 {
                let seq = RESTORED_READS.get() + 1;
                RESTORED_READS.set(seq);
                // Перед чтением HPET модель сдвигает только вторую границу пары.
                // Освобождать задачи на таком отсчёте по-прежнему нельзя.
                delayed = fault("rollback-capture-gap") && seq == 55_000;
                if experimental
                    && (seq == 55_000
                        || (seq == 55_001 && fault("two-capture-pauses"))
                        || (seq == 55_100 && fault("spaced-capture-pauses")))
                {
                    if fault("pm-large-gap") {
                        // Разрыв обоих часов до возвращённого PM: 130 мс.
                        PM.set(PM.get() + 465_341);
                        HP.set(HP.get() + 13_000_000);
                        CLOCK.set(CLOCK.get() + 465_341_000);
                        CAPTURE_APPLICATIONS.set(CAPTURE_APPLICATIONS.get() + 1);
                    } else if !fault("narrow-rate-drift") {
                        if fault("definite-wide-disagreement") {
                            FAKE_PM_ADVANCE.set(35_795);
                        } else if fault("uncertain-then-pm-regresses") {
                            // Отклонённая широкая пара ещё правдоподобна,
                            // но следующий PM идёт назад относительно неё.
                            FAKE_PM_ADVANCE.set(8_949);
                        }
                        let kind = if fault("hpet-only-step") {
                            2
                        } else if fault("hpet-backwards") {
                            3
                        } else if fault("capture-too-wide") {
                            4
                        } else if fault("uncertain-then-hpet-backwards") {
                            5
                        } else {
                            1
                        };
                        CAPTURE_PERTURBATION.set(kind);
                    }
                }
                if fault("narrow-rate-drift") && seq >= 55_000 {
                    // Закрытие одной узкой пары занимает около 1.5 мкс;
                    // ошибка HPET накапливается в течение следующих опросов.
                    extra_rate = 15;
                    if seq == 55_000 {
                        CAPTURE_APPLICATIONS.set(CAPTURE_APPLICATIONS.get() + 1);
                    }
                }
            }
        }
        if !fault("stopped-pm") && !(fault("stalled-trial") && trial) {
            PM.set(PM.get() + 5);
        }
        if IF.get() && precise::fenced() {
            if CFG.get() == 1 {
                if fault("regression") && trial {
                    HP.set(1);
                } else if fault("lost-hpet") && trial {
                } else if fault("full-wrap") && trial {
                    HP.set(HP.get() + 468_700_000);
                } else {
                    HP.set(HP.get() + 140 + extra_rate + if delayed { 150_000 } else { 0 });
                }
            }
            let tick = CLOCK.get() >= NEXT.get();
            if tick {
                NEXT.set(NEXT.get() + 35_800_000);
            }
            for i in 0..count() {
                CPU.set(i);
                let (reg, due) = local(|m| (m.lvt, m.due));
                if reg & LVT_MASKED != 0 {
                    continue;
                }
                let vector = reg as u8;
                if tick && reg & (3 << 17) == TIMER_PERIODIC {
                    if i == 0 {
                        TICKS.set(TICKS.get() + 1);
                        precise::periodic_irq();
                    } else if !(i == 1 && fault("dead-periodic")) {
                        assert!(precise::vector(vector));
                    }
                }
                if due == 0 || CLOCK.get() < due {
                    continue;
                }
                local(|m| m.due = 0);
                if i == 1 {
                    if vector == 0x4a && fault("trial-lost") {
                        continue;
                    }
                    if vector == 0x44
                        && ["normal-lost", "dead-periodic", "broken-restore"]
                            .into_iter()
                            .any(fault)
                    {
                        continue;
                    }
                    if vector == 0x44 && fault("wrong-vector") {
                        assert!(precise::vector(0x4a));
                        continue;
                    }
                }
                assert!(precise::vector(vector));
            }
            CPU.set(0);
        }
        let now = (PM.get() + FAKE_PM_ADVANCE.replace(0)) as u32 & self.mask();
        if RETRY_LOWER.get() != 0 && RETRY_PM.get() == 0 {
            RETRY_PM.set(now);
        }
        now
    }
}
fn run_boot() {
    let result = std::panic::catch_unwind(precise::before_tasks);
    if fault("uncertain-then-hpet-backwards")
        || fault("shared-capture-pause")
        || fault("shared-capture-pm-wrap")
    {
        let lower = WIDE_LOWER.get();
        let upper = WIDE_UPPER.get();
        let retry = RETRY_LOWER.get();
        let pm1 = WIDE_PM.get();
        let pm2 = RETRY_PM.get();
        println!(
            "watch-model chronology: wide_lo={lower} wide_hi={upper} retry_lo={retry} pm1={pm1} pm2={pm2}"
        );
        assert_eq!(upper - lower, 150_140);
        assert!(
            reference::Reference {
                port: 0xb008,
                bits: 24
            }
            .delta(pm1, pm2)
                <= reference::HZ / 8
        );
        if fault("uncertain-then-hpet-backwards") {
            assert!(lower < retry && retry + 40_000 == upper);
        } else {
            assert_eq!(retry, upper);
            if fault("shared-capture-pm-wrap") {
                assert!(pm1 > pm2 && pm1 > (1 << 24) - 6000 && pm2 < 6000);
            }
        }
    }
    let clocks_fail = [
        "hpet-only-step",
        "hpet-backwards",
        "two-capture-pauses",
        "pm-large-gap",
        "capture-too-wide",
        "narrow-rate-drift",
        "definite-wide-disagreement",
        "uncertain-then-pm-regresses",
        "spaced-capture-pauses",
        "uncertain-then-hpet-backwards",
    ]
    .into_iter()
    .any(fault)
        || ((fault("shared-capture-pause") || fault("shared-capture-pm-wrap"))
            && !EXPECT_BOUNDED_RECAPTURE);
    let quarantined = clocks_fail
        || [
            "lost-hpet",
            "close-denied",
            "regression",
            "full-wrap",
            "stalled-trial",
            "rollback-capture-gap",
            "dead-periodic",
            "broken-restore",
        ]
        .into_iter()
        .any(fault);
    if quarantined {
        let err = result.expect_err("incorrect release");
        assert_eq!(err.downcast_ref::<&str>(), Some(&"quarantine"));
        assert!(!precise::active() && precise::fenced());
    } else {
        result.unwrap();
    }
    if CAPTURE_APPLICATIONS.get() != 0 {
        println!("watch-model injected={}", CAPTURE_APPLICATIONS.get());
    }
    let unchanged = [
        "skew",
        "unsupported",
        "stopped-pm",
        "forced-periodic",
        "busy-hpet",
        "no-uc",
        "stopped-hpet",
    ]
    .into_iter()
    .any(fault);
    let exact = (fault("exact") || fault("running-hpet")) && !cfg!(feature = "wp87-rollback");
    assert_eq!(precise::active(), exact);
    assert_eq!(precise::epoch() != 0, exact);
    if exact {
        assert_eq!(precise::per_ms(), reference::HZ);
        assert!(precise::uptime() >= 120);
        assert_eq!(precise::after_ms(1) - precise::tsc(), reference::HZ);
    }
    assert_eq!(
        CFG.get(),
        u32::from(fault("running-hpet") || fault("close-denied"))
    );
    for i in 0..count() {
        CPU.set(i);
        local(|m| {
            assert_eq!(m.writes == 0, unchanged);
            if exact {
                assert_eq!(m.lvt, DEADLINE | LVT_MASKED | 0x44);
                assert_eq!(m.initial, 0);
            } else {
                assert_eq!(m.lvt, Local::new(i).lvt);
                if i != 1 || !fault("broken-restore") {
                    assert_eq!(m.initial, 120000);
                }
            }
            assert_eq!(m.divider, 3);
            assert_eq!(m.due, 0);
        });
    }
    CPU.set(0);
    if precise::fenced() && !quarantined {
        precise::release();
        assert!(!precise::fenced());
        assert!(!arch::percpu::current().need_resched.load(Ordering::Relaxed));
    }
}
#[test]
fn independent_timer_boot() {
    if let Ok(input) = std::env::var("WP87_HOST_SCENARIO") {
        let (n, case) = input.split_once('/').unwrap();
        assert!(
            CONFIG
                .set(Cfg {
                    n: n.parse().unwrap(),
                    case: case.to_string()
                })
                .is_ok()
        );
        run_boot();
        return;
    }
    let cases = [
        "exact",
        "running-hpet",
        "forced-periodic",
        "skew",
        "unsupported",
        "stopped-pm",
        "ignored-msr",
        "trial-lost",
        "normal-lost",
        "wrong-vector",
        "stalled-trial",
        "ack-timeout",
        "dead-periodic",
        "broken-restore",
        "busy-hpet",
        "no-uc",
        "stopped-hpet",
        "lost-hpet",
        "close-denied",
        "regression",
        "full-wrap",
        "rollback-capture-gap",
    ];
    for n in [2, 4] {
        for case in cases {
            if case == "rollback-capture-gap" && !cfg!(feature = "wp87-rollback") {
                continue;
            }
            let tag = format!("{n}/{case}");
            let r = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "independent_timer_boot", "--nocapture"])
                .env("WP87_HOST_SCENARIO", &tag)
                .output()
                .unwrap();
            let text = String::from_utf8(r.stdout).unwrap();
            assert!(
                r.status.success() && text.contains("1 passed"),
                "{tag} {text} {}",
                String::from_utf8_lossy(&r.stderr)
            );
            let expected = match case {
                "forced-periodic" | "stopped-pm" | "busy-hpet" | "no-uc" | "stopped-hpet" => None,
                "unsupported" | "skew" => Some("result=Unchanged"),
                "stalled-trial"
                | "lost-hpet"
                | "regression"
                | "full-wrap"
                | "dead-periodic"
                | "broken-restore"
                | "close-denied"
                | "rollback-capture-gap" => Some("QUARANTINE"),
                "exact" | "running-hpet" if !cfg!(feature = "wp87-rollback") => {
                    Some("result=Exact")
                }
                _ => Some("result=Restored"),
            };
            if let Some(word) = expected {
                assert!(text.contains(word), "{tag} {text}");
            } else {
                assert!(!text.contains("wp87boot:"));
            }
            let diagnostics: Vec<_> = text
                .lines()
                .filter_map(|line| line.split_once("qahwatchdiag:").map(|(_, diag)| diag))
                .collect();
            let reason = match case {
                "rollback-capture-gap" => {
                    Some(("phase=restore-cadence command=None", "ClockDisagreement"))
                }
                "close-denied" => Some(("phase=finish command=None", "HpetClose")),
                _ => None,
            };
            if let Some((phase, reason)) = reason {
                assert_eq!(diagnostics.len(), 1, "{tag} {text}");
                let row = diagnostics[0];
                assert!(
                    row.contains(phase) && row.contains(&format!("first_reason={reason}")),
                    "{tag} {text}"
                );
                assert!(
                    row.contains("prev_hpet=")
                        && row.contains("prev_pm=")
                        && row.contains("polls_left="),
                    "{row}"
                );
                if case == "rollback-capture-gap" {
                    assert!(
                        row.contains("rejected_hpet=Some(") && row.contains("rejected_pm=Some("),
                        "{row}"
                    );
                    assert!(
                        text.contains("good=false closed=true") && !text.contains("wp87restore:"),
                        "{tag} {text}"
                    );
                }
                println!("host-only {tag} diagnostic:{row}");
            } else if matches!(case, "exact" | "running-hpet") {
                assert!(diagnostics.is_empty(), "{tag} {text}");
            }
            println!("host-only {tag} => {expected:?}");
        }
    }
}
#[test]
fn owner_and_register_contract() {
    for s in 0..4 {
        CPU.set(s);
        let image = timer::snapshot(s as u32).unwrap();
        CPU.set((s + 1) % 4);
        assert!(!image.probe(true, 5000));
        CPU.set(s);
        IF.set(true);
        assert!(!image.restore());
        assert!(timer::snapshot(s as u32).is_none());
        IF.set(false);
        assert!(image.probe(true, 5000));
        assert!(!timer::delivered(0x4a));
        local(|m| m.due = 0);
        assert!(timer::delivered(0x4a));
        assert!(image.disarm());
        assert!(timer::rearm(Some(99)));
        assert!(image.restore() && image.periodic());
        local(|m| m.pending = u32::MAX);
        assert!(!image.periodic());
        local(|m| m.pending = 0);
    }
}

#[test]
fn watchdog_pair_hypotheses() {
    if !cfg!(feature = "wp87-rollback") {
        return;
    }
    // В каждой конфигурации исполняется сторонняя копия тех же реальных
    // Guard, Boot и protocol, а не переописанный классификатор.
    let cases = [
        ("shared-capture-pause", "ClockDisagreement", 1, None),
        ("shared-capture-pm-wrap", "ClockDisagreement", 1, None),
        (
            "hpet-only-step",
            "ClockDisagreement",
            1,
            Some("ClockDisagreement"),
        ),
        ("hpet-backwards", "HpetBackward", 1, Some("HpetBackward")),
        (
            "two-capture-pauses",
            "ClockDisagreement",
            1,
            Some("CaptureWidth"),
        ),
        ("pm-large-gap", "PmGap", 1, Some("PmGap")),
        (
            "capture-too-wide",
            "ClockDisagreement",
            1,
            Some("CaptureWidth"),
        ),
        (
            "narrow-rate-drift",
            "ClockDisagreement",
            1,
            Some("ClockDisagreement"),
        ),
        (
            "definite-wide-disagreement",
            "ClockDisagreement",
            1,
            Some("ClockDisagreement"),
        ),
        (
            "uncertain-then-pm-regresses",
            "ClockDisagreement",
            1,
            Some("PmGap"),
        ),
        (
            "spaced-capture-pauses",
            "ClockDisagreement",
            1,
            Some("CaptureWidth"),
        ),
        (
            "uncertain-then-hpet-backwards",
            "HpetBackward",
            2,
            Some("HpetBackward"),
        ),
    ];
    for n in [2, 4] {
        for (case, direct_reason, direct_applied, bracket_reason) in cases {
            let tag = format!("{n}/{case}");
            let r = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "independent_timer_boot", "--nocapture"])
                .env("WP87_HOST_SCENARIO", &tag)
                .output()
                .unwrap();
            let text = String::from_utf8(r.stdout).unwrap();
            assert!(
                r.status.success(),
                "{tag} {text} {}",
                String::from_utf8_lossy(&r.stderr)
            );
            let (reason, count) = if EXPECT_BOUNDED_RECAPTURE {
                (
                    bracket_reason,
                    if [
                        "two-capture-pauses",
                        "spaced-capture-pauses",
                        "uncertain-then-hpet-backwards",
                    ]
                    .contains(&case)
                    {
                        2
                    } else {
                        1
                    },
                )
            } else {
                (Some(direct_reason), direct_applied)
            };
            assert!(
                text.contains(&format!("watch-model injected={count}")),
                "{tag} {text}"
            );
            if let Some(reason) = reason {
                assert!(
                    text.contains("QUARANTINE") && !text.contains("result=Restored"),
                    "{tag} {text}"
                );
                let matching: Vec<_> = text
                    .lines()
                    .filter(|l| l.contains("qahwatchdiag:"))
                    .collect();
                assert_eq!(matching.len(), 1, "{tag} {text}");
                assert!(
                    matching[0].contains(&format!("first_reason={reason}")),
                    "{tag} {text}"
                );
                assert!(
                    matching[0].contains("phase=restore-cadence"),
                    "{tag} {text}"
                );
                println!(
                    "{tag}: rejected ({reason}), model perturbations={count}; {}",
                    matching[0]
                );
            } else {
                assert!(
                    text.contains("result=Restored") && !text.contains("qahwatchdiag:"),
                    "{tag} {text}"
                );
                let rows: Vec<_> = text
                    .lines()
                    .filter(|l| l.contains("wp87restore:"))
                    .collect();
                assert_eq!(rows.len(), n, "{tag} {text}");
                assert!(
                    rows.iter().all(|l| l.ends_with("valid=true")),
                    "{tag} {text}"
                );
                println!("{tag}: restored all {n} slots after one common-clock pause");
            }
        }
    }
}
