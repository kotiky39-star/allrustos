// Адаптировано из исходного стенда SleepWake-b79; подключается из wp87_native.py.
use sleep_wake::{Outcome as SleepOutcome, Wake as NativeWake};
use std::collections::BTreeMap;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
type Pid = u32;
type TaskKind = u32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaskState {
    Running,
    Ready,
    Sleeping(u64),
    BlockedWait,
    BlockedKeyboard,
    BlockedOn(u64),
    BlockedOnUntil(u64, u64),
    Zombie(i32),
}
pub struct Task {
    pid: Pid,
    state: TaskState,
    is_idle: bool,
    killed: bool,
    kill_code: i32,
    blocked: u64,
    pending: u64,
    actions: [signal::SigAction; signal::NSIG],
    kind: u32,
    home_cpu: u32,
    cpu_ticks: u64,
    slice: u32,
    native_wake: NativeWake,
    alarm: alarm::Alarm,
    #[cfg(feature = "wp87-exact")]
    sleep_tsc: u64,
    #[cfg(feature = "wp87-exact")]
    run: deadline::policy::Run,
}
struct Scheduler {
    tasks: BTreeMap<u32, Task>,
}
struct Lock(Mutex<Option<Scheduler>>);
impl Lock {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Scheduler>> {
        self.0.lock().unwrap()
    }
}
static SCHED: Lock = Lock(Mutex::new(None));
static WAKES: AtomicU32 = AtomicU32::new(0);
static IPIS: AtomicU32 = AtomicU32::new(0);
static TICKS: AtomicU64 = AtomicU64::new(25);
static IRQ: AtomicBool = AtomicBool::new(true);
static SCHEDULED: AtomicU32 = AtomicU32::new(0);
static ON_AP: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicU64 = AtomicU64::new(0);
static FAKE_TSC: AtomicU64 = AtomicU64::new(250_000);
static CASE: AtomicUsize = AtomicUsize::new(0);
mod percpu {
    use super::*;
    pub struct Cpu {
        pub cpu_id: u32,
        pub current_pid: AtomicU32,
        pub need_resched: AtomicBool,
    }
    static PC: Cpu = Cpu {
        cpu_id: 0,
        current_pid: AtomicU32::new(7),
        need_resched: AtomicBool::new(false),
    };
    static TARGET: Cpu = Cpu {
        cpu_id: 1,
        current_pid: AtomicU32::new(0),
        need_resched: AtomicBool::new(false),
    };
    pub fn current() -> &'static Cpu {
        if ON_AP.load(Ordering::SeqCst) {
            &TARGET
        } else {
            &PC
        }
    }
}
mod cpu {
    use super::*;
    pub fn irq_save() -> bool {
        IRQ.swap(false, Ordering::SeqCst)
    }
    pub fn irq_restore(saved: bool) {
        IRQ.store(saved, Ordering::SeqCst)
    }
}
mod smp {
    use super::*;
    pub fn reschedule_cpu(_: u32) {
        IPIS.fetch_add(1, Ordering::SeqCst);
    }
}
mod scheduler {
    pub(crate) use super::{SleepOutcome, sleep_native};
}
mod errno {
    pub const EINTR: i64 = 4;
}
fn enqueue_wake(_: u32, _: u32, _: bool) -> bool {
    WAKES.fetch_add(1, Ordering::SeqCst);
    true
}
const BIT: u64 = 1 << (signals::SIGUSR1 - 1);
const N: i64 = -errno::EINTR;
fn boot(mode: usize, masked: bool, handler: u64) {
    ON_AP.store(false, Ordering::SeqCst);
    FAKE_TSC.store(250_000, Ordering::SeqCst);
    ARMED.store(0, Ordering::SeqCst);
    let mut actions = [signal::SigAction {
        handler: 0,
        mask: 0,
    }; signal::NSIG];
    actions[(signals::SIGUSR1 - 1) as usize].handler = handler;
    let t = Task {
        pid: 7,
        state: TaskState::Running,
        is_idle: false,
        killed: false,
        kill_code: 0,
        blocked: if masked { BIT } else { 0 },
        pending: 0,
        actions,
        kind: 1,
        home_cpu: 1,
        cpu_ticks: 0,
        slice: 3,
        native_wake: NativeWake::Off,
        alarm: alarm::Alarm::DISARMED,
        #[cfg(feature = "wp87-exact")]
        sleep_tsc: 0,
        #[cfg(feature = "wp87-exact")]
        run: deadline::policy::Run::default(),
    };
    let mut tasks = BTreeMap::new();
    tasks.insert(7, t);
    *SCHED.lock() = Some(Scheduler { tasks });
    CASE.store(mode, Ordering::SeqCst);
    WAKES.store(0, Ordering::SeqCst);
    IPIS.store(0, Ordering::SeqCst);
    TICKS.store(25, Ordering::SeqCst);
    IRQ.store(true, Ordering::SeqCst);
    SCHEDULED.store(0, Ordering::SeqCst);
}
fn tick_to(t: u64) {
    TICKS.store(t, Ordering::SeqCst);
    #[cfg(not(feature = "wp87-exact"))]
    on_tick(t);
    #[cfg(feature = "wp87-exact")]
    {
        FAKE_TSC.store(t * 10_000, Ordering::SeqCst);
        ON_AP.store(true, Ordering::SeqCst);
        percpu::current()
            .need_resched
            .store(false, Ordering::SeqCst);
        deadline::on_deadline(t);
        ON_AP.store(false, Ordering::SeqCst);
    }
}
fn signal_now() {
    assert_eq!(request_signal(7, signals::SIGUSR1), Some(1));
}
fn deadline() {
    tick_to(49);
    assert_eq!(with_current(|t| t.state), TaskState::Sleeping(50));
    tick_to(50);
    assert_eq!(with_current(|t| t.state), TaskState::Ready);
}
fn schedule() {
    // Тест задаёт только порядок событий. Настоящие request_signal, обработчики таймерных IRQ
    // и обе точки входа нативного ожидания взяты из проверяемых исходников.
    assert!(!IRQ.load(Ordering::SeqCst));
    SCHEDULED.fetch_add(1, Ordering::SeqCst);
    assert_eq!(with_current(|t| t.state), TaskState::Sleeping(50));
    match CASE.load(Ordering::SeqCst) {
        1 => {
            signal_now();
            assert_eq!(WAKES.load(Ordering::SeqCst), 0);
            assert_eq!(IPIS.load(Ordering::SeqCst), 0);
            assert_ne!(with_current(|t| t.pending) & BIT, 0);
            deadline();
        }
        2 => {
            signal_now();
            signal_now();
            assert_eq!(WAKES.load(Ordering::SeqCst), 1);
        }
        3 => {
            deadline();
            signal_now();
            assert_eq!(WAKES.load(Ordering::SeqCst), 1);
        }
        4 => deadline(),
        5 => {
            assert_eq!(request_kill(7, 137), Some(1));
            assert_eq!(WAKES.load(Ordering::SeqCst), 1);
        }
        6 => tick_to(40),
        7 => {
            tick_to(40);
            assert_eq!(WAKES.load(Ordering::SeqCst), 0);
            deadline();
        }
        8 => tick_to(50),
        9 => tick_to(56),
        10 => {
            #[cfg(feature = "wp87-exact")]
            {
                FAKE_TSC.store(499_999, Ordering::SeqCst);
                TICKS.store(50, Ordering::SeqCst);
                ON_AP.store(true, Ordering::SeqCst);
                percpu::current()
                    .need_resched
                    .store(false, Ordering::SeqCst);
                deadline::on_deadline(1);
                ON_AP.store(false, Ordering::SeqCst);
                assert_eq!(WAKES.load(Ordering::SeqCst), 0);
                assert_eq!(ARMED.load(Ordering::SeqCst), 500_000);
                tick_to(50);
            }
        }
        _ => panic!("entered scheduler unexpectedly"),
    }
    assert_eq!(with_current(|t| t.state), TaskState::Ready);
    with_current(|t| t.state = TaskState::Running);
}
fn call() -> i64 {
    let v = sys_sleep(250).map(|x| x as i64).unwrap_or_else(|e| -e);
    assert!(IRQ.load(Ordering::SeqCst));
    assert_eq!(with_current(|t| t.native_wake), NativeWake::Off);
    v
}
#[test]
fn masked_signal_remains_pending_without_wake_or_ipi() {
    boot(1, true, 0x100);
    assert_eq!(call(), 0);
}
#[test]
fn ignored_signal_does_not_wake_native_wait() {
    boot(1, false, signal::SIG_IGN);
    assert_eq!(call(), 0);
}
#[test]
fn caught_signal_after_publication_is_eintr_and_enqueues_once() {
    boot(2, false, 0x100);
    assert_eq!(call(), N);
}
#[test]
fn late_signal_does_not_relabel_completed_timer() {
    boot(3, false, 0x100);
    assert_eq!(call(), 0);
}
#[test]
fn timer_waits_for_deadline_and_wins() {
    boot(4, false, 0x100);
    assert_eq!(call(), 0);
    assert_eq!(WAKES.load(Ordering::SeqCst), 1);
}
#[test]
fn already_pending_actionable_signal_does_not_publish_sleep() {
    boot(0, false, 0x100);
    signal_now();
    assert_eq!(call(), N);
    assert_eq!(SCHEDULED.load(Ordering::SeqCst), 0);
}
#[test]
fn fatal_kill_while_asleep_is_eintr() {
    boot(5, false, 0x100);
    assert_eq!(call(), N);
}
#[test]
fn legacy_kernel_sleep_policy_is_unmodified() {
    boot(0, false, signal::SIG_IGN);
    with_current(|t| t.state = TaskState::Sleeping(50));
    signal_now();
    assert_eq!(with_current(|t| t.state), TaskState::Ready);
    assert_eq!(with_current(|t| t.native_wake), NativeWake::Off);
}

const ABIT: u64 = 1 << (signals::SIGALRM - 1);
fn alarm_at(t: u64, masked: bool) {
    with_current(|x| {
        x.actions[(signals::SIGALRM - 1) as usize].handler = 0x200;
        if masked {
            x.blocked |= ABIT;
        }
        assert_eq!(x.alarm.replace(0, t, 1), Some(0));
    });
}
#[test]
fn alarm_interrupts_a_sleep() {
    boot(6, false, 0x100);
    alarm_at(40, false);
    assert_eq!(call(), N);
    assert_ne!(with_current(|x| x.pending) & ABIT, 0);
    assert_eq!(WAKES.load(Ordering::SeqCst), 1);
}
#[test]
fn masked_alarm_remains_pending() {
    boot(7, false, 0x100);
    alarm_at(40, true);
    assert_eq!(call(), 0);
    assert_ne!(with_current(|x| x.pending) & ABIT, 0);
    assert_eq!(WAKES.load(Ordering::SeqCst), 1);
}
#[test]
fn tie_keeps_expiration_and_alarm() {
    boot(8, false, 0x100);
    alarm_at(50, false);
    assert_eq!(call(), 0);
    assert_ne!(with_current(|x| x.pending) & ABIT, 0);
    assert_eq!(WAKES.load(Ordering::SeqCst), 1);
}
#[cfg(feature = "wp87-exact")]
#[test]
fn late_irq_chronology() {
    for (at, outcome) in [(40, N), (50, 0), (55, 0)] {
        boot(9, false, 0x100);
        alarm_at(at, false);
        assert_eq!(call(), outcome);
        assert_ne!(with_current(|x| x.pending) & ABIT, 0);
        assert_eq!(WAKES.load(Ordering::SeqCst), 1);
    }
}
#[cfg(feature = "wp87-exact")]
#[test]
fn tick_is_not_an_exact_deadline() {
    boot(10, false, 0x100);
    assert_eq!(call(), 0);
}
#[cfg(feature = "wp87-exact")]
#[test]
fn idle_timer_follows_alarm_and_migration() {
    boot(0, false, 0x100);
    with_current(|x| x.state = TaskState::BlockedOn(5));
    assert_eq!(deadline::armed(1), None);
    alarm_at(40, false);
    assert_eq!(deadline::armed(0), None);
    assert_eq!(deadline::armed(1), Some(400_000));
    with_current(|x| x.home_cpu = 0);
    assert_eq!(deadline::armed(1), None);
    assert_eq!(deadline::armed(0), Some(400_000));
    with_current(|x| x.home_cpu = 1);
    tick_to(39);
    assert_eq!(ARMED.load(Ordering::SeqCst), 400_000);
    tick_to(40);
    assert_eq!(with_current(|x| x.state), TaskState::Ready);
    assert_eq!(deadline::armed(1), None);
    assert_eq!(WAKES.load(Ordering::SeqCst), 1);
}
#[cfg(feature = "wp87-exact")]
#[test]
fn idle_timer_earliest_owner_only() {
    boot(0, false, 0x100);
    alarm_at(46, false);
    with_current(|x| {
        x.state = TaskState::Sleeping(55);
        x.sleep_tsc = 406_000;
    });
    assert_eq!(deadline::armed(1), Some(406_000));
    with_current(|x| x.state = TaskState::BlockedOnUntil(4, 51));
    assert_eq!(deadline::armed(1), Some(460_000));
    with_current(|x| x.state = TaskState::Zombie(0));
    assert_eq!(deadline::armed(1), None);
}
