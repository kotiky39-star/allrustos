//! Планировщик задач: вытесняющий round-robin по таймеру + кооперативная отдача.
//!
//! * Задача ядра или пользовательский процесс — [`Task`] со своим стеком ядра.
//! * Переключение — [`switch_context`]: сохраняет callee-saved регистры на
//!   стеке текущей задачи, запоминает RSP и загружает RSP следующей.
//! * Таймер уменьшает квант текущей задачи; по его исчерпании выставляется
//!   флаг `need_resched` (per-CPU), а переключение происходит на выходе из
//!   прерывания ([`on_trap_exit`]). Так вытесняется и код ядра, и код ring 3.
//! * Блокировки (сон, клавиатура, ожидание потомка) проверяют условие и
//!   меняют состояние при запрещённых прерываниях — пробуждение не теряется.
//! * PID 0 — задача idle (контекст загрузки), выбирается, только если больше
//!   никто не готов.

pub use abi::cpuset::CpuSet;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

use abi::sys::errno::{EAGAIN, EBUSY, ECHILD, EINVAL, ENOMEM, ESRCH};

use crate::arch::idt::{self, TrapFrame};
use crate::arch::{cpu, gdt, percpu};
use crate::memory::kstack::KernelStack;
use crate::memory::paging::{self, ADDR_MASK, AddressSpace};
use crate::ld::{LoadedSo, SharedTlsState, TlsBlock};
use crate::signal;
use crate::sync::{SpinLock, SpinLockGuard};
use crate::vfs::FileTable;
use crate::vma::VmaList;

/// Идентификатор задачи.
pub type Pid = u32;
/// PID задачи idle.
pub const IDLE_PID: Pid = 0;
/// Предел числа задач.
/// Keep the BSP-only non-idle budget independent from admitted idle CPUs.
const MAX_NONIDLE_TASKS: usize = 63;
/// Квант времени в тиках таймера (30 мс при 100 Гц).
const TIME_SLICE: u32 = 3;

/// WP5.8: лимит пользовательских страниц на процесс по умолчанию (64 МиБ).
pub const DEFAULT_MEM_LIMIT_PAGES: usize = 16 * 1024;

/// Состояние задачи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    /// Спит до указанного тика.
    Sleeping(u64),
    /// Ждёт нажатия клавиши.
    BlockedKeyboard,
    /// Ждёт завершения потомка.
    BlockedWait,
    /// WP6.6: ждёт в очереди по ключу (канал и т.п.), см. [`wait_on`].
    BlockedOn(u64),
    /// WP7.5: ждёт в очереди по ключу не дольше тика (ключ, дедлайн), см.
    /// [`wait_on_timeout`].
    BlockedOnUntil(u64, u64),
    /// Завершилась, ждёт, пока родитель заберёт код возврата.
    Zombie(i32),
}

impl TaskState {
    /// Короткое имя для `ps`.
    pub fn label(&self) -> &'static str {
        match self {
            TaskState::Ready => "ready",
            TaskState::Running => "running",
            TaskState::Sleeping(_) => "sleep",
            TaskState::BlockedKeyboard => "kbd",
            TaskState::BlockedWait => "wait",
            TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..) => "block",
            TaskState::Zombie(_) => "zombie",
        }
    }
}

/// Вид задачи.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    Kernel,
    User,
}

/// Задача (поток ядра или процесс).
pub struct Task {
    pub pid: Pid,
    pub parent: Pid,
    /// WP10.6.1: идентификатор пользователя (0 — root; задачи ядра — 0).
    /// Наследуется при spawn/fork/clone, сохраняется при exec; прав на
    /// файлы пока не даёт (WP10.6.4).
    pub uid: u32,
    /// WP10.6.1: идентификатор группы процесса.
    pub gid: u32,
    /// 15.5 строка 18: задача внутри copy_from/to_user — #PF копии можно
    /// обслужить demand/COW fault-in (флаг в задаче, не per-CPU: копия
    /// может мигрировать между CPU посреди rep movsb).
    pub copy_faultin: bool,
    /// 15.5 строка 6: группа процессов (job control). Наследуется при
    /// spawn/fork/clone; shell ставит заданию собственную группу.
    /// `u32::MAX` — внутренний маркер «собственная группа» до вставки
    /// задачи, `insert_task` разрешает его в собственный pid до публикации.
    pub pgid: Pid,
    pub name: String,
    pub kind: TaskKind,
    pub state: TaskState,
    /// WP1.1f-d: процессор, к runqueue которого привязана задача (WP8.2: может
    /// смениться при балансировке).
    pub home_cpu: u32,
    /// WP8.2: маска допустимых CPU (бит `i` — можно исполняться на CPU `i`).
    pub affinity: CpuSet,
    /// WP8.2: зомби уже переключился со своего стека и его можно забрать `wait`.
    pub exited: bool,
    /// WP1.1f-d: idle-задача (у каждого CPU своя). Признак вместо `pid == IDLE_PID`.
    pub is_idle: bool,
    /// Ноль, пока CPU использует стек. Ненулевой RSP публикуется только
    /// после перехода на другой стек. Отдельная ячейка живёт независимо
    /// от заимствований Task под SCHED во время переключения.
    context: Arc<AtomicU64>,
    /// Владение стеком ядра: освобождается вместе с задачей (RAII).
    _kstack: Option<KernelStack>,
    /// Вершина стека ядра (значение TSS.RSP0, пока задача выполняется).
    pub kstack_top: u64,
    /// Адресное пространство процесса (None у задач ядра).
    /// WP5.5: `Arc` — несколько потоков одного процесса могут делить адресное
    /// пространство (совместные таблицы страниц).
    pub space: Option<Arc<AddressSpace>>,
    /// База FS (TLS процесса).
    pub fs_base: u64,
    /// WP11.1.3: состояние статического TLS процесса (потоки делят,
    /// fork — глубокая копия, exec — свежее).
    pub tls_state: SharedTlsState,
    /// WP11.1.3: блок TLS этого потока, если его выделило ядро и FS
    /// указывает на его TP. Ручной `set_tls` блок не отменяет владение:
    /// блок освобождается при завершении потока в любом случае.
    pub tls_block: Option<TlsBlock>,
    /// 15.5 строка 4: собственный стек потока clone `[base, end)` в общем
    /// пространстве (копия стека родителя); освобождается при завершении
    /// потока. У главного потока и процессов fork — None.
    pub clone_stack: Option<(u64, u64)>,
    /// Открытые файлы.
    pub files: FileTable,
    /// Текущий каталог.
    pub cwd: String,
    pub env: crate::environment::Snapshot,
    /// WP11.3.1: задача остановлена SIGSTOP/SIGTSTP. Отдельный флаг, а не
    /// вариант TaskState: подлежащее состояние (сон, ожидание канала с
    /// ключом и дедлайном, wait) сохраняется и возобновляется после
    /// SIGCONT как есть. Остановленная задача никогда не лежит в runqueue
    /// и не выбирается pick_next/steal; пробуждения по событиям только
    /// переводят подлежащее состояние в Ready без постановки в очередь.
    pub stopped: bool,
    /// Сигнал, остановивший задачу (0 — не остановлена).
    pub stop_sig: u32,
    /// WP11.3.2: остановка ещё не сообщена родителю через waitpid(WUNTRACED):
    /// сигнал остановки или 0. Событие потребляется один раз; остановка до
    /// SIGCONT не теряется, если родитель ждал без WUNTRACED.
    pub wait_stop_sig: u32,
    /// WP11.3.2: продолжение после остановки ещё не сообщено родителю через
    /// waitpid(WCONTINUED). Потребляется один раз.
    pub wait_continued: bool,
    /// Задачу попросили завершиться.
    pub killed: bool,
    /// С каким кодом завершиться по kill.
    pub kill_code: i32,
    /// Использованные тики процессора.
    pub cpu_ticks: u64,
    /// Тик создания.
    pub start_tick: u64,
    /// WP2.1: обработчики сигналов.
    pub actions: signal::Actions,
    /// WP2.1: маска заблокированных сигналов.
    pub blocked: u64,
    /// WP2.1: отложенные сигналы.
    pub pending: u64,
    /// WP11.5: таймер не наследуется новым Task; exec его сохраняет.
    alarm: crate::alarm::Alarm,
    /// Только до доставки на выходе из SYS_READ или SYS_SIGRETURN.
    pub restart_pipe_read: bool,
    /// 15.5 row15: дополнительные ключи ожидания `poll` (первый ключ —
    /// в `BlockedOnUntil`); `wake_on` будит по любому из них. Пусто вне
    /// `wait_on_timeout_multi`.
    pub wait_keys: Vec<u64>,
    /// WP2.1: стек сохранённых кадров обработчиков (для `sigreturn`).
    pub sig_frames: Vec<signal::SigCtx>,
    /// WP2.2: таблица mmap-областей.
    pub vmas: VmaList,
    /// WP2.3: загруженные разделяемые объекты (.so).
    pub libs: Vec<LoadedSo>,
    /// WP5.8: пик пользовательских страниц (RSS high-water mark).
    pub rss_peak: usize,
    /// WP5.8: лимит пользовательских страниц (0 — без лимита).
    pub mem_limit: usize,
    slice: u32,
    native_wake: NativeWake,
    #[cfg(feature="wp87-exact")]
    sleep_tsc: u64,
    #[cfg(feature="wp87-exact")]
    run: deadline::policy::Run,
}

mod sleep_wake;
#[cfg(feature="wp87-exact")]
mod deadline;
#[cfg(feature="wp87-exact")]
pub(crate) use deadline::{on_deadline,sleep_precise,may_halt};
/// Не-exact аналог may_halt для idle_wait (аудит 2026-12-29): idle CPU
/// не должен засыпать, если в его очереди есть готовая задача, есть
/// необработанный PENDING_EXIT или выставлен need_resched. Не-idle
/// контексты (ожидание клавиатуры/sleep) спать вправе всегда.
#[cfg(not(feature = "wp87-exact"))]
pub(crate) fn may_halt() -> bool {
    let pc = percpu::current();
    let i = pc.cpu_id as usize;
    pc.current_pid.load(Ordering::Relaxed) != pc.idle_pid.load(Ordering::Relaxed)
        || (ready::len(i) == 0
            && PENDING_EXIT[i].load(Ordering::Acquire) == 0
            && !pc.need_resched.load(Ordering::Acquire))
}
pub(crate) use sleep_wake::Outcome as SleepOutcome;
use sleep_wake::Wake as NativeWake;

/// Снимок задачи для `ps`.
#[derive(Clone, Debug)]
pub struct TaskInfo {
    pub pid: Pid,
    pub parent: Pid,
    /// WP10.6.1: владелец задачи для `ps`.
    pub uid: u32,
    pub gid: u32,
    /// 15.5 строка 6: группа процессов для `ps`.
    pub pgid: Pid,
    pub name: String,
    pub kind: TaskKind,
    pub state: TaskState,
    /// WP11.3.1: остановлена SIGSTOP/SIGTSTP (ps/jobs показывают stopped).
    pub stopped: bool,
    pub cpu_ticks: u64,
    pub start_tick: u64,
    pub user_pages: usize,
    /// WP5.8: пик пользовательских страниц (RSS high-water mark).
    pub rss_peak: usize,
    /// WP5.8: лимит пользовательских страниц (0 — без лимита).
    pub mem_limit: usize,
    /// WP1.1f-d: idle-задача? (по одной на CPU; не учитывается в busy%).
    pub is_idle: bool,
    /// WP1.1f-d: к runqueue какого CPU привязана задача.
    pub home_cpu: u32,
}

mod gui_reaper;
#[cfg(feature = "wp116-statusd-restart")]
mod live_status;
#[cfg(feature = "wp116-statusd-restart")]
mod status_role;
use gui_reaper::{Birth, GuiReaper, Refusal};

struct Scheduler {
    tasks: BTreeMap<Pid, Box<Task>>,
    idle_count: usize,
    next_pid: Pid,
    foreground: Pid,
    /// 15.5 строка 6: группа переднего плана tty (ввод, Ctrl+C/Ctrl+Z,
    /// SIGTTIN). `foreground` — представитель группы (лидер задания).
    foreground_pgid: Pid,
    gui_reaper: GuiReaper,
    #[cfg(feature = "wp116-statusd-restart")]
    status_lane: status_role::Gate<live_status::Peers>,
}

impl Scheduler {
    /// WP1.1f-d: строгий выбор из СВОЕЙ runqueue. Пробуждение (sleep/keyboard/kill)
    /// обязано класть задачу в её runqueue (см. [`wake`]), поэтому глобальный
    /// резерв-сканирование больше не нужен: у каждого CPU свой список готовых.
    /// WP8.2: если своя очередь пуста, забираем Ready-задачу с самой длинной
    /// чужой очереди (смена `home_cpu`), соблюдая маску допустимых CPU.
    fn pick_next(&mut self, cpu_id: usize) -> Pid {
        let cpu = cpu_id;
        if let Some(pid) = self.pop_ready(cpu) {
            return pid;
        }
        if let Some(pid) = self.steal(cpu) {
            return pid;
        }
        // Своя runqueue пуста — idle этого процессора.
        percpu::current().idle_pid.load(Ordering::Relaxed)
    }

    /// Снимает первую живую Ready-задачу из очереди `cpu`.
    fn pop_ready(&self, cpu: usize) -> Option<Pid> {
        if ready::len(cpu) == 0 { return None; }
        ready::with_queue(cpu, |queue| {
            for _ in 0..queue.len() {
                let pid = queue.pop_front()?;
                let Some(t) = self.tasks.get(&pid) else { continue };
                if t.state != TaskState::Ready || t.stopped || t.home_cpu as usize != cpu || t.is_idle {
                    continue;
                }
                if t.context.load(Ordering::Acquire) != 0 {
                    return Some(pid);
                }
                // Пока старый CPU не отпустил стек, работа остаётся в очереди.
                // Аудит 2026-12-29: миграция irqtest на CPU1 — IPI приходил
                // раньше, чем BSP публиковал context в switch_context;
                // schedule() здесь выбирал idle, сбрасывал need_resched и
                // AP засыпал в HLT с готовой задачей в очереди. Просим
                // повторный schedule: idle_wait увидит need_resched и не
                // заснёт, а context к тому моменту опубликуется.
                percpu::current().need_resched.store(true, Ordering::Relaxed);
                queue.push_back(pid);
            }
            None
        })
    }

    /// Под SCHED длины очередей стабильны. Среди очередей с подходящей задачей
    /// выбираем самую длинную, при равенстве сохраняем порядок логических слотов.
    fn steal(&mut self, cpu: usize) -> Option<Pid> {
        if cpu >= RUNQUEUE_CPUS { return None; }
        let can_take = |pid: Pid, from: usize| {
            self.tasks.get(&pid).is_some_and(|t| {
                t.state == TaskState::Ready && !t.stopped && !t.is_idle && t.affinity.contains(cpu as u32)
                    && t.home_cpu as usize == from && t.context.load(Ordering::Acquire) != 0
            })
        };
        let mut best: Option<(usize, usize, usize, Pid)> = None;
        for from in 0..RUNQUEUE_CPUS {
            let len = ready::len(from);
            if from == cpu || len == 0 || best.is_some_and(|b| len <= b.0) { continue; }
            if from != 0 && !crate::smp::is_ap_irq_ready(from as u32) { continue; }
            if let Some((pos, pid)) = ready::with_queue(from, |q| {
                q.iter().copied().enumerate().find(|&(_, pid)| can_take(pid, from))
            }) {
                best = Some((len, from, pos, pid));
            }
        }
        let (_, from, pos, pid) = best?;
        let taken = ready::with_queue(from, |q| {
            if q.get(pos) != Some(&pid) || !can_take(pid, from) { return None; }
            q.remove(pos)
        })?;
        self.tasks.get_mut(&taken).expect("task selected under SCHED").home_cpu = cpu as u32;
        Some(taken)
    }
}

/// WP8.2: маска онлайн CPU (для affinity по умолчанию и проверки пересечения).
pub fn online_mask() -> CpuSet {
    // Не выводим допустимость конкретного CPU из одного лишь числа онлайн-CPU:
    // просроченный или пропущенный слот не может получить работу вместо соседа.
    let mut mask = CpuSet::BSP;
    for slot in 1..RUNQUEUE_CPUS as u32 {
        if crate::smp::is_ap_irq_ready(slot) {
            mask = mask.union(CpuSet::only(slot).expect("слот вне маски планировщика"));
        }
    }
    mask
}

/// WP8.2: маска допустимых CPU задачи.
pub fn affinity(pid: Pid) -> Option<CpuSet> {
    let guard = SCHED.lock();
    guard.as_ref()?.tasks.get(&pid).map(|t| t.affinity)
}

/// UID задачи (для проверки прав `SYS_CPU_AFFINITY`); None — нет задачи.
pub fn task_uid(pid: Pid) -> Option<u32> {
    let guard = SCHED.lock();
    guard.as_ref()?.tasks.get(&pid).map(|t| t.uid)
}

/// WP8.2: задаёт маску допустимых CPU (пересекается с онлайн-маской).
/// Ready-задача, чей `home_cpu` больше не разрешён, сразу переносится.
/// Возвращает применённую маску.
pub fn set_affinity(pid: Pid, mask: CpuSet) -> Result<CpuSet, i64> {
    let mask = mask.intersection(online_mask());
    let new = mask.iter().next().ok_or(EINVAL)?;
    let mut guard = SCHED.lock();
    let sched = guard.as_mut().ok_or(EAGAIN)?;
    let Some(task) = sched.tasks.get_mut(&pid) else { return Err(ESRCH) };
    let old = task.home_cpu;
    if old as usize >= RUNQUEUE_CPUS { return Err(EINVAL); }
    // Idle принадлежит процессору на весь срок его работы.
    if task.is_idle && mask != task.affinity { return Err(EINVAL); }
    task.affinity = mask;
    if !mask.contains(old) {
        match task.state {
            TaskState::Ready => {
                ready::with_queue(old as usize, |q| q.retain(|&p| p != pid));
                task.home_cpu = new;
                if !task.stopped {
                    ready::with_queue(new as usize, |q| q.push_back(pid));
                }
                crate::smp::reschedule_cpu(new);
            }
            // Спящая задача ещё не в очереди; следующее пробуждение должно
            // поставить её сразу на допустимый CPU, не на прежний.
            TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait
            | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..) => {
                task.home_cpu = new;
                #[cfg(feature="wp87-exact")]
                if crate::time::precise::active()
                    && (task.alarm.deadline().is_some()
                        || matches!(task.state, TaskState::Sleeping(_) | TaskState::BlockedOnUntil(..)))
                {
                    crate::smp::reschedule_cpu(old);
                    crate::smp::reschedule_cpu(new);
                }
            }
            // Выполняющуюся задачу переносим после освобождения её стека.
            TaskState::Running | TaskState::Zombie(_) => {}
        }
    }
    Ok(mask)
}

/// WP1.1f-d: кладёт готовую задачу в runqueue своего CPU, если её там ещё нет.
/// Вызывается только под `SCHED`. `front` — поставить в голову очереди: так
/// пробуждённая прерыванием задача не ждёт квантов уже готовых задач (WP6.2:
/// ожидание завершения команды диска иначе занимает весь квант каждого крутящегося
/// соседа). Возвращает true, если очередь изменилась (нужен reschedule-IPI).
fn enqueue_wake(pid: Pid, home: u32, front: bool, stopped: bool) -> bool {
    // WP11.3.1: остановленная задача в runqueue не кладётся; подлежащее
    // состояние вызывающий уже перевёл в Ready, в очередь её поставит
    // SIGCONT (или SIGKILL) в request_signal/request_kill.
    if stopped || home as usize >= RUNQUEUE_CPUS { return false; }
    ready::with_queue(home as usize, |queue| {
        if let Some(pos) = queue.iter().position(|&p| p == pid) {
            if !front || pos == 0 { return false; }
            queue.remove(pos);
        }
        if front {
            queue.push_front(pid);
        } else {
            queue.push_back(pid);
        }
        true
    })
}

/// WP1.1f-d: под `SCHED` переводит задачу в Ready, кладёт в runqueue своего
/// CPU и (если он чужой) пнул его reschedule-IPI.
/// Вызов под SCHED безопасен: обработчик VECTOR_RESCHED замков не берёт.
fn wake_task(pid: Pid, expected: TaskState) {
    let home;
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        let Some(task) = sched.tasks.get_mut(&pid) else { return };
        // Между выбором PID и захватом SCHED задача могла уже проснуться,
        // сменить причину ожидания или завершиться.
        if task.is_idle || task.state != expected {
            return;
        }
        home = task.home_cpu;
        enqueue_wake(pid, home, false, task.stopped);
        task.state = TaskState::Ready;
    }
    // Аудит 2026-12-29: IPI/need_resched — по факту перехода в Ready, а не
    // по изменению очереди. Задача могла уже стоять в runqueue (дубль от
    // прежнего пробуждения), тогда enqueue_wake возвращал false, IPI не
    // шёл, а целевой AP спал в HLT с готовой задачей и остановленным
    // таймером. Локальный случай раньше полагался на вызывающего.
    if home != percpu::current().cpu_id {
        crate::smp::reschedule_cpu(home);
    } else {
        percpu::current().need_resched.store(true, Ordering::Relaxed);
    }
}


static SCHED: SpinLock<Option<Scheduler>> = SpinLock::new("scheduler", None);

/// Очереди готовых задач, по одной на процессор. Доступ только под `SCHED`.
const RUNQUEUE_CPUS: usize = percpu::CPU_SLOTS;

const _: () = assert!(RUNQUEUE_CPUS <= CpuSet::CAPACITY);

fn slot_bit(slot: u32) -> Option<CpuSet> {
    if slot as usize >= RUNQUEUE_CPUS { None } else { CpuSet::only(slot) }
}

/// Единственный путь изменения очередей. Под SCHED длина совпадает
/// с очередью. Снаружи длина служит подсказкой для холостого AP.
mod ready {
    use super::{Pid, RUNQUEUE_CPUS, SpinLock, VecDeque};
    use core::sync::atomic::{AtomicUsize, Ordering};

    static QUEUES: [SpinLock<VecDeque<Pid>>; RUNQUEUE_CPUS] = [const {
        SpinLock::new("runqueue", VecDeque::new())
    }; RUNQUEUE_CPUS];
    static LENGTHS: [AtomicUsize; RUNQUEUE_CPUS] = [const { AtomicUsize::new(0) }; RUNQUEUE_CPUS];

    pub(super) fn len(cpu: usize) -> usize {
        LENGTHS[cpu].load(Ordering::Acquire)
    }

    pub(super) fn with_queue<T>(cpu: usize, update: impl FnOnce(&mut VecDeque<Pid>) -> T) -> T {
        let mut queue = QUEUES[cpu].lock();
        let before = queue.len();
        let result = update(&mut queue);
        if queue.len() != before {
            LENGTHS[cpu].store(queue.len(), Ordering::Release);
        }
        result
    }
}

static AP_IDLE_TICKS: [AtomicU64; RUNQUEUE_CPUS] = [const { AtomicU64::new(0) }; RUNQUEUE_CPUS];

/// WP8.2: `pid + 1` зомби, который только что переключился с этого CPU.
/// Пока запись не обработана, забирать зомби через `wait` нельзя: его стек
/// (и поле `context`) ещё используются в `switch_context`.
static PENDING_EXIT: [core::sync::atomic::AtomicU32; RUNQUEUE_CPUS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; RUNQUEUE_CPUS];

/// Сохраняет callee-saved регистры и RSP текущей задачи в `*save`, загружает `load`.
///
/// # Safety
/// `save` указывает на выровненный AtomicU64 живой задачи, `load` — сохранённый RSP другой
/// задачи с корректным кадром (callee-saved регистры + адрес возврата).
#[unsafe(naked)]
unsafe extern "C" fn switch_context(save: *mut u64, load: u64) {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // На x86-64 выровненный mov даёт Release. Другой CPU может
        // забрать задачу немедленно после публикации, даже до первого pop.
        "mov rax, rsp",
        "mov rsp, rsi",
        "mov [rdi], rax",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    )
}

/// Первая инструкция новой задачи ядра: rbx = функция, r12 = аргумент.
#[unsafe(naked)]
unsafe extern "C" fn kernel_task_entry() -> ! {
    core::arch::naked_asm!(
        "mov rdi, r12",
        "sti",
        "call rbx",
        "call {exit}",
        "ud2",
        exit = sym kernel_task_exit,
    )
}

extern "C" fn kernel_task_exit() -> ! {
    crate::process::exit_current(0)
}

/// Кладёт на новый стек кадр для switch_context; возвращает начальный RSP.
fn build_initial_context(top: u64, ret: u64, rbx: u64, r12: u64) -> u64 {
    let sp = top - 7 * 8;
    let frame = [0u64, 0, 0, r12, rbx, 0, ret];
    // SAFETY: [sp, top) лежит внутри только что выделенного стека задачи.
    unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), sp as *mut u64, frame.len()) };
    sp
}

/// Превращает контекст загрузки в задачу idle (PID 0) на BSP.
pub fn init() {
    let idle = Task {
        pid: IDLE_PID,
        parent: IDLE_PID,
        uid: 0,
        gid: 0,
        copy_faultin: false,
        pgid: 0,
        name: String::from("idle"),
        kind: TaskKind::Kernel,
        state: TaskState::Running,
        home_cpu: 0,
        affinity: CpuSet::BSP,
        exited: false,
        is_idle: true,
        context: Arc::new(AtomicU64::new(0)),
        _kstack: None,
        kstack_top: 0,
        space: None,
        fs_base: 0,
        tls_state: crate::ld::new_tls_state(),
        tls_block: None,
        clone_stack: None,
        files: FileTable::new_std(),
        cwd: String::from("/"),
        env: None,
        stopped: false,
        stop_sig: 0,
        wait_stop_sig: 0,
        wait_continued: false,
        killed: false,
        kill_code: 0,
        cpu_ticks: 0,
        start_tick: crate::time::ticks(),
        actions: signal::DEFAULT_ACTIONS,
        blocked: 0,
        pending: 0,
        alarm: crate::alarm::Alarm::DISARMED,
        restart_pipe_read: false,
        wait_keys: Vec::new(),
        sig_frames: signal::new_frames(),
        vmas: VmaList::new(),
        libs: Vec::new(),
        rss_peak: 0,
        mem_limit: 0,
        slice: TIME_SLICE,
        native_wake: NativeWake::Off,
        #[cfg(feature="wp87-exact")]
        sleep_tsc: 0,
        #[cfg(feature="wp87-exact")]
        run: deadline::policy::Run::default(),
    };
    let mut tasks = BTreeMap::new();
    tasks.insert(IDLE_PID, Box::new(idle));
    *SCHED.lock() = Some(Scheduler { tasks, next_pid: 1,
        idle_count: 1, foreground: 0, foreground_pgid: 0, gui_reaper: GuiReaper::default(),
        #[cfg(feature = "wp116-statusd-restart")]
        status_lane: status_role::Gate::new(crate::time::HZ),
    });
    percpu::current().current_pid.store(IDLE_PID, Ordering::Relaxed);
    percpu::current().idle_pid.store(IDLE_PID, Ordering::Relaxed);
    #[cfg(feature="wp87-exact")]
    crate::time::precise::before_tasks();
}

/// WP1.1f-d: создаёт idle-задачу для AP `id` (у каждого CPU своя).
/// Вызывается НА AP из `ap_entry` ПОСЛЕ инициализации планировщика (SCHED готов).
/// Как и idle BSP, контекст = пустой (`context: 0`, `_kstack: None`): переключение
/// на реальную задачу сохраняет RSP трамплинного стека (главный цикл `ap_entry`,
/// `schedule() + enable_and_hlt()`) в это поле, переключение обратно его восстанавливает.
pub fn register_ap_idle(id: u32) -> Result<Pid, i64> {
    let affinity = slot_bit(id).ok_or(EINVAL)?;
    let pc = percpu::current();
    if id == 0 || id != pc.cpu_id || pc.idle_pid.load(Ordering::Relaxed) != 0 { return Err(EINVAL); }
    let mut task = Task {
        pid: 0,
        parent: IDLE_PID,
        uid: 0,
        gid: 0,
        copy_faultin: false,
        pgid: 0,
        name: alloc::format!("idle-{}", id),
        kind: TaskKind::Kernel,
        state: TaskState::Running,
        home_cpu: id,
        affinity,
        exited: false,
        is_idle: true,
        context: Arc::new(AtomicU64::new(0)),
        _kstack: None,
        kstack_top: 0,
        space: None,
        fs_base: 0,
        tls_state: crate::ld::new_tls_state(),
        tls_block: None,
        clone_stack: None,
        files: FileTable::new_std(),
        cwd: String::from("/"),
        env: None,
        stopped: false,
        stop_sig: 0,
        wait_stop_sig: 0,
        wait_continued: false,
        killed: false,
        kill_code: 0,
        cpu_ticks: 0,
        start_tick: crate::time::ticks(),
        actions: signal::DEFAULT_ACTIONS,
        blocked: 0,
        pending: 0,
        alarm: crate::alarm::Alarm::DISARMED,
        restart_pipe_read: false,
        wait_keys: Vec::new(),
        sig_frames: signal::new_frames(),
        vmas: VmaList::new(),
        libs: Vec::new(),
        rss_peak: 0,
        mem_limit: 0,
        slice: TIME_SLICE,
        native_wake: NativeWake::Off,
        #[cfg(feature="wp87-exact")]
        sleep_tsc: 0,
        #[cfg(feature="wp87-exact")]
        run: deadline::policy::Run::default(),
    };
    let mut guard = SCHED.lock();
    let sched = guard.as_mut().ok_or(EAGAIN)?;
    if sched.idle_count >= RUNQUEUE_CPUS { return Err(EAGAIN); }
    let pid = sched.next_pid;
    sched.next_pid += 1;
    task.pid = pid;
    task.pgid = pid;
    sched.tasks.insert(pid, Box::new(task));
    sched.idle_count += 1;
    pc.current_pid.store(pid, Ordering::Relaxed);
    pc.idle_pid.store(pid, Ordering::Relaxed);
    Ok(pid)
}

/// Запущен ли планировщик.
pub fn is_running() -> bool {
    SCHED.lock().is_some()
}

fn insert_task(task: Task, foreground: bool, birth: Birth, measure: bool) -> Result<Pid, i64> {
    insert_task_inner(task, foreground, birth, measure,
        #[cfg(feature = "wp116-statusd-restart")]
        None)
}

fn insert_task_inner(mut task: Task, foreground: bool, birth: Birth, _measure: bool,
    #[cfg(feature = "wp116-statusd-restart")] status: Option<live_status::Launch>,
) -> Result<Pid, i64> {
    let mut guard = SCHED.lock();
    let sched = guard.as_mut().ok_or(EAGAIN)?;
    // Resolve the desktop owner under the same lock used for ready and exit.
    task.parent = sched.gui_reaper.resolve(birth, task.parent, |pid| {
        let owner = sched.tasks.get(&pid)?;
        (!owner.is_idle && !owner.killed && !matches!(owner.state, TaskState::Zombie(_)))
            .then_some(owner.kind)
    }).map_err(|why| match why {
        Refusal::AlreadyRegistered => EBUSY,
        Refusal::NoShellForInit | Refusal::NoInit => ECHILD,
    })?;
    if sched.tasks.len() - sched.idle_count >= MAX_NONIDLE_TASKS {
        return Err(EAGAIN);
    }
    let pid = sched.next_pid;
    sched.next_pid += 1;
    task.pid = pid;
    // 15.5 строка 6: группа процессов. `u32::MAX` — собственная группа
    // задания shell; 0 — наследование от родителя, а если у родителя
    // группы нет (idle/boot) — собственная группа; явный pgid стадий
    // конвейера сохраняется как есть.
    if task.pgid == u32::MAX {
        task.pgid = pid;
    } else if task.pgid == 0 {
        task.pgid = sched.tasks.get(&task.parent).map(|t| t.pgid).filter(|&g| g != 0).unwrap_or(pid);
    }
    task.state = TaskState::Ready;
    task.start_tick = crate::time::ticks();
    let home = task.home_cpu;
    let affinity = task.affinity;
    if home as usize >= RUNQUEUE_CPUS { return Err(EINVAL); }
    #[cfg(feature="wp87-witness")]
    if _measure && !crate::time::audit::bind(pid,home) {return Err(EINVAL);}
    // Publish before the worker becomes runnable, against the same live
    // owner and exact reservation that admitted ELF preparation.
    #[cfg(feature = "wp116-statusd-restart")]
    if let Some(launch) = status {
        if birth != Birth::Inherit || task.parent != launch.ticket.owner.pid
            || !live_status::owner_live(sched, task.parent)
        {
            drop(guard);
            drop(launch);
            return Err(ECHILD);
        }
        if let Err(peers) = sched.status_lane.publish(launch.ticket, pid, launch.peers) {
            drop(guard);
            drop(peers);
            return Err(ECHILD);
        }
    }
    sched.tasks.insert(pid, Box::new(task));
    sched.gui_reaper.publish(birth, pid);
    #[cfg(feature = "wp116-statusd-restart")]
    if birth == Birth::Init { sched.status_lane.register(pid, crate::time::ticks()); }
    if foreground {
        sched.foreground = pid;
        sched.foreground_pgid = sched.tasks.get(&pid).map(|t| t.pgid).unwrap_or(0);
    }
    // WP1.1f-d: задача привязана к своему home_cpu; кладём в ЕГО runqueue.
    ready::with_queue(home as usize, |q| q.push_back(pid));
    // WP1.1f-c: появилась готовая задача — пнуть прикладные CPU.
    // Обработчик не берёт замков, вызов под SCHED безопасен.
    if slot_bit(home) == Some(affinity) {
        crate::smp::reschedule_cpu(home);
    } else {
        crate::smp::reschedule_others();
    }
    Ok(pid)
}

/// Создаёт задачу ядра, выполняющую `entry(arg)`. Стартует на текущем CPU,
/// но WP8.2 допускает миграцию балансировщиком (affinity = все онлайн CPU).
pub fn spawn_kernel(name: &str, entry: extern "C" fn(u64), arg: u64) -> Result<Pid, i64> {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::fenced() {
        return spawn_kernel_on(0,CpuSet::BSP,name,entry,arg);
    }
    spawn_kernel_on(percpu::current().cpu_id, online_mask(), name, entry, arg)
}

/// Закрепляет поток до первой публикации в очереди (нет гонки spawn/set_affinity).
pub fn spawn_kernel_pinned(slot: u32, name: &str, entry: extern "C" fn(u64), arg: u64) -> Result<Pid, i64> {
    if slot != 0 && !crate::smp::is_ap_irq_ready(slot) { return Err(EINVAL); }
    spawn_kernel_on(slot, slot_bit(slot).ok_or(EINVAL)?, name, entry, arg)
}

/// WP8.2: создаёт задачу ядра на `home_cpu` с заданной маской допустимых CPU.
fn spawn_kernel_on(home_cpu: u32, affinity: CpuSet, name: &str, entry: extern "C" fn(u64), arg: u64) -> Result<Pid, i64> {
    let stack = KernelStack::new().ok_or(ENOMEM)?;
    let top = stack.top();
    let context = build_initial_context(top, kernel_task_entry as *const () as u64, entry as *const () as u64, arg);
    insert_task(Task {
        pid: 0,
        parent: current_pid(),
        uid: 0,
        gid: 0,
        copy_faultin: false,
        pgid: 0,
        name: String::from(name),
        kind: TaskKind::Kernel,
        state: TaskState::Ready,
        home_cpu,
        affinity,
        exited: false,
        is_idle: false,
        context: Arc::new(AtomicU64::new(context)),
        _kstack: Some(stack),
        kstack_top: top,
        space: None,
        fs_base: 0,
        tls_state: crate::ld::new_tls_state(),
        tls_block: None,
        clone_stack: None,
        files: FileTable::new_std(),
        cwd: String::from("/"),
        env: None,
        stopped: false,
        stop_sig: 0,
        wait_stop_sig: 0,
        wait_continued: false,
        killed: false,
        kill_code: 0,
        cpu_ticks: 0,
        start_tick: 0,
        actions: signal::DEFAULT_ACTIONS,
        blocked: 0,
        pending: 0,
        alarm: crate::alarm::Alarm::DISARMED,
        restart_pipe_read: false,
        wait_keys: Vec::new(),
        sig_frames: signal::new_frames(),
        vmas: VmaList::new(),
        libs: Vec::new(),
        rss_peak: 0,
        mem_limit: 0,
        slice: TIME_SLICE,
        native_wake: NativeWake::Off,
        #[cfg(feature="wp87-exact")]
        sleep_tsc: 0,
        #[cfg(feature="wp87-exact")]
        run: deadline::policy::Run::default(),
    }, false, Birth::Inherit, false)
}

/// Параметры нового пользовательского процесса.
pub struct UserTaskSpec {
    pub name: String,
    pub parent: Pid,
    /// WP10.6.1: креды нового процесса (наследуются от создателя).
    pub uid: u32,
    pub gid: u32,
    /// 15.5 строка 6: группа процессов нового процесса. `None` — наследовать
    /// группу родителя (fork/clone/spawn), `Some(0)` — собственная группа
    /// (pgid = pid, задание shell), `Some(p)` — присоединиться к группе `p`
    /// (стадии конвейера).
    pub pgid: Option<Pid>,
    pub space: Arc<AddressSpace>,
    pub frame: TrapFrame,
    pub files: FileTable,
    pub cwd: String,
    pub env: crate::environment::Snapshot,
    pub fs_base: u64,
    /// WP11.1.3: состояние TLS процесса и блок главного потока.
    pub tls_state: SharedTlsState,
    pub tls_block: Option<TlsBlock>,
    /// 15.5 строка 4: стек потока clone (см. Task::clone_stack).
    pub clone_stack: Option<(u64, u64)>,
    /// WP5.8: лимит страниц (fork/clone наследуют, новый процесс — default).
    pub mem_limit: usize,
    /// 15.5 строка 16: привязка к CPU наследуется от создателя
    /// (spawn/fork/clone), а не сбрасывается на все онлайн CPU.
    pub affinity: CpuSet,
    /// WP2.2/2.3: mmap-области и загруженные .so (fork наследует, новый процесс — пусто).
    pub vmas: VmaList,
    pub libs: Vec<LoadedSo>,
}

/// Создаёт пользовательский процесс: первый запуск — `trap_exit` с кадром `spec.frame` (iretq в ring 3).
pub fn spawn_user(spec: UserTaskSpec) -> Result<Pid, i64> {
    spawn_user_with_foreground(spec, false)
}

/// When opening the terminal for a pipeline's first task, publish the
/// foreground PID before the ready task can reach ring 3 on another CPU.
pub fn spawn_user_with_foreground(spec: UserTaskSpec, foreground: bool) -> Result<Pid, i64> {
    spawn_user_inner(spec, foreground, Birth::Inherit, None)
}

#[cfg(feature="wp87-witness")]
pub(crate) fn spawn_pinned_measurement(spec: UserTaskSpec,slot:u32)->Result<Pid,i64>{
    if !online_mask().contains(slot){return Err(EINVAL);}
    spawn_user_inner(spec, false, Birth::Inherit, Some(slot))
}

/// Register the boot-only ring-3 init before making it runnable.
pub(crate) fn spawn_gui_init(spec: UserTaskSpec) -> Result<Pid, i64> {
    spawn_user_inner(spec, false, Birth::Init, None)
}

/// Kernel GUI caller; ordinary SYS_SPAWN never chooses this role.
pub(crate) fn spawn_desktop(spec: UserTaskSpec) -> Result<Pid, i64> {
    spawn_user_inner(spec, false, Birth::Desktop, None)
}

fn spawn_user_inner(spec: UserTaskSpec, foreground: bool, birth: Birth, pin: Option<u32>) -> Result<Pid, i64> {
    insert_task(make_user_task(spec, pin)?, foreground, birth, pin.is_some())
}

fn make_user_task(spec: UserTaskSpec, pin: Option<u32>) -> Result<Task, i64> {
    let stack = KernelStack::new().ok_or(ENOMEM)?;
    let top = stack.top();
    let frame_addr = top - size_of::<TrapFrame>() as u64;
    // SAFETY: кадр помещается в вершину только что выделенного стека; выравнивание 16.
    unsafe { core::ptr::write(frame_addr as *mut TrapFrame, spec.frame) };
    let context = build_initial_context(frame_addr, idt::trap_exit_address(), 0, 0);
    Ok(Task {
        pid: 0,
        parent: spec.parent,
        uid: spec.uid,
        gid: spec.gid,
        copy_faultin: false,
        pgid: match spec.pgid { None => 0, Some(0) => u32::MAX, Some(p) => p },
        name: spec.name,
        kind: TaskKind::User,
        state: TaskState::Ready,
        home_cpu: match pin {
            Some(slot) => slot,
            None => {
                let cur = percpu::current().cpu_id;
                if spec.affinity.contains(cur) {
                    cur
                } else {
                    spec.affinity.intersection(online_mask()).iter().next().unwrap_or(cur)
                }
            }
        },
        affinity: if let Some(slot)=pin {
            slot_bit(slot).ok_or(EINVAL)?
        } else {
            let inherited = spec.affinity.intersection(online_mask());
            if inherited == CpuSet::EMPTY { online_mask() } else { inherited }
        },
        exited: false,
        is_idle: false,
        context: Arc::new(AtomicU64::new(context)),
        _kstack: Some(stack),
        kstack_top: top,
        space: Some(spec.space),
        fs_base: spec.fs_base,
        tls_state: spec.tls_state,
        tls_block: spec.tls_block,
        clone_stack: spec.clone_stack,
        files: spec.files,
        cwd: spec.cwd,
        env: spec.env,
        stopped: false,
        stop_sig: 0,
        wait_stop_sig: 0,
        wait_continued: false,
        killed: false,
        kill_code: 0,
        cpu_ticks: 0,
        start_tick: 0,
        actions: signal::DEFAULT_ACTIONS,
        blocked: 0,
        pending: 0,
        alarm: crate::alarm::Alarm::DISARMED,
        restart_pipe_read: false,
        wait_keys: Vec::new(),
        sig_frames: signal::new_frames(),
        vmas: spec.vmas,
        libs: spec.libs,
        rss_peak: 0,
        mem_limit: spec.mem_limit,
        slice: TIME_SLICE,
        native_wake: NativeWake::Off,
        #[cfg(feature="wp87-exact")]
        sleep_tsc: 0,
        #[cfg(feature="wp87-exact")]
        run: deadline::policy::Run::default(),
    })
}

/// Пустой AP не ждёт в общей очереди ради попытки забрать чужую задачу.
/// Смена контекста, обработка выхода и локальная очередь требуют обычного
/// захвата. При занятом SCHED запрос сохраняется до следующего тика или IPI.
fn lock_for_schedule(cpu: usize, idle: bool) -> Option<SpinLockGuard<'static, Option<Scheduler>>> {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::active() {return Some(SCHED.lock());}
    if cpu != 0 && idle && PENDING_EXIT[cpu].load(Ordering::Relaxed) == 0 && ready::len(cpu) == 0 {
        SCHED.try_lock()
    } else {
        Some(SCHED.lock())
    }
}

/// Выбирает следующую задачу и переключается на неё.
pub fn schedule() {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::fenced(){return;}
    let irq = cpu::irq_save();
    crate::tlb::sync();
    let pc = percpu::current();
    let cpu_id = pc.cpu_id as usize;
    let idle = pc.current_pid.load(Ordering::Relaxed) == pc.idle_pid.load(Ordering::Relaxed);
    let mut wake_parent: Option<Pid> = None;
    #[cfg(feature="wp87-exact")]
    let mut program = None;
    let switch = {
        let Some(mut guard) = lock_for_schedule(cpu_id, idle) else {
            cpu::irq_restore(irq);
            return;
        };
        match guard.as_mut() {
            None => None,
            Some(sched) => {
                // WP8.2: зомби с прошлого переключения окончательно покинул
                // свой стек — теперь `wait` может его забрать. Будим родителя.
                let pending = PENDING_EXIT[cpu_id].swap(0, Ordering::Relaxed);
                if pending != 0 {
                    let pid = pending - 1;
                    if let Some(task) = sched.tasks.get_mut(&pid) {
                        task.exited = true;
                        if task.parent != 0 {
                            wake_parent = Some(task.parent);
                        }
                    }
                }
                percpu::current().need_resched.store(false, Ordering::Relaxed);
                let prev_pid = percpu::current().current_pid.load(Ordering::Relaxed);
                // Задачу могли разбудить между wait_on и schedule. Пока
                // context == 0, ни один другой CPU не мог её подобрать.
                if let Some(t) = sched.tasks.get_mut(&prev_pid)
                    && t.state == TaskState::Ready
                    && !t.stopped
                {
                    t.state = TaskState::Running;
                    ready::with_queue(t.home_cpu as usize, |q| q.retain(|&p| p != prev_pid));
                }
                let next_pid = sched.pick_next(cpu_id);
                let change = if next_pid == prev_pid {
                    if let Some(task) = sched.tasks.get_mut(&prev_pid) {
                        task.slice = TIME_SLICE;
                    }
                    None
                } else {
                    let fs_base = cpu::read_fs_base();
                    let prev = sched.tasks.get_mut(&prev_pid).expect("current task vanished");
                    #[cfg(feature="wp87-witness")]
                    if matches!(prev.state,TaskState::Sleeping(_)){crate::time::audit::switched(prev_pid);}
                    prev.fs_base = fs_base;
                    if prev.state == TaskState::Running {
                        prev.state = TaskState::Ready;
                        // WP11.3.1: остановленная задача уходит с CPU и в
                        // runqueue не возвращается до SIGCONT/SIGKILL.
                        let prev_stopped = prev.stopped;
                        // WP1.1f-d: строгий per-CPU pick_next смотрит ТОЛЬКО в СВОИ
                        // runqueue. Если вытесняемая задача не вернётся в очередь,
                        // она потеряется (никто её больше не выберет). Idle в очередь
                        // класть нельзя — он всегда выбирается при пустой runqueue.
                        if !prev.is_idle && !prev_stopped {
                            if !prev.affinity.contains(prev.home_cpu) {
                                prev.home_cpu = prev.affinity.iter().next().expect("пустая маска задачи");
                            }
                            ready::with_queue(prev.home_cpu as usize, |q| q.push_back(prev_pid));
                            // Аудит 2026-12-29: задача, чья affinity увела
                            // её на другой CPU (irqtest cpu1-only), клалась
                            // в чужую очередь без IPI вне wp87-exact: целевой
                            // AP спал в HLT с остановленным таймером, а
                            // украсть задачу обратно запрещала affinity —
                            // зависание. Пинок нужен в любом профиле.
                            if prev.home_cpu != pc.cpu_id {
                                crate::smp::reschedule_cpu(prev.home_cpu);
                            }
                        }
                    } else if matches!(prev.state, TaskState::Zombie(_)) {
                        // WP8.2: стек зомби освободится только после switch;
                        // отметку обработает следующий schedule на этом CPU.
                        PENDING_EXIT[cpu_id]
                            .store(prev_pid.wrapping_add(1), Ordering::Relaxed);
                    }
                    let save = prev.context.as_ptr();
                    let next = sched.tasks.get_mut(&next_pid).expect("picked task vanished");
                    next.state = TaskState::Running;
                    next.slice = TIME_SLICE;
                    let load = next.context.swap(0, Ordering::Acquire);
                    assert_ne!(load, 0, "task stack still in use");
                    if next.kstack_top != 0 {
                        gdt::set_kernel_stack(next.kstack_top);
                        percpu::current().kernel_stack_top.store(next.kstack_top, Ordering::Relaxed);
                    }
                    cpu::write_fs_base(next.fs_base);
                    let cr3 = next.space.as_deref().map(|s| s.pml4()).unwrap_or_else(paging::kernel_pml4);
                    if cpu::read_cr3() & ADDR_MASK != cr3 {
                        // SAFETY: cr3 — PML4 задачи (или ядра); верхняя половина у всех
                        // пространств общая, поэтому текущий код и стек остаются отображены.
                        unsafe { cpu::write_cr3(cr3) };
                    }
                    let pc = percpu::current();
                    pc.current_pid.store(next_pid, Ordering::Relaxed);
                    #[cfg(feature="wp87-witness")]
                    pc.context_switches.fetch_add(1, Ordering::Release);
                    #[cfg(not(feature="wp87-witness"))]
                    pc.context_switches.fetch_add(1, Ordering::Relaxed);
                    Some((save, load))
                };
                #[cfg(feature="wp87-exact")]
                if crate::time::precise::active() {
                    program=Some(deadline::enter(sched,pc.cpu_id,prev_pid,next_pid));
                }
                change
            }
        }
    };
    #[cfg(feature="wp87-exact")]
    if let Some(target)=program {crate::time::precise::arm(target);}
    if let Some(parent) = wake_parent {
        wake_task(parent, TaskState::BlockedWait);
    }
    if let Some((save, load)) = switch {
        // SAFETY: ячейка RSP живёт до освобождения задачи после переключения.
        // Запись атомарна и выровнена, load — RSP, сохранённый
        // switch_context или build_initial_context; прерывания запрещены.
        unsafe { switch_context(save, load) };
        // Аудит 2026-12-29 (зависание после threadtest): зомби, ушедший с
        // этого CPU, оставил PENDING_EXIT, а возобновившаяся задача (idle)
        // раньше обрабатывала его только в следующем schedule() — но idle
        // сначала уходил в HLT (таймер AP в простое остановлен), и родитель
        // в wait не просыпался никогда. Обрабатываем сразу после switch:
        // зомби уже не на своём стеке, wait может его забрать.
        process_pending_exit();
    }
    cpu::irq_restore(irq);
}

/// WP8.2: отмечает зомби, окончательно ушедшего со стека этого CPU, и
/// будит родителя. Вызывается из schedule() после switch_context и в
/// начале schedule() (страховка для путей без переключения).
fn process_pending_exit() {
    let cpu_id = percpu::current().cpu_id as usize;
    let pending = PENDING_EXIT[cpu_id].swap(0, Ordering::Relaxed);
    if pending == 0 {
        return;
    }
    let pid = pending - 1;
    let parent = {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        match sched.tasks.get_mut(&pid) {
            Some(task) => {
                task.exited = true;
                task.parent
            }
            None => 0,
        }
    };
    if parent != 0 {
        wake_task(parent, TaskState::BlockedWait);
    }
}

/// Добровольно отдаёт процессор.
pub fn yield_now() {
    schedule();
}

/// Обрабатывает одноразовый SIGALRM под SCHED в обоих режимах таймера.
/// Замаскированный или игнорируемый сигнал остаётся ожидающим, не прерывая ожидания.
fn alarm_interrupt(task: &mut Task, tick: u64) -> bool {
    if matches!(task.state, TaskState::Zombie(_)) || !task.alarm.take_expired(tick) {
        return false;
    }
    let bit = 1u64 << (signal::SIGALRM - 1);
    task.pending |= bit;
    signal::effective(bit, task.blocked, &task.actions) != 0
        && matches!(
            task.state,
            TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait
                | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..)
        )
}

/// Вызывается из обработчика таймера (системный тик, живёт на BSP).
pub fn on_tick(now: u64) {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return };
    // WP1.1f-d: проспавшиеся кладём в runqueue своего CPU; чужой CPU пнём IPI.
    let mut wakes: Vec<u32> = Vec::new();
    for task in sched.tasks.values_mut() {
        let alarm = alarm_interrupt(task, now);
        let ready = match task.state {
            TaskState::Sleeping(until) => now >= until,
            // WP7.5: ожидание с таймаутом истекло (poll, recvfrom).
            TaskState::BlockedOnUntil(_, deadline) => now >= deadline,
            _ => false,
        };
        let interrupted = alarm && !ready;
        if ready || interrupted {
            if matches!(task.state, TaskState::Sleeping(_)) {
                if ready {
                    #[cfg(feature="wp87-witness")]
                    crate::time::audit::expired(task.pid, percpu::current().cpu_id, 0, 0, 0);
                    task.native_wake.expired();
                } else {
                    task.native_wake.signal(true);
                }
            }
            task.state = TaskState::Ready;
            let home = task.home_cpu;
            enqueue_wake(task.pid, home, false, task.stopped);
            // Пинок по переходу в Ready (см. wake_task, аудит HLT).
            wakes.push(home);
        }
    }
    let current = percpu::current().current_pid.load(Ordering::Relaxed);
    let mut resched = false;
    if let Some(task) = sched.tasks.get_mut(&current) {
        task.cpu_ticks += 1;
        if task.is_idle {
            resched = !wakes.is_empty();
        } else {
            task.slice = task.slice.saturating_sub(1);
            resched = task.slice == 0;
        }
    }
    drop(guard);
    for home in wakes {
        if home != percpu::current().cpu_id {
            crate::smp::reschedule_cpu(home);
        }
    }
    if resched {
        percpu::current().need_resched.store(true, Ordering::Relaxed);
    }
}

/// WP1.1f-d: тик таймера прикладного CPU. Отличается от [`on_tick`]:
/// * НЕ будит спящих по системному времени (это делает BSP — источник TICKS) и
/// * НЕ увеличивает никакой глобальный счётчик времени.
/// Только уменьшает квант текущей задачи этого процессора и (для статистики)
/// инкрементирует её per-CPU cpu_ticks; при исчерпании кванта ставит need_resched.
pub fn on_ap_tick() {
    let pc = percpu::current();
    let current = pc.current_pid.load(Ordering::Relaxed);
    // В прерывании этого CPU смены задачи быть не может. У idle нет кванта,
    // поэтому для статистики достаточно своего счётчика без общего замка.
    if current == pc.idle_pid.load(Ordering::Relaxed) {
        AP_IDLE_TICKS[pc.cpu_id as usize].fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return };
    let mut resched = false;
    if let Some(task) = sched.tasks.get_mut(&current) {
        task.cpu_ticks += 1;
        if !task.is_idle {
            task.slice = task.slice.saturating_sub(1);
            resched = task.slice == 0;
        }
    }
    drop(guard);
    if resched {
        percpu::current().need_resched.store(true, Ordering::Relaxed);
    }
}

/// Хвост прерывания: отложенное переключение, доставка kill и сигналов.
pub fn on_trap_exit(frame: &mut TrapFrame) {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::fenced(){return;}
    let slot = percpu::current().cpu_id;
    if slot != 0 && !crate::smp::is_ap_irq_ready(slot) { return; }
    // WP1.1f-d: guard `cpu_id == 0` снят — у каждого CPU свой idle и свой
    // pick; переключение вытесняет локальную задачу. Два CPU не пересекаются:
    // runqueue per-CPU, а SCHED-замок исключает одновременный доступ к задачам.
    // schedule сам проверяет наличие SCHED. Предварительный is_running
    // поставил бы даже пустые AP в общую очередь при широковещательном IPI.
    if percpu::current().need_resched.load(Ordering::Relaxed) {
        schedule();
    }
    if frame.from_user() && current_killed() {
        let code = with_current(|t| t.kill_code);
        crate::process::exit_current(code);
    }
    // WP11.3.1: текущую задачу остановили (сама себя SIGSTOP или другой
    // CPU) — уходим с CPU до возврата в ring 3. Сюда вернёмся после
    // SIGCONT/SIGKILL; kill перепроверяется, SIGCONT доставит deliver.
    if frame.from_user() && with_current(|t| t.stopped) {
        schedule();
        if current_killed() {
            let code = with_current(|t| t.kill_code);
            crate::process::exit_current(code);
        }
    }
    // WP2.1: доставляем один отложенный сигнал перед возвратом в ring 3.
    signal::deliver(frame);
}

/// PID текущей задачи.
pub fn current_pid() -> Pid {
    percpu::current().current_pid.load(Ordering::Relaxed)
}

/// uid текущей задачи; `None` — планировщик ещё не запущен или задача
/// не найдена (ранняя загрузка, доверенный контекст ядра). Для гейтов
/// чувствительных файлов (15.5 строка 11): ring-3 всегда имеет задачу,
/// поэтому `None` не может быть способом обхода из userland.
pub fn current_uid() -> Option<u32> {
    let guard = SCHED.lock();
    let sched = guard.as_ref()?;
    sched.tasks.get(&current_pid()).map(|t| t.uid)
}

/// uid/gid текущей задачи одним снимком (WP10.6.3: владелец нового
/// файла); `None` — ранняя загрузка без планировщика.
pub fn current_creds() -> Option<(u32, u32)> {
    let guard = SCHED.lock();
    let sched = guard.as_ref()?;
    sched.tasks.get(&current_pid()).map(|t| (t.uid, t.gid))
}

/// Задача в снимке секции диагностики дампа (15.5 строка 11).
#[derive(Clone, Copy, Default)]
pub struct CrashTask {
    pub pid: Pid,
    pub parent: Pid,
    pub uid: u32,
    pub gid: u32,
    /// Код состояния как в формате дампа | stopped << 8.
    pub state: u32,
    pub home_cpu: u32,
    pub name: [u8; 32],
}

/// Снимок задач для дампа после остановки остальных CPU. Никакой кучи:
/// пишет в готовый буфер вызывающего. Замок берётся только try_lock:
/// если его держал остановленный CPU, таблица могла быть посреди
/// мутации — возвращаем `None` (дамп честно отметит недоступность),
/// а не рваные данные и не вечный спин. `Some((записано, всего))`.
pub fn crash_tasks(out: &mut [CrashTask]) -> Option<(usize, usize)> {
    let guard = SCHED.try_lock()?;
    let sched = guard.as_ref()?;
    let total = sched.tasks.len();
    let mut n = 0;
    for t in sched.tasks.values() {
        if n >= out.len() {
            break;
        }
        let state = match t.state {
            TaskState::Ready => 0,
            TaskState::Running => 1,
            TaskState::Sleeping(_) => 2,
            TaskState::BlockedKeyboard => 3,
            TaskState::BlockedWait => 4,
            TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..) => 5,
            TaskState::Zombie(_) => 6,
        } | if t.stopped { 0x100 } else { 0 };
        let mut name = [0u8; 32];
        let take = t.name.len().min(31);
        name[..take].copy_from_slice(&t.name.as_bytes()[..take]);
        out[n] = CrashTask {
            pid: t.pid, parent: t.parent, uid: t.uid, gid: t.gid,
            state, home_cpu: t.home_cpu, name,
        };
        n += 1;
    }
    Some((n, total))
}

/// Вид задачи (None — нет такой или уже zombie).
pub fn task_kind(pid: Pid) -> Option<TaskKind> {
    let guard = SCHED.lock();
    let task = guard.as_ref()?.tasks.get(&pid)?;
    (!matches!(task.state, TaskState::Zombie(_))).then_some(task.kind)
}

/// WP10.6.2: вид и владелец задачи одним снимком под замком (None — нет
/// такой или уже zombie). Проверка прав kill/сигналов в `process` сверяет
/// uid вызывающего с этим владельцем.
pub fn task_owner(pid: Pid) -> Option<(TaskKind, u32)> {
    let guard = SCHED.lock();
    let task = guard.as_ref()?.tasks.get(&pid)?;
    (!matches!(task.state, TaskState::Zombie(_))).then_some((task.kind, task.uid))
}

/// 15.5 строка 18: текущая задача внутри copy_from/to_user? `None` —
/// SCHED занят (обработчик #PF копии повторит инструкцию, если только
/// копия не идёт под взятым SCHED — это различает per-CPU маркер).
pub fn current_copy_faultin() -> Option<bool> {
    let guard = SCHED.try_lock()?;
    let sched = guard.as_ref()?;
    let current = percpu::current().current_pid.load(Ordering::Relaxed);
    sched.tasks.get(&current).map(|t| t.copy_faultin)
}

/// Выполняет `f` над текущей задачей (под замком; `f` не должна блокироваться).
pub fn with_current<R>(f: impl FnOnce(&mut Task) -> R) -> R {
    let mut guard = SCHED.lock();
    let sched = guard.as_mut().expect("scheduler is not running");
    let current = percpu::current().current_pid.load(Ordering::Relaxed);
    f(sched.tasks.get_mut(&current).expect("current task vanished"))
}

/// 15.5 строка 3: применяет правку VMA ко всем потокам одного адресного
/// пространства. У каждого потока своя копия списка (clone её копирует),
/// broadcast держит копии одинаковыми; mm-мьютекс пространства сериализует
/// сами операции mmap/munmap/mprotect между потоками.
pub fn with_sibling_vmas(space: &Arc<AddressSpace>, mut f: impl FnMut(&mut VmaList)) {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return };
    for task in sched.tasks.values_mut() {
        if task.space.as_ref().is_some_and(|s| Arc::ptr_eq(s, space)) {
            f(&mut task.vmas);
        }
    }
}

/// 15.5 строка 3: снимает PTE страниц MAP_SHARED объекта со смещением
/// `>= from_offset` во всех задачах (усечение файла: доступ за новым EOF
/// обязан дать SIGBUS, а не читать старый кадр). VMA и страницы остаются:
/// рост файла поднимет PTE обратно по #PF. Сбор под SCHED, снятие — вне
/// его (TLB/фреймы под SCHED не трогаем дольше необходимого).
pub fn zap_mapped(object_id: u64, from_offset: u64) {
    let mut targets: Vec<(Arc<AddressSpace>, u64)> = Vec::new();
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        for task in sched.tasks.values() {
            let Some(space) = &task.space else { continue };
            for vma in &task.vmas.areas {
                let Some(backing) = &vma.backing else { continue };
                if !backing.shared || backing.object.id != object_id {
                    continue;
                }
                for (i, page) in vma.pages.iter().enumerate() {
                    if let Some(page) = page {
                        if page.offset >= from_offset {
                            targets.push((space.clone(), vma.start + i as u64 * 4096));
                        }
                    }
                }
            }
        }
    }
    targets.sort_by_key(|(space, virt)| (Arc::as_ptr(space) as usize, *virt));
    targets.dedup_by(|a, b| Arc::ptr_eq(&a.0, &b.0) && a.1 == b.1);
    for (space, virt) in targets {
        space.unmap_remote(virt);
    }
}

/// WP5.8: проверяет лимит памяти текущего процесса — можно ли добавить `add_pages`
/// пользовательских страниц. Учитывает текущее число страниц адресного пространства
/// и обновляет пик. false — превышение лимита (вызывающий вернёт ENOMEM).
pub fn memory_allow(add_pages: usize) -> bool {
    with_current(|t| {
        let current = t.space.as_deref().map(|s| s.user_pages()).unwrap_or(0);
        t.rss_peak = t.rss_peak.max(current);
        t.mem_limit == 0 || current + add_pages <= t.mem_limit
    })
}

/// WP5.8: задаёт лимит пользовательских страниц текущего процесса (0 — без лимита).
/// Возвращает `ENOMEM`, если запрошенный лимит меньше уже занятых страниц.
pub fn set_mem_limit(pages: usize) -> Result<(), i64> {
    with_current(|t| {
        let current = t.space.as_deref().map(|s| s.user_pages()).unwrap_or(0);
        if pages != 0 && pages < current {
            return Err(ENOMEM);
        }
        t.mem_limit = pages;
        Ok(())
    })
}

/// 15.5 строка 4 (WP5.8): RSS текущей задачи для `SYS_MEM_INFO` —
/// (отображённые пользовательские страницы, пик, лимит страниц).
/// Пик актуализируется тем же замером, что отдаётся вызывающему.
pub fn mem_info() -> (usize, usize, usize) {
    with_current(|t| {
        let rss = t.space.as_deref().map(|s| s.user_pages()).unwrap_or(0);
        t.rss_peak = t.rss_peak.max(rss);
        (rss, t.rss_peak, t.mem_limit)
    })
}

/// Попросили ли текущую задачу завершиться.
pub fn current_killed() -> bool {
    let guard = SCHED.lock();
    match guard.as_ref() {
        Some(sched) => {
            let current = percpu::current().current_pid.load(Ordering::Relaxed);
            sched.tasks.get(&current).map(|t| t.killed).unwrap_or(false)
        }
        None => false,
    }
}

/// Переводит текущую задачу в состояние ожидания и переключается.
/// Вызывающий должен запретить прерывания до проверки условия ожидания.
fn block_current(state: TaskState) {
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        let current = percpu::current().current_pid.load(Ordering::Relaxed);
        let task = sched.tasks.get_mut(&current).expect("current task vanished");
        if task.killed || task.is_idle {
            return;
        }
        task.state = state;
    }
    schedule();
}

/// Спит до тика `tick` (может проснуться раньше, если задачу убивают).
pub fn sleep_until(tick: u64) {
    let irq = cpu::irq_save();
    if crate::time::ticks() < tick {
        block_current(TaskState::Sleeping(tick));
    }
    cpu::irq_restore(irq);
}

/// Системный сон в обоих режимах. Проверка сигнала, публикация ожидания и
/// выбор причины пробуждения выполняются под одним замком SCHED.
pub(crate) fn sleep_native(tick: u64, #[cfg(feature="wp87-exact")] absolute: u64) -> SleepOutcome {
    let irq = cpu::irq_save();
    let outcome = {
        let mut guard = SCHED.lock();
        if let Some(sched) = guard.as_mut() {
            let pid = percpu::current().current_pid.load(Ordering::Relaxed);
            if let Some(task) = sched.tasks.get_mut(&pid) {
                let interrupted =
                    task.killed || task.is_idle || signal::effective(task.pending, task.blocked, &task.actions) != 0;
                let due = crate::time::ticks() >= tick;
                #[cfg(feature="wp87-exact")]
                let due = if absolute!=0 {crate::time::precise::tsc()>=absolute} else {due};
                let result = task.native_wake.begin(interrupted, due);
                if result.is_none() {
                    #[cfg(feature="wp87-exact")]
                    {task.sleep_tsc=absolute;}
                    task.state = TaskState::Sleeping(tick);
                    #[cfg(feature="wp87-witness")]
                    crate::time::audit::waiting(pid);
                }
                result
            } else {
                Some(SleepOutcome::Interrupted)
            }
        } else {
            Some(SleepOutcome::Interrupted)
        }
    };
    let result = outcome.unwrap_or_else(|| {
        schedule();
        with_current(|task| task.native_wake.finish())
    });
    cpu::irq_restore(irq);
    result
}

/// Ждёт события клавиатуры (вызывается с запрещёнными прерываниями).
pub fn block_on_keyboard() {
    block_current(TaskState::BlockedKeyboard);
}

/// WP6.6: блокирует текущую задачу в очереди `key`, если `still()` истинно.
/// Условие проверяется ПОД замком планировщика: будящий ([`wake_on`]) берёт
/// тот же замок, поэтому изменение между проверкой и сном не теряется — даже
/// если будящий работает на другом CPU. Убитая задача и задача с ожидающим
/// сигналом не засыпают (вызывающий проверяет [`current_interrupted`]).
/// `still` может брать замки «ниже» планировщика (порядок SCHED → они).
pub fn wait_on(key: u64, still: impl FnOnce() -> bool) {
    let irq = cpu::irq_save();
    let block = {
        let mut guard = SCHED.lock();
        match guard.as_mut() {
            None => false,
            Some(sched) => {
                let current = percpu::current().current_pid.load(Ordering::Relaxed);
                let task = sched.tasks.get_mut(&current).expect("current task vanished");
                let interrupted = task.killed || signal::effective(task.pending, task.blocked, &task.actions) != 0;
                if interrupted || task.is_idle || !still() {
                    false
                } else {
                    task.state = TaskState::BlockedOn(key);
                    true
                }
            }
        }
    };
    if block {
        schedule();
    }
    cpu::irq_restore(irq);
}

/// WP7.5: как [`wait_on`], но не дольше тика `deadline` (таймер разбудит задачу
/// сам — см. [`on_tick`]). Возвращает true, если задача действительно спала.
pub fn wait_on_timeout(key: u64, deadline: u64, still: impl FnOnce() -> bool) -> bool {
    let irq = cpu::irq_save();
    let block = {
        let mut guard = SCHED.lock();
        match guard.as_mut() {
            None => false,
            Some(sched) => {
                let current = percpu::current().current_pid.load(Ordering::Relaxed);
                let task = sched.tasks.get_mut(&current).expect("current task vanished");
                let interrupted = task.killed || signal::effective(task.pending, task.blocked, &task.actions) != 0;
                if interrupted || task.is_idle || !still() || crate::time::ticks() >= deadline {
                    false
                } else {
                    task.state = TaskState::BlockedOnUntil(key, deadline);
                    true
                }
            }
        }
    };
    if block {
        schedule();
    }
    cpu::irq_restore(irq);
    block
}

/// 15.5 row15: как [`wait_on_timeout`], но ожидание будится по ЛЮБОМУ из
/// `keys` (poll нескольких FD: два сокета, канал и клавиатура независимы).
/// Ключи пишутся в задачу под тем же замком SCHED, под которым проверяется
/// `still` и под которым работает `wake_on`, — пробуждение не теряется.
pub fn wait_on_timeout_multi(keys: &[u64], deadline: u64, still: impl FnOnce() -> bool) -> bool {
    let irq = cpu::irq_save();
    let block = {
        let mut guard = SCHED.lock();
        match guard.as_mut() {
            None => false,
            Some(sched) => {
                let current = percpu::current().current_pid.load(Ordering::Relaxed);
                let task = sched.tasks.get_mut(&current).expect("current task vanished");
                let interrupted = task.killed || signal::effective(task.pending, task.blocked, &task.actions) != 0;
                if interrupted || task.is_idle || !still() || crate::time::ticks() >= deadline {
                    false
                } else {
                    task.wait_keys.clear();
                    task.wait_keys.extend_from_slice(keys);
                    task.state = TaskState::BlockedOnUntil(keys.first().copied().unwrap_or(0), deadline);
                    true
                }
            }
        }
    };
    if block {
        schedule();
        // Сон кончился (событие/таймер/сигнал): ключи больше не наши.
        let mut guard = SCHED.lock();
        if let Some(sched) = guard.as_mut() {
            let current = percpu::current().current_pid.load(Ordering::Relaxed);
            if let Some(task) = sched.tasks.get_mut(&current) {
                task.wait_keys.clear();
            }
        }
    }
    cpu::irq_restore(irq);
    block
}

/// WP6.6: будит всех, кто ждёт в очереди `key`. Состояние меняется под тем же
/// замком, под которым найдено (без гонки «собрал PID — разбудил»).
pub fn wake_on(key: u64) {
    wake_on_count(key);
}

/// WP5.6: будит всех, кто ждёт в очереди `key`, и возвращает число разбуженных задач.
pub fn wake_on_count(key: u64) -> usize {
    let mut woke = 0usize;
    let mut remote = CpuSet::EMPTY;
    let mut local = false;
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return 0 };
        for task in sched.tasks.values_mut() {
            let waiting = matches!(task.state, TaskState::BlockedOn(k) | TaskState::BlockedOnUntil(k, _) if k == key)
                || (matches!(task.state, TaskState::BlockedOnUntil(..)) && task.wait_keys.contains(&key));
            if waiting {
                task.state = TaskState::Ready;
                woke += 1;
                enqueue_wake(task.pid, task.home_cpu, true, task.stopped);
                // Как в wake_task: пинок по переходу в Ready, даже если
                // задача уже стояла в очереди (аудит 2026-12-29, HLT).
                if task.home_cpu == percpu::current().cpu_id {
                    // WP6.2: разбуженная задача на этом же CPU — просим
                    // переключиться сразу на выходе из обработчика, иначе она
                    // ждёт, пока доработают кванты других задач (десятки мс).
                    local = true;
                } else {
                    remote = remote.union(slot_bit(task.home_cpu).expect("некорректный логический слот"));
                }
            }
        }
    }
    if local {
        percpu::current().need_resched.store(true, Ordering::Relaxed);
    }
    for cpu in remote.iter() { crate::smp::reschedule_cpu(cpu); }
    woke
}

/// Прервано ли ожидание текущей задачи: kill или сигнал, готовый к доставке.
pub fn current_interrupted() -> bool {
    let guard = SCHED.lock();
    let Some(sched) = guard.as_ref() else { return false };
    let current = percpu::current().current_pid.load(Ordering::Relaxed);
    sched.tasks.get(&current).is_some_and(|t| t.killed || signal::effective(t.pending, t.blocked, &t.actions) != 0)
}

/// Будит всех, кто ждёт клавиатуру.
pub fn wake_keyboard_waiters() {
    let mut pids = Vec::new();
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        for task in sched.tasks.values_mut() {
            if task.state == TaskState::BlockedKeyboard && !task.is_idle {
                pids.push(task.pid);
            }
        }
    }
    for pid in pids {
        wake_task(pid, TaskState::BlockedKeyboard);
    }
}

/// Результат попытки забрать завершившегося потомка.
pub enum Reap {
    /// Потомок завершился: (pid, код, задача — для освобождения вне замка).
    Done(Pid, i32, Box<Task>),
    /// Подходящих потомков нет.
    NoChildren,
    /// Потомки есть, но ещё работают (текущая задача переведена в ожидание).
    Blocked,
}

/// Забирает зомби-потомка (`filter` = конкретный PID или любой);
/// если таких нет, но есть живые потомки и `block`, переводит текущую задачу в BlockedWait.
pub fn reap_child(filter: Option<Pid>, block: bool) -> Reap {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return Reap::NoChildren };
    let parent = percpu::current().current_pid.load(Ordering::Relaxed);
    #[cfg(feature = "wp116-statusd-restart")]
    if block && filter.is_none() && live_status::owner_live(sched, parent) {
        sched.status_lane.owner_wait(parent);
    }
    let matches = |t: &Task| t.parent == parent && t.pid != parent && filter.is_none_or(|p| p == t.pid);
    let zombie = sched
        .tasks
        .values()
        .find(|t| matches(t) && matches!(t.state, TaskState::Zombie(_)) && t.exited)
        .map(|t| t.pid);
    if let Some(pid) = zombie {
        let task = sched.tasks.remove(&pid).expect("zombie vanished");
        let TaskState::Zombie(code) = task.state else { unreachable!() };
        #[cfg(feature = "wp116-statusd-restart")]
        sched.status_lane.reaped(parent, pid, crate::time::ticks());
        return Reap::Done(pid, code, task);
    }
    if !sched.tasks.values().any(|t| matches(t))
        && !sched.gui_reaper.wait_when_empty(parent, filter, block)
    {
        return Reap::NoChildren;
    }
    if block {
        let task = sched.tasks.get_mut(&parent).expect("current task vanished");
        if !task.killed {
            task.state = TaskState::BlockedWait;
        }
    }
    Reap::Blocked
}

/// WP11.3.2: результат попытки забрать событие потомка для waitpid.
pub enum WaitEvent {
    /// Потомок завершился и забран: (pid, код, задача — освободить вне замка).
    Exited(Pid, i32, Box<Task>),
    /// Потомок остановлен сигналом; событие потреблено, потомок жив.
    Stopped(Pid, u32),
    /// Потомок продолжен после остановки; событие потреблено, потомок жив.
    Continued(Pid),
    /// Подходящих потомков нет (ECHILD).
    NoChildren,
    /// Потомки есть, событий нет, WNOHANG: вернуть 0.
    NoEvent,
    /// Потомки есть, событий нет: текущая задача переведена в BlockedWait.
    Blocked,
}

/// 15.5 строка 6: кого ждёт waitpid (POSIX): любого потомка, конкретного
/// или потомков группы процессов.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WaitFilter {
    Any,
    Pid(Pid),
    Group(Pid),
}

/// WP11.3.2: одна попытка waitpid под замком планировщика. Порядок событий
/// одного потомка: выход важнее незабранных stop/continued (зомби забирается
/// целиком), незабранная остановка сообщается раньше продолжения, даже если
/// SIGCONT уже пришёл. Каждое stop/continued-событие сообщается один раз и
/// только при соответствующем флаге; без флага оно сохраняется, а не теряется.
pub fn wait_child(filter: WaitFilter, options: u64) -> WaitEvent {
    use abi::sys::wait::{WCONTINUED, WNOHANG, WUNTRACED};
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return WaitEvent::NoChildren };
    let parent = percpu::current().current_pid.load(Ordering::Relaxed);
    let block = options & WNOHANG == 0;
    #[cfg(feature = "wp116-statusd-restart")]
    if block && filter == WaitFilter::Any && live_status::owner_live(sched, parent) {
        sched.status_lane.owner_wait(parent);
    }
    let matches = |t: &Task| {
        t.parent == parent && t.pid != parent && match filter {
            WaitFilter::Any => true,
            WaitFilter::Pid(p) => p == t.pid,
            WaitFilter::Group(g) => g == t.pgid,
        }
    };
    let zombie = sched
        .tasks
        .values()
        .find(|t| matches(t) && matches!(t.state, TaskState::Zombie(_)) && t.exited)
        .map(|t| t.pid);
    if let Some(pid) = zombie {
        let task = sched.tasks.remove(&pid).expect("zombie vanished");
        let TaskState::Zombie(code) = task.state else { unreachable!() };
        #[cfg(feature = "wp116-statusd-restart")]
        sched.status_lane.reaped(parent, pid, crate::time::ticks());
        return WaitEvent::Exited(pid, code, task);
    }
    if options & WUNTRACED != 0 {
        if let Some(task) = sched.tasks.values_mut().find(|t| matches(t) && t.wait_stop_sig != 0) {
            let (pid, sig) = (task.pid, task.wait_stop_sig);
            task.wait_stop_sig = 0;
            return WaitEvent::Stopped(pid, sig);
        }
    }
    if options & WCONTINUED != 0 {
        if let Some(task) = sched.tasks.values_mut().find(|t| matches(t) && t.wait_continued) {
            task.wait_continued = false;
            return WaitEvent::Continued(task.pid);
        }
    }
    let gui_filter = match filter { WaitFilter::Pid(p) => Some(p), _ => None };
    if !sched.tasks.values().any(|t| matches(t))
        && !sched.gui_reaper.wait_when_empty(parent, gui_filter, block)
    {
        return WaitEvent::NoChildren;
    }
    if !block {
        return WaitEvent::NoEvent;
    }
    let task = sched.tasks.get_mut(&parent).expect("current task vanished");
    if !task.killed {
        task.state = TaskState::BlockedWait;
    }
    WaitEvent::Blocked
}

/// Помечает текущую задачу зомби, передаёт её потомков `new_parent`
/// и будит родителя. После вызова задача больше не выбирается планировщиком.
pub fn mark_current_zombie(code: i32, new_parent: Pid) {
    let mut to_wake = Vec::new();
    #[cfg(feature = "wp116-statusd-restart")]
    let status_retired;
    {
        let mut guard = SCHED.lock();
        let Some(sched) = guard.as_mut() else { return };
        let current = percpu::current().current_pid.load(Ordering::Relaxed);
        #[cfg(feature = "wp116-statusd-restart")]
        { status_retired = live_status::detach(sched, current); }
        let parent = {
            let task = sched.tasks.get_mut(&current).expect("current task vanished");
            task.state = TaskState::Zombie(code);
            task.stopped = false;
            task.stop_sig = 0;
            task.wait_stop_sig = 0;
            task.wait_continued = false;
            task.parent
        };
        let new_parent = sched.gui_reaper.retire(current, parent, new_parent);
        for task in sched.tasks.values_mut() {
            if task.parent == current && task.pid != current && !task.is_idle {
                task.parent = new_parent;
            }
        }
        for p in [parent, new_parent] {
            if let Some(t) = sched.tasks.get_mut(&p) {
                if t.state == TaskState::BlockedWait && !t.is_idle {
                    to_wake.push(p);
                }
            }
        }
        if sched.foreground == current {
            sched.foreground = 0;
        }
    }
    #[cfg(feature = "wp116-statusd-restart")]
    drop(status_retired);
    for p in to_wake {
        wake_task(p, TaskState::BlockedWait);
    }
    // Другой CPU примет reschedule-IPI; свой (текущий) переключим здесь.
    percpu::current().need_resched.store(true, Ordering::Relaxed);
}

/// WP11.5: замена таймера под тем же замком, что и обработка тика.
pub fn replace_current_alarm(seconds: u64) -> Result<u64, i64> {
    with_current(|task| {
        let now = crate::time::ticks();
        // BSP мог инкрементировать TICKS и ещё не получить SCHED.
        // Истёкший сигнал не теряется при одновременной отмене/замене.
        if task.alarm.take_expired(now) {
            task.pending |= 1u64 << (signal::SIGALRM - 1);
        }
        task.alarm.replace(now, crate::time::HZ, seconds).ok_or(abi::sys::errno::EINVAL)
    })
}

/// 15.5 строка 6: хочет ли родитель `SIGCHLD` об остановке/продолжении
/// потомка (`SA_NOCLDSTOP` отменяет только эти уведомления; о выходе
/// SIGCHLD посылается всегда). Вызывать под SCHED.
fn parent_wants_stop_sigchld(sched: &Scheduler, parent: Pid) -> bool {
    sched.tasks.get(&parent).is_none_or(|t| {
        t.actions[(signal::SIGCHLD - 1) as usize].flags & signal::SA_NOCLDSTOP == 0
    })
}

/// 15.5 строка 6: уведомление родителя об остановке/продолжении потомка.
/// Без `SA_NOCLDSTOP` — SIGCHLD (будит wait/waitpid); с ним SIGCHLD нет,
/// но блокирующий waitpid всё равно будится, событие не теряется.
fn notify_parent_stop(parent: Pid) {
    let wants = {
        let guard = SCHED.lock();
        guard.as_ref().is_none_or(|sched| parent_wants_stop_sigchld(sched, parent))
    };
    if wants {
        request_signal(parent, signal::SIGCHLD);
    } else {
        wake_task(parent, TaskState::BlockedWait);
    }
}

/// WP11.3.1: останавливает текущую задачу из `signal::deliver` (SIGTSTP по
/// умолчанию, дошедший до доставки) и переключается прочь. Возврат — после
/// SIGCONT/SIGKILL, когда задача снова будет выбрана планировщиком.
pub fn stop_current(sig: u32) {
    let parent = with_current(|t| {
        let newly = !t.stopped;
        t.stopped = true;
        t.stop_sig = sig;
        if newly {
            t.wait_stop_sig = sig;
        }
        // POSIX: остановка отменяет ожидающий SIGCONT.
        t.pending &= !(1u64 << (signal::SIGCONT - 1));
        newly.then_some(t.parent)
    });
    if let Some(parent) = parent {
        // Родитель узнаёт об остановке (WP11.3.2: статус stopped забирается
        // waitpid(WUNTRACED); SA_NOCLDSTOP — без SIGCHLD, см. notify).
        notify_parent_stop(parent);
    }
    schedule();
}

/// WP2.1: откладывает сигнал задаче и будит её. `None` — задачи нет.
/// WP11.3.1: SIGSTOP и SIGTSTP по умолчанию останавливают задачу прямо
/// здесь, на стороне отправителя, без пробуждения подлежащего ожидания;
/// SIGCONT снимает остановку; прочие сигналы остановленной задаче только
/// откладываются до SIGCONT (SIGKILL — исключение, он добивает).
pub fn request_signal(pid: Pid, sig: u32) -> Option<TaskKind> {
    if sig == 0 || sig as usize >= signal::NSIG {
        return None;
    }
    let kind;
    let mut notify_parent: Option<Pid> = None;
    let mut resched_home: Option<u32> = None;
    let mut local_resched = false;
    {
        let mut guard = SCHED.lock();
        let sched = guard.as_mut()?;
        let task = sched.tasks.get_mut(&pid)?;
        if matches!(task.state, TaskState::Zombie(_)) || task.is_idle {
            return None;
        }
        kind = Some(task.kind);
        let home = task.home_cpu;
        let bit = 1u64 << (sig - 1);
        // Остановка: SIGSTOP нельзя перехватить/заблокировать (set_action и
        // set_mask это гарантируют); SIGTSTP останавливает только по
        // умолчанию и без блокировки, иначе идёт обычным путём в pending.
        // 15.5 строка 6: SIGTTIN/SIGTTOU по умолчанию останавливают так же,
        // как SIGTSTP; перехваченный/заблокированный/игнорируемый идёт
        // обычным путём в pending (tty-слой решает про EIO до отправки).
        let stop = task.kind == TaskKind::User
            && (sig == signal::SIGSTOP
                || (matches!(sig, signal::SIGTSTP | signal::SIGTTIN | signal::SIGTTOU)
                    && task.actions[(sig - 1) as usize].handler == signal::SIG_DFL
                    && task.blocked & bit == 0));
        if stop {
            if !task.stopped {
                task.stopped = true;
                task.stop_sig = sig;
                task.wait_stop_sig = sig;
                notify_parent = Some(task.parent);
                // Ready-задача уходит из runqueue; Running снимет себя на
                // выходе из прерывания своего CPU (нужен reschedule туда),
                // подлежащее ожидание блокированной задачи не трогаем.
                if task.state == TaskState::Ready && (home as usize) < RUNQUEUE_CPUS {
                    ready::with_queue(home as usize, |q| q.retain(|&p| p != pid));
                }
                if task.state == TaskState::Running {
                    if home == percpu::current().cpu_id {
                        local_resched = true;
                    } else {
                        resched_home = Some(home);
                    }
                }
            }
            task.pending &= !(1u64 << (signal::SIGCONT - 1));
        } else if sig == signal::SIGCONT && task.kind == TaskKind::User {
            let was_stopped = task.stopped;
            task.stopped = false;
            task.stop_sig = 0;
            if was_stopped {
                // WP11.3.2: событие продолжения для waitpid(WCONTINUED) и
                // SIGCHLD родителю (будит его блокирующий wait).
                task.wait_continued = true;
                notify_parent = Some(task.parent);
            }
            // POSIX: SIGCONT отменяет ожидающие стоп-сигналы.
            task.pending &= !((1u64 << (signal::SIGTSTP - 1))
                | (1u64 << (signal::SIGTTIN - 1))
                | (1u64 << (signal::SIGTTOU - 1)));
            task.pending |= bit;
            if was_stopped {
                // Явный обработчик SIGCONT должен исполниться (WP11.5):
                // блокированную задачу будим только ради него и только
                // если сигнал не заблокирован; без обработчика подлежащее
                // ожидание продолжается как было, без ложного EINTR.
                let handler = task.actions[(sig - 1) as usize].handler > signal::SIG_IGN
                    && task.blocked & bit == 0;
                let blocked_state = matches!(
                    task.state,
                    TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait
                        | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..)
                );
                if task.state == TaskState::Ready || (blocked_state && handler) {
                    if matches!(task.state, TaskState::Sleeping(_)) {
                        task.native_wake.signal(true);
                    }
                    #[cfg(feature="wp87-exact")]
                    {task.sleep_tsc=0;}
                    task.state = TaskState::Ready;
                    if enqueue_wake(pid, home, false, false) {
                        if home == percpu::current().cpu_id {
                            local_resched = true;
                        } else {
                            resched_home = Some(home);
                        }
                    }
                }
            } else if matches!(
                task.state,
                TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait
                    | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..)
            ) {
                // Не была остановлена: прежнее поведение WP11.5 (пробуждение
                // ради обработчика; игнорируемый SIGCONT effective() не
                // считает прерыванием ожидания).
                if matches!(task.state, TaskState::Sleeping(_))
                    && task.native_wake == NativeWake::Waiting
                    && !task.native_wake.signal(
                        signal::effective(task.pending, task.blocked, &task.actions) != 0,
                    )
                {
                    // Сигнал сохранён до снятия маски, без пробуждения.
                } else {
                    #[cfg(feature="wp87-exact")]
                    {task.sleep_tsc=0;}
                    enqueue_wake(pid, home, false, false);
                    task.state = TaskState::Ready;
                    if home != percpu::current().cpu_id {
                        resched_home = Some(home);
                    } else {
                        local_resched = true;
                    }
                }
            } else if home != percpu::current().cpu_id {
                resched_home = Some(home);
            } else {
                local_resched = true;
            }
        } else if task.stopped && sig != signal::SIGKILL {
            // Остановленная задача не исполняется: сигнал ждёт SIGCONT.
            task.pending |= bit;
        } else {
            if sig == signal::SIGKILL {
                task.stopped = false;
                task.stop_sig = 0;
            }
            task.pending |= bit;
            if matches!(task.state, TaskState::Sleeping(_)) && task.native_wake == NativeWake::Waiting {
                let actionable = task.killed || signal::effective(task.pending, task.blocked, &task.actions) != 0;
                if !task.native_wake.signal(actionable) {
                    // Сохраняем сигнал до снятия маски, без пробуждения или IPI.
                    return kind;
                }
            }
            let was_blocked = matches!(
                task.state,
                TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..)
            );
            if was_blocked || task.state == TaskState::Ready {
                #[cfg(feature="wp87-exact")]
                {task.sleep_tsc=0;}
                enqueue_wake(pid, home, false, task.stopped);
                task.state = TaskState::Ready;
            }
            // Будим целевой CPU: сигнал доставится на выходе из его прерывания.
            if home != percpu::current().cpu_id {
                resched_home = Some(home);
            } else {
                local_resched = true;
            }
        }
    }
    if let Some(home) = resched_home {
        crate::smp::reschedule_cpu(home);
    }
    if local_resched {
        percpu::current().need_resched.store(true, Ordering::Relaxed);
    }
    if let Some(parent) = notify_parent {
        notify_parent_stop(parent);
    }
    kind
}

/// WP2.1: наследует обработчики и маску при fork (отложенные сигналы — нет).
pub fn inherit_signals(child: Pid, parent: Pid) {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return };
    let Some(parent) = sched.tasks.get(&parent) else { return };
    let actions = parent.actions;
    let blocked = parent.blocked;
    if let Some(child) = sched.tasks.get_mut(&child) {
        child.actions = actions;
        child.blocked = blocked;
        child.pending = 0;
        child.sig_frames.clear();
    }
}

/// Помечает задачу как убитую и будит её. Возвращает её вид.
pub fn request_kill(pid: Pid, code: i32) -> Option<TaskKind> {
    let kind;
    let was_blocked;
    let home;
    {
        let mut guard = SCHED.lock();
        let sched = guard.as_mut()?;
        let task = sched.tasks.get_mut(&pid)?;
        if matches!(task.state, TaskState::Zombie(_)) || task.is_idle {
            return None;
        }
        // WP11.3.1: SIGKILL добивает остановленную задачу.
        let was_stopped = task.stopped;
        task.stopped = false;
        task.stop_sig = 0;
        was_blocked = was_stopped || matches!(
            task.state,
            TaskState::Sleeping(_) | TaskState::BlockedKeyboard | TaskState::BlockedWait | TaskState::BlockedOn(_) | TaskState::BlockedOnUntil(..)
        );
        if matches!(task.state, TaskState::Sleeping(_)) {
            task.native_wake.signal(true);
        }
        if !task.killed {
            task.killed = true;
            task.kill_code = code;
        }
        home = task.home_cpu;
        if was_blocked && task.state != TaskState::Running {
            #[cfg(feature="wp87-exact")]
            {task.sleep_tsc=0;}
            enqueue_wake(pid, home, false, false);
            task.state = TaskState::Ready;
        }
        kind = Some(task.kind);
    }
    // Разбуженная (была блокирована) задача другого CPU — пнём его.
    if was_blocked && home != percpu::current().cpu_id {
        crate::smp::reschedule_cpu(home);
    }
    // Просим переключиться: убитая задача должна сняться с CPU как можно скорее.
    percpu::current().need_resched.store(true, Ordering::Relaxed);
    kind
}

/// Процесс переднего плана (представитель группы: получает ввод с
/// клавиатуры и Ctrl+C/Ctrl+Z адресуются всей его группе).
pub fn foreground() -> Pid {
    SCHED.lock().as_ref().map(|s| s.foreground).unwrap_or(0)
}

/// 15.5 строка 6: группа переднего плана tty (0 — никого).
pub fn foreground_pgid() -> Pid {
    SCHED.lock().as_ref().map(|s| s.foreground_pgid).unwrap_or(0)
}

/// Назначает процесс переднего плана (0 — никого); группа переднего плана
/// берётся из pgid задачи.
pub fn set_foreground(pid: Pid) {
    if let Some(sched) = SCHED.lock().as_mut() {
        sched.foreground = pid;
        sched.foreground_pgid = sched.tasks.get(&pid).map(|t| t.pgid).unwrap_or(0);
    }
}

/// 15.5 строка 6: назначает группу переднего плана tty (`tcsetpgrp`).
/// Представителем становится лидер группы, если он жив, иначе любой её
/// живой член. `false` — такой группы нет.
pub fn set_foreground_group(pgid: Pid) -> bool {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return false };
    let member = sched.tasks.values()
        .filter(|t| t.pgid == pgid && !t.is_idle && !matches!(t.state, TaskState::Zombie(_)))
        .map(|t| t.pid)
        .min_by_key(|&pid| pid != pgid);
    match member {
        Some(pid) => {
            sched.foreground = pid;
            sched.foreground_pgid = pgid;
            true
        }
        None => false,
    }
}

/// 15.5 строка 6: pgid задачи (`None` — задачи нет или она zombie).
pub fn task_pgid(pid: Pid) -> Option<Pid> {
    let guard = SCHED.lock();
    let task = guard.as_ref()?.tasks.get(&pid)?;
    (!matches!(task.state, TaskState::Zombie(_))).then_some(task.pgid)
}

/// 15.5 строка 6: живые члены группы процессов (без idle и zombie).
pub fn group_members(pgid: Pid) -> Vec<Pid> {
    let guard = SCHED.lock();
    let Some(sched) = guard.as_ref() else { return Vec::new() };
    sched.tasks.values()
        .filter(|t| t.pgid == pgid && !t.is_idle && !matches!(t.state, TaskState::Zombie(_)))
        .map(|t| t.pid)
        .collect()
}

/// 15.5 строка 6: все живые пользовательские задачи, кроме вызывающего
/// (цель `kill(-1, sig)`; право на каждую проверяет вызывающий слой).
pub fn all_user_pids_except(caller: Pid) -> Vec<Pid> {
    let guard = SCHED.lock();
    let Some(sched) = guard.as_ref() else { return Vec::new() };
    sched.tasks.values()
        .filter(|t| t.kind == TaskKind::User && t.pid != caller && !t.is_idle
            && !matches!(t.state, TaskState::Zombie(_)))
        .map(|t| t.pid)
        .collect()
}

/// 15.5 строка 6: `setpgid` от имени вызывающего `caller`. Цель — сам
/// вызывающий или его потомок (`ESRCH` иначе, как POSIX); `pgid = 0` —
/// собственная группа цели; явный pgid обязан равняться pid цели или
/// существующей группе (`EINVAL` иначе). Задачи ядра извне не трогаем
/// (`EPERM`). Сессий нет, поэтому проверок сессии и «потомок уже exec»
/// (EACCES) нет — честный остаток строки 6.
pub fn setpgid(caller: Pid, pid: Pid, pgid: Pid) -> Result<(), i64> {
    use abi::sys::errno::{EINVAL, EPERM, ESRCH};
    let target = if pid == 0 { caller } else { pid };
    let mut guard = SCHED.lock();
    let sched = guard.as_mut().ok_or(ESRCH)?;
    let (parent, kind) = match sched.tasks.get(&target) {
        Some(t) if !matches!(t.state, TaskState::Zombie(_)) && !t.is_idle => (t.parent, t.kind),
        _ => return Err(ESRCH),
    };
    if target != caller && parent != caller {
        return Err(ESRCH);
    }
    if kind == TaskKind::Kernel && target != caller {
        return Err(EPERM);
    }
    let new_pgid = if pgid == 0 { target } else { pgid };
    if new_pgid != target
        && !sched.tasks.values().any(|t| t.pgid == new_pgid && !t.is_idle
            && !matches!(t.state, TaskState::Zombie(_)))
    {
        return Err(EINVAL);
    }
    if let Some(t) = sched.tasks.get_mut(&target) {
        t.pgid = new_pgid;
    }
    // Группа переднего плана следует за представителем, если он переехал.
    if sched.foreground == target {
        sched.foreground_pgid = new_pgid;
    }
    Ok(())
}

/// Снимок всех задач.
pub fn snapshot() -> Vec<TaskInfo> {
    let mut guard = SCHED.lock();
    let Some(sched) = guard.as_mut() else { return Vec::new() };
    sched
        .tasks
        .values_mut()
        .map(|t| {
            // WP5.8: актуализируем RSS и пик при каждом снимке.
            let rss = t.space.as_deref().map(|s| s.user_pages()).unwrap_or(0);
            t.rss_peak = t.rss_peak.max(rss);
            TaskInfo {
            pid: t.pid,
            parent: t.parent,
            uid: t.uid,
            gid: t.gid,
            pgid: t.pgid,
            name: t.name.clone(),
            kind: t.kind,
            state: t.state,
            stopped: t.stopped,
            cpu_ticks: if t.is_idle && t.home_cpu != 0 && !crate::time::tickless() {
                AP_IDLE_TICKS[t.home_cpu as usize].load(Ordering::Relaxed)
            } else {
                t.cpu_ticks
            },
            start_tick: t.start_tick,
            user_pages: rss,
            rss_peak: t.rss_peak,
            mem_limit: t.mem_limit,
            is_idle: t.is_idle,
            home_cpu: t.home_cpu,
        }})
        .collect()
}

/// WP9.3.2: задача в перечислении сканера стеков live patch.
pub struct StackTask {
    pub pid: Pid,
    pub state: TaskState,
    /// WP11.3.1: остановлена; стек неподвижен, сканируется как у спящей.
    pub stopped: bool,
    /// Границы стека ядра `[stack_lo, stack_hi)`; `lo == hi` — границы
    /// неизвестны (скан такой задачи неполон по построению).
    pub stack_lo: u64,
    pub stack_hi: u64,
    /// Сохранённый RSP из switch_context; 0 — задача выполняется (или
    /// прямо сейчас переключается) и её стек неподвижен только под
    /// stop_machine.
    pub saved_rsp: u64,
}

/// WP9.3.2: перечисляет все задачи, удерживая SCHED: пока замок взят,
/// невыполняющаяся задача не будет диспетчеризована и не будет
/// забрана reap, поэтому её стек можно читать прямо в замыкании.
/// Замыкание не должно блокироваться и брать замки, кроме heap
/// (цепочка scheduler -> heap разрешена, но вызывающий резервирует
/// ёмкость заранее и под замком не аллоцирует).
///
/// Границы стеков: обычная задача — её KernelStack
/// (`kstack_top - KSTACK_SIZE .. kstack_top`); idle BSP — стек
/// загрузки, idle AP — стек из `smp::admit` (у idle `kstack_top`
/// равен 0, границы берутся явно, а не угадываются по RSP).
pub fn for_each_task_stack(f: &mut dyn FnMut(StackTask)) {
    let guard = SCHED.lock();
    let Some(sched) = guard.as_ref() else { return };
    for t in sched.tasks.values() {
        let (stack_lo, stack_hi) = if t.is_idle {
            if t.home_cpu == 0 {
                crate::boot_stack_range()
            } else {
                crate::smp::ap_idle_stack_range(t.home_cpu).unwrap_or((0, 0))
            }
        } else if t.kstack_top != 0 {
            (t.kstack_top - crate::memory::kstack::KSTACK_SIZE, t.kstack_top)
        } else {
            (0, 0)
        };
        f(StackTask {
            pid: t.pid,
            state: t.state,
            stopped: t.stopped,
            stack_lo,
            stack_hi,
            saved_rsp: t.context.load(Ordering::Acquire),
        });
    }
}

/// Число задач.
pub fn task_count() -> usize {
    SCHED.lock().as_ref().map(|s| s.tasks.len()).unwrap_or(0)
}

impl Task {
    /// Освобождает ресурсы, которые можно отпустить ещё до переключения
    /// (адресное пространство, файлы). Стек ядра освобождается при reap.
    pub fn take_resources(&mut self) -> (Option<Arc<AddressSpace>>, FileTable) {
        (self.space.take(), core::mem::replace(&mut self.files, FileTable::empty()))
    }
}

#[cfg(feature="wp87-exact")]
pub(crate) fn boot_idle_only()->bool{
    let g=SCHED.lock();
    g.as_ref().is_some_and(|s|s.tasks.len()==s.idle_count && s.tasks.values().all(|t|t.is_idle))
}
#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn start_bound_statusd(
    build: impl FnOnce(Pid, FileTable) -> Result<UserTaskSpec, i64>,
) -> Result<Option<Pid>, i64> {
    let Some(ticket) = live_status::reserve() else { return Ok(None) };
    let result = live_status::make_launch(ticket).and_then(|(files, launch)| {
        let task = make_user_task(build(ticket.owner.pid, files)?, None)?;
        insert_task_inner(task, false, Birth::Inherit, false, Some(launch))
    });
    if result.is_err() { live_status::abort(ticket); }
    result.map(Some)
}

#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn statusd_restricted() -> bool { live_status::restricted() }

#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn statusd_revoke_exec() { live_status::revoke_exec(); }

#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn statusd_mirror(packet: crate::status_service_wire::Packet) { live_status::mirror(packet); }
