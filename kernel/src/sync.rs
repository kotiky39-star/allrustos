//! Примитивы синхронизации ядра.
//!
//! # WP1.1e: аудит замков (22 SpinLock + 1 Mutex)
//!
//! Прерывания запрещаются на всё время владения [`SpinLock`]: обработчик,
//! который попытается взять тот же замок на этом CPU, иначе крутился бы вечно.
//!
//! | замок | файл | контекст | заметка |
//! |---|---|---|---|
//! | `ata` (`IO`) | ata.rs | задача | сериализует порты контроллеров |
//! | `acpi-aml` | acpi.rs | init/задача | AML namespace; IRQ замок не берёт (флаг кнопки) |
//! | `ata-models` | ata.rs | init/задача | только IDENTIFY и `describe` |
//! | `clipboard` | clipboard.rs | syscall | лист |
//! | `console` | console.rs | задача + IRQ1 | берёт `windows` и `serial` внутри |
//! | `status_bar` | console.rs | statusd/композитор | лист |
//! | `menu` | desktop.rs | inputd/композитор | лист |
//! | `ctx_menu` | desktop.rs | inputd/композитор | лист |
//! | `deskicons` | deskicons.rs | deskd/inputd/композитор | лист |
//! | `deskicons-pend` | deskicons.rs | inputd/deskrm | лист |
//! | `keyboard` | keyboard.rs | IRQ1 + задача | IRQ-критичный |
//! | `frames` | memory/frame.rs | любой | под `heap` |
//! | `heap` | memory/heap.rs | любой | берёт `frames`, `kernel-map` |
//! | `kstack-slots` | memory/kstack.rs | spawn/reap | лист |
//! | `kernel-map` | memory/paging.rs | любой | под `frames` |
//! | `mouse` | mouse.rs | IRQ12 + inputd | IRQ-критичный |
//! | `random` | random.rs | syscall/shell | лист; WP16.5.8a пул CSPRNG, сбор seed ограниченными повторами RDSEED/RDRAND под замком |
//! | `rtc` | rtc.rs | задача | под `vfs` (timestamp) |
//! | `scheduler` | scheduler.rs | таймер + задача | берёт `heap` (snapshot/clone) |
//! | `serial` | serial.rs | задача + IRQ1 | под `console` |
//! | `tls-state` | ld.rs (на процесс) | syscall/exit | под `scheduler` при load_so; берёт `heap`/`frames` (страницы блока потока) |
//! | `tty` | tty.rs | syscall | лист |
//! | `windows` | window.rs | задача + IRQ1 | НЕ берёт `console` |
//! | `resize_hint` | window.rs | inputd/композитор | лист |
//! | `vfs` (**Mutex**) | vfs.rs | только задача | уступает CPU, не в IRQ |
//! | `mm` (**Mutex**, на пространство) | memory/paging.rs | syscall/#PF задача | 15.5 строка 3: сериализует mmap/munmap/mprotect потоков; уступает CPU |
//! | `address-space` (на пространство) | memory/paging.rs | любой задача | лист таблиц страниц: под ним только таблицы/фреймы/TLB |
//! | `cow` (на пространство) | memory/paging.rs | #PF задача | сериализует COW-копию потоков; берёт `address-space`/`frames` |
//! | `mapped files`/`file objects`/`orphan chains`/`file-object` | vfs/mapped.rs | задача | индексы страниц/объектов; берутся под `vfs`, диска внутри нет |
//!
//! Разрешённые цепочки (вложения только в этом порядке):
//! * `console -> windows -> heap -> frames -> kernel-map`
//! * `console -> serial -> windows` (print_fmt держит serial на весь формат,
//!   глифы рисуются под ним; `windows -> serial`/`windows -> console` нет)
//! * `scheduler -> heap`
//! * `scheduler -> tls-state -> heap -> frames` (WP11.1.3: load_so расширяет
//!   блок TLS под замком планировщика; clone/exit берут только
//!   `tls-state -> heap -> frames`)
//! * `vfs -> ata -> rtc`
//! * `mm -> vfs -> mapped files/file objects -> heap/frames`
//! * `mm -> scheduler -> address-space` (broadcast VMA, zap после освобождения `vfs`)
//! * `scheduler -> address-space` (zap-сбор и RSS; снятие PTE — вне `scheduler`)
//!
//! Запрещено и проверено отсутствующим: `windows -> console`,
//! `serial -> console`, `heap -> console` (на пути паники замок снимается
//! `force_unlock`), SpinLock внутри удерживаемого `vfs`, кроме листовых
//! индексов `vfs/mapped.rs` (без диска и ожиданий внутри).
//!
//! `Once` (`BOOT_INFO`/`FRAMEBUFFER`/`ACPI`) инициализируется до разрешения
//! прерываний и дальше только читается — гонки с IRQ нет.
//!
//! IPI (`VECTOR_IPI`, 0x40) не берёт ни одного замка: обработчик только
//! инкрементит счётчик. Поэтому IPI не может создать deadlock против замка,
//! удерживаемого целевым CPU. Инвариант обязан сохраниться в 1.1f.
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering};

use crate::arch::cpu;

/// Статическая ячейка с ручной синхронизацией (обёртка над UnsafeCell).
pub struct StaticCell<T>(UnsafeCell<T>);

// SAFETY: содержимое доступно только через сырой указатель `get()` в unsafe-коде,
// который сам обеспечивает исключительный доступ (инициализация до запуска
// планировщика или работа с запрещёнными прерываниями).
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    pub const fn new(value: T) -> Self {
        StaticCell(UnsafeCell::new(value))
    }

    /// Сырой указатель на содержимое.
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Сколько итераций ожидания считаем взаимоблокировкой.
///
/// ВАЖНО (аудит WP1.1e): планировщик исполняет задачи ТОЛЬКО на BSP.
/// AP доходят до long mode и паркуются в `cli; hlt` (см. `smp::ap_entry`),
/// поэтому `smp::online_cpus() == 2` НЕ означает, что второй CPU способен
/// освободить замок. Пока AP не участвуют в планировании (этап 1.1f),
/// любое ожидание при запрещённых прерываниях — deadlock одного CPU,
/// и бюджет один для всех случаев.
///
/// WP1.1f-d: AP исполняют задачи, поэтому бюджет стал адаптивным: на N ядрах
/// легитимный владелец может удерживать замок в N раз дольше (contention,
/// кэш-промахи, очередь билетов), и единый UP-овый лимит ложно срабатывал бы
/// как «deadlock». Умножаем базовый бюджет на число процессоров.
const SPIN_LIMIT_BASE: u64 = 100_000_000;
fn spin_limit() -> u64 {
    SPIN_LIMIT_BASE * u64::from(crate::smp::online_cpus().max(1))
}

/// 15.5 строка 16: узлы MCS больше не живут в самом замке. Раньше каждый
/// `SpinLock` нёс массив из `CPU_SLOTS` узлов (32 в штатном профиле, 256
/// только под `wp86-scale`): замок искусственно ограничивал число CPU, а
/// снятие лимита раздувало каждый замок до 16 КиБ (в т.ч. пары замков на
/// каждое адресное пространство). Теперь узел берётся из пула своего CPU:
/// замок — один указатель хвоста, очередь не имеет собственного лимита
/// CPU вовсе; допустимые слоты определяет только приём AP (WP8.6).
///
/// Глубина пула — максимальное число одновременно удерживаемых одним CPU
/// спинлоков (вложенные цепочки аудита выше — до 5; обработчик IRQ не
/// прерывает держателя, прерывания запрещены). Исчерпание — паника с
/// именем замка, а не порча чужого узла.
const MCS_DEPTH: usize = 16;

/// Узел MCS-очереди. Выровнен на кэш-линию: ожидающие крутятся на своих
/// `locked`, и общая линия свела бы локальный спин к прежней конкуренции.
#[repr(C, align(64))]
struct McsNode {
    /// Следующий узел очереди (указатель, 0 — никого).
    next: AtomicUsize,
    /// Очередь передала владение этому узлу.
    locked: AtomicBool,
    /// Замок, которому узел сейчас принадлежит (0 — свободен). По нему
    /// диагностируется повторный захват тем же CPU.
    lock_id: AtomicUsize,
    /// Узел — текущий владелец замка (не ожидающий): по нему
    /// `force_unlock` отличает владельца от очереди на пути паники.
    owner: AtomicBool,
}

impl McsNode {
    const fn new() -> Self {
        McsNode {
            next: AtomicUsize::new(0),
            locked: AtomicBool::new(false),
            lock_id: AtomicUsize::new(0),
            owner: AtomicBool::new(false),
        }
    }
}

/// Пул узлов одного CPU. `used` — битовая карта занятых узлов; узлы не
/// обязаны освобождаться в порядке LIFO (guard можно уронить раньше
/// вложенного), поэтому не стек, а карта.
struct McsPool {
    used: AtomicU32,
    nodes: [McsNode; MCS_DEPTH],
}

impl McsPool {
    const fn new() -> Self {
        McsPool { used: AtomicU32::new(0), nodes: [const { McsNode::new() }; MCS_DEPTH] }
    }
}

static MCS_POOLS: [McsPool; crate::arch::percpu::CPU_SLOTS] =
    [const { McsPool::new() }; crate::arch::percpu::CPU_SLOTS];

/// Номер слота этого CPU (логический id, у BSP всегда 0).
/// До готовности per-CPU хранилища работает только BSP — его слот 0.
fn cpu_slot() -> usize {
    if crate::arch::percpu::ready() {
        // A bad identity cannot silently commandeer another CPU's queue node.
        abi::cpuset::slot_index(
            crate::arch::percpu::current().cpu_id,
            crate::arch::percpu::CPU_SLOTS,
        )
        .unwrap_or_else(|| cpu::halt_forever())
    } else {
        0
    }
}

/// Берёт свободный узел из пула `slot` и помечает его замком `lock_id`.
fn alloc_node(slot: usize, lock_id: usize, name: &str) -> (usize, *mut McsNode) {
    let pool = &MCS_POOLS[slot];
    loop {
        let used = pool.used.load(Ordering::Acquire);
        let free = !used & ((1u32 << MCS_DEPTH) - 1);
        if free == 0 {
            panic!(
                "spinlock nesting too deep: cpu {} already holds {} spinlocks, cannot take '{}'",
                slot, MCS_DEPTH, name
            );
        }
        let idx = free.trailing_zeros() as usize;
        if pool
            .used
            .compare_exchange(used, used | (1u32 << idx), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let node = &pool.nodes[idx];
            node.next.store(0, Ordering::Relaxed);
            node.locked.store(false, Ordering::Relaxed);
            node.owner.store(false, Ordering::Relaxed);
            node.lock_id.store(lock_id, Ordering::Release);
            return (idx, node as *const McsNode as *mut McsNode);
        }
    }
}

/// Возвращает узел в пул. Вызывать только после `release` очереди.
fn free_node(slot: usize, idx: usize) {
    let pool = &MCS_POOLS[slot];
    pool.nodes[idx].lock_id.store(0, Ordering::Release);
    pool.used.fetch_and(!(1u32 << idx), Ordering::AcqRel);
}

/// WP8.3 + 15.5 строка 16: MCS-замок (queued spinlock) с локальным спином
/// на узле из пула своего CPU.
///
/// Очередь — связный список узлов; `tail` указывает на последний (0 —
/// очередь пуста). Захват ставит свой узел в хвост и крутится только на
/// своём `locked`; освобождение передаёт владение следующему узлу. Так
/// ожидающие не инвалидируют общую линию `tail` и не конкурируют друг с
/// другом за кэш. Число CPU очередью не ограничено: узел есть у каждого
/// принятого слота, а сама очередь — список указателей любой длины.
///
/// Прерывания запрещаются на всё время владения. Повторный захват тем же
/// CPU (вложенный `lock` или обработчик IRQ поверх держателя) — не
/// зависание до `spin_limit`, а немедленная паника с именем замка и CPU:
/// такой захват никогда не освободится, и диагностика обязана отличаться
/// от обычной конкуренции.
#[repr(C, align(64))]
pub struct SpinLock<T> {
    tail: AtomicUsize,
    /// Слот CPU-владельца (u32::MAX — свободен/передача владения);
    /// только для диагностики зависаний, не для синхронизации.
    owner: AtomicU32,
    name: &'static str,
    data: UnsafeCell<T>,
}

// SAFETY: доступ к `data` сериализован очередью MCS.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: владение замком = владение данными.
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(name: &'static str, data: T) -> Self {
        SpinLock {
            tail: AtomicUsize::new(0),
            owner: AtomicU32::new(u32::MAX),
            name,
            data: UnsafeCell::new(data),
        }
    }

    fn id(&self) -> usize {
        self as *const Self as usize
    }

    /// Удерживает ли этот CPU замок прямо сейчас (узел замка в его пуле).
    fn held_by_slot(&self, slot: usize) -> bool {
        let pool = &MCS_POOLS[slot];
        let used = pool.used.load(Ordering::Acquire);
        (0..MCS_DEPTH).any(|i| {
            used & (1u32 << i) != 0
                && pool.nodes[i].lock_id.load(Ordering::Acquire) == self.id()
        })
    }

    /// Диагностика повторного захвата для самотеста: тот же предикат,
    /// по которому `lock` паникует вместо зависания.
    fn held_by_current_cpu(&self) -> bool {
        self.held_by_slot(cpu_slot())
    }

    /// Захватывает замок (прерывания запрещены до освобождения).
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        let irq = cpu::irq_save();
        let slot = cpu_slot();
        if self.held_by_slot(slot) {
            panic!(
                "recursive spinlock '{}' on cpu {}: already held by this CPU, \
                 re-acquire would deadlock",
                self.name, slot
            );
        }
        let (idx, node) = alloc_node(slot, self.id(), self.name);
        // SAFETY: узел только что взят из пула этого CPU и принадлежит нам
        // до освобождения guard; очередь обращается к нему атомарно.
        let prev = self.tail.swap(node as usize, Ordering::AcqRel);
        if prev != 0 {
            // SAFETY: prev — живой узел предыдущего в очереди (его guard
            // или ожидание ещё не завершены, иначе tail был бы 0/чужим).
            unsafe { &*(prev as *const McsNode) }
                .next
                .store(node as usize, Ordering::Release);
            let mut spins: u64 = 0;
            // SAFETY: см. выше, узел наш.
            while !unsafe { &*node }.locked.load(Ordering::Acquire) {
                core::hint::spin_loop();
                spins += 1;
                if spins == spin_limit() {
                    panic!(
                        "deadlock: spinlock '{}' cpu {} never served (owner cpu {}, tail {:#x})",
                        self.name,
                        slot,
                        self.owner.load(Ordering::Relaxed),
                        self.tail.load(Ordering::Relaxed)
                    );
                }
            }
            // SAFETY: узел наш.
            unsafe { &*node }.locked.store(false, Ordering::Relaxed);
        }
        self.owner.store(slot as u32, Ordering::Release);
        // SAFETY: узел наш.
        unsafe { &*node }.owner.store(true, Ordering::Release);
        SpinLockGuard { lock: self, node, slot, idx, irq }
    }

    /// Свободен только пустой хвост. При конфликте (включая повторный
    /// захват тем же CPU) не присоединяемся к очереди MCS и не меняем
    /// узлы владельца и ожидающих процессоров: отказ мгновенный.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        let irq = cpu::irq_save();
        let slot = cpu_slot();
        if self.held_by_slot(slot) {
            cpu::irq_restore(irq);
            return None;
        }
        let (idx, node) = alloc_node(slot, self.id(), self.name);
        if self
            .tail
            .compare_exchange(0, node as usize, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            free_node(slot, idx);
            cpu::irq_restore(irq);
            return None;
        }
        self.owner.store(slot as u32, Ordering::Release);
        // SAFETY: узел наш.
        unsafe { &*node }.owner.store(true, Ordering::Release);
        Some(SpinLockGuard { lock: self, node, slot, idx, irq })
    }

    /// Передаёт владение следующему узлу или очищает `tail`.
    fn release(&self, node: *mut McsNode) {
        self.owner.store(u32::MAX, Ordering::Release);
        // SAFETY: узел принадлежит отпускающему владельцу.
        unsafe { &*node }.owner.store(false, Ordering::Release);
        // SAFETY: узел принадлежит отпускающему владельцу; следующий узел
        // записывает себя в `next` атомарно до передачи владения.
        let next = unsafe { &*node }.next.swap(0, Ordering::Acquire);
        if next != 0 {
            // SAFETY: next — живой узел ожидающего CPU.
            unsafe { &*(next as *const McsNode) }.locked.store(true, Ordering::Release);
            return;
        }
        // Наследника ещё нет: пытаемся обнулить хвост сами.
        if self
            .tail
            .compare_exchange(node as usize, 0, Ordering::Release, Ordering::Acquire)
            .is_ok()
        {
            return;
        }
        // Наследник уже занял `tail`, но ещё не записал `next` в наш узел.
        let mut spins: u64 = 0;
        loop {
            // SAFETY: узел наш до конца release.
            let n = unsafe { &*node }.next.swap(0, Ordering::Acquire);
            if n != 0 {
                // SAFETY: n — живой узел ожидающего CPU.
                unsafe { &*(n as *const McsNode) }.locked.store(true, Ordering::Release);
                return;
            }
            core::hint::spin_loop();
            spins += 1;
            if spins == spin_limit() {
                panic!(
                    "deadlock: spinlock '{}' release stuck (tail {:#x})",
                    self.name,
                    self.tail.load(Ordering::Relaxed)
                );
            }
        }
    }

    /// Принудительно освобождает замок (только путь паники/фатального исключения).
    ///
    /// Узел владельца ищется в пуле текущего CPU: на пути паники владелец —
    /// этот CPU. Если узла здесь нет (замок свободен или его держит другой
    /// CPU), ничего не трогаем: чужая очередь не портится молча.
    ///
    /// # Safety
    /// Владелец замка больше никогда не продолжит работу с данными.
    pub unsafe fn force_unlock(&self) {
        let slot = cpu_slot();
        let pool = &MCS_POOLS[slot];
        let used = pool.used.load(Ordering::Acquire);
        for idx in 0..MCS_DEPTH {
            if used & (1u32 << idx) != 0
                && pool.nodes[idx].lock_id.load(Ordering::Acquire) == self.id()
                && pool.nodes[idx].owner.load(Ordering::Acquire)
            {
                let node = &pool.nodes[idx] as *const McsNode as *mut McsNode;
                self.release(node);
                free_node(slot, idx);
                return;
            }
        }
    }
}

/// Владение замком; передаёт очередь и восстанавливает флаг прерываний при drop.
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    node: *mut McsNode,
    slot: usize,
    idx: usize,
    irq: bool,
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: замок удерживается этим guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: замок удерживается этим guard исключительно.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        // Передаём владение следующему узлу очереди, затем возвращаем
        // свой узел в пул CPU-владельца.
        self.lock.release(self.node);
        free_node(self.slot, self.idx);
        cpu::irq_restore(self.irq);
    }
}

const ONCE_EMPTY: u8 = 0;
const ONCE_RUNNING: u8 = 1;
const ONCE_READY: u8 = 2;

/// Значение, инициализируемое один раз.
pub struct Once<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: значение записывается ровно один раз до перехода в READY, далее только читается.
unsafe impl<T: Send + Sync> Sync for Once<T> {}

impl<T> Once<T> {
    pub const fn new() -> Self {
        Once { state: AtomicU8::new(ONCE_EMPTY), value: UnsafeCell::new(MaybeUninit::uninit()) }
    }

    /// Инициализирует значение (если ещё не) и возвращает ссылку на него.
    pub fn call_once(&self, init: impl FnOnce() -> T) -> &T {
        if self.state.compare_exchange(ONCE_EMPTY, ONCE_RUNNING, Ordering::Acquire, Ordering::Acquire).is_ok() {
            let value = init();
            // SAFETY: состояние RUNNING даёт нам исключительный доступ к ячейке.
            unsafe { (*self.value.get()).write(value) };
            self.state.store(ONCE_READY, Ordering::Release);
        } else {
            while self.state.load(Ordering::Acquire) != ONCE_READY {
                core::hint::spin_loop();
            }
        }
        // SAFETY: состояние READY — значение инициализировано и больше не меняется.
        unsafe { (*self.value.get()).assume_init_ref() }
    }

    /// Значение, если оно уже инициализировано.
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) == ONCE_READY {
            // SAFETY: см. call_once.
            Some(unsafe { (*self.value.get()).assume_init_ref() })
        } else {
            None
        }
    }
}

/// Мьютекс для долгих операций (файловая система, диск).
///
/// В отличие от [`SpinLock`], не запрещает прерывания: пока владелец работает
/// с диском, таймер и клавиатура продолжают обслуживаться. При конфликте
/// ожидающая задача уступает процессор (`yield`). Нельзя брать из обработчиков
/// прерываний и при удерживаемом [`SpinLock`].
pub struct Mutex<T> {
    locked: AtomicBool,
    /// PID задачи-владельца (0 — свободен/неизвестен до планировщика) и её
    /// CPU: повторный захват той же задачей диагностируется сразу, а не
    /// вечным `yield` в ожидании самой себя (15.5 строка 16).
    owner_pid: AtomicU32,
    owner_cpu: AtomicU32,
    name: &'static str,
    data: UnsafeCell<T>,
}

// SAFETY: доступ к `data` сериализован флагом `locked`.
unsafe impl<T: Send> Sync for Mutex<T> {}
// SAFETY: владение мьютексом = владение данными.
unsafe impl<T: Send> Send for Mutex<T> {}

/// PID текущей задачи; 0 до запуска планировщика (владелец неизвестен,
/// проверка повторного захвата тогда не применяется).
fn current_pid() -> u32 {
    if crate::arch::percpu::ready() && crate::scheduler::is_running() {
        crate::arch::percpu::current().current_pid.load(Ordering::Relaxed)
    } else {
        0
    }
}

impl<T> Mutex<T> {
    pub const fn new(name: &'static str, data: T) -> Self {
        Mutex {
            locked: AtomicBool::new(false),
            owner_pid: AtomicU32::new(0),
            owner_cpu: AtomicU32::new(u32::MAX),
            name,
            data: UnsafeCell::new(data),
        }
    }

    /// Удерживает ли мьютекс задача `pid` (предикат диагностики
    /// повторного захвата; тот же, по которому `lock` паникует).
    fn held_by(&self, pid: u32) -> bool {
        pid != 0 && self.owner_pid.load(Ordering::Acquire) == pid
    }

    /// Захватывает мьютекс, уступая процессор при конфликте.
    /// Повторный захват той же задачей — немедленная паника с именем
    /// мьютекса и PID/CPU владельца, а не зависание.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        let pid = current_pid();
        if self.held_by(pid) {
            panic!(
                "recursive mutex '{}' by pid {} (owner cpu {}): \
                 re-acquire would deadlock",
                self.name,
                pid,
                self.owner_cpu.load(Ordering::Relaxed)
            );
        }
        let mut spins: u64 = 0;
        loop {
            if self.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                self.owner_pid.store(pid, Ordering::Release);
                self.owner_cpu.store(if pid != 0 { cpu_slot() as u32 } else { u32::MAX }, Ordering::Release);
                return MutexGuard { lock: self };
            }
            if cpu::interrupts_enabled() && crate::scheduler::is_running() {
                crate::scheduler::yield_now();
            } else {
                core::hint::spin_loop();
                spins += 1;
                if spins == spin_limit() {
                    panic!(
                        "deadlock: mutex '{}' contended with interrupts disabled (owner pid {} cpu {})",
                        self.name,
                        self.owner_pid.load(Ordering::Relaxed),
                        self.owner_cpu.load(Ordering::Relaxed)
                    );
                }
            }
        }
    }
}

impl<T> Mutex<T> {
    /// WP6.2: принудительно освобождает мьютекс (только путь паники).
    ///
    /// # Safety
    /// Владелец мьютекса больше никогда не продолжит работу с данными.
    pub unsafe fn force_unlock(&self) {
        self.owner_pid.store(0, Ordering::Release);
        self.owner_cpu.store(u32::MAX, Ordering::Release);
        self.locked.store(false, Ordering::Release);
    }
}

/// Владение мьютексом.
pub struct MutexGuard<'a, T> {
    lock: &'a Mutex<T>,
}

impl<T> Deref for MutexGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: мьютекс удерживается этим guard.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for MutexGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: мьютекс удерживается этим guard исключительно.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for MutexGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.owner_pid.store(0, Ordering::Release);
        self.lock.owner_cpu.store(u32::MAX, Ordering::Release);
        self.lock.locked.store(false, Ordering::Release);
    }
}

// =============================================================================
// WP8.3: ticket-замок для сравнительного замера (`lockbench` в shell).
// Ядро его не использует: он нужен только чтобы измерить MCS против прежней
// схемы на той же нагрузке.
// =============================================================================

/// Ticket-замок (прежняя схема): `next` выдаёт билеты, `serving` обслуживает.
pub struct TicketLock {
    next: AtomicU32,
    serving: AtomicU32,
}

impl TicketLock {
    pub const fn new() -> Self {
        TicketLock { next: AtomicU32::new(0), serving: AtomicU32::new(0) }
    }

    /// Захватывает замок; вызывающий сам запрещает прерывания.
    pub fn lock(&self) {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        while self.serving.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }

    /// Отпускает замок.
    pub fn unlock(&self) {
        self.serving.fetch_add(1, Ordering::Release);
    }
}

impl Default for TicketLock {
    fn default() -> Self {
        Self::new()
    }
}

// =============================================================================
// WP1.1e: рантайм-самотест замка (стиль проекта: как gfx/window self_test).
// Не аллоцирует и не берёт статических замков — безопасен до memory::init.
// FIFO доказывается детерминированно на одном CPU: билеты выдаются вручную,
// проверяется, что serving пропускает их строго по порядку.
// =============================================================================
pub fn self_test() -> Result<&'static str, &'static str> {
    self_test_queue()?;
    self_test_independent()?;
    self_test_recursive()?;
    Ok("MCS lock: FIFO(40) + guard + force-unlock + waiters + recursive-diag OK")
}

#[inline(never)]
fn self_test_queue() -> Result<(), &'static str> {
    let l: SpinLock<u32> = SpinLock::new("selftest", 0);

    // 1. Guard: данные защищены, IRQ запрещены под замком и восстановлены после.
    let irq_before = cpu::interrupts_enabled();
    {
        let mut g = l.lock();
        *g = 0x00C0_FFEE;
        if cpu::interrupts_enabled() {
            return Err("IRQ must be disabled under lock");
        }
        if !l.held_by_current_cpu() {
            return Err("owner node not visible in cpu pool");
        }
    }
    if cpu::interrupts_enabled() != irq_before {
        return Err("IRQ state not restored");
    }
    if l.held_by_current_cpu() {
        return Err("node not returned to pool after drop");
    }
    {
        let g = l.lock();
        if *g != 0x00C0_FFEE {
            return Err("data lost across lock");
        }
    }
    if l.tail.load(Ordering::Relaxed) != 0 {
        return Err("lock must be free after drop");
    }

    {
        let _owner = l.try_lock().ok_or("try_lock missed free lock")?;
        // Повторный захват тем же CPU: мгновенный отказ, не зависание.
        if l.try_lock().is_some() || cpu::interrupts_enabled() {
            return Err("try_lock violated ownership or IRQ state");
        }
    }
    if cpu::interrupts_enabled() != irq_before || l.tail.load(Ordering::Relaxed) != 0 {
        return Err("try_lock did not restore IRQ state or empty tail");
    }

    // 2. FIFO без лимита 32: очередь из 40 узлов (больше штатных слотов)
    // передаёт владение строго по порядку и дренируется в пустой хвост.
    // Узлы локальные: очередь — список указателей, размер замка от неё
    // не зависит.
    let nodes: [McsNode; 40] = [const { McsNode::new() }; 40];
    for i in 0..nodes.len() - 1 {
        nodes[i].next.store(&nodes[i + 1] as *const McsNode as usize, Ordering::Relaxed);
    }
    l.tail.store(&nodes[nodes.len() - 1] as *const McsNode as usize, Ordering::Relaxed);
    for i in 0..nodes.len() {
        l.release(&nodes[i] as *const McsNode as *mut McsNode);
        if i + 1 < nodes.len() {
            if !nodes[i + 1].locked.load(Ordering::Acquire) {
                return Err("FIFO handoff out of order");
            }
            if i + 2 < nodes.len() && nodes[i + 2].locked.load(Ordering::Acquire) {
                return Err("second waiter served too early");
            }
            nodes[i + 1].locked.store(false, Ordering::Relaxed);
        }
    }
    if l.tail.load(Ordering::Relaxed) != 0 {
        return Err("queue must drain to empty");
    }

    // 3. force_unlock: мёртвый владелец уступает, следующий проходит сразу.
    let g = l.lock();
    let irq = g.irq;
    core::mem::forget(g); // владелец «умер», не отпустив замок
    // SAFETY: самотест, живого владельца нет — проверяем путь паники.
    unsafe { l.force_unlock() };
    cpu::irq_restore(irq);
    if l.held_by_current_cpu() {
        return Err("force_unlock must return owner node to pool");
    }
    {
        let mut g = l.lock();
        *g += 1;
    }
    if *l.lock() != 0x00C0_FFEF {
        return Err("force_unlock lost data");
    }

    // 4. force_unlock передаёт владение ожидающему узлу очереди.
    // IRQ выключены между захватом и передачей, чтобы не мигрировать:
    // узел владельца ищется в пуле именно этого CPU.
    let irq = cpu::irq_save();
    let g = l.lock();
    let (widx, waiter) = alloc_node(g.slot, l.id(), "selftest-waiter");
    // SAFETY: оба узла наши, очередь фабрикуется вручную в самотесте.
    unsafe { &*g.node }.next.store(waiter as usize, Ordering::Release);
    l.tail.store(waiter as usize, Ordering::Release);
    core::mem::forget(g);
    // SAFETY: локальный тестовый замок, живого владельца нет.
    unsafe { l.force_unlock() };
    // SAFETY: узел ожидающего наш.
    let served = unsafe { &*waiter }.locked.swap(false, Ordering::Acquire);
    if !served {
        free_node(cpu_slot(), widx);
        cpu::irq_restore(irq);
        return Err("force_unlock must serve the next waiter");
    }
    l.release(waiter);
    free_node(cpu_slot(), widx);
    cpu::irq_restore(irq);
    if l.tail.load(Ordering::Relaxed) != 0 {
        return Err("force_unlock queue must drain");
    }

    Ok(())
}

#[inline(never)]
fn self_test_independent() -> Result<(), &'static str> {
    // 5. Разные замки независимы (вложение разрешённой цепочки не ждёт ложно),
    // а guard можно уронить не в порядке LIFO: узлы пула не стек.
    let a: SpinLock<u32> = SpinLock::new("selftest-a", 1);
    let b: SpinLock<u32> = SpinLock::new("selftest-b", 2);
    let ga = a.lock();
    let gb = b.lock();
    if *ga + *gb != 3 {
        return Err("independent locks");
    }
    drop(ga); // не LIFO: b ещё удерживается
    if a.held_by_current_cpu() || !b.held_by_current_cpu() {
        return Err("non-LIFO drop corrupted node pool");
    }
    drop(gb);
    // Пул цел: оба замка берутся снова.
    if *a.lock() + *b.lock() != 3 {
        return Err("locks unusable after non-LIFO drop");
    }
    Ok(())
}

#[inline(never)]
fn self_test_recursive() -> Result<(), &'static str> {
    // 6. Диагностика повторного захвата без зависания: предикаты, по
    // которым `lock` паникует с именем замка, видят владельца; чужой
    // замок/чужая задача не помечаются. Саму панику в госте не вызываем.
    let l: SpinLock<u32> = SpinLock::new("selftest-rec", 0);
    let other: SpinLock<u32> = SpinLock::new("selftest-other", 0);
    {
        let _g = l.lock();
        if !l.held_by_current_cpu() {
            return Err("recursive spinlock not diagnosed");
        }
        if other.held_by_current_cpu() {
            return Err("foreign spinlock marked recursive");
        }
        if l.try_lock().is_some() {
            return Err("recursive try_lock must fail fast");
        }
    }
    if l.held_by_current_cpu() {
        return Err("spinlock still marked held after drop");
    }

    let m: Mutex<u32> = Mutex::new("selftest-mutex", 7);
    let pid = current_pid();
    {
        let g = m.lock();
        if *g != 7 {
            return Err("mutex data lost");
        }
        if pid != 0 && !m.held_by(pid) {
            return Err("recursive mutex not diagnosed");
        }
        if m.held_by(pid.wrapping_add(1)) {
            return Err("foreign pid marked mutex owner");
        }
    }
    if pid != 0 && m.held_by(pid) {
        return Err("mutex owner not cleared after drop");
    }
    Ok(())
}
