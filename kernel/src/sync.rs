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
//! | `rtc` | rtc.rs | задача | под `vfs` (timestamp) |
//! | `scheduler` | scheduler.rs | таймер + задача | берёт `heap` (snapshot/clone) |
//! | `serial` | serial.rs | задача + IRQ1 | под `console` |
//! | `tls-state` | ld.rs (на процесс) | syscall/exit | под `scheduler` при load_so; берёт `heap`/`frames` (страницы блока потока) |
//! | `tty` | tty.rs | syscall | лист |
//! | `windows` | window.rs | задача + IRQ1 | НЕ берёт `console` |
//! | `resize_hint` | window.rs | inputd/композитор | лист |
//! | `vfs` (**Mutex**) | vfs.rs | только задача | уступает CPU, не в IRQ |
//!
//! Разрешённые цепочки (вложения только в этом порядке):
//! * `console -> windows -> heap -> frames -> kernel-map`
//! * `console -> serial`
//! * `scheduler -> heap`
//! * `scheduler -> tls-state -> heap -> frames` (WP11.1.3: load_so расширяет
//!   блок TLS под замком планировщика; clone/exit берут только
//!   `tls-state -> heap -> frames`)
//! * `vfs -> ata -> rtc`
//!
//! Запрещено и проверено отсутствующим: `windows -> console`,
//! `serial -> console`, `heap -> console` (на пути паники замок снимается
//! `force_unlock`), любой SpinLock внутри удерживаемого `vfs`.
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
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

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

/// One independent cache-line node per admitted logical slot. Do not
/// prepay the maximum width in every lock while production admission is 32.
const MCS_NODES: usize = crate::arch::percpu::CPU_SLOTS;
const _: () = assert!(MCS_NODES > 0 && MCS_NODES <= abi::cpuset::CAPACITY);

/// Узел MCS-очереди. Выровнен на кэш-линию: ожидающие крутятся на своих
/// `locked`, и общая линия свела бы локальный спин к прежней конкуренции.
#[repr(C, align(64))]
struct McsNode {
    /// Следующий узел + 1 (0 — никого).
    next: AtomicU32,
    /// Очередь передала владение этому узлу.
    locked: AtomicBool,
}

impl McsNode {
    const fn new() -> Self {
        McsNode { next: AtomicU32::new(0), locked: AtomicBool::new(false) }
    }
}

/// WP8.3: номер узла этого CPU (логический id, у BSP всегда 0).
/// До готовности per-CPU хранилища работает только BSP — его узел 0.
fn cpu_slot() -> usize {
    if crate::arch::percpu::ready() {
        // A bad identity cannot silently commandeer another CPU's queue node.
        abi::cpuset::slot_index(crate::arch::percpu::current().cpu_id, MCS_NODES)
            .unwrap_or_else(|| cpu::halt_forever())
    } else {
        0
    }
}

/// WP8.3: MCS-замок (queued spinlock) с локальным спином на своём узле.
///
/// Очередь — связный список узлов, по одному на CPU; `tail` указывает на
/// последний (номер узла + 1, 0 — очередь пуста). Захват ставит свой узел в
/// хвост и крутится только на своём `locked`; освобождение передаёт владение
/// следующему узлу. Так ожидающие не инвалидируют общую линию `tail` и не
/// конкурируют друг с другом за кэш.
///
/// Прерывания запрещаются на всё время владения.
#[repr(C, align(64))]
pub struct SpinLock<T> {
    tail: AtomicU32,
    name: &'static str,
    nodes: [McsNode; MCS_NODES],
    data: UnsafeCell<T>,
}

// SAFETY: доступ к `data` сериализован очередью билетов.
unsafe impl<T: Send> Sync for SpinLock<T> {}
// SAFETY: владение замком = владение данными.
unsafe impl<T: Send> Send for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(name: &'static str, data: T) -> Self {
        SpinLock {
            tail: AtomicU32::new(0),
            name,
            nodes: [const { McsNode::new() }; MCS_NODES],
            data: UnsafeCell::new(data),
        }
    }

    /// Захватывает замок (прерывания запрещены до освобождения).
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        let irq = cpu::irq_save();
        let me = cpu_slot();
        let node = &self.nodes[me];
        // Узел переиспользуется: `next` и `locked` всегда пусты после прошлого
        // владения (release обнуляет next, acquire после спина — locked).
        let prev = self.tail.swap(me as u32 + 1, Ordering::AcqRel);
        if prev != 0 {
            self.nodes[(prev - 1) as usize].next.store(me as u32 + 1, Ordering::Release);
            let mut spins: u64 = 0;
            while !node.locked.load(Ordering::Acquire) {
                core::hint::spin_loop();
                spins += 1;
                if spins == spin_limit() {
                    panic!(
                        "deadlock: spinlock '{}' node {} never served (tail {})",
                        self.name,
                        me,
                        self.tail.load(Ordering::Relaxed)
                    );
                }
            }
            node.locked.store(false, Ordering::Relaxed);
        }
        SpinLockGuard { lock: self, node: me, irq }
    }

    /// Свободен только пустой хвост. При конфликте не присоединяемся к
    /// очереди MCS и не меняем узлы владельца и ожидающих процессоров.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        let irq = cpu::irq_save();
        let me = cpu_slot();
        if self.tail.compare_exchange(0, me as u32 + 1, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            cpu::irq_restore(irq);
            return None;
        }
        Some(SpinLockGuard { lock: self, node: me, irq })
    }

    /// Передаёт владение следующему узлу или очищает `tail`.
    fn release(&self, me: usize) {
        let node = &self.nodes[me];
        let next = node.next.swap(0, Ordering::Relaxed);
        if next != 0 {
            self.nodes[(next - 1) as usize].locked.store(true, Ordering::Release);
            return;
        }
        // Наследника ещё нет: пытаемся обнулить хвост сами.
        if self.tail.compare_exchange(me as u32 + 1, 0, Ordering::Release, Ordering::Acquire).is_ok() {
            return;
        }
        // Наследник уже занял `tail`, но ещё не записал `next` в наш узел.
        let mut spins: u64 = 0;
        loop {
            let n = node.next.swap(0, Ordering::Acquire);
            if n != 0 {
                self.nodes[(n - 1) as usize].locked.store(true, Ordering::Release);
                return;
            }
            core::hint::spin_loop();
            spins += 1;
            if spins == spin_limit() {
                panic!(
                    "deadlock: spinlock '{}' release stuck (tail {})",
                    self.name,
                    self.tail.load(Ordering::Relaxed)
                );
            }
        }
    }

    /// Принудительно освобождает замок (только путь паники/фатального исключения).
    ///
    /// # Safety
    /// Владелец замка больше никогда не продолжит работу с данными.
    pub unsafe fn force_unlock(&self) {
        // Замок свободен — не трогаем, иначе разбудили бы чужой узел.
        if self.tail.load(Ordering::Relaxed) == 0 {
            return;
        }
        // Владелец на пути паники — текущий CPU (его узел и держит замок).
        self.release(cpu_slot());
    }
}

/// Владение замком; передаёт очередь и восстанавливает флаг прерываний при drop.
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    node: usize,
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
        // Передаём владение следующему узлу очереди.
        self.lock.release(self.node);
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
    name: &'static str,
    data: UnsafeCell<T>,
}

// SAFETY: доступ к `data` сериализован флагом `locked`.
unsafe impl<T: Send> Sync for Mutex<T> {}
// SAFETY: владение мьютексом = владение данными.
unsafe impl<T: Send> Send for Mutex<T> {}

impl<T> Mutex<T> {
    pub const fn new(name: &'static str, data: T) -> Self {
        Mutex { locked: AtomicBool::new(false), name, data: UnsafeCell::new(data) }
    }

    /// Захватывает мьютекс, уступая процессор при конфликте.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        let mut spins: u64 = 0;
        loop {
            if self.locked.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return MutexGuard { lock: self };
            }
            if cpu::interrupts_enabled() && crate::scheduler::is_running() {
                crate::scheduler::yield_now();
            } else {
                core::hint::spin_loop();
                spins += 1;
            if spins == spin_limit() {
                    panic!("deadlock: mutex '{}' contended with interrupts disabled", self.name);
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
    Ok("MCS lock: FIFO + guard + force-unlock + waiters OK")
}

// At 256 nodes these are 16 KiB objects. Keep the two independent
// tests in sequential stack frames, not three locks in one frame.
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
    }
    if cpu::interrupts_enabled() != irq_before {
        return Err("IRQ state not restored");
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
        if l.try_lock().is_some() || cpu::interrupts_enabled() {
            return Err("try_lock violated ownership or IRQ state");
        }
    }
    if cpu::interrupts_enabled() != irq_before || l.tail.load(Ordering::Relaxed) != 0 {
        return Err("try_lock did not restore IRQ state or empty tail");
    }

    // 2. FIFO: очередь 0 -> 1 -> 2 передаёт владение строго по порядку.
    l.tail.store(3, Ordering::Relaxed);
    l.nodes[0].next.store(2, Ordering::Relaxed);
    l.nodes[1].next.store(3, Ordering::Relaxed);
    l.nodes[1].locked.store(false, Ordering::Relaxed);
    l.nodes[2].locked.store(false, Ordering::Relaxed);
    l.release(0);
    if !l.nodes[1].locked.load(Ordering::Acquire) {
        return Err("FIFO handoff 0->1");
    }
    if l.nodes[2].locked.load(Ordering::Acquire) {
        return Err("second waiter served too early");
    }
    l.release(1);
    l.nodes[1].locked.store(false, Ordering::Relaxed);
    if !l.nodes[2].locked.load(Ordering::Acquire) {
        return Err("FIFO handoff 1->2");
    }
    l.release(2);
    l.nodes[2].locked.store(false, Ordering::Relaxed);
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
    {
        let mut g = l.lock();
        *g += 1;
    }
    if *l.lock() != 0x00C0_FFEF {
        return Err("force_unlock lost data");
    }

    // 4. ktest может выполняться на любом CPU. Удерживаем IRQ выключенными
    // между выбором узла владельца и передачей замка, чтобы не мигрировать.
    let irq = cpu::irq_save();
    let owner = cpu_slot();
    let waiter = (owner + 1) % MCS_NODES;
    l.tail.store(waiter as u32 + 1, Ordering::Relaxed);
    l.nodes[owner].next.store(waiter as u32 + 1, Ordering::Relaxed);
    l.nodes[waiter].locked.store(false, Ordering::Relaxed);
    // SAFETY: локальный тестовый замок, живого владельца нет.
    unsafe { l.force_unlock() };
    cpu::irq_restore(irq);
    if !l.nodes[waiter].locked.swap(false, Ordering::Acquire) {
        return Err("force_unlock must serve the next waiter");
    }
    l.release(waiter);
    if l.tail.load(Ordering::Relaxed) != 0 {
        return Err("force_unlock queue must drain");
    }

    Ok(())
}

#[inline(never)]
fn self_test_independent() -> Result<(), &'static str> {
    // 5. Разные замки независимы (вложение разрешённой цепочки не ждёт ложно).
    let a: SpinLock<u32> = SpinLock::new("selftest-a", 1);
    let b: SpinLock<u32> = SpinLock::new("selftest-b", 2);
    {
        let ga = a.lock();
        let gb = b.lock();
        if *ga + *gb != 3 {
            return Err("independent locks");
        }
    }

    Ok(())
}
