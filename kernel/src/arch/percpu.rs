//! Локальное хранилище процессора (per-CPU) через базу сегмента GS.
//!
//! В режиме ядра IA32_GS_BASE указывает на [`PerCpu`] (поле 0 — указатель на
//! саму структуру, так что `mov rax, gs:[0]` даёт её адрес). При переходе в
//! ring 3 обработчики прерываний делают `swapgs`, и пользовательский GS не
//! влияет на ядро. Это наш аналог thread-local storage без std.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::cpu;

/// WP1.1f-c-fix: GS-база BSP установлена, per-CPU данные читаемы.
/// До этого `current()` разыменовал бы ноль (урок 1.1f-a и 1.1f-c).
static READY: AtomicBool = AtomicBool::new(false);

/// Готово ли per-CPU хранилище на этом этапе загрузки.
pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// Данные, локальные для процессора.
#[repr(C)]
pub struct PerCpu {
    /// Указатель на себя (читается как gs:[0]).
    self_ptr: AtomicU64,
    /// Logical scheduler/GS slot, not the hardware APIC identity.
    pub cpu_id: u32,
    /// Full hardware routing ID, published with the per-CPU block.
    apic_id: AtomicU32,
    /// PID задачи, выполняющейся сейчас.
    pub current_pid: AtomicU32,
    /// Задача idle этого процессора (её PID).
    pub idle_pid: AtomicU32,
    /// Запрошено перепланирование на выходе из прерывания.
    pub need_resched: AtomicBool,
    /// Вершина стека ядра текущей задачи (копия TSS.RSP0).
    pub kernel_stack_top: AtomicU64,
    /// Счётчик обработанных прерываний.
    pub interrupts: AtomicU64,
    /// Счётчик системных вызовов.
    pub syscalls: AtomicU64,
    /// Счётчик переключений контекста.
    pub context_switches: AtomicU64,
    /// WP1.1f-a: сколько IPI принял ИМЕННО этот CPU.
    pub ipi_received: AtomicU64,
    pub timer_ap_received: AtomicU64,
    /// WP1.1f-c: эпоха TLB, до которой синхронизирован этот CPU.
    pub tlb_epoch: AtomicU64,
    /// WP1.1f-d: сколько ленивых полных сбросов TLB сделал ИМЕННО этот CPU.
    /// per-CPU, чтобы самотест `sync` был детерминирован при задачах на AP.
    pub lazy_syncs: AtomicU64,
    /// Внешние векторы от IRQ_BASE до последнего MSI. Приращение
    /// только своим CPU, чтение из диагностической команды irq.
    pub irq_vectors: [AtomicU64; IRQ_SLOTS],
    /// WP8.4: общее число внешних прерываний (IOAPIC/PIC и MSI).
    pub irqs: AtomicU64,
    /// WP8.4: последний обработанный внешний IRQ.
    pub last_irq: AtomicU32,
    /// 15.5 строка 18: этот CPU копирует память пользователя под уже
    /// взятым SCHED (create_new_file): #PF копии сразу уходит в fixup,
    /// fault-in запрещён (обработчики берут SCHED — был бы дедлок).
    pub copy_no_faultin: AtomicBool,
    /// Аудит 2026-12-29: этот CPU прямо сейчас внутри copy_from/to_user
    /// с разрешённым fault-in. Быстрый путь #PF-обработчика: раньше он
    /// читал per-task флаг через SCHED.try_lock и при занятом SCHED
    /// повторял инструкцию — соседний поток с back-to-back syscall
    /// (munmap/mmap в copytest) почти не отпускал SCHED, копия голодала
    /// миллионами повторных #PF. Per-task флаг остаётся запасным путём
    /// на случай миграции задачи посреди копии.
    pub copy_faultin_active: AtomicBool,
}

const IRQ_SLOTS: usize = (crate::interrupts::VECTOR_LAST - crate::interrupts::IRQ_BASE + 1) as usize;

impl PerCpu {
    const fn new(cpu_id: u32) -> Self {
        PerCpu {
            self_ptr: AtomicU64::new(0),
            cpu_id,
            apic_id: AtomicU32::new(0),
            current_pid: AtomicU32::new(0),
            idle_pid: AtomicU32::new(0),
            need_resched: AtomicBool::new(false),
            kernel_stack_top: AtomicU64::new(0),
            interrupts: AtomicU64::new(0),
            syscalls: AtomicU64::new(0),
            context_switches: AtomicU64::new(0),
            ipi_received: AtomicU64::new(0),
            timer_ap_received: AtomicU64::new(0),
            tlb_epoch: AtomicU64::new(0),
            lazy_syncs: AtomicU64::new(0),
            irq_vectors: [const { AtomicU64::new(0) }; IRQ_SLOTS],
            irqs: AtomicU64::new(0),
            last_irq: AtomicU32::new(0),
            copy_no_faultin: AtomicBool::new(false),
            copy_faultin_active: AtomicBool::new(false),
            }
            }
            }
/// 15.5 строка 17 (WP8.6–8.8): штатный профиль больше не ограничен
/// 32 слотами — та же вместимость 256 логических слотов, что раньше
/// давала только квалификационная сборка `wp86-scale` (фича сохранена
/// как no-op для совместимости команд утренней матрицы). Это предел
/// слотов, а не обещание железа: допуск CPU по-прежнему режут режим
/// APIC (`accepts_destination`: xAPIC — ID < 255) и адресат внешних
/// IRQ без interrupt remapping (IOAPIC/MSI — 8 бит, dest < 255;
/// BSP с APIC ID >= 255 не стартует AP вовсе, см. `smp::admit`).
pub const CPU_SLOTS: usize = abi::cpuset::CAPACITY;

const fn ap_pool() -> [PerCpu; CPU_SLOTS - 1] {
    let mut pool = [const { PerCpu::new(0) }; CPU_SLOTS - 1];
    let mut i = 0;
    while i < pool.len() {
        pool[i] = PerCpu::new((i + 1) as u32);
        i += 1;
    }
    pool
}

static AP_POOL: [PerCpu; CPU_SLOTS - 1] = ap_pool();
static AP_CLAIMED: AtomicU32 = AtomicU32::new(0);
static BSP: PerCpu = PerCpu::new(0);

/// Reserve one logical slot exactly once and publish its full ID; no write
/// through a shared pointer into a Rust immutable static is required.
pub fn alloc_ap(slot: u32, apic_id: u32) -> Option<&'static PerCpu> {
    let prev = slot.checked_sub(1)?;
    let pc = AP_POOL.get(prev as usize)?;
    AP_CLAIMED.compare_exchange(prev, slot, Ordering::AcqRel, Ordering::Acquire).ok()?;
    pc.apic_id.store(apic_id, Ordering::Relaxed);
    pc.self_ptr.store(pc as *const _ as u64, Ordering::Release);
    Some(pc)
}

impl PerCpu {
    pub fn apic_id(&self) -> u32 {
        self.apic_id.load(Ordering::Acquire)
    }
}

/// BSP already owns logical slot zero before the local APIC is discovered.
pub fn record_bsp_apic(apic_id: u32) {
    BSP.apic_id.store(apic_id, Ordering::Release);
}

pub fn apic_for_slot(slot: u32) -> Option<u32> {
    if slot == 0 { return Some(BSP.apic_id()); }
    let pc = AP_POOL.get((slot - 1) as usize)?;
    (pc.self_ptr.load(Ordering::Acquire) != 0).then(|| pc.apic_id())
}

/// Устанавливает GS базу на структуру BSP. Вызывать после `gdt::init`
/// (загрузка селектора GS обнуляет базу).
pub fn init() {
    let addr = &BSP as *const PerCpu as u64;
    BSP.self_ptr.store(addr, Ordering::Relaxed);
    // SAFETY: MSR GS_BASE/KERNEL_GS_BASE есть на любом x86_64; адрес — валидная
    // статическая структура ядра. KERNEL_GS_BASE = 0 — «пользовательский» GS.
    unsafe {
        cpu::wrmsr(cpu::MSR_GS_BASE, addr);
        cpu::wrmsr(cpu::MSR_KERNEL_GS_BASE, 0);
        // WP1.1f-c-fix: публикуем готовность ПОСЛЕ установки GS-базы.
        READY.store(true, Ordering::Release);
    }
}

/// Перебирает зарегистрированные CPU (BSP первым). Удобно для статистики.
pub fn for_each_cpu(mut f: impl FnMut(&'static PerCpu)) {
    f(&BSP);
    for pc in &AP_POOL {
        if crate::smp::is_ap_irq_ready(pc.cpu_id) {
            f(pc);
        }
    }
}

/// Структура текущего процессора.
#[inline]
pub fn current() -> &'static PerCpu {
    let ptr: u64;
    // SAFETY: init() установил GS базу на статическую PerCpu до первого вызова;
    // в режиме ядра GS всегда указывает на неё (swapgs при входе из ring 3).
    unsafe {
        asm!("mov {}, gs:[0]", out(reg) ptr, options(nostack, preserves_flags, readonly));
        &*(ptr as *const PerCpu)
    }
}
