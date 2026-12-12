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
    /// Номер процессора.
    pub cpu_id: u32,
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
    /// WP1.1f-c: эпоха TLB, до которой синхронизирован этот CPU.
    pub tlb_epoch: AtomicU64,
    /// WP1.1f-d: сколько ленивых полных сбросов TLB сделал ИМЕННО этот CPU.
    /// per-CPU, чтобы самотест `sync` был детерминирован при задачах на AP.
    pub lazy_syncs: AtomicU64,
    /// WP8.4: сколько внешних IRQ (IOAPIC/PIC) обработал ИМЕННО этот CPU.
    pub irqs: AtomicU64,
    /// WP8.4: последний обработанный внешний IRQ.
    pub last_irq: AtomicU32,
}

impl PerCpu {
    pub const fn new() -> Self {
        PerCpu {
            self_ptr: AtomicU64::new(0),
            cpu_id: 0,
            current_pid: AtomicU32::new(0),
            idle_pid: AtomicU32::new(0),
            need_resched: AtomicBool::new(false),
            kernel_stack_top: AtomicU64::new(0),
            interrupts: AtomicU64::new(0),
            syscalls: AtomicU64::new(0),
            context_switches: AtomicU64::new(0),
            ipi_received: AtomicU64::new(0),
            tlb_epoch: AtomicU64::new(0),
            lazy_syncs: AtomicU64::new(0),
            irqs: AtomicU64::new(0),
            last_irq: AtomicU32::new(0),
            }
            }
            }
static AP_POOL: [PerCpu; 31] = [const { PerCpu::new() }; 31];
static AP_NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// Выделяет статическую per-CPU структуру для AP (пул, без аллокаций).
pub fn alloc_ap(cpu_id: u32) -> Option<&'static PerCpu> {
    let i = AP_NEXT.fetch_add(1, Ordering::Relaxed);
    let pc = AP_POOL.get(i)?;
    // SAFETY: слот ещё не опубликован AP; пишем cpu_id через сырой указатель.
    // SAFETY: слот выдан AP_NEXT только нам и ещё не опубликован AP;
    // пишем cpu_id и self_ptr через сырой указатель.
    unsafe {
        let p = pc as *const PerCpu as *mut PerCpu;
        core::ptr::addr_of_mut!((*p).cpu_id).write(cpu_id);
        // WP1.1f-a: percpu::current() читает gs:[0] == self_ptr. У AP он
        // оставался НУЛЁМ (заполнялся только у BSP в percpu::init), а
        // trap_dispatch зовёт percpu::current() на каждом прерывании.
        // Пока AP был в cli;hlt — латентно; с sti;hlt первый IPI даёт #PF.
        (*core::ptr::addr_of_mut!((*p).self_ptr))
            .store(pc as *const PerCpu as u64, Ordering::Relaxed);
    }
    Some(pc)
}
static BSP: PerCpu = PerCpu {
    self_ptr: AtomicU64::new(0),
    cpu_id: 0,
    current_pid: AtomicU32::new(0),
    idle_pid: AtomicU32::new(0),
    need_resched: AtomicBool::new(false),
    kernel_stack_top: AtomicU64::new(0),
    interrupts: AtomicU64::new(0),
    syscalls: AtomicU64::new(0),
    context_switches: AtomicU64::new(0),
    ipi_received: AtomicU64::new(0),
    tlb_epoch: AtomicU64::new(0),
    lazy_syncs: AtomicU64::new(0),
    irqs: AtomicU64::new(0),
    last_irq: AtomicU32::new(0),
    };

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
    let n = AP_NEXT.load(Ordering::Relaxed).min(AP_POOL.len());
    for pc in &AP_POOL[..n] {
        f(pc);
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
