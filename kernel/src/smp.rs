//! Запуск AP через INIT/SIPI, проверка per-CPU и вход в планировщик.
//! Здесь же находятся запросы перепланирования и остановка остальных CPU.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use abi::boot::HHDM_BASE;
use crate::arch::idt::TrapFrame;
use crate::arch::{ap_trampoline as tr, cpu, percpu};
use crate::interrupts::{apic, pit};
use crate::memory::paging;
use crate::memory::kstack::KernelStack;
static ONLINE: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
static AP_COUNT: AtomicU32 = AtomicU32::new(0);
/// Самопроверка per-CPU таблиц AP: TR и limit IDT, прочитанные на AP.
static AP_TR: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
static AP_IDTLIM: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// WP1.1f-a: AP подтверждает, что percpu::current() указывает на его слот.
static AP_GS: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
/// WP1.1f-b: AP поднял LAPIC и готов принимать IPI (shootdown).
static AP_IRQ: [AtomicU32; 32] = [const { AtomicU32::new(0) }; 32];
pub fn online_cpus() -> u32 { 1 + AP_COUNT.load(Ordering::Relaxed) }

/// WP8.4: APIC ID процессоров с готовым LAPIC (BSP первым).
/// AP, не дошедшие до включения прерываний, не получают внешние IRQ.
pub fn apic_ids(out: &mut [u32; 32]) -> usize {
    let bsp = BSP_ID.load(Ordering::Relaxed);
    out[0] = bsp;
    let mut n = 1;
    for (id, on) in ONLINE.iter().enumerate() {
        if on.load(Ordering::Acquire) == 1 && id as u32 != bsp
            && is_ap_irq_ready(id as u32) && n < out.len()
        {
            out[n] = id as u32;
            n += 1;
        }
    }
    n
}

/// WP1.1f-b: AP включил LAPIC — IPI до него доходит.
pub fn is_ap_irq_ready(id: u32) -> bool {
    AP_IRQ[(id as usize) & 31].load(Ordering::Acquire) == 1
}
// SAFETY: `phys` — адрес страницы трамплина из BootInfo (EfiLoaderData),
// вся физическая память отображена в HHDM; запись 8-байтная, выровненная.
fn w64(phys: u64, v: u64) { unsafe { core::ptr::write_volatile((HHDM_BASE + phys) as *mut u64, v) }; }
/// Точка входа AP в long mode (rdi=per-CPU, rsi=флаг online). Не возвращается.
extern "C" fn ap_entry(pc: &'static percpu::PerCpu, online: &'static AtomicU32) -> ! {
    // Свои GDT/TSS/IST и IDT этого CPU (до привязки GS: load обнуляет gs).
    crate::arch::gdt::init_ap(pc.cpu_id);
    crate::arch::idt::init_ap(pc.cpu_id);
    // SAFETY: запись MSR_GS_BASE — единственный способ привязать GS к своему
    // per-CPU-блоку до того, как станут доступны помощники; `pc` живёт 'static,
    // прерывания на AP ещё не включены.
    unsafe {
        cpu::wrmsr(cpu::MSR_GS_BASE, pc as *const _ as u64);
        cpu::wrmsr(cpu::MSR_KERNEL_GS_BASE, pc as *const _ as u64);
    }
    paging::activate_kernel_space();
    // WP1.1f-a: биты защиты per-CPU. Трамплин ставит только EFER.LME/NXE,
    // CR0.PE/PG и CR4.PAE: WP, SMEP и PGE на AP остаются ВЫКЛЮЧЕННЫМИ.
    // Без CR0.WP ядро на AP пишет в R/O-страницы — W^X не соблюдается.
    cpu::init_features();
    cpu::enable_global_pages();
    // ПРЕДОХРАНИТЕЛЬ: проверяем GS/self_ptr ДО разрешения прерываний.
    // Если percpu::current() не наш слот, первый же IPI разыменует мусор
    // в trap_dispatch — тогда остаёмся в cli;hlt и сообщаем BSP.
    let gs_ok = percpu::current() as *const percpu::PerCpu as u64
        == pc as *const percpu::PerCpu as u64;
    AP_GS[(pc.cpu_id as usize) & 31].store(u32::from(gs_ok), Ordering::Relaxed);
    // LAPIC этого CPU; LINT0/LINT1 маскируются (ExtINT только на BSP).
    let apic_ok = apic::enable_ap();
    let tr = crate::arch::gdt::current_tr();
    let lim = crate::arch::idt::current_idtr_limit();
    AP_TR[(pc.cpu_id as usize) & 31].store(u32::from(tr), Ordering::Relaxed);
    AP_IDTLIM[(pc.cpu_id as usize) & 31].store(u32::from(lim), Ordering::Relaxed);
    online.store(1, Ordering::Release);
    if apic_ok && gs_ok {
        // WP1.1f-d: AP исполняет задачи. Регистрируем собственную idle-задачу
        // (контекст = этот трамплинный стек; свой стек задачи не нужен — как у
        // BSP idle). Свой периодический таймер вытесняет задачи AP, но НЕ трогает
        // системный TICKS (источник uptime — BSP).
        let _ = crate::scheduler::register_ap_idle(pc.cpu_id);
        crate::interrupts::apic::start_timer_ap();
        AP_IRQ[(pc.cpu_id as usize) & 31].store(1, Ordering::Release);
        loop {
            crate::scheduler::schedule();
            cpu::enable_and_hlt();
        }
    } else {
        loop { cpu::disable_interrupts(); cpu::hlt(); }
    }
}
/// Готовит трамплин и временные таблицы, шлёт INIT-SIPI-SIPI, ждёт online.
pub fn init() {
    let Some(info) = crate::acpi::info() else { return };
    let bsp = apic::id();
    BSP_ID.store(bsp, Ordering::Relaxed);
    let mut launched = 0u32;
    for i in 0..(info.cpu_count as usize).min(crate::acpi::MAX_CPUS) {
        let id = info.cpu_ids[i];
        if id == bsp { continue; }
        let Some(pc) = percpu::alloc_ap(id) else { continue };
        let Some(stack) = KernelStack::new() else { continue };
        let online = &ONLINE[(id as usize) & 31];
        online.store(0, Ordering::Relaxed);
        let kp = paging::kernel_pml4();
        // SAFETY: страницы трамплина выделены загрузчиком (tr::TEMP_*), по 4 КиБ
        // каждая, адрес смещён в HHDM; AP ещё не запущен — конкурентов нет.
        unsafe {
            core::ptr::write_bytes((HHDM_BASE + tr::TEMP_PML4) as *mut u8, 0, 4096);
            core::ptr::write_bytes((HHDM_BASE + tr::TEMP_PDPT) as *mut u8, 0, 4096);
            core::ptr::write_bytes((HHDM_BASE + tr::TEMP_PD) as *mut u8, 0, 4096);
        }
        w64(tr::TEMP_PML4, tr::TEMP_PDPT | 3);
        w64(tr::TEMP_PDPT, tr::TEMP_PD | 3);
        w64(tr::TEMP_PD, 0x83);
        for e in 256..512u64 {
            // SAFETY: kp — адрес PML4 ядра, e < 512, чтение 8 байт внутри таблицы.
            let v = unsafe { core::ptr::read_volatile((HHDM_BASE + kp + e * 8) as *const u64) };
            w64(tr::TEMP_PML4 + e * 8, v);
        }
        // SAFETY: трамплин копируется в зарезервированную страницу tr::BASE
        // (её размер 4 КиБ заведомо больше TRAMPOLINE.len()), AP ещё не запущен.
        unsafe {
            core::ptr::copy_nonoverlapping(tr::TRAMPOLINE.as_ptr(), (HHDM_BASE + tr::BASE) as *mut u8, tr::TRAMPOLINE.len());
        }
        w64(tr::SLOT_KERNEL_CR3, kp);
        w64(tr::SLOT_STACK_TOP, stack.top());
        w64(tr::SLOT_ENTRY, ap_entry as *const () as u64);
        w64(tr::SLOT_PERCPU, pc as *const _ as u64);
        w64(tr::SLOT_ONLINE, online as *const _ as u64);
        w64(tr::SLOT_TEMP_CR3, tr::TEMP_PML4);
        w64(tr::GDT_PHYS, 0);
        w64(tr::GDT_PHYS + 8, 0x00CF_9A00_0000_FFFF);
        w64(tr::GDT_PHYS + 16, 0x00CF_9200_0000_FFFF);
        w64(tr::GDT_PHYS + 24, 0x00AF_9A00_0000_FFFF);
        w64(tr::GDT_PHYS + 32, 0x00CF_9200_0000_FFFF);
        w64(tr::GDTR_PHYS, (tr::GDT_PHYS & 0xFFFF_FFFF) << 16 | 0x27);
        core::mem::forget(stack);
        if !apic::send_init(id) { continue; }
        pit::start_oneshot(10); let _ = pit::wait_oneshot();
        let _ = apic::send_sipi(id, tr::BASE);
        pit::start_oneshot_us(200); let _ = pit::wait_oneshot();
        let _ = apic::send_sipi(id, tr::BASE);
        let deadline = crate::time::ticks() + 50;
        while crate::time::ticks() < deadline {
            if online.load(Ordering::Acquire) == 1 { break; }
            core::hint::spin_loop();
        }
        if online.load(Ordering::Acquire) == 1 {
            launched += 1;
            crate::log_ok!("AP {} online (parked)", id);
            let gs = AP_GS[(id as usize) & 31].load(Ordering::Relaxed);
            if gs == 1 {
                crate::log_ok!("AP {} GS/self_ptr OK (per-CPU storage usable from IRQ)", id);
            } else {
                crate::log_warn!("AP {} GS/self_ptr BAD - interrupts stay disabled", id);
            }
            // WP1.1f-a: доказательство приёма IPI. Счётчик per-CPU, а не
            // глобальный: глобальный растёт и от self-IPI BSP, поэтому
            // ничего про AP не доказывает. Замок здесь НЕ удерживается —
            // ожидание ack под спинлоком было бы deadlock.
            let before = pc.ipi_received.load(Ordering::Relaxed);
            if gs == 1 && apic::send_ipi(id, crate::interrupts::VECTOR_IPI) {
                let deadline = crate::time::ticks() + 50;
                while crate::time::ticks() < deadline {
                    if pc.ipi_received.load(Ordering::Relaxed) > before { break; }
                    core::hint::spin_loop();
                }
            }
            if pc.ipi_received.load(Ordering::Relaxed) > before {
                crate::log_ok!("AP {} IPI ack OK (LAPIC on, WP/SMEP/PGE set, sti;hlt)", id);
            } else {
                crate::log_warn!("AP {} did not ack IPI", id);
            }
            let tr = AP_TR[(id as usize) & 31].load(Ordering::Relaxed);
            let lim = AP_IDTLIM[(id as usize) & 31].load(Ordering::Relaxed);
            if tr == u32::from(crate::arch::gdt::TSS_SELECTOR) && lim == 4095 {
                crate::log_ok!("AP {} per-CPU tables OK (TR={:#x}, IDT limit {})", id, tr, lim);
            } else {
                crate::log_warn!("AP {} tables mismatch TR={:#x} IDT limit {}", id, tr, lim);
            }
        } else {
            crate::log_warn!("AP {} failed to start", id);
        }
    }
    AP_COUNT.store(launched, Ordering::Relaxed);
    crate::log_ok!("SMP: {} CPUs online", online_cpus());
}


/// WP1.1f-d: пнуть ОДИН конкретный CPU (адресно) на перепланирование.
/// В отличие от [`reschedule_others`] не зависит от контекста: шлётся тому,
/// чья задача разбужена (см. `scheduler::wake_task`).
pub fn reschedule_cpu(id: u32) {
    if id != apic::id() && is_ap_irq_ready(id) {
        let _ = apic::send_ipi(id, crate::interrupts::VECTOR_RESCHED);
    }
}

/// WP1.1f-c: пнуть все прикладные CPU на перепланирование.
///
/// Обработчик `VECTOR_RESCHED` не берёт замков, поэтому вызов допустим
/// под замком планировщика. Подтверждения не ждём. Цель — `is_ap_irq_ready`,
/// а не «online»: до включения LAPIC прерывание потерялось бы.
/// AP пока не исполняет задач (guard в scheduler::on_trap_exit) — это
/// инфраструктура для 1.1f-d, а не работающий SMP-планировщик.
pub fn reschedule_others() {
    let bsp = apic::id();
    for id in 0..32u32 {
        if id != bsp && is_ap_irq_ready(id) {
            let _ = apic::send_ipi(id, crate::interrupts::VECTOR_RESCHED);
        }
    }
}

/// WP1.1f-c: доказательство доставки reschedule-IPI на прикладной CPU.
/// Ожидание идёт БЕЗ удержания замков (вызывается из main до старта задач).
pub fn self_test_resched() -> bool {
    let bsp = apic::id();
    let Some(id) = (0..32u32).find(|&i| i != bsp && is_ap_irq_ready(i)) else { return false };
    let before = crate::interrupts::resched_seen(id);
    if !apic::send_ipi(id, crate::interrupts::VECTOR_RESCHED) {
        return false;
    }
    let mut spins = 0u64;
    while crate::interrupts::resched_seen(id) == before {
        core::hint::spin_loop();
        spins += 1;
        if spins >= 50_000_000 {
            return false;
        }
    }
    true
}

// ─── WP3.2: stop_machine ─────────────────────────────────────────────────────
//
// Инициатор (IF=0) шлёт VECTOR_STOP всем остальным CPU и ждёт, пока каждый
// войдёт в обработчик; там CPU крутится с IF=0, не держа замков. Инициатор
// выполняет действие (запись в код ядра), сериализуется и отпускает CPU;
// каждый выполняет `cpu::serialize()` (cpuid) ДО возврата к своему коду —
// так требует протокол cross-modifying code. Взаимоблокировки нет: инициатор
// не держит замков, а CPU в критической секции SpinLock (IF=0) войдёт в
// обработчик сразу после неё.

/// APIC ID BSP (stop_machine с AP должен остановить и BSP).
static BSP_ID: AtomicU32 = AtomicU32::new(0);
static STOP_ACTIVE: AtomicBool = AtomicBool::new(false);
static STOP_GEN: AtomicU64 = AtomicU64::new(0);
static STOP_RELEASED: AtomicU64 = AtomicU64::new(0);
static STOP_ARRIVED: AtomicU32 = AtomicU32::new(0);
static STOP_DONE: AtomicU32 = AtomicU32::new(0);
/// Адрес `fn() -> u64`, которую каждый CPU выполняет после сериализации (0 — нет).
static STOP_PROBE: AtomicU64 = AtomicU64::new(0);
static STOP_RIP: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
static STOP_VAL: [AtomicU64; 32] = [const { AtomicU64::new(0) }; 32];
/// Бюджет ожидания инициатора (не тики: IF=0).
const STOP_SPINS: u64 = 200_000_000;

/// Состояние одного CPU в остановке.
#[derive(Clone, Copy)]
pub struct StoppedCpu {
    pub apic_id: u32,
    /// Результат probe, выполненной им после сериализации.
    pub probe: u64,
}

/// Цели текущей остановки (битовая маска APIC ID).
static STOP_TARGETS: AtomicU32 = AtomicU32::new(0);

/// Внутри действия stop_machine: прерван ли какой-либо остановленный CPU на
/// адресе из [start, end)? (Где CPU стоит — граница инструкции; проверка
/// согласованности перед заменой кода.)
pub fn stopped_inside(start: u64, end: u64) -> bool {
    let targets = STOP_TARGETS.load(Ordering::Acquire);
    (0..32usize).filter(|&id| targets & (1 << id) != 0).any(|id| {
        let rip = STOP_RIP[id].load(Ordering::Acquire);
        rip >= start && rip < end
    })
}

/// Итог stop_machine.
pub struct StopReport {
    /// APIC ID инициатора и его результат probe.
    pub initiator: u32,
    pub own_probe: Option<u64>,
    pub stopped: Vec<StoppedCpu>,
}

/// Обработчик VECTOR_STOP: прибыть, ждать разрешения, сериализоваться,
/// выполнить probe. Без замков и печати; IF=0 (interrupt gate).
pub fn on_stop_ipi(frame: &TrapFrame) {
    let me = (apic::id() as usize) & 31;
    // Отдельный терминальный запрос не участвует в протоколе livepatch.
    let bit = 1u32 << me;
    if CRASH_TARGETS.load(Ordering::Acquire) & bit != 0 {
        apic::eoi();
        if CRASH_SAMPLE.load(Ordering::Relaxed) == bit {
            // Исключительно после начала паники; замков и незаконченного I/O здесь нет:
            // обычный IPI был принят с IF=1. Дальше ждём NMI с IF=0.
            CRASH_ENTERED.store(bit, Ordering::Release);
            loop { core::hint::spin_loop(); }
        }
        CRASH_ACK.fetch_or(bit, Ordering::Release);
        cpu::halt_forever();
    }
    let generation = STOP_GEN.load(Ordering::Acquire);
    STOP_RIP[me].store(frame.rip, Ordering::Relaxed);
    STOP_ARRIVED.fetch_add(1, Ordering::AcqRel);
    // Бюджет с запасом (x10): если инициатор погиб, CPU не зависнет навсегда.
    let mut spins = 0u64;
    while STOP_RELEASED.load(Ordering::Acquire) < generation && spins < STOP_SPINS * 10 {
        core::hint::spin_loop();
        spins += 1;
    }
    cpu::serialize();
    let probe = STOP_PROBE.load(Ordering::Acquire);
    if probe != 0 {
        // SAFETY: адрес положен stop_machine из `fn() -> u64`.
        let f = unsafe { core::mem::transmute::<usize, fn() -> u64>(probe as usize) };
        STOP_VAL[me].store(f(), Ordering::Relaxed);
    }
    STOP_DONE.fetch_add(1, Ordering::Release);
    apic::eoi();
}

/// Останавливает все остальные CPU, выполняет `f`, отпускает их; затем каждый
/// CPU (и инициатор) выполняет `probe` — доказательство, что все видят результат.
pub fn stop_machine<R>(probe: Option<fn() -> u64>, f: impl FnOnce() -> R) -> Result<(R, StopReport), &'static str> {
    if STOP_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return Err("stop_machine is already in progress");
    }
    let irq = cpu::irq_save();
    let me = apic::id();
    let bsp = BSP_ID.load(Ordering::Relaxed);
    // Битовая маска, не Vec: в окне с IF=0 не трогаем кучу.
    let targets: u32 = (0..32u32)
        .filter(|&id| id != me && (id == bsp || is_ap_irq_ready(id)))
        .fold(0, |mask, id| mask | (1 << id));
    let generation = STOP_GEN.fetch_add(1, Ordering::AcqRel) + 1;
    STOP_TARGETS.store(targets, Ordering::Release);
    STOP_ARRIVED.store(0, Ordering::Release);
    STOP_DONE.store(0, Ordering::Release);
    STOP_PROBE.store(probe.map_or(0, |p| p as usize as u64), Ordering::Release);
    let mut sent = 0u32;
    for id in (0..32u32).filter(|id| targets & (1 << id) != 0) {
        STOP_VAL[id as usize].store(0, Ordering::Relaxed);
        if apic::send_ipi(id, crate::interrupts::VECTOR_STOP) {
            sent += 1;
        }
    }
    let wait = |counter: &AtomicU32| {
        let mut spins = 0u64;
        while counter.load(Ordering::Acquire) < sent {
            core::hint::spin_loop();
            spins += 1;
            if spins >= STOP_SPINS {
                return false;
            }
        }
        true
    };
    if sent != targets.count_ones() || !wait(&STOP_ARRIVED) {
        STOP_RELEASED.store(generation, Ordering::Release);
        STOP_PROBE.store(0, Ordering::Release);
        cpu::irq_restore(irq);
        STOP_ACTIVE.store(false, Ordering::Release);
        return Err("a CPU did not reach the stop point");
    }
    let result = f();
    cpu::serialize();
    STOP_RELEASED.store(generation, Ordering::Release);
    let all_done = wait(&STOP_DONE);
    let own_probe = probe.map(|p| p());
    STOP_PROBE.store(0, Ordering::Release);
    cpu::irq_restore(irq);
    STOP_ACTIVE.store(false, Ordering::Release);
    if !all_done {
        return Err("a CPU did not leave the stop point");
    }
    let stopped = (0..32u32)
        .filter(|id| targets & (1 << id) != 0)
        .map(|id| StoppedCpu { apic_id: id, probe: STOP_VAL[id as usize].load(Ordering::Relaxed) })
        .collect();
    Ok((result, StopReport { initiator: me, own_probe, stopped }))
}

// ─── WP3.3: остановка остальных CPU при панике ──────────────────────────────

// Один владелец, одна терминальная эпоха. Никаких указателей на функции, EOI в
// NMI, записи кода или возобновления остановленных процессоров.
static CRASH_OWNER: AtomicBool = AtomicBool::new(false);
static CRASH_TARGETS: AtomicU32 = AtomicU32::new(0);
static CRASH_ACK: AtomicU32 = AtomicU32::new(0);
static CRASH_UNSAFE_IO: AtomicBool = AtomicBool::new(false);
static SAMPLE_ARMED: AtomicBool = AtomicBool::new(false);
static CRASH_SAMPLE: AtomicU32 = AtomicU32::new(0);
static CRASH_ENTERED: AtomicU32 = AtomicU32::new(0);
static SAMPLE_CONFIRMED: AtomicBool = AtomicBool::new(false);
pub(crate) static EXTERNAL_NMIS: AtomicU64 = AtomicU64::new(0);

/// Команда только взводит пробу. Пока система не начала останавливаться,
/// ни один CPU не зависает, прерывания не отключаются.
pub(crate) fn arm_crash_sample() { SAMPLE_ARMED.store(true, Ordering::Release); }

/// Вход NMI с IST: только MMIO LAPIC и атомики, без GS/замков/планировщика.
/// У NMI нет метки отправителя: запрос определяется по терминальной маске целей.
pub(crate) fn on_crash_nmi(frame: &TrapFrame) {
    let targets = CRASH_TARGETS.load(Ordering::Acquire);
    let bit = if targets == 0 { 0 } else { 1u32.checked_shl(apic::id()).unwrap_or(0) };
    if targets & bit == 0 {
        EXTERNAL_NMIS.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if CRASH_ACK.load(Ordering::Acquire) & bit != 0 { return; }
    if CRASH_ENTERED.load(Ordering::Acquire) == bit && frame.rflags & (1 << 9) == 0 {
        SAMPLE_CONFIRMED.store(true, Ordering::Relaxed);
    } else {
        // NMI мог прервать команду диска или владельца её очереди. Нельзя
        // принудительно открыть замок и повторно использовать буферы DMA.
        CRASH_UNSAFE_IO.store(true, Ordering::Relaxed);
    }
    CRASH_ACK.fetch_or(bit, Ordering::Release);
    cpu::halt_forever();
}

/// Доказательство полной остановки перед принудительным освобождением замков.
pub(crate) struct CrashStop {
    pub crash_rtc: u64,
    pub acknowledged: u32,
    pub targets: u32,
    pub observed_masked_sample: bool,
}

/// Только паника/фатальное исключение, с IF=0. Цели считаются по готовым CPU,
/// а не по удачным отправкам; при неполном подтверждении замки не вскрываются.
pub(crate) fn halt_others() -> CrashStop {
    if CRASH_OWNER.swap(true, Ordering::AcqRel) { cpu::halt_forever(); }
    let me = apic::id();
    let bsp = BSP_ID.load(Ordering::Relaxed);
    let targets = (0..32u32)
        .filter(|&id| id != me && (id == bsp || is_ap_irq_ready(id)))
        .fold(0u32, |mask, id| mask | (1 << id));
    let sample = if SAMPLE_ARMED.load(Ordering::Acquire) {
        let aps = targets & !1u32.checked_shl(bsp).unwrap_or(0);
        // Если shell мигрировал на единственный AP, доступна только пара с BSP.
        let peers = if aps != 0 { aps } else { targets };
        peers & peers.wrapping_neg()
    } else { 0 };
    CRASH_SAMPLE.store(sample, Ordering::Relaxed);
    CRASH_TARGETS.store(targets, Ordering::Release);
    for id in (0..32).filter(|id| targets & (1 << id) != 0) {
        let _ = apic::send_ipi(id, crate::interrupts::VECTOR_STOP);
    }
    // Для обычных CPU сохраняем кооперативную остановку вне IRQ-off секций.
    for _ in 0..1_000_000 {
        let arrived = CRASH_ACK.load(Ordering::Acquire) | CRASH_ENTERED.load(Ordering::Acquire);
        if arrived == targets { break; }
        core::hint::spin_loop();
    }
    let pending = targets & !CRASH_ACK.load(Ordering::Acquire);
    for id in (0..32).filter(|id| pending & (1 << id) != 0) {
        let _ = apic::send_crash_nmi(id);
    }
    for _ in 0..STOP_SPINS {
        let acknowledged = CRASH_ACK.load(Ordering::Acquire);
        if acknowledged == targets {
            if CRASH_UNSAFE_IO.load(Ordering::Relaxed) {
                // На неизвестной инструкции могли остановиться владельцы не
                // только диска, но и замков обычного диагностического вывода.
                crate::serial::crash_notice(b"crash: CPUs parked by NMI; disk state uncertain; dump not written");
                cpu::halt_forever();
            }
            return CrashStop {
                crash_rtc: crate::rtc::crash_time(),
                acknowledged: acknowledged.count_ones(),
                targets: targets.count_ones(),
                observed_masked_sample: SAMPLE_CONFIRMED.load(Ordering::Relaxed),
            };
        }
        core::hint::spin_loop();
    }
    // Мы не можем доказать неподвижность всех владельцев замков. Останавливаем
    // инициатора без вывода через общие замки и без сырой записи на диск.
    crate::serial::crash_notice(b"crash: not all CPUs acknowledged; dump not written");
    cpu::halt_forever();
}
