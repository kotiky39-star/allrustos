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
const CPU_SLOTS: usize = percpu::CPU_SLOTS;
use abi::ap_admission::{self, ADMITTED, ARMED, EMPTY, EXPIRED, FAILED, STARTING};
static BOOT_STATE: [AtomicU32; CPU_SLOTS] = [const { AtomicU32::new(EMPTY) }; CPU_SLOTS];
static AP_COUNT: AtomicU32 = AtomicU32::new(0);
/// Self-test state and scheduler eligibility are indexed by logical slot.
static AP_TR: [AtomicU32; CPU_SLOTS] = [const { AtomicU32::new(0) }; CPU_SLOTS];
/// 15.5 строка 18: AP подтвердил биты защиты (CR0.WP, CR4.SMEP/SMAP)
/// чтением регистров после init_features, а не по факту вызова.
static AP_PROTECT_OK: [AtomicBool; CPU_SLOTS] = [const { AtomicBool::new(false) }; CPU_SLOTS];

/// Сколько CPU (BSP + AP) подтвердили биты защиты чтением CR0/CR4.
pub fn protect_verified_cpus() -> u32 {
    let bsp = u32::from(cpu::protect_bits_ok());
    bsp + AP_PROTECT_OK.iter().filter(|f| f.load(Ordering::Acquire)).count() as u32
}
static AP_IDTLIM: [AtomicU32; CPU_SLOTS] = [const { AtomicU32::new(0) }; CPU_SLOTS];

pub fn online_cpus() -> u32 { 1 + AP_COUNT.load(Ordering::Acquire) }

/// WP9.3.2: вершины idle-стеков AP (0 — слот не запускался). Стек
/// выделяется в [`admit`] и забывается на всю жизнь системы; сканеру
/// стеков нужны его границы, а не владение.
static AP_IDLE_STACK_TOP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];

/// Границы `[lo, hi)` idle-стека AP слота `slot`, если он запускался.
pub fn ap_idle_stack_range(slot: u32) -> Option<(u64, u64)> {
    let top = AP_IDLE_STACK_TOP.get(slot as usize)?.load(Ordering::Acquire);
    (top != 0).then(|| (top - crate::memory::kstack::KSTACK_SIZE, top))
}

/// Hardware destinations for IOAPIC/MSI; BSP first. Never return slot as ID.
pub fn apic_ids(out: &mut [u32; CPU_SLOTS]) -> usize {
    out[0] = BSP_ID.load(Ordering::Relaxed);
    let mut n = 1;
    for slot in 1..CPU_SLOTS as u32 {
        if is_ap_irq_ready(slot) && let Some(id) = percpu::apic_for_slot(slot) {
            out[n] = id;
            n += 1;
        }
    }
    n
}

/// Only APs which completed all bootstrap gates can accept ordinary IPIs.
pub fn is_ap_irq_ready(slot: u32) -> bool {
    slot != 0 && BOOT_STATE.get(slot as usize)
        .is_some_and(|state| state.load(Ordering::Acquire) == ADMITTED)
}

const BOOT_DEADLINE_TICKS: u64 = 50;
const BOOT_SPINS: u64 = 50_000_000;
fn wait_boot(mut ready: impl FnMut() -> bool) -> bool {
    let before = crate::time::ticks();
    for _ in 0..BOOT_SPINS {
        if ready() { return true; }
        if crate::time::ticks().wrapping_sub(before) >= BOOT_DEADLINE_TICKS { return false; }
        core::hint::spin_loop();
    }
    false
}
// SAFETY: `phys` — адрес страницы трамплина из BootInfo (EfiLoaderData),
// вся физическая память отображена в HHDM; запись 8-байтная, выровненная.
fn w64(phys: u64, v: u64) { unsafe { core::ptr::write_volatile((HHDM_BASE + phys) as *mut u64, v) }; }
/// Точка входа AP в long mode (rdi=per-CPU, rsi=флаг online). Не возвращается.
extern "C" fn ap_entry(pc: &'static percpu::PerCpu, online: &'static AtomicU32) -> ! {
    let slot = pc.cpu_id as usize;
    if slot == 0 || slot >= CPU_SLOTS || online.load(Ordering::Acquire) != STARTING {
        cpu::halt_forever();
    }
    // Свои GDT/TSS/IST и IDT этого CPU (до привязки GS: load обнуляет gs).
    if !crate::arch::gdt::init_ap(pc.cpu_id) || !crate::arch::idt::init_ap(pc.cpu_id) {
        let _ = ap_admission::advance(online, STARTING, FAILED);
        cpu::halt_forever();
    }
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
    // 15.5 строка 18: проверяем биты защиты на самом AP (WP10.1 раньше
    // самотестировался только на BSP).
    AP_PROTECT_OK[slot].store(cpu::protect_bits_ok(), Ordering::Release);
    // ПРЕДОХРАНИТЕЛЬ: проверяем GS/self_ptr ДО разрешения прерываний.
    // Если percpu::current() не наш слот, первый же IPI разыменует мусор
    // в trap_dispatch — тогда остаёмся в cli;hlt и сообщаем BSP.
    let gs_ok = percpu::current() as *const percpu::PerCpu as u64
        == pc as *const percpu::PerCpu as u64;
    // LAPIC этого CPU; LINT0/LINT1 маскируются (ExtINT только на BSP).
    let apic_ok = gs_ok && apic::enable_ap(pc.cpu_id);
    let tr = crate::arch::gdt::current_tr();
    let lim = crate::arch::idt::current_idtr_limit();
    AP_TR[slot].store(u32::from(tr), Ordering::Relaxed);
    AP_IDTLIM[slot].store(u32::from(lim), Ordering::Relaxed);
    let identity_ok = apic_ok && apic::id() == pc.apic_id();
    if !gs_ok || !identity_ok || tr != crate::arch::gdt::TSS_SELECTOR || lim != 4095
        || crate::scheduler::register_ap_idle(pc.cpu_id).is_err()
    {
        let _ = ap_admission::advance(online, STARTING, FAILED);
        cpu::halt_forever();
    }
    if !apic::start_timer_ap() {
        let _ = ap_admission::advance(online, STARTING, FAILED);
        cpu::halt_forever();
    }
    // Safe ISR/pinned stack installed, but not a scheduling destination.
    if !ap_admission::advance(online, STARTING, ARMED) { cpu::halt_forever(); }
    loop {
        match online.load(Ordering::Acquire) {
            ADMITTED => break,
            ARMED => cpu::enable_and_hlt(),
            _ => cpu::halt_forever(),
        }
    }
    #[cfg(feature="wp87-exact")]
    crate::time::precise::ap_fence();
    loop {
        // 15.5 строка 17: в штатном (не-exact) профиле периодический
        // AP-таймер работает только пока AP исполняет задачу (квант);
        // перед простоем останавливаем его, чтобы idle AP не получал
        // 100 IRQ/с впустую. Пробуждение не теряется: работу на AP
        // всегда сопровождает reschedule-IPI или внешний IRQ, а
        // спящих по времени будит BSP-тик. Допуск (ARMED выше) таймер
        // не трогает — там он часть доказательства старта AP.
        #[cfg(not(feature="wp87-exact"))]
        apic::start_timer_ap();
        crate::scheduler::schedule();
        #[cfg(not(feature="wp87-exact"))]
        apic::stop_timer_ap();
        cpu::enable_and_hlt();
    }
}
/// Готовит трамплин и временные таблицы, шлёт INIT-SIPI-SIPI, ждёт online.
pub fn init() {
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::fenced() {
        crate::time::precise::release();
        return;
    }
    admit();
}

/// Транзакция могла допустить простаивающие CPU до создания служб.
pub(crate) fn admit() {
    let Some(info) = crate::acpi::info() else { return };
    let Some(bsp) = apic::nmi_hardware_id() else {
        crate::log_warn!("SMP: LAPIC identity unavailable");
        crate::log_ok!("SMP: {} CPUs online", online_cpus());
        return;
    };
    BSP_ID.store(bsp, Ordering::Relaxed);
    percpu::record_bsp_apic(bsp);
    // ISA/MSI paths have no interrupt remapping yet. Do not start a system
    // whose BSP cannot be addressed as the existing external IRQ owner.
    if bsp >= 255 {
        crate::log_warn!("SMP: BSP APIC {} cannot own unremapped external IRQs", bsp);
        crate::log_ok!("SMP: {} CPUs online", online_cpus());
        return;
    }
    let plan = info.cpus.plan(bsp, CPU_SLOTS, apic::accepts_destination);
    let Some((&starting_bsp, apic_ids)) = plan.as_slice().split_first() else { return; };
    debug_assert_eq!(starting_bsp, bsp);
    if info.cpus.truncated || plan.truncated {
        crate::log_warn!("SMP: MADT inventory or admission cap limits planned logical CPUs");
    }
    let planned = apic_ids.len();

    // Map all AP stacks before sending any AP an INIT. No rollback of an
    // in-use stack and no quadratic shootdown traffic from these mappings.
    let mut stacks = Vec::new();
    if stacks.try_reserve_exact(planned).is_err() {
        crate::log_warn!("SMP: cannot reserve AP stack directory");
        crate::log_ok!("SMP: {} CPUs online", online_cpus());
        return;
    }
    for _ in 0..planned {
        let Some(stack) = KernelStack::new() else {
            crate::log_warn!("SMP: cannot allocate all guarded AP stacks");
            crate::log_ok!("SMP: {} CPUs online", online_cpus());
            return;
        };
        stacks.push(stack);
    }
    if let Err(reason) = crate::arch::ap_tables::prepare_ap_tables(planned) {
        crate::log_warn!("SMP: private tables unavailable: {}", reason);
        crate::log_ok!("SMP: {} CPUs online", online_cpus());
        return;
    }
    let mut launched = 0u32;
    for (i, (stack, &id)) in stacks.into_iter().zip(apic_ids).enumerate() {
        let slot = (i + 1) as u32;
        let Some(pc) = percpu::alloc_ap(slot, id) else { break; };
        let online = &BOOT_STATE[slot as usize];
        let before = (pc.ipi_received.load(Ordering::Acquire), pc.timer_ap_received.load(Ordering::Acquire));
        online.store(STARTING, Ordering::Release);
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
        // WP9.3.2: вершина idle-стека AP для сканера стеков: сам стек
        // ниже забывается (mem::forget), границы обязаны остаться явно.
        AP_IDLE_STACK_TOP[slot as usize].store(stack.top(), Ordering::Release);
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
        // Publish uncertainty before any AP may receive INIT/SIPI.
        STOP_ROSTER.store(ROSTER_STARTING, Ordering::Release);
        let launched_transport = if apic::send_init(id) {
            pit::start_oneshot(10);
            if pit::wait_oneshot() && apic::send_sipi(id, tr::BASE) {
                pit::start_oneshot_us(200);
                pit::wait_oneshot() && apic::send_sipi(id, tr::BASE)
            } else { false }
        } else { false };
        let started = launched_transport && wait_boot(|| online.load(Ordering::Acquire) != STARTING)
            && online.load(Ordering::Acquire) == ARMED;
        let sent = started && apic::send_ipi(id, crate::interrupts::VECTOR_IPI);
        let receipt = || (pc.ipi_received.load(Ordering::Acquire), pc.timer_ap_received.load(Ordering::Acquire));
        let witnessed = sent && wait_boot(|| { let now=receipt(); now.0 != before.0 && now.1 != before.1 });
        let after = receipt();
        if !witnessed || !ap_admission::admit(online, sent, before, after) {
            let _ = ap_admission::advance(online, STARTING, EXPIRED);
            let _ = ap_admission::advance(online, ARMED, EXPIRED);
            STOP_ROSTER.store(ROSTER_UNCERTAIN, Ordering::Release);
            crate::log_warn!("AP {} failed startup proof slot={} phase={} sent={} timer={} ipi={}; not reusing trampoline",
                id, slot, online.load(Ordering::Acquire), sent, after.1, after.0);
            break;
        }
        launched += 1;
        AP_COUNT.store(launched, Ordering::Release);
        crate::log_ok!("AP {} online (parked)", id);
        crate::log_ok!("AP {} GS/self_ptr OK (per-CPU storage usable from IRQ)", id);
        crate::log_ok!("AP {} IPI ack OK (LAPIC on, WP/SMEP/PGE set, sti;hlt)", id);
        crate::log_ok!("AP {} per-CPU tables OK (TR={:#x}, IDT limit {})", id,
            AP_TR[slot as usize].load(Ordering::Relaxed), AP_IDTLIM[slot as usize].load(Ordering::Relaxed));
        crate::serial_println!("[WP86 ADMIT slot={} apic={} timer={} ipi={}]", slot, id,
            after.1.wrapping_sub(before.1), after.0.wrapping_sub(before.0));
    }
    let _ = STOP_ROSTER.compare_exchange(ROSTER_STARTING, ROSTER_SEALED, Ordering::AcqRel, Ordering::Acquire);
    crate::log_ok!("SMP: {} CPUs online", online_cpus());
}


/// WP1.1f-d: пнуть ОДИН конкретный CPU (адресно) на перепланирование.
/// В отличие от [`reschedule_others`] не зависит от контекста: шлётся тому,
/// чья задача разбужена (см. `scheduler::wake_task`).
pub fn reschedule_cpu(slot: u32) {
    // WP13.4: запись в monitor line будит MWAIT цели напрямую, если
    // MONITOR уже взведён; IPI ниже закрывает окно до взведения.
    cpu::poke_idle(slot);
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::active() {
        let pc = percpu::current();
        if slot==pc.cpu_id {
            pc.need_resched.store(true,Ordering::Relaxed);
        } else if slot==0 || is_ap_irq_ready(slot) {
            let Some(dest)=percpu::apic_for_slot(slot) else{panic!("missing timer owner")};
            if !apic::send_ipi(dest,crate::interrupts::VECTOR_RESCHED){
                panic!("lost tickless reschedule IPI");
            }
        }
        return;
    }
    if is_ap_irq_ready(slot) && let Some(id) = percpu::apic_for_slot(slot) && id != apic::id() {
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
    #[cfg(feature="wp87-exact")]
    if crate::time::precise::active() && percpu::current().cpu_id!=0 {reschedule_cpu(0);}
    for slot in 1..CPU_SLOTS as u32 {
        #[cfg(feature="wp87-exact")]
        if crate::time::precise::active() && slot==percpu::current().cpu_id {continue;}
        reschedule_cpu(slot);
    }
}

/// WP1.1f-c: доказательство доставки reschedule-IPI на прикладной CPU.
/// Ожидание идёт БЕЗ удержания замков (вызывается из main до старта задач).
pub fn self_test_resched() -> bool {
    let Some(slot) = (1..CPU_SLOTS as u32).find(|&slot| is_ap_irq_ready(slot)) else { return false };
    let Some(id) = percpu::apic_for_slot(slot) else { return false };
    let before = crate::interrupts::resched_seen(slot);
    if !apic::send_ipi(id, crate::interrupts::VECTOR_RESCHED) {
        return false;
    }
    let mut spins = 0u64;
    while crate::interrupts::resched_seen(slot) == before {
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

/// По построению CPU_MAP слот BSP равен нулю.
const BSP_SLOT: u32 = 0;
const ROSTER_BSP_ONLY: u32 = 0;
const ROSTER_STARTING: u32 = 1;
const ROSTER_SEALED: u32 = 2;
const ROSTER_UNCERTAIN: u32 = 3;
static STOP_ROSTER: AtomicU32 = AtomicU32::new(ROSTER_BSP_ONLY);
static BSP_ID: AtomicU32 = AtomicU32::new(0);

/// Acquire the published admission state before reading the destination.
fn stop_destination(slot: u32) -> Option<u32> {
    if slot as usize >= CPU_SLOTS || (slot != BSP_SLOT && !is_ap_irq_ready(slot)) { return None; }
    percpu::apic_for_slot(slot)
}

/// NMI may interrupt swapgs or AP boot: never dereference GS in this path.
fn slot_for_hw(id: u32) -> Option<u32> {
    let mut result = None;
    for slot in 0..CPU_SLOTS as u32 {
        if stop_destination(slot) == Some(id) {
            if result.is_some() { return None; } // never guess between owners
            result = Some(slot);
        }
    }
    result
}

fn online_slots() -> abi::cpuset::CpuSet {
    let mut ready = abi::cpuset::CpuSet::BSP;
    for s in 1..CPU_SLOTS as u32 {
        if is_ap_irq_ready(s) { ready.insert(s).expect("configured logical slot"); }
    }
    ready
}
const _: () = assert!(CPU_SLOTS <= abi::cpuset::CAPACITY);
static STOP_ACTIVE: AtomicBool = AtomicBool::new(false);
static STOP: abi::ordinary_stop::OrdinaryStop = abi::ordinary_stop::OrdinaryStop::new();
/// Адрес `fn() -> u64`, которую каждый CPU выполняет после сериализации (0 — нет).
static STOP_PROBE: AtomicU64 = AtomicU64::new(0);
static STOP_RIP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static STOP_VAL: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
/// WP9.3.2: RBP и PID задачи, прерванной STOP-IPI на каждом CPU.
/// Пишутся только атомарно в обработчике до park (INV-1/AP-4: без
/// замков и кучи), читаются инициатором внутри stop_machine, пока
/// CPU припаркован и его стек неподвижен.
static STOP_RBP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static STOP_PID: [core::sync::atomic::AtomicU32; CPU_SLOTS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; CPU_SLOTS];
/// Бюджет ожидания инициатора (не тики: IF=0).
const STOP_SPINS: u64 = 200_000_000;

/// Состояние одного CPU в остановке.
#[derive(Clone, Copy)]
pub struct StoppedCpu {
    pub apic_id: u32,
    /// Результат probe, выполненной им после сериализации.
    pub probe: u64,
}

/// Адреса только CPU, подтвердивших текущую остановку.
pub fn stopped_inside(start: u64, end: u64) -> bool {
    online_slots().iter().filter(|&id| STOP.parked(id)).any(|id| {
        let rip = STOP_RIP[id as usize].load(Ordering::Acquire);
        rip >= start && rip < end
    })
}

/// WP9.3.2: кадры припаркованных CPU текущей остановки:
/// `(слот, pid текущей задачи, RBP, RIP)` в `out`, возвращает число
/// записей. Вызывать только внутри действия stop_machine, пока CPU
/// припаркованы: после освобождения RBP/PID могут относиться к
/// прошлой остановке. Без кучи и замков — инициатор в этот момент
/// не вправе брать замки, которые мог держать припаркованный CPU.
pub fn stopped_frames(out: &mut [(u32, u32, u64, u64); CPU_SLOTS]) -> usize {
    let mut n = 0;
    for id in online_slots().iter().filter(|&id| STOP.parked(id)) {
        out[n] = (
            id,
            STOP_PID[id as usize].load(Ordering::Acquire),
            STOP_RBP[id as usize].load(Ordering::Acquire),
            STOP_RIP[id as usize].load(Ordering::Acquire),
        );
        n += 1;
    }
    n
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
    let me = percpu::current().cpu_id as usize;
    // Отдельный терминальный запрос не участвует в протоколе livepatch.
    if CRASH.contains(me as u32) {
        record_crash_frame(
            me, frame, CRASH_VIA_IPI,
            Some(percpu::current().current_pid.load(Ordering::Relaxed)),
        );
        apic::eoi();
        match CRASH.cooperative(me as u32) {
            abi::terminal_stop::Cooperative::ParkForSample => loop { core::hint::spin_loop(); },
            abi::terminal_stop::Cooperative::Halt => cpu::halt_forever(),
            abi::terminal_stop::Cooperative::Unrelated => return,
        }
    }
    let Some(ticket) = STOP.claim(me as u32) else {
        apic::eoi();
        return;
    };
    STOP_RIP[me].store(frame.rip, Ordering::Relaxed);
    // WP9.3.2: публикация кадра для сканера стеков — только атомики.
    STOP_RBP[me].store(frame.rbp, Ordering::Relaxed);
    STOP_PID[me].store(percpu::current().current_pid.load(Ordering::Relaxed), Ordering::Relaxed);
    assert!(STOP.park(me as u32, ticket));
    // No local watchdog may release a parked peer while the action is live.
    while !STOP.may_leave(ticket) { core::hint::spin_loop(); }
    cpu::serialize();
    let probe = STOP_PROBE.load(Ordering::Acquire);
    if STOP.committed(ticket) && probe != 0 {
        // SAFETY: адрес положен stop_machine из `fn() -> u64`.
        let f = unsafe { core::mem::transmute::<usize, fn() -> u64>(probe as usize) };
        STOP_VAL[me].store(f(), Ordering::Relaxed);
    }
    apic::eoi();
    assert!(STOP.departed(me as u32, ticket));
}

/// Останавливает все остальные CPU, выполняет `f`, отпускает их; затем каждый
/// CPU (и инициатор) выполняет `probe` — доказательство, что все видят результат.
pub fn stop_machine<R>(probe: Option<fn() -> u64>, f: impl FnOnce() -> R) -> Result<(R, StopReport), &'static str> {
    if !matches!(STOP_ROSTER.load(Ordering::Acquire), ROSTER_BSP_ONLY | ROSTER_SEALED) {
        return Err("stop_machine topology is not sealed");
    }
    if STOP_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return Err("stop_machine is already in progress");
    }
    let irq = cpu::irq_save();
    let me = percpu::current().cpu_id;
    let initiator = apic::id();
    let mut targets = abi::cpuset::CpuSet::EMPTY;
    for id in online_slots().iter().filter(|&id| id != me) {
        targets.insert(id).expect("online logical slot");
    }
    STOP_PROBE.store(probe.map_or(0, |p| p as usize as u64), Ordering::Release);
    let Some(ticket) = STOP.begin(&targets) else {
        STOP_PROBE.store(0, Ordering::Release);
        cpu::irq_restore(irq);
        STOP_ACTIVE.store(false, Ordering::Release);
        return Err("stop_machine disabled after an unproven delivery or drain");
    };
    let sent_all = targets.iter().all(|id| {
        STOP_VAL[id as usize].store(0, Ordering::Relaxed);
        stop_destination(id).is_some_and(|dest| apic::send_ipi(dest, crate::interrupts::VECTOR_STOP))
    });
    if !sent_all || !STOP.wait_parked(ticket, &targets, STOP_SPINS) {
        STOP.poison(ticket);
        STOP_PROBE.store(0, Ordering::Release);
        cpu::irq_restore(irq);
        STOP_ACTIVE.store(false, Ordering::Release);
        return Err("a CPU did not reach the stop point");
    }
    let result = f();
    cpu::serialize();
    assert!(STOP.release(ticket, &targets));
    let all_done = STOP.wait_departed_until(ticket, &targets, STOP_SPINS, || true);
    if !all_done { STOP.poison(ticket); }
    let own_probe = probe.map(|p| p());
    STOP_PROBE.store(0, Ordering::Release);
    cpu::irq_restore(irq);
    if !all_done {
        STOP_ACTIVE.store(false, Ordering::Release);
        return Err("a CPU did not leave the stop point");
    }
    let stopped = targets.iter().map(|id| StoppedCpu {
        apic_id: stop_destination(id).expect("ready slot"),
        probe: STOP_VAL[id as usize].load(Ordering::Relaxed),
    }).collect();
    assert!(STOP.finish(ticket, &targets));
    STOP_ACTIVE.store(false, Ordering::Release);
    Ok((result, StopReport { initiator, own_probe, stopped }))
}

// ─── WP3.3: остановка остальных CPU при панике ──────────────────────────────

// Один владелец, одна терминальная эпоха. Никаких указателей на функции, EOI в
// NMI, записи кода или возобновления остановленных процессоров.
static CRASH_OWNER: AtomicBool = AtomicBool::new(false);
static CRASH: abi::terminal_stop::TerminalStop = abi::terminal_stop::TerminalStop::new();
static SAMPLE_ARMED: AtomicBool = AtomicBool::new(false);

// 15.5 строка 11: кадр каждого CPU, остановленного при аварии, для секции
// диагностики дампа. Пишется только атомиками ДО терминального перехода
// (cooperative/acknowledge_nmi): инициатор, увидев подтверждение, уже
// может читать кадр — гонки «подтвердил, но ещё не записал» нет.
// Кооперативный STOP-IPI записывает реальный прерванный контекст и PID
// (GS валиден); NMI записывает кадр только если кооперативного не было
// (проба IF=0 крутится в spin-цикле — её RIP не должен затирать реальный
// стек), PID при этом остаётся неизвестным: GS в NMI не читаем.
pub(crate) const CRASH_VIA_IPI: u32 = 1;
pub(crate) const CRASH_VIA_NMI: u32 = 2;
static CRASH_FRAME_METHOD: [AtomicU32; CPU_SLOTS] = [const { AtomicU32::new(0) }; CPU_SLOTS];
static CRASH_FRAME_PID: [AtomicU32; CPU_SLOTS] = [const { AtomicU32::new(u32::MAX) }; CPU_SLOTS];
static CRASH_FRAME_RIP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static CRASH_FRAME_RSP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static CRASH_FRAME_RBP: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];
static CRASH_FRAME_RFLAGS: [AtomicU64; CPU_SLOTS] = [const { AtomicU64::new(0) }; CPU_SLOTS];

/// Кадр остановленного при аварии CPU (секция диагностики дампа).
#[derive(Clone, Copy)]
pub(crate) struct CrashFrame {
    pub slot: u32,
    pub pid: u32,
    pub method: u32,
    pub rip: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rflags: u64,
}

fn record_crash_frame(slot: usize, frame: &TrapFrame, method: u32, pid: Option<u32>) {
    if slot >= CPU_SLOTS {
        return;
    }
    // NMI не затирает кооперативно записанный реальный контекст.
    if method == CRASH_VIA_NMI && CRASH_FRAME_METHOD[slot].load(Ordering::Acquire) != 0 {
        return;
    }
    CRASH_FRAME_RIP[slot].store(frame.rip, Ordering::Relaxed);
    CRASH_FRAME_RSP[slot].store(frame.rsp, Ordering::Relaxed);
    CRASH_FRAME_RBP[slot].store(frame.rbp, Ordering::Relaxed);
    CRASH_FRAME_RFLAGS[slot].store(frame.rflags, Ordering::Relaxed);
    if let Some(pid) = pid {
        CRASH_FRAME_PID[slot].store(pid, Ordering::Relaxed);
    }
    // Метод публикуется последним: читатель по нему судит о готовности.
    CRASH_FRAME_METHOD[slot].store(method, Ordering::Release);
}

/// Кадры чужих CPU после терминальной остановки, по возрастанию слота.
/// Вызывать только когда все цели подтвердили остановку (CrashStop):
/// раньше кадр мог быть ещё не записан.
pub(crate) fn crash_frames(out: &mut [CrashFrame]) -> usize {
    let mut n = 0;
    for slot in 0..CPU_SLOTS {
        let method = CRASH_FRAME_METHOD[slot].load(Ordering::Acquire);
        if method == 0 || n >= out.len() {
            continue;
        }
        out[n] = CrashFrame {
            slot: slot as u32,
            pid: CRASH_FRAME_PID[slot].load(Ordering::Relaxed),
            method,
            rip: CRASH_FRAME_RIP[slot].load(Ordering::Relaxed),
            rsp: CRASH_FRAME_RSP[slot].load(Ordering::Relaxed),
            rbp: CRASH_FRAME_RBP[slot].load(Ordering::Relaxed),
            rflags: CRASH_FRAME_RFLAGS[slot].load(Ordering::Relaxed),
        };
        n += 1;
    }
    n
}
pub(crate) static EXTERNAL_NMIS: AtomicU64 = AtomicU64::new(0);

/// Команда только взводит пробу. Пока система не начала останавливаться,
/// ни один CPU не зависает, прерывания не отключаются.
pub(crate) fn arm_crash_sample() { SAMPLE_ARMED.store(true, Ordering::Release); }

/// Вход NMI с IST: только локальный LAPIC и атомики, без GS/замков/планировщика.
/// У NMI нет метки отправителя. Учитываем только опубликованный слот,
/// для которого владелец уже начал однократный терминальный fallback.
pub(crate) fn on_crash_nmi(frame: &TrapFrame) {
    if CRASH.has_targets() && apic::nmi_hardware_id().and_then(slot_for_hw)
        .is_some_and(|slot| {
            // Кадр — до подтверждения: инициатор после ack вправе читать.
            // Только цель остановки: внешний NMI инициатору или чужому
            // слоту кадр не записывает (тот CPU продолжит работу).
            if CRASH.contains(slot) {
                record_crash_frame(slot as usize, frame, CRASH_VIA_NMI, None);
            }
            CRASH.acknowledge_nmi(slot, frame.rflags & (1 << 9) == 0)
        })
    {
        cpu::halt_forever();
    }
    EXTERNAL_NMIS.fetch_add(1, Ordering::Relaxed);
}

/// Доказательство полной остановки перед принудительным освобождением замков.
pub(crate) struct CrashStop {
    pub crash_rtc: u64,
    pub acknowledged: u32,
    pub targets: u32,
    pub observed_masked_sample: bool,
}

/// No ordinary lock or allocator may be used here: the panic owner
/// may have been interrupted while holding the serial spinlock.
fn crash_sample_notice(slot: u32) {
    let mut message = *b"[WP86 QUIESCE slot=000 if=0]";
    let start = 19;
    let mut at = start + 3;
    let mut n = slot;
    loop {
        at -= 1;
        message[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    let count = start + 3 - at;
    message.copy_within(at.., start);
    crate::serial::crash_notice(&message[..message.len() - (3 - count)]);
}

/// Только паника/фатальное исключение, с IF=0. Цели считаются по готовым CPU,
/// а не по удачным отправкам; при неполном подтверждении замки не вскрываются.
pub(crate) fn halt_others() -> CrashStop {
    if CRASH_OWNER.swap(true, Ordering::AcqRel) { cpu::halt_forever(); }
    // Before the first startup transport no AP can have received SIPI.
    // Once AP startup has begun, its settled topology is required for I/O
    // proof. Still try to stop the known peers if the roster is uncertain.
    let roster = STOP_ROSTER.load(Ordering::Acquire);
    let early_bsp = roster == ROSTER_BSP_ONLY;
    let sealed = early_bsp || roster == ROSTER_SEALED;
    let me = if early_bsp { BSP_SLOT } else {
        apic::nmi_hardware_id().and_then(slot_for_hw).unwrap_or_else(|| cpu::halt_forever())
    };
    let online = online_slots();
    if !online.contains(me) { cpu::halt_forever(); }
    let mut targets = abi::cpuset::CpuSet::EMPTY;
    for id in online.iter().filter(|&id| id != me) {
        if targets.insert(id).is_none() { cpu::halt_forever(); }
    }
    let sample = if SAMPLE_ARMED.load(Ordering::Acquire) {
        targets.iter().filter(|&slot| slot != BSP_SLOT).last().or_else(|| targets.iter().next())
    } else { None };
    if !CRASH.publish(&targets, sample) { cpu::halt_forever(); }
    for id in targets.iter() {
        let _ = stop_destination(id).is_some_and(|dest| apic::send_ipi(dest, crate::interrupts::VECTOR_STOP));
    }
    let _ = CRASH.wait_reached(&targets, 1_000_000);
    for id in targets.iter() {
        if CRASH.arm_nmi(id) {
            let _ = stop_destination(id).is_some_and(apic::send_crash_nmi);
        }
    }
    if CRASH.wait_terminal(&targets, STOP_SPINS) {
        match CRASH.evidence(&targets) {
            abi::terminal_stop::Evidence::Pending => {},
            abi::terminal_stop::Evidence::Unsafe => {
                crate::serial::crash_notice(b"crash: CPUs parked by NMI; disk state uncertain; dump not written");
                cpu::halt_forever();
            }
            abi::terminal_stop::Evidence::Safe { acknowledged, sampled } => {
                if !sealed {
                    crate::serial::crash_notice(b"crash: CPU roster uncertain; dump not written");
                    cpu::halt_forever();
                }
                let crash_rtc = crate::rtc::crash_time();
                if let Some(slot) = sample.filter(|_| sampled) {
                    crash_sample_notice(slot);
                }
                return CrashStop {
                    crash_rtc,
                    acknowledged,
                    targets: targets.iter().count() as u32,
                    observed_masked_sample: sampled,
                };
            }
        }
    }
    // Мы не можем доказать неподвижность всех владельцев замков. Останавливаем
    // инициатора без вывода через общие замки и без сырой записи на диск.
    crate::serial::crash_notice(b"crash: not all CPUs acknowledged; dump not written");
    cpu::halt_forever();
}
