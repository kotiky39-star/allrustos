//! Локальный APIC (xAPIC MMIO / x2APIC MSR) и IOAPIC.
//!
//! LAPIC включается через MSR IA32_APIC_BASE (бит 11) и регистр SVR.
//! LINT0 настраивается в ExtINT (через него приходят прерывания 8259A),
//! LINT1 — в NMI. Системный таймер — периодический таймер LAPIC,
//! откалиброванный по каналу 2 PIT.

use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use abi::boot::HHDM_BASE;

use super::{VECTOR_APIC_ERROR, VECTOR_SPURIOUS, VECTOR_TIMER, pit};
use crate::arch::cpu;
use crate::volatile::Mmio;

const REG_ID: u64 = 0x20;
const REG_VERSION: u64 = 0x30;
const REG_TPR: u64 = 0x80;
const REG_EOI: u64 = 0xB0;
const REG_SVR: u64 = 0xF0;
const REG_ESR: u64 = 0x280;
const REG_LVT_TIMER: u64 = 0x320;
const REG_LVT_LINT0: u64 = 0x350;
const REG_LVT_LINT1: u64 = 0x360;
const REG_LVT_ERROR: u64 = 0x370;
const REG_TIMER_INITIAL: u64 = 0x380;
const REG_TIMER_CURRENT: u64 = 0x390;
const REG_TIMER_DIVIDE: u64 = 0x3E0;

const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const SVR_ENABLE: u32 = 1 << 8;
const LVT_MASKED: u32 = 1 << 16;
const TIMER_PERIODIC: u32 = 1 << 17;
const DELIVERY_NMI: u32 = 0b100 << 8;
const DELIVERY_EXTINT: u32 = 0b111 << 8;

/// The BSP publishes one immutable access protocol; APs never select or overwrite it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode { XApic = 1, X2Apic = 2 }
static MODE: AtomicU8 = AtomicU8::new(0);
static LAPIC_PHYS: AtomicU64 = AtomicU64::new(0);
static TIMER_COUNT: AtomicU32 = AtomicU32::new(0);
const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const MODE_MASK: u64 = APIC_BASE_ENABLE | APIC_BASE_X2APIC;
const MSR_ICR: u32 = 0x830;
const fn x2_msr(offset: u64) -> u32 { 0x800 + (offset >> 4) as u32 }

fn mode() -> Option<Mode> {
    match MODE.load(Ordering::Acquire) {
        1 => Some(Mode::XApic), 2 => Some(Mode::X2Apic), _ => None,
    }
}

#[derive(Clone, Copy)]
enum Lapic { Mmio(Mmio), Msr }
impl Lapic {
    fn read32(self, reg: u64) -> u32 {
        match self {
            Self::Mmio(io) => io.read32(reg),
            // SAFETY: private reads name only implemented, readable LAPIC registers;
            // this backend exists only after verifying x2 enable on this CPU.
            Self::Msr => unsafe { cpu::rdmsr(x2_msr(reg)) as u32 },
        }
    }
    fn write32(self, reg: u64, value: u32) {
        match self {
            Self::Mmio(io) => io.write32(reg, value),
            // SAFETY: private writes name only implemented writable LAPIC registers;
            // the common setup uses zero for EOI/ESR and clears reserved high bits.
            Self::Msr => unsafe { cpu::wrmsr(x2_msr(reg), u64::from(value)) },
        }
    }
}

fn lapic() -> Option<Lapic> {
    match mode()? {
        Mode::X2Apic => Some(Lapic::Msr),
        // SAFETY: validated xAPIC physical base, mapped UC in the kernel HHDM.
        Mode::XApic => Some(Lapic::Mmio(unsafe { Mmio::new(HHDM_BASE + phys_base()) })),
    }
}

/// Read the capabilities of THIS CPU; the boot feature cache is shared.
fn local_caps() -> Option<bool> {
    let c = cpu::cpuid(1, 0);
    ((c.edx & ((1 << 9) | (1 << 5))) == ((1 << 9) | (1 << 5)))
        .then_some(c.ecx & (1 << 21) != 0)
}

fn enter_local(wanted: Mode, has_x2: bool) -> Option<u64> {
    // SAFETY: callers verify CPUID APIC and MSR on the current CPU.
    let mut base = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
    let bits = base & MODE_MASK;
    if bits == APIC_BASE_X2APIC || (wanted == Mode::X2Apic && !has_x2)
        || (wanted == Mode::XApic && bits & APIC_BASE_X2APIC != 0) { return None; }
    let phys = base & PHYS_MASK;
    if wanted == Mode::XApic && (phys == 0 || phys + 4096 > crate::boot_info().hhdm_size
        || HHDM_BASE.checked_add(phys).is_none()) { return None; }
    if bits == 0 {
        // SAFETY: disabled -> xAPIC, without changing the address or BSP bit.
        unsafe { cpu::wrmsr(cpu::MSR_APIC_BASE, base | APIC_BASE_ENABLE); }
        // SAFETY: CPUID capability was verified; do not assume the transition succeeded.
        base = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
        if base & MODE_MASK != APIC_BASE_ENABLE { return None; }
    }
    if wanted == Mode::X2Apic && base & APIC_BASE_X2APIC == 0 {
        // SAFETY: supported, legal xAPIC -> x2APIC transition; preserve all other bits.
        unsafe { cpu::wrmsr(cpu::MSR_APIC_BASE, base | APIC_BASE_X2APIC); }
        // SAFETY: APIC_BASE is readable on this CPU; verify both enable bits.
        base = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
    }
    let expected = if wanted == Mode::X2Apic { MODE_MASK } else { APIC_BASE_ENABLE };
    (base & MODE_MASK == expected).then_some(base)
}

/// NMI context: GS may still name user state or an AP may be between mode
/// transitions. Never report BSP 0 as a fallback. No mutable per-CPU state,
/// locks, allocations, output, writes or interrupt flag changes are used.
pub(crate) fn nmi_hardware_id() -> Option<u32> {
    let selected = mode()?;
    let has_x2 = local_caps()?;
    // SAFETY: local CPUID confirms MSR + APIC; a BASE read never changes the mode.
    let base = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
    let bits = base & MODE_MASK;
    match selected {
        Mode::X2Apic if has_x2 && bits == MODE_MASK => {
            // SAFETY: THIS CPU read back enabled x2APIC. ID MSR 0x802 is readable.
            let id = unsafe { cpu::rdmsr(x2_msr(REG_ID)) } as u32;
            (id != u32::MAX).then_some(id)
        }
        Mode::XApic if bits == APIC_BASE_ENABLE && base & PHYS_MASK == phys_base() => {
            // SAFETY: this is exactly the previously validated mapped xAPIC page.
            // Upper-half/HHDM mappings are present in every running kernel address
            // space, including ring-3 CR3s and the AP high-half trampoline mapping.
            let io = unsafe { Mmio::new(HHDM_BASE + (base & PHYS_MASK)) };
            let id = io.read32(REG_ID) >> 24;
            (id != 0xff).then_some(id)
        }
        _ => None,
    }
}

fn trace_mode(slot: u32, base: u64) -> bool {
    let Some(id) = nmi_hardware_id() else { return false; };
    crate::serial_println!("WP86 MODE slot={} apic_id={} mode={} apic_base={:#x}",
        slot, id, if base & APIC_BASE_X2APIC != 0 { "x2apic" } else { "xapic" }, base);
    true
}

pub fn init() -> bool {
    let Some(has_x2) = local_caps() else { return false; };
    let selected = if has_x2 { Mode::X2Apic } else { Mode::XApic };
    let Some(base) = enter_local(selected, has_x2) else { return false; };
    LAPIC_PHYS.store(base & PHYS_MASK, Ordering::Relaxed);
    MODE.store(selected as u8, Ordering::Release);
    let Some(apic) = lapic() else { return false; };
    apic.write32(REG_TPR, 0);
    apic.write32(REG_SVR, SVR_ENABLE | u32::from(VECTOR_SPURIOUS));
    apic.write32(REG_LVT_TIMER, LVT_MASKED);
    apic.write32(REG_LVT_LINT0, DELIVERY_EXTINT);
    apic.write32(REG_LVT_LINT1, DELIVERY_NMI);
    apic.write32(REG_LVT_ERROR, u32::from(VECTOR_APIC_ERROR));
    apic.write32(REG_ESR, 0);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_EOI, 0);
    trace_mode(0, base)
}

/// Конец обработки прерывания LAPIC.
pub fn eoi() {
    if let Some(apic) = lapic() {
        apic.write32(REG_EOI, 0);
    }
}

/// APIC ID текущего процессора.
pub fn id() -> u32 {
    match lapic() {
        Some(a @ Lapic::Msr) => a.read32(REG_ID),
        Some(a @ Lapic::Mmio(_)) => a.read32(REG_ID) >> 24,
        None => 0,
    }
}

/// Версия LAPIC.
pub fn version() -> u32 {
    lapic().map(|a| a.read32(REG_VERSION) & 0xFF).unwrap_or(0)
}

/// Физический адрес регистров.
pub fn phys_base() -> u64 {
    LAPIC_PHYS.load(Ordering::Relaxed)
}

/// Калибрует таймер LAPIC по PIT и запускает его с частотой `hz`.
/// Возвращает число тиков LAPIC за 10 мс.
pub fn start_timer(hz: u32) -> Option<u32> {
    let apic = lapic()?;
    apic.write32(REG_TIMER_DIVIDE, 0b0011);
    apic.write32(REG_LVT_TIMER, LVT_MASKED);
    pit::start_oneshot(10);
    apic.write32(REG_TIMER_INITIAL, u32::MAX);
    let calibrated = pit::wait_oneshot();
    let elapsed = u32::MAX - apic.read32(REG_TIMER_CURRENT);
    apic.write32(REG_TIMER_INITIAL, 0);
    if !calibrated || elapsed == 0 {
        return None;
    }
    let per_tick = ((u64::from(elapsed) * 100) / u64::from(hz)).max(1) as u32;
    TIMER_COUNT.store(per_tick, Ordering::Relaxed);
    apic.write32(REG_LVT_TIMER, TIMER_PERIODIC | u32::from(VECTOR_TIMER));
    apic.write32(REG_TIMER_INITIAL, per_tick);
    Some(elapsed)
}

/// Обработчик вектора ошибки LAPIC.
pub fn handle_error() {
    if let Some(apic) = lapic() {
        apic.write32(REG_ESR, 0);
        let esr = apic.read32(REG_ESR);
        crate::serial_println!("[apic] error, ESR={:#x}", esr);
    }
}

// ---------------------------------------------------------------------------
// IOAPIC (WP1.2): перенаправление ISA IRQ на BSP LAPIC вместо virtual wire.
// ---------------------------------------------------------------------------

/// Флаг: IRQ 8259A замаскированы (вводы IOAPIC их заменяют). false — virtual wire.
static IOAPIC_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Активен ли IOAPIC как маршрут ISA-прерываний.
pub fn ioapic_active() -> bool { IOAPIC_ACTIVE.load(Ordering::Relaxed) }

/// Биты RTE (redirection table entry) IOAPIC.
const RTE_MASKED: u32 = 1 << 16;
const RTE_LEVEL: u32 = 1 << 15;      // триггер level (иначе edge)
const RTE_ACTIVE_LOW: u32 = 1 << 13; // полярность active-low (иначе high)

/// WP8.4: APIC ID назначения каждого ISA IRQ (u32::MAX — не маршрутизирован).
static IRQ_DEST: [AtomicU32; 16] = [const { AtomicU32::new(u32::MAX) }; 16];

/// WP8.4: на какой CPU (APIC ID) доставляется ISA IRQ.
pub fn irq_dest(irq: u8) -> Option<u32> {
    let d = IRQ_DEST.get(irq as usize)?.load(Ordering::Relaxed);
    if d == u32::MAX { None } else { Some(d) }
}

/// Индекс RTE IOAPIC для ISA IRQ (GSI - база IOAPIC, с учётом ISO-оверрайдов).
fn ioapic_rte_index(irq: u8) -> Option<u32> {
    let info = crate::acpi::info()?;
    if info.ioapic_addr == 0 {
        return None;
    }
    let mut gsi = u32::from(irq);
    for ov in info.overrides.iter().take(info.irq_overrides as usize) {
        if ov.source == irq {
            gsi = u32::from(ov.gsi);
        }
    }
    gsi.checked_sub(info.ioapic_gsi_base)
}

/// Записывает одну запись таблицы перенаправления IOAPIC (низкие/высокие 32 бита).
/// `rte_i` — индекс входа (GSI - ioapic_gsi_base).
///
/// # Safety
/// `addr` — физический адрес IOAPIC из ACPI MADT; окно 0x20 байт отображено в HHDM
/// как некэшируемое (не RAM). RTE записывается двумя обращениями: IOREGSEL/IOREGWIN
/// для low, затем для high — это нужно, чтобы IOAPIC не успел переключить окно на
/// следующий индекс между двумя 32-битными чтениями.
unsafe fn ioapic_write_rte(addr: u64, rte_i: u32, low: u32, high: u32) {
    // SAFETY: см. функцию.
    let io = unsafe { Mmio::new(HHDM_BASE + addr) };
    io.write32(0x00, 0x10 + 2 * rte_i);          // IOREGSEL: low
    io.write32(0x10, low);                        // IOREGWIN
    io.write32(0x00, 0x10 + 2 * rte_i + 1);       // IOREGSEL: high
    io.write32(0x10, high);
}

/// Программирует ISA IRQ `irq` на fixed-delivery в LAPIC `dest` с вектором
/// `IRQ_BASE + irq`. Полярность/триггер берутся из MADT ISO-оверрайдов
/// (иначе active-high/edge). Возвращает GSI, на который маршрутизирован IRQ.
fn ioapic_route_isa(irq: u8, dest: u32, entries: u32) -> Option<u32> {
    let info = crate::acpi::info()?;
    if info.ioapic_addr == 0 {
        return None;
    }
    let base = info.ioapic_gsi_base;
    // GSI по умолчанию для ISA IRQ i — i; оверрайд (ISO) может сменить GSI/полярность.
    let mut gsi = u32::from(irq);
    let mut active_low = false;
    let mut level = false;
    for ov in info.overrides.iter().take(info.irq_overrides as usize) {
        if ov.source == irq {
            gsi = u32::from(ov.gsi);
            active_low = ov.active_low;
            level = ov.level;
        }
    }
    // Индекс входа в таблице перенаправления = GSI - база.
    // ISO имеет приоритет над неявным соответствием IRQ == GSI.
    // В QEMU таймер IRQ0 занимает GSI 2. Запись RTE для IRQ2 поверх
    // него изменила бы и вектор таймера, и его адресата.
    if gsi == u32::from(irq) && info.overrides.iter().take(info.irq_overrides as usize)
        .any(|ov| ov.source != irq && u32::from(ov.gsi) == gsi)
    {
        return None;
    }
    let rte_i = gsi.checked_sub(base)?;
    if rte_i >= entries {
        return None;
    }
    let mut low = u32::from(super::IRQ_BASE) + u32::from(irq); // fixed delivery (поле 8..10 = 0)
    if active_low { low |= RTE_ACTIVE_LOW; }
    if level { low |= RTE_LEVEL; }
    // Линия пока замаскирована: размаскирует устройство через ioapic_unmask
    // (как и PIC-маска, чтобы неинициализированные линии молчали).
    low |= RTE_MASKED;
    // Destination = LAPIC `dest` (physical mode, высокие 32 бита RTE = APIC ID << 24).
    let high = dest << 24;
    // SAFETY: base получен из MADT; окно отображено как MMIO в paging::init.
    unsafe { ioapic_write_rte(info.ioapic_addr, rte_i, low, high) };
    IRQ_DEST[irq as usize].store(dest, Ordering::Relaxed);
    Some(gsi)
}

/// Разрешает ISA IRQ в IOAPIC: снимает бит маски у его RTE.
/// Если IOAPIC не настроен — no-op (режим virtual wire / PIC не трогается).
pub fn ioapic_unmask(irq: u8) {
    if !IOAPIC_ACTIVE.load(Ordering::Relaxed) || irq_dest(irq).is_none() {
        return;
    }
    let Some(info) = crate::acpi::info() else { return };
    let Some(rte_i) = ioapic_rte_index(irq) else { return };
    // SAFETY: см. ioapic_write_rte.
    unsafe {
        let io = Mmio::new(HHDM_BASE + info.ioapic_addr);
        io.write32(0x00, 0x10 + 2 * rte_i);
        let low = io.read32(0x10);
        io.write32(0x00, 0x10 + 2 * rte_i);
        io.write32(0x10, low & !RTE_MASKED);
    }
}

/// WP8.4: меняет адресата RTE, сохраняя вектор/полярность/маску, с
/// проверкой чтением обратно. false — нет IOAPIC/маршрута или dest вне
/// 8-битного поля RTE. 15.5 строка 16: доступен команде `irq set`.
pub fn ioapic_set_dest(irq: u8, dest: u32) -> bool {
    let Some(info) = crate::acpi::info() else { return false };
    let Some(rte_i) = ioapic_rte_index(irq) else { return false };
    if irq_dest(irq).is_none() || dest >= 255 {
        return false;
    }
    // SAFETY: этот вход проверен и настроен при ioapic_init, окно
    // отображено в HHDM. Меняем только старшую половину RTE.
    let io = unsafe { Mmio::new(HHDM_BASE + info.ioapic_addr) };
    io.write32(0x00, 0x10 + 2 * rte_i + 1);
    io.write32(0x10, dest << 24);
    if io.read32(0x10) >> 24 != dest {
        return false;
    }
    IRQ_DEST[irq as usize].store(dest, Ordering::Relaxed);
    true
}

/// WP8.4: распределяет ISA IRQ по CPU (кроме таймера IRQ0, который остаётся
/// на BSP). `ap_ids[0]` — BSP, дальше онлайн AP. Возвращает число линий,
/// переведённых на AP.
pub fn ioapic_distribute(ap_ids: &[u32]) -> u32 {
    if !IOAPIC_ACTIVE.load(Ordering::Relaxed) || ap_ids.len() < 2 {
        return 0;
    }
    let aps = &ap_ids[1..];
    let mut moved = 0;
    for irq in 0..16u8 {
        if irq == super::IRQ_PIT {
            continue;
        }
        let dest = aps[irq as usize % aps.len()];
        if ioapic_set_dest(irq, dest) {
            moved += 1;
        }
    }
    moved
}

/// Инициализирует IOAPIC как маршрут ISA-прерываний (WP1.2):
/// * маршрутизирует IRQ 0-15 на BSP LAPIC (fixed delivery);
/// * остальные входы маскирует.
/// Возвращает число смapшрутизированных IRQ, 0 — IOAPIC недоступен/уже отключён.
pub fn ioapic_init() -> u32 {
    let Some(info) = crate::acpi::info() else { return 0 };
    if info.ioapic_addr == 0 || ioapic_active() || id() >= 255 {
        return 0;
    }
    // SAFETY: MADT-адрес; окно считывается как MMIO.
    let io = unsafe { Mmio::new(HHDM_BASE + info.ioapic_addr) };
    io.write32(0x00, 0x01);
    let entries = ((io.read32(0x10) >> 16) & 0xFF) + 1;
    // Сначала маскируем ВСЕ входы — так неиспользуемые (и лишние за 16 ISA)
    // линии молчат, независимо от состояния RTE после сброса.
    for i in 0..entries {
        let idx = i;
        // SAFETY: окно IOAPIC (MMIO, отображено в HHDM); бит маски RTE.
        unsafe {
            let io2 = Mmio::new(HHDM_BASE + info.ioapic_addr);
            io2.write32(0x00, 0x10 + 2 * idx);
            let low = io2.read32(0x10);
            io2.write32(0x00, 0x10 + 2 * idx);
            io2.write32(0x10, low | RTE_MASKED);
        }
    }
    let mut routed = 0u32;
    let bsp = id();
    for irq in 0..16u8 {
        if ioapic_route_isa(irq, bsp, entries).is_some() {
            routed += 1;
        }
    }
    IOAPIC_ACTIVE.store(routed > 0, Ordering::Relaxed);
    routed
}

/// Маскирует вход LINT0 этого процессора. Нужно при переключении ISA-линий
/// на IOAPIC: иначе virtual wire (8259A -> LINT0 ExtINT) дублировал бы каждый
/// IRQ, и оба CPU подтверждали бы одни и те же прерывания.
pub fn mask_lint0() {
    if let Some(apic) = lapic() {
        apic.write32(REG_LVT_LINT0, LVT_MASKED);
    }
}

const REG_ICR_LOW: u64 = 0x300;
const REG_ICR_HIGH: u64 = 0x310;
const ICR_DELIVERY_FIXED: u32 = 0b000 << 8;
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_DELIVERY_STATUS: u32 = 1 << 12;
const ICR_DELIVERY_INIT: u32 = 0b101 << 8;
const ICR_DELIVERY_STARTUP: u32 = 0b110 << 8;
/// 15.5 строка 17: честное имя режима для диагностики масштаба
/// (`cpuinfo`): предел слотов не равен пределу адресации.
pub fn mode_name() -> &'static str {
    match mode() {
        Some(Mode::XApic) => "xapic",
        Some(Mode::X2Apic) => "x2apic",
        None => "none",
    }
}

/// Destination preflight for topology planning; never encodes a broadcast.
pub(crate) fn accepts_destination(id: u32) -> bool {
    match mode() {
        Some(Mode::XApic) => id < 255,
        Some(Mode::X2Apic) => id != u32::MAX,
        None => false,
    }
}
fn icr_send(apic_id: u32, low: u32) -> bool {
    let Some(apic) = lapic() else { return false; };
    if let Lapic::Msr = apic {
        // The all-ones physical destination is broadcast, not a single CPU.
        if apic_id == u32::MAX { return false; }
        // SAFETY: x2APIC has been enabled; weakly ordered WRMSR to ICR must
        // follow publication of sender data. Fence also acts as a compiler barrier.
        unsafe {
            core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags));
            cpu::wrmsr(MSR_ICR, (u64::from(apic_id) << 32) | u64::from(low));
        }
        // Local issuance is not a remote acknowledgement (waiters check receipts).
        return true;
    }
    if apic_id >= 255 { return false; }
    // A maskable interrupt on this CPU could otherwise interleave the ICR pair.
    // NMI paths do not resume a nested ICR send on this interrupted CPU.
    let irq = cpu::irq_save();
    let idle = || (0..100_000).any(|_| {
        if apic.read32(REG_ICR_LOW) & ICR_DELIVERY_STATUS == 0 { true }
        else { core::hint::spin_loop(); false }
    });
    let accepted = if idle() {
        apic.write32(REG_ICR_HIGH, apic_id << 24);
        apic.write32(REG_ICR_LOW, low);
        idle()
    } else { false };
    cpu::irq_restore(irq);
    accepted
}
/// Аварийный NMI без вектора и EOI. Единственный вызывающий путь — терминальный дамп.
pub(crate) fn send_crash_nmi(id: u32) -> bool { icr_send(id, DELIVERY_NMI | ICR_LEVEL_ASSERT) }
/// INIT-IPI (delivery INIT, level assert).
pub fn send_init(apic_id: u32) -> bool { icr_send(apic_id, ICR_DELIVERY_INIT | ICR_LEVEL_ASSERT) }
/// SIPI: вектор = phys>>12 (страница трамплина).
pub fn send_sipi(apic_id: u32, phys: u64) -> bool {
    phys < 0x10_0000 && phys & 0xfff == 0
        && icr_send(apic_id, ICR_DELIVERY_STARTUP | (phys >> 12) as u32)
}
/// Fixed physical IPI: reject reserved vectors; true is local acceptance only.
pub fn send_ipi(apic_id: u32, vector: u8) -> bool {
    vector >= 0x10 && icr_send(apic_id, u32::from(vector) | ICR_DELIVERY_FIXED | ICR_LEVEL_ASSERT)
}

/// WP1.1f-d: периодический таймер ЭТОГО процессора с вектором VECTOR_TIMER_AP.
/// Тиков на период берём из калибровки BSP (`TIMER_COUNT`). Не трогает системный
/// TICKS — он инкрементируется только в `time::on_tick` (BSP, VECTOR_TIMER).
pub fn start_timer_ap() -> bool {
    let Some(apic) = lapic() else { return false };
    let per = TIMER_COUNT.load(Ordering::Relaxed);
    if per == 0 {
        return false;
    }
    apic.write32(REG_TIMER_DIVIDE, 0b0011);
    apic.write32(REG_LVT_TIMER, TIMER_PERIODIC | u32::from(super::VECTOR_TIMER_AP));
    apic.write32(REG_TIMER_INITIAL, per);
    true
}

/// 15.5 строка 17 (WP8.7, штатный профиль): остановить периодический
/// таймер ЭТОГО AP на время простоя. AP-тик нужен только для кванта
/// работающей задачи (`scheduler::on_ap_tick` у idle лишь считал
/// статистику), спящих по времени будит BSP. Маски одного LVT мало:
/// счётчик продолжил бы идти и дал отложенный IRQ при размаскировании,
/// поэтому initial=0 останавливает сам счётчик. Повторный запуск —
/// `start_timer_ap` (полный период с момента пробуждения; счётчик
/// кванта в планировщике не сбрасывается). Только AP и только
/// не-exact сборка: в wp87-exact таймером владеет precise.
#[cfg(not(feature = "wp87-exact"))]
pub fn stop_timer_ap() {
    if let Some(apic) = lapic() {
        apic.write32(REG_LVT_TIMER, LVT_MASKED);
        apic.write32(REG_TIMER_INITIAL, 0);
    }
}

/// WP1.1f-a: включает LAPIC ЭТОГО процессора. Вызывается на AP.
///
/// Отличия от [`init`]:
/// * LINT0/LINT1 ЗАМАСКИРОВАНЫ: ExtINT на AP привёл бы к тому, что оба CPU
///   подтверждают одни и те же IRQ 8259A — гонка за EOI и потерянные IRQ.
///   Virtual wire остаётся только на BSP.
/// * Таймер AP не запускается: системный тик до 1.1f-c живёт на BSP.
/// * LVT_ERROR маскируется до готовности обработчика.
///
/// Обращение по общему адресу окна (0xfee00000) попадает в LAPIC ТОГО CPU,
/// который его читает, поэтому глобальная база корректна.
pub fn enable_ap(slot: u32) -> bool {
    let Some(selected) = mode() else { return false; };
    let Some(has_x2) = local_caps() else { return false; };
    let Some(base) = enter_local(selected, has_x2) else { return false; };
    if selected == Mode::XApic && base & PHYS_MASK != phys_base() { return false; }
    let Some(apic) = lapic() else { return false; };
    apic.write32(REG_TPR, 0);
    apic.write32(REG_LVT_TIMER, LVT_MASKED);
    apic.write32(REG_LVT_LINT0, LVT_MASKED);
    apic.write32(REG_LVT_LINT1, LVT_MASKED);
    apic.write32(REG_LVT_ERROR, LVT_MASKED);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_SVR, SVR_ENABLE | u32::from(VECTOR_SPURIOUS));
    apic.write32(REG_EOI, 0);
    trace_mode(slot, base)
}

#[cfg(feature="wp87-exact")]
pub(crate) mod oneshot;
