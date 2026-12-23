//! Локальный APIC (xAPIC, MMIO) и IOAPIC.
//!
//! LAPIC включается через MSR IA32_APIC_BASE (бит 11) и регистр SVR.
//! LINT0 настраивается в ExtINT (через него приходят прерывания 8259A),
//! LINT1 — в NMI. Системный таймер — периодический таймер LAPIC,
//! откалиброванный по каналу 2 PIT.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::boot::HHDM_BASE;

use super::{VECTOR_APIC_ERROR, VECTOR_SPURIOUS, VECTOR_TIMER, pit};
use crate::arch::cpu::{self, Feature};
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

/// Виртуальный адрес регистров LAPIC (0 — LAPIC не используется).
static LAPIC_BASE: AtomicU64 = AtomicU64::new(0);
/// Тиков таймера LAPIC (делитель 16) на один системный тик.
static TIMER_COUNT: AtomicU32 = AtomicU32::new(0);

fn lapic() -> Option<Mmio> {
    let base = LAPIC_BASE.load(Ordering::Relaxed);
    // SAFETY: base — HHDM-адрес страницы регистров LAPIC (некэшируемая, см. paging::init),
    // все смещения регистров < 4 КиБ.
    if base == 0 { None } else { Some(unsafe { Mmio::new(base) }) }
}

/// Включает LAPIC. false — нет APIC или он в режиме x2APIC (тогда работаем на PIC).
pub fn init() -> bool {
    if !cpu::has(Feature::Apic) {
        return false;
    }
    // SAFETY: MSR IA32_APIC_BASE существует при наличии APIC (CPUID.1:EDX[9]).
    let msr = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
    if msr & APIC_BASE_X2APIC != 0 {
        return false;
    }
    let phys = msr & 0x000F_FFFF_FFFF_F000;
    // SAFETY: установка бита глобального включения в том же MSR, адрес не меняется.
    unsafe { cpu::wrmsr(cpu::MSR_APIC_BASE, msr | APIC_BASE_ENABLE) };
    LAPIC_BASE.store(HHDM_BASE + phys, Ordering::Relaxed);
    let Some(apic) = lapic() else { return false };

    apic.write32(REG_TPR, 0);
    apic.write32(REG_SVR, SVR_ENABLE | u32::from(VECTOR_SPURIOUS));
    apic.write32(REG_LVT_TIMER, LVT_MASKED);
    apic.write32(REG_LVT_LINT0, DELIVERY_EXTINT);
    apic.write32(REG_LVT_LINT1, DELIVERY_NMI);
    apic.write32(REG_LVT_ERROR, u32::from(VECTOR_APIC_ERROR));
    apic.write32(REG_ESR, 0);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_EOI, 0);
    true
}

/// Конец обработки прерывания LAPIC.
pub fn eoi() {
    if let Some(apic) = lapic() {
        apic.write32(REG_EOI, 0);
    }
}

/// APIC ID текущего процессора.
pub fn id() -> u32 {
    lapic().map(|a| a.read32(REG_ID) >> 24).unwrap_or(0)
}

/// Версия LAPIC.
pub fn version() -> u32 {
    lapic().map(|a| a.read32(REG_VERSION) & 0xFF).unwrap_or(0)
}

/// Физический адрес регистров.
pub fn phys_base() -> u64 {
    LAPIC_BASE.load(Ordering::Relaxed).saturating_sub(HHDM_BASE)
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

/// WP8.4: меняет адресата RTE, сохраняя вектор/полярность/маску. false — нет IOAPIC.
fn ioapic_set_dest(irq: u8, dest: u32) -> bool {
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
    if info.ioapic_addr == 0 || ioapic_active() {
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
fn icr_send(apic_id: u32, low: u32) -> bool {
    let Some(apic) = lapic() else { return false };
    // Не перезаписываем ICR, если предыдущая команда ещё не принята.
    let idle = || (0..100_000).any(|_| {
        if apic.read32(REG_ICR_LOW) & ICR_DELIVERY_STATUS == 0 { true }
        else { core::hint::spin_loop(); false }
    });
    if !idle() { return false; }
    apic.write32(REG_ICR_HIGH, apic_id << 24);
    apic.write32(REG_ICR_LOW, low);
    idle()
}
/// Аварийный NMI без вектора и EOI. Единственный вызывающий путь — терминальный дамп.
pub(crate) fn send_crash_nmi(id: u32) -> bool { icr_send(id, DELIVERY_NMI | ICR_LEVEL_ASSERT) }
/// INIT-IPI (delivery INIT, level assert).
pub fn send_init(apic_id: u32) -> bool { icr_send(apic_id, ICR_DELIVERY_INIT | ICR_LEVEL_ASSERT) }
/// SIPI: вектор = phys>>12 (страница трамплина).
pub fn send_sipi(apic_id: u32, phys: u64) -> bool {
    icr_send(apic_id, ICR_DELIVERY_STARTUP | ((phys >> 12) & 0xFF) as u32)
}
/// Отправка IPI через ICR (xAPIC): destination = APIC ID, delivery = Fixed.
/// true — ICR принял команду (delivery status сброшен).
pub fn send_ipi(apic_id: u32, vector: u8) -> bool {
    let Some(apic) = lapic() else { return false };
    for _ in 0..100_000 {
        if apic.read32(REG_ICR_LOW) & ICR_DELIVERY_STATUS == 0 { break; }
        core::hint::spin_loop();
    }
    apic.write32(REG_ICR_HIGH, apic_id << 24);
    apic.write32(REG_ICR_LOW, u32::from(vector) | ICR_DELIVERY_FIXED | ICR_LEVEL_ASSERT);
    for _ in 0..100_000 {
        if apic.read32(REG_ICR_LOW) & ICR_DELIVERY_STATUS == 0 { return true; }
        core::hint::spin_loop();
    }
    false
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
pub fn enable_ap() -> bool {
    if !cpu::has(Feature::Apic) {
        return false;
    }
    if LAPIC_BASE.load(Ordering::Relaxed) == 0 {
        return false;
    }
    // SAFETY: MSR IA32_APIC_BASE существует (CPUID.1:EDX[9] проверен);
    // бит 11 включает локальный APIC именно этого CPU.
    let msr = unsafe { cpu::rdmsr(cpu::MSR_APIC_BASE) };
    if msr & APIC_BASE_X2APIC != 0 {
        return false;
    }
    // SAFETY: адрес окна не меняется, ставится только бит глобального включения.
    unsafe { cpu::wrmsr(cpu::MSR_APIC_BASE, msr | APIC_BASE_ENABLE) };
    let Some(apic) = lapic() else { return false };
    apic.write32(REG_TPR, 0);
    apic.write32(REG_LVT_TIMER, LVT_MASKED);
    apic.write32(REG_LVT_LINT0, LVT_MASKED);
    apic.write32(REG_LVT_LINT1, LVT_MASKED);
    apic.write32(REG_LVT_ERROR, LVT_MASKED);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_ESR, 0);
    apic.write32(REG_SVR, SVR_ENABLE | u32::from(VECTOR_SPURIOUS));
    apic.write32(REG_EOI, 0);
    true
}
