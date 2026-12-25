//! Прерывания: контроллеры, распределение векторов, диспетчеризация IRQ.
//!
//! Векторы: 0x00-0x1F исключения, 0x20-0x2F IRQ 8259A, 0x30 таймер LAPIC,
//! 0x31 ошибка LAPIC, 0x80 системный вызов, 0xFF ложное прерывание LAPIC.

pub mod apic;
pub mod msi;
pub mod pic;
pub mod pit;

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::arch::cpu;
use crate::arch::idt::TrapFrame;

/// Первый вектор IRQ.
pub const IRQ_BASE: u8 = pic::OFFSET;
/// Таймер LAPIC.
pub const VECTOR_TIMER: u8 = 0x30;
/// Ошибка LAPIC.
pub const VECTOR_APIC_ERROR: u8 = 0x31;
/// Ложное прерывание LAPIC.
pub const VECTOR_SPURIOUS: u8 = 0xFF;
/// Тестовый IPI (WP1.1b).
pub const VECTOR_IPI: u8 = 0x40;
/// TLB shootdown (WP1.1f-b).
pub const VECTOR_TLB: u8 = 0x41;
/// Probe самотеста TLB; читает только фиксированный адрес.
pub const VECTOR_TLB_PROBE: u8 = 0x42;
/// WP1.1f-c: запрос перепланирования другому CPU.
pub const VECTOR_RESCHED: u8 = 0x43;
/// WP1.1f-d: периодический таймер прикладного CPU (не трогает системный TICKS).
pub const VECTOR_TIMER_AP: u8 = 0x44;
#[cfg(feature="wp87-exact")]
pub const VECTOR_DEADLINE_TRIAL: u8 = 0x4a;
/// WP3.2: stop_machine — CPU останавливается в обработчике до разрешения.
pub const VECTOR_STOP: u8 = 0x45;
/// WP8.1: MSI контроллера AHCI.
pub const VECTOR_AHCI: u8 = 0x46;
/// WP7.4: MSI сетевого контроллера E1000.
pub const VECTOR_E1000: u8 = 0x47;
/// WP13.2.5: MSI контроллера xHCI (interrupter 0).
pub const VECTOR_XHCI: u8 = 0x48;
/// 15.5 row12: MSI контроллера NVMe (IO CQ 1, IV 0).
pub const VECTOR_NVME: u8 = 0x49;
/// 15.5 row12: MSI-X virtio-blk (legacy queue 0, запись таблицы 0).
pub const VECTOR_VIRTIO_BLK: u8 = 0x4b;
/// Последний внешний вектор (размер per-CPU счётчиков).
pub const VECTOR_LAST: u8 = VECTOR_VIRTIO_BLK;
/// Delivery receipts belong to logical slots, never to the low bits of an APIC ID.
const RESCHED_SLOTS: usize = crate::arch::percpu::CPU_SLOTS;
static RESCHED_SEEN: [AtomicU64; RESCHED_SLOTS] = [const { AtomicU64::new(0) }; RESCHED_SLOTS];
pub fn resched_seen(slot: u32) -> u64 {
    RESCHED_SEEN.get(slot as usize).map_or(0, |v| v.load(Ordering::Acquire))
}

fn on_resched_ipi() {
    let pc = crate::arch::percpu::current();
    pc.need_resched.store(true, Ordering::Relaxed);
    if let Some(count) = RESCHED_SEEN.get(pc.cpu_id as usize) {
        count.fetch_add(1, Ordering::Release);
    }
    apic::eoi();
}
static IPI_RECEIVED: AtomicU64 = AtomicU64::new(0);
/// Сколько IPI вектора VECTOR_IPI принято.
pub fn ipi_count() -> u64 { IPI_RECEIVED.load(Ordering::Relaxed) }

pub const IRQ_PIT: u8 = 0;
pub const IRQ_KEYBOARD: u8 = 1;
/// Мышь PS/2 (второй порт i8042).
pub const IRQ_MOUSE: u8 = 12;
pub const IRQ_COM1: u8 = 4;

/// Источник системного таймера.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimerSource {
    None = 0,
    LocalApic = 1,
    Pit = 2,
}

static TIMER_SOURCE: AtomicU8 = AtomicU8::new(TimerSource::None as u8);

/// Текущий источник таймера.
pub fn timer_source() -> TimerSource {
    match TIMER_SOURCE.load(Ordering::Relaxed) {
        1 => TimerSource::LocalApic,
        2 => TimerSource::Pit,
        _ => TimerSource::None,
    }
}

/// Настраивает PIC, LAPIC, IOAPIC (если есть) и системный таймер `hz`.
pub fn init(hz: u32) {
    pic::init();
    crate::log_ok!("PIC 8259A remapped to vectors {:#x}..{:#x}, all lines masked", IRQ_BASE, IRQ_BASE + 15);

    // Сначала LAPIC: нужен apic::id() как destination для RTE IOAPIC.
    let lapic_ok = apic::init();
    if lapic_ok {
        crate::log_ok!(
            "Local APIC id {} ver {:#x} at {:#x}: enabled via IA32_APIC_BASE, LINT0=ExtINT, LINT1=NMI",
            apic::id(),
            apic::version(),
            apic::phys_base()
        );
    }

    // WP1.2: если есть IOAPIC и работает LAPIC — маршрутизируем ISA IRQ 0-15
    // на BSP LAPIC (вместо virtual wire 8259A -> LINT0), затем отключаем
    // virtual wire и маскируем 8259A целиком.
    if lapic_ok {
        let routed = apic::ioapic_init();
        if routed > 0 {
            apic::mask_lint0();   // убираем virtual wire: 8259A больше не на LINT0
            pic::mask_all();      // 8259A молчит — линии теперь ведут через IOAPIC
            crate::log_ok!(
                "IOAPIC: {} ISA IRQs routed to BSP LAPIC, 8259A masked (no virtual wire)",
                routed
            );
        } else {
            crate::log_warn!("IOAPIC unavailable/absent, ISA IRQs go through 8259A + LINT0 (virtual wire)");
        }
    }

    if lapic_ok {
        match apic::start_timer(hz) {
            Some(per_10ms) => {
                TIMER_SOURCE.store(TimerSource::LocalApic as u8, Ordering::Relaxed);
                crate::log_ok!(
                    "LAPIC timer: {} Hz periodic, vector {:#x} (calibrated: {} ticks/10ms via PIT ch2)",
                    hz,
                    VECTOR_TIMER,
                    per_10ms
                );
                return;
            }
            None => crate::log_warn!("LAPIC timer calibration failed, falling back to PIT"),
        }
    } else {
        crate::log_warn!("Local APIC unavailable, using 8259A + PIT");
    }
    pit::start_periodic(hz);
    pic::unmask(IRQ_PIT);
    TIMER_SOURCE.store(TimerSource::Pit as u8, Ordering::Relaxed);
    crate::log_ok!("PIT channel 0: {} Hz on IRQ0", hz);
}

/// Обработка векторов >= 32.
pub fn dispatch(frame: &mut TrapFrame) {
    // WP13.4: запись в собственную monitor line — взведённый MONITOR
    // idle-пути запоминает событие, и MWAIT после этого прерывания
    // не уснёт мимо уже поставленной работы (гонка check->mwait).
    if cpu::has(cpu::Feature::Monitor) && crate::arch::percpu::ready() {
        cpu::poke_idle(crate::arch::percpu::current().cpu_id);
    }
    let vector = frame.vector as u8;
    #[cfg(feature="wp87-witness")]
    crate::time::audit::note_irq(crate::arch::percpu::current().cpu_id,vector,frame.rip);
    match vector {
        v if (IRQ_BASE..IRQ_BASE + 16).contains(&v) => handle_irq(v - IRQ_BASE),
        #[cfg(feature="wp87-exact")]
        VECTOR_DEADLINE_TRIAL => {
            apic::eoi();
            crate::time::precise::vector(vector);
        }
        VECTOR_TIMER => {
            #[cfg(feature="wp87-exact")]
            crate::time::precise::periodic_irq();
            apic::eoi();
            crate::time::on_tick();
        }
        VECTOR_TIMER_AP => {
            apic::eoi();
            let pc = crate::arch::percpu::current();
            pc.timer_ap_received.fetch_add(1, Ordering::Release);
            #[cfg(feature="wp87-exact")]
            if crate::time::precise::vector(vector){return;}
            if crate::smp::is_ap_irq_ready(pc.cpu_id) { crate::scheduler::on_ap_tick(); }
        }
        VECTOR_APIC_ERROR => {
            apic::handle_error();
            apic::eoi();
        }
        VECTOR_SPURIOUS => {}
        VECTOR_IPI => {
            // WP1.1f-a: обработчик НЕ берёт ни одного замка — инвариант,
            // защищающий от deadlock против замка, удерживаемого целью IPI.
            apic::eoi();
            IPI_RECEIVED.fetch_add(1, Ordering::Relaxed);
            crate::arch::percpu::current().ipi_received.fetch_add(1, Ordering::Release);
            }
            // WP1.1f-b: обработчики без замков и без печати.
            VECTOR_TLB => crate::tlb::on_ipi(),
            VECTOR_TLB_PROBE => crate::tlb::on_probe_ipi(),
            // WP3.2: без замков и без печати; EOI внутри.
            VECTOR_STOP => crate::smp::on_stop_ipi(frame),
            // WP8.1: MSI AHCI — без замков и печати.
            VECTOR_AHCI => {
                count_irq(VECTOR_AHCI);
                crate::ahci::on_irq();
                apic::eoi();
            }
            // WP7.4: MSI E1000 — без замков и печати.
            VECTOR_E1000 => {
                count_irq(VECTOR_E1000);
                crate::net::on_irq();
                apic::eoi();
            }
            // WP13.2.5: MSI xHCI — без замков и печати, будит usbkbd.
            VECTOR_XHCI => {
                count_irq(VECTOR_XHCI);
                crate::xhci::on_irq();
                apic::eoi();
            }
            // 15.5 row12: MSI NVMe / MSI-X virtio-blk — без замков и печати.
            VECTOR_NVME => {
                count_irq(VECTOR_NVME);
                crate::nvme::on_irq();
                apic::eoi();
            }
            VECTOR_VIRTIO_BLK => {
                count_irq(VECTOR_VIRTIO_BLK);
                crate::virtio::on_irq();
                apic::eoi();
            }
            VECTOR_RESCHED => on_resched_ipi(),
        v if v == abi::sys::SYSCALL_VECTOR => crate::syscall::dispatch(frame),
        other => {
            crate::serial_println!("[irq] unexpected vector {:#x} at RIP={:#x}", other, frame.rip);
            apic::eoi();
        }
    }
}

/// Считаем на принявшем CPU, независимо от запрошенного адресата.
fn count_irq(vector: u8) {
    let pc = crate::arch::percpu::current();
    pc.irq_vectors[(vector - IRQ_BASE) as usize].fetch_add(1, Ordering::Relaxed);
    pc.irqs.fetch_add(1, Ordering::Relaxed);
    pc.last_irq.store(u32::from(vector), Ordering::Relaxed);
}

fn handle_irq(irq: u8) {
    #[cfg(feature="wp87-exact")]
    if irq==IRQ_PIT { crate::time::precise::pit_irq(); }
    count_irq(IRQ_BASE + irq);
    // WP1.2: при активном IOAPIC прерывание пришло как fixed-delivery в LAPIC,
    // и EOI идёт в LAPIC. В режиме virtual wire (нет IOAPIC) — 8259A + проверка
    // ложного IRQ7/15.
    if apic::ioapic_active() {
        match irq {
            IRQ_PIT => crate::time::on_tick(),
            IRQ_KEYBOARD => crate::keyboard::on_irq(),
            IRQ_MOUSE => crate::mouse::on_irq(),
            IRQ_COM1 => crate::serial::on_irq(),
            // WP13.3.3: SCI — кнопка питания и GPE (флаги, без замков).
            _ if crate::acpi::sci_irq() == Some(irq) => crate::acpi::on_sci_irq(),
            // WP7.4: PCI INTx E1000 приходит на назначенную линию IOAPIC.
            _ if crate::net::backend_irq_line() == Some(irq) => crate::net::on_irq(),
            _ => {}
        }
        apic::eoi();
        return;
    }
    if pic::is_spurious(irq) {
        return;
    }
    match irq {
        IRQ_PIT => crate::time::on_tick(),
        IRQ_KEYBOARD => crate::keyboard::on_irq(),
IRQ_MOUSE => crate::mouse::on_irq(),
        IRQ_COM1 => crate::serial::on_irq(),
        _ if crate::acpi::sci_irq() == Some(irq) => crate::acpi::on_sci_irq(),
        _ if crate::net::backend_irq_line() == Some(irq) => crate::net::on_irq(),
        _ => {}
    }
    pic::eoi(irq);
}

/// Разрешает ISA IRQ (выбор пути зависит от режима: IOAPIC или virtual wire).
/// Используется устройствами (клавиатура, мышь, COM1) вместо прямого `pic::unmask`.
pub fn unmask_irq(irq: u8) {
    if apic::ioapic_active() {
        apic::ioapic_unmask(irq);
    } else {
        pic::unmask(irq);
    }
}

/// Хвост любого прерывания: вытеснение, доставка kill и запрет прерываний
/// перед ассемблерным путём выхода (swapgs + iretq должны идти с IF=0).
pub fn on_trap_exit(frame: &mut TrapFrame) {
    crate::scheduler::on_trap_exit(frame);
    cpu::disable_interrupts();
}

/// Самотест IPI: BSP шлёт fixed-IPI сам себе через ICR и ждёт счётчик.
/// Вызывать с разрешёнными прерываниями (после enable_interrupts).
pub fn self_test_ipi() -> bool {
    if timer_source() != TimerSource::LocalApic { return false; }
    let before = ipi_count();
    if !apic::send_ipi(apic::id(), VECTOR_IPI) { return false; }
    let deadline = crate::time::ticks() + 10;
    while crate::time::ticks() < deadline {
        if ipi_count() > before { return true; }
        core::hint::spin_loop();
    }
    false
}

// =============================================================================
// 15.5 строка 16: маршруты IRQ видны, проверяемы и переназначаемы.
// Один снимок для shell-команды `irq` и `/proc/interrupts`: назначение
// (APIC ID), логический CPU назначения и счётчик доставок именно этого
// вектора именно на этом CPU — не суммарный счётчик чужих прерываний.
// =============================================================================

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// Один маршрут внешнего прерывания.
pub struct RouteInfo {
    /// `irq` (IOAPIC), `msi` или `msi-x`.
    pub kind: &'static str,
    /// Имя: номер ISA IRQ или устройство (`ahci`/`e1000`/`xhci`).
    pub name: String,
    pub vector: u8,
    /// APIC ID назначения.
    pub dest: u32,
    /// Логический слот CPU назначения, если он онлайн.
    pub cpu: Option<u32>,
    /// Доставок этого вектора на CPU назначения.
    pub handled: u64,
}

/// Онлайн CPU: (логический слот, APIC ID), BSP первым.
pub fn online_cpus() -> Vec<(u32, u32)> {
    let mut cpus = Vec::new();
    crate::arch::percpu::for_each_cpu(|pc| cpus.push((pc.cpu_id, pc.apic_id())));
    cpus
}

fn receipt(dest: u32, vector: u8) -> (Option<u32>, u64) {
    let mut out = (None, 0);
    crate::arch::percpu::for_each_cpu(|pc| {
        if pc.apic_id() == dest {
            out = (
                Some(pc.cpu_id),
                pc.irq_vectors[(vector - IRQ_BASE) as usize].load(Ordering::Relaxed),
            );
        }
    });
    out
}

/// Все маршруты: ISA IRQ через IOAPIC и включённые MSI/MSI-X устройства.
pub fn routes() -> Vec<RouteInfo> {
    let mut out = Vec::new();
    if apic::ioapic_active() {
        for irq in 0..16u8 {
            if let Some(dest) = apic::irq_dest(irq) {
                let vector = IRQ_BASE + irq;
                let (cpu, handled) = receipt(dest, vector);
                out.push(RouteInfo {
                    kind: "irq",
                    name: format!("{irq}"),
                    vector,
                    dest,
                    cpu,
                    handled,
                });
            }
        }
    }
    for route in msi::ROUTES {
        if let Some(dest) = route.destination() {
            let (cpu, handled) = receipt(dest, route.vector);
            out.push(RouteInfo {
                kind: route.kind(),
                name: String::from(route.name),
                vector: route.vector,
                dest,
                cpu,
                handled,
            });
        }
    }
    out
}

/// Человекочитаемый снимок для shell `irq` (формат строк сохранён).
pub fn routes_text() -> String {
    let mut s = String::new();
    if apic::ioapic_active() {
        let _ = writeln!(s, "irq: IOAPIC routing (irq -> apic id):");
    } else {
        let _ = writeln!(s, "irq: IOAPIC inactive (8259A virtual wire)");
    }
    for r in routes() {
        match r.cpu {
            Some(cpu) if r.kind == "irq" => {
                let _ = writeln!(
                    s,
                    "  irq {:>2} -> apic {} vector {:#x} cpu {} handled {}",
                    r.name, r.dest, r.vector, cpu, r.handled
                );
            }
            Some(cpu) => {
                let _ = writeln!(
                    s,
                    "  {} {} -> apic {} vector {:#x} cpu {} handled {}",
                    r.kind, r.name, r.dest, r.vector, cpu, r.handled
                );
            }
            None => {
                let _ = writeln!(
                    s,
                    "  {} {} -> apic {} vector {:#x} has no online receipt",
                    r.kind, r.name, r.dest, r.vector
                );
            }
        }
    }
    let _ = writeln!(s, "irq: external NMIs {}", crate::smp::EXTERNAL_NMIS.load(Ordering::Relaxed));
    let _ = writeln!(s, "irq: per-CPU external IRQs:");
    crate::arch::percpu::for_each_cpu(|pc| {
        let _ = writeln!(
            s,
            "  cpu {}: {} irqs (last vector {:#x})",
            pc.cpu_id,
            pc.irqs.load(Ordering::Relaxed),
            pc.last_irq.load(Ordering::Relaxed)
        );
    });
    s
}

/// Машинночитаемый снимок `/proc/interrupts`:
/// `kind name vector dest_apic cpu handled` и итоги по CPU.
pub fn proc_interrupts() -> String {
    let mut s = String::from("# kind name vector dest_apic cpu handled\n");
    for r in routes() {
        let cpu = r.cpu.map_or(-1i64, i64::from);
        let _ = writeln!(
            s,
            "{} {} {:#x} {} {} {}",
            r.kind, r.name, r.vector, r.dest, cpu, r.handled
        );
    }
    crate::arch::percpu::for_each_cpu(|pc| {
        let _ = writeln!(
            s,
            "cpu {} irqs {} last_vector {:#x}",
            pc.cpu_id,
            pc.irqs.load(Ordering::Relaxed),
            pc.last_irq.load(Ordering::Relaxed)
        );
    });
    s
}

/// Переназначает маршрут `name` (`ahci`/`e1000`/`xhci` или `irq<N>`) на
/// логический CPU `slot` с проверкой чтением обратно в железе.
/// IRQ0 (таймер) не двигаем: он закреплён за BSP распределением WP8.4.
pub fn retarget(name: &str, slot: u32) -> Result<String, &'static str> {
    let dest = online_cpus()
        .iter()
        .find(|(s, _)| *s == slot)
        .map(|(_, apic)| *apic)
        .ok_or("cpu slot is not online")?;
    if dest >= 255 {
        return Err("destination APIC id does not fit MSI/IOAPIC field");
    }
    if let Some(num) = name.strip_prefix("irq") {
        let irq: u8 = num.parse().map_err(|_| "usage: irq set <ahci|e1000|xhci|irqN> <cpu>")?;
        if irq == IRQ_PIT {
            return Err("irq0 timer stays on BSP");
        }
        if !apic::ioapic_active() || apic::irq_dest(irq).is_none() {
            return Err("irq is not routed through IOAPIC");
        }
        if !apic::ioapic_set_dest(irq, dest) {
            return Err("IOAPIC did not accept new destination");
        }
        return Ok(format!(
            "irq: irq {} -> apic {} vector {:#x} cpu {}",
            irq,
            dest,
            IRQ_BASE + irq,
            slot
        ));
    }
    let route = msi::ROUTES
        .iter()
        .find(|r| r.name == name)
        .ok_or("usage: irq set <ahci|e1000|xhci|irqN> <cpu>")?;
    if !route.is_enabled() {
        return Err("route is not enabled (device absent or no MSI)");
    }
    if !route.retarget(dest) {
        return Err("device did not accept new destination");
    }
    Ok(format!(
        "irq: {} {} -> apic {} vector {:#x} cpu {}",
        route.kind(),
        route.name,
        dest,
        route.vector,
        slot
    ))
}

/// Балансировка маршрутов по онлайн CPU (та же политика, что при
/// подъёме AP: ISA IRQ round-robin по AP кроме таймера, MSI/MSI-X
/// устройства по AP по порядку). Возвращает число ISA-линий на AP.
pub fn balance() -> Result<String, &'static str> {
    let cpus = online_cpus();
    if cpus.len() < 2 {
        return Err("need at least 2 online CPUs to balance IRQ routes");
    }
    let ids: Vec<u32> = cpus.iter().map(|(_, apic)| *apic).collect();
    let moved = apic::ioapic_distribute(&ids);
    msi::distribute(&ids[1..]);
    Ok(format!(
        "irq: balanced across {} CPUs ({} ISA IRQs on APs, MSI/MSI-X redistributed)",
        cpus.len(),
        moved
    ))
}
