//! Разбор таблиц ACPI и управление питанием.
//!
//! RSDP (получен от UEFI) -> XSDT/RSDT -> MADT (LAPIC, IOAPIC, число CPU,
//! переопределения IRQ), FADT (SCI, PM1 EVT/CNT, регистр сброса, CMOS
//! century) и DSDT/SSDT: AML разбирается в namespace (`aml`, WP13.3.1),
//! `_S5_` берётся из namespace, а не поиском байтов. Таблицы читаются
//! через HHDM; каждая проверяется по контрольной сумме.

use abi::boot::HHDM_BASE;

use alloc::vec::Vec;

use crate::arch::cpu;
#[cfg(feature="wp87-exact")]
pub(crate) mod wp87_pm_descriptor;
#[cfg(feature="wp87-exact")]
pub(crate) mod hpet;
use crate::arch::port::Port;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::sync::{Once, SpinLock};

pub mod aml;

const SDT_HEADER_LEN: usize = 36;
/// Лимит записей переопределения IRQ (ISO) из MADT.
pub const MAX_IRQ_OVERRIDES: usize = 16;

/// Переопределение линии (MADT entry type 2): какую GSI обслуживает ISA-IRQ
/// и с какой полярностью/триггером (иначе по умолчанию active-high/edge).
#[derive(Clone, Copy, Debug, Default)]
pub struct IrqOverride {
    pub source: u8,
    pub gsi: u8,
    pub active_low: bool,
    pub level: bool,
}

/// Сведения из таблиц ACPI.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcpiInfo {
    pub revision: u8,
    pub oem: [u8; 6],
    pub table_count: usize,
    pub lapic_addr: u64,
    pub cpus: abi::ap_admission::FirmwareCpus,
    pub ioapic_addr: u64,
    pub ioapic_gsi_base: u32,
    pub irq_overrides: u32,
    pub overrides: [IrqOverride; MAX_IRQ_OVERRIDES],
    pub pm1a_cnt: u16,
    pub pm1b_cnt: u16,
    /// WP13.3: SCI и фиксированные события из FADT.
    pub sci_irq: u16,
    pub smi_cmd: u32,
    pub acpi_enable: u8,
    pub pm1a_evt: u16,
    pub pm1b_evt: u16,
    pub pm1_evt_len: u8,
    pub gpe0_blk: u16,
    pub gpe0_len: u8,
    pub fadt_flags: u32,
    pub dsdt_found: bool,
    pub ssdt_count: usize,
    pub aml_objects: usize,
    pub aml_methods: usize,
    pub aml_errors: usize,
    pub pts_found: bool,
    dsdt_addr: u64,
    pub slp_typa: u16,
    pub slp_typb: u16,
    pub s5_found: bool,
    pub reset_port: u16,
    pub reset_value: u8,
    pub century_reg: u8,
    #[cfg(feature="wp87-exact")]
    pub(crate) pm: wp87_pm_descriptor::Catalog,
    #[cfg(feature="wp87-exact")]
    pub(crate) hpet: Option<Result<hpet::Descriptor,hpet::Reject>>,
}

static ACPI: Once<AcpiInfo> = Once::new();

/// AML namespace (WP13.3): SpinLock, потому что интерпретатор меняет
/// значения объектов; обработчики IRQ замок не берут (кнопка питания
/// только ставит флаг, WP13.3.3). Аудит замков — sync.rs.
static AML_NS: SpinLock<aml::Namespace> = SpinLock::new("acpi-aml", aml::Namespace {
    objects: Vec::new(),
    tables: Vec::new(),
    parse_errors: 0,
    first_error: None,
});

/// Доступ к namespace для диагностики shell (`acpi`).
pub fn namespace() -> crate::sync::SpinLockGuard<'static, aml::Namespace> {
    AML_NS.lock()
}

/// Результат init.
pub fn info() -> Option<&'static AcpiInfo> {
    ACPI.get()
}

// --- WP13.3.3: SCI, кнопка питания, GPE ---
//
// Обработчик SCI IRQ не берёт замков и не печатает: читает PM1/GPE
// статус, чистит его (SCI level-triggered — иначе шторм прерываний) и
// ставит флаги. Чистое выключение и вызовы \_GPE._Exx делает задача
// ядра `power_task` (vfs close нельзя делать в IRQ).

const PM1_STS_TMR: u16 = 1 << 0;
const PM1_STS_GBL: u16 = 1 << 5;
const PM1_STS_PWRBTN: u16 = 1 << 8;
const PM1_STS_SLPBTN: u16 = 1 << 9;
const PM1_STS_RTC: u16 = 1 << 10;
const PM1_STS_MASK: u16 = PM1_STS_TMR | (1 << 4) | PM1_STS_GBL
    | PM1_STS_PWRBTN | PM1_STS_SLPBTN | PM1_STS_RTC;
const PM1_CNT_SCI_EN: u16 = 1 << 0;
/// FADT flags bit4: 1 = кнопка питания — control method, 0 = fixed.
const FADT_PWR_BUTTON_CM: u32 = 1 << 4;
/// FADT flags bit5: 1 = кнопка сна — control method, 0 = fixed.
const FADT_SLP_BUTTON_CM: u32 = 1 << 5;

static POWER_BUTTON: AtomicBool = AtomicBool::new(false);
static SCI_COUNT: AtomicU64 = AtomicU64::new(0);
static GPE_PENDING: AtomicU32 = AtomicU32::new(0);
static SCI_ENABLED: AtomicBool = AtomicBool::new(false);

/// IRQ линии SCI из FADT, если она в диапазоне ISA IRQ.
pub fn sci_irq() -> Option<u8> {
    let irq = info()?.sci_irq;
    u8::try_from(irq).ok().filter(|i| *i < 16)
}

pub fn sci_enabled() -> bool {
    SCI_ENABLED.load(Ordering::Relaxed)
}

pub fn sci_count() -> u64 {
    SCI_COUNT.load(Ordering::Relaxed)
}

pub fn gpe_pending() -> u32 {
    GPE_PENDING.load(Ordering::Relaxed)
}

fn port_read16(port: u16) -> u16 {
    // SAFETY: PM1/GPE порты взяты из FADT вызывающим кодом.
    unsafe { Port::<u16>::new(port).read() }
}

fn port_write16(port: u16, value: u16) {
    // SAFETY: PM1/GPE порты взяты из FADT вызывающим кодом.
    unsafe { Port::<u16>::new(port).write(value) }
}

/// Включает ACPI-режим и SCI: fixed power/sleep button + GPE0 методы.
/// Вызывать после interrupts::init (IOAPIC маршрутизация готова).
/// Возвращает строку для boot-лога.
pub fn enable_sci() -> alloc::string::String {
    use alloc::format;
    let Some(info) = info() else {
        return format!("acpi: SCI unavailable (no ACPI tables)");
    };
    let Some(irq) = sci_irq() else {
        return format!("acpi: SCI unavailable (bad SCI IRQ {})", info.sci_irq);
    };
    if info.pm1a_evt == 0 || info.pm1a_cnt == 0 || info.pm1_evt_len < 4 {
        return format!("acpi: SCI unavailable (no PM1 event block)");
    }
    // ACPI-режим: SCI_EN в PM1a_CNT, иначе SMI_CMD/ACPI_ENABLE.
    let mut cnt = port_read16(info.pm1a_cnt);
    let mut mode = "already on";
    if cnt & PM1_CNT_SCI_EN == 0 {
        if info.smi_cmd != 0 && info.smi_cmd <= 0xFFFF && info.acpi_enable != 0 {
            // SAFETY: SMI_CMD порт и ACPI_ENABLE значение — из FADT.
            unsafe { Port::<u8>::new(info.smi_cmd as u16).write(info.acpi_enable) };
            for _ in 0..100_000 {
                cnt = port_read16(info.pm1a_cnt);
                if cnt & PM1_CNT_SCI_EN != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            mode = if cnt & PM1_CNT_SCI_EN != 0 { "enabled via SMI_CMD" } else { "SCI_EN not set after SMI_CMD" };
        } else {
            mode = "SCI_EN clear, no SMI_CMD";
        }
    }
    // Чистим висящие статусы и включаем fixed-события.
    let en_offset = u16::from(info.pm1_evt_len / 2);
    let mut enable_mask = 0u16;
    if info.fadt_flags & FADT_PWR_BUTTON_CM == 0 {
        enable_mask |= PM1_STS_PWRBTN;
    }
    if info.fadt_flags & FADT_SLP_BUTTON_CM == 0 {
        enable_mask |= PM1_STS_SLPBTN;
    }
    for evt in [info.pm1a_evt, info.pm1b_evt] {
        if evt == 0 {
            continue;
        }
        let status = port_read16(evt);
        port_write16(evt, status & PM1_STS_MASK);
        let en = port_read16(evt + en_offset);
        port_write16(evt + en_offset, en | enable_mask);
    }
    // GPE0: включаем только те биты, для которых есть _Exx/_Lxx метод.
    let mut gpe_enable = 0u16;
    if info.gpe0_blk != 0 && info.gpe0_len >= 2 {
        let half = u16::from(info.gpe0_len / 2);
        let status = port_read16(info.gpe0_blk);
        port_write16(info.gpe0_blk, status);
        for i in 0..u32::from(half) * 8 {
            let edge = format!("\\_GPE._E{:02X}", i);
            let level = format!("\\_GPE._L{:02X}", i);
            if has_method(&edge) || has_method(&level) {
                gpe_enable |= 1u16 << i;
            }
        }
        let en = port_read16(info.gpe0_blk + half);
        port_write16(info.gpe0_blk + half, en | gpe_enable);
    }
    SCI_ENABLED.store(true, Ordering::Relaxed);
    crate::interrupts::unmask_irq(irq);
    format!(
        "acpi: SCI IRQ{} enabled, ACPI mode {}, power button {}, GPE0 enable {:#06x}",
        irq,
        mode,
        if enable_mask & PM1_STS_PWRBTN != 0 { "fixed" } else { "control-method" },
        gpe_enable
    )
}

/// Обработчик SCI IRQ: без замков и печати, только статус и флаги.
pub fn on_sci_irq() {
    SCI_COUNT.fetch_add(1, Ordering::Relaxed);
    let Some(info) = info() else { return };
    for evt in [info.pm1a_evt, info.pm1b_evt] {
        if evt == 0 {
            continue;
        }
        let status = port_read16(evt) & PM1_STS_MASK;
        if status != 0 {
            port_write16(evt, status);
            if status & (PM1_STS_PWRBTN | PM1_STS_SLPBTN) != 0 {
                POWER_BUTTON.store(true, Ordering::Release);
            }
        }
    }
    if info.gpe0_blk != 0 && info.gpe0_len >= 2 {
        let status = port_read16(info.gpe0_blk);
        if status != 0 {
            port_write16(info.gpe0_blk, status);
            GPE_PENDING.fetch_or(u32::from(status), Ordering::Release);
        }
    }
}

/// Задача ядра: кнопка питания -> чистое выключение, GPE -> _Exx/_Lxx.
pub extern "C" fn power_task(_arg: u64) {
    loop {
        crate::time::sleep_ms(50);
        let gpe = GPE_PENDING.swap(0, Ordering::AcqRel);
        for i in 0..32 {
            if gpe & (1u32 << i) == 0 {
                continue;
            }
            let edge = alloc::format!("\\_GPE._E{:02X}", i);
            let level = alloc::format!("\\_GPE._L{:02X}", i);
            let path = if has_method(&edge) { edge } else { level };
            match eval_method(&path, &[]) {
                Ok(_) => crate::println!("acpi: GPE{} {} executed", i, path),
                Err(e) => crate::println!("acpi: GPE{} {} failed: {}", i, path, e),
            }
        }
        if POWER_BUTTON.swap(false, Ordering::AcqRel) {
            crate::println!("acpi: power button pressed, shutting down");
            match crate::vfs::shutdown() {
                Ok(()) => {
                    crate::println!("Powering off...");
                    shutdown();
                }
                Err(error) => {
                    crate::println!("acpi: power button shutdown cancelled: {}", error);
                }
            }
        }
    }
}

fn read<T: Copy>(phys: u64) -> T {
    // SAFETY: таблицы ACPI лежат в ACPI Reclaim/NVS RAM, которая отображена в HHDM;
    // все вызовы читают внутри длины таблицы, проверенной вызывающим кодом.
    unsafe { core::ptr::read_unaligned((HHDM_BASE + phys) as *const T) }
}

fn checksum_ok(phys: u64, len: usize) -> bool {
    let mut sum = 0u8;
    for i in 0..len as u64 {
        sum = sum.wrapping_add(read::<u8>(phys + i));
    }
    sum == 0
}

fn signature(phys: u64) -> [u8; 4] {
    read::<[u8; 4]>(phys)
}

fn table_len(phys: u64) -> usize {
    read::<u32>(phys + 4) as usize
}

/// Разбирает таблицы, начиная с RSDP.
pub fn init(rsdp: u64) -> Option<&'static AcpiInfo> {
    if rsdp == 0 || read::<[u8; 8]>(rsdp) != *b"RSD PTR " || !checksum_ok(rsdp, 20) {
        return None;
    }
    let mut info = AcpiInfo { revision: read::<u8>(rsdp + 15), oem: read::<[u8; 6]>(rsdp + 9), ..AcpiInfo::default() };
    let (root, entry_size) = if info.revision >= 2 && read::<u64>(rsdp + 24) != 0 {
        (read::<u64>(rsdp + 24), 8u64)
    } else {
        (u64::from(read::<u32>(rsdp + 16)), 4u64)
    };
    let root_len = table_len(root);
    if root_len < SDT_HEADER_LEN || root_len > 0x10000 || !checksum_ok(root, root_len) {
        return None;
    }
    let entries = (root_len - SDT_HEADER_LEN) as u64 / entry_size;
    let mut ssdt_addrs: Vec<u64> = Vec::new();
    for i in 0..entries {
        let at = root + SDT_HEADER_LEN as u64 + i * entry_size;
        let table = if entry_size == 8 { read::<u64>(at) } else { u64::from(read::<u32>(at)) };
        if table == 0 {
            continue;
        }
        let len = table_len(table);
        if !(SDT_HEADER_LEN..=0x100000).contains(&len) || !checksum_ok(table, len) {
            continue;
        }
        info.table_count += 1;
        match &signature(table) {
            b"APIC" => parse_madt(table, len, &mut info),
            b"FACP" => {
                #[cfg(feature="wp87-exact")]
                {
                    let mut prefix = [0u8; wp87_pm_descriptor::PREFIX_LEN];
                    let n = len.min(prefix.len());
                    for (i, dst) in prefix[..n].iter_mut().enumerate() {
                        *dst = read::<u8>(table + i as u64);
                    }
                    info.pm.observe(wp87_pm_descriptor::from_fadt(&prefix[..n]));
                }
                parse_fadt(table, len, &mut info);
            }
            #[cfg(feature="wp87-exact")]
            b"HPET" => {
                info.hpet = Some(if info.hpet.is_some() {
                    Err(hpet::Reject::Duplicate)
                } else if len != hpet::TABLE_LEN {
                    Err(hpet::Reject::Length)
                } else {
                    hpet::descriptor(&read::<[u8; hpet::TABLE_LEN]>(table))
                });
            }
            b"SSDT" if ssdt_addrs.len() < 16 => ssdt_addrs.push(table),
            _ => {}
        }
    }
    load_aml(&mut info, &ssdt_addrs);
    Some(ACPI.call_once(|| info))
}

fn parse_madt(table: u64, len: usize, info: &mut AcpiInfo) {
    if len < 44 {
        return;
    }
    info.lapic_addr = u64::from(read::<u32>(table + 36));
    let mut offset = 44u64;
    while offset + 2 <= len as u64 {
        let ty = read::<u8>(table + offset);
        let entry_len = u64::from(read::<u8>(table + offset + 1));
        if entry_len < 2 || offset + entry_len > len as u64 {
            break;
        }
        let e = table + offset;
        match ty {
            0 if entry_len >= 8 => {
                let id = read::<u8>(e + 3);
                let flags = read::<u32>(e + 4);
                // Online Capable (bit 1) не даёт разрешения для загрузочного INIT.
                if flags & 1 != 0 && id != u8::MAX {
                    info.cpus.record(u32::from(id));
                }
            }
            9 if entry_len >= 16 => {
                let id = read::<u32>(e + 4);
                let flags = read::<u32>(e + 8);
                if flags & 1 != 0 && id != u32::MAX {
                    info.cpus.record(id);
                }
            }
            1 if entry_len >= 12 && info.ioapic_addr == 0 => {
                info.ioapic_addr = u64::from(read::<u32>(e + 4));
                info.ioapic_gsi_base = read::<u32>(e + 8);
            }
            2 if entry_len >= 10 && read::<u8>(e + 2) == 0 => {
                let idx = info.irq_overrides as usize;
                if idx < MAX_IRQ_OVERRIDES
                    && let Ok(gsi) = u8::try_from(read::<u32>(e + 4))
                {
                    let flags = read::<u16>(e + 8);
                    info.overrides[idx] = IrqOverride {
                        source: read::<u8>(e + 3),
                        gsi,
                        active_low: flags & 0b10 != 0,
                        level: flags & 0b1000 != 0,
                    };
                    info.irq_overrides += 1;
                }
            }
            5 if entry_len >= 12 => info.lapic_addr = read::<u64>(e + 4),
            _ => {}
        }
        offset += entry_len;
    }
}

fn parse_fadt(table: u64, len: usize, info: &mut AcpiInfo) {
    if len < 116 {
        return;
    }
    let mut dsdt = u64::from(read::<u32>(table + 40));
    info.sci_irq = read::<u16>(table + 46);
    info.smi_cmd = read::<u32>(table + 48);
    info.acpi_enable = read::<u8>(table + 52);
    info.pm1a_evt = read::<u32>(table + 56) as u16;
    info.pm1b_evt = read::<u32>(table + 60) as u16;
    info.pm1a_cnt = read::<u32>(table + 64) as u16;
    info.pm1b_cnt = read::<u32>(table + 68) as u16;
    info.gpe0_blk = read::<u32>(table + 80) as u16;
    info.fadt_flags = read::<u32>(table + 112);
    if len >= 94 {
        info.pm1_evt_len = read::<u8>(table + 88);
        info.gpe0_len = read::<u8>(table + 92);
    }
    info.century_reg = read::<u8>(table + 108);
    if len >= 129 {
        let flags = read::<u32>(table + 112);
        let space = read::<u8>(table + 116);
        let address = read::<u64>(table + 120);
        // Регистр сброса поддерживается (бит 10) и лежит в пространстве портов (space 1).
        if flags & (1 << 10) != 0 && space == 1 && address <= 0xFFFF {
            info.reset_port = address as u16;
            info.reset_value = read::<u8>(table + 128);
        }
    }
    if len >= 148 {
        let x_dsdt = read::<u64>(table + 140);
        if x_dsdt != 0 {
            dsdt = x_dsdt;
        }
    }
    info.dsdt_addr = dsdt;
}

/// Копирует AML таблицы (DSDT/SSDT) из HHDM и разбирает в namespace.
/// Контрольная сумма и сигнатура проверяются; кривая таблица не валит
/// загрузку — объекты до ошибки остаются, ошибка видна в диагностике.
fn load_aml(info: &mut AcpiInfo, ssdt_addrs: &[u64]) {
    let mut ns = AML_NS.lock();
    // WP13.3.4: предикаты If верхнего уровня исполняются при загрузке и
    // могут читать поля регионов — даём тот же доступ, что методам.
    let mut io = KernelRegionIo;
    let mut load = |ns: &mut aml::Namespace, phys: u64, sig: &[u8; 4]| -> bool {
        if phys == 0 {
            return false;
        }
        let len = table_len(phys);
        if !(SDT_HEADER_LEN..=0x100000).contains(&len)
            || signature(phys) != *sig
            || !checksum_ok(phys, len)
        {
            return false;
        }
        let mut aml_bytes = Vec::with_capacity(len - SDT_HEADER_LEN);
        for i in SDT_HEADER_LEN..len {
            aml_bytes.push(read::<u8>(phys + i as u64));
        }
        let _ = ns.load_table_with_io(&aml_bytes, &mut io);
        true
    };
    info.dsdt_found = load(&mut ns, info.dsdt_addr, b"DSDT");
    for &ssdt in ssdt_addrs {
        if load(&mut ns, ssdt, b"SSDT") {
            info.ssdt_count += 1;
        }
    }
    info.aml_objects = ns.objects.len();
    info.aml_methods = ns.count_kind(|k| matches!(k, aml::ObjectKind::Method { .. }));
    info.aml_errors = ns.parse_errors;
    info.pts_found = matches!(
        ns.lookup("\\_PTS").map(|o| &o.kind),
        Some(aml::ObjectKind::Method { .. })
    );
    if let Some((typa, typb)) = ns.s5_sleep_types() {
        info.slp_typa = typa;
        info.slp_typb = typb;
        info.s5_found = true;
    }
}

/// Доступ интерпретатора AML к регионам: SystemIO — порты,
/// SystemMemory — MMIO через HHDM, PCI_Config (WP13.3.4) — CF8/CFC по
/// BDF из `_BBN`/`_ADR` (смещение < 256, ширина 8/16/32; ECAM нет),
/// прочие пространства — честный отказ (EmbeddedControl не реализован).
struct KernelRegionIo;

impl aml::RegionIo for KernelRegionIo {
    fn read(&mut self, space: u8, address: u64, width_bits: u32) -> Result<u64, aml::ExecError> {
        let err = |reason| aml::ExecError { offset: 0, reason };
        match (space, width_bits) {
            (1, 8) if address <= 0xFFFF => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                Ok(u64::from(unsafe { Port::<u8>::new(address as u16).read() }))
            }
            (1, 16) if address <= 0xFFFE => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                Ok(u64::from(unsafe { Port::<u16>::new(address as u16).read() }))
            }
            (1, 32) if address <= 0xFFFC => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                Ok(u64::from(unsafe { Port::<u32>::new(address as u16).read() }))
            }
            (0, 8) | (0, 16) | (0, 32) | (0, 64) => {
                // SAFETY: SystemMemory регион прошивки, отображён в HHDM;
                // volatile чтение ширины поля.
                let ptr = (HHDM_BASE + address) as *const u8;
                // SAFETY: см. выше — HHDM-адрес региона прошивки.
                Ok(unsafe {
                    match width_bits {
                        8 => u64::from(core::ptr::read_volatile(ptr)),
                        16 => u64::from(core::ptr::read_volatile(ptr as *const u16)),
                        32 => u64::from(core::ptr::read_volatile(ptr as *const u32)),
                        _ => core::ptr::read_volatile(ptr as *const u64),
                    }
                })
            }
            (1, _) => Err(err("systemio access width/address unsupported")),
            (0, _) => Err(err("systemmemory access width unsupported")),
            _ => Err(err("region space unsupported (EmbeddedControl not implemented)")),
        }
    }

    fn write(&mut self, space: u8, address: u64, width_bits: u32, value: u64) -> Result<(), aml::ExecError> {
        let err = |reason| aml::ExecError { offset: 0, reason };
        match (space, width_bits) {
            (1, 8) if address <= 0xFFFF => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                unsafe { Port::<u8>::new(address as u16).write(value as u8) };
                Ok(())
            }
            (1, 16) if address <= 0xFFFE => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                unsafe { Port::<u16>::new(address as u16).write(value as u16) };
                Ok(())
            }
            (1, 32) if address <= 0xFFFC => {
                // SAFETY: порт из OperationRegion прошивки (SystemIO).
                unsafe { Port::<u32>::new(address as u16).write(value as u32) };
                Ok(())
            }
            (0, 8) | (0, 16) | (0, 32) | (0, 64) => {
                // SAFETY: SystemMemory регион прошивки, отображён в HHDM;
                // volatile запись ширины поля.
                let ptr = (HHDM_BASE + address) as *mut u8;
                // SAFETY: см. выше — HHDM-адрес региона прошивки.
                unsafe {
                    match width_bits {
                        8 => core::ptr::write_volatile(ptr, value as u8),
                        16 => core::ptr::write_volatile(ptr as *mut u16, value as u16),
                        32 => core::ptr::write_volatile(ptr as *mut u32, value as u32),
                        _ => core::ptr::write_volatile(ptr as *mut u64, value),
                    }
                }
                Ok(())
            }
            (1, _) => Err(err("systemio access width/address unsupported")),
            (0, _) => Err(err("systemmemory access width unsupported")),
            _ => Err(err("region space unsupported (EmbeddedControl not implemented)")),
        }
    }

    fn read_pci_config(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
        width_bits: u32,
    ) -> Result<u64, aml::ExecError> {
        crate::arch::pci::read_config(bus, device, function, offset, width_bits)
            .ok_or(aml::ExecError {
                offset: 0,
                reason: "PCI_Config access unsupported (CF8/CFC: offset < 256, width 8/16/32, aligned)",
            })
    }

    fn write_pci_config(
        &mut self,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
        width_bits: u32,
        value: u64,
    ) -> Result<(), aml::ExecError> {
        crate::arch::pci::write_config(bus, device, function, offset, width_bits, value)
            .ok_or(aml::ExecError {
                offset: 0,
                reason: "PCI_Config access unsupported (CF8/CFC: offset < 256, width 8/16/32, aligned)",
            })
    }
}

/// Исполняет метод AML по абсолютному пути (диагностика shell, GPE).
pub fn eval_method(path: &str, args: &[aml::Value]) -> Result<aml::Value, aml::ExecError> {
    let mut ns = AML_NS.lock();
    let mut io = KernelRegionIo;
    ns.call_method(path, args, &mut io)
}

/// Есть ли метод в namespace.
pub fn has_method(path: &str) -> bool {
    AML_NS.lock().has_method(path)
}

/// WP13.3.2: подготовка ко сну S5 — `_PTS(5)`, затем `_GTS(5)`, если
/// прошивка их определяет. Отсутствие метода — не ошибка (QEMU DSDT их
/// не определяет); ошибка исполнения логируется, выключение продолжается
/// записью PM1_CNT: зависшая прошивка не должна блокировать shutdown.
fn prepare_sleep_s5() {
    for name in ["\\_PTS", "\\_GTS"] {
        if !has_method(name) {
            crate::println!("acpi: {} absent, skipping", name);
            continue;
        }
        match eval_method(name, &[aml::Value::Integer(5)]) {
            Ok(_) => crate::println!("acpi: {}(5) executed via AML interpreter", name),
            Err(e) => crate::println!("acpi: {}(5) failed: {}; continuing shutdown", name, e),
        }
    }
}

/// Выключает машину: ACPI S5, затем известные порты эмуляторов.
pub fn shutdown() -> ! {
    prepare_sleep_s5();
    cpu::disable_interrupts();
    const SLP_EN: u16 = 1 << 13;
    if let Some(info) = info()
        && info.s5_found
        && info.pm1a_cnt != 0
    {
        // SAFETY: порты PM1x_CNT взяты из FADT; запись SLP_TYP|SLP_EN — документированный
        // способ перевода системы в S5.
        unsafe {
            Port::<u16>::new(info.pm1a_cnt).write(info.slp_typa | SLP_EN);
            if info.pm1b_cnt != 0 {
                Port::<u16>::new(info.pm1b_cnt).write(info.slp_typb | SLP_EN);
            }
        }
    }
    // SAFETY: порты управления питанием QEMU (PIIX4/ICH9) и Bochs/VirtualBox;
    // на прочих машинах эти порты не используются.
    unsafe {
        Port::<u16>::new(0x604).write(0x2000);
        Port::<u16>::new(0xB004).write(0x2000);
        Port::<u16>::new(0x4004).write(0x3400);
    }
    crate::println!("Shutdown failed: it is now safe to turn off the machine.");
    cpu::halt_forever();
}

/// Перезагрузка: регистр сброса ACPI, затем импульс 8042, затем тройной отказ.
pub fn reboot() -> ! {
    cpu::disable_interrupts();
    if let Some(info) = info()
        && info.reset_port != 0
    {
        // SAFETY: порт и значение сброса взяты из FADT (RESET_REG, RESET_VALUE).
        unsafe { Port::<u8>::new(info.reset_port).write(info.reset_value) };
    }
    // SAFETY: команда 0xFE контроллеру i8042 — импульс на линии RESET процессора.
    unsafe {
        let status = Port::<u8>::new(0x64);
        for _ in 0..100_000 {
            if status.read() & 0x02 == 0 {
                break;
            }
        }
        status.write(0xFE);
    }
    // SAFETY: пустая IDT + исключение = тройной отказ = сброс процессора.
    unsafe {
        let null_idt: [u8; 10] = [0; 10];
        core::arch::asm!("lidt [{}]", "int3", in(reg) &null_idt, options(noreturn));
    }
}
