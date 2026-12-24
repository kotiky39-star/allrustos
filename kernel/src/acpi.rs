//! Разбор таблиц ACPI и управление питанием.
//!
//! RSDP (получен от UEFI) -> XSDT/RSDT -> MADT (LAPIC, IOAPIC, число CPU,
//! переопределения IRQ), FADT (PM1a/PM1b_CNT, регистр сброса, CMOS century)
//! и DSDT (пакет `_S5_` для программного выключения). Таблицы читаются
//! через HHDM; каждая проверяется по контрольной сумме.

use abi::boot::HHDM_BASE;

use crate::arch::cpu;
#[cfg(feature="wp87-exact")]
pub(crate) mod wp87_pm_descriptor;
#[cfg(feature="wp87-exact")]
pub(crate) mod hpet;
use crate::arch::port::Port;
use crate::sync::Once;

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

/// Результат init.
pub fn info() -> Option<&'static AcpiInfo> {
    ACPI.get()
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
            _ => {}
        }
    }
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
    info.pm1a_cnt = read::<u32>(table + 64) as u16;
    info.pm1b_cnt = read::<u32>(table + 68) as u16;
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
    if dsdt != 0 {
        parse_s5(dsdt, info);
    }
}

/// Ищет в AML DSDT объект `_S5_` и извлекает SLP_TYPa/SLP_TYPb.
fn parse_s5(dsdt: u64, info: &mut AcpiInfo) {
    let len = table_len(dsdt);
    if len < SDT_HEADER_LEN || len > 0x100000 {
        return;
    }
    let end = dsdt + len as u64;
    let mut p = dsdt + SDT_HEADER_LEN as u64;
    while p + 4 < end {
        if read::<[u8; 4]>(p) == *b"_S5_" {
            let name_op = read::<u8>(p - 1) == 0x08 || (read::<u8>(p - 2) == 0x08 && read::<u8>(p - 1) == b'\\');
            if name_op && read::<u8>(p + 4) == 0x12 {
                let mut q = p + 5;
                let pkg_len_bytes = u64::from((read::<u8>(q) & 0xC0) >> 6);
                q += pkg_len_bytes + 2;
                let value = |q: &mut u64| -> u16 {
                    if read::<u8>(*q) == 0x0A {
                        *q += 1;
                    }
                    let v = read::<u8>(*q);
                    *q += 1;
                    u16::from(v)
                };
                info.slp_typa = value(&mut q) << 10;
                info.slp_typb = value(&mut q) << 10;
                info.s5_found = true;
            }
            return;
        }
        p += 1;
    }
}

/// Выключает машину: ACPI S5, затем известные порты эмуляторов.
pub fn shutdown() -> ! {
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
