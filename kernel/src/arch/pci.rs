//! WP1.3: PCI конфигурационное пространство (тип 1, 0xCF8/0xCFC).
//!
//! Нужен для AHCI: найти контроллер (класс 0x01, подкласс 0x06), прочитать
//! BAR5 (ABAR), включить memory/bus-master. Реализована базовая адресация
//! «тип 0» одной PCI-шины (как в QEMU `pc`), чего достаточно для ICH9 AHCI.

/// Схема доступа к конфигурационному пространству (тип 1).
const CONFIG_ADDR: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;

/// Разрешить доступ к PCI-конфигурационному пространству (безопасно на любом x86).
/// На самом деле тип 1 не требует явного включения, но запись бита 31 в 0xCF8
/// не вредит и гарантирует, что адрес/данные привязаны к шине в первый раз.
pub fn init() {
    // SAFETY: 0xCF8/0xCFC — стандартные регистры PCI config addr/data.
    unsafe {
        crate::arch::port::Port::new(CONFIG_ADDR).write(0u32);
    }
}

/// Собирает адрес регистра `reg` (0..=255) в схеме тип 1: enable бит 31,
/// шина (bus) биты 23..16, устройство (dev) 15..11, функция (func) 10..8.
fn config_address(bus: u8, dev: u8, func: u8, reg: u8) -> u32 {
    0x8000_0000
        | (u32::from(bus) << 16)
        | (u32::from(dev & 0x1F) << 11)
        | (u32::from(func & 0x07) << 8)
        | (u32::from(reg) & 0xFC)
}

/// Читает 32-битный регистр из конфигурационного пространства.
pub fn read32(bus: u8, dev: u8, func: u8, reg: u8) -> u32 {
    // SAFETY: регистры PCI config; адрес формируется по типу 1.
    unsafe {
        let addr = crate::arch::port::Port::new(CONFIG_ADDR);
        let data = crate::arch::port::Port::new(CONFIG_DATA);
        addr.write(config_address(bus, dev, func, reg));
        data.read()
    }
}

/// Пишет 32-битный регистр в конфигурационное пространство.
pub fn write32(bus: u8, dev: u8, func: u8, reg: u8, value: u32) {
    // SAFETY: см. read32.
    unsafe {
        let addr = crate::arch::port::Port::new(CONFIG_ADDR);
        let data = crate::arch::port::Port::new(CONFIG_DATA);
        addr.write(config_address(bus, dev, func, reg));
        data.write(value);
    }
}

/// Чтение конфигурационного пространства заданной ширины (WP13.3.4,
/// AML PCI_Config поля): 8/16/32 бита, смещение < 256 и выровнено по
/// ширине. Байт/word читаются портом нужной ширины по CFC+(reg&3), а
/// не dword-RMW: у config-регистров бывают write-1-to-clear биты.
/// `None` — ширина/смещение вне возможностей CF8/CFC (ECAM нет).
pub fn read_config(bus: u8, dev: u8, func: u8, reg: u16, width_bits: u32) -> Option<u64> {
    let bytes = width_bits / 8;
    if !matches!(width_bits, 8 | 16 | 32) || reg >= 256 || u32::from(reg) % bytes != 0 {
        return None;
    }
    // SAFETY: регистры PCI config; адрес формируется по типу 1, порт
    // данных — CFC плюс байтовое смещение внутри dword.
    unsafe {
        crate::arch::port::Port::new(CONFIG_ADDR)
            .write(config_address(bus, dev, func, reg as u8));
        let data_port = CONFIG_DATA + (reg as u16 & 3);
        Some(match width_bits {
            8 => u64::from(crate::arch::port::Port::<u8>::new(data_port).read()),
            16 => u64::from(crate::arch::port::Port::<u16>::new(data_port).read()),
            _ => u64::from(crate::arch::port::Port::<u32>::new(data_port).read()),
        })
    }
}

/// Запись конфигурационного пространства заданной ширины; условия и
/// причины отказа — как у `read_config`.
pub fn write_config(
    bus: u8,
    dev: u8,
    func: u8,
    reg: u16,
    width_bits: u32,
    value: u64,
) -> Option<()> {
    let bytes = width_bits / 8;
    if !matches!(width_bits, 8 | 16 | 32) || reg >= 256 || u32::from(reg) % bytes != 0 {
        return None;
    }
    // SAFETY: см. read_config.
    unsafe {
        crate::arch::port::Port::new(CONFIG_ADDR)
            .write(config_address(bus, dev, func, reg as u8));
        let data_port = CONFIG_DATA + (reg as u16 & 3);
        match width_bits {
            8 => crate::arch::port::Port::<u8>::new(data_port).write(value as u8),
            16 => crate::arch::port::Port::<u16>::new(data_port).write(value as u16),
            _ => crate::arch::port::Port::<u32>::new(data_port).write(value as u32),
        }
    }
    Some(())
}

/// Адрес BAR (регистры смещения 0x10..0x14). Читает BAR целиком.
fn bar_raw(bus: u8, dev: u8, func: u8, bar: u8) -> u32 {
    read32(bus, dev, func, 0x10 + bar * 4)
}

/// Включает memory space + bus master (DMA) для устройства.
pub fn enable_device(dev: &PciDevice) {
    let cmd = read32(dev.bus, dev.dev, dev.func, 0x04);
    write32(dev.bus, dev.dev, dev.func, 0x04, cmd | 0x7);
}

/// Физический адрес MMIO BAR `index` (0-based). Поддержаны 32- и 64-битные
/// memory BAR. `None` — BAR не memory или не реализован.
pub fn mmio_bar(dev: &PciDevice, index: u8) -> Option<u64> {
    let lo = bar_raw(dev.bus, dev.dev, dev.func, index);
    if lo & 1 != 0 || lo == 0 {
        return None;
    }
    if (lo >> 2) & 1 == 1 {
        let hi = bar_raw(dev.bus, dev.dev, dev.func, index + 1);
        Some((u64::from(hi) << 32) | u64::from(lo & 0xFFFF_FFF0))
    } else {
        Some(u64::from(lo & 0xFFFF_FFF0))
    }
}

/// Одно PCI-устройство.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor: u16,
    pub device: u16,
    pub class: u8,
    pub subclass: u8,
}

/// Перечисляет устройства нулевой шины и находит первое с нужным классом/подклассом.
pub fn find(class: u8, subclass: u8) -> Option<PciDevice> {
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let id = read32(0, dev, func, 0);
            if id == 0xFFFF_FFFF || id == 0 {
                if func == 0 {
                    break; // на функции 0 нет устройства — весь dev пустой
                }
                continue;
            }
            let class_rev = read32(0, dev, func, 0x08);
            if ((class_rev >> 24) as u8) == class && ((class_rev >> 16) as u8) == subclass {
                return Some(PciDevice {
                    bus: 0,
                    dev,
                    func,
                    vendor: (id & 0xFFFF) as u16,
                    device: ((id >> 16) & 0xFFFF) as u16,
                    class,
                    subclass,
                });
            }
        }
    }
    None
}

/// WP13.2: как `find`, но с prog-if (xHCI: class 0x0C, subclass 0x03,
/// prog-if 0x30; EHCI/OHCI/UHCI того же класса не подходят).
pub fn find_prog(class: u8, subclass: u8, prog_if: u8) -> Option<PciDevice> {
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let id = read32(0, dev, func, 0);
            if id == 0xFFFF_FFFF || id == 0 {
                if func == 0 {
                    break;
                }
                continue;
            }
            let class_rev = read32(0, dev, func, 0x08);
            if (class_rev >> 24) as u8 == class
                && (class_rev >> 16) as u8 == subclass
                && (class_rev >> 8) as u8 == prog_if
            {
                return Some(PciDevice {
                    bus: 0,
                    dev,
                    func,
                    vendor: (id & 0xFFFF) as u16,
                    device: ((id >> 16) & 0xFFFF) as u16,
                    class,
                    subclass,
                });
            }
        }
    }
    None
}

/// WP6.3: находит устройство по vendor/device на нулевой шине (virtio-blk).
pub fn find_ids(vendor: u16, device: u16) -> Option<PciDevice> {
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let id = read32(0, dev, func, 0);
            if id == 0xFFFF_FFFF || id == 0 {
                if func == 0 {
                    break;
                }
                continue;
            }
            if (id & 0xFFFF) as u16 == vendor && ((id >> 16) & 0xFFFF) as u16 == device {
                let class_rev = read32(0, dev, func, 0x08);
                return Some(PciDevice {
                    bus: 0,
                    dev,
                    func,
                    vendor,
                    device,
                    class: (class_rev >> 24) as u8,
                    subclass: (class_rev >> 16) as u8,
                });
            }
        }
    }
    None
}

/// WP6.3: базовый адрес I/O BAR `index` (None — BAR не I/O или не реализован).
pub fn io_bar(dev: &PciDevice, index: u8) -> Option<u16> {
    let lo = bar_raw(dev.bus, dev.dev, dev.func, index);
    if lo & 1 == 0 || lo == 0 {
        return None;
    }
    Some((lo & !3) as u16)
}

/// AHCI-контроллер: находит и возвращает физический адрес ABAR (BAR5).
///
/// Включает «memory space + bus master» в командном регистре и возвращает
/// адрес BAR5. BAR может быть как 32-битным memory BAR (ICH9 AHCI), так и
/// 64-битным; поддерживаем оба. Значение 0 — контроллер не найден или BAR5
/// не memory BAR.
pub fn find_ahci_abar() -> u64 {
    let Some(dev) = find(0x01, 0x06) else { return 0 };
    // Включить I/O, Memory, Bus Master (бит 3 обязателен для DMA).
    let cmd = read32(dev.bus, dev.dev, dev.func, 0x04);
    write32(dev.bus, dev.dev, dev.func, 0x04, cmd | 0x7);
    // BAR5 (0x14). Бит 0 = 0 — memory space. Бит 2 = 1 — 64-битный BAR.
    let bar_lo = bar_raw(dev.bus, dev.dev, dev.func, 5);
    if bar_lo & 1 != 0 {
        return 0; // не memory BAR
    }
    let is_64 = (bar_lo >> 2) & 1 == 1;
    let base = if is_64 {
        let bar_hi = bar_raw(dev.bus, dev.dev, dev.func, 6);
        (u64::from(bar_hi) << 32) | u64::from(bar_lo & 0xFFFF_FFF0)
    } else {
        u64::from(bar_lo & 0xFFFF_FFF0)
    };
    base
}

/// WP8.1: смещение capability `id` в конфигурационном пространстве (None — нет).
pub fn find_capability(dev: &PciDevice, id: u8) -> Option<u8> {
    let status = read32(dev.bus, dev.dev, dev.func, 0x04) >> 16;
    if status & (1 << 4) == 0 {
        return None;
    }
    let mut ptr = (read32(dev.bus, dev.dev, dev.func, 0x34) & 0xFC) as u8;
    // Список не длиннее 48 записей (256 байт / 4): защита от зацикливания.
    for _ in 0..48 {
        if ptr < 0x40 {
            return None;
        }
        let header = read32(dev.bus, dev.dev, dev.func, ptr);
        if header as u8 == id {
            return Some(ptr);
        }
        ptr = ((header >> 8) as u8) & 0xFC;
    }
    None
}

/// WP8.1: включает MSI устройства с сообщением `msg` (один вектор) и
/// отключает INTx. false — у устройства нет MSI capability (ID 0x05).
pub fn enable_msi(dev: &PciDevice, msg: crate::interrupts::msi::MsiMessage) -> bool {
    let Some(cap) = find_capability(dev, 0x05) else { return false };
    let (b, d, f) = (dev.bus, dev.dev, dev.func);
    let header = read32(b, d, f, cap);
    let control = header >> 16;
    let is_64 = control & (1 << 7) != 0;
    write32(b, d, f, cap + 4, msg.address as u32);
    if is_64 {
        write32(b, d, f, cap + 8, (msg.address >> 32) as u32);
        write32(b, d, f, cap + 12, msg.data & 0xFFFF);
    } else {
        write32(b, d, f, cap + 8, msg.data & 0xFFFF);
    }
    // Multiple Message Enable = 0 (один вектор), MSI Enable = 1.
    let control = (control & !(0b111 << 4)) | 1;
    write32(b, d, f, cap, (header & 0xFFFF) | (control << 16));
    let cmd = read32(b, d, f, 0x04);
    write32(b, d, f, 0x04, cmd | (1 << 10));
    true
}

/// WP8.4: перенос активного MSI. Меняем только младшее слово адреса
/// одним обращением к PCI, не выключая прерывания устройства и не меняя
/// его вектор. После записи читаем адрес обратно, чтобы проверить маршрут.
pub fn retarget_msi(dev: &PciDevice, msg: crate::interrupts::msi::MsiMessage) -> bool {
    let Some(cap) = find_capability(dev, 0x05) else { return false };
    let (b, d, f) = (dev.bus, dev.dev, dev.func);
    let control = read32(b, d, f, cap) >> 16;
    let wide = control & (1 << 7) != 0;
    let Some(data) = cap.checked_add(if wide { 12 } else { 8 }) else { return false };
    if control & 1 == 0 || read32(b, d, f, data) & 0xFFFF != msg.data {
        return false;
    }
    let reg = cap + 4;
    write32(b, d, f, reg, msg.address as u32);
    read32(b, d, f, reg) == msg.address as u32
}

/// WP13.2.5: физический адрес записи 0 таблицы MSI-X (capability
/// 0x11): BIR в битах 2:0 dword cap+4, смещение таблицы в битах 31:3.
/// `None` — MSI-X capability нет или BAR таблицы не memory.
/// Запись таблицы пишет вызывающий (он отображает страницу таблицы).
pub fn msix_table_entry(dev: &PciDevice) -> Option<u64> {
    let cap = find_capability(dev, 0x11)?;
    let table = read32(dev.bus, dev.dev, dev.func, cap + 4);
    let bir = (table & 0x7) as u8;
    let offset = u64::from(table & !0x7);
    mmio_bar(dev, bir).map(|bar| bar + offset)
}

/// WP13.2.5: MSI-X Enable / Function Mask в Message Control
/// (биты 15/14 слова cap+2) и отключение INTx при включении.
/// false — MSI-X capability нет.
pub fn msix_control(dev: &PciDevice, enable: bool, function_mask: bool) -> bool {
    let Some(cap) = find_capability(dev, 0x11) else { return false };
    let (b, d, f) = (dev.bus, dev.dev, dev.func);
    let header = read32(b, d, f, cap);
    let mut control = header >> 16;
    control &= !(0b11 << 14);
    if function_mask {
        control |= 1 << 14;
    }
    if enable {
        control |= 1 << 15;
    }
    write32(b, d, f, cap, (header & 0xFFFF) | (control << 16));
    if enable {
        let cmd = read32(b, d, f, 0x04);
        write32(b, d, f, 0x04, cmd | (1 << 10));
    }
    true
}

/// Счётчик найденных устройств (для лога загрузки).
pub fn count() -> u32 {
    let mut n = 0;
    for dev in 0..32u8 {
        for func in 0..8u8 {
            let id = read32(0, dev, func, 0);
            if id == 0xFFFF_FFFF || id == 0 {
                if func == 0 {
                    break;
                }
                continue;
            }
            n += 1;
        }
    }
    n
}

/// Самотест: PCI работает (хотя бы шина отвечает). Возвращает число устройств.
pub fn self_test() -> Result<&'static str, &'static str> {
    count();
    // AHCI не обязателен в смоук-окружении — просто проверяем, что конфиг
    // читается (нет плавающей шины 0xFFFFFFFF у device 0).
    let d0 = read32(0, 0, 0, 0);
    if d0 == 0xFFFF_FFFF {
        return Err("pci: bus 0 unreadable");
    }
    Ok("pci: config space OK")
}
