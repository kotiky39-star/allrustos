//! ATA PIO: primary (0x1F0/0x3F6) и secondary (0x170/0x376), master и slave.
//!
//! Опрос без IRQ14/15: линии прерываний контроллера запрещены битом nIEN,
//! чтобы не спорить с LAPIC-таймером. Реализует `fat::BlockDevice`, поэтому
//! `FatFs::mount(ata::disk(0).unwrap())` работает и с MBR, и с «суперфлоппи».

use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use fat::{BlockDevice, DurableBlockDevice, FatError, FatTimestamp, Result, SECTOR_SIZE};

use crate::arch::port::{io_wait, Port};
use crate::sync::SpinLock;

const ST_ERR: u8 = 0x01;
const ST_DRQ: u8 = 0x08;
const ST_DF: u8 = 0x20;
const ST_BSY: u8 = 0x80;

const CMD_IDENTIFY: u8 = 0xEC;
const CMD_READ28: u8 = 0x20;
const CMD_WRITE28: u8 = 0x30;
const CMD_READ48: u8 = 0x24;
const CMD_WRITE48: u8 = 0x34;
const CMD_FLUSH: u8 = 0xE7;
const CMD_FLUSH48: u8 = 0xEA;

/// Один канал ATA. Порты фиксированы архитектурой, доступ сериализуется замком IO.
struct Bus {
    data: Port<u16>,
    feature: Port<u8>,
    count: Port<u8>,
    lba_lo: Port<u8>,
    lba_mid: Port<u8>,
    lba_hi: Port<u8>,
    drive: Port<u8>,
    status: Port<u8>,
    command: Port<u8>,
    control: Port<u8>,
}

impl Bus {
    const fn new(base: u16, ctrl: u16) -> Self {
        // SAFETY: base..base+7 и ctrl — стандартные регистры ATA-канала;
        // монопольный доступ гарантируется замком IO на время любой операции.
        unsafe {
            Bus {
                data: Port::new(base),
                feature: Port::new(base + 1),
                count: Port::new(base + 2),
                lba_lo: Port::new(base + 3),
                lba_mid: Port::new(base + 4),
                lba_hi: Port::new(base + 5),
                drive: Port::new(base + 6),
                status: Port::new(base + 7),
                command: Port::new(base + 7),
                control: Port::new(ctrl),
            }
        }
    }
}

static PRIMARY: Bus = Bus::new(0x1F0, 0x3F6);
static SECONDARY: Bus = Bus::new(0x170, 0x376);

/// Сериализует все обращения к контроллерам (в том числе из разных задач).
static IO: SpinLock<()> = SpinLock::new("ata", ());
/// Ёмкость в секторах, 0 = диска нет.
static SECTORS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// Бит 0 — присутствует, бит 1 — поддерживает LBA48.
static FLAGS: [AtomicU8; 4] = [const { AtomicU8::new(0) }; 4];
/// Модель диска из IDENTIFY (слова 27..46, байты переставлены).
static MODELS: SpinLock<[[u8; 40]; 4]> = SpinLock::new("ata-models", [[b' '; 40]; 4]);

fn bus_of(index: usize) -> &'static Bus {
    if index < 2 { &PRIMARY } else { &SECONDARY }
}

/// Пауза 400 нс: четыре чтения альтернативного статуса.
fn delay400(bus: &Bus) {
    for _ in 0..4 {
        let _ = bus.control.read();
        io_wait();
    }
}

fn select(bus: &Bus, slave: bool) {
    bus.drive.write(0xA0 | if slave { 0x10 } else { 0x00 });
    delay400(bus);
}

fn wait_not_busy(bus: &Bus) -> Result<()> {
    for _ in 0..2_000_000 {
        if bus.status.read() & ST_BSY == 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(FatError::Io)
}

fn wait_drq(bus: &Bus) -> Result<()> {
    for _ in 0..2_000_000 {
        let s = bus.status.read();
        if s & (ST_ERR | ST_DF) != 0 {
            return Err(FatError::Io);
        }
        if s & ST_BSY == 0 && s & ST_DRQ != 0 {
            return Ok(());
        }
        core::hint::spin_loop();
    }
    Err(FatError::Io)
}

/// IDENTIFY: определяет наличие, ёмкость и режим адресации.
fn identify(bus: &Bus, slave: bool) -> Option<(u64, bool, [u8; 40])> {
    select(bus, slave);
    bus.count.write(0);
    bus.lba_lo.write(0);
    bus.lba_mid.write(0);
    bus.lba_hi.write(0);
    bus.command.write(CMD_IDENTIFY);
    delay400(bus);

    // Статус 0 — на линии никого; 0xFF — «плавающая» шина без контроллера.
    let status = bus.status.read();
    if status == 0 || status == 0xFF {
        return None;
    }
    wait_not_busy(bus).ok()?;
    // Ненулевые сигнатуры в LBA-регистрах = ATAPI (0x14/0xEB) или SATA (0x3C/0xC3).
    if bus.lba_mid.read() != 0 || bus.lba_hi.read() != 0 {
        return None;
    }
    wait_drq(bus).ok()?;

    let mut w = [0u16; 256];
    for word in w.iter_mut() {
        *word = bus.data.read();
    }
    // Бит 15 слова 0 сброшен у ATA-устройств.
    if w[0] & 0x8000 != 0 {
        return None;
    }

    let mut model = [b' '; 40];
    for (i, word) in w[27..47].iter().enumerate() {
        model[i * 2] = (word >> 8) as u8;
        model[i * 2 + 1] = *word as u8;
    }
    let lba28 = (u64::from(w[61]) << 16) | u64::from(w[60]);
    let lba48_supported = w[83] & (1 << 10) != 0;
    if lba48_supported {
        let n = u64::from(w[100])
            | (u64::from(w[101]) << 16)
            | (u64::from(w[102]) << 32)
            | (u64::from(w[103]) << 48);
        if n > lba28 {
            return Some((n, true, model));
        }
    }
    if lba28 == 0 {
        return None;
    }
    Some((lba28, false, model))
}

/// Выставляет LBA и число секторов, затем отдаёт команду.
fn issue(bus: &Bus, slave: bool, lba: u64, lba48: bool, cmd48: u8, cmd28: u8) -> Result<()> {
    if lba48 {
        if lba >= 1u64 << 48 {
            return Err(FatError::Io);
        }
        bus.drive.write(0x40 | if slave { 0x10 } else { 0x00 });
        delay400(bus);
        // Сначала старшие байты (HOB), затем младшие.
        bus.count.write(0);
        bus.lba_lo.write((lba >> 24) as u8);
        bus.lba_mid.write((lba >> 32) as u8);
        bus.lba_hi.write((lba >> 40) as u8);
        bus.count.write(1);
        bus.lba_lo.write(lba as u8);
        bus.lba_mid.write((lba >> 8) as u8);
        bus.lba_hi.write((lba >> 16) as u8);
        bus.command.write(cmd48);
    } else {
        if lba >= 1u64 << 28 {
            return Err(FatError::Io);
        }
        bus.drive.write(0xE0 | if slave { 0x10 } else { 0x00 } | ((lba >> 24) & 0x0F) as u8);
        delay400(bus);
        bus.count.write(1);
        bus.lba_lo.write(lba as u8);
        bus.lba_mid.write((lba >> 8) as u8);
        bus.lba_hi.write((lba >> 16) as u8);
        bus.command.write(cmd28);
    }
    delay400(bus);
    wait_not_busy(bus)?;
    wait_drq(bus)
}

fn flush(bus: &Bus, lba48: bool) -> Result<()> {
    bus.command.write(if lba48 { CMD_FLUSH48 } else { CMD_FLUSH });
    delay400(bus);
    wait_not_busy(bus)?;
    if bus.status.read() & (ST_ERR | ST_DF) != 0 {
        return Err(FatError::Io);
    }
    Ok(())
}

/// Инициализация: сброс, nIEN, опрос четырёх устройств. Возвращает число найденных.
pub fn init() -> usize {
    let _io = IO.lock();
    let mut found = 0;

    for index in 0..4usize {
        let bus = bus_of(index);
        let slave = index % 2 == 1;
        // nIEN=1: работаем опросом, IRQ14/15 не поднимаем.
        if bus.status.read() == 0xFF {
            continue;
        }
        bus.control.write(0x02);
        bus.feature.write(0x00);

        match identify(bus, slave) {
            Some((sectors, lba48, model)) => {
                SECTORS[index].store(sectors, Ordering::Relaxed);
                FLAGS[index].store(0x01 | if lba48 { 0x02 } else { 0x00 }, Ordering::Release);
                MODELS.lock()[index] = model;
                found += 1;
            }
            None => {
                SECTORS[index].store(0, Ordering::Relaxed);
                FLAGS[index].store(0, Ordering::Release);
            }
        }
    }
    found
}

/// Диск, если он найден при инициализации.
pub fn disk(index: usize) -> Option<AtaDisk> {
    if index < 4 && FLAGS[index].load(Ordering::Acquire) & 0x01 != 0 {
        Some(AtaDisk { index: index as u8 })
    } else {
        None
    }
}

/// Описание диска: (модель, секторов, LBA48).
pub fn describe(index: usize) -> Option<(alloc::string::String, u64, bool)> {
    if index >= 4 || FLAGS[index].load(Ordering::Acquire) & 0x01 == 0 {
        return None;
    }
    let raw = MODELS.lock()[index];
    let model = core::str::from_utf8(&raw).unwrap_or("?").trim();
    Some((alloc::string::String::from(model), sectors(index), FLAGS[index].load(Ordering::Relaxed) & 0x02 != 0))
}

/// Ёмкость диска в секторах.
pub fn sectors(index: usize) -> u64 {
    SECTORS[index].load(Ordering::Relaxed)
}

/// Дескриптор диска для `fat::FatFs`. Лёгкий и копируемый: состояние — в статиках.
#[derive(Clone, Copy)]
pub struct AtaDisk {
    index: u8,
}

impl AtaDisk {
    #[cfg(feature = "wp163-root-observation")]
    pub(crate) const fn legacy_target(self) -> u8 { self.index }

    #[cfg(feature = "volume-inventory")]
    pub fn reported_lbas(self) -> u64 { sectors(usize::from(self.index)) }

    fn params(&self) -> (&'static Bus, bool, bool) {
        let i = usize::from(self.index);
        (bus_of(i), i % 2 == 1, FLAGS[i].load(Ordering::Acquire) & 0x02 != 0)
    }

}

/// WP3.3: принудительно освобождает замок каналов ATA (путь паники).
///
/// # Safety
/// Владелец замка больше не продолжит работу (остальные CPU остановлены).
pub unsafe fn force_unlock_io() {
    // SAFETY: инвариант функции.
    unsafe { IO.force_unlock() };
}

impl DurableBlockDevice for AtaDisk {
    fn flush_persistent(&mut self) -> Result<()> {
        let i = usize::from(self.index);
        if FLAGS[i].load(Ordering::Acquire) & 0x01 == 0 {
            return Err(FatError::Io);
        }
        let (bus, slave, lba48) = self.params();
        let _io = IO.lock();
        wait_not_busy(bus)?;
        select(bus, slave);
        wait_not_busy(bus)?;
        let status = bus.status.read();
        if status == 0 || status & (ST_BSY | ST_DRQ | ST_ERR | ST_DF) != 0 {
            return Err(FatError::Io);
        }
        flush(bus, lba48)?;
        let status = bus.status.read();
        if status == 0 || status & (ST_BSY | ST_DRQ | ST_ERR | ST_DF) != 0 {
            return Err(FatError::Io);
        }
        Ok(())
    }
}

impl BlockDevice for AtaDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        let (bus, slave, lba48) = self.params();
        let _io = IO.lock();
        issue(bus, slave, lba, lba48, CMD_READ48, CMD_READ28)?;
        for i in 0..SECTOR_SIZE / 2 {
            let w = bus.data.read();
            buf[i * 2] = w as u8;
            buf[i * 2 + 1] = (w >> 8) as u8;
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        let (bus, slave, lba48) = self.params();
        let _io = IO.lock();
        issue(bus, slave, lba, lba48, CMD_WRITE48, CMD_WRITE28)?;
        for i in 0..SECTOR_SIZE / 2 {
            let w = u16::from(buf[i * 2]) | (u16::from(buf[i * 2 + 1]) << 8);
            bus.data.write(w);
        }
        flush(bus, lba48)
    }

    fn timestamp(&self) -> FatTimestamp {
        let t = crate::rtc::now();
        FatTimestamp::new(t.year, t.month, t.day, t.hour, t.minute, t.second)
    }
}
