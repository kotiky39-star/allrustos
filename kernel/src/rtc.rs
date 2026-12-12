//! Часы реального времени CMOS (MC146818, порты 0x70/0x71).

use crate::arch::port::Port;
use crate::sync::SpinLock;

// SAFETY: 0x70/0x71 — индекс и данные CMOS, используются только этим модулем.
const INDEX: Port<u8> = unsafe { Port::new(0x70) };
// SAFETY: см. выше.
const DATA: Port<u8> = unsafe { Port::new(0x71) };

static LOCK: SpinLock<()> = SpinLock::new("rtc", ());

/// Календарные дата и время.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

fn read_reg(reg: u8) -> u8 {
    INDEX.write(reg);
    DATA.read()
}

fn snapshot(century_reg: u8) -> [u8; 7] {
    for _ in 0..1_000_000 {
        if read_reg(0x0A) & 0x80 == 0 {
            break;
        }
    }
    [
        read_reg(0x00),
        read_reg(0x02),
        read_reg(0x04),
        read_reg(0x07),
        read_reg(0x08),
        read_reg(0x09),
        if century_reg != 0 { read_reg(century_reg) } else { 0 },
    ]
}

fn from_bcd(v: u8) -> u8 {
    (v & 0x0F) + (v >> 4) * 10
}

/// Текущие дата и время (в часовом поясе, на который настроены часы).
pub fn now() -> DateTime {
    let century_reg = crate::acpi::info().map(|a| a.century_reg).unwrap_or(0);
    let _guard = LOCK.lock();
    let mut raw = snapshot(century_reg);
    for _ in 0..8 {
        let again = snapshot(century_reg);
        if again == raw {
            break;
        }
        raw = again;
    }
    let status_b = read_reg(0x0B);
    let binary = status_b & 0x04 != 0;
    let hour24 = status_b & 0x02 != 0;
    let conv = |v: u8| if binary { v } else { from_bcd(v) };
    let pm = raw[2] & 0x80 != 0;
    let mut hour = conv(raw[2] & 0x7F);
    if !hour24 {
        hour %= 12;
        if pm {
            hour += 12;
        }
    }
    let year2 = u16::from(conv(raw[5]));
    let year = if raw[6] != 0 {
        u16::from(conv(raw[6])) * 100 + year2
    } else if year2 < 70 {
        2000 + year2
    } else {
        1900 + year2
    };
    DateTime { year, month: conv(raw[4]), day: conv(raw[3]), hour, minute: conv(raw[1]), second: conv(raw[0]) }
}
