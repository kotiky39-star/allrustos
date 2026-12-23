//! Часы реального времени CMOS (MC146818, порты 0x70/0x71).

use crate::arch::port::Port;
use crate::sync::SpinLock;

// SAFETY: 0x70/0x71 — индекс и данные CMOS, используются только этим модулем.
const INDEX: Port<u8> = unsafe { Port::new(0x70) };
// SAFETY: см. выше.
const DATA: Port<u8> = unsafe { Port::new(0x71) };

static LOCK: SpinLock<()> = SpinLock::new("rtc", ());

mod calendar;
pub use calendar::DateTime;

fn read_reg(reg: u8) -> u8 {
    INDEX.write(reg);
    DATA.read()
}

fn read_clock() -> Option<DateTime> {
    let century = crate::acpi::info().map_or(0, |info| info.century_reg);
    calendar::sample(century, read_reg)
}

pub fn now() -> DateTime {
    try_now().unwrap_or_default()
}

/// Сохраняет отличие неудачного чтения от настоящей календарной даты.
pub(crate) fn try_now() -> Option<DateTime> {
    let _guard = LOCK.lock();
    read_clock()
}

/// Только после halt_others с IF=0: владелец LOCK может быть остановлен.
pub(crate) fn crash_time() -> u64 {
    read_clock().map_or(0, DateTime::pack)
}
