//! Программируемый интервальный таймер i8254.
//!
//! Канал 2 (с управлением воротами через порт 0x61) служит эталоном для
//! калибровки таймера LAPIC; канал 0 — резервный системный таймер (IRQ0),
//! если LAPIC недоступен.

use crate::arch::port::Port;

/// Частота входа PIT, Гц.
pub const FREQUENCY: u32 = 1_193_182;

// SAFETY: 0x40/0x42/0x43 — каналы и регистр команд i8254, 0x61 — ворота канала 2
// (порт B системного контроллера); используются только этим модулем.
const CHANNEL0: Port<u8> = unsafe { Port::new(0x40) };
// SAFETY: см. выше.
const CHANNEL2: Port<u8> = unsafe { Port::new(0x42) };
// SAFETY: см. выше.
const COMMAND: Port<u8> = unsafe { Port::new(0x43) };
// SAFETY: см. выше.
const GATE: Port<u8> = unsafe { Port::new(0x61) };

/// Запускает канал 0 в режиме 3 (меандр) с частотой `hz`.
pub fn start_periodic(hz: u32) {
    let divisor = (FREQUENCY / hz).clamp(1, 0xFFFF);
    COMMAND.write(0x36);
    CHANNEL0.write(divisor as u8);
    CHANNEL0.write((divisor >> 8) as u8);
}

/// Запускает одноразовый отсчёт `ms` миллисекунд на канале 2 (ms <= 50).
pub fn start_oneshot(ms: u32) {
    let count = (FREQUENCY / 1000 * ms.min(50)).min(0xFFFF);
    let gate = GATE.read();
    GATE.write((gate & !0x02) | 0x01);
    COMMAND.write(0b1011_0000);
    CHANNEL2.write(count as u8);
    CHANNEL2.write((count >> 8) as u8);
}

/// Одноразовый отсчёт `us` микросекунд на канале 2 (us <= 50000).
pub fn start_oneshot_us(us: u32) {
    let count = ((FREQUENCY as u64 * us as u64) / 1_000_000).min(0xFFFF) as u32;
    let gate = GATE.read();
    GATE.write((gate & !0x02) | 0x01);
    COMMAND.write(0b1011_0000);
    CHANNEL2.write(count as u8);
    CHANNEL2.write((count >> 8) as u8);
}
/// Ждёт окончания отсчёта канала 2. false — таймаут (нет PIT).
pub fn wait_oneshot() -> bool {
    let mut spins = 0u64;
    while GATE.read() & 0x20 == 0 {
        spins += 1;
        if spins > 200_000_000 {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}
