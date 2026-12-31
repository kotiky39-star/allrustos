//! UART 16550 на COM1 (0x3F8): журнал ядра и резервный канал ввода.
//!
//! Весь вывод консоли дублируется сюда (QEMU: `-serial stdio`), поэтому
//! систему можно наблюдать и без графического окна. Принятые байты
//! передаются в драйвер клавиатуры как нажатия клавиш.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::port::Port;
use crate::sync::{SpinLock, SpinLockGuard};

const COM1: u16 = 0x3F8;

struct Uart {
    data: Port<u8>,
    ier: Port<u8>,
    fcr: Port<u8>,
    lcr: Port<u8>,
    mcr: Port<u8>,
    lsr: Port<u8>,
    scratch: Port<u8>,
}

// SAFETY: порты 0x3F8..0x3FF — стандартный UART COM1, им управляет только этот модуль.
const UART: Uart = unsafe {
    Uart {
        data: Port::new(COM1),
        ier: Port::new(COM1 + 1),
        fcr: Port::new(COM1 + 2),
        lcr: Port::new(COM1 + 3),
        mcr: Port::new(COM1 + 4),
        lsr: Port::new(COM1 + 5),
        scratch: Port::new(COM1 + 7),
    }
};

static PRESENT: AtomicBool = AtomicBool::new(false);
static LOCK: SpinLock<()> = SpinLock::new("serial", ());

/// Настраивает COM1: 115200 бод, 8N1, FIFO.
pub fn init() {
    UART.ier.write(0x00);
    UART.lcr.write(0x80);
    UART.data.write(0x01);
    UART.ier.write(0x00);
    UART.lcr.write(0x03);
    UART.fcr.write(0xC7);
    UART.mcr.write(0x0B);
    UART.scratch.write(0x5A);
    PRESENT.store(UART.scratch.read() == 0x5A, Ordering::Relaxed);
}

/// Есть ли UART.
pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

fn put_raw(byte: u8) {
    let mut spins = 0u32;
    while UART.lsr.read() & 0x20 == 0 {
        spins += 1;
        if spins > 100_000 {
            return;
        }
    }
    UART.data.write(byte);
}

/// Последнее ограниченное сообщение по COM1 без замка и записи в журнал.
pub(crate) fn crash_notice(bytes: &[u8]) {
    if present() {
        for &b in bytes { put_raw(b); }
        put_raw(b'\r');
        put_raw(b'\n');
    }
}

/// Пишет строку (`\n` -> `\r\n`).
pub fn write_str(s: &str) {
    write_bytes(s.as_bytes());
}

/// Пишет байты (`\n` -> `\r\n`).
pub fn write_bytes(bytes: &[u8]) {
    let _guard = LOCK.lock();
    write_bytes_locked(bytes);
}

/// Берёт замок serial на всю форматированную строку.
///
/// Порядок замков — `console -> serial` (аудит WP1.1e в `sync.rs`):
/// вызывающий из консоли сначала держит `CONSOLE`. Пока замок взят,
/// писать можно только через [`write_bytes_locked`].
pub(crate) fn lock() -> SpinLockGuard<'static, ()> {
    LOCK.lock()
}

/// Пишет байты (`\n` -> `\r\n`); вызывающий уже держит замок из [`lock`].
pub(crate) fn write_bytes_locked(bytes: &[u8]) {
    // WP3.3: копия журнала в кольцевой буфер — хвост попадает в дамп при панике.
    crate::crashdump::klog_append(bytes);
    if !present() {
        return;
    }
    for &b in bytes {
        if b == b'\n' {
            put_raw(b'\r');
        }
        put_raw(b);
    }
}

/// Принудительно освобождает замок (путь паники).
///
/// # Safety
/// Владелец замка больше не продолжит работу.
pub unsafe fn force_unlock() {
    // SAFETY: инвариант функции.
    unsafe { LOCK.force_unlock() };
}

/// Включает прерывание «данные приняты» (IRQ4).
pub fn enable_rx_interrupts() {
    if present() {
        UART.ier.write(0x01);
    }
}

/// Обработчик IRQ4: передаёт принятые байты драйверу клавиатуры.
pub fn on_irq() {
    let mut budget = 64;
    while UART.lsr.read() & 0x01 != 0 && budget > 0 {
        let byte = UART.data.read();
        crate::keyboard::push_serial_byte(byte);
        budget -= 1;
    }
}

struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Замок уже взят в print_fmt на весь формат.
        write_bytes_locked(s.as_bytes());
        Ok(())
    }
}

/// Форматированный вывод только в serial.
///
/// Замок держится на весь формат, а не на каждый кусок `write_str`:
/// иначе вывод другого CPU вклинивается между полями строки (livepatch
/// drain против shell: `drain complete for livepatch: sleeper pid ...`).
/// Без аллокаций — путь безопасен до инициализации кучи и в панике,
/// где замок снимается `force_unlock`, а куча может быть занята.
pub fn print_fmt(args: fmt::Arguments) {
    let _guard = LOCK.lock();
    let _ = SerialWriter.write_fmt(args);
}

#[macro_export]
macro_rules! serial_println {
    () => { $crate::serial::write_str("\n") };
    ($($arg:tt)*) => { $crate::serial::print_fmt(format_args!("{}\n", format_args!($($arg)*))) };
}
