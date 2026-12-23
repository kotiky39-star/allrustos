//! Клавиатура PS/2: контроллер i8042 (порты 0x60/0x64), прерывание IRQ1.
//!
//! Обработчик прерывания читает скан-код (набор 1: контроллер транслирует
//! набор 2), декодирует его по раскладке EN/RU с учётом Shift, Ctrl, Alt,
//! CapsLock, NumLock и префикса 0xE0 и кладёт событие нажатия или отпускания
//! в кольцевую очередь фиксированного размера (без выделения памяти в IRQ).
//! Потребители (shell, tty) блокируются в планировщике до прихода события.
//!
//! Байты с COM1 тоже превращаются в события (режим `make run-nographic`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::cpu;
use crate::arch::port::Port;
use crate::sync::SpinLock;
use crate::window;

// SAFETY: 0x60 (данные) и 0x64 (статус/команды) — порты контроллера i8042,
// ими управляет только этот модуль.
const DATA: Port<u8> = unsafe { Port::new(0x60) };
// SAFETY: см. выше.
const STATUS: Port<u8> = unsafe { Port::new(0x64) };

const STATUS_OUTPUT_FULL: u8 = 1 << 0;
const STATUS_INPUT_FULL: u8 = 1 << 1;
const STATUS_AUX_DATA: u8 = 1 << 5;

mod check;
mod decode;
pub use check::self_test;
pub(crate) mod line;
pub use decode::Key;
use decode::{Decoder, KeyEvent, Modifiers, SerialDecoder};

const EMPTY_EVENT: KeyEvent =
    KeyEvent { key: Key::Unknown, pressed: false, modifiers: Modifiers { shift: false, ctrl: false, alt: false, caps_lock: false, num_lock: false }, scancode: 0 };

const QUEUE_CAPACITY: usize = 128;

struct Queue {
    events: [KeyEvent; QUEUE_CAPACITY],
    head: usize,
    len: usize,
    #[cfg(feature = "wp132-console-batch")] ingress: console_batch::Ingress<QUEUE_CAPACITY>,
}
impl Queue {
    fn push(&mut self, event: KeyEvent) -> bool {
        if self.len == QUEUE_CAPACITY {
            return false;
        }
        self.events[(self.head + self.len) % QUEUE_CAPACITY] = event; #[cfg(feature = "wp132-console-batch")] { self.ingress.clear_slot((self.head + self.len) % QUEUE_CAPACITY); }
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<KeyEvent> {
        if self.len == 0 {
            return None;
        }
        let event = self.events[self.head]; #[cfg(feature = "wp132-console-batch")] { self.ingress.clear_slot(self.head); }
        self.head = (self.head + 1) % QUEUE_CAPACITY;
        self.len -= 1;
        Some(event)
    }
}

struct Keyboard {
    decoder: Decoder,
    queue: Queue,
    serial: SerialDecoder,
}

static KEYBOARD: SpinLock<Keyboard> = SpinLock::new(
    "keyboard",
    Keyboard {
        decoder: Decoder::new(),
        queue: Queue { events: [EMPTY_EVENT; QUEUE_CAPACITY], head: 0, len: 0, #[cfg(feature = "wp132-console-batch")] ingress: console_batch::Ingress::new() },
        serial: SerialDecoder::new(),
    },
);

static SCANCODES: AtomicU64 = AtomicU64::new(0);
static EVENTS: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);

fn wait_input_empty() -> bool {
    for _ in 0..200_000 {
        if STATUS.read() & STATUS_INPUT_FULL == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_output_full() -> bool {
    for _ in 0..2_000_000 {
        if STATUS.read() & STATUS_OUTPUT_FULL != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn command(cmd: u8) {
    wait_input_empty();
    STATUS.write(cmd);
}

fn write_data(byte: u8) {
    wait_input_empty();
    DATA.write(byte);
}

fn read_data() -> Option<u8> {
    if wait_output_full() { Some(DATA.read()) } else { None }
}

fn flush() {
    for _ in 0..64 {
        if STATUS.read() & STATUS_OUTPUT_FULL == 0 {
            break;
        }
        DATA.read();
    }
}

/// Инициализирует контроллер и клавиатуру, разрешает IRQ1.
pub fn init() -> Result<&'static str, &'static str> {
    command(0xAD);
    command(0xA7);
    flush();
    command(0x20);
    let mut config = read_data().ok_or("no i8042 controller")?;
    config &= !(0x01 | 0x02 | 0x10);
    config |= 0x40;
    command(0x60);
    write_data(config);
    command(0xAA);
    if read_data() != Some(0x55) {
        return Err("i8042 self-test failed");
    }
    command(0x60);
    write_data(config);
    command(0xAB);
    let port_ok = read_data() == Some(0x00);
    command(0xAE);
    write_data(0xFF);
    let reset_ok = read_data() == Some(0xFA) && read_data() == Some(0xAA);
    write_data(0xF4);
    let _ = read_data();
    config |= 0x01;
    command(0x60);
    write_data(config);
    flush();
    crate::interrupts::unmask_irq(crate::interrupts::IRQ_KEYBOARD);
    // Мышь инициализируем здесь же: общий контроллер i8042, прерывания ещё
    // запрещены, поэтому опрос безопасен.
    match crate::mouse::init() {
        Ok(msg) => crate::println!("\x1b[32m[ OK ]\x1b[0m PS/2 mouse: {}", msg),
        Err(e) => crate::println!("\x1b[33m[warn]\x1b[0m PS/2 mouse: {}", e),
    }
    Ok(match (port_ok, reset_ok) {
        (true, true) => "self-test OK, keyboard reset OK, scancode set 1 (translated)",
        (true, false) => "self-test OK, keyboard did not answer reset",
        _ => "self-test OK, port 1 test failed",
    })
}

/// Обработчик IRQ1.
pub fn on_irq() {
    let status = STATUS.read();
    if status & STATUS_OUTPUT_FULL == 0 {
        return;
    }
    if status & STATUS_AUX_DATA != 0 {
        // Байт мыши: его заберёт обработчик IRQ12, буфер не трогаем.
        return;
    }
    let scancode = DATA.read();
    SCANCODES.fetch_add(1, Ordering::Relaxed);
    let event = KEYBOARD.lock().decoder.decode(scancode);
    if let Some(event) = event {
        deliver(event);
    }
}

/// Доставка клавиши. Порядок: глобальный Ctrl+C -> окно userland в фокусе
/// (EV_KEY в его очередь) -> глобальная очередь для shell/tty.
fn deliver(event: KeyEvent) {
    // C1: если пользователь начинает печатать, возвращаем консоль к живому выводу.
    // Это позволяет набирать команды, не прокручивая вниз вручную.
    if event.pressed {
        match event.key {
            Key::Char(c) if !c.is_control() => { crate::console::reset_view_if_scrolled(); }
            Key::Enter | Key::Backspace | Key::Tab => { crate::console::reset_view_if_scrolled(); }
            _ => {}
        }
    }
    // E4: Alt+Tab — цикл по видимым окнам, до маршрутизации клавиши.
    if event.pressed && event.modifiers.alt && event.key == Key::Tab {
        crate::window::cycle_focus();
        return;
    }
    // Ctrl+C глобально предлагается процессу переднего плана ДО маршрутизации.
    if event.pressed && event.key == Key::Char('\x03') && crate::process::interrupt_foreground() {
        return;
    }
    // E2b: фокус на userland-окне -> клавиша в его очередь, shell не будим.
    if let Some(fid) = window::focused_id() {
        if window::with_window(fid, |w| w.owner_pid).unwrap_or(0) != 0 {
            window::post_event(fid, event.packed());
            return;
        }
    }
    EVENTS.fetch_add(1, Ordering::Relaxed);
    if !KEYBOARD.lock().queue.push(event) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    crate::scheduler::wake_keyboard_waiters();
}

/// Возвращает текущую раскладку PS/2 для строки состояния.
pub fn layout() -> &'static str {
    KEYBOARD.lock().decoder.layout()
}

/// Окно и очередь клавиатуры не захватываются под замком декодера.
pub fn push_serial_byte(byte: u8) {
    let events = KEYBOARD.lock().serial.push(byte);
    for event in events.into_iter().flatten() {
        deliver(event);
    }
}

/// Ожидание нажатия клавиши (отпускания пропускаются).
/// Возвращает None, если текущую задачу попросили завершиться.
pub fn read_key_interruptible() -> Option<KeyEvent> {
    loop {
        let irq = cpu::irq_save();
        let event = KEYBOARD.lock().queue.pop();
        match event {
            Some(event) => {
                cpu::irq_restore(irq);
                if event.pressed {
                    return Some(event);
                }
            }
            None => {
                if crate::scheduler::is_running() {
                    #[cfg(not(feature = "wp132-console-read-park"))]
                    {
                        if crate::scheduler::current_killed() {
                            cpu::irq_restore(irq);
                            return None;
                        }
                        crate::scheduler::block_on_keyboard();
                    }
                    #[cfg(feature = "wp132-console-read-park")]
                    if !crate::scheduler::block_on_keyboard_if_empty(|| KEYBOARD.lock().queue.len == 0) {
                        cpu::irq_restore(irq);
                        return None;
                    }
                } else {
                    cpu::enable_and_hlt();
                    cpu::disable_interrupts();
                }
                cpu::irq_restore(irq);
            }
        }
    }
}

/// Блокирующее ожидание нажатия клавиши (для задач, которые нельзя убить, — shell).
pub fn read_key() -> KeyEvent {
    loop {
        if let Some(event) = read_key_interruptible() {
            return event;
        }
        crate::scheduler::yield_now();
    }
}

/// Счётчики: скан-коды, события, потерянные события.
pub fn stats() -> (u64, u64, u64) {
    (SCANCODES.load(Ordering::Relaxed), EVENTS.load(Ordering::Relaxed), DROPPED.load(Ordering::Relaxed))
}

#[cfg(feature = "wp132-console-batch")]
#[allow(dead_code, reason = "dormant console-only helper; no admitted transport caller")]
mod console_batch;

/// Fixed shell/TTY queue, intentionally not the legacy deliver/router. No
/// window, foreground signal, scheduler, input sampling or wake call here.
#[cfg(feature = "wp132-console-batch")]
#[allow(dead_code, reason = "no native producer is admitted by this opt-in")]
fn try_console_key_batch(
    batch: console_batch::layout::BootInput<'_>,
) -> Result<usize, console_batch::AdmissionError> {
    let mut keyboard = KEYBOARD.lock();
    let Queue { events, head, len, ingress } = &mut keyboard.queue;
    ingress.accept_boot(events, *head, len, batch)
}

/// Fixed console/TTY terminal helper, for the same serialized owner as
/// try_console_key_batch. No transport caller or wakeup is wired here.
#[cfg(feature = "wp132-console-batch")]
#[allow(dead_code, reason = "terminal owner is not yet attached to a native producer")]
fn retire_console_boot_source(
    source: console_batch::Source,
) -> Result<usize, console_batch::AdmissionError> {
    let mut keyboard = KEYBOARD.lock();
    let Queue { events, head, len, ingress } = &mut keyboard.queue;
    ingress.retire_accepted_boot(events, *head, len, source)
}
