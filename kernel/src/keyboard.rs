//! Клавиатура PS/2: контроллер i8042 (порты 0x60/0x64), прерывание IRQ1.
//!
//! Обработчик прерывания читает скан-код (набор 1: контроллер транслирует
//! набор 2), декодирует его по раскладке US с учётом Shift, Ctrl, Alt,
//! CapsLock, NumLock и префикса 0xE0 и кладёт событие нажатия или отпускания
//! в кольцевую очередь фиксированного размера (без выделения памяти в IRQ).
//! Потребители (shell, tty) блокируются в планировщике до прихода события.
//!
//! Байты с COM1 тоже превращаются в события (режим `make run-nographic`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

/// Клавиша.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// Печатный символ или управляющий код (Ctrl+буква -> 1..=26).
    Char(u8),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    Function(u8),
    Shift,
    Ctrl,
    Alt,
    CapsLock,
    NumLock,
    ScrollLock,
    Super,
    Menu,
    Unknown,
}

/// Состояние модификаторов.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub caps_lock: bool,
    pub num_lock: bool,
}

/// Событие клавиатуры.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub key: Key,
    pub pressed: bool,
    pub modifiers: Modifiers,
    pub scancode: u8,
    pub extended: bool,
    pub tty_layout_toggle: bool,
}

const EMPTY_EVENT: KeyEvent =
    KeyEvent { key: Key::Unknown, pressed: false, modifiers: Modifiers { shift: false, ctrl: false, alt: false, caps_lock: false, num_lock: false }, scancode: 0, extended: false, tty_layout_toggle: false };

/// Раскладка US без Shift (индекс — скан-код набора 1).
const NORMAL: [u8; 0x3A] = [
    0, 0, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 0, 0, //
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', 0, 0, b'a', b's', //
    b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\', b'z', b'x', b'c', b'v', //
    b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

/// Раскладка US с Shift.
const SHIFTED: [u8; 0x3A] = [
    0, 0, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 0, 0, //
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', 0, 0, b'A', b'S', //
    b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|', b'Z', b'X', b'C', b'V', //
    b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];

/// Цифровой блок 0x47..=0x53 при включённом NumLock.
const KEYPAD: [u8; 13] = [b'7', b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1', b'2', b'3', b'0', b'.'];

const QUEUE_CAPACITY: usize = 128;

struct Queue {
    events: [KeyEvent; QUEUE_CAPACITY],
    head: usize,
    len: usize,
}

impl Queue {
    fn push(&mut self, event: KeyEvent) -> bool {
        if self.len == QUEUE_CAPACITY {
            return false;
        }
        self.events[(self.head + self.len) % QUEUE_CAPACITY] = event;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<KeyEvent> {
        if self.len == 0 {
            return None;
        }
        let event = self.events[self.head];
        self.head = (self.head + 1) % QUEUE_CAPACITY;
        self.len -= 1;
        Some(event)
    }
}

struct Decoder {
    extended: bool,
    pause_skip: u8,
    left_shift: bool,
    right_shift: bool,
    left_ctrl: bool,
    right_ctrl: bool,
    left_alt: bool,
    right_alt: bool,
    caps_lock: bool,
    num_lock: bool,
}

impl Decoder {
    fn modifiers(&self) -> Modifiers {
        Modifiers {
            shift: self.left_shift || self.right_shift,
            ctrl: self.left_ctrl || self.right_ctrl,
            alt: self.left_alt || self.right_alt,
            caps_lock: self.caps_lock,
            num_lock: self.num_lock,
        }
    }

    fn char_for(&self, code: u8) -> u8 {
        let normal = NORMAL[code as usize];
        let shifted = SHIFTED[code as usize];
        let shift = self.left_shift || self.right_shift;
        if normal.is_ascii_lowercase() {
            if shift ^ self.caps_lock { shifted } else { normal }
        } else if shift {
            shifted
        } else {
            normal
        }
    }

    fn decode(&mut self, scancode: u8) -> Option<KeyEvent> {
        if self.pause_skip > 0 {
            self.pause_skip -= 1;
            return None;
        }
        match scancode {
            0xE0 => {
                self.extended = true;
                return None;
            }
            0xE1 => {
                self.pause_skip = 5;
                return None;
            }
            0x00 | 0xEE | 0xFA | 0xFE | 0xFF => return None,
            _ => {}
        }
        let extended = core::mem::take(&mut self.extended);
        let pressed = scancode & 0x80 == 0;
        let code = scancode & 0x7F;
        let key = if extended {
            match code {
                0x1C => Key::Enter,
                0x1D => Key::Ctrl,
                0x35 => Key::Char(b'/'),
                0x38 => Key::Alt,
                0x47 => Key::Home,
                0x48 => Key::Up,
                0x49 => Key::PageUp,
                0x4B => Key::Left,
                0x4D => Key::Right,
                0x4F => Key::End,
                0x50 => Key::Down,
                0x51 => Key::PageDown,
                0x52 => Key::Insert,
                0x53 => Key::Delete,
                0x5B | 0x5C => Key::Super,
                0x5D => Key::Menu,
                0x2A | 0x36 => return None,
                _ => Key::Unknown,
            }
        } else {
            match code {
                0x01 => Key::Escape,
                0x0E => Key::Backspace,
                0x0F => Key::Tab,
                0x1C => Key::Enter,
                0x1D => Key::Ctrl,
                0x2A | 0x36 => Key::Shift,
                0x38 => Key::Alt,
                0x3A => Key::CapsLock,
                0x45 => Key::NumLock,
                0x46 => Key::ScrollLock,
                0x3B..=0x44 => Key::Function(code - 0x3A),
                0x57 => Key::Function(11),
                0x58 => Key::Function(12),
                0x47..=0x53 if self.num_lock => Key::Char(KEYPAD[(code - 0x47) as usize]),
                0x47 => Key::Home,
                0x48 => Key::Up,
                0x49 => Key::PageUp,
                0x4A => Key::Char(b'-'),
                0x4B => Key::Left,
                0x4D => Key::Right,
                0x4E => Key::Char(b'+'),
                0x4F => Key::End,
                0x50 => Key::Down,
                0x51 => Key::PageDown,
                0x52 => Key::Insert,
                0x53 => Key::Delete,
                c if (c as usize) < NORMAL.len() && NORMAL[c as usize] != 0 => Key::Char(self.char_for(c)),
                _ => Key::Unknown,
            }
        };
        let before = self.modifiers();
        match key {
            Key::Shift => {
                if code == 0x2A {
                    self.left_shift = pressed;
                } else {
                    self.right_shift = pressed;
                }
            }
            Key::Ctrl => {
                if extended {
                    self.right_ctrl = pressed;
                } else {
                    self.left_ctrl = pressed;
                }
            }
            Key::Alt => {
                if extended {
                    self.right_alt = pressed;
                } else {
                    self.left_alt = pressed;
                }
            }
            Key::CapsLock if pressed => self.caps_lock = !self.caps_lock,
            Key::NumLock if pressed => self.num_lock = !self.num_lock,
            _ => {}
        }
        let modifiers = self.modifiers();
        let key = match key {
            Key::Char(c) if modifiers.ctrl && c.is_ascii_alphabetic() => Key::Char(c.to_ascii_lowercase() & 0x1F),
            other => other,
        };
        let tty_layout_toggle = pressed && !modifiers.ctrl
            && modifiers.alt && modifiers.shift && !(before.alt && before.shift)
            && matches!(key, Key::Alt | Key::Shift);
        Some(KeyEvent { key, pressed, modifiers, scancode, extended, tty_layout_toggle })
    }
}

struct Keyboard {
    decoder: Decoder,
    queue: Queue,
    serial_state: u8,
    serial_param: u8,
}

static KEYBOARD: SpinLock<Keyboard> = SpinLock::new(
    "keyboard",
    Keyboard {
        decoder: Decoder {
            extended: false,
            pause_skip: 0,
            left_shift: false,
            right_shift: false,
            left_ctrl: false,
            right_ctrl: false,
            left_alt: false,
            right_alt: false,
            caps_lock: false,
            num_lock: true,
        },
        queue: Queue { events: [EMPTY_EVENT; QUEUE_CAPACITY], head: 0, len: 0 },
        serial_state: 0,
        serial_param: 0,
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

// Физические клавиши PS/2 set 1. Ctrl-команды, Alt-сочетания и COM1
// не преобразуются; CapsLock применяется только к буквам.
pub(crate) fn text_char(event: KeyEvent, ascii: u8, russian: bool) -> char {
    if !russian || event.modifiers.ctrl || event.modifiers.alt || event.extended {
        return char::from(ascii);
    }
    let code = event.scancode;
    let letter = match code {
        0x10..=0x1B => "йцукенгшщзхъ".chars().nth((code - 0x10) as usize),
        0x1E..=0x28 => "фывапролджэ".chars().nth((code - 0x1E) as usize),
        0x2C..=0x34 => "ячсмитьбю".chars().nth((code - 0x2C) as usize),
        0x29 => Some('ё'),
        _ => None,
    };
    if let Some(ch) = letter {
        return if event.modifiers.shift ^ event.modifiers.caps_lock {
            ch.to_uppercase().next().unwrap_or(ch)
        } else {
            ch
        };
    }
    match (code, event.modifiers.shift) {
        (0x03, true) => '"',
        (0x04, true) => '№',
        (0x05, true) => ';',
        (0x07, true) => ':',
        (0x08, true) => '?',
        (0x2B, true) => '/',
        (0x35, false) if ascii == b'/' => '.',
        (0x35, true) if ascii == b'?' => ',',
        _ => char::from(ascii),
    }
}

// Separate from the canonical TTY. Accessed during an actual GUI enqueue
// under the same WINDOWS lock as focus and the event queue.
static GUI_RUSSIAN: AtomicBool = AtomicBool::new(false);

fn gui_packet(event: KeyEvent) -> u64 {
    use abi::sys::{EV_KEY, key_event};
    if event.tty_layout_toggle {
        GUI_RUSSIAN.fetch_xor(true, Ordering::Relaxed);
    }
    let ch = match event.key {
        Key::Char(c) => c,
        Key::Enter => 13,
        Key::Backspace => 8,
        Key::Tab => 9,
        Key::Escape => 27,
        _ => 0,
    };
    let legacy = (EV_KEY << 56)
        | ((event.scancode as u64) << 16)
        | ((event.modifiers.alt as u64) << 11)
        | ((event.modifiers.shift as u64) << 10)
        | ((event.modifiers.ctrl as u64) << 9)
        | ((event.pressed as u64) << 8)
        | (ch as u64);
    if event.pressed && matches!(event.key, Key::Char(c) if c.is_ascii_graphic())
        && GUI_RUSSIAN.load(Ordering::Relaxed)
    {
        let translated = text_char(event, ch, true);
        if translated != char::from(ch) {
            return key_event::with_scalar(legacy, translated);
        }
    }
    legacy
}

/// Доставка клавиши. Порядок: глобальный Ctrl+C -> окно userland в фокусе
/// (EV_KEY в его очередь) -> глобальная очередь для shell/tty.
fn deliver(event: KeyEvent) {
    // C1: если пользователь начинает печатать, возвращаем консоль к живому выводу.
    // Это позволяет набирать команды, не прокручивая вниз вручную.
    if event.pressed {
        match event.key {
            Key::Char(c) if c >= 0x20 => { crate::console::reset_view_if_scrolled(); }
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
    if event.pressed && event.key == Key::Char(3) && crate::process::interrupt_foreground() {
        return;
    }
    // E2b: Decide focus, layout transition and enqueue as one operation.
    // No target means the original event still goes to canonical TTY/shell.
    if window::post_focused_key(|| gui_packet(event)) {
        return;
    }
    EVENTS.fetch_add(1, Ordering::Relaxed);
    if !KEYBOARD.lock().queue.push(event) {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    crate::scheduler::wake_keyboard_waiters();
}

fn serial_event(key: Key, ctrl: bool) -> KeyEvent {
    let modifiers = Modifiers { ctrl, ..KEYBOARD.lock().decoder.modifiers() };
    KeyEvent { key, pressed: true, modifiers, scancode: 0, extended: false, tty_layout_toggle: false }
}

/// Преобразует байт с COM1 в событие клавиатуры (обрабатывает ESC-последовательности стрелок).
pub fn push_serial_byte(byte: u8) {
    let (state, param) = {
        let kb = KEYBOARD.lock();
        (kb.serial_state, kb.serial_param)
    };
    let set_state = |s: u8, p: u8| {
        let mut kb = KEYBOARD.lock();
        kb.serial_state = s;
        kb.serial_param = p;
    };
    match state {
        1 => {
            if byte == b'[' || byte == b'O' {
                set_state(2, 0);
                return;
            }
            set_state(0, 0);
            deliver(serial_event(Key::Escape, false));
            push_serial_byte(byte);
            return;
        }
        2 => {
            set_state(0, 0);
            let key = match byte {
                b'A' => Key::Up,
                b'B' => Key::Down,
                b'C' => Key::Right,
                b'D' => Key::Left,
                b'H' => Key::Home,
                b'F' => Key::End,
                b'0'..=b'9' => {
                    set_state(3, byte);
                    return;
                }
                _ => return,
            };
            deliver(serial_event(key, false));
            return;
        }
        3 => {
            if byte.is_ascii_digit() {
                return;
            }
            set_state(0, 0);
            if byte == b'~' {
                let key = match param {
                    b'1' | b'7' => Key::Home,
                    b'2' => Key::Insert,
                    b'3' => Key::Delete,
                    b'4' | b'8' => Key::End,
                    b'5' => Key::PageUp,
                    b'6' => Key::PageDown,
                    _ => return,
                };
                deliver(serial_event(key, false));
            }
            return;
        }
        _ => {}
    }
    let event = match byte {
        0x1B => {
            set_state(1, 0);
            return;
        }
        b'\r' | b'\n' => serial_event(Key::Enter, false),
        0x7F | 0x08 => serial_event(Key::Backspace, false),
        b'\t' => serial_event(Key::Tab, false),
        0x01..=0x1A => serial_event(Key::Char(byte), true),
        0x20..=0x7E => serial_event(Key::Char(byte), false),
        _ => return,
    };
    deliver(event);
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
                    if crate::scheduler::current_killed() {
                        cpu::irq_restore(irq);
                        return None;
                    }
                    crate::scheduler::block_on_keyboard();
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
