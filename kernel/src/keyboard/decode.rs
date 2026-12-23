//! Раскладки PS/2 и поток COM1. Без портов, замков и выделения памяти.

/// Клавиша.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// Печатный символ или управляющий код (Ctrl+буква -> 1..=26).
    Char(char),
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
}

impl KeyEvent {
    /// Один символ занимает ровно одно событие, даже при переполнении очереди.
    pub fn packed(self) -> u64 {
        let ch = match self.key {
            Key::Char(c) => c,
            Key::Enter => '\r',
            Key::Backspace => '\x08',
            Key::Tab => '\t',
            Key::Escape => '\x1b',
            _ => '\0',
        };
        (abi::sys::EV_KEY << 56)
            | ((self.scancode as u64) << 16)
            | ((self.modifiers.alt as u64) << 11)
            | ((self.modifiers.shift as u64) << 10)
            | ((self.modifiers.ctrl as u64) << 9)
            | ((self.pressed as u64) << 8)
            | abi::sys::key_text_bits(ch)
    }
}

/// Раскладка US без Shift (индекс — скан-код набора 1).
const NORMAL: [u8; 0x3A] = [
    0, 0, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 0, 0, //
    b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', 0, 0, b'a',
    b's', //
    b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\', b'z', b'x', b'c',
    b'v', //
    b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

/// Раскладка US с Shift.
const SHIFTED: [u8; 0x3A] = [
    0, 0, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 0, 0, //
    b'Q', b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', 0, 0, b'A',
    b'S', //
    b'D', b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|', b'Z', b'X', b'C',
    b'V', //
    b'B', b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];

/// Цифровой блок 0x47..=0x53 при включённом NumLock.
const KEYPAD: [u8; 13] = [
    b'7', b'8', b'9', b'-', b'4', b'5', b'6', b'+', b'1', b'2', b'3', b'0', b'.',
];

pub struct Decoder {
    russian: bool,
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
    pub const fn new() -> Self {
        Self {
            russian: false,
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
        }
    }

    pub fn layout(&self) -> &'static str {
        if self.russian { "RU" } else { "EN" }
    }

    fn modifiers(&self) -> Modifiers {
        Modifiers {
            shift: self.left_shift || self.right_shift,
            ctrl: self.left_ctrl || self.right_ctrl,
            alt: self.left_alt || self.right_alt,
            caps_lock: self.caps_lock,
            num_lock: self.num_lock,
        }
    }

    fn char_for(&self, code: u8) -> char {
        let mods = self.modifiers();
        // Ctrl+C/S/... остаются на физических клавишах в обеих раскладках.
        if self.russian && !mods.ctrl {
            let letter = match code {
                0x10..=0x1B => Some(
                    ['й', 'ц', 'у', 'к', 'е', 'н', 'г', 'ш', 'щ', 'з', 'х', 'ъ']
                        [(code - 0x10) as usize],
                ),
                0x1E..=0x28 => Some(
                    ['ф', 'ы', 'в', 'а', 'п', 'р', 'о', 'л', 'д', 'ж', 'э'][(code - 0x1E) as usize],
                ),
                0x29 => Some('ё'),
                0x2C..=0x34 => {
                    Some(['я', 'ч', 'с', 'м', 'и', 'т', 'ь', 'б', 'ю'][(code - 0x2C) as usize])
                }
                _ => None,
            };
            if let Some(c) = letter {
                return if mods.shift ^ mods.caps_lock {
                    c.to_uppercase().next().unwrap_or(c)
                } else {
                    c
                };
            }
            match code {
                0x02..=0x0B if mods.shift => {
                    return ['!', '"', '№', ';', '%', ':', '?', '*', '(', ')'][(code - 2) as usize];
                }
                0x2B if mods.shift => return '/',
                0x35 => return if mods.shift { ',' } else { '.' },
                _ => {}
            }
        }
        let normal = NORMAL[code as usize];
        if mods.shift ^ (mods.caps_lock && normal.is_ascii_lowercase()) {
            SHIFTED[code as usize] as char
        } else {
            normal as char
        }
    }

    pub fn decode(&mut self, scancode: u8) -> Option<KeyEvent> {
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
                0x35 => Key::Char('/'),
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
                0x47..=0x53 if self.num_lock => Key::Char(KEYPAD[(code - 0x47) as usize] as char),
                0x47 => Key::Home,
                0x48 => Key::Up,
                0x49 => Key::PageUp,
                0x4A => Key::Char('-'),
                0x4B => Key::Left,
                0x4D => Key::Right,
                0x4E => Key::Char('+'),
                0x4F => Key::End,
                0x50 => Key::Down,
                0x51 => Key::PageDown,
                0x52 => Key::Insert,
                0x53 => Key::Delete,
                c if (c as usize) < NORMAL.len() && NORMAL[c as usize] != 0 => {
                    Key::Char(self.char_for(c))
                }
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
        // Смена на фронте сочетания, независимо от порядка и стороны клавиш.
        // Повторы и вторая клавиша Shift не переключают раскладку ещё раз.
        if pressed
            && modifiers.alt
            && modifiers.shift
            && !modifiers.ctrl
            && !(before.alt && before.shift)
        {
            self.russian = !self.russian;
        }
        let key = match key {
            Key::Char(c) if modifiers.ctrl && c.is_ascii_alphabetic() => {
                Key::Char((c.to_ascii_lowercase() as u8 & 0x1F) as char)
            }
            other => other,
        };
        Some(KeyEvent {
            key,
            pressed,
            modifiers,
            scancode,
        })
    }
}

/// COM1 передаёт готовый UTF-8. Его состояние независимо от PS/2 и вывода консоли.
pub struct SerialDecoder {
    state: SerialState,
    utf8: crate::utf8::Decoder,
}

#[derive(Clone, Copy)]
enum SerialState {
    Ground,
    Escape,
    Csi,
    Parameter(u8),
}

impl SerialDecoder {
    pub const fn new() -> Self {
        Self {
            state: SerialState::Ground,
            utf8: crate::utf8::Decoder::new(),
        }
    }

    /// ESC перед обычным вводом даёт две клавиши. Замок отпускается до доставки.
    pub fn push(&mut self, b: u8) -> [Option<KeyEvent>; 2] {
        use crate::utf8::Decode;
        use SerialState::*;
        let event = |key| {
            Some(KeyEvent {
                key,
                pressed: true,
                modifiers: Modifiers {
                    ctrl: matches!(key, Key::Char('\x01'..='\x1A')),
                    ..Modifiers::default()
                },
                scancode: 0,
            })
        };
        let mut events = [None, None];
        let index = match core::mem::replace(&mut self.state, Ground) {
            Escape if matches!(b, b'[' | b'O') => {
                self.state = Csi;
                return events;
            }
            Escape => {
                events[0] = event(Key::Escape);
                1
            }
            Csi => {
                events[0] = event(match b {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    b'C' => Key::Right,
                    b'D' => Key::Left,
                    b'H' => Key::Home,
                    b'F' => Key::End,
                    b'0'..=b'9' => {
                        self.state = Parameter(b);
                        return events;
                    }
                    _ => return events,
                });
                return events;
            }
            Parameter(first) => {
                if b.is_ascii_digit() {
                    self.state = Parameter(first);
                } else if b == b'~' {
                    events[0] = event(match first {
                        b'1' | b'7' => Key::Home,
                        b'2' => Key::Insert,
                        b'3' => Key::Delete,
                        b'4' | b'8' => Key::End,
                        b'5' => Key::PageUp,
                        b'6' => Key::PageDown,
                        _ => return events,
                    });
                }
                return events;
            }
            Ground => 0,
        };
        // Не допускаем ни половины символа в очередь. После оборванного
        // префикса повторно разбираем текущий байт, в том числе ESC и Enter.
        let decoded = match self.utf8.push(b) {
            Decode::Reprocess => self.utf8.push(b),
            result => result,
        };
        if let Decode::Scalar(c) = decoded {
            events[index] = event(match c {
                '\x1b' => {
                    self.state = Escape;
                    return events;
                }
                '\r' | '\n' => Key::Enter,
                '\x7f' | '\x08' => Key::Backspace,
                '\t' => Key::Tab,
                '\x01'..='\x1A' => Key::Char(c),
                _ if !c.is_control() => Key::Char(c),
                _ => return events,
            });
        }
        events
    }
}
