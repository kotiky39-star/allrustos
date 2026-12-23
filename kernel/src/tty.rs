//! Терминал для пользовательских процессов: стандартный ввод в каноническом режиме.
//!
//! Строка набирается с эхом и редактированием (Backspace, Ctrl+U), отдаётся
//! процессу по Enter; Ctrl+D на пустой строке — конец файла. Если буфер
//! процесса меньше строки, остаток сохраняется до следующего `read`.
//! Читать клавиатуру может только процесс переднего плана; фоновые процессы
//! сразу получают конец файла. Ctrl+C перехватывает драйвер клавиатуры
//! (завершает процесс переднего плана).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::sys::errno;

use crate::keyboard::{self, Key, KeyEvent};
use crate::scheduler;
use crate::sync::SpinLock;

const MAX_LINE: usize = 1024;
// Раскладка канонического TTY; ABI событий GUI и редактор shell не меняются.
static RUSSIAN: AtomicBool = AtomicBool::new(false);

// Физические клавиши PS/2 set 1. Ctrl-команды, Alt-сочетания и COM1
// не преобразуются; CapsLock применяется только к буквам.
fn text_char(event: KeyEvent, ascii: u8, russian: bool) -> char {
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

fn erase_character(line: &mut Vec<u8>) -> bool {
    let Some(last) = line.pop() else { return false };
    if last & 0xC0 == 0x80 {
        while let Some(byte) = line.pop() {
            if byte & 0xC0 != 0x80 { break; }
        }
    }
    true
}

/// Непрочитанный остаток последней строки.
static PENDING: SpinLock<VecDeque<u8>> = SpinLock::new("tty", VecDeque::new());

fn echo(bytes: &[u8]) {
    crate::console::write_bytes(bytes);
}

/// Читает строку с клавиатуры (с эхом). Пустой результат — конец файла.
fn read_line() -> Result<Vec<u8>, i64> {
    let mut line = Vec::new();
    loop {
        let event = keyboard::read_key_interruptible().ok_or(errno::EINTR)?;
        if event.tty_layout_toggle {
            RUSSIAN.fetch_xor(true, Ordering::Relaxed);
            continue;
        }
        match event.key {
            Key::Enter => {
                echo(b"\n");
                line.push(b'\n');
                return Ok(line);
            }
            Key::Backspace => {
                if erase_character(&mut line) {
                    echo(b"\x08 \x08");
                }
            }
            Key::Char(4) => {
                if line.is_empty() {
                    return Ok(line);
                }
            }
            Key::Char(0x15) => {
                for _ in line.iter().filter(|&&b| b & 0xC0 != 0x80) {
                    echo(b"\x08 \x08");
                }
                line.clear();
            }
            Key::Char(c) if (0x20..0x7F).contains(&c) => {
                let ch = text_char(event, c, RUSSIAN.load(Ordering::Relaxed));
                let mut encoded = [0; 4];
                let bytes = ch.encode_utf8(&mut encoded).as_bytes();
                if line.len() + bytes.len() < MAX_LINE {
                    line.extend_from_slice(bytes);
                    echo(bytes);
                }
            }
            _ => {}
        }
    }
}

/// `read(0, ...)` для текущего процесса.
pub fn read(buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() {
        return Ok(0);
    }
    if scheduler::foreground() != scheduler::current_pid() {
        return Ok(0);
    }
    let pending_empty = PENDING.lock().is_empty();
    if pending_empty {
        let line = read_line()?;
        if line.is_empty() {
            return Ok(0);
        }
        PENDING.lock().extend(line);
    }
    let mut pending = PENDING.lock();
    let n = buf.len().min(pending.len());
    for (slot, byte) in buf.iter_mut().zip(pending.drain(..n)) {
        *slot = byte;
    }
    Ok(n)
}

/// WP7.5: есть ли готовые к чтению данные (для `poll`): в каноническом режиме
/// `read` вернёт данные, только если строка уже набрана.
pub fn readable() -> bool {
    !PENDING.lock().is_empty()
}

/// Сбрасывает недочитанный ввод (при смене процесса переднего плана).
pub fn flush() {
    PENDING.lock().clear();
}
