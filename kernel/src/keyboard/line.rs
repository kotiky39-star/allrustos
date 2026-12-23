//! Редакторы строк shell и канонического tty. Позиции в строке байтовые,
//! при движении по экрану каждый скаляр занимает ровно одну ячейку 8×16.

use super::Key;
use alloc::string::String;
use core::fmt::Arguments;

const SHELL_BYTES: usize = 200;
pub use abi::sys::TTY_LINE_BYTES as TTY_BYTES;

/// Выводим только ненулевые смещения: CSI 0 D означало бы сдвиг на 1.
fn left(n: usize, mut echo: impl FnMut(Arguments<'_>)) {
    if n > 0 {
        echo(format_args!("\x1b[{}D", n));
    }
}

#[derive(Default)]
pub struct ShellLine {
    text: String,
    cursor: usize,
}

impl ShellLine {
    pub fn before(&self) -> &str {
        &self.text[..self.cursor]
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn finish(self) -> String {
        self.text
    }

    fn tail_cells(&self) -> usize {
        self.text[self.cursor..].chars().count()
    }

    pub fn redraw(&self, mut echo: impl FnMut(Arguments<'_>)) {
        echo(format_args!("{}", self.text));
        left(self.tail_cells(), echo);
    }

    pub fn replace(&mut self, line: &str, mut echo: impl FnMut(Arguments<'_>)) {
        left(self.before().chars().count(), &mut echo);
        echo(format_args!("\x1b[K{}", line));
        self.text.clear();
        self.text.push_str(line);
        self.cursor = self.text.len();
    }

    /// Вставка символа и дополнение по Tab используют один байтовый предел.
    pub fn insert(&mut self, added: &str, mut echo: impl FnMut(Arguments<'_>)) {
        if added.len() > SHELL_BYTES.saturating_sub(self.text.len()) {
            return;
        }
        self.text.insert_str(self.cursor, added);
        echo(format_args!("{}", &self.text[self.cursor..]));
        self.cursor += added.len();
        left(self.tail_cells(), echo);
    }

    pub fn edit(&mut self, key: Key, mut echo: impl FnMut(Arguments<'_>)) {
        match key {
            Key::Char('\x01') | Key::Home => {
                left(self.before().chars().count(), echo);
                self.cursor = 0;
            }
            Key::Char('\x05') | Key::End => {
                let cells = self.tail_cells();
                if cells != 0 {
                    echo(format_args!("\x1b[{}C", cells));
                }
                self.cursor = self.text.len();
            }
            Key::Char('\x15') => {
                left(self.before().chars().count(), &mut echo);
                self.text.drain(..self.cursor);
                self.cursor = 0;
                echo(format_args!("\x1b[K{}", self.text));
                left(self.tail_cells(), echo);
            }
            Key::Char(c) if !c.is_control() => self.insert(c.encode_utf8(&mut [0; 4]), echo),
            Key::Backspace | Key::Left if self.cursor > 0 => {
                self.cursor = self.before().char_indices().next_back().unwrap().0;
                if key == Key::Left {
                    echo(format_args!("\x1b[D"));
                } else {
                    echo(format_args!("\x08"));
                    self.erase(echo);
                }
            }
            Key::Delete if self.cursor < self.text.len() => self.erase(echo),
            Key::Right if self.cursor < self.text.len() => {
                self.cursor += self.text[self.cursor..].chars().next().unwrap().len_utf8();
                echo(format_args!("\x1b[C"));
            }
            _ => {}
        }
    }

    fn erase(&mut self, mut echo: impl FnMut(Arguments<'_>)) {
        self.text.remove(self.cursor);
        echo(format_args!("{} ", &self.text[self.cursor..]));
        left(self.tail_cells() + 1, echo);
    }
}

/// Две разные русские буквы могут начинаться одинаковым байтом UTF-8.
/// Обрезка общего префикса допустима только по границе символов.
pub fn common_prefix<'a>(first: &'a str, next: &str) -> &'a str {
    let len = first
        .chars()
        .zip(next.chars())
        .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
        .map(|(c, _)| c.len_utf8())
        .sum();
    &first[..len]
}

/// Каноническая дисциплина tty. Возвращает true по Enter или Ctrl+D
/// на пустой строке. Последний байт буфера оставляем для перевода строки.
pub fn tty_key(line: &mut String, key: Key, mut echo: impl FnMut(&[u8])) -> bool {
    match key {
        Key::Enter => {
            line.push('\n');
            echo(b"\n");
            return true;
        }
        Key::Backspace => {
            if line.pop().is_some() {
                echo(b"\x08 \x08");
            }
        }
        Key::Char('\x04') if line.is_empty() => return true,
        Key::Char('\x15') => {
            for _ in line.chars() {
                echo(b"\x08 \x08");
            }
            line.clear();
        }
        Key::Char(c) if !c.is_control() && line.len() + c.len_utf8() < TTY_BYTES => {
            line.push(c);
            echo(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        _ => {}
    }
    false
}
