//! Ввод имён и правки текста Notes. Индексы по байтам, экранные поля по символам.

extern crate alloc;
use alloc::string::String;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Open,
    Save,
}

pub struct Dialog {
    pub mode: Mode,
    name: String,
    overflow: bool,
}

impl Dialog {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            name: String::new(),
            overflow: false,
        }
    }

    pub fn push(&mut self, ch: char) {
        if self.name.len() + ch.len_utf8() > abi::sys::MAX_PATH_BYTES {
            self.overflow = true;
        } else if !self.overflow {
            self.name.push(ch);
        }
    }

    pub fn backspace(&mut self) {
        if self.overflow {
            self.overflow = false;
        } else {
            self.name.pop();
        }
    }

    /// Показываем конец длинного пути, где идёт ввод.
    pub fn visible(&self, columns: usize) -> &str {
        if self.overflow {
            return "path too long";
        }
        let start = self
            .name
            .char_indices()
            .rev()
            .nth(columns)
            .map_or(0, |(i, c)| i + c.len_utf8());
        &self.name[start..]
    }

    /// Никогда не передаём усечённый путь в открытие с O_TRUNC.
    pub fn path(&self) -> Option<String> {
        if self.name.is_empty() || self.overflow {
            return None;
        }
        let mut path = String::new();
        if !self.name.contains('/') {
            path.push_str("/docs/");
        }
        path.push_str(&self.name);
        (path.len() <= abi::sys::MAX_PATH_BYTES).then_some(path)
    }
}

/// Замена выделения целиком. Если символ не помещается, сохраняем и текст,
/// и выделение. Границы переданы из редактора в байтах исходного документа.
pub fn replace(
    buf: &mut [u8],
    used: usize,
    (a, b): (usize, usize),
    added: &[u8],
) -> Option<(usize, usize)> {
    if a > b || b > used || used > buf.len() || added.len() > buf.len() - (used - (b - a)) {
        return None;
    }
    let end = a + added.len();
    buf.copy_within(b..used, end);
    buf[a..end].copy_from_slice(added);
    Some((end + (used - b), end))
}

/// Буфер на один байт длиннее документа. Если заполнен и лишний байт,
/// весь текст заведомо не помещается. Не вставляем обрезки UTF-8.
pub fn paste_text(buf: &[u8], count: i64) -> Result<&[u8], &'static [u8]> {
    if count < 0 || count as usize > buf.len() {
        return Err(b"clipboard failed");
    }
    if count as usize == buf.len() {
        return Err(b"document full");
    }
    let data = &buf[..count as usize];
    let printable = core::str::from_utf8(data).is_ok_and(|s| {
        s.chars()
            .all(|c| matches!(c, '\n' | '\t') || !c.is_control())
    });
    if !printable {
        return Err(b"invalid clipboard");
    }
    Ok(data)
}
