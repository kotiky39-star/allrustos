//! Полные снимки READDIR. Имена хранятся без визуальной обрезки.

use crate::io::{Error, Result, count};
use abi::sys::{MAX_PATH_BYTES, READDIR_MAX, errno};
use alloc::{string::String, vec::Vec};

#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: u32,
    pub is_dir: bool,
}

impl Entry {
    /// Один компонент из проверенной строки READDIR.
    pub fn path(&self, parent: &str) -> Result<String> {
        if parent.is_empty() || parent.contains('\0') || !valid_name(&self.name) {
            return Err(Error::Os(errno::EINVAL));
        }
        let parent = parent.trim_end_matches('/');
        if parent
            .len()
            .saturating_add(1)
            .saturating_add(self.name.len())
            > MAX_PATH_BYTES
        {
            return Err(Error::Os(errno::ENAMETOOLONG));
        }
        let mut path = String::new();
        path.try_reserve_exact(parent.len() + 1 + self.name.len())
            .map_err(|_| Error::Os(errno::ENOMEM))?;
        path.push_str(parent);
        path.push('/');
        path.push_str(&self.name);
        Ok(path)
    }
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.chars().any(|c| c < ' ' || c == '/' || c == '\\')
}

fn parse(data: &[u8]) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let text = core::str::from_utf8(data).map_err(|_| Error::InvalidUtf8)?;
    for line in text.split_inclusive('\n') {
        let line = line.strip_suffix('\n').ok_or(Error::InvalidResult)?;
        let mut parts = line.splitn(3, '\t');
        let is_dir = match parts.next() {
            Some("D") => true,
            Some("F") => false,
            _ => return Err(Error::InvalidResult),
        };
        let digits = parts.next().ok_or(Error::InvalidResult)?;
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidResult);
        }
        let size = digits.parse::<u32>().map_err(|_| Error::InvalidResult)?;
        let component = parts
            .next()
            .filter(|s| valid_name(s))
            .ok_or(Error::InvalidResult)?;
        let mut name = String::new();
        name.try_reserve_exact(component.len())
            .map_err(|_| Error::Os(errno::ENOMEM))?;
        name.push_str(component);
        entries
            .try_reserve(1)
            .map_err(|_| Error::Os(errno::ENOMEM))?;
        entries.push(Entry { name, size, is_dir });
    }
    Ok(entries)
}

/// Если ответ длиннее предела ABI, возвращает EFBIG вместо части каталога.
pub fn read_dir(path: &str) -> Result<Vec<Entry>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(READDIR_MAX)
        .map_err(|_| Error::Os(errno::ENOMEM))?;
    buf.resize(READDIR_MAX, 0);
    let used = count(crate::readdir_complete(path, &mut buf), buf.len())?;
    parse(&buf[..used])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_damaged_records_instead_of_skipping_or_renaming_them() {
        for row in [
            "F\t0\tunterminated",
            "F\t0\n",
            "D\t0\t\n",
            "F\t\tname\n",
            "X\t0\tname\n",
            "F\t-1\tx\n",
            "D\t+1\tx\n",
            "F\t4294967296\tx\n",
            "F\t0\t.\n",
            "D\t0\t..\n",
            "F\t0\ta/b\n",
            "F\t0\ta\\b\n",
            "F\t0\ta\tb\n",
            "F\t0\ta\0b\n",
            "F\t0\tfile\r\n",
            "\n",
        ] {
            assert_eq!(parse(row.as_bytes()), Err(Error::InvalidResult), "{row:?}");
        }
        assert_eq!(parse(b"D\t0\tok\nF\t2\t\xff\n"), Err(Error::InvalidUtf8));
        assert!(parse(b"").unwrap().is_empty());
    }
}
