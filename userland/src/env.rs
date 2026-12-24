//! WP11.4: переменные окружения как строки, без ручных буферов в демо.
//! Поверх SYS_GETENV: сначала запрос длины пустым буфером, затем чтение
//! ровно в выделенную строку. Отсутствие переменной — `Ok(None)`, а не
//! ошибка; не-UTF-8 значение — `Error::InvalidUtf8`.

use crate::io::{Error, Result};
use alloc::string::String;
use alloc::vec::Vec;

fn decode_len(raw: i64) -> Result<Option<usize>> {
    if raw == -crate::errno::ENOENT {
        return Ok(None);
    }
    if raw < 0 {
        return Err(Error::Os(raw.checked_neg().ok_or(Error::InvalidResult)?));
    }
    usize::try_from(raw).map(Some).map_err(|_| Error::InvalidResult)
}

/// Значение переменной окружения; `None`, если не задана.
pub fn var(name: &str) -> Result<Option<String>> {
    let Some(len) = decode_len(crate::getenv(name, &mut []))? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| Error::Os(crate::errno::ENOMEM))?;
    buf.resize(len, 0);
    // Окружение процесса не меняется после exec, но повторный запрос длины
    // всё равно сверяется: короткое чтение не выдаётся за полное значение.
    let got = decode_len(crate::getenv(name, &mut buf))?;
    if got != Some(len) {
        return Err(Error::InvalidResult);
    }
    String::from_utf8(buf).map(Some).map_err(|_| Error::InvalidUtf8)
}
