//! WP11.4.2: файловые операции одним вызовом поверх [`crate::io::File`].
//! Закрытие всегда проверяемое: ошибка close не теряется и не маскирует
//! более раннюю ошибку чтения/записи.
use crate::io::{self, File, Result};
use crate::open_flags::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};

/// Читает весь файл в буфер; файл больше буфера — `Error::Os(EFBIG)`,
/// а не усечённый результат. Возвращает число байт.
pub fn read_bounded(path: &str, buf: &mut [u8]) -> Result<usize> {
    let mut file = File::open(path, O_RDONLY)?;
    let read = file.read_bounded(buf);
    let closed = file.close();
    match read {
        Ok(n) => closed.map(|()| n),
        Err(e) => Err(e),
    }
}

/// Создаёт/перезаписывает файл целиком (O_WRONLY|O_CREAT|O_TRUNC),
/// пишет все байты и проверяемо закрывает.
pub fn write(path: &str, data: &[u8]) -> Result<()> {
    let mut file = File::open(path, O_WRONLY | O_CREAT | O_TRUNC)?;
    let written = file.write_all(data);
    let closed = file.close();
    written.and(closed)
}

/// Удаляет файл (та же операция, что `io::remove_file`).
pub fn remove_file(path: &str) -> Result<()> {
    io::remove_file(path)
}
