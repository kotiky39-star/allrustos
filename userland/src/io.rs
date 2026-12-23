//! Типизированный ввод-вывод поверх существующего ABI COS.
use crate::errno;
use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Os(i64),
    InvalidResult,
    WriteZero,
    UnexpectedEof,
    InvalidUtf8,
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Os(code) => out.write_str(errno::describe(code)),
            Self::InvalidResult => out.write_str("invalid I/O result"),
            Self::WriteZero => out.write_str("write made no progress"),
            Self::UnexpectedEof => out.write_str("unexpected end of file"),
            Self::InvalidUtf8 => out.write_str("invalid UTF-8 input"),
        }
    }
}

pub(crate) fn decode(raw: i64) -> Result<u64> {
    if raw < 0 {
        Err(Error::Os(raw.checked_neg().ok_or(Error::InvalidResult)?))
    } else {
        Ok(raw as u64)
    }
}

pub(crate) fn count(raw: i64, capacity: usize) -> Result<usize> {
    let n = usize::try_from(decode(raw)?).map_err(|_| Error::InvalidResult)?;
    if n > capacity {
        return Err(Error::InvalidResult);
    }
    Ok(n)
}

fn write_all(mut bytes: &[u8], mut write: impl FnMut(&[u8]) -> i64) -> Result<()> {
    while !bytes.is_empty() {
        let n = count(write(bytes), bytes.len())?;
        if n == 0 {
            return Err(Error::WriteZero);
        }
        bytes = &bytes[n..];
    }
    Ok(())
}

fn read_exact(mut bytes: &mut [u8], mut read: impl FnMut(&mut [u8]) -> i64) -> Result<()> {
    while !bytes.is_empty() {
        let n = count(read(bytes), bytes.len())?;
        if n == 0 {
            return Err(Error::UnexpectedEof);
        }
        bytes = &mut bytes[n..];
    }
    Ok(())
}

/// Читаем до EOF даже при коротких порциях. Отдельное чтение одного
/// байта отличает файл ровно на границе буфера от усечённого.
fn read_bounded(buf: &mut [u8], mut read: impl FnMut(&mut [u8]) -> i64) -> Result<usize> {
    let mut used = 0;
    while used < buf.len() {
        let n = count(read(&mut buf[used..]), buf.len() - used)?;
        if n == 0 {
            return Ok(used);
        }
        used += n;
    }
    if count(read(&mut [0]), 1)? != 0 {
        return Err(Error::Os(errno::EFBIG));
    }
    Ok(used)
}

/// Временный буфер заполняется по мере чтения. Его данные годны для
/// замены документа только после успешного чтения и закрытия.
pub fn read_file_into(path: &str, buf: &mut [u8]) -> Result<usize> {
    let file = File::open(path, abi::sys::open_flags::O_RDONLY)?;
    let used = read_bounded(buf, |chunk| crate::read(file.fd(), chunk))?;
    file.close()?;
    Ok(used)
}

/// Записывает все байты и проверяет закрытие. O_TRUNC не даёт атомарной
/// замены: при ошибке на диске может остаться часть файла. Барьера здесь нет.
pub fn write_file(path: &str, data: &[u8]) -> Result<()> {
    use abi::sys::open_flags::{O_WRONLY, O_CREAT, O_TRUNC};
    let mut file = File::open(path, O_WRONLY | O_CREAT | O_TRUNC)?;
    file.write_all(data)?;
    file.close()
}

/// Одно чтение. Ноль — EOF для непустого буфера; EINTR остаётся ошибкой.
pub fn read_fd(fd: u64, buf: &mut [u8]) -> Result<usize> {
    count(crate::read(fd, buf), buf.len())
}

/// Полная запись с учётом коротких операций. Ошибки не повторяются скрыто:
/// часть данных могла быть записана до ошибки.
pub fn write_all_fd(fd: u64, data: &[u8]) -> Result<()> {
    write_all(data, |part| crate::write(fd, part))
}

/// Читает одну порцию UTF-8. Как для read_fd, пустой результат может быть EOF.
/// Это не декодер потока: вызывающий выбирает границу записи и размер буфера.
pub fn read_text_fd(fd: u64, buf: &mut [u8]) -> Result<&str> {
    let count = read_fd(fd, buf)?;
    core::str::from_utf8(&buf[..count]).map_err(|_| Error::InvalidUtf8)
}

fn zero_status(raw: i64) -> Result<()> {
    match decode(raw)? {
        0 => Ok(()),
        _ => Err(Error::InvalidResult),
    }
}

pub fn remove_file(path: &str) -> Result<()> {
    zero_status(crate::unlink(path))
}

/// Единоличное владение дескриптором; закрывается и при раннем возврате.
#[derive(Debug)]
pub struct File(Option<u64>);

impl File {
    pub fn open(path: &str, flags: u64) -> Result<Self> {
        decode(crate::open(path, flags)).map(|fd| Self(Some(fd)))
    }

    fn fd(&self) -> u64 {
        // Только close(self) и Drop извлекают уже открытый дескриптор.
        self.0.expect("open file owns its descriptor")
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        read_fd(self.fd(), buf)
    }

    pub fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        read_exact(buf, |part| crate::read(self.fd(), part))
    }

    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        write_all_fd(self.fd(), data)
    }

    pub fn seek(&mut self, position: i64, whence: u64) -> Result<u64> {
        decode(crate::seek(self.fd(), position, whence))
    }

    /// Проверяемое закрытие. После ошибки закрытие не повторяется в Drop.
    pub fn close(mut self) -> Result<()> {
        let fd = self.0.take().expect("open file owns its descriptor");
        zero_status(crate::close(fd))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            let _ = crate::close(fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_writes_only_send_remaining_bytes() {
        let mut next = [(&b"abcd"[..], 1), (&b"bcd"[..], 2), (&b"d"[..], 1)].into_iter();
        assert_eq!(
            write_all(b"abcd", |bytes| {
                let (expected, result) = next.next().unwrap();
                assert_eq!(bytes, expected);
                result
            }),
            Ok(())
        );
        assert!(next.next().is_none());
    }

    #[test]
    fn failed_write_is_not_retried_and_zero_or_invalid_is_rejected() {
        let mut calls = 0;
        assert_eq!(
            write_all(b"abc", |_| {
                calls += 1;
                if calls == 1 { 1 } else { -errno::EINTR }
            }),
            Err(Error::Os(errno::EINTR))
        );
        assert_eq!(calls, 2);
        assert_eq!(write_all(b"a", |_| 0), Err(Error::WriteZero));
        assert_eq!(write_all(b"a", |_| 2), Err(Error::InvalidResult));
        assert_eq!(write_all(b"a", |_| i64::MIN), Err(Error::InvalidResult));
        assert_eq!(write_all(b"", |_| unreachable!()), Ok(()));
    }

    #[test]
    fn bounded_read_needs_eof_even_at_exact_capacity() {
        for size in [0, 1, 2047, 2048, 2049] {
            let input: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut used = 0;
            let mut buf = [0; 2048];
            let result = read_bounded(&mut buf, |dest| {
                assert!(!dest.is_empty());
                let n = 7.min(dest.len()).min(input.len() - used);
                dest[..n].copy_from_slice(&input[used..used + n]);
                used += n;
                n as i64
            });
            assert_eq!(used, size);
            if size > buf.len() {
                assert_eq!(result, Err(Error::Os(errno::EFBIG)));
            } else {
                assert_eq!(result, Ok(size));
                assert_eq!(&buf[..size], &input);
            }
        }
        assert_eq!(read_bounded(&mut [], |_| 0), Ok(0));
        assert_eq!(read_bounded(&mut [], |_| 1), Err(Error::Os(errno::EFBIG)));
    }

    #[test]
    fn bounded_read_rejects_bad_counts_and_errors_even_on_the_eof_probe() {
        for capacity in [1, 2] {
            for (rc, error) in [
                (-errno::EINTR, Error::Os(errno::EINTR)),
                (-errno::EIO, Error::Os(errno::EIO)),
                (i64::MIN, Error::InvalidResult),
                (2, Error::InvalidResult),
            ] {
                let mut responses = [1, rc].into_iter();
                let mut buf = [0; 2];
                assert_eq!(
                    read_bounded(&mut buf[..capacity], |_| responses.next().unwrap()),
                    Err(error)
                );
                assert!(responses.next().is_none());
            }
        }
    }

    #[test]
    fn short_reads_and_eof_are_distinct() {
        let mut b = [0; 3];
        let mut source = b"abc".iter();
        assert_eq!(
            read_exact(&mut b, |dest| {
                dest[0] = *source.next().unwrap();
                1
            }),
            Ok(())
        );
        assert_eq!(&b, b"abc");
        assert_eq!(read_exact(&mut b, |_| 0), Err(Error::UnexpectedEof));
        assert_eq!(
            read_exact(&mut b, |_| -errno::EIO),
            Err(Error::Os(errno::EIO))
        );
        assert_eq!(read_exact(&mut b, |_| 4), Err(Error::InvalidResult));
        assert_eq!(read_exact(&mut [], |_| unreachable!()), Ok(()));
    }
}
