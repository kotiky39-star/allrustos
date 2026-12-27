//! WP11.4.2: типизированные IPv4-адреса и сокеты-владельцы дескриптора
//! поверх сырого ABI (`socket_udp`/`bind`/`sendto`/… в корне крейта).
//! Ошибки — общий [`crate::io::Error`]; закрытие в Drop, как у `io::File`.
use crate::io::{self, Error, Result};
use core::fmt;

/// IPv4-адрес и порт. Упаковка в ABI: ip в младших 32 битах
/// (первый октет — младший байт), порт `<< 32`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocketAddrV4 {
    pub ip: [u8; 4],
    pub port: u16,
}

impl SocketAddrV4 {
    pub const fn new(ip: [u8; 4], port: u16) -> Self {
        Self { ip, port }
    }

    /// Строгий разбор `a.b.c.d`: четыре десятичных октета 0..=255,
    /// без знака, пробелов и лишних частей.
    pub fn parse_ip(text: &str) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        let mut parts = text.split('.');
        for slot in &mut out {
            let part = parts.next()?;
            if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = part.parse().ok()?;
        }
        parts.next().is_none().then_some(out)
    }

    /// Строгий разбор порта: десятичное число 1..=65535.
    pub fn parse_port(text: &str) -> Option<u16> {
        if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match text.parse::<u16>() {
            Ok(port) if port != 0 => Some(port),
            _ => None,
        }
    }

    pub const fn pack(self) -> u64 {
        self.ip[0] as u64
            | ((self.ip[1] as u64) << 8)
            | ((self.ip[2] as u64) << 16)
            | ((self.ip[3] as u64) << 24)
            | ((self.port as u64) << 32)
    }

    pub const fn unpack(raw: u64) -> Self {
        Self {
            ip: [raw as u8, (raw >> 8) as u8, (raw >> 16) as u8, (raw >> 24) as u8],
            port: (raw >> 32) as u16,
        }
    }
}

impl fmt::Display for SocketAddrV4 {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}.{}.{}.{}:{}", self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port)
    }
}

fn owned(raw: i64) -> Result<u64> {
    io::decode(raw)
}

fn zero(raw: i64) -> Result<()> {
    match io::decode(raw)? {
        0 => Ok(()),
        _ => Err(Error::InvalidResult),
    }
}

/// UDP-сокет; дескриптор закрывается в Drop.
#[derive(Debug)]
pub struct UdpSocket(Option<u64>);

impl UdpSocket {
    pub fn new() -> Result<Self> {
        owned(crate::socket_udp()).map(|fd| Self(Some(fd)))
    }

    /// Привязывает порт (0 — эфемерный), возвращает фактический.
    pub fn bind(&self, port: u16) -> Result<u16> {
        let actual = io::decode(crate::bind(self.fd(), port))?;
        u16::try_from(actual).map_err(|_| Error::InvalidResult)
    }

    fn fd(&self) -> u64 {
        self.0.expect("open socket owns its descriptor")
    }

    /// Отправляет датаграмму целиком; короткая отправка — InvalidResult,
    /// датаграмму нельзя дописать вторым вызовом.
    pub fn send_to(&self, data: &[u8], dst: SocketAddrV4) -> Result<usize> {
        let n = io::count(crate::sendto(self.fd(), data, dst.pack()), data.len())?;
        if n != data.len() {
            return Err(Error::InvalidResult);
        }
        Ok(n)
    }

    /// Ждёт готовности чтения; Ok(true) — POLLIN, Ok(false) — таймаут.
    pub fn poll_readable(&self, timeout_ms: i64) -> Result<bool> {
        let ready = io::decode(crate::poll_fd(self.fd(), abi_pollin(), timeout_ms))?;
        Ok(ready & u64::from(abi_pollin() as u16) != 0)
    }

    /// Принимает датаграмму; ноль байт — ошибка InvalidResult, как раньше
    /// в netdemo (`n <= 0` считалось отсутствием ответа).
    pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddrV4)> {
        let mut src = 0u64;
        let n = io::count(crate::recvfrom(self.fd(), buf, &mut src), buf.len())?;
        if n == 0 {
            return Err(Error::InvalidResult);
        }
        Ok((n, SocketAddrV4::unpack(src)))
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            let _ = crate::close(fd);
        }
    }
}

// POLLIN из abi без зависимости модуля от crate::poll-констант в тестах хоста.
fn abi_pollin() -> i16 {
    crate::pollin()
}

fn abi_pollout() -> i16 {
    crate::pollout()
}

/// TCP-слушатель; дескриптор закрывается в Drop.
#[derive(Debug)]
pub struct TcpListener(Option<u64>);

impl TcpListener {
    pub fn new() -> Result<Self> {
        owned(crate::socket_tcp()).map(|fd| Self(Some(fd)))
    }

    fn fd(&self) -> u64 {
        self.0.expect("open listener owns its descriptor")
    }

    /// Привязывает порт (0 — эфемерный), возвращает фактический.
    pub fn bind(&self, port: u16) -> Result<u16> {
        let actual = io::decode(crate::bind(self.fd(), port))?;
        u16::try_from(actual).map_err(|_| Error::InvalidResult)
    }

    pub fn listen(&self, backlog: u16) -> Result<()> {
        // SYS_LISTEN возвращает порт слушателя, а не 0.
        io::decode(crate::listen(self.fd(), backlog)).map(|_| ())
    }

    pub fn accept(&self) -> Result<(TcpStream, SocketAddrV4)> {
        let mut src = 0u64;
        let fd = owned(crate::accept(self.fd(), &mut src))?;
        Ok((TcpStream(Some(fd)), SocketAddrV4::unpack(src)))
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            let _ = crate::close(fd);
        }
    }
}

/// TCP-поток; дескриптор закрывается в Drop.
#[derive(Debug)]
pub struct TcpStream(Option<u64>);

impl TcpStream {
    pub fn connect(dst: SocketAddrV4) -> Result<Self> {
        let fd = owned(crate::socket_tcp())?;
        match zero(crate::connect(fd, dst.pack())) {
            Ok(()) => Ok(Self(Some(fd))),
            Err(e) => {
                let _ = crate::close(fd);
                Err(e)
            }
        }
    }

    fn fd(&self) -> u64 {
        self.0.expect("open stream owns its descriptor")
    }

    /// Одно чтение; 0 — закрытие другой стороной.
    pub fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        io::count(crate::recv(self.fd(), buf), buf.len())
    }

    /// Ждёт готовности чтения; Ok(true) — POLLIN, Ok(false) — таймаут.
    pub fn poll_readable(&self, timeout_ms: i64) -> Result<bool> {
        let ready = io::decode(crate::poll_fd(self.fd(), abi_pollin(), timeout_ms))?;
        Ok(ready & u64::from(abi_pollin() as u16) != 0)
    }

    /// Ждёт готовности записи; Ok(true) — POLLOUT, Ok(false) — таймаут.
    pub fn poll_writable(&self, timeout_ms: i64) -> Result<bool> {
        let ready = io::decode(crate::poll_fd(self.fd(), abi_pollout(), timeout_ms))?;
        Ok(ready & u64::from(abi_pollout() as u16) != 0)
    }

    /// Полная отправка с учётом коротких операций; ноль — WriteZero.
    pub fn send_all(&self, data: &[u8]) -> Result<()> {
        io::write_all_with(data, |part| crate::send(self.fd(), part))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            let _ = crate::close(fd);
        }
    }
}
