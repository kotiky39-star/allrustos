//! WP16.5.5+16.5.6: стык TLS 1.3 клиента (`abi::tls13`) с userland
//! сетью. Ядро протокола живёт в `abi` (хост-тесты, без alloc); здесь
//! только транспорт поверх [`TcpStream`] с дедлайном через poll.
//!
//! Валидатор цепочки — реальный [`X509Validator`] на `abi::x509`
//! (16.5.3). Честные ограничения стыка: случайности, доверенного
//! времени и хранилища корней в userland пока нет (16.5.4) —
//! вызывающий обязан дать их параметрами (`X509Validator::new(roots)`
//! и `Client::connect`), иначе честный отказ до отправки байтов. Дедлайн — абсолютный `uptime_ms`; чтение ждёт
//! POLLIN не дольше остатка срока, запись проверяет POLLOUT перед
//! отправкой записи (≤16 КиБ), но блокировка внутри `send_all` при
//! полном буфере ядра сроком не ограничена.

use crate::net::TcpStream;
use crate::time::Instant;
use abi::tls13::{Error, Transport};

pub use abi::tls13::{
    CertValidator, Client, Config, LeafKey, RandomSource, X509Validator, MAX_HANDSHAKE_FLIGHT,
    MAX_PLAINTEXT,
};

/// Транспорт TLS поверх установленного TCP-соединения.
pub struct TcpTransport<'a> {
    stream: &'a TcpStream,
}

impl<'a> TcpTransport<'a> {
    pub fn new(stream: &'a TcpStream) -> Self {
        Self { stream }
    }

    fn remaining_ms(deadline_ms: u64) -> i64 {
        let remaining = deadline_ms.saturating_sub(Instant::now().uptime_ms());
        i64::try_from(remaining).unwrap_or(i64::MAX)
    }
}

impl Transport for TcpTransport<'_> {
    fn read(&mut self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, Error> {
        loop {
            let remaining = Self::remaining_ms(deadline_ms);
            if remaining <= 0 {
                return Err(Error::Timeout);
            }
            match self.stream.poll_readable(remaining) {
                Ok(true) => return self.stream.recv(buf).map_err(|_| Error::Transport),
                Ok(false) => return Err(Error::Timeout),
                Err(_) => return Err(Error::Transport),
            }
        }
    }

    fn write_all(&mut self, buf: &[u8], deadline_ms: u64) -> Result<(), Error> {
        let remaining = Self::remaining_ms(deadline_ms);
        if remaining <= 0 {
            return Err(Error::Timeout);
        }
        match self.stream.poll_writable(remaining) {
            Ok(true) => self.stream.send_all(buf).map_err(|_| Error::Transport),
            Ok(false) => Err(Error::Timeout),
            Err(_) => Err(Error::Transport),
        }
    }
}
