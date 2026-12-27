//! WP16.6 × WP16.5 стыковка (PARTIAL): защищённый транспорт помощника
//! поверх `abi::tls13` с проверкой цепочки `abi::tls13::X509Validator`
//! (X.509-валидация 16.5.3). Помощник сам формирует HTTP/1.1 запрос,
//! поэтому здесь байтовый поток установленного TLS-соединения, а не
//! `abi::https::Session` (тот для вызывающих без своего фрейминга).
//!
//! Корни, доверенное время и случайность — только параметры вызывающего
//! (16.5.4, решения Максима): в коде корней/ключей нет. Без любого из
//! трёх `connect` отказывает ДО первого байта в сеть и, следовательно,
//! до отправки ключа API; небезопасного fallback нет. Живой приёмки
//! (16.5.8) это не заменяет: в госте источников корней/времени/энтропии
//! пока нет, и `assistant ask` честно отказывает, как раньше.

use abi::tls13::{self, Client, Config, RandomSource, X509Validator};
use abi::trust::{self, EntropySource, MonotonicGuard, RootBundle, TimePolicy, TrustedClock};
use alloc::boxed::Box;

use crate::assistant::{Transport, TransportError};

/// Имя сервера официального API; проверяется по SAN сертификата и
/// совпадает с `Host` запроса помощника.
pub const SERVER_NAME: &str = "api.openai.com";

/// Почему защищённый транспорт не установлен. Секретов не содержит;
/// ключ API в этих путях ещё не существовал в сети.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectRefusal {
    /// Хранилище корней пусто (16.5.4 не решён): доверять некому.
    NoRoots,
    /// Доверенное время не дано или неположительно (16.5.4).
    NoTrustedTime,
    /// Источник случайности не дан (16.5.4).
    NoRandom,
    /// Handshake/проверка цепочки/имени/времени не прошли.
    Tls(tls13::Error),
    /// Гейт доверия 16.5.4 отказал до первого байта в сеть.
    Trust(trust::Refusal),
}

impl ConnectRefusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoRoots => "no trust roots configured (WP16.5.4); nothing sent",
            Self::NoTrustedTime => "no trusted time configured (WP16.5.4); nothing sent",
            Self::NoRandom => "no randomness source configured (WP16.5.4); nothing sent",
            Self::Tls(_) => "TLS handshake or certificate validation failed; nothing sent",
            Self::Trust(refusal) => refusal.label(),
        }
    }
}

/// Установленное TLS 1.3 соединение как `assistant::Transport`.
/// `is_secure` — true по построению: экземпляр существует только после
/// завершённого handshake с проверенными цепочкой, именем и временем,
/// поэтому помощник может отправлять ключ только сюда.
pub struct TlsAssistantTransport<T: tls13::Transport> {
    inner: T,
    // ~85 КиБ фиксированных буферов Client — в Box, не на стеке.
    client: Box<Client>,
    deadline_ms: u64,
}

impl<T: tls13::Transport> TlsAssistantTransport<T> {
    /// Handshake поверх готового байтового потока `inner` (TCP даёт
    /// вызывающий). Предпроверки корней/времени/случайности идут до
    /// касания `inner`: при отказе в сеть не уходит ни байта.
    /// `deadline_ms` — абсолютный дедлайн на монотонных часах `inner`;
    /// вызывающий выравнивает его с тайм-аутом `Assistant::ask`.
    pub fn connect(
        mut inner: T,
        roots_der: &[&[u8]],
        now_unix: Option<i64>,
        random: Option<&mut dyn RandomSource>,
        deadline_ms: u64,
    ) -> Result<Self, ConnectRefusal> {
        if roots_der.is_empty() || roots_der.iter().any(|root| root.is_empty()) {
            return Err(ConnectRefusal::NoRoots);
        }
        let now_unix = match now_unix {
            Some(now) if now > 0 => now,
            _ => return Err(ConnectRefusal::NoTrustedTime),
        };
        let random = random.ok_or(ConnectRefusal::NoRandom)?;
        let validator = X509Validator::new(roots_der);
        let config = Config {
            server_name: SERVER_NAME,
            deadline_ms,
            now_unix: Some(now_unix),
        };
        let client = Client::connect(&mut inner, &config, Some(random), &validator)
            .map_err(ConnectRefusal::Tls)?;
        Ok(Self {
            inner,
            client: Box::new(client),
            deadline_ms,
        })
    }

    /// Handshake через гейт доверия 16.5.4: бандл корней, доверенное
    /// время (источник+неопределённость+монотонность) и качество
    /// энтропии проверяются до касания `inner`; отказ — до первого
    /// байта в сеть и до отправки ключа. В госте источников пока нет,
    /// поэтому прод-путь честно отказывает (решения Максима).
    #[allow(clippy::too_many_arguments)]
    pub fn connect_trust(
        mut inner: T,
        bundle: Option<&RootBundle<'_>>,
        clock: &dyn TrustedClock,
        entropy: &mut dyn EntropySource,
        policy: &TimePolicy,
        guard: &mut MonotonicGuard,
        mono_ms: u64,
        deadline_ms: u64,
    ) -> Result<Self, ConnectRefusal> {
        let authorized =
            trust::authorize(bundle, clock, entropy.quality(), policy, guard, mono_ms)
                .map_err(ConnectRefusal::Trust)?;
        let bundle = bundle.expect("authorize checked roots");
        let validator = X509Validator::from_bundle(bundle);
        let config = Config::trusted(SERVER_NAME, deadline_ms, &authorized);
        let mut random = trust::CheckedRandom::new(entropy);
        let client = Client::connect(&mut inner, &config, Some(&mut random), &validator)
            .map_err(ConnectRefusal::Tls)?;
        Ok(Self {
            inner,
            client: Box::new(client),
            deadline_ms,
        })
    }

    /// Сдвинуть абсолютный дедлайн чтений/записей (тот же монотонный
    /// источник часов, что у `inner`).
    pub fn set_deadline_ms(&mut self, deadline_ms: u64) {
        self.deadline_ms = deadline_ms;
    }

    /// Сервер выбрал ALPN http/1.1 (отсутствие ALPN допустимо профилем).
    pub fn alpn_http11(&self) -> bool {
        self.client.alpn_http11()
    }

    /// Best-effort close_notify; соединение после этого непригодно.
    pub fn close(&mut self) {
        let _ = self.client.close(&mut self.inner, self.deadline_ms);
    }
}

fn map_error(error: tls13::Error) -> TransportError {
    match error {
        // Помощник на каждой итерации проверяет отмену и свой тайм-аут,
        // поэтому истёкший дедлайн транспорта — WouldBlock, а не зависание.
        tls13::Error::Timeout => TransportError::WouldBlock,
        tls13::Error::UnexpectedEof | tls13::Error::Alert(_) => TransportError::Closed,
        _ => TransportError::Failed,
    }
}

impl<T: tls13::Transport> Transport for TlsAssistantTransport<T> {
    fn is_secure(&self) -> bool {
        true
    }

    fn send(&mut self, data: &[u8]) -> Result<usize, TransportError> {
        self.client
            .write_app(&mut self.inner, self.deadline_ms, data)
            .map(|()| data.len())
            .map_err(map_error)
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TransportError> {
        // Ok(0) — чистое закрытие по close_notify (EOF для помощника).
        self.client
            .read_app(&mut self.inner, self.deadline_ms, buf)
            .map_err(map_error)
    }
}
