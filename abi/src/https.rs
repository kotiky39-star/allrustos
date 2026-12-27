//! WP16.5.7: HTTPS-клиент HTTP/1.1 поверх TLS 1.3 (16.5.5/16.5.6),
//! узкий честный срез 🟡 PARTIAL. Без внешних крейтов, без alloc:
//! голова и тело ответа пишутся в буферы вызывающего.
//!
//! Инвариант приёмки: прикладные данные не уходят до завершения
//! handshake и проверки цепочки/имени/времени. В проде это обеспечивает
//! тип: [`Session`] создаётся только [`Session::connect`], который
//! внутри вызывает `tls13::Client::connect` (валидатор, случайность и
//! доверенное время — интерфейсы 16.5.3/16.5.4; отсутствие любого —
//! отказ до прикладных байтов, а без случайности/времени — до любых
//! байтов вообще). Конструктора `Session` из сырого транспорта нет,
//! поэтому отправить запрос в обход установленного сеанса нельзя.
//! Дополнительно `Session::request` требует, чтобы `Host` запроса
//! совпадал с проверенным именем сервера (порт в `Host` допустим):
//! запрос нельзя увести на другой виртуальный хост по этому соединению.
//!
//! [`execute`] обобщён по [`EstablishedStream`] — контракту «handshake
//! и проверка доверия уже завершены». Единственная прод-реализация в
//! этом крейте — `Session`; фейковые реализации в тестах обязаны
//! честно изображать установленный сеанс, а не обход проверки.
//!
//! Политика среза (явная, не молчаливые fallback-и):
//! * методы только GET и POST; GET с телом — отказ, POST всегда с
//!   `Content-Length` (в т.ч. 0);
//! * один запрос на соединение (`Connection: close`), без
//!   keep-alive/пайплайнинга: повторный запрос по `Session` —
//!   [`Error::SessionUsed`]. Редиректы НЕ выполняются: 3xx
//!   возвращается вызывающему как есть (тело прочитано по обычным
//!   правилам), `Location` доступен через [`Response::header`];
//!   переход — новое соединение с повторной проверкой имени/цепочки;
//! * cookies нет: `Cookie` в запросе запрещён, `Set-Cookie` ответа
//!   просто заголовок в результате, нигде не сохраняется;
//! * `Accept-Encoding: identity` добавляется, если вызывающий не задал
//!   свой: декодирования gzip/br здесь нет, тело отдаётся как пришло;
//! * путь — только origin-form (`/path?query`), percent-encoding на
//!   вызывающем; фрагмент `#`, пробелы и управляющие символы — отказ;
//! * заголовки `Host`/`Content-Length`/`Transfer-Encoding`/
//!   `Connection`/`Cookie`/`Expect`/`Trailer`/`Upgrade`/`TE`
//!   вызывающему задавать запрещено — их ставит клиент или никто;
//! * ответ: HTTP/1.0 и HTTP/1.1, строгий CRLF (голый LF — отказ),
//!   obs-fold — отказ, промежуточные 1xx (кроме 101 — отказ)
//!   пропускаются с лимитом числа;
//! * фрейминг тела: `Content-Length`, `Transfer-Encoding: chunked`
//!   (только ровно один такой заголовок и ровно этот токен) или
//!   close-delimited до чистого EOF (над TLS чистоту даёт
//!   close_notify: обрезка без него — ошибка record layer).
//!   Smuggling-защита базовая: `Content-Length` вместе с
//!   `Transfer-Encoding` — отказ; несколько `Content-Length` (в т.ч.
//!   comma-список) с разными значениями — отказ, с одинаковыми —
//!   допустимы по RFC 9112 §6.3; битые/обрезанные ответы — отказ без
//!   частичного успеха;
//! * 204/304: тела нет и не читается; ненулевой `Content-Length` у
//!   204 и `Transfer-Encoding` у 204/304 — отказ, `Content-Length` у
//!   304 игнорируется (длина гипотетического тела по RFC 9110);
//! * trailers chunked-ответа проверяются по синтаксису и лимитам и
//!   игнорируются (не применяются к фреймингу); строка trailer
//!   ограничена ещё и 1024 байтами;
//! * лимиты [`Limits`] на голову/тело запроса и ответа, число и длину
//!   заголовков; эффективный лимит ответа — минимум из лимита и
//!   размера буфера вызывающего, превышение — [`Error::TooLarge`]
//!   без частичного тела;
//! * тайм-аут/отмена сквозные: один абсолютный `deadline_ms` на
//!   монотонных часах транспорта передаётся в каждое чтение/запись
//!   (как в `tls13`); соблюдение дедлайна — на транспорте, отмена =
//!   дедлайн в прошлом/истёкший, отдельной ручки отмены нет.
//!
//! Чего здесь НЕТ: живой приёмки (16.5.8), корней/времени/энтропии
//! (16.5.4, решения Максима), HTTP/2, сжатия, аутентификации сверх
//! заголовков вызывающего, повторных попыток. После любой ошибки
//! соединение непригодно: вызывающий закрывает `Session`.

use crate::tls13::{self, CertValidator, Config, RandomSource, Transport};
use crate::trust;

/// Жёсткий потолок числа заголовков ответа (размер хранилища диапазонов).
pub const MAX_HEADERS: usize = 64;
/// Потолок строки chunk-size (с расширениями).
const MAX_CHUNK_LINE: usize = 1024;
/// Потолок промежуточных 1xx-ответов перед финальным.
const MAX_INTERIM: usize = 4;

/// Ошибки HTTPS-клиента. Причины — короткие статические строки для
/// диагностики; секретов и содержимого ответов в них нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Запрос не проходит валидацию; ничего не отправлено.
    InvalidRequest(&'static str),
    /// `Host` запроса не совпадает с проверенным именем сервера;
    /// ничего не отправлено, сеанс ещё пригоден.
    HostMismatch,
    /// Ответ нарушает протокол/политику среза.
    InvalidResponse(&'static str),
    /// Превышен лимит [`Limits`] или размер буфера вызывающего.
    TooLarge(&'static str),
    /// Дедлайн истёк (соблюдение — на транспорте).
    Timeout,
    /// EOF раньше, чем ответ/тело завершены.
    UnexpectedEof,
    /// Ошибка TLS-слоя (handshake, alert, record layer).
    Tls(tls13::Error),
    /// Гейт доверия 16.5.4 отказал до любых байтов (нет корней/
    /// достоверного времени/энтропии): запрос не отправлялся.
    Trust(trust::Refusal),
    /// Ошибка установленного потока вне TLS (фейки/иные реализации).
    Transport,
    /// По этому соединению запрос уже выполнялся (один на соединение).
    SessionUsed,
}

fn map_tls(e: tls13::Error) -> Error {
    match e {
        tls13::Error::Timeout => Error::Timeout,
        tls13::Error::UnexpectedEof => Error::UnexpectedEof,
        other => Error::Tls(other),
    }
}

/// Установленный защищённый поток: handshake завершён, цепочка, имя и
/// время проверены ДО первого вызова `write_all`. Реализация, не
/// гарантирующая этого, нарушает инвариант приёмки WP16.5; в проде
/// используется только [`Session`].
pub trait EstablishedStream {
    /// Записать все байты или вернуть ошибку; `deadline_ms` —
    /// абсолютный момент на монотонных часах транспорта.
    fn write_all(&mut self, buf: &[u8], deadline_ms: u64) -> Result<(), Error>;
    /// Прочитать до `buf.len()` байт; `Ok(0)` — только чистый EOF.
    fn read(&mut self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, Error>;
}

/// Метод запроса. Других методов в срезе нет.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
        }
    }
}

/// Запрос. `host` — имя (и необязательный `:порт`) для заголовка
/// `Host`; по `Session` обязано совпадать с проверенным именем.
/// `path` — origin-form с ведущим `/`. Заголовки — пары имя/значение
/// без запрещённых имён (см. документацию модуля).
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: Method,
    pub host: &'a str,
    pub path: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

/// Лимиты среза. Все проверяются до/во время чтения; превышение —
/// [`Error::TooLarge`], а не усечение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Голова запроса целиком (строка запроса + заголовки + CRLF).
    pub max_request_head: usize,
    /// Тело запроса.
    pub max_request_body: usize,
    /// Число заголовков запроса и ответа (и trailers).
    pub max_headers: usize,
    /// Длина одной строки заголовка ответа (без CRLF) и trailer.
    pub max_header_line: usize,
    /// Голова ответа целиком; эффективный лимит — ещё и размер
    /// `head_buf` вызывающего.
    pub max_response_head: usize,
    /// Тело ответа; эффективный лимит — ещё и размер `body_buf`.
    pub max_response_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_head: 8 * 1024,
            max_request_body: 1024 * 1024,
            max_headers: MAX_HEADERS,
            max_header_line: 8 * 1024,
            max_response_head: 32 * 1024,
            max_response_body: 4 * 1024 * 1024,
        }
    }
}

/// Диапазоны имени и значения заголовка внутри `head_buf` вызывающего.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Header {
    pub name: (usize, usize),
    pub value: (usize, usize),
}

/// Результат запроса. Голова ответа лежит в `head_buf[..head_len]`
/// вызывающего (как пришла, включая статусную строку), тело — в
/// `body_buf[..body_len]`. Диапазоны заголовков указывают в `head_buf`.
#[derive(Clone, Copy, Debug)]
pub struct Response {
    pub status: u16,
    pub head_len: usize,
    pub body_len: usize,
    /// Тело было close-delimited (без CL/chunked, до чистого EOF).
    pub close_delimited: bool,
    headers: [Header; MAX_HEADERS],
    header_count: usize,
}

impl Response {
    /// Число заголовков ответа.
    pub fn header_count(&self) -> usize {
        self.header_count
    }

    /// Заголовок по индексу: (имя, значение) срезами `head_buf`.
    pub fn header_at<'a>(&self, head_buf: &'a [u8], index: usize) -> Option<(&'a [u8], &'a [u8])> {
        let h = self.headers.get(index)?;
        if index >= self.header_count {
            return None;
        }
        Some((
            &head_buf[h.name.0..h.name.1],
            &head_buf[h.value.0..h.value.1],
        ))
    }

    /// Первое значение заголовка по имени (без учёта регистра).
    pub fn header<'a>(&self, head_buf: &'a [u8], name: &str) -> Option<&'a [u8]> {
        (0..self.header_count).find_map(|i| {
            let (n, v) = self.header_at(head_buf, i)?;
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                Some(v)
            } else {
                None
            }
        })
    }
}

/// Установленное HTTPS-соединение: TLS 1.3 клиент + транспорт +
/// проверенное имя сервера. Создаётся только [`Session::connect`].
/// Держит `tls13::Client` (~85 КиБ буферов): не на маленьком стеке.
pub struct Session<'a, T: Transport> {
    client: tls13::Client,
    transport: &'a mut T,
    server_name: [u8; 253],
    server_name_len: usize,
    used: bool,
}

impl<'a, T: Transport> Session<'a, T> {
    /// Полный handshake с проверкой цепочки/имени/времени поверх
    /// транспорта. До возврата `Ok` прикладные данные по этому
    /// соединению отправить невозможно: объекта `Session` ещё нет.
    /// Без случайности или доверенного времени — отказ до любых байтов.
    pub fn connect(
        transport: &'a mut T,
        config: &Config<'_>,
        random: Option<&mut dyn RandomSource>,
        validator: &dyn CertValidator,
    ) -> Result<Self, Error> {
        if config.server_name.len() > 253 {
            return Err(Error::Tls(tls13::Error::InvalidName));
        }
        let mut server_name = [0u8; 253];
        server_name[..config.server_name.len()].copy_from_slice(config.server_name.as_bytes());
        let client = tls13::Client::connect(transport, config, random, validator).map_err(map_tls)?;
        Ok(Self {
            client,
            transport,
            server_name,
            server_name_len: config.server_name.len(),
            used: false,
        })
    }

    /// Handshake через гейт доверия 16.5.4: бандл корней, доверенное
    /// время и энтропия проверяются `trust::authorize` ДО касания
    /// транспорта; отказ — [`Error::Trust`], ни байта в сеть.
    /// Валидатор — `X509Validator::from_bundle`, случайность —
    /// `CheckedRandom` поверх источника вызывающего.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_trust(
        transport: &'a mut T,
        server_name: &str,
        deadline_ms: u64,
        bundle: Option<&trust::RootBundle<'_>>,
        clock: &dyn trust::TrustedClock,
        entropy: &mut dyn trust::EntropySource,
        policy: &trust::TimePolicy,
        guard: &mut trust::MonotonicGuard,
        mono_ms: u64,
    ) -> Result<Self, Error> {
        let authorized =
            trust::authorize(bundle, clock, entropy.quality(), policy, guard, mono_ms)
                .map_err(Error::Trust)?;
        let bundle = bundle.expect("authorize checked roots");
        let validator = tls13::X509Validator::from_bundle(bundle);
        let config = Config::trusted(server_name, deadline_ms, &authorized);
        let mut random = trust::CheckedRandom::new(entropy);
        Self::connect(transport, &config, Some(&mut random), &validator)
    }

    /// Сервер выбрал ALPN http/1.1 (отсутствие ALPN допустимо).
    pub fn alpn_http11(&self) -> bool {
        self.client.alpn_http11()
    }

    /// Выполнить единственный запрос по этому соединению. `Host`
    /// обязан совпадать с проверенным именем сервера (порт допустим),
    /// иначе [`Error::HostMismatch`] и ничего не отправлено.
    pub fn request(
        &mut self,
        req: &Request<'_>,
        limits: &Limits,
        deadline_ms: u64,
        head_buf: &mut [u8],
        body_buf: &mut [u8],
    ) -> Result<Response, Error> {
        if self.used {
            return Err(Error::SessionUsed);
        }
        let validated = &self.server_name[..self.server_name_len];
        if !host_matches(req.host, validated) {
            return Err(Error::HostMismatch);
        }
        self.used = true;
        execute(self, req, limits, deadline_ms, head_buf, body_buf)
    }

    /// Отправить close_notify.
    pub fn close(&mut self, deadline_ms: u64) -> Result<(), Error> {
        self.client
            .close(self.transport, deadline_ms)
            .map_err(map_tls)
    }
}

impl<T: Transport> EstablishedStream for Session<'_, T> {
    fn write_all(&mut self, buf: &[u8], deadline_ms: u64) -> Result<(), Error> {
        self.client
            .write_app(self.transport, deadline_ms, buf)
            .map_err(map_tls)
    }

    fn read(&mut self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, Error> {
        self.client
            .read_app(self.transport, deadline_ms, buf)
            .map_err(map_tls)
    }
}

/// `host` вида `имя` или `имя:порт` совпадает с проверенным именем
/// (регистр не важен). IP-литералы в срезе не поддерживаются.
fn host_matches(host: &str, validated_name: &[u8]) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if let Some(port) = port {
        if port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u32>().map_or(true, |p| p == 0 || p > 65535)
        {
            return false;
        }
    }
    !name.is_empty() && name.as_bytes().eq_ignore_ascii_case(validated_name)
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_header_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|&b| is_token_char(b))
}

/// Значение заголовка: HTAB, видимый ASCII, obs-text; без управляющих.
fn valid_header_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b) || b >= 0x80)
}

const FORBIDDEN_REQUEST_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "cookie",
    "expect",
    "trailer",
    "upgrade",
    "te",
];

/// Валидация запроса целиком до первого байта; возвращает длину
/// головы и флаг «вызывающий задал Accept-Encoding».
fn validate_request(req: &Request<'_>, limits: &Limits) -> Result<(usize, bool), Error> {
    // Путь: origin-form, без фрагмента/пробелов/управляющих/не-ASCII.
    if !req.path.starts_with('/')
        || !req
            .path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
    {
        return Err(Error::InvalidRequest("path must be origin-form"));
    }
    // Host: LDH-имя и необязательный порт; литералы не поддерживаются.
    if req.host.is_empty() || req.host.len() > 259 || !req.host.is_ascii() {
        return Err(Error::InvalidRequest("bad host"));
    }
    let (name, port) = match req.host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (req.host, None),
    };
    if name.is_empty()
        || name.len() > 253
        || !name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::InvalidRequest("bad host"));
    }
    if let Some(port) = port {
        if port.is_empty()
            || port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u32>().map_or(true, |p| p == 0 || p > 65535)
        {
            return Err(Error::InvalidRequest("bad host port"));
        }
    }
    if req.method == Method::Get && !req.body.is_empty() {
        return Err(Error::InvalidRequest("GET with body"));
    }
    if req.body.len() > limits.max_request_body {
        return Err(Error::TooLarge("request body"));
    }
    if req.headers.len() > limits.max_headers.min(MAX_HEADERS) {
        return Err(Error::TooLarge("request headers"));
    }
    let mut accept_encoding = false;
    let mut head_len = req.method.as_str().len() + 1 + req.path.len() + " HTTP/1.1\r\n".len();
    head_len += "Host: ".len() + req.host.len() + 2;
    head_len += "Connection: close\r\n".len();
    if req.method == Method::Post {
        head_len += "Content-Length: ".len() + decimal_len(req.body.len()) + 2;
    }
    for (name, value) in req.headers {
        if !valid_header_name(name.as_bytes()) {
            return Err(Error::InvalidRequest("bad header name"));
        }
        if FORBIDDEN_REQUEST_HEADERS
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
        {
            return Err(Error::InvalidRequest("forbidden header"));
        }
        if !valid_header_value(value.as_bytes())
            || value.starts_with([' ', '\t'])
            || value.ends_with([' ', '\t'])
        {
            return Err(Error::InvalidRequest("bad header value"));
        }
        if name.eq_ignore_ascii_case("accept-encoding") {
            accept_encoding = true;
        }
        head_len += name.len() + 2 + value.len() + 2;
    }
    if !accept_encoding {
        head_len += "Accept-Encoding: identity\r\n".len();
    }
    head_len += 2;
    if head_len > limits.max_request_head {
        return Err(Error::TooLarge("request head"));
    }
    Ok((head_len, accept_encoding))
}

fn decimal_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

/// Буферизованный читатель поверх установленного потока: голова и
/// тело могут прийти одним чтением, остаток не теряется.
struct Reader<'a, S: EstablishedStream> {
    stream: &'a mut S,
    deadline_ms: u64,
    buf: [u8; 4096],
    pos: usize,
    len: usize,
    eof: bool,
}

impl<S: EstablishedStream> Reader<'_, S> {
    fn fill(&mut self) -> Result<usize, Error> {
        if self.pos < self.len {
            return Ok(self.len - self.pos);
        }
        if self.eof {
            return Ok(0);
        }
        self.pos = 0;
        self.len = self.stream.read(&mut self.buf, self.deadline_ms)?;
        if self.len == 0 {
            self.eof = true;
        }
        Ok(self.len)
    }

    fn next_byte(&mut self) -> Result<Option<u8>, Error> {
        if self.fill()? == 0 {
            return Ok(None);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(Some(b))
    }

    /// Прочитать ровно `dst.len()` байт; EOF раньше — UnexpectedEof.
    fn read_exact(&mut self, dst: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < dst.len() {
            if self.fill()? == 0 {
                return Err(Error::UnexpectedEof);
            }
            let n = (self.len - self.pos).min(dst.len() - done);
            dst[done..done + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            done += n;
        }
        Ok(())
    }

    /// Прочитать до `dst.len()` байт; `Ok(0)` — чистый EOF.
    fn read_up_to(&mut self, dst: &mut [u8]) -> Result<usize, Error> {
        if self.fill()? == 0 {
            return Ok(0);
        }
        let n = (self.len - self.pos).min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    /// Строка до CRLF включительно в `out`, вернуть длину без CRLF.
    /// Голый LF, NUL и переполнение `out` — отказ.
    fn read_line(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let mut n = 0;
        loop {
            let b = self.next_byte()?.ok_or(Error::UnexpectedEof)?;
            if b == b'\n' {
                if n == 0 || out[n - 1] != b'\r' {
                    return Err(Error::InvalidResponse("bare LF"));
                }
                return Ok(n - 1);
            }
            if b == 0 {
                return Err(Error::InvalidResponse("NUL in line"));
            }
            if n >= out.len() {
                return Err(Error::TooLarge("line"));
            }
            out[n] = b;
            n += 1;
        }
    }
}

/// Выполнить запрос по установленному потоку. Политика — в
/// документации модуля. После ошибки поток непригоден.
pub fn execute<S: EstablishedStream>(
    stream: &mut S,
    req: &Request<'_>,
    limits: &Limits,
    deadline_ms: u64,
    head_buf: &mut [u8],
    body_buf: &mut [u8],
) -> Result<Response, Error> {
    let (_head_len, accept_encoding) = validate_request(req, limits)?;

    // Голова пишется кусками; валидация уже пройдена целиком.
    let mut line = [0u8; 64];
    stream.write_all(req.method.as_str().as_bytes(), deadline_ms)?;
    stream.write_all(b" ", deadline_ms)?;
    stream.write_all(req.path.as_bytes(), deadline_ms)?;
    stream.write_all(b" HTTP/1.1\r\nHost: ", deadline_ms)?;
    stream.write_all(req.host.as_bytes(), deadline_ms)?;
    stream.write_all(b"\r\nConnection: close\r\n", deadline_ms)?;
    if !accept_encoding {
        stream.write_all(b"Accept-Encoding: identity\r\n", deadline_ms)?;
    }
    if req.method == Method::Post {
        let n = write_decimal(&mut line, req.body.len());
        stream.write_all(b"Content-Length: ", deadline_ms)?;
        stream.write_all(&line[..n], deadline_ms)?;
        stream.write_all(b"\r\n", deadline_ms)?;
    }
    for (name, value) in req.headers {
        stream.write_all(name.as_bytes(), deadline_ms)?;
        stream.write_all(b": ", deadline_ms)?;
        stream.write_all(value.as_bytes(), deadline_ms)?;
        stream.write_all(b"\r\n", deadline_ms)?;
    }
    stream.write_all(b"\r\n", deadline_ms)?;
    if !req.body.is_empty() {
        stream.write_all(req.body, deadline_ms)?;
    }

    let mut reader = Reader {
        stream,
        deadline_ms,
        buf: [0; 4096],
        pos: 0,
        len: 0,
        eof: false,
    };
    let head_limit = limits.max_response_head.min(head_buf.len());
    let body_limit = limits.max_response_body.min(body_buf.len());

    // Голова финального ответа; промежуточные 1xx пропускаются.
    let mut interim = 0;
    let (status, head_len, headers, header_count) = loop {
        let head_len = read_head(&mut reader, &mut head_buf[..head_limit])?;
        let parsed = parse_head(&head_buf[..head_len], limits)?;
        if (100..200).contains(&parsed.0) {
            if parsed.0 == 101 {
                return Err(Error::InvalidResponse("101 switching protocols"));
            }
            interim += 1;
            if interim > MAX_INTERIM {
                return Err(Error::InvalidResponse("too many interim responses"));
            }
            continue;
        }
        break (parsed.0, head_len, parsed.1, parsed.2);
    };

    let framing = framing(&head_buf[..head_len], &headers[..header_count], status)?;
    let (body_len, close_delimited) = match framing {
        Framing::Empty => (0, false),
        Framing::Length(cl) => {
            let cl = usize::try_from(cl).map_err(|_| Error::TooLarge("response body"))?;
            if cl > body_limit {
                return Err(Error::TooLarge("response body"));
            }
            reader.read_exact(&mut body_buf[..cl])?;
            (cl, false)
        }
        Framing::Chunked => (read_chunked(&mut reader, body_buf, body_limit, limits)?, false),
        Framing::CloseDelimited => {
            let mut done = 0;
            loop {
                if done == body_limit {
                    // Лимит исчерпан: ещё байт — превышение, EOF — ровно впритык.
                    if reader.next_byte()?.is_some() {
                        return Err(Error::TooLarge("response body"));
                    }
                    break;
                }
                let n = reader.read_up_to(&mut body_buf[done..body_limit])?;
                if n == 0 {
                    break;
                }
                done += n;
            }
            (done, true)
        }
    };

    Ok(Response {
        status,
        head_len,
        body_len,
        close_delimited,
        headers,
        header_count,
    })
}

fn write_decimal(out: &mut [u8], mut n: usize) -> usize {
    let mut tmp = [0u8; 20];
    let mut i = 0;
    loop {
        tmp[i] = b'0' + (n % 10) as u8;
        i += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for j in 0..i {
        out[j] = tmp[i - 1 - j];
    }
    i
}

/// Накопить голову ответа (до CRLFCRLF) в `head_buf`, вернуть длину.
/// Строгий CRLF; EOF до конца головы — UnexpectedEof.
fn read_head<S: EstablishedStream>(
    reader: &mut Reader<'_, S>,
    head_buf: &mut [u8],
) -> Result<usize, Error> {
    let mut n = 0;
    loop {
        let b = reader.next_byte()?.ok_or(Error::UnexpectedEof)?;
        if b == 0 {
            return Err(Error::InvalidResponse("NUL in response head"));
        }
        if b == b'\n' && (n == 0 || head_buf[n - 1] != b'\r') {
            return Err(Error::InvalidResponse("bare LF"));
        }
        if n >= head_buf.len() {
            return Err(Error::TooLarge("response head"));
        }
        head_buf[n] = b;
        n += 1;
        if n >= 4 && &head_buf[n - 4..n] == b"\r\n\r\n" {
            return Ok(n);
        }
    }
}

/// Разобрать голову: статус и диапазоны заголовков.
fn parse_head(
    head: &[u8],
    limits: &Limits,
) -> Result<(u16, [Header; MAX_HEADERS], usize), Error> {
    let mut lines = Lines { head, pos: 0 };
    let status_line = lines.next().ok_or(Error::InvalidResponse("empty head"))?;
    let status = parse_status_line(&head[status_line.0..status_line.1])?;

    let mut headers = [Header::default(); MAX_HEADERS];
    let mut count = 0;
    let max_headers = limits.max_headers.min(MAX_HEADERS);
    while let Some((start, end)) = lines.next() {
        if start == end {
            break; // пустая строка — конец головы
        }
        if end - start > limits.max_header_line {
            return Err(Error::TooLarge("header line"));
        }
        let line = &head[start..end];
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(Error::InvalidResponse("obs-fold"));
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(Error::InvalidResponse("header without colon"))?;
        let name = &line[..colon];
        if !valid_header_name(name) {
            return Err(Error::InvalidResponse("bad header name"));
        }
        let mut vstart = colon + 1;
        let mut vend = line.len();
        while vstart < vend && (line[vstart] == b' ' || line[vstart] == b'\t') {
            vstart += 1;
        }
        while vend > vstart && (line[vend - 1] == b' ' || line[vend - 1] == b'\t') {
            vend -= 1;
        }
        if !valid_header_value(&line[vstart..vend]) {
            return Err(Error::InvalidResponse("bad header value"));
        }
        if count >= max_headers {
            return Err(Error::TooLarge("response headers"));
        }
        headers[count] = Header {
            name: (start, start + colon),
            value: (start + vstart, start + vend),
        };
        count += 1;
    }
    Ok((status, headers, count))
}

/// Итератор строк головы по CRLF: диапазоны без CRLF.
struct Lines<'a> {
    head: &'a [u8],
    pos: usize,
}

impl Lines<'_> {
    fn next(&mut self) -> Option<(usize, usize)> {
        if self.pos >= self.head.len() {
            return None;
        }
        let start = self.pos;
        let mut i = start;
        while i + 1 < self.head.len() {
            if self.head[i] == b'\r' && self.head[i + 1] == b'\n' {
                self.pos = i + 2;
                return Some((start, i));
            }
            i += 1;
        }
        self.pos = self.head.len();
        Some((start, self.head.len()))
    }
}

fn parse_status_line(line: &[u8]) -> Result<u16, Error> {
    // HTTP/1.0|HTTP/1.1 SP 3DIGIT [SP reason]
    if line.len() < 12
        || !(&line[..8] == b"HTTP/1.0" || &line[..8] == b"HTTP/1.1")
        || line[8] != b' '
        || !line[9..12].iter().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidResponse("bad status line"));
    }
    if line.len() > 12 {
        if line[12] != b' ' || !valid_header_value(&line[13..]) {
            return Err(Error::InvalidResponse("bad status line"));
        }
    }
    let status = (line[9] - b'0') as u16 * 100
        + (line[10] - b'0') as u16 * 10
        + (line[11] - b'0') as u16;
    if status < 100 {
        return Err(Error::InvalidResponse("bad status code"));
    }
    Ok(status)
}

enum Framing {
    Empty,
    Length(u64),
    Chunked,
    CloseDelimited,
}

/// Фрейминг тела по заголовкам, со smuggling-защитой среза.
fn framing(head: &[u8], headers: &[Header], status: u16) -> Result<Framing, Error> {
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding: Option<&[u8]> = None;
    for h in headers {
        let name = &head[h.name.0..h.name.1];
        let value = &head[h.value.0..h.value.1];
        if name.eq_ignore_ascii_case(b"content-length") {
            // Comma-список допустим только из одинаковых значений.
            for part in value.split(|&b| b == b',') {
                let part = trim_ows(part);
                let parsed = parse_decimal(part)
                    .ok_or(Error::InvalidResponse("bad content-length"))?;
                match content_length {
                    None => content_length = Some(parsed),
                    Some(prev) if prev == parsed => {}
                    Some(_) => {
                        return Err(Error::InvalidResponse("conflicting content-length"));
                    }
                }
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if transfer_encoding.is_some() {
                return Err(Error::InvalidResponse("multiple transfer-encoding"));
            }
            transfer_encoding = Some(value);
        }
    }
    let chunked = match transfer_encoding {
        None => false,
        Some(value) if value.eq_ignore_ascii_case(b"chunked") => true,
        Some(_) => return Err(Error::InvalidResponse("unsupported transfer-encoding")),
    };
    if chunked && content_length.is_some() {
        return Err(Error::InvalidResponse(
            "content-length with transfer-encoding",
        ));
    }
    if status == 204 || status == 304 {
        if chunked {
            return Err(Error::InvalidResponse("transfer-encoding on 204/304"));
        }
        if status == 204 && content_length.is_some_and(|cl| cl != 0) {
            return Err(Error::InvalidResponse("content-length on 204"));
        }
        return Ok(Framing::Empty);
    }
    if chunked {
        Ok(Framing::Chunked)
    } else if let Some(cl) = content_length {
        Ok(Framing::Length(cl))
    } else {
        Ok(Framing::CloseDelimited)
    }
}

fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn parse_decimal(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 19 {
        return None;
    }
    let mut n: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(n)
}

/// Chunked-тело в `body_buf[..body_limit]`, вернуть длину.
/// Trailers проверяются по синтаксису/лимитам и игнорируются.
fn read_chunked<S: EstablishedStream>(
    reader: &mut Reader<'_, S>,
    body_buf: &mut [u8],
    body_limit: usize,
    limits: &Limits,
) -> Result<usize, Error> {
    let mut done = 0;
    let mut line = [0u8; MAX_CHUNK_LINE];
    loop {
        let n = reader.read_line(&mut line)?;
        let size = parse_chunk_size(&line[..n])?;
        if size == 0 {
            // Trailers до пустой строки: синтаксис и лимиты, без применения.
            let mut trailers = 0;
            let mut trailer_bytes = 0usize;
            loop {
                let mut tline = [0u8; 1024];
                let cap = limits.max_header_line.min(tline.len());
                let tn = reader.read_line(&mut tline[..cap])?;
                if tn == 0 {
                    break;
                }
                trailers += 1;
                trailer_bytes += tn + 2;
                if trailers > limits.max_headers.min(MAX_HEADERS)
                    || trailer_bytes > limits.max_response_head
                {
                    return Err(Error::TooLarge("trailers"));
                }
                validate_trailer_line(&tline[..tn])?;
            }
            return Ok(done);
        }
        let size = usize::try_from(size).map_err(|_| Error::TooLarge("response body"))?;
        if size > body_limit - done {
            return Err(Error::TooLarge("response body"));
        }
        reader.read_exact(&mut body_buf[done..done + size])?;
        done += size;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(Error::InvalidResponse("chunk without CRLF"));
        }
    }
}

fn parse_chunk_size(line: &[u8]) -> Result<u64, Error> {
    let mut i = 0;
    let mut size: u64 = 0;
    while i < line.len() && line[i].is_ascii_hexdigit() {
        let digit = (line[i] as char).to_digit(16).expect("hexdigit") as u64;
        size = size
            .checked_mul(16)
            .and_then(|s| s.checked_add(digit))
            .ok_or(Error::InvalidResponse("chunk size overflow"))?;
        i += 1;
    }
    if i == 0 || i > 16 {
        return Err(Error::InvalidResponse("bad chunk size"));
    }
    // Расширения после ';' игнорируются, но без управляющих символов;
    // пробелы допустимы только вокруг ';' (BWS).
    let rest = trim_ows(&line[i..]);
    if !rest.is_empty() {
        if rest[0] != b';' || !valid_header_value(rest) {
            return Err(Error::InvalidResponse("bad chunk extension"));
        }
    }
    Ok(size)
}

fn validate_trailer_line(line: &[u8]) -> Result<(), Error> {
    if line[0] == b' ' || line[0] == b'\t' {
        return Err(Error::InvalidResponse("obs-fold in trailers"));
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(Error::InvalidResponse("trailer without colon"))?;
    if !valid_header_name(&line[..colon]) || !valid_header_value(trim_ows(&line[colon + 1..])) {
        return Err(Error::InvalidResponse("bad trailer"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matches_validated_name() {
        assert!(host_matches("example.com", b"example.com"));
        assert!(host_matches("EXAMPLE.com:8443", b"example.com"));
        assert!(!host_matches("evil.com", b"example.com"));
        assert!(!host_matches("example.com.evil.com", b"example.com"));
        assert!(!host_matches("example.com:0", b"example.com"));
        assert!(!host_matches("example.com:65536", b"example.com"));
        assert!(!host_matches("example.com:", b"example.com"));
        assert!(!host_matches(":443", b"example.com"));
    }

    #[test]
    fn decimal_and_chunk_size_parsing() {
        assert_eq!(parse_decimal(b"0"), Some(0));
        assert_eq!(parse_decimal(b"00042"), Some(42));
        assert_eq!(parse_decimal(b""), None);
        assert_eq!(parse_decimal(b"4 2"), None);
        assert_eq!(parse_decimal(b"+42"), None);
        assert_eq!(parse_decimal(b"99999999999999999999"), None);
        assert_eq!(parse_chunk_size(b"a"), Ok(10));
        assert_eq!(parse_chunk_size(b"A; ext=1"), Ok(10));
        assert_eq!(parse_chunk_size(b"0"), Ok(0));
        assert!(parse_chunk_size(b"").is_err());
        assert!(parse_chunk_size(b"g").is_err());
        assert!(parse_chunk_size(b"a b").is_err());
        assert!(parse_chunk_size(b"fffffffffffffffff").is_err());
    }
}
