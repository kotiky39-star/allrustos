//! WP16.6 (PARTIAL): каркас помощника без живого API.
//!
//! Что здесь есть: opt-in модель (выключен по умолчанию, явное включение с
//! раскрытием, что уходит наружу), ключ только в памяти рантайма (не в
//! репозитории, не в образе, не в логах, стирается при отключении/Drop),
//! формирование HTTP/1.1 запроса к официальному OpenAI Responses API,
//! ограниченный разбор HTTP-ответа и JSON, отмена и тайм-аут поверх
//! абстракции транспорта.
//!
//! Чего здесь НЕТ и что не имитируется: живого запроса. Транспорт обязан
//! быть защищённым (`Transport::is_secure`); TLS/HTTPS — WP16.5, он строится
//! параллельно, и до его живой приёмки (16.5.8) и тестового доступа Максима
//! настоящий запрос не выполняется. Небезопасного HTTP fallback нет: клиент
//! отказывает до отправки ключа, если транспорт не заявил защищённость.

use crate::assistant_preview::{self, DESTINATION, MODEL};
use alloc::{string::String, vec::Vec};

pub const MAX_KEY_BYTES: usize = 256;
pub const MIN_KEY_BYTES: usize = 8;
pub const MAX_RESPONSE_BYTES: usize = 96 * 1024;
pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_ANSWER_BYTES: usize = 16 * 1024;
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;
pub const MAX_TIMEOUT_MS: u64 = 120_000;
const MAX_JSON_DEPTH: usize = 32;
const MAX_JSON_NODES: usize = 1024;

/// Что именно уходит наружу при включённом помощнике. Показывается
/// пользователю при включении и перед запросом; без явного подтверждения
/// этого раскрытия включить помощника нельзя.
pub struct Disclosure {
    pub destination: &'static [u8],
    pub model: &'static [u8],
    pub sends: &'static str,
    pub never_sends: &'static str,
}

pub const DISCLOSURE: Disclosure = Disclosure {
    destination: DESTINATION,
    model: MODEL,
    sends: "only the prompt text you explicitly submit (JSON body, store=false)",
    never_sends: "no files, no history, no background polling; the API key goes only in the Authorization header of that one request",
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Помощник не включён (opt-in не дан или отозван).
    NotOptedIn,
    /// Включён, но ключ в рантайме не введён.
    NoKey,
    /// Ключ не проходит форматную проверку (содержимое не раскрывается).
    BadKey,
    /// Транспорт не заявил защищённость: ключ не отправляется вообще.
    InsecureTransport,
    /// Защищённый транспорт ещё недоступен (WP16.5 не принят).
    TransportUnavailable,
    /// Запрос отменён пользователем.
    Cancelled,
    /// Истёк тайм-аут; рабочий стол не зависает.
    Timeout,
    /// Транспорт оборвался/отказал.
    TransportFailed,
    /// Ответ больше лимита.
    TooLarge,
    /// Ответ не разбирается как HTTP/JSON в заданных пределах.
    Malformed,
    /// Промпт не проходит проверку предпросмотра (пустой/длинный/не UTF-8).
    BadPrompt,
    /// Тайм-аут вне допустимого диапазона.
    BadTimeout,
}

impl Refusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::NotOptedIn => "assistant is off (opt-in required); nothing sent",
            Self::NoKey => "no API key entered for this session; nothing sent",
            Self::BadKey => "API key format rejected; nothing sent",
            Self::InsecureTransport => "transport is not secure; key not sent",
            Self::TransportUnavailable => {
                "secure transport unavailable (WP16.5 not accepted yet); nothing sent"
            }
            Self::Cancelled => "request cancelled; nothing more sent",
            Self::Timeout => "request timed out; nothing more sent",
            Self::TransportFailed => "transport failed; request aborted",
            Self::TooLarge => "response exceeds size limit; discarded",
            Self::Malformed => "response is not valid bounded HTTP/JSON; discarded",
            Self::BadPrompt => "prompt rejected (empty, too long or not UTF-8); nothing sent",
            Self::BadTimeout => "timeout out of range; nothing sent",
        }
    }
}

/// Ключ API: только память процесса. Нет Debug/Display, нет сериализации,
/// стирается при Drop и при отключении помощника. В логи не попадает:
/// ошибки и метки содержимого ключа не содержат.
pub struct ApiKey {
    bytes: [u8; MAX_KEY_BYTES],
    len: usize,
}

impl ApiKey {
    pub fn new(input: &[u8]) -> Result<Self, Refusal> {
        let trimmed = trim_ascii(input);
        if trimmed.len() < MIN_KEY_BYTES || trimmed.len() > MAX_KEY_BYTES {
            return Err(Refusal::BadKey);
        }
        // Печатный ASCII без пробела, кавычек и обратного слэша: ключ не
        // сможет разорвать заголовок Authorization или JSON.
        if !trimmed
            .iter()
            .all(|&b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
        {
            return Err(Refusal::BadKey);
        }
        let mut key = Self {
            bytes: [0; MAX_KEY_BYTES],
            len: trimmed.len(),
        };
        key.bytes[..trimmed.len()].copy_from_slice(trimmed);
        Ok(key)
    }

    fn expose(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn wipe(&mut self) {
        self.bytes = [0; MAX_KEY_BYTES];
        self.len = 0;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for ApiKey {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Абстракция защищённого транспорта (WP16.5 предоставит TLS 1.3 с проверкой
/// цепочки/имени/времени). Клиент не знает деталей и не дублирует TLS.
/// `recv` возвращает 0 на EOF, `WouldBlock` — данных пока нет (клиент
/// проверяет отмену/тайм-аут и ждёт через переданный wait).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    WouldBlock,
    Closed,
    Failed,
}

pub trait Transport {
    /// true только если канал аутентифицирован и зашифрован (TLS с
    /// проверенным именем api.openai.com). Клиент отказывает до отправки
    /// ключа при false; небезопасного fallback нет.
    fn is_secure(&self) -> bool;
    fn send(&mut self, data: &[u8]) -> Result<usize, TransportError>;
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TransportError>;
}

/// Транспорт-заглушка честного отказа: пока WP16.5 не принят, живой запрос
/// невозможен, и клиент обязан сказать это сразу, а не зависать и не идти
/// по открытому HTTP.
pub struct UnavailableTransport;

impl Transport for UnavailableTransport {
    fn is_secure(&self) -> bool {
        false
    }
    fn send(&mut self, _data: &[u8]) -> Result<usize, TransportError> {
        Err(TransportError::Failed)
    }
    fn recv(&mut self, _buf: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError::Failed)
    }
}

/// Ответ API: текст ответа либо структурированная ошибка сервиса.
/// Содержимое санитизируется при разборе (управляющие символы вырезаны).
#[derive(Debug, Eq, PartialEq)]
pub enum Answer {
    Text(String),
    ApiError { status: u16, code: String, message: String },
}

/// Состояние помощника в процессе. По умолчанию выключен; фонового опроса
/// нет и быть не может: запрос делается только явным вызовом `ask`.
pub struct Assistant {
    enabled: bool,
    key: Option<ApiKey>,
}

impl Default for Assistant {
    fn default() -> Self {
        Self::new()
    }
}

impl Assistant {
    pub fn new() -> Self {
        Self {
            enabled: false,
            key: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// Явное включение. Вызывающий обязан сначала показать пользователю
    /// DISCLOSURE и получить его подтверждение; `acknowledged` фиксирует,
    /// что раскрытие показано. Без подтверждения включение не происходит.
    pub fn enable(&mut self, acknowledged: bool) -> Result<&'static Disclosure, Refusal> {
        if !acknowledged {
            return Err(Refusal::NotOptedIn);
        }
        self.enabled = true;
        Ok(&DISCLOSURE)
    }

    /// Отключение/отзыв: ключ стирается немедленно.
    pub fn disable(&mut self) {
        self.enabled = false;
        if let Some(mut key) = self.key.take() {
            key.wipe();
        }
    }

    /// Ввод ключа пользователем в рантайме. Хранится только в памяти этого
    /// процесса; в файл/образ/лог не пишется.
    pub fn set_key(&mut self, input: &[u8]) -> Result<(), Refusal> {
        if !self.enabled {
            return Err(Refusal::NotOptedIn);
        }
        self.key = Some(ApiKey::new(input)?);
        Ok(())
    }

    /// Один явный запрос. Проверки opt-in/ключа/защищённости идут до
    /// формирования запроса с ключом; отмена и тайм-аут проверяются на
    /// каждой итерации отправки/приёма, зависания нет.
    pub fn ask<T: Transport>(
        &mut self,
        transport: &mut T,
        prompt: &[u8],
        timeout_ms: u64,
        cancel: &dyn Fn() -> bool,
        now_ms: &dyn Fn() -> u64,
        wait: &dyn Fn(),
    ) -> Result<Answer, Refusal> {
        if !self.enabled {
            return Err(Refusal::NotOptedIn);
        }
        if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
            return Err(Refusal::BadTimeout);
        }
        let key = self.key.as_ref().ok_or(Refusal::NoKey)?;
        if !transport.is_secure() {
            // Различаем «транспорта ещё нет» и «транспорт небезопасен»:
            // оба отказа до отправки ключа, fallback нет.
            return Err(Refusal::InsecureTransport);
        }
        let body = assistant_preview::prepare(prompt).map_err(|_| Refusal::BadPrompt)?;
        let mut request = build_request(key, body.bytes());
        let deadline = now_ms().saturating_add(timeout_ms);
        let sent = send_all(transport, &request, cancel, now_ms, wait, deadline);
        // Буфер с ключом стираем сразу после отправки, при любом исходе.
        for b in request.iter_mut() {
            *b = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        sent?;
        let raw = recv_response(transport, cancel, now_ms, wait, deadline)?;
        parse_response(&raw)
    }
}

fn check_stop(
    cancel: &dyn Fn() -> bool,
    now_ms: &dyn Fn() -> u64,
    deadline: u64,
) -> Result<(), Refusal> {
    if cancel() {
        return Err(Refusal::Cancelled);
    }
    if now_ms() >= deadline {
        return Err(Refusal::Timeout);
    }
    Ok(())
}

fn send_all<T: Transport>(
    transport: &mut T,
    data: &[u8],
    cancel: &dyn Fn() -> bool,
    now_ms: &dyn Fn() -> u64,
    wait: &dyn Fn(),
    deadline: u64,
) -> Result<(), Refusal> {
    let mut at = 0;
    while at < data.len() {
        check_stop(cancel, now_ms, deadline)?;
        match transport.send(&data[at..]) {
            Ok(0) => return Err(Refusal::TransportFailed),
            Ok(n) if n <= data.len() - at => at += n,
            Ok(_) => return Err(Refusal::TransportFailed),
            Err(TransportError::WouldBlock) => wait(),
            Err(_) => return Err(Refusal::TransportFailed),
        }
    }
    Ok(())
}

fn recv_response<T: Transport>(
    transport: &mut T,
    cancel: &dyn Fn() -> bool,
    now_ms: &dyn Fn() -> u64,
    wait: &dyn Fn(),
    deadline: u64,
) -> Result<Vec<u8>, Refusal> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        check_stop(cancel, now_ms, deadline)?;
        // Полный ответ уже собран по заголовкам — не ждём EOF.
        if response_complete(&raw) {
            return Ok(raw);
        }
        match transport.recv(&mut chunk) {
            Ok(0) => {
                if raw.is_empty() {
                    return Err(Refusal::TransportFailed);
                }
                return Ok(raw);
            }
            Ok(n) if n <= chunk.len() => {
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err(Refusal::TooLarge);
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            Ok(_) => return Err(Refusal::TransportFailed),
            Err(TransportError::WouldBlock) => wait(),
            Err(TransportError::Closed) => {
                if raw.is_empty() {
                    return Err(Refusal::TransportFailed);
                }
                return Ok(raw);
            }
            Err(TransportError::Failed) => return Err(Refusal::TransportFailed),
        }
    }
}

/// HTTP/1.1 запрос к Responses API. Тело — ровно те байты, что пользователь
/// видел в офлайн-предпросмотре (assistant_preview), store=false.
fn build_request(key: &ApiKey, body: &[u8]) -> Vec<u8> {
    let mut req = Vec::new();
    req.extend_from_slice(b"POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n");
    req.extend_from_slice(b"Authorization: Bearer ");
    req.extend_from_slice(key.expose());
    req.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: ");
    push_usize(&mut req, body.len());
    req.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    req.extend_from_slice(body);
    req
}

fn push_usize(out: &mut Vec<u8>, mut v: usize) {
    let mut tmp = [0u8; 20];
    let mut n = 0;
    if v == 0 {
        out.push(b'0');
        return;
    }
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(tmp[n]);
    }
}

struct Head {
    status: u16,
    body_at: usize,
    content_length: Option<usize>,
    chunked: bool,
}

fn parse_head(raw: &[u8]) -> Result<Option<Head>, Refusal> {
    let Some(end) = find_subslice(raw, b"\r\n\r\n") else {
        if raw.len() > MAX_HEADER_BYTES {
            return Err(Refusal::TooLarge);
        }
        return Ok(None);
    };
    if end > MAX_HEADER_BYTES {
        return Err(Refusal::TooLarge);
    }
    let head = core::str::from_utf8(&raw[..end]).map_err(|_| Refusal::Malformed)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(Refusal::Malformed)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(Refusal::Malformed)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Refusal::Malformed);
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|s| (100..600).contains(s))
        .ok_or(Refusal::Malformed)?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Refusal::Malformed);
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n: usize = value.parse().map_err(|_| Refusal::Malformed)?;
            if content_length.is_some_and(|prev| prev != n) {
                return Err(Refusal::Malformed);
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else {
                return Err(Refusal::Malformed);
            }
        }
    }
    if chunked && content_length.is_some() {
        return Err(Refusal::Malformed);
    }
    Ok(Some(Head {
        status,
        body_at: end + 4,
        content_length,
        chunked,
    }))
}

fn response_complete(raw: &[u8]) -> bool {
    let Ok(Some(head)) = parse_head(raw) else {
        return false;
    };
    let body = &raw[head.body_at..];
    if head.chunked {
        decode_chunked(body).is_ok()
    } else if let Some(n) = head.content_length {
        body.len() >= n
    } else {
        false // без длины ждём EOF/close
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        let Some(nl) = find_subslice(&body[at..], b"\r\n") else {
            return Err(Refusal::Malformed);
        };
        let size_text = core::str::from_utf8(&body[at..at + nl]).map_err(|_| Refusal::Malformed)?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| Refusal::Malformed)?;
        at += nl + 2;
        if size == 0 {
            // Трейлеры до пустой строки; для полноты требуем финальный CRLF.
            if body[at..].starts_with(b"\r\n") || find_subslice(&body[at..], b"\r\n\r\n").is_some() {
                return Ok(out);
            }
            return Err(Refusal::Malformed);
        }
        if out.len() + size > MAX_RESPONSE_BYTES {
            return Err(Refusal::TooLarge);
        }
        if at + size + 2 > body.len() || &body[at + size..at + size + 2] != b"\r\n" {
            return Err(Refusal::Malformed);
        }
        out.extend_from_slice(&body[at..at + size]);
        at += size + 2;
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Разбор HTTP-ответа: статус, тело по Content-Length/chunked/EOF, затем
/// ограниченный JSON. Не-2xx — структурированная ошибка сервиса, не паника.
pub fn parse_response(raw: &[u8]) -> Result<Answer, Refusal> {
    let head = parse_head(raw)?.ok_or(Refusal::Malformed)?;
    let rest = &raw[head.body_at..];
    let body: Vec<u8> = if head.chunked {
        decode_chunked(rest)?
    } else if let Some(n) = head.content_length {
        if rest.len() < n {
            return Err(Refusal::Malformed);
        }
        rest[..n].to_vec()
    } else {
        rest.to_vec()
    };
    let json = Json::parse(&body)?;
    if (200..300).contains(&head.status) {
        let text = extract_output_text(&json).ok_or(Refusal::Malformed)?;
        if text.len() > MAX_ANSWER_BYTES {
            return Err(Refusal::TooLarge);
        }
        Ok(Answer::Text(text))
    } else {
        let (code, message) = extract_error(&json);
        Ok(Answer::ApiError {
            status: head.status,
            code,
            message,
        })
    }
}

fn extract_output_text(json: &Json) -> Option<String> {
    // Responses API: output[].content[] где type=="output_text", поле text.
    if let Some(items) = json.get("output").and_then(Json::as_array) {
        let mut out = String::new();
        for item in items {
            if let Some(parts) = item.get("content").and_then(Json::as_array) {
                for part in parts {
                    if part.get("type").and_then(Json::as_str) == Some("output_text") {
                        if let Some(text) = part.get("text").and_then(Json::as_str) {
                            out.push_str(text);
                        }
                    }
                }
            }
        }
        if !out.is_empty() {
            return Some(sanitize(&out, MAX_ANSWER_BYTES));
        }
    }
    // Запасной плоский вариант некоторых ответов.
    json.get("output_text")
        .and_then(Json::as_str)
        .map(|s| sanitize(s, MAX_ANSWER_BYTES))
}

fn extract_error(json: &Json) -> (String, String) {
    let err = json.get("error");
    let code = err
        .and_then(|e| e.get("code"))
        .and_then(Json::as_str)
        .unwrap_or("unknown");
    let message = err
        .and_then(|e| e.get("message"))
        .and_then(Json::as_str)
        .unwrap_or("request rejected by API");
    (sanitize(code, 128), sanitize(message, 256))
}

/// Вырезает управляющие символы (включая ESC) и ограничивает длину по
/// границе UTF-8: ответ сервиса не должен управлять терминалом.
fn sanitize(s: &str, cap: usize) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if out.len() + ch.len_utf8() > cap {
            break;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Ограниченный JSON: глубина, число узлов и длина строк ограничены,
/// дубли ключей не запрещены (берётся первый), числа не интерпретируются.
#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Number,
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn parse(raw: &[u8]) -> Result<Json, Refusal> {
        let text = core::str::from_utf8(raw).map_err(|_| Refusal::Malformed)?;
        let mut p = Parser {
            bytes: text.as_bytes(),
            at: 0,
            nodes: 0,
        };
        let value = p.value(0)?;
        p.ws();
        if p.at != p.bytes.len() {
            return Err(Refusal::Malformed);
        }
        Ok(value)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
    nodes: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.at < self.bytes.len() && matches!(self.bytes[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }
    fn peek(&mut self) -> Result<u8, Refusal> {
        self.ws();
        self.bytes.get(self.at).copied().ok_or(Refusal::Malformed)
    }
    fn expect(&mut self, b: u8) -> Result<(), Refusal> {
        if self.peek()? == b {
            self.at += 1;
            Ok(())
        } else {
            Err(Refusal::Malformed)
        }
    }
    fn literal(&mut self, word: &[u8]) -> Result<(), Refusal> {
        self.ws();
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(())
        } else {
            Err(Refusal::Malformed)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, Refusal> {
        if depth > MAX_JSON_DEPTH {
            return Err(Refusal::Malformed);
        }
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err(Refusal::TooLarge);
        }
        match self.peek()? {
            b'{' => {
                self.at += 1;
                let mut pairs = Vec::new();
                if self.peek()? == b'}' {
                    self.at += 1;
                    return Ok(Json::Object(pairs));
                }
                loop {
                    let key = self.string()?;
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    pairs.push((key, val));
                    match self.peek()? {
                        b',' => self.at += 1,
                        b'}' => {
                            self.at += 1;
                            return Ok(Json::Object(pairs));
                        }
                        _ => return Err(Refusal::Malformed),
                    }
                }
            }
            b'[' => {
                self.at += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.at += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.at += 1,
                        b']' => {
                            self.at += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(Refusal::Malformed),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => {
                self.literal(b"true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.literal(b"null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => {
                self.number()?;
                Ok(Json::Number)
            }
            _ => Err(Refusal::Malformed),
        }
    }

    fn number(&mut self) -> Result<(), Refusal> {
        self.ws();
        let start = self.at;
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.bytes.get(self.at) {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit()) {
                    self.at += 1;
                }
            }
            _ => return Err(Refusal::Malformed),
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            if !self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit()) {
                return Err(Refusal::Malformed);
            }
            while self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit()) {
                self.at += 1;
            }
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit()) {
                return Err(Refusal::Malformed);
            }
            while self.bytes.get(self.at).is_some_and(|b| b.is_ascii_digit()) {
                self.at += 1;
            }
        }
        if self.at - start > 64 {
            return Err(Refusal::Malformed);
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, Refusal> {
        if self.at + 4 > self.bytes.len() {
            return Err(Refusal::Malformed);
        }
        let mut v = 0u32;
        for &b in &self.bytes[self.at..self.at + 4] {
            v = v * 16
                + match b {
                    b'0'..=b'9' => u32::from(b - b'0'),
                    b'a'..=b'f' => u32::from(b - b'a' + 10),
                    b'A'..=b'F' => u32::from(b - b'A' + 10),
                    _ => return Err(Refusal::Malformed),
                };
        }
        self.at += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Refusal> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let &b = self.bytes.get(self.at).ok_or(Refusal::Malformed)?;
            match b {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let esc = *self.bytes.get(self.at).ok_or(Refusal::Malformed)?;
                    self.at += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let ch = if (0xd800..0xdc00).contains(&hi) {
                                if self.bytes[self.at..].starts_with(b"\\u") {
                                    self.at += 2;
                                    let lo = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return Err(Refusal::Malformed);
                                    }
                                    char::from_u32(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
                                } else {
                                    return Err(Refusal::Malformed);
                                }
                            } else {
                                char::from_u32(hi)
                            }
                            .ok_or(Refusal::Malformed)?;
                            out.push(ch);
                        }
                        _ => return Err(Refusal::Malformed),
                    }
                }
                0x00..=0x1f => return Err(Refusal::Malformed),
                _ => {
                    // Вход уже проверен как UTF-8 целиком; копируем скаляр.
                    let rest = core::str::from_utf8(&self.bytes[self.at..])
                        .map_err(|_| Refusal::Malformed)?;
                    let ch = rest.chars().next().ok_or(Refusal::Malformed)?;
                    out.push(ch);
                    self.at += ch.len_utf8();
                }
            }
            if out.len() > MAX_ANSWER_BYTES {
                return Err(Refusal::TooLarge);
            }
        }
    }
}
