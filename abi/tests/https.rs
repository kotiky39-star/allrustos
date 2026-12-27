//! WP16.5.7: хостовые тесты HTTPS-клиента HTTP/1.1. Фейковый
//! установленный поток в памяти изображает завершённый TLS-сеанс
//! (handshake/цепочка/имя/время — забота 16.5.5/16.5.3/16.5.4);
//! инвариант «нет запроса до handshake» проверяется отдельно на
//! настоящем `Session::connect` поверх фейкового сырого транспорта.
//! Живой сети нет: приёмка — 16.5.8.

use abi::https::{
    execute, Error, EstablishedStream, Limits, Method, Request, Response, Session,
};
use abi::tls13::{CertValidator, Config, LeafKey, RandomSource, Transport};
use std::collections::VecDeque;

const DEADLINE: u64 = 123_456;

struct FakeStream {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
    /// Максимум байт за одно чтение (1 = побайтно).
    chunk: usize,
    /// Вернуть Timeout на чтении номер N (с 0).
    timeout_on_read: Option<usize>,
    reads: usize,
    write_timeout: bool,
    deadlines_seen: Vec<u64>,
}

impl FakeStream {
    fn new(response: &[u8]) -> Self {
        Self {
            incoming: response.iter().copied().collect(),
            outgoing: Vec::new(),
            chunk: usize::MAX,
            timeout_on_read: None,
            reads: 0,
            write_timeout: false,
            deadlines_seen: Vec::new(),
        }
    }
}

impl EstablishedStream for FakeStream {
    fn write_all(&mut self, buf: &[u8], deadline_ms: u64) -> Result<(), Error> {
        self.deadlines_seen.push(deadline_ms);
        if self.write_timeout {
            return Err(Error::Timeout);
        }
        self.outgoing.extend_from_slice(buf);
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], deadline_ms: u64) -> Result<usize, Error> {
        self.deadlines_seen.push(deadline_ms);
        if self.timeout_on_read == Some(self.reads) {
            self.reads += 1;
            return Err(Error::Timeout);
        }
        self.reads += 1;
        let n = self.chunk.min(buf.len()).min(self.incoming.len());
        for slot in &mut buf[..n] {
            *slot = self.incoming.pop_front().expect("len checked");
        }
        Ok(n)
    }
}

fn get(path: &str) -> Request<'_> {
    Request {
        method: Method::Get,
        host: "example.com",
        path,
        headers: &[],
        body: &[],
    }
}

fn run(
    stream: &mut FakeStream,
    req: &Request<'_>,
) -> Result<(Response, Vec<u8>, Vec<u8>), Error> {
    run_limits(stream, req, &Limits::default(), 64 * 1024, 64 * 1024)
}

fn run_limits(
    stream: &mut FakeStream,
    req: &Request<'_>,
    limits: &Limits,
    head_cap: usize,
    body_cap: usize,
) -> Result<(Response, Vec<u8>, Vec<u8>), Error> {
    let mut head = vec![0u8; head_cap];
    let mut body = vec![0u8; body_cap];
    let resp = execute(stream, req, limits, DEADLINE, &mut head, &mut body)?;
    head.truncate(resp.head_len);
    body.truncate(resp.body_len);
    Ok((resp, head, body))
}

#[test]
fn get_content_length() {
    let mut s = FakeStream::new(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello",
    );
    let (resp, head, body) = run(&mut s, &get("/index?q=1")).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body, b"hello");
    assert!(!resp.close_delimited);
    assert_eq!(resp.header(&head, "content-type"), Some(&b"text/plain"[..]));
    assert_eq!(resp.header_count(), 2);
    let sent = String::from_utf8(s.outgoing.clone()).unwrap();
    assert_eq!(
        sent,
        "GET /index?q=1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\
         Accept-Encoding: identity\r\n\r\n"
    );
    assert!(s.deadlines_seen.iter().all(|&d| d == DEADLINE));
}

#[test]
fn post_body_and_custom_headers() {
    let mut s = FakeStream::new(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok");
    let req = Request {
        method: Method::Post,
        host: "example.com:8443",
        path: "/api",
        headers: &[("Authorization", "Bearer x"), ("Accept-Encoding", "gzip")],
        body: b"{\"a\":1}",
    };
    let (resp, _head, body) = run(&mut s, &req).unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(body, b"ok");
    let sent = String::from_utf8(s.outgoing.clone()).unwrap();
    assert!(sent.starts_with("POST /api HTTP/1.1\r\nHost: example.com:8443\r\n"));
    assert!(sent.contains("Content-Length: 7\r\n"));
    assert!(sent.contains("Authorization: Bearer x\r\n"));
    // Свой Accept-Encoding не дублируется нашим identity.
    assert_eq!(sent.matches("Accept-Encoding").count(), 1);
    assert!(sent.ends_with("\r\n\r\n{\"a\":1}"));
}

#[test]
fn chunked_with_extensions_trailers_byte_by_byte() {
    let mut s = FakeStream::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
          5; ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: done\r\n\r\n",
    );
    s.chunk = 1;
    let (resp, _head, body) = run(&mut s, &get("/")).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body, b"hello world");
}

#[test]
fn redirect_returned_not_followed() {
    let mut s = FakeStream::new(
        b"HTTP/1.1 302 Found\r\nLocation: https://other.example/\r\n\
          Set-Cookie: id=1\r\nContent-Length: 0\r\n\r\n",
    );
    let (resp, head, _body) = run(&mut s, &get("/old")).unwrap();
    assert_eq!(resp.status, 302);
    assert_eq!(
        resp.header(&head, "location"),
        Some(&b"https://other.example/"[..])
    );
    // Один запрос, cookies обратно не отправляются.
    let sent = String::from_utf8(s.outgoing.clone()).unwrap();
    assert_eq!(sent.matches("GET ").count(), 1);
    assert!(!sent.contains("Cookie"));
}

#[test]
fn interim_100_then_final() {
    let mut s = FakeStream::new(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    let (resp, _head, body) = run(&mut s, &get("/")).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body, b"ok");
}

#[test]
fn close_delimited_and_http10() {
    let mut s = FakeStream::new(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\nbody!");
    let (resp, _head, body) = run(&mut s, &get("/")).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body, b"body!");
    assert!(resp.close_delimited);
}

#[test]
fn no_body_statuses() {
    // 204 с CL: 0 и 304 с CL гипотетического тела: тело не читается.
    let mut s = FakeStream::new(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    let (resp, _h, body) = run(&mut s, &get("/")).unwrap();
    assert_eq!((resp.status, body.len()), (204, 0));

    let mut s = FakeStream::new(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n");
    let (resp, _h, body) = run(&mut s, &get("/")).unwrap();
    assert_eq!((resp.status, body.len()), (304, 0));
}

#[test]
fn smuggling_and_framing_negatives() {
    let cases: &[&[u8]] = &[
        // Двойной CL с разными значениями.
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        // Comma-список CL с разными значениями.
        b"HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello!",
        // CL + chunked одновременно.
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // Неподдерживаемый TE и дубли TE.
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // Битый CL.
        b"HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhello",
        b"HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\n",
        // 204 с ненулевым CL / chunked.
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello",
        b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // 101 не поддерживается.
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n",
    ];
    for (i, raw) in cases.iter().enumerate() {
        let mut s = FakeStream::new(raw);
        let err = run(&mut s, &get("/")).unwrap_err();
        assert!(
            matches!(err, Error::InvalidResponse(_)),
            "case {i}: {err:?}"
        );
    }
    // Одинаковые дубли CL допустимы (RFC 9112 §6.3).
    for raw in [
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"[..],
        &b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello"[..],
    ] {
        let mut s = FakeStream::new(raw);
        let (_resp, _h, body) = run(&mut s, &get("/")).unwrap();
        assert_eq!(body, b"hello");
    }
}

#[test]
fn malformed_response_negatives() {
    let cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",                 // голый LF
        b"HTTP/2 200\r\nContent-Length: 0\r\n\r\n",                // не HTTP/1.x
        b"HTTP/1.1 20X OK\r\n\r\n",                                // битый статус
        b"HTTP/1.1 200 OK\r\n folded\r\nContent-Length: 0\r\n\r\n", // obs-fold
        b"HTTP/1.1 200 OK\r\nNoColonHere\r\n\r\n",                 // заголовок без двоеточия
        b"HTTP/1.1 200 OK\r\nBad Name: x\r\n\r\n",                 // пробел в имени
        b"HTTP/1.1 200 OK\r\nX: a\x01b\r\nContent-Length: 0\r\n\r\n", // управляющий в значении
        b"garbage\r\n\r\n",
        b"", // EOF без головы
    ];
    for (i, raw) in cases.iter().enumerate() {
        let mut s = FakeStream::new(raw);
        assert!(run(&mut s, &get("/")).is_err(), "case {i} must fail");
    }
    // Слишком много промежуточных 1xx.
    let mut raw = Vec::new();
    for _ in 0..6 {
        raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
    }
    raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let mut s = FakeStream::new(&raw);
    assert!(matches!(
        run(&mut s, &get("/")).unwrap_err(),
        Error::InvalidResponse(_)
    ));
}

#[test]
fn truncated_bodies() {
    let cases: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nBadTrailer\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n", // EOF посреди головы
    ];
    for (i, raw) in cases.iter().enumerate() {
        let mut s = FakeStream::new(raw);
        assert!(run(&mut s, &get("/")).is_err(), "case {i} must fail");
    }
    // Обрезка CL — именно UnexpectedEof.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort");
    assert_eq!(run(&mut s, &get("/")).unwrap_err(), Error::UnexpectedEof);
}

#[test]
fn response_limits() {
    let limits = Limits {
        max_headers: 2,
        max_header_line: 32,
        max_response_head: 128,
        max_response_body: 4,
        ..Limits::default()
    };
    // Число заголовков.
    let mut s = FakeStream::new(
        b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(matches!(
        run_limits(&mut s, &get("/"), &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Длина строки заголовка.
    let mut s = FakeStream::new(
        b"HTTP/1.1 200 OK\r\nX-Long: aaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\nContent-Length: 0\r\n\r\n",
    );
    assert!(matches!(
        run_limits(&mut s, &get("/"), &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Тело по CL больше лимита — отказ до чтения тела.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    assert!(matches!(
        run_limits(&mut s, &get("/"), &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Chunked-тело больше лимита.
    let mut s = FakeStream::new(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    );
    assert!(matches!(
        run_limits(&mut s, &get("/"), &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Close-delimited тело больше лимита.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\n\r\nhello");
    assert!(matches!(
        run_limits(&mut s, &get("/"), &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Буфер вызывающего меньше лимита — он и есть эффективный лимит.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    assert!(matches!(
        run_limits(&mut s, &get("/"), &Limits::default(), 4096, 4).unwrap_err(),
        Error::TooLarge(_)
    ));
    // Голова не влезает в буфер вызывающего.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(matches!(
        run_limits(&mut s, &get("/"), &Limits::default(), 16, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
}

#[test]
fn invalid_requests_send_nothing() {
    let ok_response = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    let bad: Vec<Request<'_>> = vec![
        get("no-slash"),
        get("/has space"),
        get("/frag#ment"),
        get("/bad\r\nInjected: x"),
        Request { host: "bad host", ..get("/") },
        Request { host: "-bad.com", ..get("/") },
        Request { host: "example.com:99999", ..get("/") },
        Request { headers: &[("Host", "evil.com")], ..get("/") },
        Request { headers: &[("Content-Length", "5")], ..get("/") },
        Request { headers: &[("Transfer-Encoding", "chunked")], ..get("/") },
        Request { headers: &[("Cookie", "id=1")], ..get("/") },
        Request { headers: &[("X-Test", "a\r\nInjected: x")], ..get("/") },
        Request { headers: &[("Bad Name", "x")], ..get("/") },
        Request { body: b"body", ..get("/") }, // GET с телом
    ];
    for (i, req) in bad.iter().enumerate() {
        let mut s = FakeStream::new(ok_response);
        assert!(run(&mut s, req).is_err(), "case {i} must fail");
        assert!(s.outgoing.is_empty(), "case {i} sent bytes");
    }
    // Лимиты запроса: тело и голова.
    let limits = Limits {
        max_request_body: 3,
        max_request_head: 64,
        ..Limits::default()
    };
    let req = Request {
        method: Method::Post,
        body: b"1234",
        ..get("/")
    };
    let mut s = FakeStream::new(ok_response);
    assert!(matches!(
        run_limits(&mut s, &req, &limits, 4096, 4096).unwrap_err(),
        Error::TooLarge(_)
    ));
    assert!(s.outgoing.is_empty());
    let mut s = FakeStream::new(ok_response);
    assert!(matches!(
        run_limits(&mut s, &get("/a/very/long/path/that/exceeds"), &limits, 4096, 4096)
            .unwrap_err(),
        Error::TooLarge(_)
    ));
    assert!(s.outgoing.is_empty());
}

#[test]
fn timeout_and_cancellation_via_deadline() {
    // Тайм-аут посреди головы и посреди тела — сквозной дедлайн.
    let mut s = FakeStream::new(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    s.chunk = 4;
    s.timeout_on_read = Some(2);
    assert_eq!(run(&mut s, &get("/")).unwrap_err(), Error::Timeout);
    assert!(s.deadlines_seen.iter().all(|&d| d == DEADLINE));

    // Тайм-аут записи запроса.
    let mut s = FakeStream::new(b"");
    s.write_timeout = true;
    assert_eq!(run(&mut s, &get("/")).unwrap_err(), Error::Timeout);
}

// --- Инвариант: нет Session — нет запроса ---

struct RawPipe {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
}

impl Transport for RawPipe {
    fn read(&mut self, buf: &mut [u8], _deadline_ms: u64) -> Result<usize, abi::tls13::Error> {
        let n = buf.len().min(self.incoming.len());
        for slot in &mut buf[..n] {
            *slot = self.incoming.pop_front().expect("len checked");
        }
        Ok(n)
    }

    fn write_all(&mut self, buf: &[u8], _deadline_ms: u64) -> Result<(), abi::tls13::Error> {
        self.outgoing.extend_from_slice(buf);
        Ok(())
    }
}

impl RawPipe {
    fn record_types(&self) -> Vec<u8> {
        let mut types = Vec::new();
        let mut at = 0;
        while at + 5 <= self.outgoing.len() {
            types.push(self.outgoing[at]);
            let len = u16::from_be_bytes([self.outgoing[at + 3], self.outgoing[at + 4]]) as usize;
            at += 5 + len;
        }
        types
    }
}

struct FixedRandom;
impl RandomSource for FixedRandom {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        buf.fill(0x42);
        true
    }
}

struct RejectAll;
impl CertValidator for RejectAll {
    fn validate(
        &self,
        _chain_der: &[&[u8]],
        _server_name: &str,
        _now_unix: i64,
    ) -> Result<LeafKey, ()> {
        Err(())
    }
}

#[test]
fn no_session_no_request() {
    let config = Config {
        server_name: "example.com",
        deadline_ms: DEADLINE,
        now_unix: Some(1_800_000_000),
    };
    // Нет случайности: отказ до любых байтов, Session не существует.
    let mut pipe = RawPipe {
        incoming: VecDeque::new(),
        outgoing: Vec::new(),
    };
    assert!(Session::connect(&mut pipe, &config, None, &RejectAll).is_err());
    assert!(pipe.outgoing.is_empty());

    // Нет доверенного времени: отказ до любых байтов.
    let no_time = Config {
        now_unix: None,
        ..config
    };
    let mut pipe = RawPipe {
        incoming: VecDeque::new(),
        outgoing: Vec::new(),
    };
    assert!(Session::connect(&mut pipe, &no_time, Some(&mut FixedRandom), &RejectAll).is_err());
    assert!(pipe.outgoing.is_empty());

    // Handshake не завершён (EOF от сервера): ушли только ClientHello
    // (handshake-запись 22) и fatal alert (21), прикладных данных
    // (23) нет и быть не может — объекта Session для запроса не
    // возникло.
    let mut pipe = RawPipe {
        incoming: VecDeque::new(),
        outgoing: Vec::new(),
    };
    assert!(Session::connect(&mut pipe, &config, Some(&mut FixedRandom), &RejectAll).is_err());
    let types = pipe.record_types();
    assert_eq!(types.first(), Some(&22));
    assert!(!types.contains(&23), "app data leaked: {types:?}");
}
