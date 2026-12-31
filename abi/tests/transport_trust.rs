//! WP16.5.4 смоук `transport-trust` на стенде (хост, без живого
//! интернета): локальный детерминированный TLS-сервер предъявляет
//! настоящую цепочку фикстур 16.5.3, клиент идёт через гейт доверия
//! (`https::Session::connect_trust`: бандл корней + доверенное время +
//! энтропия) и валидатор бандла. Неверное имя, просроченный
//! сертификат, неизвестный корень и недостоверное время обязаны
//! блокировать до прикладных данных: клиент не отправляет ни
//! Finished, ни прикладных записей (только ClientHello и alert), а
//! при отказе гейта — ни одного байта вообще.
//!
//! Это НЕ живая приёмка 16.5.8 и не доказательство работы с реальным
//! сервером: CV сервера здесь заведомо не проверяется клиентом в
//! негативных путях (отказ наступает на проверке цепочки раньше), а
//! позитивный handshake с настоящим сервером ждёт 16.5.8. Тестовый
//! бандл и тестовая «энтропия» существуют только в этом файле.

use abi::crypto::{hkdf_expand, hkdf_extract, hmac_sha256, sha256, x25519, x25519_public};
use abi::https::{self, Session};
use abi::tls13::{seal_record, Error as TlsError, RecordKeys, Transport};
use abi::trust::{
    encode_bundle, EntropyQuality, EntropySource, FixedClock, MonotonicGuard, NoTrustedClock,
    Refusal, RootBundle, RootInput, TimeError, TimePolicy, TimeSource, TrustedTime,
};
use std::collections::VecDeque;

const NOW: i64 = 1_843_430_400; // 2028-06-01, цепочка действительна
const EXPIRED_NOW: i64 = 2_082_758_400 + 86_400; // 2036-01-02, лист просрочен
const CREATED: i64 = 1_767_225_600; // 2026-01-01
const BUNDLE_EXPIRES: i64 = CREATED + 3660 * 86_400; // потолок формата; жив и в 2036

fn fixture(name: &str) -> Vec<u8> {
    let text = match name {
        "root" => include_str!("fixtures/x509/root.der.b64"),
        "inter" => include_str!("fixtures/x509/inter.der.b64"),
        "leaf" => include_str!("fixtures/x509/leaf.der.b64"),
        "other-root" => include_str!("fixtures/x509/other-root.der.b64"),
        other => panic!("unknown fixture {other}"),
    };
    unbase64(text)
}

fn unbase64(text: &str) -> Vec<u8> {
    fn value(byte: u8) -> u32 {
        match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let mut acc: u32 = 0;
        for &byte in chunk {
            acc = (acc << 6) | value(byte);
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    out
}

fn bundle_bytes(root_der: &[u8]) -> Vec<u8> {
    let inputs = [RootInput { label: b"transport-trust test root", der: root_der }];
    let mut buf = vec![0u8; 64 * 1024];
    let len = encode_bundle(&mut buf, CREATED, BUNDLE_EXPIRES, [9u8; 16], &inputs).unwrap();
    buf.truncate(len);
    buf
}

/// Тестовая энтропия стенда: детерминированный поток, качество заявлено
/// OsCsprng только чтобы гейт пропустил handshake к проверке цепочки.
/// В проде такого источника нет (16.5.4, решение Максима).
struct TestEntropy(VecDeque<u8>);
impl TestEntropy {
    fn new() -> Self {
        let mut stream = Vec::new();
        stream.extend([0x10u8; 32]);
        stream.extend([0x20u8; 32]);
        stream.extend([0x30u8; 32]);
        stream.extend([0x40u8; 32]);
        Self(stream.into())
    }
}
impl EntropySource for TestEntropy {
    fn quality(&self) -> EntropyQuality {
        EntropyQuality::OsCsprng
    }
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        if self.0.len() < buf.len() {
            return false;
        }
        for slot in buf {
            *slot = self.0.pop_front().unwrap();
        }
        true
    }
}

struct Pipe {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
}
impl Pipe {
    fn outgoing_record_types(&self) -> Vec<u8> {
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
impl Transport for Pipe {
    fn read(&mut self, buf: &mut [u8], _deadline_ms: u64) -> Result<usize, TlsError> {
        let n = buf.len().min(self.incoming.len());
        for slot in &mut buf[..n] {
            *slot = self.incoming.pop_front().unwrap();
        }
        Ok(n)
    }
    fn write_all(&mut self, buf: &[u8], _deadline_ms: u64) -> Result<(), TlsError> {
        self.outgoing.extend_from_slice(buf);
        Ok(())
    }
}

// --- Локальный тестовый сервер: schedule по RFC 8446 §7.1 заново ---

fn expand_label(secret: &[u8; 32], label: &str, context: &[u8], out: &mut [u8]) {
    let mut info = Vec::new();
    info.extend((out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend(b"tls13 ");
    info.extend(label.as_bytes());
    info.push(context.len() as u8);
    info.extend(context);
    hkdf_expand(secret, &info, out).unwrap();
}
fn derive(secret: &[u8; 32], label: &str, hash: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    expand_label(secret, label, hash, &mut out);
    out
}
fn keys(secret: &[u8; 32]) -> RecordKeys {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    expand_label(secret, "key", b"", &mut key);
    expand_label(secret, "iv", b"", &mut iv);
    RecordKeys::new(key, iv)
}
fn ext(t: u16, body: &[u8]) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend((body.len() as u16).to_be_bytes());
    v.extend(body);
    v
}
fn handshake(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend((body.len() as u32).to_be_bytes()[1..].iter());
    v.extend(body);
    v
}
fn plain_record(t: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![t, 0x03, 0x03];
    v.extend((payload.len() as u16).to_be_bytes());
    v.extend(payload);
    v
}

/// ClientHello байт-в-байт как строит клиент при TestEntropy и данном
/// SNI: transcript сервера считается по этим байтам.
fn expected_client_hello(server_name: &str) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([0x10u8; 32]);
    body.push(32);
    body.extend([0x20u8; 32]);
    body.extend([0, 2, 0x13, 0x03, 1, 0]);
    let mut exts = Vec::new();
    let mut sni = vec![0u8];
    sni.extend((server_name.len() as u16).to_be_bytes());
    sni.extend(server_name.as_bytes());
    let mut sni_list = (sni.len() as u16).to_be_bytes().to_vec();
    sni_list.extend(sni);
    exts.extend(ext(0, &sni_list));
    exts.extend(ext(10, &[0, 2, 0, 0x1d]));
    exts.extend(ext(13, &[0, 8, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04]));
    exts.extend(ext(16, &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']));
    exts.extend(ext(43, &[2, 0x03, 0x04]));
    let mut share = vec![0, 36, 0, 0x1d, 0, 32];
    share.extend(x25519_public(&[0x30u8; 32]).unwrap());
    exts.extend(ext(51, &share));
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    handshake(1, &body)
}

fn server_stream(server_name: &str, chain: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut transcript = expected_client_hello(server_name);
    // ServerHello.
    let mut body = vec![0x03, 0x03];
    body.extend([0x60u8; 32]);
    body.push(32);
    body.extend([0x20u8; 32]);
    body.extend([0x13, 0x03, 0]);
    let mut exts = ext(43, &[0x03, 0x04]);
    let mut share = vec![0, 0x1d, 0, 32];
    share.extend(x25519_public(&[0x50u8; 32]).unwrap());
    exts.extend(ext(51, &share));
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    let sh = handshake(2, &body);
    bytes.extend(plain_record(22, &sh));
    transcript.extend(&sh);

    let ecdhe = x25519(&[0x50u8; 32], &x25519_public(&[0x30u8; 32]).unwrap()).unwrap();
    let early = hkdf_extract(None, &[0u8; 32]);
    let derived = derive(&early, "derived", &sha256(b"").unwrap());
    let hs_secret = hkdf_extract(Some(&derived), &ecdhe);
    let hello_hash = sha256(&transcript).unwrap();
    let s_hs = derive(&hs_secret, "s hs traffic", &hello_hash);
    let mut s_hs_keys = keys(&s_hs);

    let ee = handshake(8, &[0, 15, 0, 16, 0, 11, 0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']);
    // Certificate: цепочка leaf -> inter как предъявил бы сервер.
    let mut entries = Vec::new();
    for der in chain {
        entries.extend((der.len() as u32).to_be_bytes()[1..].iter());
        entries.extend(der);
        entries.extend([0, 0]);
    }
    let mut cert_body = vec![0u8];
    cert_body.extend((entries.len() as u32).to_be_bytes()[1..].iter());
    cert_body.extend(entries);
    let cert = handshake(11, &cert_body);
    // CertificateVerify: подпись заведомо невалидна; в негативных путях
    // клиент обязан отказать раньше, на проверке цепочки/имени/сроков.
    let mut cv_body = vec![0x04, 0x03];
    cv_body.extend(64u16.to_be_bytes());
    cv_body.extend([0u8; 64]);
    let cv = handshake(15, &cv_body);

    transcript.extend(&ee);
    transcript.extend(&cert);
    transcript.extend(&cv);
    let mut finished_key = [0u8; 32];
    expand_label(&s_hs, "finished", b"", &mut finished_key);
    let verify = hmac_sha256(&finished_key, &sha256(&transcript).unwrap());
    let finished = handshake(20, &verify);

    let mut flight = ee;
    flight.extend(&cert);
    flight.extend(&cv);
    flight.extend(&finished);
    let mut out = vec![0u8; 5 + flight.len() + 17];
    let n = seal_record(&mut s_hs_keys, 22, &flight, &mut out).unwrap();
    out.truncate(n);
    bytes.extend(out);
    bytes
}

fn connect(
    server_name: &str,
    bundle_root: &[u8],
    clock: &dyn abi::trust::TrustedClock,
) -> (Result<(), https::Error>, Pipe) {
    let chain = vec![fixture("leaf"), fixture("inter")];
    let mut pipe = Pipe {
        incoming: server_stream(server_name, &chain).into(),
        outgoing: Vec::new(),
    };
    let bytes = bundle_bytes(bundle_root);
    let bundle = RootBundle::parse(&bytes).unwrap();
    let mut entropy = TestEntropy::new();
    let mut guard = MonotonicGuard::new();
    let result = Session::connect_trust(
        &mut pipe,
        server_name,
        10_000,
        Some(&bundle),
        clock,
        &mut entropy,
        &TimePolicy::default(),
        &mut guard,
        0,
    )
    .map(|_| ());
    (result, pipe)
}

fn assert_blocked_before_app_data(pipe: &Pipe) {
    // Только ClientHello (22) и, возможно, alert (21): ни Finished
    // прикладной эпохи, ни прикладных записей (23) клиент не слал.
    let types = pipe.outgoing_record_types();
    assert!(!types.is_empty(), "handshake should have started");
    assert_eq!(types[0], 22, "first record is ClientHello");
    assert_eq!(types.iter().filter(|&&t| t == 22).count(), 1, "only ClientHello in clear");
    // Вторая запись, если есть, — зашифрованный fatal alert (внешний
    // тип 23 по TLS 1.3, тело 2 байта + inner type + тег = 24 байта
    // целиком), а не Finished (58 байт) и не прикладные данные.
    let mut at = 0;
    let mut lens = Vec::new();
    while at + 5 <= pipe.outgoing.len() {
        let len = u16::from_be_bytes([pipe.outgoing[at + 3], pipe.outgoing[at + 4]]) as usize;
        lens.push(5 + len);
        at += 5 + len;
    }
    assert!(lens.len() <= 2, "at most ClientHello + alert, got {lens:?}");
    if lens.len() == 2 {
        assert_eq!(lens[1], 24, "second record is a fatal alert, not Finished/app data");
    }
}

#[test]
fn transport_trust_wrong_name_blocks() {
    let clock = FixedClock(TrustedTime::new(NOW, 5, TimeSource::AuthenticatedSync).unwrap());
    let (result, pipe) = connect("other.example.test", &fixture("root"), &clock);
    assert_eq!(result, Err(https::Error::Tls(TlsError::CertificateRejected)));
    assert_blocked_before_app_data(&pipe);
}

#[test]
fn transport_trust_expired_blocks() {
    let clock =
        FixedClock(TrustedTime::new(EXPIRED_NOW, 5, TimeSource::AuthenticatedSync).unwrap());
    let (result, pipe) = connect("api.example.test", &fixture("root"), &clock);
    assert_eq!(result, Err(https::Error::Tls(TlsError::CertificateRejected)));
    assert_blocked_before_app_data(&pipe);
}

#[test]
fn transport_trust_unknown_root_blocks() {
    let clock = FixedClock(TrustedTime::new(NOW, 5, TimeSource::AuthenticatedSync).unwrap());
    let (result, pipe) = connect("api.example.test", &fixture("other-root"), &clock);
    assert_eq!(result, Err(https::Error::Tls(TlsError::CertificateRejected)));
    assert_blocked_before_app_data(&pipe);
}

#[test]
fn transport_trust_untrusted_time_blocks_before_any_byte() {
    // Нет источника времени: гейт отказывает до касания транспорта.
    let (result, pipe) = connect("api.example.test", &fixture("root"), &NoTrustedClock);
    assert_eq!(
        result,
        Err(https::Error::Trust(Refusal::Time(TimeError::Unavailable)))
    );
    assert!(pipe.outgoing.is_empty(), "zero bytes on gate refusal");
    // RTC-время: источник есть, но недостоверен — тоже ноль байтов.
    let rtc = FixedClock(TrustedTime::new(NOW, 5, TimeSource::RtcUnverified).unwrap());
    let (result, pipe) = connect("api.example.test", &fixture("root"), &rtc);
    assert_eq!(
        result,
        Err(https::Error::Trust(Refusal::Time(TimeError::Untrusted)))
    );
    assert!(pipe.outgoing.is_empty(), "zero bytes on untrusted time");
}
