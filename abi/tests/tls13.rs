//! WP16.5.5+16.5.6: интеграционные тесты TLS 1.3 клиента против
//! детерминированного фейк-сервера. Серверная сторона здесь
//! реализует key schedule заново на примитивах `abi::crypto`
//! (не вызывает внутренности `abi::tls13`, кроме record seal/open),
//! а CertificateVerify подписан настоящим Ed25519-ключом фикстуры
//! (генератор и проверка OpenSSL — fixtures/gen_tls13_fixture.py).
//! Живой сети и хранилища корней нет: валидатор — заглушка, сверяющая
//! цепочку/имя/время с фикстурой.

use abi::crypto::{hkdf_expand, hkdf_extract, hmac_sha256, sha256, x25519, x25519_public};
use abi::tls13::{
    seal_record, CertValidator, Client, Config, Error, LeafKey, RandomSource, RecordKeys,
    Transport,
};
use std::collections::VecDeque;

const CERT_DER_HEX: &str = "308201593082010ba0030201020214673ec1fe5bd717e35e76289077acbb85d171b555300506032b657030163114301206035504030c0b6578616d706c652e636f6d301e170d3236313233313031333731325a170d3336313232383031333731325a30163114301206035504030c0b6578616d706c652e636f6d302a300506032b6570032100d53d902fe2a950d7b8a349ee157302adabeaa40ef7dbef164629374995556905a36b3069301d0603551d0e04160414667b4a3beec0264133a2a278b6a757b95fcf906d301f0603551d23041830168014667b4a3beec0264133a2a278b6a757b95fcf906d300f0603551d130101ff040530030101ff30160603551d11040f300d820b6578616d706c652e636f6d300506032b6570034100f2c5421e4b743212a7c1e09995ed263fdfff1c7da6f9389b0faa384b9df00754e3c60f80ee8752f960c8f202113914d7b4b304df1d250eccfabfcfbb650bb907";
const LEAF_PUB_HEX: &str = "d53d902fe2a950d7b8a349ee157302adabeaa40ef7dbef164629374995556905";
const CV_SIG_HEX: &str = "daed9b7bf4c284e6236a71491e5a3a9258e8dcf530e723e8e2f99a3084da12db87d6010127b7ad6746f1138e1b7c61ecfecd0794434be68148b9c75a9c9fe105";
const CV_SIG_HRR_HEX: &str = "8f7a7fd92c15d11a64b94f8ef164cac8d1d279fe8a68bf044512c29a27c462a1249452df487f9a8673c2fb43cef1fd4a4a4b963277c4e61bb86e6ead54157e0d";
const NOW: i64 = 1_800_000_000;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

struct Pipe {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
    chunk: usize,
}

impl Pipe {
    fn new(incoming: Vec<u8>) -> Self {
        Self { incoming: incoming.into(), outgoing: Vec::new(), chunk: usize::MAX }
    }
    /// Типы записей, отправленных клиентом.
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
    fn read(&mut self, buf: &mut [u8], _deadline_ms: u64) -> Result<usize, Error> {
        let n = buf.len().min(self.incoming.len()).min(self.chunk);
        for slot in &mut buf[..n] {
            *slot = self.incoming.pop_front().unwrap();
        }
        Ok(n)
    }
    fn write_all(&mut self, buf: &[u8], _deadline_ms: u64) -> Result<(), Error> {
        self.outgoing.extend_from_slice(buf);
        Ok(())
    }
}

/// Детерминированная «случайность»: random||session||secret1||secret2.
struct FixedRandom(VecDeque<u8>);
impl FixedRandom {
    fn new() -> Self {
        let mut stream = Vec::new();
        stream.extend([0x10u8; 32]);
        stream.extend([0x20u8; 32]);
        stream.extend([0x30u8; 32]);
        stream.extend([0x40u8; 32]);
        Self(stream.into())
    }
}
impl RandomSource for FixedRandom {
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

struct StubValidator {
    accept: bool,
}
impl CertValidator for StubValidator {
    fn validate(
        &self,
        chain_der: &[&[u8]],
        server_name: &str,
        now_unix: i64,
    ) -> Result<LeafKey, ()> {
        if !self.accept
            || chain_der.len() != 1
            || chain_der[0] != unhex(CERT_DER_HEX).as_slice()
            || server_name != "example.com"
            || now_unix != NOW
        {
            return Err(());
        }
        let pubkey: [u8; 32] = unhex(LEAF_PUB_HEX).try_into().unwrap();
        Ok(LeafKey::Ed25519(pubkey))
    }
}

// --- Серверная сторона: schedule заново по RFC 8446 §7.1 ---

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

/// ClientHello байт-в-байт как строит клиент при FixedRandom
/// (и как в генераторе фикстуры): transcript сервера считается по
/// этим байтам, расхождение клиента с профилем уронит Finished/CV.
fn expected_client_hello(secret: &[u8; 32], cookie: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend([0x10u8; 32]);
    body.push(32);
    body.extend([0x20u8; 32]);
    body.extend([0, 2, 0x13, 0x03, 1, 0]);
    let mut exts = Vec::new();
    let mut sni = vec![0u8];
    sni.extend(11u16.to_be_bytes());
    sni.extend(b"example.com");
    let mut sni_list = (sni.len() as u16).to_be_bytes().to_vec();
    sni_list.extend(sni);
    exts.extend(ext(0, &sni_list));
    exts.extend(ext(10, &[0, 2, 0, 0x1d]));
    exts.extend(ext(13, &[0, 8, 0x08, 0x07, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04]));
    exts.extend(ext(16, &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']));
    exts.extend(ext(43, &[2, 0x03, 0x04]));
    let mut share = vec![0, 36, 0, 0x1d, 0, 32];
    share.extend(x25519_public(secret).unwrap());
    exts.extend(ext(51, &share));
    if let Some(cookie) = cookie {
        let mut body = (cookie.len() as u16).to_be_bytes().to_vec();
        body.extend(cookie);
        exts.extend(ext(44, &body));
    }
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    handshake(1, &body)
}

fn server_hello(retry: bool, wrong_group: bool, wrong_suite: bool) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    if retry {
        body.extend(sha256(b"HelloRetryRequest").unwrap());
    } else {
        body.extend([0x60u8; 32]);
    }
    body.push(32);
    body.extend([0x20u8; 32]);
    body.extend(if wrong_suite { [0x13, 0x01] } else { [0x13, 0x03] });
    body.push(0);
    let mut exts = ext(43, &[0x03, 0x04]);
    if retry {
        exts.extend(ext(51, if wrong_group { &[0, 0x17] } else { &[0, 0x1d] }));
        let mut cookie = 16u16.to_be_bytes().to_vec();
        cookie.extend([0xAAu8; 16]);
        exts.extend(ext(44, &cookie));
    } else {
        let mut share = vec![0, 0x1d, 0, 32];
        share.extend(x25519_public(&[0x50u8; 32]).unwrap());
        exts.extend(ext(51, &share));
    }
    body.extend((exts.len() as u16).to_be_bytes());
    body.extend(exts);
    handshake(2, &body)
}

#[derive(Default)]
struct ServerOpts {
    hrr: bool,
    hrr_wrong_group: bool,
    wrong_suite: bool,
    bad_finished: bool,
    bad_cv: bool,
    fragment_flight: bool,
    app_records: AppRecords,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum AppRecords {
    #[default]
    PongAndClose,
    ReplayPong,
    BadTagPong,
    KeyUpdateThenPong,
    NstThenPong,
    None,
}

struct ServerStream {
    bytes: Vec<u8>,
    /// Секреты для проверки клиентского Finished и прикладных данных.
    c_hs_secret: [u8; 32],
    c_ap_secret: [u8; 32],
    transcript_after_server_finished: [u8; 32],
}

fn build_server(opts: &ServerOpts) -> ServerStream {
    let mut bytes = Vec::new();
    let mut transcript: Vec<u8> = Vec::new();
    let ch1 = expected_client_hello(&[0x30u8; 32], None);
    let client_secret = if opts.hrr { [0x40u8; 32] } else { [0x30u8; 32] };
    if opts.hrr {
        let hrr = server_hello(true, opts.hrr_wrong_group, false);
        bytes.extend(plain_record(22, &hrr));
        if opts.hrr_wrong_group {
            return ServerStream {
                bytes,
                c_hs_secret: [0; 32],
                c_ap_secret: [0; 32],
                transcript_after_server_finished: [0; 32],
            };
        }
        let mut synthetic = vec![254, 0, 0, 32];
        synthetic.extend(sha256(&ch1).unwrap());
        transcript.extend(synthetic);
        transcript.extend(&hrr);
        transcript.extend(expected_client_hello(&client_secret, Some(&[0xAAu8; 16])));
    } else {
        transcript.extend(&ch1);
    }
    let sh = server_hello(false, false, opts.wrong_suite);
    bytes.extend(plain_record(22, &sh));
    if opts.wrong_suite {
        return ServerStream {
            bytes,
            c_hs_secret: [0; 32],
            c_ap_secret: [0; 32],
            transcript_after_server_finished: [0; 32],
        };
    }
    transcript.extend(&sh);

    let ecdhe = x25519(&[0x50u8; 32], &x25519_public(&client_secret).unwrap()).unwrap();
    let early = hkdf_extract(None, &[0u8; 32]);
    let derived = derive(&early, "derived", &sha256(b"").unwrap());
    let hs_secret = hkdf_extract(Some(&derived), &ecdhe);
    let hello_hash = sha256(&transcript).unwrap();
    let c_hs = derive(&hs_secret, "c hs traffic", &hello_hash);
    let s_hs = derive(&hs_secret, "s hs traffic", &hello_hash);
    let mut s_hs_keys = keys(&s_hs);

    let ee = handshake(8, &[0, 15, 0, 16, 0, 11, 0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']);
    let cert_der = unhex(CERT_DER_HEX);
    let mut cert_body = vec![0u8];
    let entry_len = 3 + cert_der.len() + 2;
    cert_body.extend((entry_len as u32).to_be_bytes()[1..].iter());
    cert_body.extend((cert_der.len() as u32).to_be_bytes()[1..].iter());
    cert_body.extend(&cert_der);
    cert_body.extend([0, 0]);
    let cert = handshake(11, &cert_body);
    let mut sig = unhex(if opts.hrr { CV_SIG_HRR_HEX } else { CV_SIG_HEX });
    if opts.bad_cv {
        sig[0] ^= 1;
    }
    let mut cv_body = vec![0x08, 0x07];
    cv_body.extend((sig.len() as u16).to_be_bytes());
    cv_body.extend(&sig);
    let cv = handshake(15, &cv_body);

    transcript.extend(&ee);
    transcript.extend(&cert);
    transcript.extend(&cv);
    let mut finished_key = [0u8; 32];
    expand_label(&s_hs, "finished", b"", &mut finished_key);
    let mut verify = hmac_sha256(&finished_key, &sha256(&transcript).unwrap());
    if opts.bad_finished {
        verify[0] ^= 1;
    }
    let finished = handshake(20, &verify);
    transcript.extend(&finished);
    let flight_hash = sha256(&transcript).unwrap();

    let seal = |record_keys: &mut RecordKeys, t: u8, plain: &[u8]| {
        let mut out = vec![0u8; 5 + plain.len() + 17];
        let n = seal_record(record_keys, t, plain, &mut out).unwrap();
        out.truncate(n);
        out
    };
    if opts.fragment_flight {
        // EE+половина Certificate в одной записи, остаток+CV+Finished
        // в другой: реассемблирование сообщений из записей.
        let mut first = ee.clone();
        first.extend(&cert[..cert.len() / 2]);
        bytes.extend(seal(&mut s_hs_keys, 22, &first));
        let mut second = cert[cert.len() / 2..].to_vec();
        second.extend(&cv);
        second.extend(&finished);
        bytes.extend(seal(&mut s_hs_keys, 22, &second));
    } else {
        let mut flight = ee;
        flight.extend(&cert);
        flight.extend(&cv);
        flight.extend(&finished);
        bytes.extend(seal(&mut s_hs_keys, 22, &flight));
    }

    let derived2 = derive(&hs_secret, "derived", &sha256(b"").unwrap());
    let master = hkdf_extract(Some(&derived2), &[0u8; 32]);
    let c_ap = derive(&master, "c ap traffic", &flight_hash);
    let s_ap = derive(&master, "s ap traffic", &flight_hash);
    let mut s_ap_keys = keys(&s_ap);
    match opts.app_records {
        AppRecords::PongAndClose => {
            bytes.extend(seal(&mut s_ap_keys, 23, b"pong"));
            bytes.extend(seal(&mut s_ap_keys, 21, &[1, 0]));
        }
        AppRecords::ReplayPong => {
            let pong = seal(&mut s_ap_keys, 23, b"pong");
            bytes.extend(&pong);
            bytes.extend(&pong);
        }
        AppRecords::BadTagPong => {
            let mut pong = seal(&mut s_ap_keys, 23, b"pong");
            let last = pong.len() - 1;
            pong[last] ^= 1;
            bytes.extend(pong);
        }
        AppRecords::KeyUpdateThenPong => {
            bytes.extend(seal(&mut s_ap_keys, 22, &[24, 0, 0, 1, 1]));
            let mut next = [0u8; 32];
            expand_label(&s_ap, "traffic upd", b"", &mut next);
            let mut rotated = keys(&next);
            bytes.extend(seal(&mut rotated, 23, b"pong"));
            bytes.extend(seal(&mut rotated, 21, &[1, 0]));
        }
        AppRecords::NstThenPong => {
            let nst = handshake(4, &[0, 0, 0x0e, 0x10, 0, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0]);
            bytes.extend(seal(&mut s_ap_keys, 22, &nst));
            bytes.extend(seal(&mut s_ap_keys, 23, b"pong"));
            bytes.extend(seal(&mut s_ap_keys, 21, &[1, 0]));
        }
        AppRecords::None => {}
    }
    ServerStream {
        bytes,
        c_hs_secret: c_hs,
        c_ap_secret: c_ap,
        transcript_after_server_finished: flight_hash,
    }
}

fn connect(pipe: &mut Pipe, accept: bool) -> Result<Box<Client>, Error> {
    let config = Config { server_name: "example.com", deadline_ms: 10_000, now_unix: Some(NOW) };
    let mut random = FixedRandom::new();
    Client::connect(pipe, &config, Some(&mut random), &StubValidator { accept }).map(Box::new)
}

/// Расшифровать записи клиента после ClientHello: Finished и app.
fn open_client_records(pipe: &Pipe, server: &ServerStream) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 0;
    let mut hs_keys = keys(&server.c_hs_secret);
    let mut ap_keys = keys(&server.c_ap_secret);
    let mut first = true;
    while at + 5 <= pipe.outgoing.len() {
        let len = u16::from_be_bytes([pipe.outgoing[at + 3], pipe.outgoing[at + 4]]) as usize;
        let mut record = pipe.outgoing[at..at + 5 + len].to_vec();
        if first {
            first = false; // ClientHello открытым текстом
        } else {
            let record_keys = if out.is_empty() { &mut hs_keys } else { &mut ap_keys };
            let (inner, off, plain_len) =
                abi::tls13::open_record(record_keys, &mut record).unwrap();
            out.push((inner, record[off..off + plain_len].to_vec()));
        }
        at += 5 + len;
    }
    out
}

#[test]
fn full_handshake_and_app_data() {
    let server = build_server(&ServerOpts::default());
    let mut pipe = Pipe::new(server.bytes.clone());
    pipe.chunk = 3; // короткие чтения транспорта
    let mut client = connect(&mut pipe, true).unwrap();
    assert!(client.alpn_http11());
    client.write_app(&mut pipe, 10_000, b"ping").unwrap();
    let mut buf = [0u8; 64];
    let n = client.read_app(&mut pipe, 10_000, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
    assert_eq!(client.read_app(&mut pipe, 10_000, &mut buf).unwrap(), 0);
    client.close(&mut pipe, 10_000).unwrap();

    // Клиентский Finished и ping расшифровываются серверными ключами.
    let records = open_client_records(&pipe, &server);
    assert_eq!(records.len(), 3); // Finished, ping, close_notify
    let mut finished_key = [0u8; 32];
    expand_label(&server.c_hs_secret, "finished", b"", &mut finished_key);
    let expected = hmac_sha256(&finished_key, &server.transcript_after_server_finished);
    assert_eq!(records[0].0, 22);
    assert_eq!(records[0].1[0], 20);
    assert_eq!(&records[0].1[4..], &expected);
    assert_eq!(records[1], (23, b"ping".to_vec()));
    assert_eq!(records[2], (21, vec![1, 0]));
}

#[test]
fn hello_retry_request_flow() {
    let server = build_server(&ServerOpts { hrr: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes.clone());
    let mut client = connect(&mut pipe, true).unwrap();
    // Два ClientHello открытым текстом, второй с cookie.
    assert_eq!(pipe.outgoing_record_types()[..2], [22, 22]);
    assert!(pipe.outgoing.windows(16).any(|w| w == [0xAAu8; 16]));
    let mut buf = [0u8; 64];
    let n = client.read_app(&mut pipe, 10_000, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
}

#[test]
fn fragmented_flight_reassembled() {
    let server = build_server(&ServerOpts { fragment_flight: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    let mut client = connect(&mut pipe, true).unwrap();
    let mut buf = [0u8; 64];
    let n = client.read_app(&mut pipe, 10_000, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
}

#[test]
fn write_app_fragments() {
    let server = build_server(&ServerOpts { app_records: AppRecords::None, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes.clone());
    let mut client = connect(&mut pipe, true).unwrap();
    let data = vec![0x5Au8; 40_000];
    client.write_app(&mut pipe, 10_000, &data).unwrap();
    let records = open_client_records(&pipe, &server);
    let app: Vec<u8> = records[1..].iter().flat_map(|(_, p)| p.clone()).collect();
    assert_eq!(records.len(), 1 + 3); // Finished + 16384+16384+7232
    assert_eq!(app, data);
}

#[test]
fn negatives_block_app_data() {
    // Битый Finished.
    let server = build_server(&ServerOpts { bad_finished: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    assert_eq!(connect(&mut pipe, true).map(|_| ()), Err(Error::FinishedMismatch));
    assert_eq!(pipe.outgoing_record_types(), vec![22, 23]); // CH + alert

    // Битый CertificateVerify.
    let server = build_server(&ServerOpts { bad_cv: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    assert_eq!(connect(&mut pipe, true).map(|_| ()), Err(Error::CertificateVerify));

    // Валидатор отклонил цепочку: прикладных данных нет, только alert.
    let server = build_server(&ServerOpts::default());
    let mut pipe = Pipe::new(server.bytes);
    assert_eq!(connect(&mut pipe, false).map(|_| ()), Err(Error::CertificateRejected));
    assert_eq!(pipe.outgoing_record_types(), vec![22, 23]);

    // Чужая suite и чужая группа в HRR — вне профиля.
    let server = build_server(&ServerOpts { wrong_suite: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    assert!(matches!(connect(&mut pipe, true), Err(Error::Unsupported(_))));
    let server = build_server(&ServerOpts { hrr: true, hrr_wrong_group: true, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    assert!(matches!(connect(&mut pipe, true), Err(Error::Unsupported(_))));

    // Обрезанный рейс: EOF посреди записи.
    let server = build_server(&ServerOpts::default());
    let mut truncated = server.bytes.clone();
    truncated.truncate(truncated.len() - 80);
    let mut pipe = Pipe::new(truncated);
    assert_eq!(connect(&mut pipe, true).map(|_| ()), Err(Error::UnexpectedEof));

    // Fatal alert вместо ServerHello.
    let mut pipe = Pipe::new(plain_record(21, &[2, 40]));
    assert_eq!(connect(&mut pipe, true).map(|_| ()), Err(Error::Alert(40)));
}

#[test]
fn no_random_no_time_no_name_no_bytes() {
    let config = Config { server_name: "example.com", deadline_ms: 1, now_unix: Some(NOW) };
    let mut pipe = Pipe::new(Vec::new());
    assert_eq!(
        Client::connect(&mut pipe, &config, None, &StubValidator { accept: true }).map(|_| ()),
        Err(Error::NoRandom)
    );
    assert!(pipe.outgoing.is_empty());

    struct DeadRandom;
    impl RandomSource for DeadRandom {
        fn fill(&mut self, _buf: &mut [u8]) -> bool {
            false
        }
    }
    let mut pipe = Pipe::new(Vec::new());
    assert_eq!(
        Client::connect(&mut pipe, &config, Some(&mut DeadRandom), &StubValidator { accept: true })
            .map(|_| ()),
        Err(Error::NoRandom)
    );
    assert!(pipe.outgoing.is_empty());

    let config = Config { server_name: "example.com", deadline_ms: 1, now_unix: None };
    let mut pipe = Pipe::new(Vec::new());
    let mut random = FixedRandom::new();
    assert_eq!(
        Client::connect(&mut pipe, &config, Some(&mut random), &StubValidator { accept: true })
            .map(|_| ()),
        Err(Error::NoTrustedTime)
    );
    assert!(pipe.outgoing.is_empty());
}

#[test]
fn app_phase_negatives_and_post_handshake() {
    // Replay прикладной записи: тег не сходится на следующем seq.
    let server = build_server(&ServerOpts { app_records: AppRecords::ReplayPong, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    let mut client = connect(&mut pipe, true).unwrap();
    let mut buf = [0u8; 64];
    assert_eq!(client.read_app(&mut pipe, 10_000, &mut buf).unwrap(), 4);
    assert_eq!(client.read_app(&mut pipe, 10_000, &mut buf), Err(Error::Decrypt));

    // Чужой тег.
    let server = build_server(&ServerOpts { app_records: AppRecords::BadTagPong, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    let mut client = connect(&mut pipe, true).unwrap();
    assert_eq!(client.read_app(&mut pipe, 10_000, &mut buf), Err(Error::Decrypt));

    // KeyUpdate с ротацией + ответный KeyUpdate клиента.
    let server = build_server(&ServerOpts { app_records: AppRecords::KeyUpdateThenPong, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes.clone());
    let mut client = connect(&mut pipe, true).unwrap();
    let n = client.read_app(&mut pipe, 10_000, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
    let records = open_client_records(&pipe, &server);
    assert_eq!(records[1], (22, vec![24, 0, 0, 1, 0])); // ответный KeyUpdate

    // NewSessionTicket игнорируется, данные после него читаются.
    let server = build_server(&ServerOpts { app_records: AppRecords::NstThenPong, ..Default::default() });
    let mut pipe = Pipe::new(server.bytes);
    let mut client = connect(&mut pipe, true).unwrap();
    let n = client.read_app(&mut pipe, 10_000, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"pong");
}
