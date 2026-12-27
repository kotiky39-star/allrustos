#![deny(warnings)]
#![allow(dead_code)] // assistant_preview GUI parts unused on host
//! WP16.6/16.7 host tests: opt-in/key/HTTP/JSON/cancel/timeout over a fake
//! in-memory transport and isolated-copy scope over an in-memory FS.
//! Offline only: this does not verify the live OpenAI API (WP16.5.8 + a
//! test key from the user are still required for that).

extern crate alloc;

#[path = "../userland/src/assistant_preview.rs"]
mod assistant_preview;
#[path = "../userland/src/assistant.rs"]
mod assistant;
#[path = "../userland/src/assistant_scope.rs"]
mod assistant_scope;
#[path = "../userland/src/assistant_tls.rs"]
mod assistant_tls;

use assistant::{Answer, Assistant, Refusal, Transport, TransportError};
use assistant_scope::{Edit, FsError, ScopeError, ScopeFs};
use std::cell::Cell;
use std::collections::BTreeMap;

const DUMMY_KEY: &[u8] = b"selftest-dummy-not-a-real-key-0001";

struct FakeTransport {
    secure: bool,
    response: Vec<u8>,
    at: usize,
    sent: Vec<u8>,
    send_calls: usize,
    silent: bool,
    would_block_first: usize,
}

impl FakeTransport {
    fn secure_with(response: &[u8]) -> Self {
        Self {
            secure: true,
            response: response.to_vec(),
            at: 0,
            sent: Vec::new(),
            send_calls: 0,
            silent: false,
            would_block_first: 0,
        }
    }
}

impl Transport for FakeTransport {
    fn is_secure(&self) -> bool {
        self.secure
    }
    fn send(&mut self, data: &[u8]) -> Result<usize, TransportError> {
        self.send_calls += 1;
        self.sent.extend_from_slice(data);
        Ok(data.len())
    }
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TransportError> {
        if self.silent {
            return Err(TransportError::WouldBlock);
        }
        if self.would_block_first > 0 {
            self.would_block_first -= 1;
            return Err(TransportError::WouldBlock);
        }
        if self.at >= self.response.len() {
            return Ok(0);
        }
        // Short reads on purpose: the client must reassemble.
        let n = (self.response.len() - self.at).min(buf.len()).min(7);
        buf[..n].copy_from_slice(&self.response[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn enabled_with_key() -> Assistant {
    let mut a = Assistant::new();
    a.enable(true).ok().unwrap();
    a.set_key(DUMMY_KEY).unwrap();
    a
}

fn http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[test]
fn disabled_by_default_and_enable_needs_disclosure_ack() {
    let mut a = Assistant::new();
    assert!(!a.is_enabled());
    let mut t = FakeTransport::secure_with(b"");
    assert_eq!(
        a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}),
        Err(Refusal::NotOptedIn)
    );
    assert_eq!(t.send_calls, 0, "no request without opt-in");
    assert_eq!(a.set_key(DUMMY_KEY), Err(Refusal::NotOptedIn));
    assert!(a.enable(false).is_err(), "disclosure must be acknowledged");
    assert!(!a.is_enabled());
    let d = a.enable(true).ok().unwrap();
    assert_eq!(d.destination, b"https://api.openai.com/v1/responses");
    assert!(a.is_enabled());
}

#[test]
fn no_key_and_bad_key_refuse_without_sending() {
    let mut a = Assistant::new();
    a.enable(true).ok().unwrap();
    let mut t = FakeTransport::secure_with(b"");
    assert_eq!(
        a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}),
        Err(Refusal::NoKey)
    );
    for bad in [&b"short"[..], b"has space in it......", b"line\nbreak........", b"quote\"inside......"] {
        assert_eq!(a.set_key(bad), Err(Refusal::BadKey), "{bad:?}");
    }
    assert_eq!(t.send_calls, 0);
}

#[test]
fn insecure_transport_never_receives_the_key() {
    let mut a = enabled_with_key();
    let mut t = FakeTransport::secure_with(b"");
    t.secure = false;
    assert_eq!(
        a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}),
        Err(Refusal::InsecureTransport)
    );
    assert_eq!(t.send_calls, 0);
    assert!(t.sent.is_empty());
}

#[test]
fn request_shape_and_answer_parse() {
    let mut a = enabled_with_key();
    let body = r#"{"id":"resp_1","output":[{"type":"message","content":[{"type":"output_text","text":"Hello \u4e16\u754c"}]}],"usage":{"total_tokens":3}}"#;
    let mut t = FakeTransport::secure_with(&http("200 OK", body));
    t.would_block_first = 3;
    let answer = a.ask(&mut t, b"say hi", 1000, &|| false, &|| 0, &|| {}).unwrap();
    assert_eq!(answer, Answer::Text("Hello \u{4e16}\u{754c}".to_string()));
    let sent = String::from_utf8(t.sent.clone()).unwrap();
    assert!(sent.starts_with("POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n"));
    assert!(sent.contains(&format!(
        "Authorization: Bearer {}\r\n",
        String::from_utf8_lossy(DUMMY_KEY)
    )));
    assert!(sent.contains("\"store\":false}"));
    assert!(sent.contains("\"input\":\"say hi\""));
    // Content-Length matches the preview body exactly.
    let preview = assistant_preview::prepare(b"say hi").ok().unwrap();
    assert!(sent.contains(&format!("Content-Length: {}\r\n", preview.bytes().len())));
    assert!(sent.ends_with(std::str::from_utf8(preview.bytes()).unwrap()));
}

#[test]
fn api_error_is_structured_and_sanitized() {
    let mut a = enabled_with_key();
    let body = "{\"error\":{\"code\":\"invalid_api_key\",\"message\":\"bad key \\u001b[31mred\"}}";
    let mut t = FakeTransport::secure_with(&http("401 Unauthorized", body));
    let answer = a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}).unwrap();
    assert_eq!(
        answer,
        Answer::ApiError {
            status: 401,
            code: "invalid_api_key".to_string(),
            message: "bad key [31mred".to_string(),
        }
    );
}

#[test]
fn chunked_response_and_malformed_refusals() {
    let mut a = enabled_with_key();
    let body = r#"{"output_text":"chunked ok"}"#;
    let raw = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        body.len(),
        body
    );
    let mut t = FakeTransport::secure_with(raw.as_bytes());
    assert_eq!(
        a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}).unwrap(),
        Answer::Text("chunked ok".to_string())
    );
    for raw in [
        &b"nonsense"[..],
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{bad}",
        b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{}",
        b"HTTP/9.9 200 OK\r\nContent-Length: 2\r\n\r\n{}",
    ] {
        let mut t = FakeTransport::secure_with(raw);
        assert_eq!(
            a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}),
            Err(Refusal::Malformed),
            "{raw:?}"
        );
    }
}

#[test]
fn cancel_and_timeout_do_not_hang() {
    let mut a = enabled_with_key();
    let mut t = FakeTransport::secure_with(b"");
    t.silent = true;
    let polls = Cell::new(0u64);
    assert_eq!(
        a.ask(
            &mut t,
            b"hi",
            60_000,
            &|| {
                polls.set(polls.get() + 1);
                polls.get() > 4
            },
            &|| 0,
            &|| {}
        ),
        Err(Refusal::Cancelled)
    );
    let clock = Cell::new(0u64);
    let mut t = FakeTransport::secure_with(b"");
    t.silent = true;
    assert_eq!(
        a.ask(
            &mut t,
            b"hi",
            100,
            &|| false,
            &|| clock.get(),
            &|| clock.set(clock.get() + 30)
        ),
        Err(Refusal::Timeout)
    );
    assert_eq!(
        a.ask(&mut t, b"hi", 0, &|| false, &|| 0, &|| {}),
        Err(Refusal::BadTimeout)
    );
}

#[test]
fn disable_revokes_key_and_opt_in() {
    let mut a = enabled_with_key();
    assert!(a.has_key());
    a.disable();
    assert!(!a.is_enabled());
    assert!(!a.has_key());
    let mut t = FakeTransport::secure_with(b"");
    assert_eq!(
        a.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {}),
        Err(Refusal::NotOptedIn)
    );
    // Refusal labels never contain key material.
    for r in [
        Refusal::NotOptedIn,
        Refusal::NoKey,
        Refusal::BadKey,
        Refusal::InsecureTransport,
        Refusal::Cancelled,
        Refusal::Timeout,
    ] {
        assert!(!r.label().contains("selftest-dummy"));
    }
}

// ---- 16.7 scope over an in-memory FS ----

#[derive(Default)]
struct MemFs {
    dirs: Vec<String>,
    files: BTreeMap<String, Vec<u8>>,
}

impl MemFs {
    fn with_project() -> Self {
        let mut fs = MemFs::default();
        fs.dirs.push("/proj".into());
        fs.dirs.push("/proj/sub".into());
        fs.files.insert("/proj/main.txt".into(), b"line one\nline two\n".to_vec());
        fs.files.insert("/proj/sub/util.txt".into(), b"util\n".to_vec());
        fs
    }
}

impl ScopeFs for MemFs {
    fn read_dir(&mut self, path: &str) -> Result<Vec<(String, bool, u32)>, FsError> {
        if !self.dirs.iter().any(|d| d == path) {
            return Err(FsError::NotFound);
        }
        let prefix = format!("{path}/");
        let mut out = Vec::new();
        for d in &self.dirs {
            if let Some(rest) = d.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    out.push((rest.to_string(), true, 0));
                }
            }
        }
        for (f, data) in &self.files {
            if let Some(rest) = f.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    out.push((rest.to_string(), false, data.len() as u32));
                }
            }
        }
        Ok(out)
    }
    fn read_file(&mut self, path: &str, cap: usize) -> Result<Vec<u8>, FsError> {
        match self.files.get(path) {
            Some(data) if data.len() <= cap => Ok(data.clone()),
            Some(_) => Err(FsError::Io),
            None => Err(FsError::NotFound),
        }
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if !parent.is_empty() && !self.dirs.iter().any(|d| d == parent) {
            return Err(FsError::NotFound);
        }
        self.files.insert(path.to_string(), data.to_vec());
        Ok(())
    }
    fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        if self.dirs.iter().any(|d| d == path) || self.files.contains_key(path) {
            return Err(FsError::Exists);
        }
        let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if !parent.is_empty() && parent != "/" && !self.dirs.iter().any(|d| d == parent) {
            return Err(FsError::NotFound);
        }
        self.dirs.push(path.to_string());
        Ok(())
    }
    fn remove(&mut self, path: &str) -> Result<(), FsError> {
        if self.files.remove(path).is_some() {
            return Ok(());
        }
        if let Some(at) = self.dirs.iter().position(|d| d == path) {
            let prefix = format!("{path}/");
            if self.dirs.iter().any(|d| d.starts_with(&prefix))
                || self.files.keys().any(|f| f.starts_with(&prefix))
            {
                return Err(FsError::NotEmpty);
            }
            self.dirs.remove(at);
            return Ok(());
        }
        Err(FsError::NotFound)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.dirs.iter().any(|d| d == path) || self.files.contains_key(path)
    }
}

#[test]
fn escape_paths_are_refused_before_any_write() {
    for bad in [
        "../evil.txt",
        "sub/../../evil.txt",
        "/etc/passwd",
        "a//b.txt",
        "./x.txt",
        "a/./b.txt",
        "a\\b.txt",
        "",
        "a/b/c/d/e/f/g/h/i.txt",
    ] {
        assert_eq!(
            assistant_scope::validate_rel(bad),
            Err(ScopeError::Escape),
            "{bad:?}"
        );
    }
    let mut fs = MemFs::with_project();
    assistant_scope::copy_project(&mut fs, "/proj", "/copy").unwrap();
    let before = fs.files.clone();
    let edits = [
        Edit { rel: "ok.txt".into(), data: Some(b"x".to_vec()) },
        Edit { rel: "../evil.txt".into(), data: Some(b"x".to_vec()) },
    ];
    assert_eq!(
        assistant_scope::apply_edits(&mut fs, "/copy", &edits, None),
        Err(ScopeError::Escape)
    );
    assert_eq!(fs.files, before, "one bad edit means zero writes");
}

#[test]
fn system_and_nested_roots_are_refused() {
    let mut fs = MemFs::with_project();
    for (src, dst) in [
        ("/proj", "/etc/copy"),
        ("/proj", "/bin/copy"),
        ("/etc", "/copy"),
        ("/", "/copy"),
        ("/proj", "/proj/copy"),
        ("/proj", "/proj"),
    ] {
        assert!(assistant_scope::copy_project(&mut fs, src, dst).is_err(), "{src} -> {dst}");
    }
    assert_eq!(
        assistant_scope::copy_project(&mut fs, "/proj", "/etc/copy"),
        Err(ScopeError::SystemPath)
    );
    assert_eq!(
        assistant_scope::copy_project(&mut fs, "/proj", "/proj/copy"),
        Err(ScopeError::Nested)
    );
}

#[test]
fn copy_diff_revoke_round_trip() {
    let mut fs = MemFs::with_project();
    let (files, _base) = assistant_scope::copy_project(&mut fs, "/proj", "/copy").unwrap();
    assert_eq!(files, 2);
    assert!(fs.files.contains_key("/copy/.qah-assistant"));
    // Existing destination is never overwritten.
    assert_eq!(
        assistant_scope::copy_project(&mut fs, "/proj", "/copy"),
        Err(ScopeError::Exists)
    );
    let edits = [
        Edit { rel: "main.txt".into(), data: Some(b"line one\nline 2 changed\n".to_vec()) },
        Edit { rel: "new/deep.txt".into(), data: Some(b"added\n".to_vec()) },
        Edit { rel: "sub/util.txt".into(), data: None },
    ];
    assistant_scope::apply_edits(&mut fs, "/copy", &edits, None).unwrap();
    // Original untouched.
    assert_eq!(fs.files["/proj/main.txt"], b"line one\nline two\n".to_vec());
    let (text, changed) = assistant_scope::diff(&mut fs, "/proj", "/copy").unwrap();
    assert_eq!(changed, 3);
    assert!(text.contains("-line two\n+line 2 changed\n"), "{text}");
    assert!(text.contains("+++ b/new/deep.txt"), "{text}");
    assert!(text.contains("+++ /dev/null"), "{text}");
    // Journal has operations, no file contents.
    let journal = String::from_utf8(fs.files["/copy/.qah-journal"].clone()).unwrap();
    assert!(journal.contains("edit main.txt"));
    assert!(!journal.contains("line 2 changed"));
    // Revoke removes the whole copy, original stays.
    assistant_scope::revoke(&mut fs, "/copy").unwrap();
    assert!(!fs.exists("/copy"));
    assert!(fs.files.contains_key("/proj/main.txt"));
    // Foreign folder without marker is never revoked.
    assert_eq!(assistant_scope::revoke(&mut fs, "/proj"), Err(ScopeError::NotACopy));
    assert!(fs.files.contains_key("/proj/main.txt"));
}

#[test]
fn apply_to_original_checks_base() {
    let mut fs = MemFs::with_project();
    assistant_scope::copy_project(&mut fs, "/proj", "/copy").unwrap();
    assistant_scope::apply_edits(
        &mut fs,
        "/copy",
        &[Edit { rel: "main.txt".into(), data: Some(b"edited\n".to_vec()) }],
        None,
    )
    .unwrap();
    // Original changed underneath: apply must refuse and change nothing.
    fs.files.insert("/proj/main.txt".into(), b"someone else\n".to_vec());
    assert_eq!(
        assistant_scope::apply_to_original(&mut fs, "/proj", "/copy"),
        Err(ScopeError::BaseChanged)
    );
    assert_eq!(fs.files["/proj/main.txt"], b"someone else\n".to_vec());
    // Restore base, apply succeeds.
    fs.files.insert("/proj/main.txt".into(), b"line one\nline two\n".to_vec());
    let changed = assistant_scope::apply_to_original(&mut fs, "/proj", "/copy").unwrap();
    assert_eq!(changed, 1);
    assert_eq!(fs.files["/proj/main.txt"], b"edited\n".to_vec());
    // Second apply is a no-op (base updated).
    assert_eq!(assistant_scope::apply_to_original(&mut fs, "/proj", "/copy").unwrap(), 0);
}

#[test]
fn stale_expected_fingerprint_refuses_edits() {
    let mut fs = MemFs::with_project();
    let (_, base) = assistant_scope::copy_project(&mut fs, "/proj", "/copy").unwrap();
    assistant_scope::apply_edits(
        &mut fs,
        "/copy",
        &[Edit { rel: "main.txt".into(), data: Some(b"v2\n".to_vec()) }],
        Some(base),
    )
    .unwrap();
    // Same expected base again: copy moved on, refuse.
    assert_eq!(
        assistant_scope::apply_edits(
            &mut fs,
            "/copy",
            &[Edit { rel: "main.txt".into(), data: Some(b"v3\n".to_vec()) }],
            Some(base),
        ),
        Err(ScopeError::BaseChanged)
    );
    assert_eq!(fs.files["/copy/main.txt"], b"v2\n".to_vec());
}

#[test]
fn limits_and_reserved_names() {
    let mut fs = MemFs::with_project();
    fs.files.insert(
        "/proj/big.bin".into(),
        vec![0u8; assistant_scope::MAX_FILE_BYTES + 1],
    );
    assert_eq!(
        assistant_scope::copy_project(&mut fs, "/proj", "/copy"),
        Err(ScopeError::TooLarge)
    );
    assert!(!fs.exists("/copy"));
    let mut fs = MemFs::with_project();
    fs.files.insert("/proj/.qah-assistant".into(), b"fake".to_vec());
    assert_eq!(
        assistant_scope::copy_project(&mut fs, "/proj", "/copy"),
        Err(ScopeError::ReservedName)
    );
}

// --- WP16.6 x WP16.5: TLS transport gate (roots/time/random are parameters) ---

#[derive(Clone, Default)]
struct CountingStream {
    reads: std::rc::Rc<Cell<usize>>,
    writes: std::rc::Rc<Cell<usize>>,
}

impl abi::tls13::Transport for CountingStream {
    fn read(&mut self, _buf: &mut [u8], _deadline_ms: u64) -> Result<usize, abi::tls13::Error> {
        self.reads.set(self.reads.get() + 1);
        Ok(0) // EOF
    }
    fn write_all(&mut self, _buf: &[u8], _deadline_ms: u64) -> Result<(), abi::tls13::Error> {
        self.writes.set(self.writes.get() + 1);
        Ok(())
    }
}

struct FixedRandom;
impl abi::tls13::RandomSource for FixedRandom {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        buf.fill(0x42);
        true
    }
}

#[test]
fn tls_transport_refuses_without_roots_time_or_random_before_network() {
    use assistant_tls::{ConnectRefusal, TlsAssistantTransport};
    let root: &[u8] = b"not-a-real-root-der";
    // No roots: refusal, inner stream untouched (key cannot be sent).
    let stream = CountingStream::default();
    let (reads, writes) = (stream.reads.clone(), stream.writes.clone());
    let mut random = FixedRandom;
    let refused = TlsAssistantTransport::connect(
        stream,
        &[],
        Some(1_700_000_000),
        Some(&mut random),
        u64::MAX,
    );
    assert!(matches!(refused, Err(ConnectRefusal::NoRoots)));
    assert_eq!((reads.get(), writes.get()), (0, 0), "network untouched");
    // Empty root entry is also no roots.
    let stream = CountingStream::default();
    let refused = TlsAssistantTransport::connect(
        stream,
        &[b""],
        Some(1_700_000_000),
        Some(&mut random),
        u64::MAX,
    );
    assert!(matches!(refused, Err(ConnectRefusal::NoRoots)));
    // No trusted time / non-positive time.
    for now in [None, Some(0), Some(-5)] {
        let stream = CountingStream::default();
        let refused =
            TlsAssistantTransport::connect(stream, &[root], now, Some(&mut random), u64::MAX);
        assert!(matches!(refused, Err(ConnectRefusal::NoTrustedTime)));
    }
    // No randomness source.
    let stream = CountingStream::default();
    let refused =
        TlsAssistantTransport::connect(stream, &[root], Some(1_700_000_000), None, u64::MAX);
    assert!(matches!(refused, Err(ConnectRefusal::NoRandom)));
}

#[test]
fn tls_transport_with_all_parameters_attempts_handshake_and_fails_closed() {
    use assistant_tls::{ConnectRefusal, TlsAssistantTransport};
    // All parameters present but the peer is EOF/garbage: handshake is
    // attempted over the stream and fails; no secure transport is produced,
    // so Assistant::ask can never send the key over it.
    let stream = CountingStream::default();
    let mut random = FixedRandom;
    let refused = TlsAssistantTransport::connect(
        stream,
        &[b"not-a-real-root-der"],
        Some(1_700_000_000),
        Some(&mut random),
        u64::MAX,
    );
    assert!(matches!(refused, Err(ConnectRefusal::Tls(_))));
}

// --- WP16.5.4: assistant transport through the trust gate ---

#[test]
fn tls_transport_trust_gate_refuses_before_network() {
    use abi::trust::{
        EntropyQuality, EntropySource, FixedClock, MonotonicGuard, NoEntropy, NoTrustedClock,
        Refusal, TimeError, TimePolicy, TimeSource, TrustedTime,
    };
    use assistant_tls::{ConnectRefusal, TlsAssistantTransport};

    struct WeakEntropy;
    impl EntropySource for WeakEntropy {
        fn quality(&self) -> EntropyQuality {
            EntropyQuality::TscMix
        }
        fn fill(&mut self, _buf: &mut [u8]) -> bool {
            true
        }
    }

    let clock = FixedClock(TrustedTime::new(1_843_430_400, 5, TimeSource::AuthenticatedSync).unwrap());
    // No bundle: gate refusal, stream untouched, key cannot be sent.
    let stream = CountingStream::default();
    let (reads, writes) = (stream.reads.clone(), stream.writes.clone());
    let mut entropy = NoEntropy;
    let mut guard = MonotonicGuard::new();
    let refused = TlsAssistantTransport::connect_trust(
        stream,
        None,
        &clock,
        &mut entropy,
        &TimePolicy::default(),
        &mut guard,
        0,
        u64::MAX,
    );
    assert!(matches!(refused, Err(ConnectRefusal::Trust(Refusal::NoRoots))));
    assert_eq!((reads.get(), writes.get()), (0, 0), "network untouched");
    // Untrusted/no time and weak entropy are distinct gate refusals;
    // bundle presence is checked first, so use a real test bundle.
    // (Bundle built from the public 16.5.3 fixture root, tests only.)
    let root_b64 = include_str!("../abi/tests/fixtures/x509/root.der.b64");
    let root = unbase64_fixture(root_b64);
    let mut buf = vec![0u8; 64 * 1024];
    let len = abi::trust::encode_bundle(
        &mut buf,
        1_767_225_600,
        1_767_225_600 + 3660 * 86_400,
        [1u8; 16],
        &[abi::trust::RootInput { label: b"test root", der: &root }],
    )
    .unwrap();
    let bundle = abi::trust::RootBundle::parse(&buf[..len]).unwrap();
    let stream = CountingStream::default();
    let (reads, writes) = (stream.reads.clone(), stream.writes.clone());
    let mut entropy = WeakEntropy;
    let refused = TlsAssistantTransport::connect_trust(
        stream,
        Some(&bundle),
        &NoTrustedClock,
        &mut entropy,
        &TimePolicy::default(),
        &mut guard,
        0,
        u64::MAX,
    );
    assert!(matches!(
        refused,
        Err(ConnectRefusal::Trust(Refusal::Time(TimeError::Unavailable)))
    ));
    assert_eq!((reads.get(), writes.get()), (0, 0), "network untouched");
    let stream = CountingStream::default();
    let (reads, writes) = (stream.reads.clone(), stream.writes.clone());
    let refused = TlsAssistantTransport::connect_trust(
        stream,
        Some(&bundle),
        &clock,
        &mut entropy,
        &TimePolicy::default(),
        &mut guard,
        0,
        u64::MAX,
    );
    assert!(matches!(refused, Err(ConnectRefusal::Trust(Refusal::NoEntropy))));
    assert_eq!((reads.get(), writes.get()), (0, 0), "network untouched");
}

fn unbase64_fixture(text: &str) -> Vec<u8> {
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
