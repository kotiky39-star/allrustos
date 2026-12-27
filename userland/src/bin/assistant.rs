//! WP16.6/16.7 (PARTIAL): помощник в QAH — каркас без живого API.
//!
//! Помощник выключен по умолчанию. `assistant enable` показывает, что
//! уходит наружу, и пишет только флаг opt-in (без секретов) в
//! /etc/assistant-optin; `assistant disable` отзывает его. Ключ вводится
//! только в рантайме при `assistant ask`, живёт в памяти процесса и не
//! пишется ни в файл, ни в лог. Живой запрос пока невозможен: защищённый
//! транспорт — WP16.5, до его приёмки ask честно отказывает без зависания
//! и без небезопасного HTTP fallback.
//!
//! Правки проекта — только в изолированной копии (copy/put/del/diff),
//! отзыв удаляет копию, применение в оригинал — отдельная команда
//! `apply ... --confirm` с проверкой базы. Выход за папку запрещён.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../assistant_preview.rs"]
#[allow(dead_code)] // GUI-часть предпросмотра здесь не используется
mod assistant_preview;
#[path = "../assistant.rs"]
#[allow(dead_code)] // часть API каркаса — для живого транспорта WP16.5
mod assistant;
#[path = "../assistant_scope.rs"]
mod assistant_scope;
#[path = "../assistant_tls.rs"]
#[allow(dead_code)] // стыковка WP16.5: в госте нет корней/времени/энтропии (16.5.4)
mod assistant_tls;

use alloc::{string::String, vec::Vec};
use assistant::{Assistant, Refusal, Transport, TransportError, UnavailableTransport};
use assistant_scope::{Edit, FsError, ScopeFs};
use userland::{Args, entry, println};

entry!(main);

const OPTIN_PATH: &str = "/etc/assistant-optin";
const OPTIN_TEXT: &[u8] = b"assistant opt-in v1\n";

fn optin_enabled() -> bool {
    let mut buf = [0u8; 64];
    match userland::fs::read_bounded(OPTIN_PATH, &mut buf) {
        Ok(n) => &buf[..n] == OPTIN_TEXT,
        Err(_) => false,
    }
}

fn print_disclosure() {
    let d = &assistant::DISCLOSURE;
    println!(
        "assistant: destination {}",
        core::str::from_utf8(d.destination).unwrap_or("?")
    );
    println!(
        "assistant: model {}",
        core::str::from_utf8(d.model).unwrap_or("?")
    );
    println!("assistant: sends {}", d.sends);
    println!("assistant: never {}", d.never_sends);
}

fn cmd_status() -> i32 {
    if optin_enabled() {
        println!("assistant: enabled by opt-in; key is runtime-only; secure transport pending WP16.5; nothing sent");
    } else {
        println!("assistant: disabled (opt-in required); nothing sent");
    }
    0
}

fn cmd_enable() -> i32 {
    print_disclosure();
    // Каталог /etc может ещё не существовать; EEXIST — норма.
    let _ = userland::mkdir("/etc");
    match userland::fs::write(OPTIN_PATH, OPTIN_TEXT) {
        Ok(()) => {
            println!("assistant: enabled; no key stored; run 'assistant ask FILE' to submit one prompt, 'assistant disable' to revoke");
            0
        }
        Err(_) => {
            println!("assistant: cannot store opt-in flag; still disabled; nothing sent");
            2
        }
    }
}

fn cmd_disable() -> i32 {
    match userland::unlink(OPTIN_PATH) {
        0 => {
            // Если /etc создавали мы и он пуст — убрать, чтобы отзыв не
            // оставлял следов в корне; непустой /etc не трогаем.
            let _ = userland::unlink("/etc");
            println!("assistant: disabled; opt-in revoked; nothing sent")
        }
        _ if !optin_enabled() => println!("assistant: already disabled; nothing sent"),
        _ => {
            println!("assistant: cannot revoke opt-in flag");
            return 2;
        }
    }
    0
}

fn cmd_ask(path: &str) -> i32 {
    if !optin_enabled() {
        println!("assistant: refused {}", Refusal::NotOptedIn.label());
        return 2;
    }
    // Промпт — явно выбранный пользователем файл, как в предпросмотре.
    let mut buf = [0u8; assistant_preview::MAX_TEXT];
    let prompt = match userland::fs::read_bounded(path, &mut buf) {
        Ok(n) => &buf[..n],
        Err(_) => {
            println!("assistant: refused cannot read selected file; nothing sent");
            return 2;
        }
    };
    let body = match assistant_preview::prepare(prompt) {
        Ok(body) => body,
        Err(_) => {
            println!("assistant: refused {}", Refusal::BadPrompt.label());
            return 2;
        }
    };
    print_disclosure();
    println!(
        "assistant: request body {} bytes exactly as in assistant-preview; store=false",
        body.bytes().len()
    );
    println!("assistant: enter API key for this session only (not stored, not logged):");
    let mut key_buf = [0u8; assistant::MAX_KEY_BYTES + 2];
    let n = userland::read(0, &mut key_buf);
    if n <= 0 {
        println!("assistant: refused {}", Refusal::NoKey.label());
        return 2;
    }
    let mut session = Assistant::new();
    let _ = session.enable(true);
    if let Err(e) = session.set_key(&key_buf[..n as usize]) {
        key_buf = [0; assistant::MAX_KEY_BYTES + 2];
        core::hint::black_box(&key_buf);
        println!("assistant: refused {}", e.label());
        return 2;
    }
    key_buf = [0; assistant::MAX_KEY_BYTES + 2];
    core::hint::black_box(&key_buf);
    // WP16.5 ещё не принят: защищённого транспорта нет, живой запрос не
    // выполняется и не имитируется. Ключ стирается с сессией.
    let mut transport = UnavailableTransport;
    let result = session.ask(
        &mut transport,
        prompt,
        assistant::DEFAULT_TIMEOUT_MS,
        &|| false,
        &|| userland::uptime_ms(),
        &|| userland::sleep_ms(5),
    );
    session.disable();
    match result {
        Ok(_) => {
            println!("assistant: unexpected answer without secure transport");
            2
        }
        Err(Refusal::InsecureTransport) => {
            println!("assistant: refused {}", Refusal::TransportUnavailable.label());
            2
        }
        Err(e) => {
            println!("assistant: refused {}", e.label());
            2
        }
    }
}

/// Гостевая ФС поверх userland: directory/fs + SYS_MKDIR (WP16.7).
struct GuestFs;

fn map_err(e: userland::io::Error) -> FsError {
    match e {
        userland::io::Error::Os(code) if code == userland::errno::ENOENT => FsError::NotFound,
        userland::io::Error::Os(code) if code == userland::errno::EEXIST => FsError::Exists,
        userland::io::Error::Os(code) if code == userland::errno::ENOTDIR => FsError::NotDir,
        userland::io::Error::Os(code) if code == userland::errno::EISDIR => FsError::IsDir,
        userland::io::Error::Os(code) if code == userland::errno::ENOTEMPTY => FsError::NotEmpty,
        userland::io::Error::Os(code) if code == userland::errno::EFBIG => FsError::Io,
        userland::io::Error::Os(code)
            if code == userland::errno::EPERM || code == userland::errno::EACCES =>
        {
            FsError::Permission
        }
        _ => FsError::Io,
    }
}

impl ScopeFs for GuestFs {
    fn read_dir(&mut self, path: &str) -> Result<Vec<(String, bool, u32)>, FsError> {
        let entries = userland::directory::read_dir(path).map_err(map_err)?;
        Ok(entries
            .into_iter()
            .map(|e| (e.name, e.is_dir, e.size))
            .collect())
    }
    fn read_file(&mut self, path: &str, cap: usize) -> Result<Vec<u8>, FsError> {
        let mut buf = alloc::vec![0u8; cap];
        let n = userland::fs::read_bounded(path, &mut buf).map_err(map_err)?;
        buf.truncate(n);
        Ok(buf)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        userland::fs::write(path, data).map_err(map_err)
    }
    fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        let rc = userland::mkdir(path);
        if rc == 0 {
            Ok(())
        } else if rc == -userland::errno::EEXIST {
            Err(FsError::Exists)
        } else if rc == -userland::errno::ENOENT {
            Err(FsError::NotFound)
        } else if rc == -userland::errno::EPERM || rc == -userland::errno::EACCES {
            Err(FsError::Permission)
        } else {
            Err(FsError::Io)
        }
    }
    fn remove(&mut self, path: &str) -> Result<(), FsError> {
        userland::io::remove_file(path).map_err(map_err)
    }
    fn exists(&mut self, path: &str) -> bool {
        userland::directory::read_dir(path).is_ok()
            || userland::io::File::open(path, userland::open_flags::O_RDONLY).is_ok()
    }
}

fn scope_fail(e: assistant_scope::ScopeError) -> i32 {
    println!("assistant: refused {}", e.label());
    2
}

fn cmd_copy(src: &str, dst: &str) -> i32 {
    let mut fs = GuestFs;
    match assistant_scope::copy_project(&mut fs, src, dst) {
        Ok((files, base)) => {
            println!("assistant: isolated copy {dst} files={files} base={base:016x}; original untouched");
            0
        }
        Err(e) => scope_fail(e),
    }
}

fn cmd_put(copy: &str, rel: &str, src_file: &str) -> i32 {
    // Путь правки валидируется до чтения файла-источника и любой записи.
    if let Err(e) = assistant_scope::validate_rel(rel) {
        return scope_fail(e);
    }
    let mut fs = GuestFs;
    let data = match fs.read_file(src_file, assistant_scope::MAX_FILE_BYTES) {
        Ok(data) => data,
        Err(_) => {
            println!("assistant: refused cannot read edit source file; copy unchanged");
            return 2;
        }
    };
    let edits = [Edit {
        rel: String::from(rel),
        data: Some(data),
    }];
    match assistant_scope::apply_edits(&mut fs, copy, &edits, None) {
        Ok(_) => {
            println!("assistant: edit applied in copy only: {rel}");
            0
        }
        Err(e) => scope_fail(e),
    }
}

fn cmd_del(copy: &str, rel: &str) -> i32 {
    let mut fs = GuestFs;
    let edits = [Edit {
        rel: String::from(rel),
        data: None,
    }];
    match assistant_scope::apply_edits(&mut fs, copy, &edits, None) {
        Ok(_) => {
            println!("assistant: deleted in copy only: {rel}");
            0
        }
        Err(e) => scope_fail(e),
    }
}

fn cmd_diff(src: &str, copy: &str) -> i32 {
    let mut fs = GuestFs;
    match assistant_scope::diff(&mut fs, src, copy) {
        Ok((text, changed)) => {
            let _ = userland::io::write_all_fd(1, text.as_bytes());
            println!("assistant: diff changed={changed}; original untouched");
            0
        }
        Err(e) => scope_fail(e),
    }
}

fn cmd_apply(src: &str, copy: &str, confirmed: bool) -> i32 {
    if !confirmed {
        println!("assistant: refused apply needs explicit --confirm after reviewing diff; original untouched");
        return 2;
    }
    let mut fs = GuestFs;
    match assistant_scope::apply_to_original(&mut fs, src, copy) {
        Ok(changed) => {
            println!("assistant: applied to original changed={changed}");
            0
        }
        Err(e) => scope_fail(e),
    }
}

fn cmd_revoke(copy: &str) -> i32 {
    let mut fs = GuestFs;
    match assistant_scope::revoke(&mut fs, copy) {
        Ok(()) => {
            println!("assistant: copy revoked and removed: {copy}");
            0
        }
        Err(e) => scope_fail(e),
    }
}

// ---- Офлайн selftest каркаса: локальные фейковые транспорты в памяти.
// Это НЕ имитация живой приёмки API: сеть не трогается, ключ — заведомо
// не настоящий, строки честно помечены offline.

struct SilentTransport {
    sent: usize,
}
impl Transport for SilentTransport {
    fn is_secure(&self) -> bool {
        true
    }
    fn send(&mut self, data: &[u8]) -> Result<usize, TransportError> {
        self.sent += data.len();
        Ok(data.len())
    }
    fn recv(&mut self, _buf: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError::WouldBlock)
    }
}

struct InsecureTransport {
    send_calls: usize,
}
impl Transport for InsecureTransport {
    fn is_secure(&self) -> bool {
        false
    }
    fn send(&mut self, _data: &[u8]) -> Result<usize, TransportError> {
        self.send_calls += 1;
        Ok(0)
    }
    fn recv(&mut self, _buf: &mut [u8]) -> Result<usize, TransportError> {
        Err(TransportError::Failed)
    }
}

struct CannedTransport {
    response: &'static [u8],
    at: usize,
    request: Vec<u8>,
}
impl Transport for CannedTransport {
    fn is_secure(&self) -> bool {
        true
    }
    fn send(&mut self, data: &[u8]) -> Result<usize, TransportError> {
        self.request.extend_from_slice(data);
        Ok(data.len())
    }
    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, TransportError> {
        if self.at >= self.response.len() {
            return Ok(0);
        }
        let n = (self.response.len() - self.at).min(buf.len());
        buf[..n].copy_from_slice(&self.response[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

fn selftest() -> i32 {
    let mut ok = true;
    let mut check = |name: &str, cond: bool| {
        if !cond {
            ok = false;
            println!("assistant selftest: FAIL {name}");
        }
    };
    // Без opt-in — отказ, транспорт не трогаем.
    let mut off = Assistant::new();
    let mut t = InsecureTransport { send_calls: 0 };
    let r = off.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {});
    check("opt-in refusal", r == Err(Refusal::NotOptedIn) && t.send_calls == 0);
    // Включён без ключа — отказ.
    let mut session = Assistant::new();
    let _ = session.enable(true);
    let r = session.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {});
    check("no-key refusal", r == Err(Refusal::NoKey) && t.send_calls == 0);
    // Небезопасный транспорт — ключ не отправляется.
    let _ = session.set_key(b"selftest-not-a-real-key");
    let r = session.ask(&mut t, b"hi", 1000, &|| false, &|| 0, &|| {});
    check(
        "insecure refusal",
        r == Err(Refusal::InsecureTransport) && t.send_calls == 0,
    );
    // Отмена молчащего транспорта.
    let polls = core::cell::Cell::new(0u64);
    let mut silent = SilentTransport { sent: 0 };
    let r = session.ask(
        &mut silent,
        b"hi",
        60_000,
        &|| {
            polls.set(polls.get() + 1);
            polls.get() > 5
        },
        &|| 0,
        &|| {},
    );
    check("cancel", r == Err(Refusal::Cancelled));
    // Тайм-аут молчащего транспорта (фейковые часы в wait).
    let clock = core::cell::Cell::new(0u64);
    let mut silent = SilentTransport { sent: 0 };
    let r = session.ask(
        &mut silent,
        b"hi",
        100,
        &|| false,
        &|| clock.get(),
        &|| clock.set(clock.get() + 40),
    );
    check("timeout", r == Err(Refusal::Timeout));
    // Разбор canned-ответа и форма запроса (офлайн, не живая проверка).
    const BODY: &[u8] = b"{\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\"selftest answer\"}]}]}";
    let mut canned = CannedTransport {
        response: b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 74\r\n\r\n{\"output\":[{\"content\":[{\"type\":\"output_text\",\"text\":\"selftest answer\"}]}]}",
        at: 0,
        request: Vec::new(),
    };
    check("canned body len", BODY.len() == 74);
    let r = session.ask(&mut canned, b"hi", 1000, &|| false, &|| 0, &|| {});
    check(
        "canned answer",
        matches!(&r, Ok(assistant::Answer::Text(s)) if s == "selftest answer"),
    );
    check(
        "request shape",
        canned.request.starts_with(b"POST /v1/responses HTTP/1.1\r\n")
            && canned
                .request
                .windows(8)
                .any(|w| w == b"store\":f"),
    );
    // Отключение стирает ключ: повторный ask — отказ opt-in.
    session.disable();
    let r = session.ask(&mut canned, b"hi", 1000, &|| false, &|| 0, &|| {});
    check("disable revokes", r == Err(Refusal::NotOptedIn));
    if ok {
        println!("assistant selftest: opt-in, no-key, insecure, cancel, timeout, parse ok; offline only, live API not verified");
        0
    } else {
        2
    }
}

fn usage() -> i32 {
    println!("usage: assistant status|enable|disable|ask FILE|copy SRC DST|put COPY REL FILE|del COPY REL|diff SRC COPY|apply SRC COPY --confirm|revoke COPY|selftest");
    2
}

fn main(args: Args) -> i32 {
    let Some(cmd) = args.get(1) else {
        return cmd_status();
    };
    match (cmd, args.count()) {
        ("status", 2) => cmd_status(),
        ("enable", 2) => cmd_enable(),
        ("disable", 2) => cmd_disable(),
        ("selftest", 2) => selftest(),
        ("ask", 3) => cmd_ask(args.get(2).unwrap_or("")),
        ("copy", 4) => cmd_copy(args.get(2).unwrap_or(""), args.get(3).unwrap_or("")),
        ("put", 5) => cmd_put(
            args.get(2).unwrap_or(""),
            args.get(3).unwrap_or(""),
            args.get(4).unwrap_or(""),
        ),
        ("del", 4) => cmd_del(args.get(2).unwrap_or(""), args.get(3).unwrap_or("")),
        ("diff", 4) => cmd_diff(args.get(2).unwrap_or(""), args.get(3).unwrap_or("")),
        ("apply", 5) if args.get(4) == Some("--confirm") => {
            cmd_apply(args.get(2).unwrap_or(""), args.get(3).unwrap_or(""), true)
        }
        ("apply", 4) => cmd_apply(args.get(2).unwrap_or(""), args.get(3).unwrap_or(""), false),
        ("revoke", 3) => cmd_revoke(args.get(2).unwrap_or("")),
        _ => usage(),
    }
}
