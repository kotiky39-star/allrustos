//! WP10.6.2: права между процессами — kill/sigsend только свой uid или
//! root, системные настройки пишет только root, буфер обмена по владельцу.
//! Прав на файлы подэтап не даёт (это WP10.6.4).
//!
//! Сценарий: родитель root заводит спящих uid 0 и uid 1001, затем актёра
//! uid 1000. Актёр не убивает ни root, ни чужого 1001 (`-EPERM` на kill,
//! sigsend и sig=0), не пишет settings, не видит clipboard root, но
//! убивает собственных потомков (SIGTERM и kill). Родитель root в конце
//! убивает обоих спящих — root может всё.

#![no_std]
#![no_main]

extern crate alloc;

use abi::sys::signals::{SIGTERM, SIGUSR1};
use userland::{entry, eprintln, errno, println, Args};

entry!(main);

const ACTOR_UID: u32 = 1000;
const STRANGER_UID: u32 = 1001;

fn fail(what: &str) -> i32 {
    eprintln!("PERMTEST FAIL: {}", what);
    2
}

/// Спящий потомок: при `uid != 0` сначала сбрасывает креды, затем пишет
/// байт готовности в канал и спит, пока его не убьют.
fn sleeper(uid: u32, ready_fd: u64) -> i32 {
    if uid != 0 && (userland::setgid(uid) != 0 || userland::setuid(uid) != 0) {
        return fail("sleeper setgid/setuid refused");
    }
    if userland::write(ready_fd, b"R") != 1 {
        return fail("sleeper ready write failed");
    }
    for _ in 0..120 {
        userland::sleep_ms(1000);
    }
    // Дожил сам — родитель обязан был убить раньше.
    fail("sleeper was not killed")
}

fn main(_args: Args) -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    // Clipboard и настройки root до актёра: актёр их не увидит/не сменит.
    if userland::clipboard_set(b"root-clip") != 0 {
        return fail("root clipboard_set refused");
    }
    let sensitivity = userland::settings_get(0);
    if sensitivity < 0 {
        return fail("root settings_get refused");
    }

    let Ok((ready_r, ready_w)) = userland::pipe() else {
        return fail("pipe failed");
    };
    let root_pid = userland::fork();
    if root_pid == 0 {
        return sleeper(0, ready_w);
    }
    let stranger_pid = userland::fork();
    if stranger_pid == 0 {
        return sleeper(STRANGER_UID, ready_w);
    }
    if root_pid <= 0 || stranger_pid <= 0 {
        return fail("sleeper fork failed");
    }
    // Ждём готовности обоих: у чужого uid уже 1001, а не промежуточный root.
    let mut ready = [0u8; 2];
    let mut got = 0usize;
    while got < ready.len() {
        let n = userland::read(ready_r, &mut ready[got..]);
        if n <= 0 {
            return fail("sleeper ready read failed");
        }
        got += n as usize;
    }
    userland::close(ready_r);
    userland::close(ready_w);

    let actor_pid = userland::fork();
    if actor_pid == 0 {
        return actor(root_pid, stranger_pid, sensitivity);
    }
    if actor_pid <= 0
        || !userland::process::wait_status(actor_pid).is_ok_and(|(_, s)| s.success())
    {
        return fail("actor checks failed");
    }

    // Clipboard root актёр не затрёр: слоты по владельцу.
    let mut buf = [0u8; 32];
    let n = userland::clipboard_get(&mut buf);
    if n != 9 || &buf[..9] != b"root-clip" {
        return fail("root clipboard changed by actor");
    }
    // Root пишет настройки и убивает любого.
    if userland::settings_set(0, sensitivity as u64) != 0 {
        return fail("root settings_set refused");
    }
    if userland::kill(root_pid) != 0 || userland::kill(stranger_pid) != 0 {
        return fail("root kill refused");
    }
    if userland::process::wait_status(root_pid).is_err()
        || userland::process::wait_status(stranger_pid).is_err()
    {
        return fail("sleeper wait failed");
    }
    println!("PERMTEST: ALL OK");
    0
}

/// Актёр uid 1000: чужие процессы, настройки и clipboard закрыты,
/// собственные потомки убиваются.
fn actor(root_pid: i64, stranger_pid: i64, sensitivity: i64) -> i32 {
    if userland::setgid(ACTOR_UID) != 0 || userland::setuid(ACTOR_UID) != 0 {
        return fail("actor setgid/setuid refused");
    }
    let eperm = -errno::EPERM;
    // 15.5 строка 11: файл дампа с сырой RAM закрыт не-root напрямую,
    // а не только через root-only dumpcat: open и unlink — EPERM.
    if userland::open("/crash.dmp", 0) != eperm || userland::unlink("/crash.dmp") != eperm {
        return fail("actor reached the crash dump file");
    }
    println!("PERMTEST: crash dump file denied to non-root");
    // 15.5 строка 18: отрицательные права актёра — вернуть root или
    // чужой uid нельзя, /proc на запись закрыт даже не-владельцу файла.
    if userland::setuid(0) != eperm
        || userland::setgid(0) != eperm
        || userland::setuid(STRANGER_UID) != eperm
        || userland::getuid() != i64::from(ACTOR_UID)
    {
        return fail("actor regained privileges");
    }
    if userland::open("/proc/meminfo", abi::sys::open_flags::O_WRONLY) != eperm
        || userland::open("/proc/meminfo", abi::sys::open_flags::O_RDWR) != eperm
    {
        return fail("actor opened /proc for writing");
    }
    println!("PERMTEST: negative rights (setuid/proc) denied");
    // Ни root, ни чужой 1001: kill, сигнал и проверка sig=0 — EPERM.
    for pid in [root_pid, stranger_pid] {
        if userland::kill(pid) != eperm {
            return fail("actor killed a foreign process");
        }
        if userland::kill_sig(pid, SIGTERM) != eperm
            || userland::kill_sig(pid, SIGUSR1) != eperm
            || userland::kill_sig(pid, 0) != eperm
        {
            return fail("actor signalled a foreign process");
        }
    }
    // Системные настройки: читать можно, писать — только root.
    if userland::settings_get(0) != sensitivity {
        return fail("actor settings_get mismatch");
    }
    if userland::settings_set(0, sensitivity as u64) != eperm {
        return fail("actor wrote system settings");
    }
    // Clipboard root не виден; свой слот пишется и читается.
    let mut buf = [0u8; 32];
    if userland::clipboard_get(&mut buf) != 0 {
        return fail("actor read root clipboard");
    }
    if userland::clipboard_set(b"user-clip") != 0 {
        return fail("actor clipboard_set refused");
    }
    let n = userland::clipboard_get(&mut buf);
    if n != 9 || &buf[..9] != b"user-clip" {
        return fail("actor clipboard roundtrip failed");
    }
    // Собственные потомки (uid 1000 наследуют): SIGTERM и kill проходят.
    for use_kill in [false, true] {
        let child = userland::fork();
        if child == 0 {
            for _ in 0..120 {
                userland::sleep_ms(1000);
            }
            return fail("own child was not killed");
        }
        if child <= 0 {
            return fail("own child fork failed");
        }
        if userland::kill_sig(child, 0) != 0 {
            return fail("actor sig=0 on own child refused");
        }
        let sent = if use_kill {
            userland::kill(child)
        } else {
            userland::kill_sig(child, SIGTERM)
        };
        if sent != 0 {
            return fail("actor could not kill own child");
        }
        if userland::process::wait_status(child).is_err() {
            return fail("own child wait failed");
        }
    }
    0
}
