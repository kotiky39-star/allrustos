//! WP10.6.1: идентичность процесса — getuid/getgid/setuid/setgid,
//! наследование при spawn/fork, сохранение при exec, отказ не-root.
//! Прав на файлы подэтап не даёт (это WP10.6.4), здесь только креды.

#![no_std]
#![no_main]

extern crate alloc;

use userland::{entry, eprintln, println, Args};

entry!(main);

const TEST_UID: u32 = 1000;
const TEST_GID: u32 = 1000;

fn creds() -> (i64, i64) {
    (userland::getuid(), userland::getgid())
}

fn fail(what: &str) -> i32 {
    eprintln!("UIDTEST FAIL: {}", what);
    2
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        // Потомок spawn/exec: креды должны совпасть с ожидаемыми.
        Some("--expect-root") => {
            if creds() == (0, 0) { 0 } else { fail("spawn child is not root") }
        }
        Some("--expect-user") => {
            if creds() == (i64::from(TEST_UID), i64::from(TEST_GID)) {
                0
            } else {
                fail("child did not inherit uid/gid 1000")
            }
        }
        Some(_) => fail("usage: uidtest"),
        None => run(),
    }
}

fn run() -> i32 {
    // Shell запускает программы от root: старт 0/0.
    if creds() != (0, 0) {
        return fail("initial creds are not 0/0");
    }
    // spawn наследует креды создателя (root).
    if !userland::process::spawn_wait("/bin/uidtest.elf", "--expect-root")
        .is_ok_and(|(_, status)| status.success())
    {
        return fail("spawn did not inherit root");
    }
    // fork наследует креды родителя (root).
    let pid = userland::fork();
    if pid == 0 {
        return if creds() == (0, 0) { 0 } else { fail("fork child is not root") };
    }
    if pid <= 0
        || !userland::process::wait_status(pid).is_ok_and(|(_, status)| status.success())
    {
        return fail("fork child failed");
    }
    // Сброс привилегий в отдельном потомке: родитель обязан остаться root.
    let pid = userland::fork();
    if pid == 0 {
        return drop_and_check();
    }
    if pid <= 0
        || !userland::process::wait_status(pid).is_ok_and(|(_, status)| status.success())
    {
        return fail("dropped child failed");
    }
    if creds() != (0, 0) {
        return fail("parent lost root after child setuid");
    }
    println!("UIDTEST: ALL OK");
    0
}

/// Потомок после setgid+setuid: креды 1000/1000, обратный путь закрыт,
/// fork/spawn/exec наследуют 1000.
fn drop_and_check() -> i32 {
    // Порядок важен: после setuid setgid уже запрещён.
    if userland::setgid(TEST_GID) != 0 || userland::setuid(TEST_UID) != 0 {
        return fail("root setgid/setuid refused");
    }
    if creds() != (i64::from(TEST_UID), i64::from(TEST_GID)) {
        return fail("creds after drop are not 1000/1000");
    }
    // Не-root не возвращается: setuid(0) и setgid(0) — EPERM.
    if userland::setuid(0) != -userland::errno::EPERM
        || userland::setgid(0) != -userland::errno::EPERM
    {
        return fail("non-root regained privileges");
    }
    // fork наследует 1000.
    let pid = userland::fork();
    if pid == 0 {
        return if creds() == (i64::from(TEST_UID), i64::from(TEST_GID)) {
            0
        } else {
            fail("fork child did not inherit 1000")
        };
    }
    if pid <= 0
        || !userland::process::wait_status(pid).is_ok_and(|(_, status)| status.success())
    {
        return fail("fork child of user failed");
    }
    // spawn из не-root наследует 1000, а не root.
    if !userland::process::spawn_wait("/bin/uidtest.elf", "--expect-user")
        .is_ok_and(|(_, status)| status.success())
    {
        return fail("spawn from user did not inherit 1000");
    }
    // exec сохраняет креды: заменяем образ собой в режиме проверки.
    let _ = userland::exec("/bin/uidtest.elf", "--expect-user");
    fail("exec returned")
}
