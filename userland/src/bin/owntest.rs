//! WP10.6.3: хранение владельца/mode. Программа только создаёт и
//! пересоздаёт файлы от разных uid; сами записи проверяет shell
//! `permstat` в smoketest (фаза perm-storage, две загрузки одного
//! образа). Проверок доступа здесь нет — это WP10.6.4.
//!
//! `owntest setup`: uid 1000 создаёт `/own-a.txt` и каталог
//! `/own-dir`, root — `/own-b.txt`; заодно uid 1000 обязан получить
//! EPERM на прямой доступ к файлу базы `/.qah-perm` (open и unlink).
//! `owntest recreate`: root удаляет `/own-a.txt`, uid 1001 создаёт
//! его заново — запись обязана стать 1001, а не остаться 1000.

#![no_std]
#![no_main]

use abi::sys::open_flags::{O_CREAT, O_RDONLY, O_WRONLY};
use userland::{entry, eprintln, errno, println, Args};

entry!(main);

fn fail(what: &str) -> i32 {
    eprintln!("OWNTEST FAIL: {}", what);
    2
}

fn create_as(uid: u32, path: &str) -> bool {
    let pid = userland::fork();
    if pid == 0 {
        if uid != 0 && (userland::setgid(uid) != 0 || userland::setuid(uid) != 0) {
            userland::exit(2);
        }
        let fd = userland::open(path, O_WRONLY | O_CREAT);
        if fd < 0 {
            userland::exit(2);
        }
        let ok = userland::write(fd as u64, b"own\n") == 4;
        userland::close(fd as u64);
        // Дочерний процесс завершается кодом main через entry-обёртку
        // только в родителе; здесь честный exit по результату.
        userland::exit(if ok { 0 } else { 2 });
    }
    pid > 0 && userland::process::wait_status(pid).is_ok_and(|(_, s)| s.success())
}

fn setup() -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    // Не-root не трогает файл базы напрямую.
    let pid = userland::fork();
    if pid == 0 {
        if userland::setgid(1000) != 0 || userland::setuid(1000) != 0 {
            userland::exit(2);
        }
        let eperm = -errno::EPERM;
        let denied = userland::open("/.qah-perm", O_RDONLY) == eperm
            && userland::open("/.qah-perm", O_WRONLY) == eperm
            && userland::unlink("/.qah-perm") == eperm;
        if denied {
            println!("OWNTEST: perm db denied to non-root");
        }
        userland::exit(if denied { 0 } else { 2 });
    }
    if pid <= 0 || !userland::process::wait_status(pid).is_ok_and(|(_, s)| s.success()) {
        return fail("perm db reachable by non-root");
    }
    if !create_as(1000, "/own-a.txt") {
        return fail("uid 1000 create /own-a.txt failed");
    }
    let pid = userland::fork();
    if pid == 0 {
        if userland::setgid(1000) != 0 || userland::setuid(1000) != 0 {
            userland::exit(2);
        }
        userland::exit(if userland::mkdir("/own-dir") == 0 { 0 } else { 2 });
    }
    if pid <= 0 || !userland::process::wait_status(pid).is_ok_and(|(_, s)| s.success()) {
        return fail("uid 1000 mkdir /own-dir failed");
    }
    if !create_as(0, "/own-b.txt") {
        return fail("root create /own-b.txt failed");
    }
    println!("OWNTEST SETUP OK");
    0
}

fn recreate() -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    if userland::unlink("/own-a.txt") != 0 {
        return fail("root unlink /own-a.txt failed");
    }
    if !create_as(1001, "/own-a.txt") {
        return fail("uid 1001 recreate /own-a.txt failed");
    }
    println!("OWNTEST RECREATE OK");
    0
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        Some("setup") => setup(),
        Some("recreate") => recreate(),
        _ => fail("usage: owntest setup|recreate"),
    }
}
