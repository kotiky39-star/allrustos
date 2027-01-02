//! WP10.6.3 хранение владельца/mode + WP10.6.4 проверки прав в VFS.
//! Записи проверяет shell `permstat` в smoketest (фаза perm-storage,
//! две загрузки одного образа); проверки доступа — режим `checks`
//! здесь же, каждая строка вывода — отдельный шаг smoketest.
//!
//! `owntest setup`: uid 1000 создаёт `/tmp/own-a.txt` и каталог
//! `/tmp/own-dir` (корень 0755 root, не-root там не создаёт — для
//! этого системный sticky `/tmp` 01777), root — `/own-b.txt`;
//! uid 1000 обязан получить EPERM на прямой доступ к `/.qah-perm`.
//! `owntest checks`: приёмка 10.6.4 — sticky unlink, запись/чтение
//! чужого 0644, создание в корне и в /tmp, владелец и root удаляют,
//! 0600 закрыт чужому, группа пишет по gid (0664), чужой каталог,
//! владелец каталога удаляет чужой файл без sticky, файл образа.
//! Mode 0600/0664 до chmod (10.6.5) недостижим созданием, поэтому
//! root честно переписывает базу `/.qah-perm` тем же форматом
//! `abi::permdb`, сохраняя остальные записи, — как хост-подготовка.
//! `owntest recreate`: root удаляет `/tmp/own-a.txt`, uid 1001
//! создаёт его заново — запись обязана стать 1001, а не остаться 1000.

#![no_std]
#![no_main]

extern crate alloc;

use abi::permdb::{self, PermRecord};
use abi::sys::open_flags::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use alloc::string::String;
use alloc::vec::Vec;
use userland::{entry, eprintln, errno, println, Args};

entry!(main);

const EACCES: i64 = -errno::EACCES;

fn fail(what: &str) -> i32 {
    eprintln!("OWNTEST FAIL: {}", what);
    2
}

/// Выполняет `f` в потомке с заданными uid/gid (root — без сброса).
fn as_actor(uid: u32, gid: u32, f: impl FnOnce() -> bool) -> bool {
    let pid = userland::fork();
    if pid == 0 {
        if uid != 0 && (userland::setgid(gid) != 0 || userland::setuid(uid) != 0) {
            userland::exit(2);
        }
        userland::exit(if f() { 0 } else { 2 });
    }
    pid > 0 && userland::process::wait_status(pid).is_ok_and(|(_, s)| s.success())
}

fn create_as(uid: u32, path: &str) -> bool {
    as_actor(uid, uid, || {
        let fd = userland::open(path, O_WRONLY | O_CREAT);
        if fd < 0 {
            return false;
        }
        let ok = userland::write(fd as u64, b"own\n") == 4;
        userland::close(fd as u64);
        ok
    })
}

fn setup() -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    // Образ поставляет /tmp; на старом диске root создаёт его сам
    // (запись 01777 пишет ядро, WP10.6.4).
    let _ = userland::mkdir("/tmp");
    // Не-root не трогает файл базы напрямую.
    let denied = as_actor(1000, 1000, || {
        let eperm = -errno::EPERM;
        userland::open("/.qah-perm", O_RDONLY) == eperm
            && userland::open("/.qah-perm", O_WRONLY) == eperm
            && userland::unlink("/.qah-perm") == eperm
    });
    if !denied {
        return fail("perm db reachable by non-root");
    }
    println!("OWNTEST: perm db denied to non-root");
    if !create_as(1000, "/tmp/own-a.txt") {
        return fail("uid 1000 create /tmp/own-a.txt failed");
    }
    if !as_actor(1000, 1000, || userland::mkdir("/tmp/own-dir") == 0) {
        return fail("uid 1000 mkdir /tmp/own-dir failed");
    }
    if !create_as(0, "/own-b.txt") {
        return fail("root create /own-b.txt failed");
    }
    println!("OWNTEST SETUP OK");
    0
}

/// Root переписывает mode двух записей базы, сохраняя остальные:
/// до chmod (10.6.5) иначе 0600/0664 не получить.
fn set_modes(secret: &str, group: &str) -> bool {
    let fd = userland::open("/.qah-perm", O_RDONLY);
    if fd < 0 {
        return false;
    }
    let mut data = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = userland::read(fd as u64, &mut buf);
        if n < 0 {
            userland::close(fd as u64);
            return false;
        }
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
    }
    userland::close(fd as u64);
    let Ok((records, _)) = permdb::validate(&data) else {
        return false;
    };
    let mut entries: Vec<(String, PermRecord)> = Vec::new();
    for raw in records {
        let mut path_buf = [0u8; permdb::MAX_PATH];
        let Some(len) = permdb::unescape_path(raw.path_escaped, &mut path_buf) else {
            return false;
        };
        let Ok(path) = core::str::from_utf8(&path_buf[..len]) else {
            return false;
        };
        let mut record = raw.record;
        if permdb::path_eq_fold(path, secret) {
            record.mode = 0o600;
        }
        if permdb::path_eq_fold(path, group) {
            record.mode = 0o664;
        }
        entries.push((String::from(path), record));
    }
    let mut out = Vec::from(permdb::header());
    let mut line = [0u8; permdb::MAX_PATH * 2 + 64];
    for (path, record) in &entries {
        let Some(n) = permdb::encode_record(&mut line, path, *record) else {
            return false;
        };
        out.extend_from_slice(&line[..n]);
    }
    let mut footer = [0u8; 64];
    let Some(n) = permdb::encode_footer(&mut footer, &out.clone(), entries.len()) else {
        return false;
    };
    out.extend_from_slice(&footer[..n]);
    // Открытие базы на запись сбрасывает кэш ядра (WP10.6.3).
    let fd = userland::open("/.qah-perm", O_WRONLY | O_TRUNC);
    if fd < 0 {
        return false;
    }
    let ok = userland::write(fd as u64, &out) == out.len() as i64;
    userland::close(fd as u64);
    ok
}

fn checks() -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    // Приёмка карточки: не-root не удаляет чужой файл (sticky /tmp),
    // файл после отказа на месте.
    if !as_actor(1001, 1001, || userland::unlink("/tmp/own-a.txt") == EACCES) {
        return fail("foreign unlink in sticky tmp allowed");
    }
    println!("OWNTEST: sticky unlink denied");
    // Чужой 0644: запись запрещена, чтение разрешено.
    if !as_actor(1001, 1001, || {
        if userland::open("/tmp/own-a.txt", O_WRONLY) != EACCES {
            return false;
        }
        let fd = userland::open("/tmp/own-a.txt", O_RDONLY);
        if fd < 0 {
            return false;
        }
        let mut buf = [0u8; 8];
        let n = userland::read(fd as u64, &mut buf);
        userland::close(fd as u64);
        n == 4 && &buf[..4] == b"own\n"
    }) {
        return fail("foreign 0644 write/read wrong");
    }
    println!("OWNTEST: foreign write denied read allowed");
    // Создание: в корне (0755 root) не-root нельзя, в /tmp можно.
    if !as_actor(1001, 1001, || {
        userland::open("/own-evil.txt", O_WRONLY | O_CREAT) == EACCES
            && userland::mkdir("/own-evil-dir") == EACCES
    }) {
        return fail("non-root create in root dir allowed");
    }
    if !create_as(1001, "/tmp/own-c.txt") {
        return fail("uid 1001 create in tmp failed");
    }
    println!("OWNTEST: create root denied tmp allowed");
    // Владелец удаляет свой файл в sticky; root — чужой.
    if !create_as(1000, "/tmp/own-del.txt")
        || !as_actor(1001, 1001, || userland::unlink("/tmp/own-del.txt") == EACCES)
        || !as_actor(1000, 1000, || userland::unlink("/tmp/own-del.txt") == 0)
    {
        return fail("owner delete in sticky wrong");
    }
    println!("OWNTEST: owner deletes own in sticky");
    if userland::unlink("/tmp/own-c.txt") != 0 {
        return fail("root delete foreign in sticky failed");
    }
    println!("OWNTEST: root deletes foreign");
    // 0600 и 0664 через честную перезапись базы root-ом.
    if !create_as(1000, "/tmp/own-secret.txt") || !create_as(1000, "/tmp/own-group.txt") {
        return fail("create secret/group failed");
    }
    if !set_modes("/tmp/own-secret.txt", "/tmp/own-group.txt") {
        return fail("root db mode rewrite failed");
    }
    if !as_actor(1001, 1001, || {
        userland::open("/tmp/own-secret.txt", O_RDONLY) == EACCES
            && userland::open("/tmp/own-secret.txt", O_WRONLY) == EACCES
    }) || !as_actor(1000, 1000, || {
        let fd = userland::open("/tmp/own-secret.txt", O_RDONLY);
        if fd >= 0 {
            userland::close(fd as u64);
        }
        fd >= 0
    }) {
        return fail("0600 not closed to foreign");
    }
    println!("OWNTEST: 0600 closed to foreign");
    // Группа пишет по gid при 0664; прочие — нет.
    if !as_actor(1001, 1000, || {
        let fd = userland::open("/tmp/own-group.txt", O_WRONLY);
        if fd >= 0 {
            userland::close(fd as u64);
        }
        fd >= 0
    }) || !as_actor(1002, 1002, || {
        userland::open("/tmp/own-group.txt", O_WRONLY) == EACCES
    }) {
        return fail("group write by gid wrong");
    }
    println!("OWNTEST: group write by gid");
    // Чужой каталог 0755: создавать внутри нельзя, список читать можно.
    if !as_actor(1001, 1001, || {
        userland::open("/tmp/own-dir/x.txt", O_WRONLY | O_CREAT) == EACCES
            && userland::mkdir("/tmp/own-dir/sub") == EACCES
    }) {
        return fail("create in foreign dir allowed");
    }
    println!("OWNTEST: foreign dir create denied");
    // Без sticky владелец каталога удаляет чужой файл внутри;
    // посторонний не удаляет (нет записи на каталоге).
    if !create_as(0, "/tmp/own-dir/root-file.txt")
        || !as_actor(1001, 1001, || {
            userland::unlink("/tmp/own-dir/root-file.txt") == EACCES
        })
        || !as_actor(1000, 1000, || {
            userland::unlink("/tmp/own-dir/root-file.txt") == 0
        })
    {
        return fail("dir owner delete foreign wrong");
    }
    println!("OWNTEST: dir owner deletes foreign");
    // Файл образа без записи: политика root 0644 — читать можно,
    // писать и удалять не-root нельзя.
    if !as_actor(1001, 1001, || {
        let fd = userland::open("/hello.txt", O_RDONLY);
        if fd >= 0 {
            userland::close(fd as u64);
        }
        fd >= 0
            && userland::open("/hello.txt", O_WRONLY) == EACCES
            && userland::unlink("/hello.txt") == EACCES
    }) {
        return fail("image file not protected");
    }
    println!("OWNTEST: image file protected");
    println!("OWNTEST CHECKS OK");
    0
}

fn recreate() -> i32 {
    if userland::getuid() != 0 {
        return fail("initial uid is not root");
    }
    if userland::unlink("/tmp/own-a.txt") != 0 {
        return fail("root unlink /tmp/own-a.txt failed");
    }
    if !create_as(1001, "/tmp/own-a.txt") {
        return fail("uid 1001 recreate /tmp/own-a.txt failed");
    }
    println!("OWNTEST RECREATE OK");
    0
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        Some("setup") => setup(),
        Some("checks") => checks(),
        Some("recreate") => recreate(),
        _ => fail("usage: owntest setup|checks|recreate"),
    }
}
