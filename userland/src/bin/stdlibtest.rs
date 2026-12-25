//! stdlibtest — WP11.4: гостевой смоук стандартной библиотеки userland.
//! Проверяет обёртки env/process/time/fs/net/args и библиотечные directory/io
//! строками PASS; обязателен в tools/smoketest.py (WP114_ENV задаёт shell).
#![no_std]
#![no_main]

extern crate alloc;

use userland::{Args, entry, println};

entry!(main);

fn pass(what: &str, cond: bool) -> bool {
    if cond {
        println!("STDLIBTEST: {} PASS", what);
    } else {
        println!("STDLIBTEST: {} FAIL", what);
    }
    cond
}

fn main(args: Args) -> i32 {
    if args.get(1) == Some("--child-exit-3") {
        return 3;
    }
    if args.get(1) == Some("--child-args") {
        // WP11.4.2: Args::has_flag/value_after в реальном argv потомка.
        return if args.has_flag("--wp1142-flag")
            && args.value_after("--wp1142-flag") == Some("value42")
            && !args.has_flag("--wp1142-missing")
            && args.value_after("--wp1142-missing").is_none()
        {
            0
        } else {
            5
        };
    }
    let mut ok = true;

    // env: заданная переменная, отсутствующая, пустая строка не путается с None.
    ok &= pass(
        "env var",
        userland::env::var("WP114_ENV").is_ok_and(|v| v.as_deref() == Some("stdlib ok")),
    );
    ok &= pass(
        "env missing is None",
        userland::env::var("WP114_MISSING").is_ok_and(|v| v.is_none()),
    );

    // process: обычный код выхода потомка.
    let child = userland::fork();
    if child == 0 {
        userland::exit(7);
    }
    ok &= pass(
        "wait_status exit code",
        child > 0
            && userland::process::wait_status(child)
                .is_ok_and(|(pid, st)| pid == child && st.code() == Some(7) && !st.success()),
    );

    // process: смерть от сигнала кодируется 128+sig и разбирается обратно.
    let (ready_r, ready_w) = match userland::pipe() {
        Ok(pair) => pair,
        Err(_) => {
            println!("STDLIBTEST: FAIL (pipe)");
            return 1;
        }
    };
    let child = userland::fork();
    if child == 0 {
        userland::close(ready_r);
        let _ = userland::io::write_all_fd(ready_w, b"R");
        userland::sleep_ms(5000);
        userland::exit(0);
    }
    userland::close(ready_w);
    let mut byte = [0u8; 1];
    let ready = userland::io::read_fd(ready_r, &mut byte) == Ok(1);
    userland::close(ready_r);
    let sigterm = abi::sys::signals::SIGTERM;
    ok &= pass(
        "wait_status signal",
        ready
            && child > 0
            && userland::kill_sig(child, sigterm) == 0
            && userland::process::wait_status(child).is_ok_and(|(_, st)| {
                st.signal() == Some(sigterm)
                    && st.code().is_none()
                    && st.raw() == 128 + sigterm as i32
                    && userland::process::signal_name(sigterm) == Some("SIGTERM")
            }),
    );

    // process: spawn + wait одним вызовом (сам себя с кодом 3).
    ok &= pass(
        "spawn_wait",
        userland::process::spawn_wait("/bin/stdlibtest.elf", "--child-exit-3")
            .is_ok_and(|(pid, st)| pid > 0 && st.code() == Some(3)),
    );

    // process: неблокирующее пожинание — живой потомок не пожинается,
    // завершившийся пожинается с кодом, пустой список — не ошибка.
    let child = userland::fork();
    if child == 0 {
        userland::sleep_ms(300);
        userland::exit(9);
    }
    let mut reaped = None;
    let alive_not_reaped = child > 0
        && userland::process::try_reap_any().is_ok_and(|r| r.is_none());
    for _ in 0..100 {
        match userland::process::try_reap_any() {
            Ok(Some(done)) => {
                reaped = Some(done);
                break;
            }
            Ok(None) => userland::sleep_ms(20),
            Err(_) => break,
        }
    }
    ok &= pass(
        "try_reap_any nohang",
        alive_not_reaped
            && reaped.is_some_and(|(pid, st)| pid == child && st.code() == Some(9))
            && userland::process::try_reap_any().is_ok_and(|r| r.is_none()),
    );

    // time: дедлайн не истёк сразу, истёк после сна; Instant меряет сон.
    let start = userland::time::Instant::now();
    let deadline = userland::time::Deadline::after_ms(60);
    let not_yet = !deadline.expired() && deadline.remaining_ms() > 0;
    userland::sleep_ms(90);
    ok &= pass(
        "time deadline/instant",
        not_yet && deadline.expired() && start.elapsed_ms() >= 60,
    );

    // directory: полный снимок /bin содержит известные программы.
    ok &= pass(
        "directory read_dir",
        userland::directory::read_dir("/bin").is_ok_and(|entries| {
            entries.iter().any(|e| e.name == "hello.elf" && !e.is_dir)
                && entries.iter().any(|e| e.name == "stdlibtest.elf" && !e.is_dir)
        }),
    );

    // io: канал туда-обратно через write_all_fd/read_fd.
    ok &= pass("io pipe roundtrip", pipe_roundtrip());

    // WP11.4.2 fs: запись, ограниченное чтение, удаление, ENOENT как код.
    ok &= pass("fs write/read/remove", fs_roundtrip());

    // WP11.4.2 net: строгий разбор адреса/порта, упаковка ABI, UDP bind.
    ok &= pass("net addr parse/pack", net_addr());
    ok &= pass(
        "net udp bind ephemeral",
        userland::net::UdpSocket::new().is_ok_and(|socket| {
            socket.bind(0).is_ok_and(|port| port != 0)
        }),
    );

    // WP11.4.2 args: флаги и значение после флага у потомка.
    ok &= pass(
        "args flag/value_after",
        userland::process::spawn_wait(
            "/bin/stdlibtest.elf",
            "--child-args --wp1142-flag value42",
        )
        .is_ok_and(|(_, st)| st.code() == Some(0)),
    );

    if ok {
        println!("STDLIBTEST: ALL OK");
        0
    } else {
        println!("STDLIBTEST: FAIL");
        1
    }
}

fn pipe_roundtrip() -> bool {
    let Ok((r, w)) = userland::pipe() else { return false };
    let wrote = userland::io::write_all_fd(w, b"stdlib").is_ok();
    userland::close(w);
    let mut buf = [0u8; 16];
    let read = userland::io::read_fd(r, &mut buf);
    userland::close(r);
    wrote && read == Ok(6) && &buf[..6] == b"stdlib"
}

fn fs_roundtrip() -> bool {
    const PATH: &str = "/stdlibtest.txt";
    if userland::fs::write(PATH, b"stdlib fs").is_err() {
        return false;
    }
    let mut buf = [0u8; 32];
    let read = userland::fs::read_bounded(PATH, &mut buf);
    let mut small = [0u8; 4];
    let too_big = userland::fs::read_bounded(PATH, &mut small);
    let removed = userland::fs::remove_file(PATH).is_ok();
    let missing = userland::fs::read_bounded(PATH, &mut buf);
    read == Ok(9)
        && &buf[..9] == b"stdlib fs"
        && too_big == Err(userland::io::Error::Os(userland::errno::EFBIG))
        && removed
        && missing.is_err_and(|e| e.raw_code() == Some(userland::errno::ENOENT))
}

fn net_addr() -> bool {
    use userland::net::SocketAddrV4;
    let addr = SocketAddrV4::new([10, 0, 2, 100], 53);
    SocketAddrV4::parse_ip("10.0.2.100") == Some([10, 0, 2, 100])
        && SocketAddrV4::parse_ip("10.0.2.256").is_none()
        && SocketAddrV4::parse_ip("10.0.2").is_none()
        && SocketAddrV4::parse_ip("10.0.2.1.5").is_none()
        && SocketAddrV4::parse_port("53") == Some(53)
        && SocketAddrV4::parse_port("0").is_none()
        && SocketAddrV4::parse_port("65536").is_none()
        && SocketAddrV4::unpack(addr.pack()) == addr
        && alloc::format!("{}", addr) == "10.0.2.100:53"
}
