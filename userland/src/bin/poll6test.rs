//! poll6test — 15.5 row15: poll всех FD, локальная передача IPv4/IPv6.
//!
//! 1. Один poll на двух UDP-сокетах и канале: потомок будит сначала второй
//!    сокет, потом канал — ожидающий просыпается независимо и вовремя.
//! 2. POLLHUP канала без писателей; POLLOUT полного/неполного канала.
//! 3. UDP loopback IPv4 (127.0.0.1) и IPv6 (::1) с проверкой источника.
//! 4. TCP loopback IPv4 и IPv6: poll слушателя, данные в обе стороны,
//!    POLLHUP после закрытия клиента.
//! Режим `stdin`: poll(0) ждёт строку с клавиатуры (смоук печатает её).
#![no_std]
#![no_main]

use abi::sys::poll::{POLLHUP, POLLIN, POLLOUT, PollFd};
use userland::{check, entry, io, println};

entry!(main);

const LOOP6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn pfd(fd: i64, events: i16) -> PollFd {
    PollFd { fd: fd as i32, events, revents: 0 }
}

fn pack(ip: [u8; 4], port: u16) -> u64 {
    u64::from(u32::from_le_bytes(ip)) | (u64::from(port) << 32)
}

fn wait_child(pid: i64) {
    for _ in 0..200 {
        match userland::waitpid(pid, 0) {
            Ok(Some(_)) => return,
            _ => userland::sleep_ms(10),
        }
    }
}

fn stdin_mode() -> i32 {
    println!("poll6test: waiting stdin");
    let mut fds = [pfd(0, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 10_000);
    let mut ok = check("poll(stdin) wakes on keyboard line", ready == 1 && fds[0].revents & POLLIN != 0);
    let mut buf = [0u8; 64];
    match io::read_fd(0, &mut buf) {
        Ok(n) => {
            let line = core::str::from_utf8(&buf[..n]).unwrap_or("");
            println!("poll6test: stdin line {:?}", line.trim());
            ok &= check("stdin line content", line.contains("hello-poll"));
        }
        Err(_) => ok = false,
    }
    println!("POLL6TEST STDIN: {}", if ok { "ALL OK" } else { "FAIL" });
    if ok { 0 } else { 1 }
}

fn main(args: userland::Args) -> i32 {
    if args.get(1) == Some("stdin") {
        return stdin_mode();
    }
    let mut ok = true;

    // ─── 1. poll: два сокета и канал будят независимо ───────────────────
    let s1 = userland::socket_udp();
    let s2 = userland::socket_udp();
    let p1 = userland::bind(s1 as u64, 0);
    let p2 = userland::bind(s2 as u64, 0);
    let Ok((pipe_r, pipe_w)) = userland::pipe() else {
        println!("POLL6TEST: FAIL (pipe)");
        return 1;
    };
    ok &= check("two udp sockets bound", s1 >= 0 && s2 >= 0 && p1 > 0 && p2 > 0 && p1 != p2);

    // Потомок через 150 мс шлёт датаграмму на ВТОРОЙ сокет.
    let child = userland::fork();
    if child == 0 {
        userland::sleep_ms(150);
        let tx = userland::socket_udp();
        userland::sendto(tx as u64, b"second", pack([127, 0, 0, 1], p2 as u16));
        userland::exit(0);
    }
    let t0 = userland::uptime_ms();
    let mut fds = [pfd(s1, POLLIN), pfd(s2, POLLIN), pfd(pipe_r as i64, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 5000);
    let elapsed = userland::uptime_ms() - t0;
    ok &= check(
        "poll wakes on second socket only",
        ready == 1 && fds[0].revents == 0 && fds[1].revents & POLLIN != 0 && fds[2].revents == 0,
    );
    ok &= check("poll wake is prompt, not timeout", elapsed < 3000);
    println!("poll6test: second-socket wake in {} ms", elapsed);
    let mut buf = [0u8; 64];
    let mut src = 0u64;
    let n = userland::recvfrom(s2 as u64, &mut buf, &mut src);
    ok &= check("second socket datagram", n == 6 && &buf[..6] == b"second");
    wait_child(child);

    // Потомок пишет в канал: тот же набор FD, будит канал.
    let child = userland::fork();
    if child == 0 {
        userland::sleep_ms(150);
        let _ = io::write_all_fd(pipe_w, b"pipe-wake");
        userland::exit(0);
    }
    let t0 = userland::uptime_ms();
    let mut fds = [pfd(s1, POLLIN), pfd(s2, POLLIN), pfd(pipe_r as i64, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 5000);
    let elapsed = userland::uptime_ms() - t0;
    ok &= check(
        "poll wakes on pipe only",
        ready == 1 && fds[2].revents & POLLIN != 0 && fds[0].revents == 0 && fds[1].revents == 0,
    );
    ok &= check("pipe wake is prompt", elapsed < 3000);
    let n = io::read_fd(pipe_r, &mut buf).unwrap_or(0);
    ok &= check("pipe data", n == 9 && &buf[..9] == b"pipe-wake");
    wait_child(child);

    // ─── 2. POLLHUP и POLLOUT канала ────────────────────────────────────
    userland::close(pipe_w);
    let mut fds = [pfd(pipe_r as i64, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 1000);
    ok &= check("poll pipe POLLHUP without writers", ready == 1 && fds[0].revents & POLLHUP != 0);
    userland::close(pipe_r);

    let Ok((r2, w2)) = userland::pipe() else {
        println!("POLL6TEST: FAIL (pipe2)");
        return 1;
    };
    let chunk = [7u8; 4096];
    let _ = io::write_all_fd(w2, &chunk);
    let mut fds = [pfd(w2 as i64, POLLOUT)];
    let ready = userland::poll_multi(&mut fds, 50);
    ok &= check("poll full pipe not writable", ready == 0 && fds[0].revents == 0);
    let mut drain = [0u8; 1024];
    let _ = io::read_fd(r2, &mut drain);
    let mut fds = [pfd(w2 as i64, POLLOUT)];
    let ready = userland::poll_multi(&mut fds, 1000);
    ok &= check("poll drained pipe writable", ready == 1 && fds[0].revents & POLLOUT != 0);
    userland::close(r2);
    let mut fds = [pfd(w2 as i64, POLLOUT)];
    let ready = userland::poll_multi(&mut fds, 1000);
    ok &= check("poll pipe write end POLLERR without readers", ready == 1 && fds[0].revents & abi::sys::poll::POLLERR != 0);
    userland::close(w2);
    userland::close(s1 as u64);
    userland::close(s2 as u64);

    // ─── 3. UDP loopback IPv4 и IPv6 ────────────────────────────────────
    let u4 = userland::socket_udp();
    let up4 = userland::bind(u4 as u64, 0);
    userland::sendto(u4 as u64, b"v4-loop", pack([127, 0, 0, 1], up4 as u16));
    let mut fds = [pfd(u4, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 2000);
    let mut src = 0u64;
    let n = userland::recvfrom(u4 as u64, &mut buf, &mut src);
    ok &= check(
        "udp ipv4 loopback",
        ready == 1 && n == 7 && &buf[..7] == b"v4-loop" && (src as u32).to_le_bytes() == [127, 0, 0, 1],
    );
    userland::close(u4 as u64);

    let u6 = userland::socket_udp6();
    let up6 = userland::bind(u6 as u64, 0);
    let sent = userland::sendto6(u6 as u64, b"v6-loop", LOOP6, up6 as u16);
    let mut fds = [pfd(u6, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 2000);
    let mut src6 = abi::sys::socket::SockAddr6::default();
    let n = userland::recvfrom6(u6 as u64, &mut buf, &mut src6);
    ok &= check(
        "udp ipv6 loopback",
        u6 >= 0 && sent == 7 && ready == 1 && n == 7 && &buf[..7] == b"v6-loop" && src6.addr == LOOP6,
    );
    userland::close(u6 as u64);

    // ─── 4. TCP loopback IPv4 и IPv6 ────────────────────────────────────
    ok &= tcp_loopback(false);
    ok &= tcp_loopback(true);

    println!("POLL6TEST: {}", if ok { "ALL OK" } else { "FAIL" });
    if ok { 0 } else { 1 }
}

fn tcp_loopback(v6: bool) -> bool {
    let name = if v6 { "tcp ipv6 loopback" } else { "tcp ipv4 loopback" };
    let listener = if v6 { userland::socket_tcp6() } else { userland::socket_tcp() };
    let port = userland::bind(listener as u64, 0);
    let listened = userland::listen(listener as u64, 4);
    let mut ok = check(name, listener >= 0 && port > 0 && listened >= 0);

    let mut fds = [pfd(listener, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 50);
    ok &= check("poll listener idle not readable", ready == 0);

    let client = if v6 { userland::socket_tcp6() } else { userland::socket_tcp() };
    let connected = if v6 {
        userland::connect6(client as u64, LOOP6, port as u16)
    } else {
        userland::connect(client as u64, pack([127, 0, 0, 1], port as u16))
    };
    ok &= check("tcp connect loopback", connected == 0);

    let mut fds = [pfd(listener, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 2000);
    ok &= check("poll listener readable on connect", ready == 1 && fds[0].revents & POLLIN != 0);
    let mut src6 = abi::sys::socket::SockAddr6::default();
    let mut src4 = 0u64;
    let accepted = if v6 {
        userland::accept6(listener as u64, &mut src6)
    } else {
        userland::accept(listener as u64, &mut src4)
    };
    ok &= check("tcp accept loopback", accepted >= 0 && (!v6 || src6.addr == LOOP6));

    userland::send(client as u64, b"ping-tcp");
    let mut fds = [pfd(accepted, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 2000);
    let mut buf = [0u8; 64];
    let n = userland::recv(accepted as u64, &mut buf);
    ok &= check("tcp data client->server", ready == 1 && n == 8 && &buf[..8] == b"ping-tcp");

    userland::send(accepted as u64, b"pong-tcp");
    let n = userland::recv(client as u64, &mut buf);
    ok &= check("tcp data server->client", n == 8 && &buf[..8] == b"pong-tcp");

    userland::close(client as u64);
    let mut fds = [pfd(accepted, POLLIN)];
    let ready = userland::poll_multi(&mut fds, 2000);
    let n = userland::recv(accepted as u64, &mut buf);
    ok &= check(
        "tcp POLLHUP and EOF after peer close",
        ready == 1 && fds[0].revents & POLLHUP != 0 && n == 0,
    );
    userland::close(accepted as u64);
    userland::close(listener as u64);
    ok
}
