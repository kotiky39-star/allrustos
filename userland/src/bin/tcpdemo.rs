//! tcpdemo — WP7.1: TCP-эхо из ring 3.
//!
//! Слушает порт 7, принимает одно соединение и возвращает клиенту всё
//! принятое (до закрытия с его стороны). Смоук подключается к гостю через
//! `hostfwd` QEMU и проверяет эхо.
#![no_std]
#![no_main]

use userland::{Args, entry, println};

entry!(main);

fn main(_args: Args) -> i32 {
    let fd = userland::socket_tcp();
    if fd < 0 {
        println!("tcpdemo: socket failed: {}", userland::error_text(fd));
        return 1;
    }
    let fd = fd as u64;
    let port = userland::bind(fd, 7);
    if port < 0 {
        println!("tcpdemo: bind failed: {}", userland::error_text(port));
        return 1;
    }
    if userland::listen(fd, 1) < 0 {
        println!("tcpdemo: listen failed");
        return 1;
    }
    println!("tcpdemo: listening on port {}", port);
    let mut src = 0u64;
    let conn = userland::accept(fd, &mut src);
    if conn < 0 {
        println!("tcpdemo: accept failed: {}", userland::error_text(conn));
        return 1;
    }
    let conn = conn as u64;
    println!(
        "tcpdemo: client {}.{}.{}.{}:{}",
        src as u8,
        (src >> 8) as u8,
        (src >> 16) as u8,
        (src >> 24) as u8,
        (src >> 32) as u16
    );
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    loop {
        let n = userland::recv(conn, &mut buf);
        if n < 0 {
            println!("tcpdemo: recv failed: {}", userland::error_text(n));
            break;
        }
        if n == 0 {
            break;
        }
        let mut sent = 0i64;
        while sent < n {
            let s = userland::send(conn, &buf[sent as usize..n as usize]);
            if s <= 0 {
                println!("tcpdemo: send failed: {}", userland::error_text(s));
                break;
            }
            sent += s;
        }
        total += n as usize;
    }
    println!("tcpdemo: echoed {} bytes", total);
    userland::close(conn);
    userland::close(fd);
    if total > 0 { 0 } else { 1 }
}
