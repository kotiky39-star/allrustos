//! tcpdemo — WP7.1: TCP-эхо из ring 3.
//!
//! Слушает порт 7, принимает одно соединение и возвращает клиенту всё
//! принятое (до закрытия с его стороны). Смоук подключается к гостю через
//! `hostfwd` QEMU и проверяет эхо.
#![no_std]
#![no_main]

use userland::net::TcpListener;
use userland::{Args, entry, println};

entry!(main);

fn main(_args: Args) -> i32 {
    // WP11.4.2: слушатель/поток — библиотечные (userland::net),
    // гостевой вывод прежний.
    let listener = match TcpListener::new() {
        Ok(listener) => listener,
        Err(e) => {
            println!("tcpdemo: socket failed: {}", e);
            return 1;
        }
    };
    let port = match listener.bind(7) {
        Ok(port) => port,
        Err(e) => {
            println!("tcpdemo: bind failed: {}", e);
            return 1;
        }
    };
    if listener.listen(1).is_err() {
        println!("tcpdemo: listen failed");
        return 1;
    }
    println!("tcpdemo: listening on port {}", port);
    let (conn, src) = match listener.accept() {
        Ok(pair) => pair,
        Err(e) => {
            println!("tcpdemo: accept failed: {}", e);
            return 1;
        }
    };
    println!("tcpdemo: client {}", src);
    let mut buf = [0u8; 1024];
    let mut total = 0usize;
    loop {
        let n = match conn.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                println!("tcpdemo: recv failed: {}", e);
                break;
            }
        };
        if n == 0 {
            break;
        }
        total += n;
        if let Err(e) = conn.send_all(&buf[..n]) {
            println!("tcpdemo: send failed: {}", e);
            break;
        }
    }
    println!("tcpdemo: echoed {} bytes", total);
    drop(conn);
    drop(listener);
    if total > 0 { 0 } else { 1 }
}
