//! tcpdemo — WP7.1: TCP-эхо из ring 3; строка 14 реестра 15.5: клиент.
//!
//! Без аргументов слушает порт 7, принимает одно соединение и возвращает
//! клиенту всё принятое (до закрытия с его стороны). Смоук подключается к
//! гостю через `hostfwd` QEMU и проверяет эхо.
//!
//! `tcpdemo client <ipv4> <port>` — клиент против TCP-пира локальной сети
//! смоука (tools/local_net.py): шлёт 8192 байта паттерна (пир теряет первый
//! сегмент и отвечает SACK-ами), затем принимает 4096 байт ответа, которые
//! пир шлёт с перестановкой сегментов, и сверяет паттерн байт в байт.
#![no_std]
#![no_main]

use userland::net::{SocketAddrV4, TcpListener, TcpStream};
use userland::{Args, entry, println};

entry!(main);

/// Паттерн клиентской отправки (пир local_net сверяет тот же).
fn tx_byte(i: usize) -> u8 {
    ((i * 7 + 3) & 0xFF) as u8
}

/// Паттерн ответа пира local_net.
fn rx_byte(i: usize) -> u8 {
    ((i * 13 + 5) & 0xFF) as u8
}

fn client(args: Args) -> i32 {
    let (Some(ip), Some(port)) = (
        args.get(2).and_then(SocketAddrV4::parse_ip),
        args.get(3).and_then(SocketAddrV4::parse_port),
    ) else {
        println!("usage: tcpdemo client <ipv4> <port>");
        return 2;
    };
    let conn = match TcpStream::connect(SocketAddrV4::new(ip, port)) {
        Ok(conn) => conn,
        Err(e) => {
            println!("tcpdemo: connect failed: {}", e);
            return 1;
        }
    };
    let mut out = [0u8; 8192];
    for (i, b) in out.iter_mut().enumerate() {
        *b = tx_byte(i);
    }
    if let Err(e) = conn.send_all(&out) {
        println!("tcpdemo: client send failed: {}", e);
        return 1;
    }
    let mut got = 0usize;
    let mut buf = [0u8; 1024];
    while got < 4096 {
        match conn.recv(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for (j, &b) in buf[..n].iter().enumerate() {
                    if b != rx_byte(got + j) {
                        println!("tcpdemo: client pattern mismatch at {}", got + j);
                        return 1;
                    }
                }
                got += n;
            }
            Err(e) => {
                println!("tcpdemo: client recv failed: {}", e);
                return 1;
            }
        }
    }
    if got != 4096 {
        println!("tcpdemo: client received {} of 4096 bytes", got);
        return 1;
    }
    println!("tcpdemo: client ok sent 8192 received 4096");
    drop(conn);
    0
}

fn main(args: Args) -> i32 {
    if args.get(1) == Some("client") {
        return client(args);
    }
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
