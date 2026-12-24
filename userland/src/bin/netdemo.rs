//! netdemo — проверка сети из ring 3: UDP-сокет, DNS-запрос A example.com,
//! приём и проверка ответа. Доказывает драйвер E1000, ARP, IPv4, UDP и API
//! сокетов.
//!
//! Цель по умолчанию — DNS из QEMU user-mode сети (10.0.2.3:53). Явные
//! аргументы `netdemo [ipv4 [port]]` позволяют смоук-тесту направить запрос
//! на локальный DNS-ответчик хоста (локальная сеть смоук-теста, 10.0.2.100:53), чтобы
//! `make test` не зависел от внешнего DNS и сети хоста.
#![no_std]
#![no_main]

use userland::net::{SocketAddrV4, UdpSocket};
use userland::{Args, entry, println};

entry!(main);

/// Идентификатор DNS-запроса (ответ сверяется по нему).
const QUERY_ID: u16 = 0x1234;

/// Пропускает имя в DNS-сообщении (метки или указатель сжатия).
fn skip_name(data: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *data.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Указатель сжатия: два байта, цель внутри сообщения.
            let target = (usize::from(len & 0x3F) << 8) | usize::from(*data.get(i + 1)?);
            if target >= data.len() {
                return None;
            }
            return Some(i + 2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        i += 1 + usize::from(len);
        if i > data.len() {
            return None;
        }
    }
}

/// Достаёт первый A-адрес из ответа, проверяя заголовок и вопрос.
///
/// Ответ обязан быть именно ответом (QR=1) без ошибки (RCODE=0) на наш
/// запрос: тот же ID, один вопрос example.com A/IN, хотя бы одна запись.
fn parse_answer(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() < 12 || u16::from_be_bytes([data[0], data[1]]) != QUERY_ID {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return None; // не ответ или ошибка сервера
    }
    let qd = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let an = usize::from(u16::from_be_bytes([data[6], data[7]]));
    if qd != 1 || an == 0 {
        return None;
    }
    // Вопрос должен совпасть с отправленным: example.com, тип A, класс IN.
    let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
    if data.get(12..12 + question.len()) != Some(question.as_slice()) {
        return None;
    }
    let mut i = 12 + question.len();
    for _ in 0..an {
        i = skip_name(data, i)?;
        if i + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[i], data[i + 1]]);
        let rclass = u16::from_be_bytes([data[i + 2], data[i + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([data[i + 8], data[i + 9]]));
        i += 10;
        if i + rdlen > data.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        }
        i += rdlen;
    }
    None
}

fn main(args: Args) -> i32 {
    // Необязательная цель: без аргументов — DNS QEMU (10.0.2.3:53).
    // WP11.4.2: разбор адреса/порта и сокет — библиотечные (userland::net),
    // гостевой вывод прежний.
    let server = match args.get(1) {
        None => [10, 0, 2, 3],
        Some(text) => match SocketAddrV4::parse_ip(text) {
            Some(ip) => ip,
            None => {
                println!("usage: netdemo [ipv4 [port]]");
                return 2;
            }
        },
    };
    let server_port = match args.get(2) {
        None => 53,
        Some(text) => match SocketAddrV4::parse_port(text) {
            Some(port) => port,
            None => {
                println!("usage: netdemo [ipv4 [port]]");
                return 2;
            }
        },
    };
    if args.count() > 3 {
        println!("usage: netdemo [ipv4 [port]]");
        return 2;
    }

    let socket = match UdpSocket::new() {
        Ok(socket) => socket,
        Err(e) => {
            println!("netdemo: socket failed: {}", e);
            return 1;
        }
    };
    let port = match socket.bind(0) {
        Ok(port) => port,
        Err(e) => {
            println!("netdemo: bind failed: {}", e);
            return 1;
        }
    };
    println!("netdemo: UDP socket bound to port {}", port);

    // Минимальный DNS-запрос: A? example.com.
    let mut query = [0u8; 29];
    query[0..2].copy_from_slice(&QUERY_ID.to_be_bytes());
    query[2] = 0x01; // RD
    query[5] = 1; // QDCOUNT
    let name = b"\x07example\x03com\x00";
    query[12..12 + name.len()].copy_from_slice(name);
    query[25..27].copy_from_slice(&1u16.to_be_bytes()); // A
    query[27..29].copy_from_slice(&1u16.to_be_bytes()); // IN

    let dns = SocketAddrV4::new(server, server_port);
    if let Err(e) = socket.send_to(&query, dns) {
        println!("netdemo: sendto failed: {}", e);
        return 1;
    }

    let mut buf = [0u8; 512];
    // WP7.5: ждём ответ не опросом, а poll (сон до готовности сокета).
    let readable = match socket.poll_readable(2000) {
        Ok(readable) => readable,
        Err(e) => {
            println!("netdemo: poll failed: {}", e);
            return 1;
        }
    };
    println!(
        "netdemo: poll ->{} readable",
        if readable { abi::sys::poll::POLLIN } else { 0 }
    );
    if !readable {
        println!("netdemo: no UDP reply within 2000 ms");
        return 1;
    }
    let (n, src) = match socket.recv_from(&mut buf) {
        Ok(pair) => pair,
        Err(e) => {
            println!("netdemo: no UDP reply: {}", e);
            return 1;
        }
    };
    println!("netdemo: UDP reply {} bytes from {}", n, src);
    drop(socket);
    // Ответ должен прийти именно от запрошенного сервера и быть валидным
    // DNS-ответом на наш вопрос, а не любой датаграммой.
    if src != dns {
        println!("netdemo: reply from unexpected source");
        return 1;
    }
    match parse_answer(&buf[..n]) {
        Some(ip) => {
            println!("netdemo: DNS A example.com -> {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
            0
        }
        None => {
            println!("netdemo: invalid DNS answer");
            1
        }
    }
}
