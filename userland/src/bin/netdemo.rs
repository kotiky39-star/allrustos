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

use userland::{Args, entry, println};

entry!(main);

/// Идентификатор DNS-запроса (ответ сверяется по нему).
const QUERY_ID: u16 = 0x1234;

/// Разбирает `a.b.c.d` строго: четыре десятичных октета 0..=255.
fn parse_ipv4(text: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = text.split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Разбирает порт строго: десятичное число 1..=65535.
fn parse_port(text: &str) -> Option<u16> {
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match text.parse::<u16>() {
        Ok(port) if port != 0 => Some(port),
        _ => None,
    }
}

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
    let server = match args.get(1) {
        None => [10, 0, 2, 3],
        Some(text) => match parse_ipv4(text) {
            Some(ip) => ip,
            None => {
                println!("usage: netdemo [ipv4 [port]]");
                return 2;
            }
        },
    };
    let server_port = match args.get(2) {
        None => 53,
        Some(text) => match parse_port(text) {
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

    let fd = userland::socket_udp();
    if fd < 0 {
        println!("netdemo: socket failed: {}", userland::error_text(fd));
        return 1;
    }
    let fd = fd as u64;
    let port = userland::bind(fd, 0);
    if port < 0 {
        println!("netdemo: bind failed: {}", userland::error_text(port));
        return 1;
    }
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

    let dns = u64::from(server[0])
        | (u64::from(server[1]) << 8)
        | (u64::from(server[2]) << 16)
        | (u64::from(server[3]) << 24)
        | (u64::from(server_port) << 32);
    let sent = userland::sendto(fd, &query, dns);
    if sent < 0 {
        println!("netdemo: sendto failed: {}", userland::error_text(sent));
        return 1;
    }

    let mut buf = [0u8; 512];
    let mut src = 0u64;
    // WP7.5: ждём ответ не опросом, а poll (сон до готовности сокета).
    let ready = userland::poll_fd(fd, abi::sys::poll::POLLIN, 2000);
    if ready < 0 {
        println!("netdemo: poll failed: {}", userland::error_text(ready));
        return 1;
    }
    println!("netdemo: poll ->{} readable", ready & i64::from(abi::sys::poll::POLLIN));
    if ready & i64::from(abi::sys::poll::POLLIN) == 0 {
        println!("netdemo: no UDP reply within 2000 ms");
        userland::close(fd);
        return 1;
    }
    let n = userland::recvfrom(fd, &mut buf, &mut src);
    if n <= 0 {
        println!("netdemo: no UDP reply: {}", userland::error_text(n));
        return 1;
    }
    let src_ip = [src as u8, (src >> 8) as u8, (src >> 16) as u8, (src >> 24) as u8];
    let src_port = (src >> 32) as u16;
    println!(
        "netdemo: UDP reply {} bytes from {}.{}.{}.{}:{}",
        n, src_ip[0], src_ip[1], src_ip[2], src_ip[3], src_port
    );
    userland::close(fd);
    // Ответ должен прийти именно от запрошенного сервера и быть валидным
    // DNS-ответом на наш вопрос, а не любой датаграммой.
    if src_ip != server || src_port != server_port {
        println!("netdemo: reply from unexpected source");
        return 1;
    }
    match parse_answer(&buf[..n as usize]) {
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
