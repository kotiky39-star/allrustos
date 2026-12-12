//! netdemo — проверка сети из ring 3: UDP-сокет, DNS-запрос к 10.0.2.3:53,
//! приём ответа. Доказывает драйвер E1000, ARP, IPv4, UDP и API сокетов.
#![no_std]
#![no_main]

use userland::{Args, entry, println};

entry!(main);

fn main(_args: Args) -> i32 {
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
    query[0] = 0x12;
    query[1] = 0x34;
    query[2] = 0x01; // RD
    query[5] = 1; // QDCOUNT
    let name = b"\x07example\x03com\x00";
    query[12..12 + name.len()].copy_from_slice(name);
    query[25..27].copy_from_slice(&1u16.to_be_bytes()); // A
    query[27..29].copy_from_slice(&1u16.to_be_bytes()); // IN

    let dns = 10u64 | (2u64 << 16) | (3u64 << 24) | (53u64 << 32);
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
    let n = userland::recvfrom(fd, &mut buf, &mut src);
    if n <= 0 {
        println!("netdemo: no UDP reply: {}", userland::error_text(n));
        return 1;
    }
    println!(
        "netdemo: UDP reply {} bytes from {}.{}.{}.{}:{}",
        n,
        src as u8,
        (src >> 8) as u8,
        (src >> 16) as u8,
        (src >> 24) as u8,
        (src >> 32) as u16
    );
    userland::close(fd);
    0
}
