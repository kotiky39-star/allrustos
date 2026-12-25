//! IPv4: сборка и разбор пакетов, контрольная сумма, диспетчеризация.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU16, Ordering};

// WP4.4: разбор заголовков и контрольная сумма — общий код в `abi::net`,
// его же фаззерят хост-тесты (`make fuzz`), а не отдельная копия в ядре.
use abi::net::{PROTO_ICMP, PROTO_TCP, PROTO_UDP, ipv4_checksum, parse_ipv4};

use super::{IpAddr, Ipv4, Mac, icmp, tcp, udp};

static IP_ID: AtomicU16 = AtomicU16::new(1);

/// Контрольная сумма Интернета (RFC 1071).
pub fn checksum(data: &[u8]) -> u16 {
    ipv4_checksum(data)
}

/// Собирает IPv4-пакет с нашим адресом источника.
pub fn build(dst: Ipv4, proto: u8, payload: &[u8]) -> Vec<u8> {
    build_from(super::ip(), dst, proto, payload)
}

/// Собирает IPv4-пакет с явным адресом источника (DHCP до аренды: 0.0.0.0).
pub fn build_from(src: Ipv4, dst: Ipv4, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    if total > 65_535 {
        return Vec::new();
    }
    let mut p = alloc::vec![0u8; total];
    p[0] = 0x45; // version 4, IHL 5
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    let id = IP_ID.fetch_add(1, Ordering::Relaxed);
    p[4..6].copy_from_slice(&id.to_be_bytes());
    p[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/fragment
    p[8] = 64; // TTL
    p[9] = proto;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let sum = checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..].copy_from_slice(payload);
    p
}

/// Обрабатывает входящий IPv4-пакет; `src_mac` — MAC отправителя кадра.
pub fn handle(packet: &[u8], src_mac: Mac) {
    // Разбор и проверка (версия, IHL, длина, контрольная сумма, фрагменты) — в `abi::net`.
    let Some(pkt) = parse_ipv4(packet) else { return };
    let src: Ipv4 = pkt.src;
    let dst: Ipv4 = pkt.dst;
    let payload = pkt.payload;
    // WP7.2: до аренды DHCP сервер отвечает на broadcast (и 0.0.0.0), а также
    // может адресовать OFFER/ACK предложенному адресу, которого у нас ещё нет.
    let dhcp = pkt.proto == PROTO_UDP
        && payload.len() >= 4
        && u16::from_be_bytes([payload[2], payload[3]]) == super::dhcp::CLIENT_PORT;
    let ours = super::ip();
    if dst != ours && dst[0] != 127 && dst != [255; 4] && dst != [0; 4] && !dhcp {
        return;
    }
    match pkt.proto {
        PROTO_ICMP => icmp::handle(src, src_mac, payload),
        PROTO_UDP => udp::handle(src, payload),
        PROTO_TCP => tcp::handle(IpAddr::V4(src), IpAddr::V4(dst), payload),
        _ => {}
    }
}
