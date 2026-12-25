//! UDP: сборка/разбор датаграмм и доставка в сокеты.

use alloc::vec::Vec;

use abi::net::{PROTO_UDP, parse_udp};

use super::{BROADCAST_MAC, IpAddr, Ipv4, ipv4, ipv6, socket};

/// Отправляет UDP-датаграмму от нашего адреса.
pub fn send(dst: Ipv4, dst_port: u16, src_port: u16, data: &[u8]) -> bool {
    send_from(super::ip(), dst, dst_port, src_port, data)
}

/// Отправляет UDP-датаграмму с явным адресом источника.
///
/// Broadcast/0.0.0.0 уходят на `ff:ff:ff:ff:ff:ff` без ARP (DHCP до аренды).
pub fn send_from(src: Ipv4, dst: Ipv4, dst_port: u16, src_port: u16, data: &[u8]) -> bool {
    let len = 8 + data.len();
    if len > 65_507 {
        return false;
    }
    let mut seg = alloc::vec![0u8; len];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    seg[6..8].copy_from_slice(&0u16.to_be_bytes()); // checksum необязателен
    seg[8..].copy_from_slice(data);
    // 15.5 row15: локальный получатель — loopback, без ARP на свой адрес.
    if super::is_local_v4(dst) {
        super::enqueue_loopback_v4(dst, PROTO_UDP, &seg);
        return true;
    }
    let pkt = ipv4::build_from(src, dst, PROTO_UDP, &seg);
    if pkt.is_empty() {
        return false;
    }
    let mac = if dst == [255; 4] || dst == [0; 4] {
        BROADCAST_MAC
    } else {
        match super::arp::resolve(dst) {
            Some(mac) => mac,
            None => return false,
        }
    };
    super::send_ethernet(mac, super::ETH_IPV4, &pkt)
}

/// Обрабатывает входящую UDP-датаграмму.
pub fn handle(src_ip: Ipv4, payload: &[u8]) {
    // Границы длины проверяет общий разборщик `abi::net` (его же фаззер).
    let Some(dgram) = parse_udp(payload) else { return };
    // WP7.2: ответы DHCP-сервера (порт 68) разбирает клиент.
    if dgram.dst_port == super::dhcp::CLIENT_PORT {
        super::dhcp::handle(dgram.data);
    }
    let data: Vec<u8> = dgram.data.to_vec();
    socket::deliver(dgram.dst_port, src_ip, dgram.src_port, data);
}

/// Отправляет UDP-датаграмму поверх IPv6 (контрольная сумма обязательна).
pub fn send6(dst: [u8; 16], dst_port: u16, src_port: u16, data: &[u8]) -> bool {
    let len = 8 + data.len();
    if len > 65_507 {
        return false;
    }
    let src = if ipv6::is_local(dst) {
        if dst == ipv6::LOOPBACK { ipv6::LOOPBACK } else { ipv6::our_addr() }
    } else if dst[0] == 0xfe && dst[1] & 0xc0 == 0x80 {
        ipv6::link_local()
    } else {
        ipv6::our_addr()
    };
    let mut seg = alloc::vec![0u8; len];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    seg[8..].copy_from_slice(data);
    let sum = ipv6::pseudo_checksum(src, dst, PROTO_UDP, &seg);
    seg[6..8].copy_from_slice(&if sum == 0 { 0xFFFF } else { sum }.to_be_bytes());
    ipv6::send_packet(dst, PROTO_UDP, &seg)
}

/// Обрабатывает входящую UDP-датаграмму поверх IPv6.
pub fn handle6(src_ip: [u8; 16], payload: &[u8]) {
    let Some(dgram) = parse_udp(payload) else { return };
    // DHCPv6-клиент ядра (порт 546) разбирает ответы сам.
    if dgram.dst_port == 546 {
        ipv6::dhcp6_handle(dgram.data);
    }
    let data: Vec<u8> = dgram.data.to_vec();
    socket::deliver_addr(dgram.dst_port, IpAddr::V6(src_ip), dgram.src_port, data);
}
