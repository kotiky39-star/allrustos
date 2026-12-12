//! UDP: сборка/разбор датаграмм и доставка в сокеты.

use alloc::vec::Vec;

use abi::net::{PROTO_UDP, parse_udp};

use super::{BROADCAST_MAC, Ipv4, ipv4, socket};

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
