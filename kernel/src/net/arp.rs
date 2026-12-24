//! ARP (RFC 826): кэш MAC-адресов, запросы и ответы.

use abi::net::parse_arp;

use crate::sync::SpinLock;

use super::{BROADCAST_MAC, ETH_ARP, Ipv4, Mac, mac, send_ethernet};

const CACHE_SIZE: usize = 8;
const ARP_REQUEST: u16 = 1;
const ARP_REPLY: u16 = 2;

static CACHE: SpinLock<[Option<(Ipv4, Mac)>; CACHE_SIZE]> = SpinLock::new("arp", [None; CACHE_SIZE]);

fn lookup(ip: Ipv4) -> Option<Mac> {
    let cache = CACHE.lock();
    cache.iter().flatten().find(|(a, _)| *a == ip).map(|(_, m)| *m)
}

fn remember(ip: Ipv4, mac: Mac) {
    if ip == [0; 4] || ip == [255; 4] {
        return;
    }
    let mut cache = CACHE.lock();
    if let Some(slot) = cache.iter_mut().find(|e| e.is_none_or(|(a, _)| a == ip)) {
        *slot = Some((ip, mac));
        return;
    }
    // Кэш полон — вытесняем нулевой слот.
    cache[0] = Some((ip, mac));
}

/// Собирает ARP-пакет.
fn packet(oper: u16, sha: Mac, spa: Ipv4, tha: Mac, tpa: Ipv4) -> [u8; 28] {
    let mut p = [0u8; 28];
    p[0..2].copy_from_slice(&1u16.to_be_bytes()); // htype = Ethernet
    p[2..4].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype = IPv4
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&oper.to_be_bytes());
    p[8..14].copy_from_slice(&sha);
    p[14..18].copy_from_slice(&spa);
    p[18..24].copy_from_slice(&tha);
    p[24..28].copy_from_slice(&tpa);
    p
}

/// WP9.6.2: сброс кэша при остановке бэкенда — после start MAC шлюза
/// резолвится заново (конфиг IP при этом сохраняется).
pub fn flush() {
    *CACHE.lock() = [None; CACHE_SIZE];
}

/// Отправляет ARP-запрос «кто такой `ip`?».
pub fn request(ip: Ipv4) {
    let p = packet(ARP_REQUEST, mac(), super::ip(), [0; 6], ip);
    send_ethernet(BROADCAST_MAC, ETH_ARP, &p);
}

/// Обрабатывает входящий ARP-пакет.
pub fn handle(payload: &[u8]) {
    // Формат (htype/ptype/hlen/plen и длина) проверяет общий разборщик `abi::net`.
    let Some(pkt) = parse_arp(payload) else { return };
    remember(pkt.spa, pkt.sha);
    let ours = super::ip();
    if pkt.oper == ARP_REQUEST && pkt.tpa == ours {
        let reply = packet(ARP_REPLY, mac(), ours, pkt.sha, pkt.spa);
        send_ethernet(pkt.sha, ETH_ARP, &reply);
    }
}

/// Резолвит MAC; при промахе шлёт запрос и опрашивает сеть до 1.5 с
/// (QEMU e1000 держит очередь RX закрытой ~1 с после включения RCTL).
pub fn resolve(ip: Ipv4) -> Option<Mac> {
    // WP9.6.2: без бэкенда резолвить некому — честный отказ сразу,
    // а не 1.5 с опроса остановленного устройства.
    if !super::is_ready() {
        return None;
    }
    if let Some(mac) = lookup(ip) {
        return Some(mac);
    }
    request(ip);
    for _ in 0..150 {
        crate::time::sleep_ms(10);
        super::poll();
        if let Some(mac) = lookup(ip) {
            return Some(mac);
        }
    }
    None
}
