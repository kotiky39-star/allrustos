//! WP7.7: IPv6 — заголовок, NDP (NS/NA) и ICMPv6 echo.
//!
//! Адрес гостя в QEMU user-mode сети статический: `fec0::15/64`, шлюз
//! `fec0::2` (slirp по умолчанию). Соседний MAC разрешается через NDP
//! (Neighbor Solicitation/Advertisement) с кэшем, как у ARP. Поддержан
//! ICMPv6 echo (`ping6`); UDP/TCP поверх IPv6 пока не перенесены.

use alloc::vec::Vec;

use abi::net::{PROTO_ICMPV6, ipv4_checksum, parse_ipv6};

use crate::sync::SpinLock;

use super::{ETH_IPV6, Mac, mac, send_ethernet};

pub type Ipv6 = [u8; 16];

/// Наш адрес (`fec0::15`).
pub const OUR_ADDR: Ipv6 = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15];
/// Шлюз QEMU user-mode (`fec0::2`).
pub const GATEWAY: Ipv6 = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

/// Hop Limit для NDP и ICMPv6 (NDP требует 255).
const HOP_LIMIT: u8 = 255;
const ICMP6_ECHO_REQUEST: u8 = 128;
const ICMP6_ECHO_REPLY: u8 = 129;
const ICMP6_NS: u8 = 135;
const ICMP6_NA: u8 = 136;
const OPT_SOURCE_MAC: u8 = 1;
const OPT_TARGET_MAC: u8 = 2;

const CACHE_SIZE: usize = 8;

static CACHE: SpinLock<[Option<(Ipv6, Mac)>; CACHE_SIZE]> = SpinLock::new("ndp", [None; CACHE_SIZE]);

/// `fec0::15` в текстовом виде.
pub fn addr_str(a: Ipv6) -> alloc::string::String {
    // Упрощённый формат: группы hextets, без сжатия нулей.
    let mut s = alloc::string::String::new();
    for i in 0..8 {
        let g = u16::from_be_bytes([a[2 * i], a[2 * i + 1]]);
        if i > 0 {
            s.push(':');
        }
        s.push_str(&alloc::format!("{:x}", g));
    }
    s
}

/// Разбирает адрес вида `fec0::15` (поддержано одно `::`).
pub fn parse_addr(s: &str) -> Option<Ipv6> {
    let (head, tail) = match s.split_once("::") {
        Some((h, t)) => (h, Some(t)),
        None => (s, None),
    };
    let parse = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        part.split(':').map(|g| u16::from_str_radix(g, 16).ok()).collect()
    };
    let h = parse(head)?;
    let t = match tail {
        Some(t) => parse(t)?,
        None => Vec::new(),
    };
    let groups = match tail {
        None => {
            if h.len() != 8 {
                return None;
            }
            h
        }
        Some(_) => {
            if h.len() + t.len() > 7 {
                return None;
            }
            let mut g = h;
            g.resize(8 - t.len(), 0);
            g.extend_from_slice(&t);
            g
        }
    };
    let mut out = [0u8; 16];
    for (i, g) in groups.iter().enumerate() {
        out[2 * i..2 * i + 2].copy_from_slice(&g.to_be_bytes());
    }
    Some(out)
}

/// MAC multicast-группы `ff02::1:ffXX:XXXX` для целевого адреса.
fn solicited_mac(target: Ipv6) -> Mac {
    [0x33, 0x33, 0xFF, target[13], target[14], target[15]]
}

fn solicited_addr(target: Ipv6) -> Ipv6 {
    let mut a = [0u8; 16];
    a[0] = 0xff;
    a[1] = 0x02;
    a[11] = 0x01;
    a[12] = 0xff;
    a[13..16].copy_from_slice(&target[13..16]);
    a
}

/// Контрольная сумма ICMPv6 (псевдозаголовок IPv6).
fn icmp6_checksum(src: Ipv6, dst: Ipv6, msg: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + msg.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, PROTO_ICMPV6]);
    buf.extend_from_slice(msg);
    ipv4_checksum(&buf)
}

/// Собирает IPv6-пакет и отправляет его по MAC.
fn send(dst_ip: Ipv6, dst_mac: Mac, next_header: u8, payload: &[u8]) -> bool {
    let mut p = alloc::vec![0u8; 40 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = next_header;
    p[7] = HOP_LIMIT;
    p[8..24].copy_from_slice(&OUR_ADDR);
    p[24..40].copy_from_slice(&dst_ip);
    p[40..].copy_from_slice(payload);
    send_ethernet(dst_mac, ETH_IPV6, &p)
}

fn lookup(ip: Ipv6) -> Option<Mac> {
    let cache = CACHE.lock();
    cache.iter().flatten().find(|(a, _)| *a == ip).map(|(_, m)| *m)
}

fn remember(ip: Ipv6, mac: Mac) {
    let mut cache = CACHE.lock();
    if let Some(slot) = cache.iter_mut().find(|e| e.is_none_or(|(a, _)| a == ip)) {
        *slot = Some((ip, mac));
        return;
    }
    cache[0] = Some((ip, mac));
}

/// Шлёт Neighbor Solicitation для `ip`.
fn ns(ip: Ipv6) {
    let mut msg = alloc::vec![0u8; 8 + 16 + 8];
    msg[0] = ICMP6_NS;
    msg[8..24].copy_from_slice(&ip);
    msg[24] = OPT_SOURCE_MAC;
    msg[25] = 1;
    msg[26..32].copy_from_slice(&mac());
    let sum = icmp6_checksum(OUR_ADDR, solicited_addr(ip), &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    send(solicited_addr(ip), solicited_mac(ip), PROTO_ICMPV6, &msg);
}

/// Разрешает MAC соседа через NDP (до 1 с).
pub fn resolve(ip: Ipv6) -> Option<Mac> {
    if let Some(m) = lookup(ip) {
        return Some(m);
    }
    ns(ip);
    for _ in 0..100 {
        crate::time::sleep_ms(10);
        super::poll();
        if let Some(m) = lookup(ip) {
            return Some(m);
        }
    }
    None
}

/// Обрабатывает входящий IPv6-пакет (из `handle_frame`); `src_mac` — MAC
/// отправителя Ethernet-кадра.
pub fn handle(payload: &[u8], src_mac: Mac) {
    let Some(pkt) = parse_ipv6(payload) else { return };
    if pkt.next_header != PROTO_ICMPV6 {
        return;
    }
    let msg = pkt.payload;
    if msg.len() < 4 {
        return;
    }
    match msg[0] {
        ICMP6_NS if msg.len() >= 24 => {
            let mut target = [0u8; 16];
            target.copy_from_slice(&msg[8..24]);
            // Отвечаем, если спрашивают наш адрес.
            if target == OUR_ADDR {
                let mut na = alloc::vec![0u8; 8 + 16 + 8];
                na[0] = ICMP6_NA;
                na[4] = 0x60; // Solicited + Override
                na[8..24].copy_from_slice(&target);
                na[24] = OPT_TARGET_MAC;
                na[25] = 1;
                na[26..32].copy_from_slice(&mac());
                let sum = icmp6_checksum(OUR_ADDR, pkt.src, &na);
                na[2..4].copy_from_slice(&sum.to_be_bytes());
                send(pkt.src, src_mac, PROTO_ICMPV6, &na);
            }
        }
        ICMP6_NA if msg.len() >= 24 => {
            let mut target = [0u8; 16];
            target.copy_from_slice(&msg[8..24]);
            // Опция Target Link-Layer Address (type 2).
            let mut off = 24;
            while off + 8 <= msg.len() {
                let (kind, olen) = (msg[off], msg[off + 1] as usize * 8);
                if olen == 0 {
                    break;
                }
                if kind == OPT_TARGET_MAC && olen >= 8 && off + 8 <= msg.len() {
                    let m: Mac = [msg[off + 2], msg[off + 3], msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]];
                    remember(target, m);
                    break;
                }
                off += olen;
            }
        }
        ICMP6_ECHO_REPLY if msg.len() >= 8 => {
            // Ответ на наш ping6: метим идентификатор и seq.
            remember(pkt.src, src_mac);
            let id = u16::from_be_bytes([msg[4], msg[5]]);
            let seq = u16::from_be_bytes([msg[6], msg[7]]);
            ECHO.lock().push_back((id, seq));
        }
        _ => {}
    }
}

/// Очередь идентификаторов полученных echo-ответов.
static ECHO: SpinLock<alloc::collections::VecDeque<(u16, u16)>> =
    SpinLock::new("icmp6-echo", alloc::collections::VecDeque::new());

/// Один ICMPv6 echo-запрос; `true` — пришёл ответ с тем же seq.
pub fn ping(ip: Ipv6, seq: u16, timeout_ms: u64) -> bool {
    let Some(mac) = resolve(ip) else { return false };
    let id = (crate::scheduler::current_pid() & 0xFFFF) as u16;
    let mut msg = alloc::vec![0u8; 8 + 8];
    msg[0] = ICMP6_ECHO_REQUEST;
    msg[4..6].copy_from_slice(&id.to_be_bytes());
    msg[6..8].copy_from_slice(&seq.to_be_bytes());
    msg[8..].copy_from_slice(b"COS ping");
    let sum = icmp6_checksum(OUR_ADDR, ip, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    if !send(ip, mac, PROTO_ICMPV6, &msg) {
        return false;
    }
    let deadline = crate::time::ticks() + crate::time::ms_to_ticks(timeout_ms);
    while crate::time::ticks() < deadline {
        super::poll();
        let found = {
            let mut echo = ECHO.lock();
            match echo.iter().position(|&(i, s)| i == id && s == seq) {
                Some(pos) => {
                    echo.remove(pos);
                    true
                }
                None => false,
            }
        };
        if found {
            return true;
        }
        crate::time::sleep_ms(10);
    }
    false
}
