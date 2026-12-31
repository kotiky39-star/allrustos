//! WP7.7 + 15.5 row15: IPv6 — адреса, NDP, ICMPv6, SLAAC/DHCPv6 и
//! диспетчер UDP/TCP поверх IPv6.
//!
//! Адрес по умолчанию статический `fec0::15/64`, шлюз `fec0::2` (QEMU
//! user-mode). Router Solicitation при старте netd: если придёт RA с
//! автономным префиксом, адрес пересобирается по SLAAC (префикс + EUI-64
//! из MAC), если RA ставит флаг M — запускается DHCPv6 (Solicit/Request,
//! IA_NA). Источник адреса помнится (`abi::net::Ipv6AddrState`):
//! периодический RA того же префикса не затирает адрес DHCPv6 SLAAC-ом
//! (lifetimes SLAAC-кандидата при этом обновляются), а смена префикса —
//! честная перенумерация на новый SLAAC со сбросом DHCPv6. Link-local
//! `fe80::/10` строится из MAC всегда. Соседний MAC
//! разрешается через NDP с кэшем, как у ARP. Локальная передача (::1 и
//! свой адрес) идёт через очередь loopback в `super`, а не в провод.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::net::{
    Ipv6AddrSource, Ipv6AddrState, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP, RaOutcomeKind,
    ipv4_checksum, parse_ipv6,
};

use crate::sync::SpinLock;

use super::{ETH_IPV6, IpAddr, Mac, mac, send_ethernet};

pub type Ipv6 = [u8; 16];

/// Адрес по умолчанию (`fec0::15`), пока SLAAC/DHCPv6 не дали другой.
pub const OUR_ADDR: Ipv6 = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15];
/// Шлюз QEMU user-mode (`fec0::2`).
pub const GATEWAY: Ipv6 = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
/// Loopback `::1`.
pub const LOOPBACK: Ipv6 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Текущий глобальный адрес, его источник и префикс, SLAAC-кандидат с
/// lifetimes и состояние DHCPv6 — одним замком: решение RA «сохранить
/// адрес DHCPv6» и запись адреса атомарны относительно DHCPv6 Reply из
/// параллельного poll, иначе повторный RA мог затереть только что
/// полученный адрес IA_NA между проверкой и записью.
static ADDR_STATE: SpinLock<Ipv6AddrState> =
    SpinLock::new("ipv6-addr", Ipv6AddrState::new(OUR_ADDR));
/// RA уже приходил (SLAAC применился или M-флаг обработан).
static RA_SEEN: AtomicBool = AtomicBool::new(false);
/// Решение «повторный RA, адрес DHCPv6 сохранён» уже залогировано для
/// текущей аренды: периодические RA роутера не должны спамить журнал,
/// сбрасывается при новом адресе DHCPv6 и при перенумерации.
static RA_KEPT_LOGGED: AtomicBool = AtomicBool::new(false);
/// Сколько RS уже отправлено и когда следующий (тики).
static RS_SENT: AtomicU64 = AtomicU64::new(0);
static RS_NEXT: AtomicU64 = AtomicU64::new(0);
/// DHCPv6: когда повторять Solicit/Request (тики); состояние — в ADDR_STATE.
static DHCP6_NEXT: AtomicU64 = AtomicU64::new(0);
static DHCP6_XID: AtomicU64 = AtomicU64::new(0x5151_01);

/// Hop Limit для NDP и ICMPv6 (NDP требует 255).
const HOP_LIMIT: u8 = 255;
const ICMP6_ECHO_REQUEST: u8 = 128;
const ICMP6_ECHO_REPLY: u8 = 129;
const ICMP6_RS: u8 = 133;
const ICMP6_NS: u8 = 135;
const ICMP6_NA: u8 = 136;
const OPT_SOURCE_MAC: u8 = 1;
const OPT_TARGET_MAC: u8 = 2;

const CACHE_SIZE: usize = 8;

static CACHE: SpinLock<[Option<(Ipv6, Mac)>; CACHE_SIZE]> = SpinLock::new("ndp", [None; CACHE_SIZE]);

/// Текущий глобальный адрес.
pub fn our_addr() -> Ipv6 {
    ADDR_STATE.lock().addr
}

/// Источник текущего адреса для диагностики (`net`).
pub fn addr_source() -> &'static str {
    match ADDR_STATE.lock().source {
        Ipv6AddrSource::Static => "static",
        Ipv6AddrSource::Slaac => "slaac",
        Ipv6AddrSource::Dhcp6 => "dhcpv6",
    }
}

/// Link-local адрес из MAC (EUI-64): `fe80::xxxx:xxff:fexx:xxxx`.
pub fn link_local() -> Ipv6 {
    let m = mac();
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[8] = m[0] ^ 0x02;
    a[9] = m[1];
    a[10] = m[2];
    a[11] = 0xff;
    a[12] = 0xfe;
    a[13] = m[3];
    a[14] = m[4];
    a[15] = m[5];
    a
}

/// Наш ли адрес: глобальный, link-local или ::1.
pub fn is_local(dst: Ipv6) -> bool {
    dst == our_addr() || dst == link_local() || dst == LOOPBACK
}

fn is_multicast(a: Ipv6) -> bool {
    a[0] == 0xff
}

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

fn multicast_mac(a: Ipv6) -> Mac {
    [0x33, 0x33, a[12], a[13], a[14], a[15]]
}

/// Контрольная сумма с псевдозаголовком IPv6 (ICMPv6/UDP/TCP).
pub fn pseudo_checksum(src: Ipv6, dst: Ipv6, next: u8, msg: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + msg.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, next]);
    buf.extend_from_slice(msg);
    ipv4_checksum(&buf)
}

/// Собирает IPv6-пакет с явным источником и отправляет по MAC.
fn send_from(src: Ipv6, dst: Ipv6, dst_mac: Mac, next_header: u8, payload: &[u8]) -> bool {
    let mut p = alloc::vec![0u8; 40 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    p[6] = next_header;
    p[7] = HOP_LIMIT;
    p[8..24].copy_from_slice(&src);
    p[24..40].copy_from_slice(&dst);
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

/// Шлёт Neighbor Solicitation для `ip` (src = :: — форма DAD, если `dad`).
fn ns(ip: Ipv6, dad: bool) {
    let src = if dad { [0u8; 16] } else { our_addr() };
    let mut msg = alloc::vec![0u8; 8 + 16 + 8];
    msg[0] = ICMP6_NS;
    msg[8..24].copy_from_slice(&ip);
    msg[24] = OPT_SOURCE_MAC;
    msg[25] = 1;
    msg[26..32].copy_from_slice(&mac());
    let sum = pseudo_checksum(src, solicited_addr(ip), PROTO_ICMPV6, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    send_from(src, solicited_addr(ip), solicited_mac(ip), PROTO_ICMPV6, &msg);
}

/// Разрешает MAC соседа через NDP (до 1 с).
pub fn resolve(ip: Ipv6) -> Option<Mac> {
    if let Some(m) = lookup(ip) {
        return Some(m);
    }
    ns(ip, false);
    for _ in 0..100 {
        crate::time::sleep_ms(10);
        super::poll();
        if let Some(m) = lookup(ip) {
            return Some(m);
        }
    }
    None
}

/// On-link ли адрес при текущем префиксе (иначе — через шлюз).
fn on_link(dst: Ipv6) -> bool {
    if dst[0] == 0xfe && dst[1] & 0xc0 == 0x80 {
        return true; // link-local всегда on-link
    }
    let (our, plen) = {
        let state = ADDR_STATE.lock();
        (state.addr, state.prefix_len as usize)
    };
    let full = plen / 8;
    if our[..full] != dst[..full] {
        return false;
    }
    let rem = plen % 8;
    rem == 0 || (our[full] ^ dst[full]) >> (8 - rem) == 0
}

/// Отправляет IPv6-пакет верхнего уровня: локальный — в loopback,
/// multicast — на multicast-MAC, on-link — через NDP, чужой — шлюзу.
pub fn send_packet(dst: Ipv6, next: u8, payload: &[u8]) -> bool {
    if is_local(dst) {
        let src = if dst == LOOPBACK { LOOPBACK } else { our_addr() };
        super::enqueue_loopback_v6(src, dst, next, payload);
        return true;
    }
    let src = if dst[0] == 0xfe && dst[1] & 0xc0 == 0x80 { link_local() } else { our_addr() };
    if is_multicast(dst) {
        return send_from(src, dst, multicast_mac(dst), next, payload);
    }
    let hop = if on_link(dst) { dst } else { GATEWAY };
    let Some(mac) = resolve(hop) else { return false };
    send_from(src, dst, mac, next, payload)
}

/// Обрабатывает входящий IPv6-пакет (из `handle_frame`).
pub fn handle(payload: &[u8], src_mac: Mac) {
    let Some(pkt) = parse_ipv6(payload) else { return };
    if !is_local(pkt.dst) && !is_multicast(pkt.dst) {
        return;
    }
    handle_payload(pkt.src, pkt.dst, pkt.next_header, pkt.payload, src_mac);
}

/// Диспетчер верхнего уровня (провод и loopback — один путь).
pub fn handle_payload(src: Ipv6, dst: Ipv6, next: u8, payload: &[u8], src_mac: Mac) {
    match next {
        PROTO_ICMPV6 => handle_icmp6(src, dst, payload, src_mac),
        PROTO_UDP => super::udp::handle6(src, payload),
        PROTO_TCP => super::tcp::handle(IpAddr::V6(src), IpAddr::V6(dst), payload),
        _ => {}
    }
}

fn handle_icmp6(src: Ipv6, dst: Ipv6, msg: &[u8], src_mac: Mac) {
    if msg.len() < 4 || pseudo_checksum(src, dst, PROTO_ICMPV6, msg) != 0 {
        return;
    }
    match msg[0] {
        ICMP6_NS if msg.len() >= 24 => {
            let mut target = [0u8; 16];
            target.copy_from_slice(&msg[8..24]);
            if is_local(target) {
                let mut na = alloc::vec![0u8; 8 + 16 + 8];
                na[0] = ICMP6_NA;
                na[4] = 0x60; // Solicited + Override
                na[8..24].copy_from_slice(&target);
                na[24] = OPT_TARGET_MAC;
                na[25] = 1;
                na[26..32].copy_from_slice(&mac());
                let reply_dst = if src == [0u8; 16] {
                    // DAD-запрос: ответ на all-nodes multicast.
                    let mut all = [0u8; 16];
                    all[0] = 0xff;
                    all[1] = 0x02;
                    all[15] = 1;
                    all
                } else {
                    src
                };
                let sum = pseudo_checksum(target, reply_dst, PROTO_ICMPV6, &na);
                na[2..4].copy_from_slice(&sum.to_be_bytes());
                let dst_mac = if is_multicast(reply_dst) { multicast_mac(reply_dst) } else { src_mac };
                send_from(target, reply_dst, dst_mac, PROTO_ICMPV6, &na);
            }
        }
        ICMP6_NA if msg.len() >= 24 => {
            let mut target = [0u8; 16];
            target.copy_from_slice(&msg[8..24]);
            let mut off = 24;
            while off + 8 <= msg.len() {
                let (kind, olen) = (msg[off], msg[off + 1] as usize * 8);
                if olen == 0 {
                    break;
                }
                if kind == OPT_TARGET_MAC && olen >= 8 {
                    let m: Mac = [msg[off + 2], msg[off + 3], msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]];
                    if is_local(target) && m != mac() {
                        crate::log_warn!("ipv6: DAD conflict for {} (mac {})", addr_str(target), super::mac_str(&m));
                    } else {
                        remember(target, m);
                    }
                    break;
                }
                off += olen;
            }
        }
        ICMP6_ECHO_REQUEST if msg.len() >= 8 && is_local(dst) => {
            remember(src, src_mac);
            let mut reply = msg.to_vec();
            reply[0] = ICMP6_ECHO_REPLY;
            reply[2] = 0;
            reply[3] = 0;
            let sum = pseudo_checksum(dst, src, PROTO_ICMPV6, &reply);
            reply[2..4].copy_from_slice(&sum.to_be_bytes());
            send_packet(src, PROTO_ICMPV6, &reply);
        }
        ICMP6_ECHO_REPLY if msg.len() >= 8 => {
            remember(src, src_mac);
            let id = u16::from_be_bytes([msg[4], msg[5]]);
            let seq = u16::from_be_bytes([msg[6], msg[7]]);
            ECHO.lock().push_back((id, seq));
        }
        134 => handle_ra(src, src_mac, msg),
        _ => {}
    }
}

/// SLAAC/DHCPv6 по Router Advertisement. Решение по префиксу принимает
/// машина состояния адреса: повторный RA того же префикса сохраняет адрес
/// DHCPv6 (обновляя lifetimes SLAAC-кандидата), смена префикса честно
/// перенумеровывает на новый SLAAC и сбрасывает DHCPv6.
fn handle_ra(src: Ipv6, src_mac: Mac, msg: &[u8]) {
    let Some(ra) = abi::net::parse_router_advert(msg) else { return };
    remember(src, src_mac);
    RA_SEEN.store(true, Ordering::Release);
    if let Some((prefix, plen, valid, preferred)) = ra.prefix {
        if plen == 64 {
            // SLAAC-адрес = префикс/64 + EUI-64 из MAC.
            let ll = link_local();
            let mut slaac = prefix;
            slaac[8..16].copy_from_slice(&ll[8..16]);
            let outcome = ADDR_STATE.lock().on_ra_prefix(
                prefix,
                plen,
                slaac,
                valid,
                preferred,
                crate::time::ticks(),
                crate::time::HZ,
            );
            match outcome.kind {
                RaOutcomeKind::AdoptedSlaac => {
                    crate::log_ok!(
                        "ipv6: SLAAC address {} (valid {}s)",
                        addr_str(outcome.addr),
                        valid
                    );
                }
                RaOutcomeKind::RefreshedSlaac => {
                    // Обычный периодический RA: lifetimes обновлены молча.
                }
                RaOutcomeKind::KeptDhcp6 => {
                    if !RA_KEPT_LOGGED.swap(true, Ordering::Relaxed) {
                        crate::log_ok!(
                            "ipv6: RA refresh, keeping DHCPv6 address {} (SLAAC valid {}s)",
                            addr_str(outcome.addr),
                            valid
                        );
                    }
                }
                RaOutcomeKind::Renumbered => {
                    RA_KEPT_LOGGED.store(false, Ordering::Relaxed);
                    crate::log_warn!(
                        "ipv6: RA prefix changed, SLAAC address {} (valid {}s), DHCPv6 reset",
                        addr_str(outcome.addr),
                        valid
                    );
                }
            }
            if outcome.addr_changed {
                ns(outcome.addr, true); // DAD-проба; конфликт ловит NA-обработчик
            }
        } else {
            crate::log_warn!("ipv6: RA prefix /{} not /64, SLAAC skipped", plen);
        }
    }
    // M-флаг: старт только из «нет» — повторный RA готовую аренду не
    // перезапускает, а после перенумерации состояние сброшено и тот же
    // RA честно запускает DHCPv6 заново.
    if ra.managed && ADDR_STATE.lock().start_dhcp6() {
        crate::log_ok!("ipv6: RA managed flag, starting DHCPv6");
        dhcp6_send(1, None);
    }
}

/// Router Solicitation на ff02::2 с link-local источника.
fn send_rs() {
    let mut msg = alloc::vec![0u8; 8 + 8];
    msg[0] = ICMP6_RS;
    msg[8] = OPT_SOURCE_MAC;
    msg[9] = 1;
    msg[10..16].copy_from_slice(&mac());
    let mut all_routers = [0u8; 16];
    all_routers[0] = 0xff;
    all_routers[1] = 0x02;
    all_routers[15] = 2;
    let src = link_local();
    let sum = pseudo_checksum(src, all_routers, PROTO_ICMPV6, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    send_from(src, all_routers, multicast_mac(all_routers), PROTO_ICMPV6, &msg);
}

/// Старт IPv6-конфигурации из netd: RS (дальше — `tick` повторы).
pub fn start() {
    RS_SENT.store(1, Ordering::Relaxed);
    RS_NEXT.store(crate::time::ticks() + crate::time::ms_to_ticks(4000), Ordering::Relaxed);
    send_rs();
}

/// Периодика из netd: повторы RS (до RA, максимум 3), истечение SLAAC
/// по valid lifetime и повторы DHCPv6.
pub fn tick() {
    let now = crate::time::ticks();
    if !RA_SEEN.load(Ordering::Relaxed)
        && RS_SENT.load(Ordering::Relaxed) > 0
        && RS_SENT.load(Ordering::Relaxed) < 3
        && now >= RS_NEXT.load(Ordering::Relaxed)
    {
        RS_SENT.fetch_add(1, Ordering::Relaxed);
        RS_NEXT.store(now + crate::time::ms_to_ticks(4000), Ordering::Relaxed);
        send_rs();
    }
    // Lifetimes не только обновляются повторными RA, но и честно истекают:
    // текущий SLAAC-адрес откатывается на статический, кандидат при живом
    // адресе DHCPv6 просто забывается.
    match ADDR_STATE.lock().expire_slaac(now, OUR_ADDR) {
        Some(true) => {
            crate::log_warn!(
                "ipv6: SLAAC valid lifetime expired, back to static {}",
                addr_str(OUR_ADDR)
            );
        }
        Some(false) => {
            crate::log_warn!("ipv6: SLAAC candidate expired, keeping DHCPv6 address");
        }
        None => {}
    }
    let state = ADDR_STATE.lock().dhcp6_state;
    if (state == 1 || state == 2) && now >= DHCP6_NEXT.load(Ordering::Relaxed) {
        dhcp6_send(if state == 1 { 1 } else { 3 }, None);
    }
}

// ─── DHCPv6 (RFC 8415, IA_NA) ────────────────────────────────────────────

const DHCP6_CLIENT_PORT: u16 = 546;
const DHCP6_SERVER_PORT: u16 = 547;

/// Собирает и шлёт Solicit (type 1) или Request (type 3, с адресом из
/// Advertise) на ff02::1:2. UDP-сегмент собирается здесь: сокетного
/// контекста у ядра нет, а контрольная сумма IPv6 обязательна.
fn dhcp6_send(kind: u8, addr: Option<Ipv6>) {
    let xid = DHCP6_XID.fetch_add(1, Ordering::Relaxed) as u32 & 0xFF_FFFF;
    let mut msg = alloc::vec![kind, (xid >> 16) as u8, (xid >> 8) as u8, xid as u8];
    // Client Identifier (DUID-LL): type 3, hw 1, MAC.
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&10u16.to_be_bytes());
    msg.extend_from_slice(&3u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&mac());
    // IA_NA: IAID=1, T1/T2=0, внутри IAADDR если адрес уже предложен.
    let iaaddr_len = if addr.is_some() { 4 + 24 } else { 0 };
    msg.extend_from_slice(&3u16.to_be_bytes());
    msg.extend_from_slice(&((12 + iaaddr_len) as u16).to_be_bytes());
    msg.extend_from_slice(&1u32.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    if let Some(a) = addr {
        msg.extend_from_slice(&5u16.to_be_bytes());
        msg.extend_from_slice(&24u16.to_be_bytes());
        msg.extend_from_slice(&a);
        msg.extend_from_slice(&3600u32.to_be_bytes());
        msg.extend_from_slice(&7200u32.to_be_bytes());
    }
    // Elapsed Time + Option Request (DNS).
    msg.extend_from_slice(&8u16.to_be_bytes());
    msg.extend_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&6u16.to_be_bytes());
    msg.extend_from_slice(&2u16.to_be_bytes());
    msg.extend_from_slice(&23u16.to_be_bytes());

    let mut all_servers = [0u8; 16];
    all_servers[0] = 0xff;
    all_servers[1] = 0x02;
    all_servers[11] = 0x01;
    all_servers[15] = 0x02;
    let src = link_local();
    let mut seg = alloc::vec![0u8; 8 + msg.len()];
    seg[0..2].copy_from_slice(&DHCP6_CLIENT_PORT.to_be_bytes());
    seg[2..4].copy_from_slice(&DHCP6_SERVER_PORT.to_be_bytes());
    seg[4..6].copy_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
    seg[8..].copy_from_slice(&msg);
    let sum = pseudo_checksum(src, all_servers, PROTO_UDP, &seg);
    seg[6..8].copy_from_slice(&if sum == 0 { 0xFFFF } else { sum }.to_be_bytes());
    send_from(src, all_servers, multicast_mac(all_servers), PROTO_UDP, &seg);
    DHCP6_NEXT.store(crate::time::ticks() + crate::time::ms_to_ticks(4000), Ordering::Relaxed);
}

/// Ответ DHCPv6-сервера (UDP на порт 546, из udp::handle6).
pub fn dhcp6_handle(msg: &[u8]) {
    let Some(addr) = abi::net::parse_dhcpv6_addr(msg) else { return };
    match msg.first().copied() {
        // Переходы состояния и запись адреса — под тем же замком, что и
        // решение RA: источник адреса не может разойтись с самим адресом.
        Some(2) if ADDR_STATE.lock().on_dhcp6_advertise() => {
            dhcp6_send(3, Some(addr));
        }
        Some(7) if ADDR_STATE.lock().on_dhcp6_reply(addr) => {
            RA_KEPT_LOGGED.store(false, Ordering::Relaxed);
            crate::log_ok!("ipv6: DHCPv6 address {}", addr_str(addr));
            ns(addr, true);
        }
        _ => {}
    }
}

/// Очередь идентификаторов полученных echo-ответов.
static ECHO: SpinLock<alloc::collections::VecDeque<(u16, u16)>> =
    SpinLock::new("icmp6-echo", alloc::collections::VecDeque::new());

/// Один ICMPv6 echo-запрос; `true` — пришёл ответ с тем же seq.
pub fn ping(ip: Ipv6, seq: u16, timeout_ms: u64) -> bool {
    let id = (crate::scheduler::current_pid() & 0xFFFF) as u16;
    let mut msg = alloc::vec![0u8; 8 + 8];
    msg[0] = ICMP6_ECHO_REQUEST;
    msg[4..6].copy_from_slice(&id.to_be_bytes());
    msg[6..8].copy_from_slice(&seq.to_be_bytes());
    msg[8..].copy_from_slice(b"COS ping");
    let src = if is_local(ip) { ip } else { our_addr() };
    let sum = pseudo_checksum(src, ip, PROTO_ICMPV6, &msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    if !send_packet(ip, PROTO_ICMPV6, &msg) {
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
