//! WP7.2: DHCP-клиент (RFC 2131) — DISCOVER/OFFER/REQUEST/ACK и продление аренды.
//!
//! Строка 14 реестра 15.5: NAK сразу перезапускает выбор адреса (раньше
//! клиент зависал в Init до таймаута), из опции 6 берутся два DNS-сервера
//! (основной и резервный), продление по T1 логируется отдельно. Ограничения:
//! DECLINE/проверки конфликта адреса нет, при NAK/истечении аренды старый
//! конфиг не сбрасывается до нового ACK, второй маршрутизатор не берётся.
//!
//! Сервер QEMU user-mode (slirp) слушает порт 67, клиент — 68. До аренды
//! источник адреса 0.0.0.0, получатель 255.255.255.255 (флаг broadcast в
//! BOOTP); после аренды продление идёт unicast серверу-арендодателю по T1,
//! после T2 (или конца аренды) клиент начинает выбор заново.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync::SpinLock;
use crate::time;

use abi::net::{DHCP_MAGIC as MAGIC, parse_dhcp_reply};

use super::{Config, DEFAULT_CONFIG, Ipv4, udp};

/// Порт DHCP-сервера.
pub const SERVER_PORT: u16 = 67;
/// Порт DHCP-клиента.
pub const CLIENT_PORT: u16 = 68;

const DHCPDISCOVER: u8 = 1;
const DHCPOFFER: u8 = 2;
const DHCPREQUEST: u8 = 3;
const DHCPACK: u8 = 5;
const DHCPNAK: u8 = 6;

const ANY: Ipv4 = [0; 4];
const BROADCAST: Ipv4 = [255; 4];
const NO_IP: Ipv4 = [0; 4];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Init,
    Selecting,
    Requesting,
    Bound,
    Renewing,
}

#[derive(Clone, Copy)]
struct State {
    xid: u32,
    phase: Phase,
    /// Подтверждённый (или предложенный) адрес.
    offered: Ipv4,
    server: Ipv4,
    netmask: Ipv4,
    router: Ipv4,
    dns: Ipv4,
    dns2: Ipv4,
    lease_ms: u64,
    t1_ms: u64,
    t2_ms: u64,
    bound_at: u64,
    last_send: u64,
}

impl State {
    const fn new() -> Self {
        State {
            xid: 0,
            phase: Phase::Init,
            offered: NO_IP,
            server: NO_IP,
            netmask: DEFAULT_CONFIG.netmask,
            router: NO_IP,
            dns: NO_IP,
            dns2: NO_IP,
            lease_ms: 0,
            t1_ms: 0,
            t2_ms: 0,
            bound_at: 0,
            last_send: 0,
        }
    }
}

static STATE: SpinLock<State> = SpinLock::new("dhcp", State::new());
static NEXT_XID: AtomicU32 = AtomicU32::new(0x434F_5301);

fn new_xid() -> u32 {
    NEXT_XID.fetch_add(1, Ordering::Relaxed)
}

/// Число единиц в маске (24 для 255.255.255.0).
fn prefix(mask: Ipv4) -> u32 {
    mask.iter().map(|b| u32::from(b.count_ones())).sum()
}

/// Собирает BOOTP-запрос с опциями DHCP.
fn packet(xid: u32, msg_type: u8, ciaddr: Ipv4, requested: Option<(Ipv4, Ipv4)>) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // htype: Ethernet
    p[2] = 6; // hlen
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // flags: broadcast
    p[12..16].copy_from_slice(&ciaddr);
    let m = super::mac();
    p[28..34].copy_from_slice(&m);
    p[236..240].copy_from_slice(&MAGIC.to_be_bytes());
    p.push(53);
    p.push(1);
    p.push(msg_type);
    if let Some((ip, server)) = requested {
        p.extend_from_slice(&[50, 4]);
        p.extend_from_slice(&ip);
        p.extend_from_slice(&[54, 4]);
        p.extend_from_slice(&server);
    }
    // Список запрашиваемых параметров: маска, маршрутизатор, DNS, аренда.
    p.extend_from_slice(&[55, 4, 1, 3, 6, 51]);
    p.extend_from_slice(&[12, 3]);
    p.extend_from_slice(b"cos");
    p.extend_from_slice(&[61, 7, 1]);
    p.extend_from_slice(&m);
    p.push(255);
    p
}

#[derive(Clone, Copy)]
enum Action {
    Discover(u32),
    Request(u32, Ipv4, Ipv4),
    Renew(u32, Ipv4, Ipv4),
}

fn run(action: Action) {
    match action {
        Action::Discover(xid) => {
            let p = packet(xid, DHCPDISCOVER, ANY, None);
            udp::send_from(ANY, BROADCAST, SERVER_PORT, CLIENT_PORT, &p);
        }
        Action::Request(xid, ip, server) => {
            let p = packet(xid, DHCPREQUEST, ANY, Some((ip, server)));
            udp::send_from(ANY, BROADCAST, SERVER_PORT, CLIENT_PORT, &p);
        }
        Action::Renew(xid, ip, server) => {
            // Аренда уже есть: источник и ciaddr — наш адрес; unicast серверу,
            // а если сервер неизвестен, broadcast.
            let p = packet(xid, DHCPREQUEST, ip, None);
            let dst = if server == NO_IP { BROADCAST } else { server };
            udp::send_from(ip, dst, SERVER_PORT, CLIENT_PORT, &p);
        }
    }
}

/// Запускает выбор адреса и возвращает его после ACK (или ошибку по таймауту).
pub fn configure(timeout_ms: u64) -> Result<(), &'static str> {
    let xid = new_xid();
    {
        let mut st = STATE.lock();
        st.xid = xid;
        st.phase = Phase::Selecting;
        st.last_send = time::uptime_ms();
    }
    run(Action::Discover(xid));
    let start = time::uptime_ms();
    loop {
        super::poll();
        if STATE.lock().phase == Phase::Bound {
            return Ok(());
        }
        if time::uptime_ms().wrapping_sub(start) >= timeout_ms {
            return Err("dhcp: no lease");
        }
        resend();
        time::sleep_ms(10);
    }
}

/// Повтор неподтверждённого запроса раз в секунду.
fn resend() {
    let now = time::uptime_ms();
    let action = {
        let mut st = STATE.lock();
        if now.wrapping_sub(st.last_send) < 1000 {
            return;
        }
        st.last_send = now;
        match st.phase {
            Phase::Selecting => Some(Action::Discover(st.xid)),
            Phase::Requesting => Some(Action::Request(st.xid, st.offered, st.server)),
            Phase::Renewing => Some(Action::Renew(st.xid, st.offered, st.server)),
            _ => None,
        }
    };
    if let Some(a) = action {
        run(a);
    }
}

/// Продление аренды: T1 → unicast REQUEST, T2/конец аренды → новый DISCOVER.
pub fn tick() {
    let now = time::uptime_ms();
    let action = {
        let mut st = STATE.lock();
        match st.phase {
            Phase::Bound if now >= st.bound_at.saturating_add(st.lease_ms) => {
                st.xid = new_xid();
                st.phase = Phase::Selecting;
                st.last_send = now;
                Some(Action::Discover(st.xid))
            }
            Phase::Bound if now >= st.bound_at.saturating_add(st.t1_ms) => {
                st.phase = Phase::Renewing;
                st.last_send = now;
                Some(Action::Renew(st.xid, st.offered, st.server))
            }
            Phase::Renewing if now >= st.bound_at.saturating_add(st.t2_ms) => {
                st.xid = new_xid();
                st.phase = Phase::Selecting;
                st.last_send = now;
                Some(Action::Discover(st.xid))
            }
            Phase::Selecting | Phase::Requesting | Phase::Renewing
                if now.wrapping_sub(st.last_send) >= 1000 =>
            {
                st.last_send = now;
                match st.phase {
                    Phase::Selecting => Some(Action::Discover(st.xid)),
                    Phase::Requesting => Some(Action::Request(st.xid, st.offered, st.server)),
                    _ => Some(Action::Renew(st.xid, st.offered, st.server)),
                }
            }
            _ => None,
        }
    };
    if let Some(a) = action {
        run(a);
    }
}

/// Разбирает ответ сервера (OFFER/ACK/NAK) с порта 67.
pub fn handle(data: &[u8]) {
    // Разбор BOOTP/опций — общий abi::net (хост-тесты и фаззер, 15.5/9);
    // здесь только фазовая машина аренды.
    let Some(reply) = parse_dhcp_reply(data) else { return };
    let xid = reply.xid;
    let yiaddr = reply.yiaddr;
    let msg_type = reply.msg_type;
    let server = reply.server;
    let netmask = reply.netmask;
    let router = reply.router;
    let dns = reply.dns;
    let dns2 = reply.dns2;
    let lease = reply.lease_s;
    let t1 = reply.t1_s;
    let t2 = reply.t2_s;

    let now = time::uptime_ms();
    let mut request: Option<Action> = None;
    let mut applied: Option<Config> = None;
    let mut renewed = false;
    let mut naked = false;
    {
        let mut st = STATE.lock();
        if st.xid != xid {
            return;
        }
        match msg_type {
            DHCPOFFER if st.phase == Phase::Selecting => {
                st.offered = yiaddr;
                st.server = server;
                if netmask != NO_IP {
                    st.netmask = netmask;
                }
                if router != NO_IP {
                    st.router = router;
                }
                if dns != NO_IP {
                    st.dns = dns;
                    st.dns2 = dns2;
                }
                let lease_ms = if lease > 0 { u64::from(lease) * 1000 } else { 3600_000 };
                st.lease_ms = lease_ms;
                st.t1_ms = if t1 > 0 { u64::from(t1) * 1000 } else { lease_ms / 2 };
                st.t2_ms = if t2 > 0 { u64::from(t2) * 1000 } else { lease_ms * 7 / 8 };
                st.phase = Phase::Requesting;
                st.last_send = now;
                request = Some(Action::Request(xid, yiaddr, server));
            }
            DHCPACK if matches!(st.phase, Phase::Requesting | Phase::Renewing) => {
                renewed = st.phase == Phase::Renewing;
                // В renewing ACK может не нести yiaddr — берём известный адрес.
                let ip = if yiaddr != NO_IP { yiaddr } else { st.offered };
                st.offered = ip;
                st.phase = Phase::Bound;
                st.bound_at = now;
                if netmask != NO_IP {
                    st.netmask = netmask;
                }
                if router != NO_IP {
                    st.router = router;
                }
                if dns != NO_IP {
                    st.dns = dns;
                    st.dns2 = dns2;
                }
                if lease > 0 {
                    let lease_ms = u64::from(lease) * 1000;
                    st.lease_ms = lease_ms;
                    st.t1_ms = if t1 > 0 { u64::from(t1) * 1000 } else { lease_ms / 2 };
                    st.t2_ms = if t2 > 0 { u64::from(t2) * 1000 } else { lease_ms * 7 / 8 };
                }
                applied = Some(Config {
                    ip,
                    netmask: st.netmask,
                    gateway: if st.router != NO_IP { st.router } else { DEFAULT_CONFIG.gateway },
                    dns: if st.dns != NO_IP { st.dns } else { DEFAULT_CONFIG.dns },
                    dns2: st.dns2,
                });
            }
            DHCPNAK => {
                // Отказ: не зависать в Init (configure/tick оттуда не
                // повторяются), а сразу начинать выбор заново с новым xid.
                // Старый конфиг до нового ACK не сбрасывается (ограничение).
                st.xid = new_xid();
                st.phase = Phase::Selecting;
                st.last_send = now;
                naked = true;
                request = Some(Action::Discover(st.xid));
            }
            _ => {}
        }
    }
    if naked {
        crate::log_warn!("dhcp: NAK, rediscovering");
    }
    if let Some(c) = applied {
        super::set_config(c);
        crate::log_ok!(
            "dhcp: lease{} {}/{} gw {} dns {} dns2 {}",
            if renewed { " renewed" } else { "" },
            super::ip_str(c.ip),
            prefix(c.netmask),
            super::ip_str(c.gateway),
            super::ip_str(c.dns),
            super::ip_str(c.dns2)
        );
    }
    if let Some(a) = request {
        run(a);
    }
}
