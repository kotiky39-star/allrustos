//! WP1.4: сетевой стек — Ethernet, ARP, IPv4, ICMP, UDP и сокеты.
//!
//! Драйвер — [`e1000`] (Intel 82540EM). Кадры принимаются опросом RX-кольца
//! (`poll`), разбираются здесь и передаются в [`arp`]/[`ipv4`]. Исходящие
//! пакеты проходят через ARP-резолвер (`arp::resolve`) и [`send_ethernet`].
//!
//! Адресация QEMU user-mode сети по умолчанию: гость 10.0.2.15/24, шлюз
//! 10.0.2.2, DNS 10.0.2.3; WP7.2 получает те же параметры по DHCP.

pub mod arp;
pub mod dhcp;
pub mod dns;
pub mod e1000;
pub mod icmp;
pub mod ipv4;
pub mod ipv6;
pub mod socket;
pub mod tcp;
pub mod udp;
pub mod virtio_net;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::sync::SpinLock;

/// MAC-адрес.
pub type Mac = [u8; 6];
/// IPv4-адрес в сетевом порядке.
pub type Ipv4 = [u8; 4];

/// Текущие IPv4-настройки (их меняет DHCP).
#[derive(Clone, Copy)]
pub struct Config {
    pub ip: Ipv4,
    pub netmask: Ipv4,
    pub gateway: Ipv4,
    pub dns: Ipv4,
}

/// Настройки QEMU user-mode до DHCP (и запасной вариант без него).
pub const DEFAULT_CONFIG: Config = Config {
    ip: [10, 0, 2, 15],
    netmask: [255, 255, 255, 0],
    gateway: [10, 0, 2, 2],
    dns: [10, 0, 2, 3],
};

static CONFIG: SpinLock<Config> = SpinLock::new("net-config", DEFAULT_CONFIG);

/// Копия настроек: замок отпускается до любых сетевых операций.
pub fn config() -> Config {
    *CONFIG.lock()
}

/// Применяет новые настройки (DHCP).
pub fn set_config(c: Config) {
    *CONFIG.lock() = c;
}

/// Наш текущий адрес.
pub fn ip() -> Ipv4 {
    config().ip
}

/// Шлюз по умолчанию.
pub fn gateway() -> Ipv4 {
    config().gateway
}

pub const BROADCAST_MAC: Mac = [0xFF; 6];

pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_ARP: u16 = 0x0806;
/// WP7.7: IPv6.
pub const ETH_IPV6: u16 = abi::net::ETH_IPV6;

static READY: AtomicBool = AtomicBool::new(false);
/// Драйвер сети: 0 — нет, 1 — e1000, 2 — virtio-net (WP7.6).
static BACKEND: AtomicU8 = AtomicU8::new(0);

/// Инициализирует драйвер. `false` — сетевого устройства не найдено.
pub fn init() -> bool {
    if !crate::hardware_shell::devices_allowed() { return false; }
    if e1000::init() {
        BACKEND.store(1, Ordering::Relaxed);
        // WP7.4: прерывания RX/TX на BSP (MSI или INTx через IOAPIC); без них
        // остаётся опрос из `netd`.
        match e1000::enable_irq() {
            Ok((vendor, device, e1000::IrqMode::Msi)) => crate::log_ok!(
                "msi: E1000 {:04x}:{:04x} -> vector {:#x} on APIC {}",
                vendor,
                device,
                crate::interrupts::VECTOR_E1000,
                crate::interrupts::apic::id()
            ),
            Ok((vendor, device, e1000::IrqMode::Intx(line))) => crate::log_ok!(
                "irq: E1000 {:04x}:{:04x} -> IOAPIC GSI {} (INTx)",
                vendor,
                device,
                line
            ),
            Err(e) => crate::log_warn!("irq: E1000: {}", e),
        }
    } else if virtio_net::init() {
        BACKEND.store(2, Ordering::Relaxed);
    } else {
        return false;
    }
    READY.store(true, Ordering::Relaxed);
    true
}

/// Готов ли стек.
pub fn is_ready() -> bool {
    READY.load(Ordering::Relaxed)
}

/// Наш MAC.
pub fn mac() -> Mac {
    match BACKEND.load(Ordering::Relaxed) {
        1 => e1000::mac().unwrap_or([0; 6]),
        2 => virtio_net::mac(),
        _ => [0; 6],
    }
}

/// Текстовое представление IPv4.
pub fn ip_str(ip: Ipv4) -> String {
    alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Разбирает `a.b.c.d`.
pub fn parse_ip(s: &str) -> Option<Ipv4> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.split('.') {
        if n >= 4 {
            return None;
        }
        out[n] = part.parse::<u8>().ok()?;
        n += 1;
    }
    (n == 4).then_some(out)
}

/// Собирает Ethernet-кадр и отдаёт драйверу.
pub fn send_ethernet(dst: Mac, ethertype: u16, payload: &[u8]) -> bool {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&mac());
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    match BACKEND.load(Ordering::Relaxed) {
        2 => virtio_net::transmit(&frame),
        _ => e1000::transmit(&frame),
    }
}

/// Обрабатывает все принятые кадры.
pub fn poll() {
    match BACKEND.load(Ordering::Relaxed) {
        2 => {
            for frame in virtio_net::poll() {
                handle_frame(&frame);
            }
        }
        _ => {
            for frame in e1000::poll() {
                handle_frame(&frame);
            }
        }
    }
}

fn handle_frame(frame: &[u8]) {
    if frame.len() < 14 {
        return;
    }
    let dst: Mac = frame[0..6].try_into().unwrap_or([0; 6]);
    let src: Mac = frame[6..12].try_into().unwrap_or([0; 6]);
    let our = mac();
    // Наш MAC, broadcast или multicast (бит 0 младшего байта).
    if dst != our && dst != BROADCAST_MAC && dst[0] & 1 == 0 {
        return;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let payload = &frame[14..];
    match ethertype {
        ETH_ARP => arp::handle(payload),
        ETH_IPV4 => ipv4::handle(payload, src),
        ETH_IPV6 => ipv6::handle(payload, src),
        _ => {}
    }
}

/// Отправляет IPv4-пакет (разрешает MAC получателя через ARP).
pub fn send_ipv4(dst: Ipv4, proto: u8, payload: &[u8]) -> bool {
    let Some(mac) = arp::resolve(dst) else { return false };
    let mut pkt = ipv4::build(dst, proto, payload);
    if pkt.is_empty() {
        return false;
    }
    let ok = send_ethernet(mac, ETH_IPV4, &pkt);
    pkt.clear();
    ok
}

/// Быстрый самотест: ARP + ICMP echo до шлюза.
pub fn self_test() -> Result<String, &'static str> {
    if !is_ready() {
        return Err("net: no network device");
    }
    let gw = gateway();
    if arp::resolve(gw).is_none() {
        let (rx, tx, errs) = e1000::stats();
        let (rdh, rdt) = e1000::ring_state();
        crate::log_warn!("net: ARP fail (rx {} tx {} err {} RDH {} RDT {})", rx, tx, errs, rdh, rdt);
        return Err("net: no ARP reply from gateway");
    }
    for seq in 1..=3u16 {
        if icmp::ping(gw, seq, 700) {
            return Ok(alloc::format!(
                "net: ICMP echo reply from {} (seq {}, MAC {})",
                ip_str(gw),
                seq,
                mac_str(&mac())
            ));
        }
    }
    Err("net: no ICMP echo reply")
}

/// `aa:bb:cc:dd:ee:ff`.
pub fn mac_str(m: &Mac) -> String {
    alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
}

/// Сетевая задача: DHCP (WP7.2), самотест, затем непрерывный разбор RX-кольца.
pub extern "C" fn netd(_arg: u64) {
    // QEMU e1000 открывает очередь RX через ~1 с после записи RCTL.
    crate::time::sleep_ms(1300);
    if let Err(e) = dhcp::configure(5000) {
        crate::log_warn!("{}", e);
    }
    match self_test() {
        Ok(msg) => crate::log_ok!("{}", msg),
        Err(e) => crate::log_warn!("{}", e),
    }
    loop {
        poll();
        dhcp::tick();
        tcp::tick();
        if e1000::irq_enabled() {
            // WP7.4: спим до прерывания; условие проверяется под замком
            // планировщика, обработчик будит под тем же замком (INV-12).
            let seen = e1000::irq_count();
            crate::scheduler::wait_on(e1000::wait_key(), || e1000::irq_count() == seen);
        } else {
            crate::time::sleep_ms(10);
        }
    }
}
