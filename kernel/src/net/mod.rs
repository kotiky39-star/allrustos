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
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sync::SpinLock;

/// MAC-адрес.
pub type Mac = [u8; 6];
/// IPv4-адрес в сетевом порядке.
pub type Ipv4 = [u8; 4];

/// 15.5 row15: адрес любого семейства для сокетов UDP/TCP.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IpAddr {
    V4(Ipv4),
    V6([u8; 16]),
}

impl IpAddr {
    pub fn is_v6(self) -> bool {
        matches!(self, IpAddr::V6(_))
    }
}

/// Текущие IPv4-настройки (их меняет DHCP).
#[derive(Clone, Copy)]
pub struct Config {
    pub ip: Ipv4,
    pub netmask: Ipv4,
    pub gateway: Ipv4,
    pub dns: Ipv4,
    /// Резервный DNS-сервер из DHCP (опция 6, второй адрес); 0 — нет.
    pub dns2: Ipv4,
}

/// Настройки QEMU user-mode до DHCP (и запасной вариант без него).
pub const DEFAULT_CONFIG: Config = Config {
    ip: [10, 0, 2, 15],
    netmask: [255, 255, 255, 0],
    gateway: [10, 0, 2, 2],
    dns: [10, 0, 2, 3],
    dns2: [0; 4],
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

// ─── WP9.6.1: vtable бэкенда сети ─────────────────────────────────────────
// `net` больше не знает драйверов напрямую: зарегистрированный бэкенд
// (указатели transmit/poll/mac/link/stats, ключ ожидания и счётчик IRQ,
// обработчик прерывания) — единственный путь кадров, ожидания netd и
// диспетчера прерываний. Оба встроенных драйвера (e1000, virtio-net)
// регистрируются через него сразу (AP-2: vtable без потребителя нет).
// Указатель на vtable атомарный (INV-1: обработчик IRQ без замков).
// WP9.6.2: смена указателя при живом устройстве — только через
// stop/start встроенного e1000 (backend_down до маски IRQ и quiesce DMA,
// регистрация обратно после повторного init колец). Решения Максима
// (автозагрузка e1000.ko, объём драйверного ABI) не предрешены: это
// 9.6.3/9.6.4, драйвер остаётся встроенным.

/// Vtable зарегистрированного сетевого бэкенда.
pub struct Backend {
    pub name: &'static str,
    pub transmit: fn(&[u8]) -> bool,
    pub poll: fn() -> Vec<Vec<u8>>,
    pub mac: fn() -> Mac,
    pub link_up: fn() -> bool,
    /// (rx, tx, errors) для диагностики.
    pub stats: fn() -> (u64, u64, u64),
    /// Ключ ожидания netd и счётчик IRQ (0/нет IRQ — опрос).
    pub wait_key: fn() -> u64,
    pub irq_count: fn() -> u64,
    pub irq_enabled: fn() -> bool,
    /// Обработчик прерывания: контекст IRQ, без замков и печати (INV-1).
    pub on_irq: fn(),
    /// Линия INTx, если драйвер на ней сидит.
    pub irq_line: fn() -> Option<u8>,
}

/// Адрес зарегистрированной vtable (0 — бэкенда нет).
static BACKEND: AtomicU64 = AtomicU64::new(0);

fn backend() -> Option<&'static Backend> {
    let addr = BACKEND.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    // SAFETY: адрес записан register_backend из &'static Backend и
    // никогда не освобождается (vtable — статическая константа).
    Some(unsafe { &*(addr as *const Backend) })
}

/// Регистрация бэкенда: единственный путь включения драйвера в стек.
fn register_backend(b: &'static Backend) {
    BACKEND.store(b as *const Backend as u64, Ordering::Release);
    READY.store(true, Ordering::Release);
    crate::log_ok!("net: backend {} (builtin)", b.name);
}

/// WP9.6.2: снять бэкенд со стека до остановки устройства. После этого
/// `send_ethernet` возвращает false, `poll` ничего не делает, ping честно
/// отвечает «no network device», а netd просыпается и переходит на опрос
/// без бэкенда (сон 10 мс). Конфиг IP/DHCP сохраняется, ARP-кэш сбрасывается.
fn backend_down() {
    if let Some(b) = backend() {
        let key = (b.wait_key)();
        BACKEND.store(0, Ordering::Release);
        READY.store(false, Ordering::Release);
        arp::flush();
        if key != 0 {
            // Разбудить netd из сна по IRQ: дальше он спит опросом.
            crate::scheduler::wake_on(key);
        }
    }
}

/// WP9.6.2: остановить встроенный e1000 (quiesce DMA, освобождение колец).
/// virtio-net stop/start не поддерживает — честный отказ, сеть не трогается.
pub fn stop_e1000() -> Result<(), &'static str> {
    match backend_name() {
        Some("e1000") => {}
        Some("virtio-net") => {
            return Err("net: stop refused: backend is virtio-net, stop/start is e1000-only (WP9.6.2)");
        }
        Some(_) => return Err("net: stop refused: unknown backend, stop/start is e1000-only (WP9.6.2)"),
        None => return Err("net: stop refused: no network device"),
    }
    // Сначала снять бэкенд (новые кадры не пойдут в останавливаемое
    // устройство; уже вошедшие transmit/poll завершатся под замком NIC
    // или увидят отсутствие драйвера), затем quiesce самого устройства.
    backend_down();
    if e1000::stop() {
        crate::log_ok!("e1000: stopped, DMA quiesced");
        Ok(())
    } else {
        Err("net: e1000 stop incomplete: DMA not quiesced, ring frames leaked (see log)")
    }
}

/// WP9.6.2: поднять встроенный e1000 после stop: повторный init колец,
/// регистрация бэкенда обратно, размаскировка IRQ. Конфиг IP/DHCP
/// сохраняется как был до stop; ARP резолвится заново.
pub fn start_e1000() -> Result<(), &'static str> {
    match backend_name() {
        None => {}
        Some("virtio-net") => {
            return Err("net: start refused: backend is virtio-net, stop/start is e1000-only (WP9.6.2)");
        }
        Some(_) => return Err("net: start refused: backend already active"),
    }
    if !e1000::start() {
        return Err("net: e1000 start failed: device not found or ring allocation failed");
    }
    register_backend(&E1000_BACKEND);
    e1000::resume_irq();
    crate::log_ok!("e1000: restarted");
    // netd спит опросом без бэкенда — разбудить, чтобы сразу пошёл poll.
    crate::scheduler::wake_on(e1000::wait_key());
    Ok(())
}

/// WP9.6.2: stop+start встроенного e1000 одной командой; из остановленного
/// состояния — просто start.
pub fn restart_e1000() -> Result<(), &'static str> {
    if backend_name() == Some("e1000") {
        stop_e1000()?;
    }
    start_e1000()
}

/// Имя активного бэкенда (диагностика/status).
pub fn backend_name() -> Option<&'static str> {
    backend().map(|b| b.name)
}

/// Линк активного бэкенда (shell `net`).
pub fn link_up() -> bool {
    backend().is_some_and(|b| (b.link_up)())
}

/// Статистика активного бэкенда (shell `net`).
pub fn stats() -> (u64, u64, u64) {
    backend().map(|b| (b.stats)()).unwrap_or((0, 0, 0))
}

/// Счётчик IRQ активного бэкенда (диагностика shell).
pub fn irq_count() -> u64 {
    backend().map(|b| (b.irq_count)()).unwrap_or(0)
}

/// IRQ включён у активного бэкенда.
pub fn irq_enabled() -> bool {
    backend().is_some_and(|b| (b.irq_enabled)())
}

/// Диспетчер прерываний зовёт зарегистрированный обработчик (INV-1).
pub fn on_irq() {
    if let Some(b) = backend() {
        (b.on_irq)();
    }
}

/// Линия INTx активного бэкенда для диспетчера прерываний.
pub fn backend_irq_line() -> Option<u8> {
    backend().and_then(|b| (b.irq_line)())
}

fn e1000_mac() -> Mac {
    e1000::mac().unwrap_or([0; 6])
}

static E1000_BACKEND: Backend = Backend {
    name: "e1000",
    transmit: e1000::transmit,
    poll: e1000::poll,
    mac: e1000_mac,
    link_up: e1000::link_up,
    stats: e1000::stats,
    wait_key: e1000::wait_key,
    irq_count: e1000::irq_count,
    irq_enabled: e1000::irq_enabled,
    on_irq: e1000::on_irq,
    irq_line: e1000::irq_line,
};

static VIRTIO_BACKEND: Backend = Backend {
    name: "virtio-net",
    transmit: virtio_net::transmit,
    poll: virtio_net::poll,
    mac: virtio_net::mac,
    // 15.5 row15: legacy INTx, счётчики и статус линка — настоящие.
    link_up: virtio_net::link_up,
    stats: virtio_net::stats,
    wait_key: virtio_net::wait_key,
    irq_count: virtio_net::irq_count,
    irq_enabled: virtio_net::irq_enabled,
    on_irq: virtio_net::on_irq,
    irq_line: virtio_net::irq_line,
};

/// Инициализирует драйвер. `false` — сетевого устройства не найдено.
pub fn init() -> bool {
    if e1000::init() {
        register_backend(&E1000_BACKEND);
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
        register_backend(&VIRTIO_BACKEND);
        match virtio_net::enable_irq() {
            Ok(line) => crate::log_ok!("irq: virtio-net -> IOAPIC GSI {} (INTx)", line),
            Err(e) => crate::log_warn!("irq: virtio-net: {} (netd will poll)", e),
        }
    } else {
        return false;
    }
    true
}

/// Готов ли стек.
pub fn is_ready() -> bool {
    READY.load(Ordering::Relaxed)
}

/// Наш MAC.
pub fn mac() -> Mac {
    backend().map(|b| (b.mac)()).unwrap_or([0; 6])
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

// ─── 15.5 row15: локальная передача (loopback) IPv4/IPv6 ─────────────────
// Пакет самому себе не уходит в провод (ARP/NDP на свой адрес не ответит):
// кладётся в очередь, которую разбирает netd в `poll`. Очередь, а не прямая
// доставка, потому что отправитель может держать замок таблицы TCP, а
// доставка того же пакета берёт его снова. Постановка в очередь будит netd
// по ключу IRQ бэкенда: в простое netd спит до прерывания, и без пробуждения
// loopback ждал бы чужого кадра.
enum Loopback {
    V4 { src: Ipv4, proto: u8, payload: Vec<u8> },
    V6 { src: [u8; 16], dst: [u8; 16], next: u8, payload: Vec<u8> },
}

static LOOPBACK: SpinLock<alloc::collections::VecDeque<Loopback>> =
    SpinLock::new("net-loopback", alloc::collections::VecDeque::new());

/// Наш ли это IPv4-адрес (свой или 127.0.0.0/8).
pub fn is_local_v4(dst: Ipv4) -> bool {
    dst == ip() || dst[0] == 127
}

/// Разбудить netd вне прерывания устройства (loopback, смена бэкенда).
pub fn wake_netd() {
    if let Some(b) = backend().filter(|b| (b.irq_enabled)()) {
        crate::scheduler::wake_on((b.wait_key)());
    }
}

/// Поставить пакет самому себе в очередь loopback.
pub fn enqueue_loopback_v4(src: Ipv4, proto: u8, payload: &[u8]) {
    LOOPBACK.lock().push_back(Loopback::V4 { src, proto, payload: payload.to_vec() });
    wake_netd();
}

/// Поставить IPv6-пакет самому себе в очередь loopback.
pub fn enqueue_loopback_v6(src: [u8; 16], dst: [u8; 16], next: u8, payload: &[u8]) {
    LOOPBACK.lock().push_back(Loopback::V6 { src, dst, next, payload: payload.to_vec() });
    wake_netd();
}

/// Собирает Ethernet-кадр и отдаёт драйверу.
pub fn send_ethernet(dst: Mac, ethertype: u16, payload: &[u8]) -> bool {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&mac());
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    backend().is_some_and(|b| (b.transmit)(&frame))
}

/// Обрабатывает все принятые кадры и очередь loopback. Доставка loopback
/// может породить ответы (TCP ACK/SYN-ACK) — крутимся, пока есть прогресс,
/// но с пределом, чтобы один poll не монополизировал netd.
pub fn poll() {
    for _ in 0..1024 {
        let mut progress = false;
        if let Some(b) = backend() {
            for frame in (b.poll)() {
                handle_frame(&frame);
                progress = true;
            }
        }
        let packet = LOOPBACK.lock().pop_front();
        if let Some(packet) = packet {
            progress = true;
            match packet {
                Loopback::V4 { src, proto, payload } => match proto {
                    abi::net::PROTO_ICMP => icmp::handle(src, mac(), &payload),
                    abi::net::PROTO_UDP => udp::handle(src, &payload),
                    abi::net::PROTO_TCP => tcp::handle(IpAddr::V4(src), IpAddr::V4(src), &payload),
                    _ => {}
                },
                Loopback::V6 { src, dst, next, payload } => {
                    ipv6::handle_payload(src, dst, next, &payload, mac());
                }
            }
        }
        if !progress {
            break;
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
    if is_local_v4(dst) {
        // Источник — тот же локальный адрес: ответ уйдёт на него же.
        enqueue_loopback_v4(dst, proto, payload);
        return true;
    }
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
        let (rx, tx, errs) = backend().map(|b| (b.stats)()).unwrap_or((0, 0, 0));
        crate::log_warn!(
            "net: ARP fail (backend {} rx {} tx {} err {})",
            backend_name().unwrap_or("none"),
            rx,
            tx,
            errs
        );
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
    // 15.5 row15: SLAAC/DHCPv6 — RS; RA придёт прерыванием, повторы в tick.
    ipv6::start();
    loop {
        poll();
        dhcp::tick();
        tcp::tick();
        ipv6::tick();
        if let Some(b) = backend().filter(|b| (b.irq_enabled)()) {
            // WP7.4: спим до прерывания бэкенда; условие проверяется под
            // замком планировщика, обработчик будит под тем же замком
            // (INV-12). Ключ и счётчик — из vtable (WP9.6.1).
            let seen = (b.irq_count)();
            // WP9.6.2: условие включает живость бэкенда — если stop снял
            // его между проверкой выше и сном, netd не заснёт до IRQ,
            // которого уже не будет (маска в e1000::stop).
            // Строка 14: дедлайн 500 мс — dhcp::tick (продление аренды по
            // T1) и tcp::tick (ретрансмиссии) обязаны бежать и в простое,
            // а не только по входящим кадрам; без него короткая аренда в
            // тишине истекала вместо продления.
            let deadline = crate::time::ticks() + crate::time::ms_to_ticks(500);
            crate::scheduler::wait_on_timeout((b.wait_key)(), deadline, || {
                (b.irq_count)() == seen && backend().is_some() && (b.irq_enabled)()
            });
        } else {
            // Нет бэкенда (WP9.6.2 stop) или бэкенд без IRQ (virtio-net):
            // опросный сон; poll() без бэкенда — пустая операция.
            crate::time::sleep_ms(10);
        }
    }
}
