//! WP7.3 + реестр 15.5 строка 14: DNS-резолвер — A и AAAA.
//!
//! Запрос уходит из обычного UDP-сокета на порт 53; ответ разбирается с
//! учётом сжатия имён и доставляется сокету сетевым стеком (`netd`).
//! [`resolve_at`]/[`resolve6_at`] позволяют явно задать сервер и порт
//! (например, локальный DNS-ответчик хоста в смоук-тесте, чтобы `make test`
//! не зависел от внешнего DNS); обычный путь идёт по серверам из DHCP.
//!
//! Строка 14 добавила: тип AAAA, резервный сервер из DHCP (опция 6, второй
//! адрес) с переходом на него при молчании/ошибке основного, повторы
//! (два круга по серверам, явный сервер — три попытки, 600 мс на попытку)
//! и кэш положительных ответов по TTL записи (до 16 записей).
//!
//! Честные ограничения: ID запроса фиксированный, TCP-fallback при TC нет
//! (усечённый ответ — повод попробовать другой сервер), отрицательного
//! кэша нет, CNAME-цепочки не доразрешаются отдельным запросом (запись
//! нужного типа ищется в том же ответе), EDNS нет.

use alloc::string::String;
use alloc::vec::Vec;

use abi::net::{encode_dns_name, parse_dns_answer_typed};

use super::{Ipv4, config, socket};
use crate::sync::SpinLock;
use crate::time;

const DNS_PORT: u16 = 53;
/// Идентификатор запроса (ответ сверяется по нему).
const QUERY_ID: u16 = 0x434F;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
/// Таймаут одной попытки, мс.
const ATTEMPT_MS: u64 = 600;
/// Максимум записей кэша.
const CACHE_CAP: usize = 16;

struct CacheEntry {
    name: String,
    qtype: u16,
    addr: Vec<u8>,
    expires_ms: u64,
}

static CACHE: SpinLock<Vec<CacheEntry>> = SpinLock::new("dns-cache", Vec::new());

fn cache_get(name: &str, qtype: u16) -> Option<Vec<u8>> {
    let now = time::uptime_ms();
    let mut cache = CACHE.lock();
    cache.retain(|e| e.expires_ms > now);
    cache
        .iter()
        .find(|e| e.qtype == qtype && e.name.eq_ignore_ascii_case(name))
        .map(|e| e.addr.clone())
}

fn cache_put(name: &str, qtype: u16, addr: &[u8], ttl_s: u32) {
    if ttl_s == 0 {
        return;
    }
    let now = time::uptime_ms();
    let mut cache = CACHE.lock();
    cache.retain(|e| e.expires_ms > now && !(e.qtype == qtype && e.name.eq_ignore_ascii_case(name)));
    if cache.len() >= CACHE_CAP {
        cache.remove(0);
    }
    cache.push(CacheEntry {
        name: String::from(name),
        qtype,
        addr: addr.to_vec(),
        expires_ms: now + u64::from(ttl_s.min(300)) * 1000,
    });
}

/// Это ответ именно на наш запрос (пусть и с ошибкой/без нужной записи)?
fn is_our_response(data: &[u8]) -> bool {
    data.len() >= 12
        && u16::from_be_bytes([data[0], data[1]]) == QUERY_ID
        && u16::from_be_bytes([data[2], data[3]]) & 0x8000 != 0
}

/// Одна попытка: запрос серверу, ожидание до [`ATTEMPT_MS`].
fn attempt(id: u32, query: &[u8], qtype: u16, server: Ipv4, port: u16) -> Option<(Vec<u8>, u32)> {
    socket::send(id, server, port, query).ok()?;
    let deadline = time::uptime_ms() + ATTEMPT_MS;
    while time::uptime_ms() < deadline {
        time::sleep_ms(10);
        // Ответ принимается только от запрошенного сервера и порта.
        if let Some((src_ip, src_port, data)) = socket::recv(id)
            && src_ip == super::IpAddr::V4(server)
            && src_port == port
        {
            if let Some((addr, ttl)) = parse_dns_answer_typed(&data, QUERY_ID, qtype) {
                return Some((addr.to_vec(), ttl));
            }
            if is_our_response(&data) {
                // Сервер ответил, но адреса нет (ошибка/TC/пусто):
                // не ждать таймаут, а сразу пробовать следующий сервер.
                return None;
            }
        }
    }
    None
}

/// Резолвит имя по списку серверов с повторами; `(адрес, из кэша)`.
fn resolve_servers(
    name: &str,
    qtype: u16,
    servers: &[(Ipv4, u16)],
    rounds: usize,
) -> Result<(Vec<u8>, bool), &'static str> {
    if let Some(addr) = cache_get(name, qtype) {
        return Ok((addr, true));
    }
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&QUERY_ID.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    let mut encoded = [0u8; 256];
    let Some(n) = encode_dns_name(name, &mut encoded) else {
        return Err("dns: bad name");
    };
    q.extend_from_slice(&encoded[..n]);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    let id = socket::open().ok_or("dns: no socket")?;
    let mut result = None;
    'rounds: for _ in 0..rounds {
        for &(server, port) in servers {
            if server == [0; 4] || port == 0 {
                continue;
            }
            if let Some(found) = attempt(id, &q, qtype, server, port) {
                result = Some(found);
                break 'rounds;
            }
        }
    }
    socket::close(id);
    let (addr, ttl) = result.ok_or("dns: no answer")?;
    cache_put(name, qtype, &addr, ttl);
    Ok((addr, false))
}

/// Серверы из DHCP: основной и резервный, без дублей и нулей.
fn dhcp_servers() -> Vec<(Ipv4, u16)> {
    let c = config();
    let mut servers = Vec::new();
    for server in [c.dns, c.dns2] {
        if server != [0; 4] && !servers.contains(&(server, DNS_PORT)) {
            servers.push((server, DNS_PORT));
        }
    }
    servers
}

/// A-запись через DNS-серверы из DHCP (основной, затем резервный).
pub fn resolve(name: &str) -> Result<(Ipv4, bool), &'static str> {
    let (addr, cached) = resolve_servers(name, TYPE_A, &dhcp_servers(), 2)?;
    Ok((addr[..4].try_into().unwrap_or([0; 4]), cached))
}

/// AAAA-запись через DNS-серверы из DHCP (основной, затем резервный).
pub fn resolve6(name: &str) -> Result<([u8; 16], bool), &'static str> {
    let (addr, cached) = resolve_servers(name, TYPE_AAAA, &dhcp_servers(), 2)?;
    Ok((addr[..16].try_into().unwrap_or([0; 16]), cached))
}

/// A-запись через явно заданный сервер и порт (три попытки).
pub fn resolve_at(name: &str, server: Ipv4, port: u16) -> Result<(Ipv4, bool), &'static str> {
    if server == [0; 4] || port == 0 {
        return Err("dns: no server");
    }
    let (addr, cached) = resolve_servers(name, TYPE_A, &[(server, port)], 3)?;
    Ok((addr[..4].try_into().unwrap_or([0; 4]), cached))
}

/// AAAA-запись через явно заданный сервер и порт (три попытки).
pub fn resolve6_at(name: &str, server: Ipv4, port: u16) -> Result<([u8; 16], bool), &'static str> {
    if server == [0; 4] || port == 0 {
        return Err("dns: no server");
    }
    let (addr, cached) = resolve_servers(name, TYPE_AAAA, &[(server, port)], 3)?;
    Ok((addr[..16].try_into().unwrap_or([0; 16]), cached))
}

/// IPv6-адрес текстом с `::` на самой длинной серии нулевых групп.
pub fn ip6_str(addr: [u8; 16]) -> String {
    let groups: [u16; 8] = core::array::from_fn(|i| u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]]));
    // Самая длинная серия нулей длиной >= 2.
    let (mut best_start, mut best_len) = (usize::MAX, 0);
    let (mut start, mut len) = (0, 0);
    for (i, g) in groups.iter().enumerate() {
        if *g == 0 {
            if len == 0 {
                start = i;
            }
            len += 1;
            if len > best_len {
                (best_start, best_len) = (start, len);
            }
        } else {
            len = 0;
        }
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start && best_len >= 2 {
            if i == 0 || !out.ends_with(':') {
                out.push_str("::");
            } else {
                out.push(':');
            }
            i += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&alloc::format!("{:x}", groups[i]));
        i += 1;
    }
    if out.is_empty() {
        out.push_str("::");
    }
    out
}
