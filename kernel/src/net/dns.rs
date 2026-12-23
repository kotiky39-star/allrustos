//! WP7.3: DNS-резолвер — A-запросы через сервер, полученный по DHCP.
//!
//! Запрос уходит из обычного UDP-сокета на порт 53; ответ разбирается с
//! учётом сжатия имён и доставляется сокету сетевым стеком (`netd`).
//! [`resolve_at`] позволяет явно задать сервер и порт (например, локальный
//! DNS-ответчик хоста в смоук-тесте, чтобы `make test` не зависел от
//! внешнего DNS); обычный путь по умолчанию не меняется.

use alloc::vec::Vec;

use super::{Ipv4, config, socket};
use crate::time;

const DNS_PORT: u16 = 53;
/// Идентификатор запроса (ответ сверяется по нему).
const QUERY_ID: u16 = 0x434F;

/// Кодирует доменное имя последовательностью меток.
fn encode_name(name: &str, out: &mut Vec<u8>) -> bool {
    for label in name.split('.') {
        let n = label.len();
        if n == 0 || n > 63 {
            return false;
        }
        out.push(n as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    true
}

/// Пропускает имя в ответе (метки или указатель сжатия).
fn skip_name(data: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *data.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + usize::from(len);
    }
}

/// Достаёт первый A-адрес из ответа.
fn parse_answer(data: &[u8], id: u16) -> Option<Ipv4> {
    if data.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([data[0], data[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        return None; // не ответ или ошибка сервера
    }
    let qd = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let an = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(data, i)? + 4; // type + class
    }
    for _ in 0..an {
        i = skip_name(data, i)?;
        if i + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[i], data[i + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([data[i + 8], data[i + 9]]));
        i += 10;
        if i + rdlen > data.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        }
        i += rdlen;
    }
    None
}

/// Резолвит A-запись имени через DNS-сервер из DHCP (порт 53); ждёт до 2 с.
pub fn resolve(name: &str) -> Result<Ipv4, &'static str> {
    resolve_at(name, config().dns, DNS_PORT)
}

/// Резолвит A-запись имени через явно заданный сервер и порт; ждёт до 2 с.
pub fn resolve_at(name: &str, server: Ipv4, port: u16) -> Result<Ipv4, &'static str> {
    if server == [0; 4] || port == 0 {
        return Err("dns: no server");
    }
    let id = socket::open().ok_or("dns: no socket")?;
    let result = query(id, name, server, port);
    socket::close(id);
    result
}

fn query(id: u32, name: &str, server: Ipv4, port: u16) -> Result<Ipv4, &'static str> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&QUERY_ID.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    if !encode_name(name, &mut q) {
        return Err("dns: bad name");
    }
    q.extend_from_slice(&1u16.to_be_bytes()); // A
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    socket::send(id, server, port, &q).map_err(|_| "dns: send failed")?;
    for _ in 0..200 {
        time::sleep_ms(10);
        // Ответ принимается только от запрошенного сервера и порта.
        if let Some((src_ip, src_port, data)) = socket::recv(id)
            && src_ip == server
            && src_port == port
            && let Some(ip) = parse_answer(&data, QUERY_ID)
        {
            return Ok(ip);
        }
    }
    Err("dns: no answer")
}
