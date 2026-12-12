//! UDP-сокеты: таблица слотов, привязка порта, очередь принятых датаграмм.
//!
//! WP7.5: ожидание датаграммы без опроса. У каждого слота есть счётчик
//! поколений ([`generation`]): доставка и закрытие увеличивают его и будят
//! задачи, ждущие на ключе слота ([`wait_key`]). Читатель запоминает счётчик
//! ДО попытки чтения, поэтому датаграмма, пришедшая между проверкой и сном,
//! не теряется (счётчик уже другой — сон не наступает).

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::sys::errno;

use crate::scheduler;
use crate::sync::SpinLock;

use super::Ipv4;

const MAX_SOCKETS: usize = 16;
const MAX_QUEUE: usize = 8;

/// Один UDP-сокет.
pub struct Socket {
    /// Локальный порт (0 — ещё не привязан).
    pub local_port: u16,
    rx: VecDeque<(Ipv4, u16, Vec<u8>)>,
}

static SOCKETS: SpinLock<Vec<Option<Socket>>> = SpinLock::new("udp-sockets", Vec::new());
/// Счётчики поколений по id слота (адреса стабильны — ключ ожидания).
static WAKE: [AtomicU32; MAX_SOCKETS] = [const { AtomicU32::new(0) }; MAX_SOCKETS];

/// Ключ очереди ожидания сокета (для `scheduler::wait_on`).
pub fn wait_key(id: u32) -> Option<u64> {
    let i = id as usize;
    (i < MAX_SOCKETS).then(|| &WAKE[i] as *const _ as u64)
}

/// Текущее поколение сокета: меняется при доставке датаграммы и закрытии.
pub fn generation(id: u32) -> u32 {
    WAKE.get(id as usize).map(|w| w.load(Ordering::Acquire)).unwrap_or(0)
}

/// Есть ли принятая датаграмма (для `poll`).
pub fn has_data(id: u32) -> bool {
    let table = SOCKETS.lock();
    table.get(id as usize).and_then(|s| s.as_ref()).is_some_and(|s| !s.rx.is_empty())
}

fn with<R>(id: u32, f: impl FnOnce(&mut Socket) -> R) -> Option<R> {
    let mut table = SOCKETS.lock();
    table.get_mut(id as usize)?.as_mut().map(f)
}

/// Свободен ли порт (нет другого сокета с этим портом).
fn port_free(table: &[Option<Socket>], port: u16, except: usize) -> bool {
    !table.iter().enumerate().any(|(i, s)| i != except && s.as_ref().is_some_and(|s| s.local_port == port))
}

fn ephemeral(table: &[Option<Socket>], except: usize) -> Option<u16> {
    (49_152..=65_535u16).find(|&p| port_free(table, p, except))
}

/// Создаёт сокет (без привязки). Возвращает id.
pub fn open() -> Option<u32> {
    let mut table = SOCKETS.lock();
    if let Some(i) = table.iter().position(Option::is_none) {
        table[i] = Some(Socket { local_port: 0, rx: VecDeque::new() });
        return Some(i as u32);
    }
    if table.len() >= MAX_SOCKETS {
        return None;
    }
    table.push(Some(Socket { local_port: 0, rx: VecDeque::new() }));
    Some((table.len() - 1) as u32)
}

/// Закрывает сокет.
pub fn close(id: u32) {
    {
        let mut table = SOCKETS.lock();
        if let Some(slot) = table.get_mut(id as usize) {
            *slot = None;
        }
    }
    // Будим ждущих (замок сокетов уже отпущен: порядок SOCKETS → SCHED).
    if let Some(w) = WAKE.get(id as usize) {
        w.fetch_add(1, Ordering::Release);
        if let Some(key) = wait_key(id) {
            scheduler::wake_on(key);
        }
    }
}

/// Привязывает порт (`port == 0` — эфемерный). Возвращает фактический порт.
pub fn bind(id: u32, port: u16) -> Result<u16, i64> {
    let mut table = SOCKETS.lock();
    let idx = id as usize;
    let current = table.get(idx).and_then(|s| s.as_ref()).map(|s| s.local_port).ok_or(errno::EBADF)?;
    if current != 0 {
        return Ok(current);
    }
    let chosen = if port == 0 { ephemeral(&table, idx).ok_or(errno::EAGAIN)? } else { port };
    if !port_free(&table, chosen, idx) {
        return Err(errno::EADDRINUSE);
    }
    if let Some(slot) = table.get_mut(idx).and_then(Option::as_mut) {
        slot.local_port = chosen;
    }
    Ok(chosen)
}

/// Локальный порт сокета (0 — не привязан).
pub fn local_port(id: u32) -> Option<u16> {
    with(id, |s| s.local_port)
}

/// Отправляет датаграмму из сокета (при необходимости привязывает порт).
pub fn send(id: u32, dst: Ipv4, dst_port: u16, data: &[u8]) -> Result<usize, i64> {
    let port = match local_port(id) {
        Some(0) | None => bind(id, 0)?,
        Some(p) => p,
    };
    if super::udp::send(dst, dst_port, port, data) {
        Ok(data.len())
    } else {
        Err(errno::EIO)
    }
}

/// Забирает одну принятую датаграмму.
pub fn recv(id: u32) -> Option<(Ipv4, u16, Vec<u8>)> {
    with(id, |s| s.rx.pop_front()).flatten()
}

/// Доставляет датаграмму сокету с портом `dst_port`.
pub fn deliver(dst_port: u16, src_ip: Ipv4, src_port: u16, data: Vec<u8>) {
    let target = {
        let mut table = SOCKETS.lock();
        let mut target = None;
        for (i, slot) in table.iter_mut().enumerate() {
            if let Some(s) = slot
                && s.local_port == dst_port
                && dst_port != 0
            {
                if s.rx.len() >= MAX_QUEUE {
                    s.rx.pop_front();
                }
                s.rx.push_back((src_ip, src_port, data));
                target = Some(i as u32);
                break;
            }
        }
        target
    };
    // Замок сокетов отпущен: счётчик поколения и пробуждение под замком
    // планировщика (читатель проверяет счётчик под тем же замком).
    if let Some(id) = target {
        if let Some(w) = WAKE.get(id as usize) {
            w.fetch_add(1, Ordering::Release);
        }
        if let Some(key) = wait_key(id) {
            scheduler::wake_on(key);
        }
    }
}
