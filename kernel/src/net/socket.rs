//! UDP-сокеты: таблица слотов, привязка порта, очередь принятых датаграмм.
//!
//! 15.5 строка 6: у сокета счётчик ссылок дескрипторов ([`SocketEnd`]):
//! `dup2`/fork клонируют обёртку и увеличивают счётчик, закрытие оригинала
//! дубликат не ломает; слот освобождается при последнем закрытии.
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

use super::{IpAddr, Ipv4};

const MAX_SOCKETS: usize = 16;
const MAX_QUEUE: usize = 8;

/// Один UDP-сокет.
pub struct Socket {
    /// Локальный порт (0 — ещё не привязан).
    pub local_port: u16,
    /// 15.5 row15: семейство (false AF_INET, true AF_INET6); порты разных
    /// семейств не конфликтуют, доставка фильтруется по семейству.
    pub v6: bool,
    rx: VecDeque<(IpAddr, u16, Vec<u8>)>,
}

/// 15.5 строка 6: дескриптор UDP-сокета в таблице файлов. Клонирование
/// (dup2, fork, clone) — новая ссылка, уничтожение — закрытие одной.
/// Не уничтожать под замком планировщика: последнее закрытие будит
/// ждущих (как `PipeEnd`).
#[derive(Debug)]
pub struct SocketEnd(u32);

impl SocketEnd {
    /// Обёртка вокруг свежего `open()` (счётчик уже равен 1).
    pub fn new(id: u32) -> Self {
        SocketEnd(id)
    }
    pub fn id(&self) -> u32 {
        self.0
    }
}

impl Clone for SocketEnd {
    fn clone(&self) -> Self {
        add_ref(self.0);
        SocketEnd(self.0)
    }
}

impl Drop for SocketEnd {
    fn drop(&mut self) {
        close(self.0);
    }
}

/// 15.5 строка 6: счётчики ссылок дескрипторов по слотам. Атомики вне
/// таблицы: клонирование дескриптора идёт под замком планировщика
/// (fork/dup2), а доставка датаграммы будит ждущих под замком сокетов —
/// счётчик под таблицей дал бы инверсию порядка замков.
static REFS: [AtomicU32; MAX_SOCKETS] = [const { AtomicU32::new(0) }; MAX_SOCKETS];

/// 15.5 строка 6: ещё один дескриптор на тот же сокет.
pub fn add_ref(id: u32) {
    if let Some(r) = REFS.get(id as usize) {
        r.fetch_add(1, Ordering::AcqRel);
    }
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

/// Свободен ли порт в этом семействе.
fn port_free(table: &[Option<Socket>], port: u16, v6: bool, except: usize) -> bool {
    !table
        .iter()
        .enumerate()
        .any(|(i, s)| i != except && s.as_ref().is_some_and(|s| s.local_port == port && s.v6 == v6))
}

fn ephemeral(table: &[Option<Socket>], v6: bool, except: usize) -> Option<u16> {
    (49_152..=65_535u16).find(|&p| port_free(table, p, v6, except))
}

/// Создаёт сокет (без привязки). Возвращает id.
pub fn open() -> Option<u32> {
    open_family(false)
}

/// Создаёт сокет семейства (15.5 row15: AF_INET6).
pub fn open_family(v6: bool) -> Option<u32> {
    let mut table = SOCKETS.lock();
    if let Some(i) = table.iter().position(Option::is_none) {
        REFS[i].store(1, Ordering::Release);
        table[i] = Some(Socket { local_port: 0, v6, rx: VecDeque::new() });
        return Some(i as u32);
    }
    if table.len() >= MAX_SOCKETS {
        return None;
    }
    REFS[table.len()].store(1, Ordering::Release);
    table.push(Some(Socket { local_port: 0, v6, rx: VecDeque::new() }));
    Some((table.len() - 1) as u32)
}

/// Семейство сокета (None — слота нет).
pub fn is_v6(id: u32) -> Option<bool> {
    with(id, |s| s.v6)
}

/// Существует ли слот (для POLLERR в poll).
pub fn exists(id: u32) -> bool {
    is_v6(id).is_some()
}

/// Закрывает один дескриптор сокета; слот освобождается и ждущие
/// будятся только при последнем закрытии (15.5 строка 6).
pub fn close(id: u32) {
    // Не последнее закрытие: дубликаты продолжают жить, ждущих не будим.
    if REFS.get(id as usize).is_some_and(|r| r.fetch_sub(1, Ordering::AcqRel) > 1) {
        return;
    }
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
    let (current, v6) = table
        .get(idx)
        .and_then(|s| s.as_ref())
        .map(|s| (s.local_port, s.v6))
        .ok_or(errno::EBADF)?;
    if current != 0 {
        return Ok(current);
    }
    let chosen = if port == 0 { ephemeral(&table, v6, idx).ok_or(errno::EAGAIN)? } else { port };
    if !port_free(&table, chosen, v6, idx) {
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
    send_addr(id, IpAddr::V4(dst), dst_port, data)
}

/// Отправляет датаграмму любого семейства; семейство адреса обязано
/// совпадать с семейством сокета (иначе EINVAL).
pub fn send_addr(id: u32, dst: IpAddr, dst_port: u16, data: &[u8]) -> Result<usize, i64> {
    if is_v6(id) != Some(dst.is_v6()) {
        return Err(errno::EINVAL);
    }
    let port = match local_port(id) {
        Some(0) | None => bind(id, 0)?,
        Some(p) => p,
    };
    let ok = match dst {
        IpAddr::V4(ip) => super::udp::send(ip, dst_port, port, data),
        IpAddr::V6(ip) => super::udp::send6(ip, dst_port, port, data),
    };
    if ok { Ok(data.len()) } else { Err(errno::EIO) }
}

/// Забирает одну принятую датаграмму.
pub fn recv(id: u32) -> Option<(IpAddr, u16, Vec<u8>)> {
    with(id, |s| s.rx.pop_front()).flatten()
}

/// Доставляет датаграмму сокету с портом `dst_port` (IPv4).
pub fn deliver(dst_port: u16, src_ip: Ipv4, src_port: u16, data: Vec<u8>) {
    deliver_addr(dst_port, IpAddr::V4(src_ip), src_port, data);
}

/// Доставляет датаграмму сокету своего семейства с портом `dst_port`.
pub fn deliver_addr(dst_port: u16, src_ip: IpAddr, src_port: u16, data: Vec<u8>) {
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
