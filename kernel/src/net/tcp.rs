//! WP7.1: TCP — соединения, handshake, данные с подтверждением и окно.
//!
//! Реализация в стиле остального стека: одна таблица соединений под
//! [`SpinLock`], обработка входящих сегментов из задачи `netd` (опрос E1000),
//! ретрансмиссия по таймеру из [`tick`]. Сокет (`SOCK_STREAM`) — слот таблицы:
//! прослушивающий, клиентский или принятый.
//!
//! Надёжность упрощена до «одного неподтверждённого сегмента на соединение»:
//! данные лежат в очереди `tx` от `snd_una`, отправляется не больше MSS, при
//! ACK посылка снимается и уходит следующая. Это корректно (без потерь), хотя
//! и не даёт полного sliding window по отправке; окно получателя
//! (`snd_wnd`) соблюдается.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::net::{PROTO_TCP, ipv4_checksum};
use abi::sys::errno;

use crate::scheduler;
use crate::sync::SpinLock;
use crate::time;

use super::Ipv4;

pub const MAX_CONNS: usize = 16;
/// Ёмкость очереди принятых данных на соединение.
const RX_CAP: usize = 32 * 1024;
/// Ёмкость очереди данных на отправку (неподтверждённых + ждущих).
const TX_CAP: usize = 32 * 1024;
/// Максимальный размер сегмента (без опций).
const MSS: usize = 1460;
const INITIAL_RTO: u64 = 1000;
const MAX_RTO: u64 = 8000;
const MAX_RETRIES: u8 = 6;
const TIME_WAIT_MS: u64 = 2000;
/// Сколько `connect`/`accept` ждут в syscall.
pub const CONNECT_TIMEOUT_MS: u64 = 3000;
/// Максимум байт за один `send`/`recv`.
pub const MAX_SEND: usize = 16 * 1024;

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// Состояние соединения (подмножество RFC 793).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Closed => "closed",
            State::Listen => "listen",
            State::SynSent => "syn-sent",
            State::SynReceived => "syn-received",
            State::Established => "established",
            State::FinWait1 => "fin-wait-1",
            State::FinWait2 => "fin-wait-2",
            State::CloseWait => "close-wait",
            State::Closing => "closing",
            State::LastAck => "last-ack",
            State::TimeWait => "time-wait",
        }
    }
}

struct Conn {
    state: State,
    local_port: u16,
    remote_ip: Ipv4,
    remote_port: u16,
    snd_una: u32,
    snd_nxt: u32,
    snd_wnd: u32,
    rcv_nxt: u32,
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    /// Сколько байт `tx` отправлено и ждёт ACK.
    in_flight: usize,
    /// Срок ретрансмиссии (тики).
    retx_at: u64,
    rto: u64,
    retries: u8,
    /// Очередь принятых соединений у слушателя.
    accept_q: VecDeque<u32>,
    peer_closed: bool,
    fin_sent: bool,
    fin_pending: bool,
    /// Пользователь закрыл дескриптор: слот можно освободить.
    released: bool,
    /// Код ошибки для последнего recv/connect (0 — нет).
    error: i64,
    timewait_until: u64,
}

impl Conn {
    const fn new() -> Self {
        Conn {
            state: State::Closed,
            local_port: 0,
            remote_ip: [0; 4],
            remote_port: 0,
            snd_una: 0,
            snd_nxt: 0,
            snd_wnd: 0,
            rcv_nxt: 0,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            in_flight: 0,
            retx_at: 0,
            rto: INITIAL_RTO,
            retries: 0,
            accept_q: VecDeque::new(),
            peer_closed: false,
            fin_sent: false,
            fin_pending: false,
            released: false,
            error: 0,
            timewait_until: 0,
        }
    }

    /// Рекламное окно приёма.
    fn window(&self) -> u16 {
        (RX_CAP.saturating_sub(self.rx.len())).min(u16::MAX as usize) as u16
    }

    fn connected(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
    }
}

static CONNS: SpinLock<Vec<Option<Conn>>> = SpinLock::new("tcp-conns", Vec::new());
static WAKE: [AtomicU32; MAX_CONNS] = [const { AtomicU32::new(0) }; MAX_CONNS];
static ISN: AtomicU32 = AtomicU32::new(0x3141_0000);

/// Ключ ожидания соединения.
pub fn wait_key(id: u32) -> Option<u64> {
    let i = id as usize;
    (i < MAX_CONNS).then(|| &WAKE[i] as *const _ as u64)
}

/// Поколение слота: меняется при доставке данных, EOF и закрытии.
pub fn generation(id: u32) -> u32 {
    WAKE.get(id as usize).map(|w| w.load(Ordering::Acquire)).unwrap_or(0)
}

fn bump(id: u32) {
    if let Some(w) = WAKE.get(id as usize) {
        w.fetch_add(1, Ordering::Release);
    }
}

fn wake(id: u32) {
    bump(id);
    if let Some(key) = wait_key(id) {
        scheduler::wake_on(key);
    }
}

/// Есть ли данные (или EOF) для чтения.
pub fn has_data(id: u32) -> bool {
    let table = CONNS.lock();
    table.get(id as usize).and_then(|c| c.as_ref()).is_some_and(|c| !c.rx.is_empty() || c.peer_closed)
}

/// Можно ли сейчас писать.
pub fn writable(id: u32) -> bool {
    let table = CONNS.lock();
    table.get(id as usize).and_then(|c| c.as_ref()).is_some_and(|c| c.connected() && c.tx.len() < TX_CAP)
}

/// Текущее состояние (для диагностики и ожидания в `connect`/`accept`).
pub fn state(id: u32) -> Option<State> {
    CONNS.lock().get(id as usize).and_then(|c| c.as_ref()).map(|c| c.state)
}

/// Код ошибки соединения (0 — нет).
pub fn error(id: u32) -> i64 {
    CONNS.lock().get(id as usize).and_then(|c| c.as_ref()).map(|c| c.error).unwrap_or(0)
}

/// Создаёт слот сокета.
pub fn open() -> Option<u32> {
    let mut table = CONNS.lock();
    if let Some(i) = table.iter().position(Option::is_none) {
        table[i] = Some(Conn::new());
        return Some(i as u32);
    }
    if table.len() >= MAX_CONNS {
        return None;
    }
    table.push(Some(Conn::new()));
    Some((table.len() - 1) as u32)
}

fn port_free(table: &[Option<Conn>], port: u16, except: usize) -> bool {
    !table
        .iter()
        .enumerate()
        .any(|(i, c)| i != except && c.as_ref().is_some_and(|c| c.local_port == port))
}

fn ephemeral(table: &[Option<Conn>], except: usize) -> Option<u16> {
    (49_152..=65_535u16).find(|&p| port_free(table, p, except))
}

/// Привязывает локальный порт (`0` — эфемерный).
pub fn bind(id: u32, port: u16) -> Result<u16, i64> {
    let mut table = CONNS.lock();
    let idx = id as usize;
    let current = table.get(idx).and_then(|c| c.as_ref()).map(|c| c.local_port).ok_or(errno::EBADF)?;
    if current != 0 {
        return Ok(current);
    }
    let chosen = if port == 0 { ephemeral(&table, idx).ok_or(errno::EAGAIN)? } else { port };
    if !port_free(&table, chosen, idx) {
        return Err(errno::EADDRINUSE);
    }
    if let Some(c) = table.get_mut(idx).and_then(Option::as_mut) {
        c.local_port = chosen;
    }
    Ok(chosen)
}

/// Начинает установление соединения (SYN); ждать Established должен вызывающий.
pub fn connect(id: u32, dst_ip: Ipv4, dst_port: u16) -> Result<(), i64> {
    let port = {
        let table = CONNS.lock();
        let p = table.get(id as usize).and_then(|c| c.as_ref()).map(|c| c.local_port).ok_or(errno::EBADF)?;
        p
    };
    let local = if port == 0 { bind(id, 0)? } else { port };
    let mut table = CONNS.lock();
    let c = table.get_mut(id as usize).and_then(Option::as_mut).ok_or(errno::EBADF)?;
    if c.state != State::Closed {
        return Err(errno::EISCONN);
    }
    c.remote_ip = dst_ip;
    c.remote_port = dst_port;
    c.snd_una = ISN.fetch_add(0x10_0000, Ordering::Relaxed);
    c.snd_nxt = c.snd_una;
    c.snd_wnd = MSS as u32;
    c.rcv_nxt = 0;
    c.error = 0;
    c.state = State::SynSent;
    c.rto = INITIAL_RTO;
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
    send_segment(local, dst_ip, dst_port, c.snd_una, 0, SYN, c.window(), &[]);
    c.snd_nxt = c.snd_una.wrapping_add(1);
    Ok(())
}

/// Переводит сокет в режим прослушивания.
pub fn listen(id: u32, _backlog: u16) -> Result<u16, i64> {
    let mut table = CONNS.lock();
    let c = table.get_mut(id as usize).and_then(Option::as_mut).ok_or(errno::EBADF)?;
    if c.local_port == 0 {
        return Err(errno::EINVAL);
    }
    if c.state != State::Closed && c.state != State::Listen {
        return Err(errno::EINVAL);
    }
    c.state = State::Listen;
    Ok(c.local_port)
}

/// Забирает принятое соединение: `(id, адрес, порт)`.
pub fn accept(id: u32) -> Result<(u32, Ipv4, u16), i64> {
    let mut table = CONNS.lock();
    let listener = table.get_mut(id as usize).and_then(Option::as_mut).ok_or(errno::EBADF)?;
    if listener.state != State::Listen {
        return Err(errno::ENOTCONN);
    }
    let Some(child) = listener.accept_q.pop_front() else {
        return Err(errno::EAGAIN);
    };
    let (ip, port) = table
        .get(child as usize)
        .and_then(|c| c.as_ref())
        .map(|c| (c.remote_ip, c.remote_port))
        .ok_or(errno::ECONNRESET)?;
    Ok((child, ip, port))
}

/// Отправляет данные в поток; возвращает число принятых байт.
pub fn send(id: u32, data: &[u8]) -> Result<usize, i64> {
    let mut table = CONNS.lock();
    let c = table.get_mut(id as usize).and_then(Option::as_mut).ok_or(errno::EBADF)?;
    if c.state == State::Closed && c.error != 0 {
        return Err(c.error);
    }
    if !c.connected() {
        return Err(errno::ENOTCONN);
    }
    let space = TX_CAP.saturating_sub(c.tx.len());
    if space == 0 {
        return Err(errno::EAGAIN);
    }
    let n = space.min(data.len());
    c.tx.extend(data[..n].iter().copied());
    try_send(c);
    Ok(n)
}

/// Принимает данные: `Ok(n)`, `Ok(0)` — EOF, `Err(EAGAIN)` — пока пусто.
pub fn recv(id: u32, buf: &mut [u8]) -> Result<usize, i64> {
    let mut table = CONNS.lock();
    let c = table.get_mut(id as usize).and_then(Option::as_mut).ok_or(errno::EBADF)?;
    if c.rx.is_empty() {
        if c.peer_closed || c.state == State::Closed {
            if c.error != 0 {
                return Err(c.error);
            }
            return Ok(0);
        }
        return Err(errno::EAGAIN);
    }
    let was_zero = c.window() == 0;
    let n = buf.len().min(c.rx.len());
    for (i, b) in c.rx.drain(..n).enumerate() {
        buf[i] = b;
    }
    // Обновляем окно получателя, если оно было закрыто.
    if was_zero {
        send_ack(c);
    }
    Ok(n)
}

/// Закрывает сокет (FIN для соединения, освобождение слота для слушателя).
pub fn close(id: u32) {
    let mut table = CONNS.lock();
    let idx = id as usize;
    let Some(c) = table.get_mut(idx).and_then(Option::as_mut) else { return };
    match c.state {
        State::Closed | State::Listen | State::SynSent | State::TimeWait => {
            let children: Vec<u32> = c.accept_q.drain(..).collect();
            table[idx] = None;
            for child in children {
                if let Some(s) = table.get_mut(child as usize) {
                    *s = None;
                }
            }
        }
        _ => {
            c.released = true;
            c.fin_pending = true;
            try_finish(c);
        }
    }
    drop(table);
    wake(id);
}

// ---- сборка/разбор сегментов ----

/// Разобранный TCP-сегмент.
struct Segment<'a> {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: &'a [u8],
}

fn checksum(src: Ipv4, dst: Ipv4, seg: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + seg.len());
    buf.extend_from_slice(&src);
    buf.extend_from_slice(&dst);
    buf.push(0);
    buf.push(PROTO_TCP);
    buf.extend_from_slice(&(seg.len() as u16).to_be_bytes());
    buf.extend_from_slice(seg);
    ipv4_checksum(&buf)
}

fn parse(src: Ipv4, dst: Ipv4, payload: &[u8]) -> Option<Segment<'_>> {
    if payload.len() < 20 {
        return None;
    }
    let off = usize::from(payload[12] >> 4) * 4;
    if off < 20 || off > payload.len() {
        return None;
    }
    if checksum(src, dst, payload) != 0 {
        return None;
    }
    Some(Segment {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ack: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        flags: payload[13],
        window: u16::from_be_bytes([payload[14], payload[15]]),
        data: &payload[off..],
    })
}

#[allow(clippy::too_many_arguments)]
fn send_segment(
    src_port: u16,
    dst_ip: Ipv4,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    data: &[u8],
) {
    let src = super::ip();
    let mut seg = alloc::vec![0u8; 20 + data.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = 5 << 4; // data offset 20 Б
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    seg[20..].copy_from_slice(data);
    let sum = checksum(src, dst_ip, &seg);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
    super::send_ipv4(dst_ip, PROTO_TCP, &seg);
}

fn send_ack(c: &Conn) {
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_nxt, c.rcv_nxt, ACK, c.window(), &[]);
}

fn send_reset(dst_ip: Ipv4, seg: &Segment) {
    let len = seg.data.len() as u32 + u32::from(seg.flags & SYN != 0) + u32::from(seg.flags & FIN != 0);
    let ack = seg.seq.wrapping_add(len);
    let flags = if seg.flags & ACK != 0 { RST } else { RST | ACK };
    send_segment(seg.dst_port, dst_ip, seg.src_port, seg.ack, ack, flags, 0, &[]);
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

// ---- отправка данных и подтверждения ----

fn try_send(c: &mut Conn) {
    if !c.connected() || c.in_flight > 0 || c.tx.is_empty() {
        return;
    }
    let wnd = c.snd_wnd.max(1) as usize;
    let n = MSS.min(c.tx.len()).min(wnd);
    if n == 0 {
        return;
    }
    let data: Vec<u8> = c.tx.iter().take(n).copied().collect();
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_una, c.rcv_nxt, ACK | PSH, c.window(), &data);
    c.snd_nxt = c.snd_una.wrapping_add(n as u32);
    c.in_flight = n;
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
}

fn try_finish(c: &mut Conn) {
    if !c.fin_pending || c.fin_sent || c.in_flight > 0 || !c.tx.is_empty() {
        return;
    }
    if !matches!(c.state, State::Established | State::CloseWait) {
        return;
    }
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_nxt, c.rcv_nxt, FIN | ACK, c.window(), &[]);
    c.snd_nxt = c.snd_nxt.wrapping_add(1);
    c.fin_sent = true;
    c.state = if c.state == State::CloseWait { State::LastAck } else { State::FinWait1 };
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
}

/// Обрабатывает ACK: снимает подтверждённые данные и шлёт следующие.
fn ack_received(c: &mut Conn, ack: u32) {
    if !seq_lt(c.snd_una, ack) || !seq_le(ack, c.snd_nxt) {
        return;
    }
    let acked = ack.wrapping_sub(c.snd_una) as usize;
    if c.in_flight > 0 {
        let n = acked.min(c.tx.len());
        c.tx.drain(..n);
        c.in_flight = c.in_flight.saturating_sub(n);
    }
    let fin_acked = c.fin_sent && ack == c.snd_nxt;
    c.snd_una = ack;
    c.retries = 0;
    c.rto = INITIAL_RTO;
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
    if fin_acked {
        match c.state {
            State::FinWait1 => c.state = State::FinWait2,
            State::LastAck => c.state = State::Closed,
            State::Closing => {
                c.state = State::TimeWait;
                c.timewait_until = time::ticks() + time::ms_to_ticks(TIME_WAIT_MS);
            }
            _ => {}
        }
    }
    try_send(c);
    try_finish(c);
}

/// Обрабатывает входящий FIN: подтверждает и переходит к полузакрытию.
fn fin_received(c: &mut Conn) {
    send_ack(c);
    c.peer_closed = true;
    c.state = match c.state {
        State::Established => State::CloseWait,
        State::FinWait1 => State::Closing,
        State::FinWait2 => {
            c.state = State::TimeWait;
            c.timewait_until = time::ticks() + time::ms_to_ticks(TIME_WAIT_MS);
            State::TimeWait
        }
        other => other,
    };
}

/// Общая обработка данных и FIN для установленного соединения.
fn data_received(c: &mut Conn, seg: &Segment, id: u32) {
    if !seg.data.is_empty() {
        if seg.seq == c.rcv_nxt {
            let room = RX_CAP.saturating_sub(c.rx.len());
            let n = seg.data.len().min(room);
            c.rx.extend(seg.data[..n].iter().copied());
            c.rcv_nxt = c.rcv_nxt.wrapping_add(n as u32);
            send_ack(c);
            if n > 0 {
                wake(id);
            }
        } else if seq_lt(seg.seq, c.rcv_nxt) {
            // Повтор уже принятого: подтверждаем и добираем хвост.
            let off = c.rcv_nxt.wrapping_sub(seg.seq) as usize;
            if off < seg.data.len() {
                let tail = &seg.data[off..];
                let room = RX_CAP.saturating_sub(c.rx.len());
                let n = tail.len().min(room);
                c.rx.extend(tail[..n].iter().copied());
                c.rcv_nxt = c.rcv_nxt.wrapping_add(n as u32);
                if n > 0 {
                    wake(id);
                }
            }
            send_ack(c);
        } else {
            // Будущий сегмент: переупорядочивание не поддерживается, просто ACK.
            send_ack(c);
        }
    }
    if seg.flags & FIN != 0 && seg.seq.wrapping_add(seg.data.len() as u32) == c.rcv_nxt {
        c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
        fin_received(c);
        wake(id);
    }
}

/// Обрабатывает сегмент для найденного соединения. `true` — только что
/// установлено соединение из SYN-RECEIVED (его надо поставить слушателю).
fn handle_conn(idx: usize, c: &mut Conn, seg: &Segment) -> bool {
    let id = idx as u32;
    if seg.flags & RST != 0 {
        c.state = State::Closed;
        c.error = errno::ECONNRESET;
        wake(id);
        return false;
    }
    match c.state {
        State::SynSent => {
            let syn_ack = seg.flags & (SYN | ACK) == SYN | ACK;
            if syn_ack && seg.ack == c.snd_una.wrapping_add(1) {
                c.snd_una = seg.ack;
                c.snd_nxt = seg.ack;
                c.rcv_nxt = seg.seq.wrapping_add(1);
                c.snd_wnd = u32::from(seg.window);
                c.state = State::Established;
                send_ack(c);
                wake(id);
            } else if seg.flags & SYN != 0 && seg.flags & ACK == 0 {
                // Одновременное открытие не поддерживается: ACK + данные своему SYN.
                send_ack(c);
            }
            return false;
        }
        State::SynReceived => {
            if seg.flags & ACK != 0 && seg.ack == c.snd_una.wrapping_add(1) {
                c.snd_una = seg.ack;
                c.snd_nxt = seg.ack;
                c.snd_wnd = u32::from(seg.window);
                c.state = State::Established;
                wake(id);
                data_received(c, seg, id);
                return true;
            }
            return false;
        }
        _ => {}
    }
    if seg.flags & ACK != 0 {
        ack_received(c, seg.ack);
    }
    if matches!(
        c.state,
        State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait | State::LastAck | State::Closing
    ) {
        data_received(c, seg, id);
    }
    false
}

/// Обрабатывает входящий TCP-сегмент (из `ipv4::handle`, задача `netd`).
pub fn handle(src_ip: Ipv4, payload: &[u8]) {
    let dst_ip = super::ip();
    let Some(seg) = parse(src_ip, dst_ip, payload) else { return };
    let mut table = CONNS.lock();
    // Сначала точное соединение, затем слушатель на порту.
    let exact = table.iter().position(|c| {
        c.as_ref().is_some_and(|c| {
            c.local_port == seg.dst_port
                && c.remote_port == seg.src_port
                && c.remote_ip == src_ip
                && !matches!(c.state, State::Listen | State::Closed)
        })
    });
    if let Some(idx) = exact {
        let established = {
            let c = table[idx].as_mut().unwrap();
            handle_conn(idx, c, &seg)
        };
        if established {
            let port = table[idx].as_ref().map(|c| c.local_port).unwrap_or(0);
            for l in table.iter_mut().flatten() {
                if l.state == State::Listen && l.local_port == port {
                    l.accept_q.push_back(idx as u32);
                    break;
                }
            }
            let (ip, rport) = table[idx].as_ref().map(|c| (c.remote_ip, c.remote_port)).unwrap_or(([0; 4], 0));
            drop(table);
            crate::log_ok!("tcp: connection from {}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], rport);
        }
        return;
    }
    let listener = table
        .iter()
        .position(|c| c.as_ref().is_some_and(|c| c.state == State::Listen && c.local_port == seg.dst_port));
    let Some(li) = listener else {
        if seg.flags & RST == 0 {
            send_reset(src_ip, &seg);
        }
        return;
    };
    if seg.flags & SYN == 0 || seg.flags & ACK != 0 || seg.flags & RST != 0 {
        send_reset(src_ip, &seg);
        return;
    }
    // Новое соединение: отдельный слот, SYN-ACK. Слот ищется в уже
    // захваченной таблице (повторный захват замка был бы дедлоком).
    let child = if let Some(i) = table.iter().position(Option::is_none) {
        i
    } else if table.len() < MAX_CONNS {
        table.push(None);
        table.len() - 1
    } else {
        send_reset(src_ip, &seg);
        return;
    };
    let mut c = Conn::new();
    c.state = State::SynReceived;
    c.local_port = table[li].as_ref().unwrap().local_port;
    c.remote_ip = src_ip;
    c.remote_port = seg.src_port;
    c.snd_una = ISN.fetch_add(0x10_0000, Ordering::Relaxed);
    c.snd_nxt = c.snd_una;
    c.snd_wnd = u32::from(seg.window);
    c.rcv_nxt = seg.seq.wrapping_add(1);
    c.rto = INITIAL_RTO;
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_una, c.rcv_nxt, SYN | ACK, c.window(), &[]);
    c.snd_nxt = c.snd_una.wrapping_add(1);
    table[child as usize] = Some(c);
}

/// Таймер: ретрансмиссия, TIME_WAIT, освобождение закрытых слотов.
pub fn tick() {
    let now = time::ticks();
    let mut freed: Vec<u32> = Vec::new();
    {
        let mut table = CONNS.lock();
        for idx in 0..table.len() {
            let Some(c) = table[idx].as_ref() else { continue };
            if (c.state == State::TimeWait && now >= c.timewait_until)
                || (c.state == State::Closed && c.released)
            {
                table[idx] = None;
                freed.push(idx as u32);
                continue;
            }
            let c = table[idx].as_mut().unwrap();
            let waiting = c.in_flight > 0
                || matches!(c.state, State::SynSent | State::SynReceived)
                || (c.fin_sent && matches!(c.state, State::FinWait1 | State::LastAck | State::Closing));
            if !waiting || now < c.retx_at {
                continue;
            }
            if c.retries >= MAX_RETRIES {
                crate::log_warn!("tcp: {} timed out", c.state.name());
                c.state = State::Closed;
                c.error = errno::ETIMEDOUT;
                c.released = true;
                freed.push(idx as u32);
                continue;
            }
            c.retries += 1;
            c.rto = (c.rto * 2).min(MAX_RTO);
            c.retx_at = now + time::ms_to_ticks(c.rto);
            match c.state {
                State::SynSent => {
                    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_una, 0, SYN, c.window(), &[]);
                }
                State::SynReceived => {
                    send_segment(
                        c.local_port,
                        c.remote_ip,
                        c.remote_port,
                        c.snd_una,
                        c.rcv_nxt,
                        SYN | ACK,
                        c.window(),
                        &[],
                    );
                }
                _ if c.in_flight > 0 => {
                    let data: Vec<u8> = c.tx.iter().take(c.in_flight).copied().collect();
                    send_segment(
                        c.local_port,
                        c.remote_ip,
                        c.remote_port,
                        c.snd_una,
                        c.rcv_nxt,
                        ACK | PSH,
                        c.window(),
                        &data,
                    );
                }
                _ => {
                    send_segment(
                        c.local_port,
                        c.remote_ip,
                        c.remote_port,
                        c.snd_una,
                        c.rcv_nxt,
                        FIN | ACK,
                        c.window(),
                        &[],
                    );
                }
            }
        }
    }
    // Пробуждение ждущих — после отпускания замка таблицы.
    for id in freed {
        bump(id);
        if let Some(key) = wait_key(id) {
            scheduler::wake_on(key);
        }
    }
}
