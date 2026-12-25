//! WP7.1 + реестр 15.5 строка 14: TCP — соединения, handshake, данные.
//!
//! Реализация в стиле остального стека: одна таблица соединений под
//! [`SpinLock`], обработка входящих сегментов из задачи `netd` (опрос E1000),
//! ретрансмиссия по таймеру из [`tick`]. Сокет (`SOCK_STREAM`) — слот таблицы:
//! прослушивающий, клиентский или принятый.
//!
//! Строка 14 добавила: несколько сегментов в полёте в пределах
//! `min(cwnd, snd_wnd)`, congestion control в стиле Reno (slow start + AIMD,
//! fast retransmit по трём dupACK, схлопывание cwnd по RTO), опции MSS,
//! window scaling и SACK (генерация блоков по буферу переупорядочивания и
//! разбор чужих), сам буфер переупорядочивания входящих сегментов и
//! TIME_WAIT, который не освобождается при `close` и повторно подтверждает
//! ретрансмиссию FIN пира.
//!
//! Честные ограничения: RTO фиксированный с backoff (оценщика RTT нет),
//! SACK-scoreboard упрощён (fast retransmit только «дырки» у `snd_una`, без
//! pipe-учёта), delayed ACK и Nagle нет (ACK сразу), ECN/timestamps/PAWS
//! нет, persist-таймера нулевого окна нет (отправка возобновляется по
//! ACK-обновлению окна), TIME_WAIT 2 с вместо 2×MSL.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::net::{PROTO_TCP, ipv4_checksum};
use abi::sys::errno;

use crate::scheduler;
use crate::sync::SpinLock;
use crate::time;

use super::IpAddr;

pub const MAX_CONNS: usize = 16;
/// Ёмкость очереди принятых данных на соединение.
const RX_CAP: usize = 32 * 1024;
/// Ёмкость очереди данных на отправку (неподтверждённых + ждущих).
const TX_CAP: usize = 32 * 1024;
/// Наш MSS, рекламируемый в SYN/SYN-ACK.
const MSS: usize = 1460;
/// Наш сдвиг window scaling (окно приёма 32 КиБ влезает и без него, но
/// опция честно согласуется и применяется к полю окна после handshake).
const RCV_WSCALE: u8 = 2;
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
    /// 15.5 row15: семейство сокета (слушатель принимает только своё).
    v6: bool,
    remote_ip: IpAddr,
    remote_port: u16,
    snd_una: u32,
    snd_nxt: u32,
    /// Окно пира уже с применённым его сдвигом window scaling.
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
    /// MSS пира из его SYN/SYN-ACK (размер наших сегментов).
    peer_mss: usize,
    /// Сдвиг окна пира; 0, если window scaling не согласован.
    snd_wscale: u8,
    /// Наш сдвиг окна; 0, если window scaling не согласован.
    rcv_wscale: u8,
    /// Пир разрешил SACK (SACK-permitted в его SYN/SYN-ACK).
    sack_ok: bool,
    /// Окно перегрузки и порог slow start, байты.
    cwnd: usize,
    ssthresh: usize,
    /// Подряд идущие dupACK на текущий `snd_una`.
    dup_acks: u8,
    /// `snd_una`, для которого fast retransmit уже сделан.
    fast_retx_una: u32,
    /// Буфер переупорядочивания: (seq, данные) после `rcv_nxt`, по seq.
    ooo: Vec<(u32, Vec<u8>)>,
    /// Seq FIN, пришедшего раньше недостающих данных.
    ooo_fin: Option<u32>,
}

impl Conn {
    const fn new() -> Self {
        Conn {
            state: State::Closed,
            local_port: 0,
            v6: false,
            remote_ip: IpAddr::V4([0; 4]),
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
            peer_mss: MSS,
            snd_wscale: 0,
            rcv_wscale: 0,
            sack_ok: false,
            cwnd: 4 * MSS,
            ssthresh: TX_CAP,
            dup_acks: 0,
            fast_retx_una: 0,
            ooo: Vec::new(),
            ooo_fin: None,
        }
    }

    /// Свободное место окна приёма с учётом буфера переупорядочивания.
    fn window(&self) -> usize {
        let ooo_bytes: usize = self.ooo.iter().map(|(_, d)| d.len()).sum();
        RX_CAP.saturating_sub(self.rx.len() + ooo_bytes)
    }

    /// Поле окна для сегмента: в SYN/SYN-ACK без сдвига, дальше — со сдвигом.
    fn window_field(&self, syn: bool) -> u16 {
        let w = if syn { self.window() } else { self.window() >> self.rcv_wscale };
        w.min(u16::MAX as usize) as u16
    }

    fn connected(&self) -> bool {
        matches!(self.state, State::Established | State::CloseWait)
    }
}

/// 15.5 строка 6: дескриптор TCP-соединения в таблице файлов.
/// Клонирование (dup2, fork, clone) — новая ссылка на то же соединение,
/// уничтожение — закрытие одного дескриптора; FIN и освобождение слота —
/// при последнем. Не уничтожать под замком планировщика (закрытие будит
/// ждущих, как `PipeEnd`).
#[derive(Debug)]
pub struct StreamEnd(u32);

impl StreamEnd {
    /// Обёртка вокруг свежего `open()`/`accept()` (счётчик уже равен 1).
    pub fn new(id: u32) -> Self {
        StreamEnd(id)
    }
    pub fn id(&self) -> u32 {
        self.0
    }
}

impl Clone for StreamEnd {
    fn clone(&self) -> Self {
        add_ref(self.0);
        StreamEnd(self.0)
    }
}

impl Drop for StreamEnd {
    fn drop(&mut self) {
        close(self.0);
    }
}

/// 15.5 строка 6: счётчики ссылок дескрипторов по слотам. Атомики вне
/// таблицы: клонирование дескриптора идёт под замком планировщика
/// (fork/dup2), а обработка сегментов будит ждущих под замком таблицы —
/// счётчик под таблицей дал бы инверсию порядка замков. 0 — соединение
/// ещё не принято из очереди слушателя или последний дескриптор закрыт.
static REFS: [AtomicU32; MAX_CONNS] = [const { AtomicU32::new(0) }; MAX_CONNS];

fn refs(id: u32) -> u32 {
    REFS.get(id as usize).map(|r| r.load(Ordering::Acquire)).unwrap_or(0)
}

/// 15.5 строка 6: ещё один дескриптор на то же соединение.
pub fn add_ref(id: u32) {
    if let Some(r) = REFS.get(id as usize) {
        r.fetch_add(1, Ordering::AcqRel);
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
    table
        .get(id as usize)
        .and_then(|c| c.as_ref())
        .is_some_and(|c| !c.rx.is_empty() || c.peer_closed || !c.accept_q.is_empty())
}

/// 15.5 row15: другая сторона закрылась / соединение мертво (POLLHUP).
pub fn hung_up(id: u32) -> bool {
    let table = CONNS.lock();
    match table.get(id as usize).and_then(|c| c.as_ref()) {
        None => true,
        Some(c) => c.peer_closed || c.error != 0 || (c.state == State::Closed && c.local_port != 0 && c.remote_port != 0),
    }
}

/// Семейство сокета (None — слота нет).
pub fn is_v6(id: u32) -> Option<bool> {
    CONNS.lock().get(id as usize).and_then(|c| c.as_ref()).map(|c| c.v6)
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

/// Создаёт слот сокета семейства (15.5 row15: AF_INET6).
pub fn open_family(v6: bool) -> Option<u32> {
    let mut table = CONNS.lock();
    let mut conn = Conn::new();
    conn.v6 = v6;
    if let Some(i) = table.iter().position(Option::is_none) {
        REFS[i].store(1, Ordering::Release);
        table[i] = Some(conn);
        return Some(i as u32);
    }
    if table.len() >= MAX_CONNS {
        return None;
    }
    REFS[table.len()].store(1, Ordering::Release);
    table.push(Some(conn));
    Some((table.len() - 1) as u32)
}

fn port_free(table: &[Option<Conn>], port: u16, v6: bool, except: usize) -> bool {
    !table
        .iter()
        .enumerate()
        .any(|(i, c)| i != except && c.as_ref().is_some_and(|c| c.local_port == port && c.v6 == v6))
}

fn ephemeral(table: &[Option<Conn>], v6: bool, except: usize) -> Option<u16> {
    (49_152..=65_535u16).find(|&p| port_free(table, p, v6, except))
}

/// Привязывает локальный порт (`0` — эфемерный).
pub fn bind(id: u32, port: u16) -> Result<u16, i64> {
    let mut table = CONNS.lock();
    let idx = id as usize;
    let (current, v6) = table
        .get(idx)
        .and_then(|c| c.as_ref())
        .map(|c| (c.local_port, c.v6))
        .ok_or(errno::EBADF)?;
    if current != 0 {
        return Ok(current);
    }
    let chosen = if port == 0 { ephemeral(&table, v6, idx).ok_or(errno::EAGAIN)? } else { port };
    if !port_free(&table, chosen, v6, idx) {
        return Err(errno::EADDRINUSE);
    }
    if let Some(c) = table.get_mut(idx).and_then(Option::as_mut) {
        c.local_port = chosen;
    }
    Ok(chosen)
}

/// Начинает установление соединения (SYN); ждать Established должен вызывающий.
pub fn connect(id: u32, dst_ip: IpAddr, dst_port: u16) -> Result<(), i64> {
    if is_v6(id) != Some(dst_ip.is_v6()) {
        return Err(errno::EINVAL);
    }
    let port = {
        let table = CONNS.lock();
        table.get(id as usize).and_then(|c| c.as_ref()).map(|c| c.local_port).ok_or(errno::EBADF)?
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
    send_segment(local, dst_ip, dst_port, c.snd_una, 0, SYN, c.window_field(true), &syn_options(true), &[]);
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
pub fn accept(id: u32) -> Result<(u32, IpAddr, u16), i64> {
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
    // 15.5 строка 6: принятое соединение получает первый дескриптор.
    if let Some(r) = REFS.get(child as usize) {
        r.store(1, Ordering::Release);
    }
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
    let window_before = c.window();
    let n = buf.len().min(c.rx.len());
    for (i, b) in c.rx.drain(..n).enumerate() {
        buf[i] = b;
    }
    // Обновляем окно получателя, если оно было закрыто или почти закрыто.
    if window_before < MSS && c.window() >= MSS {
        send_ack(c);
    }
    Ok(n)
}

/// Закрывает один дескриптор (FIN для соединения, освобождение слота
/// для слушателя); FIN/освобождение — при последнем закрытии (15.5
/// строка 6: дубликат переживает закрытие оригинала). TIME_WAIT слот
/// не освобождает: он доживает свой срок в [`tick`], чтобы повторно
/// подтверждать ретрансмиссии FIN пира и не дать тому же кортежу
/// воскреснуть со старыми сегментами (строка 14).
pub fn close(id: u32) {
    let mut table = CONNS.lock();
    let idx = id as usize;
    // Не последнее закрытие: дубликаты продолжают жить.
    if REFS.get(idx).is_some_and(|r| r.fetch_sub(1, Ordering::AcqRel) > 1) {
        return;
    }
    let Some(c) = table.get_mut(idx).and_then(Option::as_mut) else { return };
    match c.state {
        State::Closed | State::Listen | State::SynSent => {
            let children: Vec<u32> = c.accept_q.drain(..).collect();
            table[idx] = None;
            for child in children {
                // Непринятые соединения принадлежат слушателю (refs == 0);
                // принятое уже не в очереди и живёт своими дескрипторами.
                if table.get(child as usize).and_then(Option::as_ref).is_some() && refs(child) == 0 {
                    table[child as usize] = None;
                }
            }
        }
        State::TimeWait => {
            c.released = true;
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

/// Разобранный TCP-сегмент с опциями строки 14.
struct Segment<'a> {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss: Option<u16>,
    wscale: Option<u8>,
    sack_perm: bool,
    sack_blocks: Vec<(u32, u32)>,
    data: &'a [u8],
}

fn checksum(src: IpAddr, dst: IpAddr, seg: &[u8]) -> u16 {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut buf = Vec::with_capacity(12 + seg.len());
            buf.extend_from_slice(&s);
            buf.extend_from_slice(&d);
            buf.push(0);
            buf.push(PROTO_TCP);
            buf.extend_from_slice(&(seg.len() as u16).to_be_bytes());
            buf.extend_from_slice(seg);
            ipv4_checksum(&buf)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => super::ipv6::pseudo_checksum(s, d, PROTO_TCP, seg),
        _ => 0,
    }
}

/// Наш адрес источника для получателя (loopback — сам получатель).
fn local_src(dst: IpAddr) -> IpAddr {
    match dst {
        IpAddr::V4(ip) if super::is_local_v4(ip) => IpAddr::V4(ip),
        IpAddr::V4(_) => IpAddr::V4(super::ip()),
        IpAddr::V6(ip) if ip == super::ipv6::LOOPBACK => IpAddr::V6(ip),
        IpAddr::V6(ip) if ip[0] == 0xfe && ip[1] & 0xc0 == 0x80 => IpAddr::V6(super::ipv6::link_local()),
        IpAddr::V6(_) => IpAddr::V6(super::ipv6::our_addr()),
    }
}

fn parse(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Option<Segment<'_>> {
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
    let mut seg = Segment {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ack: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        flags: payload[13],
        window: u16::from_be_bytes([payload[14], payload[15]]),
        mss: None,
        wscale: None,
        sack_perm: false,
        sack_blocks: Vec::new(),
        data: &payload[off..],
    };
    // Опции: NOP/EOL, MSS, window scale, SACK-permitted, SACK; прочие
    // пропускаются по длине, битая длина обрывает разбор опций, не сегмента.
    let opts = &payload[20..off];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let Some(&len) = opts.get(i + 1) else { break };
                let len = usize::from(len);
                if len < 2 || i + len > opts.len() {
                    break;
                }
                let v = &opts[i + 2..i + len];
                match kind {
                    2 if len == 4 => seg.mss = Some(u16::from_be_bytes([v[0], v[1]])),
                    3 if len == 3 => seg.wscale = Some(v[0].min(14)),
                    4 if len == 2 => seg.sack_perm = true,
                    5 if len >= 10 && (len - 2) % 8 == 0 => {
                        for b in v.chunks_exact(8) {
                            seg.sack_blocks.push((
                                u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                                u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                            ));
                        }
                    }
                    _ => {}
                }
                i += len;
            }
        }
    }
    Some(seg)
}

/// Опции SYN/SYN-ACK: MSS, SACK-permitted, window scale (если `wscale`).
fn syn_options(wscale: bool) -> Vec<u8> {
    let mut o = Vec::with_capacity(12);
    o.extend_from_slice(&[2, 4]);
    o.extend_from_slice(&(MSS as u16).to_be_bytes());
    o.extend_from_slice(&[4, 2]);
    if wscale {
        o.extend_from_slice(&[3, 3, RCV_WSCALE, 1]);
    }
    o
}

/// Опция SACK по буферу переупорядочивания (до трёх блоков).
fn sack_options(c: &Conn) -> Vec<u8> {
    if !c.sack_ok || c.ooo.is_empty() {
        return Vec::new();
    }
    let mut o = Vec::with_capacity(2 + 8 * 3);
    o.push(5);
    o.push(0); // длина — ниже
    for (seq, data) in c.ooo.iter().take(3) {
        o.extend_from_slice(&seq.to_be_bytes());
        o.extend_from_slice(&seq.wrapping_add(data.len() as u32).to_be_bytes());
    }
    o[1] = o.len() as u8;
    o
}

#[allow(clippy::too_many_arguments)]
fn send_segment(
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    data: &[u8],
) {
    let src = local_src(dst_ip);
    let opt_len = options.len().div_ceil(4) * 4;
    let mut seg = alloc::vec![0u8; 20 + opt_len + data.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&seq.to_be_bytes());
    seg[8..12].copy_from_slice(&ack.to_be_bytes());
    seg[12] = (((20 + opt_len) / 4) as u8) << 4;
    seg[13] = flags;
    seg[14..16].copy_from_slice(&window.to_be_bytes());
    seg[20..20 + options.len()].copy_from_slice(options);
    seg[20 + opt_len..].copy_from_slice(data);
    let sum = checksum(src, dst_ip, &seg);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
    match dst_ip {
        IpAddr::V4(ip) => {
            super::send_ipv4(ip, PROTO_TCP, &seg);
        }
        IpAddr::V6(ip) => {
            super::ipv6::send_packet(ip, PROTO_TCP, &seg);
        }
    }
}

fn send_ack(c: &Conn) {
    send_segment(
        c.local_port,
        c.remote_ip,
        c.remote_port,
        c.snd_nxt,
        c.rcv_nxt,
        ACK,
        c.window_field(false),
        &sack_options(c),
        &[],
    );
}

fn send_reset(dst_ip: IpAddr, seg: &Segment) {
    let len = seg.data.len() as u32 + u32::from(seg.flags & SYN != 0) + u32::from(seg.flags & FIN != 0);
    let ack = seg.seq.wrapping_add(len);
    let flags = if seg.flags & ACK != 0 { RST } else { RST | ACK };
    send_segment(seg.dst_port, dst_ip, seg.src_port, seg.ack, ack, flags, 0, &[], &[]);
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn seq_le(a: u32, b: u32) -> bool {
    a == b || seq_lt(a, b)
}

// ---- отправка данных и подтверждения ----

/// Шлёт, пока есть неотправленные данные и место в `min(cwnd, snd_wnd)`.
fn try_send(c: &mut Conn) {
    if !c.connected() {
        return;
    }
    loop {
        let unsent = c.tx.len() - c.in_flight;
        if unsent == 0 {
            return;
        }
        let allowance = c.cwnd.min(c.snd_wnd as usize).saturating_sub(c.in_flight);
        if allowance == 0 {
            return;
        }
        let n = c.peer_mss.min(unsent).min(allowance);
        let data: Vec<u8> = c.tx.iter().skip(c.in_flight).take(n).copied().collect();
        let seq = c.snd_una.wrapping_add(c.in_flight as u32);
        send_segment(c.local_port, c.remote_ip, c.remote_port, seq, c.rcv_nxt, ACK | PSH, c.window_field(false), &[], &data);
        c.in_flight += n;
        c.snd_nxt = seq.wrapping_add(n as u32);
        c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
    }
}

fn try_finish(c: &mut Conn) {
    if !c.fin_pending || c.fin_sent || c.in_flight > 0 || !c.tx.is_empty() {
        return;
    }
    if !matches!(c.state, State::Established | State::CloseWait) {
        return;
    }
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_nxt, c.rcv_nxt, FIN | ACK, c.window_field(false), &[], &[]);
    c.snd_nxt = c.snd_nxt.wrapping_add(1);
    c.fin_sent = true;
    c.state = if c.state == State::CloseWait { State::LastAck } else { State::FinWait1 };
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
}

/// Ретрансмиссия самого старого неподтверждённого сегмента («дырки»).
fn retransmit_oldest(c: &mut Conn) {
    if c.in_flight == 0 {
        return;
    }
    let n = c.peer_mss.min(c.in_flight);
    let data: Vec<u8> = c.tx.iter().take(n).copied().collect();
    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_una, c.rcv_nxt, ACK | PSH, c.window_field(false), &[], &data);
}

/// Обрабатывает ACK: окно пира, снятие подтверждённых данных, рост cwnd,
/// dupACK/fast retransmit, отправка следующих сегментов.
fn ack_received(c: &mut Conn, seg: &Segment) {
    // Окно пира обновляется по любому ACK, включая dupACK и чисто оконный:
    // иначе открытие окна после нулевого не возобновило бы отправку.
    c.snd_wnd = u32::from(seg.window) << c.snd_wscale;
    let ack = seg.ack;
    if seq_lt(c.snd_una, ack) && seq_le(ack, c.snd_nxt) {
        let acked = ack.wrapping_sub(c.snd_una) as usize;
        if c.in_flight > 0 {
            let n = acked.min(c.tx.len());
            c.tx.drain(..n);
            c.in_flight = c.in_flight.saturating_sub(n);
            // Reno: slow start — cwnd растёт на сегмент за ACK, дальше AIMD.
            if c.cwnd < c.ssthresh {
                c.cwnd = (c.cwnd + acked.min(c.peer_mss)).min(TX_CAP);
            } else {
                c.cwnd = (c.cwnd + (c.peer_mss * c.peer_mss / c.cwnd.max(1)).max(1)).min(TX_CAP);
            }
        }
        let fin_acked = c.fin_sent && ack == c.snd_nxt;
        c.snd_una = ack;
        c.dup_acks = 0;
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
    } else if ack == c.snd_una && c.in_flight > 0 && seg.data.is_empty() && seg.flags & FIN == 0 {
        // dupACK: пир ждёт «дырку» у snd_una. SACK-блоки правее неё — то же
        // свидетельство, но порог тот же: три подтверждения подряд.
        c.dup_acks = c.dup_acks.saturating_add(1);
        let sack_hole = seg.sack_blocks.iter().any(|(left, _)| seq_lt(c.snd_una, *left));
        if c.dup_acks >= 3 && c.fast_retx_una != c.snd_una {
            c.fast_retx_una = c.snd_una;
            c.dup_acks = 0;
            c.ssthresh = (c.in_flight / 2).max(2 * c.peer_mss);
            c.cwnd = c.ssthresh;
            let _ = sack_hole; // дырка та же, что у dupACK; scoreboard упрощён
            retransmit_oldest(c);
            c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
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

/// Кладёт будущий сегмент в буфер переупорядочивания с обрезкой дублей и
/// перекрытий; суммарный размер ограничен окном приёма.
fn ooo_insert(c: &mut Conn, mut seq: u32, mut data: &[u8]) {
    // Обрезать уже принятую часть слева.
    if seq_lt(seq, c.rcv_nxt) {
        let off = c.rcv_nxt.wrapping_sub(seq) as usize;
        if off >= data.len() {
            return;
        }
        seq = c.rcv_nxt;
        data = &data[off..];
    }
    // Обрезать перекрытия с уже лежащими блоками.
    for (bseq, bdata) in &c.ooo {
        let bend = bseq.wrapping_add(bdata.len() as u32);
        if seq_le(*bseq, seq) && seq_lt(seq, bend) {
            let off = bend.wrapping_sub(seq) as usize;
            if off >= data.len() {
                return;
            }
            seq = bend;
            data = &data[off..];
        } else if seq_lt(seq, *bseq) && seq_lt(*bseq, seq.wrapping_add(data.len() as u32)) {
            data = &data[..bseq.wrapping_sub(seq) as usize];
        }
    }
    if data.is_empty() {
        return;
    }
    let room = RX_CAP.saturating_sub(c.rx.len() + c.ooo.iter().map(|(_, d)| d.len()).sum::<usize>());
    let n = data.len().min(room);
    if n == 0 {
        return;
    }
    let pos = c.ooo.iter().position(|(s, _)| seq_lt(seq, *s)).unwrap_or(c.ooo.len());
    c.ooo.insert(pos, (seq, data[..n].to_vec()));
}

/// Добирает из буфера переупорядочивания всё, ставшее непрерывным.
fn ooo_drain(c: &mut Conn) -> bool {
    let mut delivered = false;
    loop {
        let Some(pos) = c.ooo.iter().position(|(s, _)| *s == c.rcv_nxt) else { break };
        let (_, data) = c.ooo.remove(pos);
        let room = RX_CAP.saturating_sub(c.rx.len());
        let n = data.len().min(room);
        c.rx.extend(data[..n].iter().copied());
        c.rcv_nxt = c.rcv_nxt.wrapping_add(n as u32);
        delivered |= n > 0;
        if n < data.len() {
            // Окно переполнено: остаток вернуть в буфер, пир повторит позже.
            c.ooo.insert(0, (c.rcv_nxt, data[n..].to_vec()));
            break;
        }
    }
    delivered
}

/// Общая обработка данных и FIN для установленного соединения.
fn data_received(c: &mut Conn, seg: &Segment, id: u32) {
    if !seg.data.is_empty() {
        if seq_le(seg.seq, c.rcv_nxt) {
            // В порядке (или повтор с новым хвостом): принять хвост.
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
        } else {
            // Будущий сегмент: в буфер переупорядочивания, ACK несёт SACK.
            ooo_insert(c, seg.seq, seg.data);
        }
        if ooo_drain(c) {
            wake(id);
        }
        send_ack(c);
    }
    if seg.flags & FIN != 0 {
        let fin_seq = seg.seq.wrapping_add(seg.data.len() as u32);
        if fin_seq == c.rcv_nxt {
            c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
            c.ooo_fin = None;
            fin_received(c);
            wake(id);
        } else if seq_lt(c.rcv_nxt, fin_seq) {
            // FIN раньше недостающих данных: запомнить, подтвердить текущее.
            c.ooo_fin = Some(fin_seq);
            send_ack(c);
        } else {
            // Ретрансмиссия уже подтверждённого FIN: подтвердить ещё раз.
            send_ack(c);
        }
    }
    // Данные добрались до отложенного FIN.
    if c.ooo_fin == Some(c.rcv_nxt) {
        c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
        c.ooo_fin = None;
        fin_received(c);
        wake(id);
    }
}

/// Согласованные параметры из SYN/SYN-ACK пира.
fn apply_peer_options(c: &mut Conn, seg: &Segment, we_sent_wscale: bool) {
    if let Some(mss) = seg.mss {
        c.peer_mss = usize::from(mss).clamp(64, MSS);
    }
    // Window scaling действует, только если обе стороны прислали опцию.
    if we_sent_wscale && let Some(shift) = seg.wscale {
        c.snd_wscale = shift;
        c.rcv_wscale = RCV_WSCALE;
    } else {
        c.snd_wscale = 0;
        c.rcv_wscale = 0;
    }
    c.sack_ok = seg.sack_perm;
    c.cwnd = 4 * c.peer_mss;
    c.ssthresh = TX_CAP;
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
                apply_peer_options(c, seg, true);
                c.snd_una = seg.ack;
                c.snd_nxt = seg.ack;
                c.rcv_nxt = seg.seq.wrapping_add(1);
                c.snd_wnd = u32::from(seg.window) << c.snd_wscale;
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
                c.snd_wnd = u32::from(seg.window) << c.snd_wscale;
                c.state = State::Established;
                wake(id);
                data_received(c, seg, id);
                return true;
            }
            return false;
        }
        State::TimeWait => {
            // Ретрансмиссия FIN/данных пира: подтвердить ещё раз и продлить
            // TIME_WAIT, слот не освобождать до срока.
            send_ack(c);
            c.timewait_until = time::ticks() + time::ms_to_ticks(TIME_WAIT_MS);
            return false;
        }
        _ => {}
    }
    if seg.flags & ACK != 0 {
        ack_received(c, seg);
    }
    if matches!(
        c.state,
        State::Established | State::FinWait1 | State::FinWait2 | State::CloseWait | State::LastAck | State::Closing
    ) {
        data_received(c, seg, id);
    }
    false
}

/// Обрабатывает входящий TCP-сегмент (задача `netd`, провод и loopback).
/// `dst_ip` — адрес, на который сегмент пришёл (нужен контрольной сумме:
/// ::1 и 127.0.0.1 отличаются от глобального адреса).
pub fn handle(src_ip: IpAddr, dst_ip: IpAddr, payload: &[u8]) {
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
            let mut listener_id = None;
            for (li, l) in table.iter_mut().enumerate() {
                if let Some(l) = l
                    && l.state == State::Listen
                    && l.local_port == port
                    && l.v6 == src_ip.is_v6()
                {
                    l.accept_q.push_back(idx as u32);
                    listener_id = Some(li as u32);
                    break;
                }
            }
            if let Some(li) = listener_id {
                // poll на слушателе должен проснуться (POLLIN = есть accept).
                wake(li);
            }
            let (ip, rport) = table[idx]
                .as_ref()
                .map(|c| (c.remote_ip, c.remote_port))
                .unwrap_or((IpAddr::V4([0; 4]), 0));
            drop(table);
            match ip {
                IpAddr::V4(a) => {
                    crate::log_ok!("tcp: connection from {}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], rport)
                }
                IpAddr::V6(a) => {
                    crate::log_ok!("tcp: connection from [{}]:{}", super::ipv6::addr_str(a), rport)
                }
            }
        }
        return;
    }
    let listener = table.iter().position(|c| {
        c.as_ref()
            .is_some_and(|c| c.state == State::Listen && c.local_port == seg.dst_port && c.v6 == src_ip.is_v6())
    });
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
    c.v6 = src_ip.is_v6();
    c.state = State::SynReceived;
    c.local_port = table[li].as_ref().unwrap().local_port;
    c.remote_ip = src_ip;
    c.remote_port = seg.src_port;
    c.snd_una = ISN.fetch_add(0x10_0000, Ordering::Relaxed);
    c.snd_nxt = c.snd_una;
    c.rcv_nxt = seg.seq.wrapping_add(1);
    // Window scale в SYN-ACK — только если клиент прислал опцию в SYN.
    apply_peer_options(&mut c, &seg, seg.wscale.is_some());
    c.snd_wnd = u32::from(seg.window) << c.snd_wscale;
    c.rto = INITIAL_RTO;
    c.retx_at = time::ticks() + time::ms_to_ticks(c.rto);
    send_segment(
        c.local_port,
        c.remote_ip,
        c.remote_port,
        c.snd_una,
        c.rcv_nxt,
        SYN | ACK,
        c.window_field(true),
        &syn_options(seg.wscale.is_some()),
        &[],
    );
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
            if (c.state == State::TimeWait && now >= c.timewait_until && refs(idx as u32) == 0)
                || (c.state == State::Closed && refs(idx as u32) == 0 && (c.released || c.error != 0))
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
                // released ставит только закрытие последнего дескриптора;
                // слот освободит условие выше, когда refs дойдёт до 0.
                freed.push(idx as u32);
                continue;
            }
            c.retries += 1;
            c.rto = (c.rto * 2).min(MAX_RTO);
            c.retx_at = now + time::ms_to_ticks(c.rto);
            match c.state {
                State::SynSent => {
                    send_segment(c.local_port, c.remote_ip, c.remote_port, c.snd_una, 0, SYN, c.window_field(true), &syn_options(true), &[]);
                }
                State::SynReceived => {
                    send_segment(
                        c.local_port,
                        c.remote_ip,
                        c.remote_port,
                        c.snd_una,
                        c.rcv_nxt,
                        SYN | ACK,
                        c.window_field(true),
                        &syn_options(c.rcv_wscale != 0),
                        &[],
                    );
                }
                _ if c.in_flight > 0 => {
                    // RTO: окно перегрузки схлопывается, порог — половина полёта.
                    c.ssthresh = (c.in_flight / 2).max(2 * c.peer_mss);
                    c.cwnd = c.peer_mss;
                    retransmit_oldest(c);
                }
                _ => {
                    // FIN ждёт ACK: его seq — snd_nxt-1, не snd_una.
                    send_segment(
                        c.local_port,
                        c.remote_ip,
                        c.remote_port,
                        c.snd_nxt.wrapping_sub(1),
                        c.rcv_nxt,
                        FIN | ACK,
                        c.window_field(false),
                        &[],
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
