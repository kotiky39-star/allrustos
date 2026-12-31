//! Разбор сетевых заголовков Ethernet/ARP/IPv4/UDP (без внешних крейтов).
//!
//! Используется как ядром (`kernel/src/net`), так и хост-тестами и фаззером
//! (`make unit` / `make fuzz`, WP4.4).

/// Тип протокола Ethernet: IPv4.
pub const ETH_IPV4: u16 = 0x0800;
/// Тип протокола Ethernet: ARP.
pub const ETH_ARP: u16 = 0x0806;

/// Номер протокола IPv4: ICMP.
pub const PROTO_ICMP: u8 = 1;
/// Номер протокола IPv4: TCP.
pub const PROTO_TCP: u8 = 6;
/// Номер протокола IPv4: UDP.
pub const PROTO_UDP: u8 = 17;
/// Номер следующего заголовка IPv6: ICMPv6.
pub const PROTO_ICMPV6: u8 = 58;
/// Тип протокола Ethernet: IPv6.
pub const ETH_IPV6: u16 = 0x86DD;

/// MAC-адрес.
pub type Mac = [u8; 6];
/// IPv4-адрес в сетевом порядке байт.
pub type Ipv4 = [u8; 4];

/// Разобранный ARP-пакет (Ethernet + IPv4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub oper: u16,
    pub sha: Mac,
    pub spa: Ipv4,
    pub tha: Mac,
    pub tpa: Ipv4,
}

/// Разбирает ARP-пакет Ethernet/IPv4. Возвращает `None` при неверной длине
/// или формате аппаратных/протокольных адресов.
pub fn parse_arp(payload: &[u8]) -> Option<ArpPacket> {
    if payload.len() < 28 {
        return None;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    if htype != 1 || ptype != ETH_IPV4 || payload[4] != 6 || payload[5] != 4 {
        return None;
    }
    Some(ArpPacket {
        oper: u16::from_be_bytes([payload[6], payload[7]]),
        sha: [payload[8], payload[9], payload[10], payload[11], payload[12], payload[13]],
        spa: [payload[14], payload[15], payload[16], payload[17]],
        tha: [payload[18], payload[19], payload[20], payload[21], payload[22], payload[23]],
        tpa: [payload[24], payload[25], payload[26], payload[27]],
    })
}

/// Контрольная сумма Интернета (RFC 1071).
pub fn ipv4_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Разобранный IPv4-пакет (без фрагментации, контрольная сумма проверена).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Packet<'a> {
    pub proto: u8,
    pub src: Ipv4,
    pub dst: Ipv4,
    pub payload: &'a [u8],
}

/// Разбирает и проверяет IPv4-пакет (версия 4, IHL, общая длина, контрольная сумма, без фрагментов).
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4Packet<'_>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ihl > packet.len() {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total < ihl || total > packet.len() {
        return None;
    }
    if ipv4_checksum(&packet[..ihl]) != 0 {
        return None;
    }
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3FFF != 0 {
        return None;
    }
    Some(Ipv4Packet {
        proto: packet[9],
        src: [packet[12], packet[13], packet[14], packet[15]],
        dst: [packet[16], packet[17], packet[18], packet[19]],
        payload: &packet[ihl..total],
    })
}

/// Разобранная UDP-датаграмма.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub data: &'a [u8],
}

/// Разбирает UDP-датаграмму и проверяет границы длины.
pub fn parse_udp(payload: &[u8]) -> Option<UdpPacket<'_>> {
    if payload.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([payload[0], payload[1]]);
    let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    let len = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
    if len < 8 || len > payload.len() {
        return None;
    }
    Some(UdpPacket { src_port, dst_port, data: &payload[8..len] })
}

/// Разобранный IPv6-пакет (без расширенных заголовков).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Packet<'a> {
    pub next_header: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub payload: &'a [u8],
}

/// Разбирает IPv6-пакет: версия 6, границы длины и цепочка расширенных
/// заголовков (Hop-by-Hop 0, Routing 43, Fragment 44 без пересборки,
/// AH 51, Destination Options 60). Фрагменты (offset != 0 или M=1)
/// отклоняются: пересборки нет, и молча отдавать кусок нельзя.
pub fn parse_ipv6(packet: &[u8]) -> Option<Ipv6Packet<'_>> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }
    let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if total > packet.len() {
        return None;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    dst.copy_from_slice(&packet[24..40]);
    let mut next = packet[6];
    let mut off = 40usize;
    for _ in 0..8 {
        let hdr_len = match next {
            0 | 43 | 60 => {
                if off + 2 > total {
                    return None;
                }
                (usize::from(packet[off + 1]) + 1) * 8
            }
            44 => {
                if off + 8 > total {
                    return None;
                }
                let frag = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
                if frag & 0xFFF9 != 0 {
                    return None; // не первый/не единственный фрагмент
                }
                8
            }
            51 => {
                if off + 2 > total {
                    return None;
                }
                (usize::from(packet[off + 1]) + 2) * 4
            }
            _ => break,
        };
        if off + hdr_len > total {
            return None;
        }
        next = packet[off];
        off += hdr_len;
    }
    Some(Ipv6Packet { next_header: next, src, dst, payload: &packet[off..total] })
}

/// Разобранный Router Advertisement (ICMPv6 type 134) для SLAAC/DHCPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterAdvert {
    /// Флаг M: адреса выдаёт DHCPv6.
    pub managed: bool,
    /// Флаг O: прочая конфигурация — DHCPv6.
    pub other: bool,
    /// Первый автономный префикс (Prefix Information, A=1): префикс,
    /// длина, valid lifetime, preferred lifetime (секунды).
    pub prefix: Option<([u8; 16], u8, u32, u32)>,
}

/// Разбирает тело ICMPv6 RA (без заголовка IPv6). `None` — не RA или
/// битые опции; опции с нулевой длиной отклоняют весь пакет (RFC 4861).
pub fn parse_router_advert(msg: &[u8]) -> Option<RouterAdvert> {
    if msg.len() < 16 || msg[0] != 134 {
        return None;
    }
    let flags = msg[5];
    let mut out = RouterAdvert { managed: flags & 0x80 != 0, other: flags & 0x40 != 0, prefix: None };
    let mut off = 16usize;
    while off + 2 <= msg.len() {
        let (kind, olen) = (msg[off], usize::from(msg[off + 1]) * 8);
        if olen == 0 || off + olen > msg.len() {
            return None;
        }
        if kind == 3 && olen >= 32 && out.prefix.is_none() {
            let plen = msg[off + 2];
            let autonomous = msg[off + 3] & 0x40 != 0;
            let valid = u32::from_be_bytes([msg[off + 4], msg[off + 5], msg[off + 6], msg[off + 7]]);
            let preferred =
                u32::from_be_bytes([msg[off + 8], msg[off + 9], msg[off + 10], msg[off + 11]]);
            if autonomous && plen <= 128 && valid > 0 {
                let mut prefix = [0u8; 16];
                prefix.copy_from_slice(&msg[off + 16..off + 32]);
                out.prefix = Some((prefix, plen, valid, preferred));
            }
        }
        off += olen;
    }
    Some(out)
}

/// Адрес из IA_NA/IAADDR в ответе DHCPv6 (Advertise/Reply): первый
/// IAADDR внутри IA_NA. `None` — нет адреса или битые опции.
pub fn parse_dhcpv6_addr(msg: &[u8]) -> Option<[u8; 16]> {
    // Заголовок: type(1) + transaction-id(3), дальше опции TLV.
    if msg.len() < 4 || !matches!(msg[0], 2 | 7) {
        return None;
    }
    let mut off = 4usize;
    while off + 4 <= msg.len() {
        let code = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let len = usize::from(u16::from_be_bytes([msg[off + 2], msg[off + 3]]));
        let body = msg.get(off + 4..off + 4 + len)?;
        if code == 3 {
            // IA_NA: IAID(4)+T1(4)+T2(4), затем вложенные опции.
            let mut inner = 12usize;
            while inner + 4 <= body.len() {
                let icode = u16::from_be_bytes([body[inner], body[inner + 1]]);
                let ilen = usize::from(u16::from_be_bytes([body[inner + 2], body[inner + 3]]));
                let ibody = body.get(inner + 4..inner + 4 + ilen)?;
                if icode == 5 && ibody.len() >= 16 {
                    let mut addr = [0u8; 16];
                    addr.copy_from_slice(&ibody[..16]);
                    return Some(addr);
                }
                inner += 4 + ilen;
            }
        }
        off += 4 + len;
    }
    None
}

/// Источник текущего глобального IPv6-адреса. Приоритет при повторных RA:
/// адрес DHCPv6 не затирается SLAAC-адресом того же префикса — роутеры
/// шлют RA периодически, а DHCPv6 после Reply находится в терминальном
/// состоянии и сам не перезапустится, чтобы вернуть свой адрес.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipv6AddrSource {
    /// Статический адрес по умолчанию, RA/DHCPv6 ещё не дали другой.
    Static,
    /// Адрес собран по SLAAC из префикса RA (EUI-64).
    Slaac,
    /// Адрес выдан DHCPv6 IA_NA.
    Dhcp6,
}

/// SLAAC-адрес из последнего RA с дедлайнами lifetimes (в тиках вызывающего;
/// `u64::MAX` — бесконечный lifetime `0xFFFF_FFFF`). Помнится и тогда,
/// когда текущим адресом является DHCPv6: повторный RA обязан обновлять
/// lifetimes, а не терять их вместе с отказом от перезаписи адреса.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlaacAddr {
    pub addr: [u8; 16],
    pub prefix: [u8; 16],
    pub prefix_len: u8,
    pub valid_until: u64,
    pub preferred_until: u64,
}

/// Что сделал RA с текущим адресом (ядро по этому пишет лог и решает про DAD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaOutcomeKind {
    /// SLAAC-адрес стал текущим (первый RA или смена префикса при SLAAC).
    AdoptedSlaac,
    /// Тот же SLAAC-адрес: обновлены только lifetimes.
    RefreshedSlaac,
    /// Повторный RA того же префикса при адресе DHCPv6: адрес сохранён,
    /// lifetimes SLAAC-кандидата обновлены.
    KeptDhcp6,
    /// Префикс сменился и адрес DHCPv6 в новый префикс не входит: он
    /// устарел, текущим стал SLAAC нового префикса, DHCPv6 сброшен и
    /// может стартовать заново по M-флагу того же RA.
    Renumbered,
}

/// Результат обработки префикса RA машиной [`Ipv6AddrState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaOutcome {
    pub kind: RaOutcomeKind,
    /// Текущий адрес после RA.
    pub addr: [u8; 16],
    /// Значение текущего адреса изменилось (нужна DAD-проба).
    pub addr_changed: bool,
    /// Состояние DHCPv6 сброшено в «нет» (смена префикса): транзакция
    /// старого префикса не должна завершаться адресом чужой сети.
    pub dhcp6_reset: bool,
}

/// Входит ли `addr` в `prefix/prefix_len`.
pub fn ipv6_prefix_contains(prefix: [u8; 16], prefix_len: u8, addr: [u8; 16]) -> bool {
    if prefix_len > 128 {
        return false;
    }
    let plen = usize::from(prefix_len);
    let full = plen / 8;
    if prefix[..full] != addr[..full] {
        return false;
    }
    let rem = plen % 8;
    rem == 0 || (prefix[full] ^ addr[full]) >> (8 - rem) == 0
}

/// Машина состояния глобального IPv6-адреса: текущий адрес, его источник,
/// SLAAC-кандидат с lifetimes и состояние DHCPv6 (0 нет, 1 solicit,
/// 2 request, 3 готово) — одним объектом, чтобы ядро меняло всё под одним
/// замком и RA не мог перезаписать адрес между проверкой источника и
/// записью, пока параллельный poll обрабатывает DHCPv6 Reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6AddrState {
    pub addr: [u8; 16],
    pub prefix_len: u8,
    pub source: Ipv6AddrSource,
    pub slaac: Option<SlaacAddr>,
    pub dhcp6_state: u8,
}

impl Ipv6AddrState {
    pub const fn new(static_addr: [u8; 16]) -> Self {
        Self {
            addr: static_addr,
            prefix_len: 64,
            source: Ipv6AddrSource::Static,
            slaac: None,
            dhcp6_state: 0,
        }
    }

    /// Префикс из RA (автономный, /64; `slaac_addr` — префикс + EUI-64,
    /// собран вызывающим). Lifetimes кандидата обновляются всегда, в том
    /// числе когда текущий адрес DHCPv6 сохраняется.
    pub fn on_ra_prefix(
        &mut self,
        prefix: [u8; 16],
        prefix_len: u8,
        slaac_addr: [u8; 16],
        valid_secs: u32,
        preferred_secs: u32,
        now_ticks: u64,
        ticks_per_sec: u64,
    ) -> RaOutcome {
        let deadline = |secs: u32| {
            if secs == u32::MAX {
                u64::MAX
            } else {
                now_ticks.saturating_add(u64::from(secs).saturating_mul(ticks_per_sec))
            }
        };
        let prefix_changed = self
            .slaac
            .is_some_and(|old| old.prefix != prefix || old.prefix_len != prefix_len);
        self.slaac = Some(SlaacAddr {
            addr: slaac_addr,
            prefix,
            prefix_len,
            valid_until: deadline(valid_secs),
            preferred_until: deadline(preferred_secs.min(valid_secs)),
        });
        let outcome = |kind, addr, addr_changed, dhcp6_reset| RaOutcome {
            kind,
            addr,
            addr_changed,
            dhcp6_reset,
        };
        match self.source {
            Ipv6AddrSource::Dhcp6 if ipv6_prefix_contains(prefix, prefix_len, self.addr) => {
                // Периодический RA того же префикса: адрес DHCPv6 старше
                // SLAAC, lifetimes кандидата уже обновлены выше.
                self.prefix_len = prefix_len;
                outcome(RaOutcomeKind::KeptDhcp6, self.addr, false, false)
            }
            Ipv6AddrSource::Dhcp6 => {
                // Смена префикса: адрес DHCPv6 остался в старой сети.
                // Честная перенумерация — SLAAC нового префикса сейчас,
                // DHCPv6 заново по M-флагу, а не мёртвый адрес навсегда.
                self.addr = slaac_addr;
                self.prefix_len = prefix_len;
                self.source = Ipv6AddrSource::Slaac;
                self.dhcp6_state = 0;
                outcome(RaOutcomeKind::Renumbered, self.addr, true, true)
            }
            Ipv6AddrSource::Slaac if self.addr == slaac_addr => {
                self.prefix_len = prefix_len;
                outcome(RaOutcomeKind::RefreshedSlaac, self.addr, false, false)
            }
            Ipv6AddrSource::Static | Ipv6AddrSource::Slaac => {
                let addr_changed = self.addr != slaac_addr;
                self.addr = slaac_addr;
                self.prefix_len = prefix_len;
                self.source = Ipv6AddrSource::Slaac;
                // Транзакция DHCPv6 старого префикса не должна принести
                // адрес чужой сети; первый префикс (кандидата не было)
                // транзакцию не трогает — она идёт с link-local.
                let dhcp6_reset = prefix_changed && self.dhcp6_state != 0;
                if dhcp6_reset {
                    self.dhcp6_state = 0;
                }
                outcome(
                    RaOutcomeKind::AdoptedSlaac,
                    self.addr,
                    addr_changed,
                    dhcp6_reset,
                )
            }
        }
    }

    /// Старт DHCPv6 по M-флагу RA: только из состояния «нет» (повторный
    /// RA при готовой аренде транзакцию не перезапускает).
    pub fn start_dhcp6(&mut self) -> bool {
        if self.dhcp6_state != 0 {
            return false;
        }
        self.dhcp6_state = 1;
        true
    }

    /// Advertise получен: solicit -> request.
    pub fn on_dhcp6_advertise(&mut self) -> bool {
        if self.dhcp6_state != 1 {
            return false;
        }
        self.dhcp6_state = 2;
        true
    }

    /// Reply получен: адрес IA_NA становится текущим с источником DHCPv6.
    pub fn on_dhcp6_reply(&mut self, addr: [u8; 16]) -> bool {
        if self.dhcp6_state != 2 {
            return false;
        }
        self.addr = addr;
        self.source = Ipv6AddrSource::Dhcp6;
        self.dhcp6_state = 3;
        true
    }

    /// Истёк valid lifetime SLAAC-кандидата. `Some(true)` — истёк текущий
    /// SLAAC-адрес, откатились на статический; `Some(false)` — истёк только
    /// кандидат при живом адресе DHCPv6, текущий адрес не тронут.
    pub fn expire_slaac(&mut self, now_ticks: u64, static_addr: [u8; 16]) -> Option<bool> {
        let slaac = self.slaac?;
        if now_ticks < slaac.valid_until {
            return None;
        }
        self.slaac = None;
        if self.source == Ipv6AddrSource::Slaac {
            self.addr = static_addr;
            self.prefix_len = 64;
            self.source = Ipv6AddrSource::Static;
            Some(true)
        } else {
            Some(false)
        }
    }
}

/// Контрольная сумма TCP с псевдозаголовком IPv4 (RFC 793), без аллокаций.
/// Для принятого сегмента с верной суммой результат — 0.
pub fn tcp_checksum(src: Ipv4, dst: Ipv4, seg: &[u8]) -> u16 {
    // Псевдозаголовок: src, dst, 0, PROTO_TCP, длина (u16, как в ядре до
    // выноса: сегменты длиннее 64 КиБ в стек не попадают, длина усекается).
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src);
    pseudo[4..8].copy_from_slice(&dst);
    pseudo[9] = PROTO_TCP;
    pseudo[10..12].copy_from_slice(&(seg.len() as u16).to_be_bytes());
    // Сумма двух частей одной функцией: склеиваем логически через
    // дополнение нечётного хвоста псевдозаголовка (он чётной длины).
    let mut sum = 0u32;
    for part in [&pseudo[..], seg] {
        let mut chunks = part.chunks_exact(2);
        for c in &mut chunks {
            sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
        }
        if let [last] = chunks.remainder() {
            sum += u32::from(u16::from_be_bytes([*last, 0]));
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Разобранный TCP-сегмент (контрольная сумма проверена).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpSegment<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub data: &'a [u8],
}

/// Разбирает TCP-сегмент: заголовок >= 20, data offset в границах,
/// контрольная сумма с псевдозаголовком равна нулю.
pub fn parse_tcp<'a>(src: Ipv4, dst: Ipv4, payload: &'a [u8]) -> Option<TcpSegment<'a>> {
    if payload.len() < 20 {
        return None;
    }
    let off = usize::from(payload[12] >> 4) * 4;
    if off < 20 || off > payload.len() {
        return None;
    }
    if tcp_checksum(src, dst, payload) != 0 {
        return None;
    }
    Some(TcpSegment {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        seq: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        ack: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        flags: payload[13],
        window: u16::from_be_bytes([payload[14], payload[15]]),
        data: &payload[off..],
    })
}

/// Кодирует доменное имя метками DNS в `out`; возвращает длину или `None`
/// (пустая/слишком длинная метка, не влезает). Имя из одной точки и пустое
/// имя не принимаются, как и раньше в ядре.
pub fn encode_dns_name(name: &str, out: &mut [u8]) -> Option<usize> {
    let mut n = 0usize;
    for label in name.split('.') {
        let len = label.len();
        if len == 0 || len > 63 || n + 1 + len >= out.len() {
            return None;
        }
        out[n] = len as u8;
        out[n + 1..n + 1 + len].copy_from_slice(label.as_bytes());
        n += 1 + len;
    }
    if n >= out.len() {
        return None;
    }
    out[n] = 0;
    Some(n + 1)
}

/// Пропускает имя в DNS-ответе (метки или указатель сжатия).
fn skip_dns_name(data: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *data.get(i)?;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Указатель — два байта; усечённый указатель не принимаем.
            data.get(i + 1)?;
            return Some(i + 2);
        }
        if len & 0xC0 != 0 {
            return None; // зарезервированные типы меток 01/10
        }
        i = i.checked_add(1 + usize::from(len))?;
        if i > data.len() {
            return None;
        }
    }
}

/// Первый адрес типа `qtype` (A=1 — 4 байта, AAAA=28 — 16) и его TTL
/// из DNS-ответа с совпадающим id; `None` при ошибке сервера, не-ответе,
/// усечении (TC) или любой границе вне буфера (15.5 строки 9+14).
pub fn parse_dns_answer_typed<'a>(data: &'a [u8], id: u16, qtype: u16) -> Option<(&'a [u8], u32)> {
    if data.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([data[0], data[1]]) != id {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 || flags & 0x000F != 0 {
        return None;
    }
    let want_len = match qtype {
        1 => 4,
        28 => 16,
        _ => return None,
    };
    let qd = usize::from(u16::from_be_bytes([data[4], data[5]]));
    let an = usize::from(u16::from_be_bytes([data[6], data[7]]));
    let mut i = 12usize;
    for _ in 0..qd {
        i = skip_dns_name(data, i)?.checked_add(4)?;
        if i > data.len() {
            return None;
        }
    }
    for _ in 0..an {
        i = skip_dns_name(data, i)?;
        if i + 10 > data.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([data[i], data[i + 1]]);
        let ttl = u32::from_be_bytes([data[i + 4], data[i + 5], data[i + 6], data[i + 7]]);
        let rdlen = usize::from(u16::from_be_bytes([data[i + 8], data[i + 9]]));
        i += 10;
        if i + rdlen > data.len() {
            return None;
        }
        if rtype == qtype && rdlen == want_len {
            return Some((&data[i..i + rdlen], ttl));
        }
        i += rdlen;
    }
    None
}

/// Первый A-адрес из DNS-ответа с совпадающим id.
pub fn parse_dns_answer(data: &[u8], id: u16) -> Option<Ipv4> {
    let (addr, _) = parse_dns_answer_typed(data, id, 1)?;
    addr.try_into().ok()
}

/// Магическая cookie BOOTP/DHCP (RFC 2131).
pub const DHCP_MAGIC: u32 = 0x6382_5363;

/// Разобранный DHCP-ответ сервера (BOOTP + опции). Отсутствующие опции —
/// нули; решение о фазе/аренде принимает ядро, здесь только разбор.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DhcpReply {
    pub xid: u32,
    pub yiaddr: Ipv4,
    pub msg_type: u8,
    pub server: Ipv4,
    pub netmask: Ipv4,
    pub router: Ipv4,
    pub dns: Ipv4,
    /// Второй DNS из опции 6 (15.5 строка 14), `0.0.0.0` если нет.
    pub dns2: Ipv4,
    pub lease_s: u32,
    pub t1_s: u32,
    pub t2_s: u32,
}

/// Разбирает DHCP-ответ: BOOTREPLY, cookie, опции до End (255) или конца
/// буфера; усечённая опция обрывает разбор опций, а не паникует.
pub fn parse_dhcp_reply(data: &[u8]) -> Option<DhcpReply> {
    if data.len() < 240 || data[0] != 2 {
        return None;
    }
    if u32::from_be_bytes([data[236], data[237], data[238], data[239]]) != DHCP_MAGIC {
        return None;
    }
    let mut r = DhcpReply {
        xid: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        yiaddr: data[16..20].try_into().unwrap_or([0; 4]),
        ..DhcpReply::default()
    };
    let opt_ip = |v: &[u8]| -> Ipv4 { v[..4].try_into().unwrap_or([0; 4]) };
    let mut i = 240usize;
    while i < data.len() {
        let code = data[i];
        i += 1;
        if code == 255 {
            break;
        }
        if code == 0 {
            continue;
        }
        let Some(&len) = data.get(i) else { break };
        let len = usize::from(len);
        i += 1;
        let Some(v) = data.get(i..i + len) else { break };
        i += len;
        match code {
            53 if len >= 1 => r.msg_type = v[0],
            54 if len == 4 => r.server = opt_ip(v),
            1 if len == 4 => r.netmask = opt_ip(v),
            3 if len >= 4 => r.router = opt_ip(v),
            6 if len >= 4 => {
                r.dns = opt_ip(v);
                if len >= 8 {
                    r.dns2 = opt_ip(&v[4..]);
                }
            }
            51 if len == 4 => r.lease_s = u32::from_be_bytes(opt_ip(v)),
            58 if len == 4 => r.t1_s = u32::from_be_bytes(opt_ip(v)),
            59 if len == 4 => r.t2_s = u32::from_be_bytes(opt_ip(v)),
            _ => {}
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_arp_ipv4_udp() {
        let mut arp = [0u8; 28];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        arp[2..4].copy_from_slice(&ETH_IPV4.to_be_bytes());
        arp[4] = 6;
        arp[5] = 4;
        arp[6..8].copy_from_slice(&1u16.to_be_bytes());
        arp[14..18].copy_from_slice(&[10, 0, 2, 15]);
        let parsed_arp = parse_arp(&arp).expect("valid arp");
        assert_eq!(parsed_arp.oper, 1);
        assert_eq!(parsed_arp.spa, [10, 0, 2, 15]);

        let mut ip = [0u8; 32];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&32u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = PROTO_UDP;
        ip[12..16].copy_from_slice(&[10, 0, 2, 2]);
        ip[16..20].copy_from_slice(&[10, 0, 2, 15]);
        let sum = ipv4_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        ip[20..22].copy_from_slice(&53u16.to_be_bytes());
        ip[22..24].copy_from_slice(&1234u16.to_be_bytes());
        ip[24..26].copy_from_slice(&12u16.to_be_bytes());
        ip[28..32].copy_from_slice(b"pong");

        let parsed_ip = parse_ipv4(&ip).expect("valid ipv4");
        assert_eq!(parsed_ip.proto, PROTO_UDP);
        let parsed_udp = parse_udp(parsed_ip.payload).expect("valid udp");
        assert_eq!(parsed_udp.src_port, 53);
        assert_eq!(parsed_udp.dst_port, 1234);
        assert_eq!(parsed_udp.data, b"pong");
    }

    #[test]
    fn parses_ipv6_header() {
        let mut p = [0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = PROTO_ICMPV6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15]);
        p[24..40].copy_from_slice(&[0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..48].copy_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
        let v6 = parse_ipv6(&p).expect("valid ipv6");
        assert_eq!(v6.next_header, PROTO_ICMPV6);
        assert_eq!(v6.dst[15], 2);
        assert_eq!(v6.payload.len(), 8);
        assert!(parse_ipv6(&p[..39]).is_none());
        let mut bad = p;
        bad[4..6].copy_from_slice(&64u16.to_be_bytes());
        assert!(parse_ipv6(&bad).is_none());
    }

    #[test]
    fn ipv6_extension_headers_and_ra_dhcpv6() {
        // Hop-by-Hop (8 байт) -> UDP.
        let mut p = allocless_packet();
        p[6] = 0;
        p[40] = PROTO_UDP;
        p[41] = 0;
        let v6 = parse_ipv6(&p).expect("hop-by-hop");
        assert_eq!(v6.next_header, PROTO_UDP);
        assert_eq!(v6.payload.len(), 8);
        // Фрагмент со смещением отклоняется.
        p[6] = 44;
        p[40] = PROTO_UDP;
        p[42] = 0;
        p[43] = 0x08;
        assert!(parse_ipv6(&p).is_none());

        // RA с автономным префиксом fec0::/64 и флагом M.
        let mut ra = [0u8; 16 + 32];
        ra[0] = 134;
        ra[5] = 0x80;
        ra[16] = 3;
        ra[17] = 4;
        ra[18] = 64;
        ra[19] = 0xC0;
        ra[20..24].copy_from_slice(&3600u32.to_be_bytes());
        ra[24..28].copy_from_slice(&1800u32.to_be_bytes());
        ra[32] = 0xfe;
        ra[33] = 0xc0;
        let parsed = parse_router_advert(&ra).expect("ra");
        assert!(parsed.managed && !parsed.other);
        let (prefix, plen, valid, _) = parsed.prefix.expect("prefix");
        assert_eq!((prefix[0], prefix[1], plen, valid), (0xfe, 0xc0, 64, 3600));
        ra[17] = 0;
        assert!(parse_router_advert(&ra).is_none());

        // DHCPv6 Reply с IA_NA/IAADDR fec0::99.
        let mut msg = [0u8; 4 + 4 + 12 + 4 + 24];
        msg[0] = 7;
        msg[4..6].copy_from_slice(&3u16.to_be_bytes());
        msg[6..8].copy_from_slice(&40u16.to_be_bytes());
        msg[20..22].copy_from_slice(&5u16.to_be_bytes());
        msg[22..24].copy_from_slice(&24u16.to_be_bytes());
        msg[24] = 0xfe;
        msg[25] = 0xc0;
        msg[39] = 0x99;
        assert_eq!(parse_dhcpv6_addr(&msg).map(|a| a[15]), Some(0x99));
        msg[0] = 1;
        assert!(parse_dhcpv6_addr(&msg).is_none());
    }

    #[test]
    fn ipv6_repeat_ra_keeps_dhcp6_and_prefix_change_renumbers() {
        // Периодический RA того же префикса не затирает адрес DHCPv6
        // SLAAC-ом: DHCPv6 в терминальном состоянии сам не вернётся.
        let fec0 = [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let fec1 = [0xfe, 0xc1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut slaac0 = fec0;
        slaac0[8..].copy_from_slice(&[0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56]);
        let mut slaac1 = fec1;
        slaac1[8..].copy_from_slice(&slaac0[8..]);
        let mut dhcp6 = fec0;
        dhcp6[15] = 0x99;
        let mut static_addr = fec0;
        static_addr[15] = 0x15;

        let mut st = Ipv6AddrState::new(static_addr);
        let out = st.on_ra_prefix(fec0, 64, slaac0, 3600, 1800, 0, 100);
        assert_eq!(out.kind, RaOutcomeKind::AdoptedSlaac);
        assert!(out.addr_changed && !out.dhcp6_reset);
        assert_eq!((st.addr, st.source), (slaac0, Ipv6AddrSource::Slaac));
        assert_eq!(st.slaac.map(|s| s.valid_until), Some(360_000));
        assert_eq!(st.slaac.map(|s| s.preferred_until), Some(180_000));

        // Повторный RA при SLAAC: только lifetimes, адрес тот же.
        let out = st.on_ra_prefix(fec0, 64, slaac0, 3600, 1800, 1_000, 100);
        assert_eq!(out.kind, RaOutcomeKind::RefreshedSlaac);
        assert!(!out.addr_changed);
        assert_eq!(st.slaac.map(|s| s.valid_until), Some(361_000));

        // DHCPv6 по M-флагу: старт один раз, Reply только после Advertise.
        assert!(st.start_dhcp6());
        assert!(!st.start_dhcp6());
        assert!(!st.on_dhcp6_reply(dhcp6));
        assert!(st.on_dhcp6_advertise());
        assert!(st.on_dhcp6_reply(dhcp6));
        assert_eq!((st.addr, st.source, st.dhcp6_state), (dhcp6, Ipv6AddrSource::Dhcp6, 3));

        // Главный изъян: периодический RA того же префикса после DHCPv6.
        let out = st.on_ra_prefix(fec0, 64, slaac0, 3600, 1800, 2_000, 100);
        assert_eq!(out.kind, RaOutcomeKind::KeptDhcp6);
        assert_eq!((out.addr, out.addr_changed, out.dhcp6_reset), (dhcp6, false, false));
        assert_eq!((st.addr, st.source, st.dhcp6_state), (dhcp6, Ipv6AddrSource::Dhcp6, 3));
        // Lifetimes SLAAC-кандидата при этом обновлены, а не потеряны.
        assert_eq!(st.slaac.map(|s| (s.addr, s.valid_until)), Some((slaac0, 362_000)));
        assert!(!st.start_dhcp6(), "готовая аренда не перезапускается RA");

        // Истечение кандидата при живом DHCPv6 текущий адрес не трогает.
        assert_eq!(st.expire_slaac(362_000, static_addr), Some(false));
        assert_eq!((st.addr, st.source), (dhcp6, Ipv6AddrSource::Dhcp6));

        // Смена префикса: адрес DHCPv6 вне нового префикса — перенумерация
        // на SLAAC и сброс DHCPv6, чтобы M-флаг мог запустить его заново.
        let out = st.on_ra_prefix(fec1, 64, slaac1, 3600, 1800, 3_000, 100);
        assert_eq!(out.kind, RaOutcomeKind::Renumbered);
        assert!(out.addr_changed && out.dhcp6_reset);
        assert_eq!((st.addr, st.source, st.dhcp6_state), (slaac1, Ipv6AddrSource::Slaac, 0));
        assert!(st.start_dhcp6());

        // Смена префикса при идущей транзакции DHCPv6 тоже сбрасывает её.
        let out = st.on_ra_prefix(fec0, 64, slaac0, 3600, 1800, 4_000, 100);
        assert_eq!(out.kind, RaOutcomeKind::AdoptedSlaac);
        assert!(out.dhcp6_reset);
        assert_eq!(st.dhcp6_state, 0);

        // Истечение текущего SLAAC-адреса — откат на статический.
        assert_eq!(st.expire_slaac(363_999, static_addr), None);
        assert_eq!(st.expire_slaac(364_000, static_addr), Some(true));
        assert_eq!((st.addr, st.source), (static_addr, Ipv6AddrSource::Static));

        assert!(ipv6_prefix_contains(fec0, 64, dhcp6));
        assert!(!ipv6_prefix_contains(fec1, 64, dhcp6));
        assert!(ipv6_prefix_contains(fec0, 0, dhcp6));
        assert!(!ipv6_prefix_contains(fec0, 129, dhcp6));
    }

    fn allocless_packet() -> [u8; 56] {
        let mut p = [0u8; 56];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&16u16.to_be_bytes());
        p[7] = 64;
        p
    }

    #[test]
    fn rejects_malformed_packets() {
        assert!(parse_arp(&[0; 27]).is_none());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert!(parse_ipv4(&ip).is_none());
        assert!(parse_udp(&[0, 1, 0, 2, 0, 4, 0, 0]).is_none());
    }

    #[test]
    fn tcp_segment_roundtrip_and_checksum_gate() {
        let src = [10, 0, 2, 15];
        let dst = [10, 0, 2, 2];
        let mut seg = [0u8; 25];
        seg[0..2].copy_from_slice(&1234u16.to_be_bytes());
        seg[2..4].copy_from_slice(&80u16.to_be_bytes());
        seg[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        seg[12] = 5 << 4;
        seg[13] = 0x18; // PSH|ACK
        seg[14..16].copy_from_slice(&4096u16.to_be_bytes());
        seg[20..].copy_from_slice(b"hello");
        let sum = tcp_checksum(src, dst, &seg);
        seg[16..18].copy_from_slice(&sum.to_be_bytes());
        let p = parse_tcp(src, dst, &seg).expect("valid tcp");
        assert_eq!((p.src_port, p.dst_port, p.seq), (1234, 80, 0xDEAD_BEEF));
        assert_eq!(p.data, b"hello");
        // Чужая пара адресов, битый байт и усечения — отказ, не паника.
        assert!(parse_tcp(src, [10, 0, 2, 3], &seg).is_none());
        let mut bad = seg;
        bad[20] ^= 1;
        assert!(parse_tcp(src, dst, &bad).is_none());
        assert!(parse_tcp(src, dst, &seg[..19]).is_none());
        let mut off = seg;
        off[12] = 4 << 4; // data offset < 20
        assert!(parse_tcp(src, dst, &off).is_none());
        off[12] = 15 << 4; // data offset за буфером
        assert!(parse_tcp(src, dst, &off).is_none());
    }

    #[test]
    fn dns_answer_with_compression_and_rejects() {
        // Ответ: вопрос example.com A, ответ — указатель 0xC00C, A 93.184.216.34.
        let mut q = [0u8; 64];
        q[0..2].copy_from_slice(&0x434Fu16.to_be_bytes());
        q[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        q[4..6].copy_from_slice(&1u16.to_be_bytes());
        q[6..8].copy_from_slice(&1u16.to_be_bytes());
        let n = encode_dns_name("example.com", &mut q[12..]).expect("encode");
        let mut i = 12 + n;
        q[i..i + 4].copy_from_slice(&[0, 1, 0, 1]);
        i += 4;
        q[i..i + 2].copy_from_slice(&[0xC0, 0x0C]);
        i += 2;
        q[i..i + 10].copy_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        i += 10;
        q[i..i + 4].copy_from_slice(&[93, 184, 216, 34]);
        i += 4;
        assert_eq!(parse_dns_answer(&q[..i], 0x434F), Some([93, 184, 216, 34]));
        assert_eq!(parse_dns_answer(&q[..i], 0x434E), None); // чужой id
        assert_eq!(parse_dns_answer(&q[..i - 1], 0x434F), None); // усечён rdata
        let mut nx = q;
        nx[3] = 0x83; // NXDOMAIN
        assert_eq!(parse_dns_answer(&nx[..i], 0x434F), None);
        let mut reserved = q;
        reserved[12] = 0x40; // зарезервированный тип метки
        assert_eq!(parse_dns_answer(&reserved[..i], 0x434F), None);
        let mut out = [0u8; 8];
        assert_eq!(encode_dns_name("a..b", &mut out), None);
        assert_eq!(encode_dns_name("", &mut out), None);
        assert_eq!(encode_dns_name("toolong.example", &mut out), None);
    }

    #[test]
    fn dhcp_reply_options_and_truncation() {
        let mut p = [0u8; 300];
        p[0] = 2;
        p[4..8].copy_from_slice(&0x434F_5301u32.to_be_bytes());
        p[16..20].copy_from_slice(&[10, 0, 2, 15]);
        p[236..240].copy_from_slice(&DHCP_MAGIC.to_be_bytes());
        let opts: &[u8] = &[
            53, 1, 2, // OFFER
            54, 4, 10, 0, 2, 2, // server
            1, 4, 255, 255, 255, 0, // netmask
            3, 4, 10, 0, 2, 2, // router
            6, 4, 10, 0, 2, 3, // dns
            51, 4, 0, 0, 0x0E, 0x10, // lease 3600
            0, // pad
            255,
        ];
        p[240..240 + opts.len()].copy_from_slice(opts);
        let r = parse_dhcp_reply(&p).expect("offer");
        assert_eq!(r.msg_type, 2);
        assert_eq!(r.yiaddr, [10, 0, 2, 15]);
        assert_eq!(r.dns, [10, 0, 2, 3]);
        assert_eq!(r.lease_s, 3600);
        // BOOTREQUEST, битая cookie и усечённая опция.
        let mut bad = p;
        bad[0] = 1;
        assert!(parse_dhcp_reply(&bad).is_none());
        bad = p;
        bad[239] ^= 1;
        assert!(parse_dhcp_reply(&bad).is_none());
        assert!(parse_dhcp_reply(&p[..239]).is_none());
        let cut = parse_dhcp_reply(&p[..245]).expect("truncated option stops, header kept");
        assert_eq!(cut.msg_type, 2);
        assert_eq!(cut.server, [0; 4]);
    }
}
