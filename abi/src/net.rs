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

/// Разбирает IPv6-пакет: версия 6 и границы длины (заголовок 40 байт).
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
    Some(Ipv6Packet { next_header: packet[6], src, dst, payload: &packet[40..total] })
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
    fn rejects_malformed_packets() {
        assert!(parse_arp(&[0; 27]).is_none());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert!(parse_ipv4(&ip).is_none());
        assert!(parse_udp(&[0, 1, 0, 2, 0, 4, 0, 0]).is_none());
    }
}
