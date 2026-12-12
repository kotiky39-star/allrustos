//! ICMP: echo request/reply (ping).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::ipv4::{build, checksum};
use super::{ETH_IPV4, Ipv4, Mac, send_ethernet};

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const PING_ID: u16 = 0x0C05;
const PROTO_ICMP: u8 = 1;

/// Последний полученный seq + 1 (0 — ответа ещё не было).
static LAST_REPLY: AtomicU32 = AtomicU32::new(0);

fn echo(kind: u8, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut p = alloc::vec![0u8; 8 + data.len()];
    p[0] = kind;
    p[1] = 0;
    p[4..6].copy_from_slice(&PING_ID.to_be_bytes());
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[8..].copy_from_slice(data);
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

/// Отправляет echo request и ждёт ответ с тем же seq.
pub fn ping(dst: Ipv4, seq: u16, timeout_ms: u64) -> bool {
    LAST_REPLY.store(0, Ordering::Relaxed);
    let data = *b"COS-ping-0123456";
    let request = echo(ECHO_REQUEST, seq, &data);
    if !super::send_ipv4(dst, PROTO_ICMP, &request) {
        return false;
    }
    let rounds = (timeout_ms / 10).max(1);
    for _ in 0..rounds {
        crate::time::sleep_ms(10);
        super::poll();
        if LAST_REPLY.load(Ordering::Relaxed) == u32::from(seq) + 1 {
            return true;
        }
    }
    false
}

/// Обрабатывает ICMP-пакет.
pub fn handle(src_ip: Ipv4, src_mac: Mac, payload: &[u8]) {
    if payload.len() < 8 {
        return;
    }
    let kind = payload[0];
    let id = u16::from_be_bytes([payload[4], payload[5]]);
    let seq = u16::from_be_bytes([payload[6], payload[7]]);
    match kind {
        ECHO_REPLY if id == PING_ID => {
            LAST_REPLY.store(u32::from(seq) + 1, Ordering::Relaxed);
        }
        ECHO_REQUEST => {
            // Отвечаем тому же отправителю на его MAC (без ARP-резолва).
            let reply = echo(ECHO_REPLY, seq, &payload[8..]);
            let pkt = build(src_ip, PROTO_ICMP, &reply);
            if !pkt.is_empty() {
                send_ethernet(src_mac, ETH_IPV4, &pkt);
            }
        }
        _ => {}
    }
}
