//! WP4.4: фаззинг сетевых парсеров ARP/IPv4/UDP на хосте (`make fuzz ITER=N`).
//! Берёт валидные пакеты и случайный мусор, применяет мутации и требует,
//! чтобы разбор не паниковал.

use abi::net::{
    DHCP_MAGIC, ETH_IPV4, PROTO_UDP, encode_dns_name, ipv4_checksum, parse_arp, parse_dhcp_reply,
    parse_dns_answer, parse_ipv4, parse_ipv6, parse_tcp, parse_udp, tcp_checksum,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn seed_arp() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0..2].copy_from_slice(&1u16.to_be_bytes());
    p[2..4].copy_from_slice(&ETH_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&1u16.to_be_bytes());
    p
}

fn seed_ipv4_udp() -> Vec<u8> {
    let mut p = vec![0u8; 36];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&36u16.to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    let sum = ipv4_checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[24..26].copy_from_slice(&16u16.to_be_bytes());
    p
}


fn seed_tcp() -> Vec<u8> {
    let mut p = vec![0u8; 25];
    p[0..2].copy_from_slice(&1234u16.to_be_bytes());
    p[2..4].copy_from_slice(&80u16.to_be_bytes());
    p[12] = 5 << 4;
    p[13] = 0x18;
    p[14..16].copy_from_slice(&4096u16.to_be_bytes());
    p[20..].copy_from_slice(b"hello");
    let sum = tcp_checksum([10, 0, 2, 15], [10, 0, 2, 2], &p);
    p[16..18].copy_from_slice(&sum.to_be_bytes());
    p
}

fn seed_dns() -> Vec<u8> {
    let mut q = vec![0u8; 64];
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
    q.truncate(i + 4);
    q
}

fn seed_dhcp() -> Vec<u8> {
    let mut p = vec![0u8; 300];
    p[0] = 2;
    p[4..8].copy_from_slice(&0x434F_5301u32.to_be_bytes());
    p[16..20].copy_from_slice(&[10, 0, 2, 15]);
    p[236..240].copy_from_slice(&DHCP_MAGIC.to_be_bytes());
    let opts: &[u8] = &[53, 1, 2, 54, 4, 10, 0, 2, 2, 1, 4, 255, 255, 255, 0, 51, 4, 0, 0, 0x0E, 0x10, 255];
    p[240..240 + opts.len()].copy_from_slice(opts);
    p
}

fn seed_ipv6() -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&8u16.to_be_bytes());
    p[6] = 58;
    p[7] = 64;
    p[40..48].copy_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
    p
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
    if out.is_empty() {
        out.push(0);
    }
    for _ in 0..1 + rng.below(5) {
        if out.is_empty() {
            out.push(0);
        }
        match rng.below(4) {
            0 => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(out.len());
                out[i] = rng.next() as u8;
            }
            2 => {
                let len = rng.below(out.len());
                out.truncate(len);
            }
            _ => {
                let pos = rng.below(out.len() + 1);
                out.insert(pos, rng.next() as u8);
            }
        }
    }
    out
}

#[test]
fn fuzz_net_no_panic() {
    let arp_seed = seed_arp();
    let ip_seed = seed_ipv4_udp();
    let tcp_seed = seed_tcp();
    let dns_seed = seed_dns();
    let dhcp_seed = seed_dhcp();
    let v6_seed = seed_ipv6();
    assert!(parse_tcp([10, 0, 2, 15], [10, 0, 2, 2], &tcp_seed).is_some());
    assert!(parse_dns_answer(&dns_seed, 0x434F).is_some());
    assert!(parse_dhcp_reply(&dhcp_seed).is_some());
    assert!(parse_ipv6(&v6_seed).is_some());
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10_000);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut panics = 0u64;
    // Доказательство, что мутации доходят до успешного разбора (печатается с `--nocapture`).
    let mut parsed = [0u64; 7];
    for _ in 0..iters {
        let arp_data = mutate(&arp_seed, &mut rng);
        let ip_data = mutate(&ip_seed, &mut rng);
        let udp_data = mutate(&ip_seed[20..], &mut rng);
        let mut tcp_data = mutate(&tcp_seed, &mut rng);
        // Половина итераций: пересчитать контрольную сумму после мутации,
        // иначе фаззер почти всегда останавливается на checksum-гейте и
        // не проверяет разбор полей/offset (было 12/20000 успешных).
        if rng.below(2) == 0 && tcp_data.len() >= 20 {
            tcp_data[16] = 0;
            tcp_data[17] = 0;
            let sum = tcp_checksum([10, 0, 2, 15], [10, 0, 2, 2], &tcp_data);
            tcp_data[16..18].copy_from_slice(&sum.to_be_bytes());
        }
        let dns_data = mutate(&dns_seed, &mut rng);
        let dhcp_data = mutate(&dhcp_seed, &mut rng);
        let v6_data = mutate(&v6_seed, &mut rng);
        let result = std::panic::catch_unwind(|| {
            let mut hit = [false; 7];
            hit[0] = parse_arp(&arp_data).is_some();
            if let Some(ip) = parse_ipv4(&ip_data) {
                hit[1] = true;
                hit[2] = parse_udp(ip.payload).is_some();
            }
            let _ = parse_udp(&udp_data);
            hit[3] = parse_tcp([10, 0, 2, 15], [10, 0, 2, 2], &tcp_data).is_some();
            hit[4] = parse_dns_answer(&dns_data, 0x434F).is_some();
            hit[5] = parse_dhcp_reply(&dhcp_data).is_some();
            hit[6] = parse_ipv6(&v6_data).is_some();
            hit
        });
        match result {
            Ok(hit) => {
                for (count, ok) in parsed.iter_mut().zip(hit) {
                    *count += u64::from(ok);
                }
            }
            Err(_) => panics += 1,
        }
    }
    eprintln!(
        "fuzz_net: {} iterations, arp/ipv4/udp/tcp/dns/dhcp/ipv6 parsed {}",
        iters,
        parsed.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("/")
    );
    assert_eq!(panics, 0, "fuzz_net: {} panics over {} iterations", panics, iters);
    assert!(parsed.iter().all(|n| *n > 0), "fuzz_net: валидные пакеты ни разу не разобраны");
}
