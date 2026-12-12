//! WP4.4: фаззинг сетевых парсеров ARP/IPv4/UDP на хосте (`make fuzz ITER=N`).
//! Берёт валидные пакеты и случайный мусор, применяет мутации и требует,
//! чтобы разбор не паниковал.

use abi::net::{ETH_IPV4, PROTO_UDP, ipv4_checksum, parse_arp, parse_ipv4, parse_udp};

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
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10_000);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut panics = 0u64;
    // Доказательство, что мутации доходят до успешного разбора (печатается с `--nocapture`).
    let mut parsed = [0u64; 3];
    for _ in 0..iters {
        let arp_data = mutate(&arp_seed, &mut rng);
        let ip_data = mutate(&ip_seed, &mut rng);
        let udp_data = mutate(&ip_seed[20..], &mut rng);
        let result = std::panic::catch_unwind(|| {
            let mut hit = [false; 3];
            hit[0] = parse_arp(&arp_data).is_some();
            if let Some(ip) = parse_ipv4(&ip_data) {
                hit[1] = true;
                hit[2] = parse_udp(ip.payload).is_some();
            }
            let _ = parse_udp(&udp_data);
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
        "fuzz_net: {} iterations, arp/ipv4/udp parsed {}",
        iters,
        parsed.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("/")
    );
    assert_eq!(panics, 0, "fuzz_net: {} panics over {} iterations", panics, iters);
    assert!(parsed.iter().all(|n| *n > 0), "fuzz_net: валидные пакеты ни разу не разобраны");
}
