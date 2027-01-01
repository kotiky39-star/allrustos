//! WP16.5.8a: хост-тесты ChaCha20-CSPRNG (`abi::csprng`).
//!
//! Детерминированные векторы посчитаны независимой реализацией
//! ChaCha20 (RFC 8439) на хосте, а не самим модулем: seed 00..1f,
//! nonce 0, счётчик 0 — первый блок; после fill(32) переключевание
//! берёт блок счётчика 1 (новый ключ — байты 0..32, nonce — 32..44),
//! второй fill — блок счётчика 0 нового ключа.

use abi::crypto::chacha20_block;
use abi::csprng::{wipe, Csprng, SEED_LEN};

fn seed() -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    for (i, b) in s.iter_mut().enumerate() {
        *b = i as u8;
    }
    s
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn deterministic_vector_and_fast_key_erasure() {
    let mut rng = Csprng::new();
    rng.seed(&seed());
    let mut first = [0u8; 32];
    assert!(rng.fill(&mut first));
    assert_eq!(
        hex(&first),
        "39fd2b7dd9c5196a8dbd0377b8dc4a498a35d86fbcde6accb2cc7d4cd8ea2492"
    );
    // Второй батч — не продолжение потока старого ключа (блок счётчика 1
    // старого ключа ушёл в переключевание, а не в выдачу), а первый блок
    // нового ключа: вектор независимой реализации.
    let continuation = chacha20_block(&seed(), &[0; 12], 1);
    let mut second = [0u8; 32];
    assert!(rng.fill(&mut second));
    assert_eq!(
        hex(&second),
        "c6e59021d238e39edc84041ec9ce1f1521151486d9d365a6d4c0b2f06dadd65e"
    );
    assert_ne!(second, continuation[..32]);
    assert_ne!(first, second);
}

#[test]
fn unseeded_refuses_and_zeroes() {
    let mut rng = Csprng::new();
    assert!(!rng.is_seeded());
    let mut buf = [0xAAu8; 32];
    assert!(!rng.fill(&mut buf));
    assert_eq!(buf, [0; 32], "отказ обязан занулить буфер, а не оставить мусор");
    // Пустой батч без seed — тоже отказ: качества нет.
    assert!(!rng.fill(&mut []));
}

#[test]
fn reseed_changes_stream_deterministically() {
    let mut a = Csprng::new();
    a.seed(&seed());
    let mut b = Csprng::new();
    b.seed(&seed());
    let fresh = [0x5Au8; SEED_LEN];
    b.reseed(&fresh);
    let mut out_a = [0u8; 32];
    let mut out_b = [0u8; 32];
    assert!(a.fill(&mut out_a));
    assert!(b.fill(&mut out_b));
    assert_ne!(out_a, out_b, "reseed обязан менять поток");
    // Тот же reseed на том же состоянии детерминирован (хост-вектор,
    // в госте seed даёт только аппаратный источник ядра).
    let mut c = Csprng::new();
    c.seed(&seed());
    c.reseed(&fresh);
    let mut out_c = [0u8; 32];
    assert!(c.fill(&mut out_c));
    assert_eq!(out_b, out_c);
    // Reseed на незасеянном = seed.
    let mut d = Csprng::new();
    d.reseed(&seed());
    assert!(d.is_seeded());
    let mut out_d = [0u8; 32];
    assert!(d.fill(&mut out_d));
    assert_eq!(out_d, out_a);
}

#[test]
fn blocks_do_not_repeat_within_and_across_batches() {
    let mut rng = Csprng::new();
    rng.seed(&seed());
    let mut big = [0u8; 256];
    assert!(rng.fill(&mut big));
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(
                &big[i * 64..(i + 1) * 64],
                &big[j * 64..(j + 1) * 64],
                "блоки {i} и {j} внутри батча совпали"
            );
        }
    }
    assert!(big.iter().any(|&b| b != 0));
    // Следующий батч после переключевания не повторяет предыдущий.
    let mut next = [0u8; 256];
    assert!(rng.fill(&mut next));
    assert_ne!(big, next);
}

#[test]
fn erase_returns_to_refusal() {
    let mut rng = Csprng::new();
    rng.seed(&seed());
    let mut buf = [0u8; 16];
    assert!(rng.fill(&mut buf));
    rng.erase();
    assert!(!rng.is_seeded());
    let mut buf2 = [0x11u8; 16];
    assert!(!rng.fill(&mut buf2));
    assert_eq!(buf2, [0; 16]);
}

#[test]
fn wipe_zeroes() {
    let mut buf = [0xFFu8; 64];
    wipe(&mut buf);
    assert_eq!(buf, [0; 64]);
}
