//! Реестр 15.5 строка 9: фаззинг USB-дескрипторов (`make fuzz ITER=N`,
//! тот же тест входит в `make unit` с ITER по умолчанию).
//! Мутирует валидную составную конфигурацию HID+MSC и device descriptor;
//! разбор не должен паниковать и зависать (нулевые длины цепочек).

use abi::usb::{
    parse_config_header, parse_device_descriptor, parse_hid_keyboard, parse_mass_storage,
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

fn seed_cfg() -> Vec<u8> {
    let mut c = vec![0u8; 57];
    c[0..9].copy_from_slice(&[9, 2, 57, 0, 2, 1, 0, 0x80, 50]);
    c[9..18].copy_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0]);
    c[18..27].copy_from_slice(&[9, 0x21, 0x11, 0x01, 0, 1, 0x22, 0x3F, 0]);
    c[27..34].copy_from_slice(&[7, 5, 0x81, 3, 8, 0, 10]);
    c[34..43].copy_from_slice(&[9, 4, 1, 0, 2, 8, 6, 0x50, 0]);
    c[43..50].copy_from_slice(&[7, 5, 0x82, 2, 0, 2, 0]);
    c[50..57].copy_from_slice(&[7, 5, 0x02, 2, 0, 2, 0]);
    c
}

fn seed_dev() -> Vec<u8> {
    let mut d = vec![0u8; 18];
    d[0] = 18;
    d[1] = 1;
    d[2..4].copy_from_slice(&0x0200u16.to_le_bytes());
    d[7] = 64;
    d[8..10].copy_from_slice(&0x0627u16.to_le_bytes());
    d
}

fn mutate(seed: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = seed.to_vec();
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
fn fuzz_usb_no_panic() {
    let cfg_seed = seed_cfg();
    let dev_seed = seed_dev();
    assert!(parse_hid_keyboard(&cfg_seed).is_some());
    assert!(parse_mass_storage(&cfg_seed).is_some());
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10_000);
    // Фиксированный сид: прогон воспроизводим байт-в-байт.
    let mut rng = Rng(0x1550_0009_0B5E_ED01);
    let mut panics = 0u64;
    let mut parsed = [0u64; 4]; // hid/msc/device/config
    for _ in 0..iters {
        let cfg = mutate(&cfg_seed, &mut rng);
        let dev = mutate(&dev_seed, &mut rng);
        let result = std::panic::catch_unwind(|| {
            [
                parse_hid_keyboard(&cfg).is_some(),
                parse_mass_storage(&cfg).is_some(),
                parse_device_descriptor(&dev).is_some(),
                parse_config_header(&cfg).is_some(),
            ]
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
        "fuzz_usb: {} iterations, hid/msc/device/config parsed {}",
        iters,
        parsed.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("/")
    );
    assert_eq!(panics, 0, "fuzz_usb: {} panics over {} iterations", panics, iters);
    assert!(parsed.iter().all(|n| *n > 0), "fuzz_usb: валидные дескрипторы ни разу не разобраны");
}
