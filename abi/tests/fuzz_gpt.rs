//! Реестр 15.5 строка 9: фаззинг GPT-геометрии (`make fuzz ITER=N`,
//! тот же тест входит в `make unit` с ITER по умолчанию).
//! Мутирует валидный образ из fixtures/slotimg (тот же, что в
//! tools/gpt_geometry_test.rs): заголовки, таблицы, CRC, PMBR.
//! `verify` не должен паниковать; успешные проверки обязаны встречаться
//! (мутации вне значимых полей), иначе фаззер вакуумен.

use abi::gpt_geometry::{ReadSectors512, Reject, Scratch, SECTOR, verify};

const LAYOUT: &[u8] = include_bytes!("../../tools/fixtures/slotimg/layout.img");

struct Ram<'a> {
    source: &'a [u8],
    cap_calls: usize,
}

impl ReadSectors512 for Ram<'_> {
    fn capacity_blocks(&mut self) -> Result<u64, Reject> {
        self.cap_calls += 1;
        Ok((self.source.len() / SECTOR) as u64)
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject> {
        let at = (lba as usize).checked_mul(SECTOR).ok_or(Reject::Io)?;
        buf.copy_from_slice(self.source.get(at..at + SECTOR).ok_or(Reject::Io)?);
        Ok(())
    }
}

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

#[test]
fn fuzz_gpt_no_panic() {
    assert_eq!(LAYOUT.len() % SECTOR, 0);
    let mut clean = Ram { source: LAYOUT, cap_calls: 0 };
    assert!(verify(&mut clean, &mut Scratch::new()).is_ok(), "fixture layout.img валиден");
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2_000);
    // Фиксированный сид; образ 150 КиБ копируется на итерацию, поэтому
    // ITER по умолчанию меньше, чем у сетевых парсеров.
    let mut rng = Rng(0x1550_0009_6007_0001);
    let mut panics = 0u64;
    let mut ok = 0u64;
    let mut rejected = 0u64;
    for _ in 0..iters {
        let mut data = LAYOUT.to_vec();
        // Мутации концентрируем в метаданных: PMBR, оба заголовка и обе
        // таблицы (начало и конец образа), а не в данных разделов.
        let tail = data.len() - 33 * SECTOR;
        for _ in 0..1 + rng.below(6) {
            let idx = if rng.below(2) == 0 {
                rng.below(34 * SECTOR)
            } else {
                tail + rng.below(33 * SECTOR)
            };
            match rng.below(3) {
                0 => data[idx] ^= 1 << rng.below(8),
                1 => data[idx] = rng.next() as u8,
                _ => data[idx] = 0,
            }
        }
        let result = std::panic::catch_unwind(|| {
            let mut ram = Ram { source: &data, cap_calls: 0 };
            verify(&mut ram, &mut Scratch::new()).is_ok()
        });
        match result {
            Ok(true) => ok += 1,
            Ok(false) => rejected += 1,
            Err(_) => panics += 1,
        }
    }
    eprintln!("fuzz_gpt: {iters} iterations, {ok} verified, {rejected} rejected");
    assert_eq!(panics, 0, "fuzz_gpt: {panics} panics over {iters} iterations");
    assert!(ok > 0, "fuzz_gpt: ни один мутированный образ не прошёл — фаззер вакуумен");
    assert!(rejected > 0, "fuzz_gpt: ни один мутированный образ не отвергнут");
}
