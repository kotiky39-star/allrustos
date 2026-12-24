//! WP10.2: ASLR для userland — источник случайности и выбор баз.
//!
//! Окна и арифметика выбора — `abi::aslr` (хост-тесты там же): PIE
//! [0x0800_0000, 0x4000_0000), `.so` [0x4000_0000, 0x8000_0000), подсказка
//! `mmap` [0x1_0000_0000, 0x1_4000_0000), вершина стека — 2^20 страниц вниз
//! от 0x7FFF_FFFF_0000. Энтропия при максимальном образе: PIE ≈17.8 бит,
//! `.so` ≈18.0, `mmap` 18, стек 20; совпадение баз двух запусков —
//! не вероятнее ~4.4e-6.
//!
//! Источник: `rdrand` (тот же, что канарейка WP10.5; в QEMU/TCG `+rdrand`
//! включается явно в тестах), до 16 попыток на выбор. Без `rdrand` —
//! fallback: микс `rdtsc` с монотонным счётчиком выборов. Fallback честно
//! слабый: базы различаются между запусками (счётчик+момент), но
//! предсказуемы для того, кто знает момент загрузки и число выборов, —
//! это не криптографическая случайность, а деградация до «не фиксировано».
//! Счётчик примешивается и при `rdrand`: два подряд выбора не совпадут
//! даже при гипотетически залипшем генераторе.
//!
//! `ET_EXEC`-программы не рандомизируются: их сегменты привязаны к
//! абсолютным адресам файла (0x400000), случайная база требует PIE.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::stack_protector::{cpuid_reg, mix, rdrand, rdtsc};

/// Кэш наличия rdrand: 0 — ещё не проверяли, 1 — есть, 2 — нет.
/// Гонка SMP безвредна: все CPU пишут одно и то же значение.
static RDRAND: AtomicU32 = AtomicU32::new(0);
/// Монотонный счётчик выборов (примешивается к каждому значению).
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn has_rdrand() -> bool {
    match RDRAND.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let present = cpuid_reg(1, 2) & (1 << 30) != 0;
            RDRAND.store(if present { 1 } else { 2 }, Ordering::Relaxed);
            present
        }
    }
}

/// Название источника для журнала загрузки.
pub fn source_name() -> &'static str {
    if has_rdrand() { "rdrand" } else { "tsc-mix" }
}

/// Очередное 64-битное случайное число для выбора базы.
pub fn random_u64() -> u64 {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut x = mix(n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xa5a5_5a5a_1234_5678);
    if has_rdrand() {
        for _ in 0..16 {
            if let Some(v) = rdrand() {
                return mix(x ^ v);
            }
        }
        // Генератор временно недоступен (CF=0 16 раз подряд): честный
        // fallback на TSC ниже, а не фиксированная база.
    }
    if cpuid_reg(1, 3) & (1 << 4) != 0 {
        x = mix(x ^ rdtsc());
        x = mix(x ^ rdtsc().rotate_left(23));
    }
    x
}

/// Случайная база образа размером `span` в окне `window` (`abi::aslr`).
pub fn pick_base(window: (u64, u64), span: u64) -> Option<u64> {
    abi::aslr::pick_base(random_u64(), window, span)
}

/// Случайная вершина пользовательского стека (`abi::aslr::pick_stack_top`).
pub fn pick_stack_top() -> u64 {
    abi::aslr::pick_stack_top(random_u64())
}
