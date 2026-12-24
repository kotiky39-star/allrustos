//! libgnu.so — стенд WP11.1.2: библиотека только с DT_GNU_HASH.
//!
//! Собирается в Makefile с `--hash-style=gnu` (без SysV DT_HASH), поэтому
//! загрузчик обязан найти символы по `.gnu.hash` (bloom + bucket/chain) и
//! вывести число символов из таблицы, а не из nchain. Несколько экспортов
//! разных имён заполняют разные корзины; `dynload` вызывает `gnu_answer` и
//! `gnu_add`, проверяет счётчик и отсутствие символа.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

/// Счётчик в .bss библиотеки (экспорт: доступ изнутри идёт через GOT).
#[unsafe(no_mangle)]
pub static GNU_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Главный маркер стенда: dynload ожидает 42.
#[unsafe(no_mangle)]
pub extern "C" fn gnu_answer() -> u64 {
    42
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn gnu_add(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn gnu_mul(a: i64, b: i64) -> i64 {
    a.wrapping_mul(b)
}

/// Увеличивает счётчик и возвращает новое значение (1, 2, ...).
#[unsafe(no_mangle)]
pub extern "C" fn gnu_inc() -> u64 {
    GNU_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}
