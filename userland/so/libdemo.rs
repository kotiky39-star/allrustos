//! libdemo.so — демонстрационная разделяемая библиотека WP2.3.
//!
//! Собирается вне cargo (см. Makefile): `rustc --crate-type lib --emit=obj`
//! с `-C relocation-model=pic -Z plt=yes`, затем `rust-lld -shared`
//! (`x86_64-unknown-none` не поддерживает `cdylib`). Каждая функция
//! нарочно порождает свой тип релокации, чтобы `dynload` проверил загрузчик:
//! * `cos_inc` — экспортируемый счётчик через GOT: R_X86_64_GLOB_DAT;
//! * `cos_twice_add` — вызов `cos_add` через PLT: R_X86_64_JUMP_SLOT (.rela.plt);
//! * `cos_apply` — таблица указателей на локальные функции: R_X86_64_RELATIVE;
//! * `COS_ADD_PTR` — указатель на экспорт в данных: R_X86_64_64 (в RELRO).
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

/// Счётчик в .bss библиотеки (экспорт: доступ изнутри идёт через GOT).
#[unsafe(no_mangle)]
pub static COS_COUNTER: AtomicU64 = AtomicU64::new(0);

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn cos_add(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

/// Увеличивает счётчик и возвращает новое значение (1, 2, ...).
#[unsafe(no_mangle)]
pub extern "C" fn cos_inc() -> u64 {
    COS_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// (a + b) * 2 — вызов экспорта через PLT.
#[unsafe(no_mangle)]
pub extern "C" fn cos_twice_add(a: i64, b: i64) -> i64 {
    cos_add(a, b).wrapping_mul(2)
}

extern "C" fn sub_impl(a: i64, b: i64) -> i64 {
    a.wrapping_sub(b)
}

extern "C" fn mul_impl(a: i64, b: i64) -> i64 {
    a.wrapping_mul(b)
}

/// Абсолютные адреса локальных функций в .data.rel.ro.
static OPS: [extern "C" fn(i64, i64) -> i64; 2] = [sub_impl, mul_impl];

/// OPS[idx & 1](a, b): 0 — разность, 1 — произведение.
#[unsafe(no_mangle)]
pub extern "C" fn cos_apply(idx: u64, a: i64, b: i64) -> i64 {
    // volatile — иначе оптимизатор свернёт таблицу и релокаций не будет.
    // SAFETY: индекс ограничен маской (0 или 1), элемент таблицы существует.
    let f = unsafe { core::ptr::read_volatile(&OPS[(idx & 1) as usize]) };
    f(a, b)
}

/// Указатель на экспорт в данных.
#[unsafe(no_mangle)]
pub static COS_ADD_PTR: extern "C" fn(i64, i64) -> i64 = cos_add;
