//! liba.so — базовая библиотека цепочки WP11.1.1 (`libb.so` зависит от неё
//! через DT_NEEDED). Конструкторы обоих видов: DT_INIT (`-init liba_dt_init`
//! в Makefile) добавляет 10, запись `.init_array` добавляет 1; порядок
//! «DT_INIT раньше INIT_ARRAY» виден по `liba_dt_init_seen() == 0`, а то, что
//! оба отработали до конструктора libb, — по счётчику 11, который libb
//! записывает в своём конструкторе.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

/// 10 за DT_INIT + 1 за INIT_ARRAY; до конструкторов 0, после обоих 11.
static LIBA_CTORS: AtomicU64 = AtomicU64::new(0);
/// Значение счётчика в момент DT_INIT (0 = INIT_ARRAY ещё не отработал).
static LIBA_DT_INIT_SEEN: AtomicU64 = AtomicU64::new(u64::MAX);

/// DT_INIT: загрузчик ставит его первым в очередь конструкторов (как glibc).
#[unsafe(no_mangle)]
pub extern "C" fn liba_dt_init() {
    LIBA_DT_INIT_SEEN.store(LIBA_CTORS.load(Ordering::Relaxed), Ordering::Relaxed);
    LIBA_CTORS.fetch_add(10, Ordering::Relaxed);
}

extern "C" fn liba_ctor() {
    LIBA_CTORS.fetch_add(1, Ordering::Relaxed);
}

/// Запись `.init_array`: rust-lld делает из неё DT_INIT_ARRAY + RELATIVE.
#[unsafe(link_section = ".init_array")]
#[used]
static LIBA_INIT: extern "C" fn() = liba_ctor;

/// Значение, которое libb использует через импорт (JUMP_SLOT).
#[unsafe(no_mangle)]
pub extern "C" fn liba_value() -> i64 {
    40
}

/// Счётчик конструкторов: 11 после DT_INIT + INIT_ARRAY, ровно по одному разу.
#[unsafe(no_mangle)]
pub extern "C" fn liba_ctor_count() -> u64 {
    LIBA_CTORS.load(Ordering::Relaxed)
}

/// Что видел DT_INIT: 0 доказывает порядок DT_INIT → INIT_ARRAY.
#[unsafe(no_mangle)]
pub extern "C" fn liba_dt_init_seen() -> u64 {
    LIBA_DT_INIT_SEEN.load(Ordering::Relaxed)
}

/// 15.5 строка 7: сильное определение для слабого символа liblazy.so:
/// слабое собственное определение зависимой библиотеки (5) обязано
/// уступить этому (42) при разрешении её GOT-доступа.
#[unsafe(no_mangle)]
pub static LIBA_WEAK_OVERRIDE: AtomicU64 = AtomicU64::new(42);
