//! libb.so — зависимая библиотека цепочки WP11.1.1: линкуется с liba.so,
//! поэтому в файле DT_NEEDED `liba.so`, а вызовы `liba_*` — неопределённые
//! символы, которые разрешает загрузчик по экспортам уже загруженной liba.
//! Конструктор записывает счётчик liba: 11 означает, что оба конструктора
//! liba (DT_INIT и INIT_ARRAY) отработали раньше конструктора libb.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn liba_value() -> i64;
    fn liba_ctor_count() -> u64;
}

/// Счётчик собственных конструкторов (ровно 1 после загрузки).
static LIBB_CTORS: AtomicU64 = AtomicU64::new(0);
/// Счётчик liba в момент конструктора libb (999 = конструктор не вызывался).
static LIBB_SEEN_LIBA: AtomicU64 = AtomicU64::new(999);

extern "C" fn libb_ctor() {
    // SAFETY: DT_NEEDED гарантирует, что liba загружена и скомпонована раньше
    // libb, а импорт разрешён загрузчиком до запуска конструкторов.
    let seen = unsafe { liba_ctor_count() };
    LIBB_SEEN_LIBA.store(seen, Ordering::Relaxed);
    LIBB_CTORS.fetch_add(1, Ordering::Relaxed);
}

/// Запись `.init_array`: rust-lld делает из неё DT_INIT_ARRAY.
#[unsafe(link_section = ".init_array")]
#[used]
static LIBB_INIT: extern "C" fn() = libb_ctor;

/// WP11.2.2: экспортируемые данные для импорта главным PIE-образом:
/// PIC-доступ — GLOB_DAT (`piedep.elf`), не-PIC — COPY (`piecopy.elf`,
/// начальное значение 7 копируется в главный образ при exec).
#[unsafe(no_mangle)]
pub static LIBB_DATA: AtomicU64 = AtomicU64::new(7);

/// 42 = liba_value() + 2: вызов функции liba через libb (приёмка WP11.1).
#[unsafe(no_mangle)]
pub extern "C" fn libb_answer() -> i64 {
    // SAFETY: см. libb_ctor.
    unsafe { liba_value() }.wrapping_add(2)
}

/// Собственных конструкторов отработало (1).
#[unsafe(no_mangle)]
pub extern "C" fn libb_ctor_count() -> u64 {
    LIBB_CTORS.load(Ordering::Relaxed)
}

/// Счётчик liba, увиденный конструктором libb (11 = liba раньше libb).
#[unsafe(no_mangle)]
pub extern "C" fn libb_seen_liba_ctors() -> u64 {
    LIBB_SEEN_LIBA.load(Ordering::Relaxed)
}
