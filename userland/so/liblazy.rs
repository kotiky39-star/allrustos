//! liblazy.so — стенд ленивого связывания и слабых символов
//! (15.5 строка 7). Линкуется с `-z lazy -z relro` и DT_NEEDED liba.so:
//! вызов `liba_value` через PLT разрешается страницей-резолвером ядра при
//! первом вызове, а не при загрузке. Слабые неопределённые функция и
//! данные обязаны дать нулевые указатели, слабое собственное определение
//! `LIBA_WEAK_OVERRIDE` уступает сильному определению liba (42, а не 5).
#![no_std]
#![feature(linkage)]

use core::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn liba_value() -> i64;
    // Используются только из global_asm слотов указателей ниже.
    #[linkage = "weak"]
    #[allow(dead_code)]
    fn weak_missing_fn() -> i64;
    #[allow(dead_code)]
    static WEAK_MISSING_DATA: u64;
    static lazy_weak_fn_ptr: u64;
    static lazy_weak_data_ptr: u64;
}

// Слабые неопределённые символы и слоты указателей на них: релокации
// R_X86_64_64 по слабым символам загрузчик обязан заполнить нулём.
core::arch::global_asm!(
    ".weak WEAK_MISSING_DATA",
    ".weak weak_missing_fn",
    ".globl lazy_weak_fn_ptr",
    ".globl lazy_weak_data_ptr",
    ".data",
    "lazy_weak_fn_ptr: .quad weak_missing_fn",
    "lazy_weak_data_ptr: .quad WEAK_MISSING_DATA",
    ".text",
);

/// Слабое собственное определение: сильное определение liba (42) обязано
/// победить при разрешении GOT-доступа из этой библиотеки.
#[unsafe(no_mangle)]
#[linkage = "weak"]
pub static LIBA_WEAK_OVERRIDE: AtomicU64 = AtomicU64::new(5);

/// 42 через ленивый PLT: первый вызов идёт через резолвер ядра.
#[unsafe(no_mangle)]
pub extern "C" fn lazy_answer() -> i64 {
    // SAFETY: DT_NEEDED гарантирует liba; импорт разрешает загрузчик
    // (лениво — при первом вызове через PLT).
    (unsafe { liba_value() }) + 2
}

/// Сумма шести аргументов + liba_value() - 40: первый (ленивый) вызов
/// обязан сохранить все аргументные регистры через резолвер.
#[unsafe(no_mangle)]
pub extern "C" fn lazy_sum6(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {
    // SAFETY: см. lazy_answer.
    let v = unsafe { liba_value() };
    a + b + c + d + e + f + v - 40
}

/// Битовая маска слабых неопределённых: 1 — указатель на слабую функцию
/// ноль, 2 — указатель на слабые данные ноль. Ожидается 3.
#[unsafe(no_mangle)]
pub extern "C" fn lazy_weak_missing() -> u64 {
    // SAFETY: слоты заполнены загрузчиком (R_X86_64_64 по слабым
    // неопределённым символам — нули); volatile против сворачивания.
    let (f, d) = unsafe {
        (
            core::ptr::read_volatile(&raw const lazy_weak_fn_ptr),
            core::ptr::read_volatile(&raw const lazy_weak_data_ptr),
        )
    };
    (f == 0) as u64 + (d == 0) as u64 * 2
}

/// Значение LIBA_WEAK_OVERRIDE через GOT: 42 (сильное определение liba),
/// а не собственное слабое 5.
#[unsafe(no_mangle)]
pub extern "C" fn lazy_weak_override() -> u64 {
    LIBA_WEAK_OVERRIDE.load(Ordering::Relaxed)
}
