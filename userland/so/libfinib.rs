//! libfinib.so — зависимая библиотека цепочки WP11.1.4: линкуется с
//! libfinia.so (DT_NEEDED), финализаторы — одна запись `.fini_array` и
//! DT_FINI (`-fini libfinib_dt_fini`). При выгрузке каскадом fini libfinib
//! обязаны отработать раньше fini libfinia (зависимые раньше
//! зависимостей); маркеры печатаются сырым `write`, как в libfinia.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn finia_value() -> i64;
    fn finia_ctor_count() -> u64;
}

/// Счётчик собственных конструкторов (1 после загрузки).
static FINIB_CTORS: AtomicU64 = AtomicU64::new(0);
/// Счётчик libfinia в момент конструктора libfinib (1 = зависимость раньше).
static FINIB_SEEN_FINIA: AtomicU64 = AtomicU64::new(999);

fn marker(text: &str) {
    let ret: i64;
    // SAFETY: int 0x80, SYS_WRITE=1, fd 1, регистры по ABI ядра.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") 1i64 => ret,
            in("rdi") 1u64,
            in("rsi") text.as_ptr() as u64,
            in("rdx") text.len() as u64,
            options(nostack)
        )
    };
    let _ = ret;
}

extern "C" fn finib_ctor() {
    // SAFETY: DT_NEEDED гарантирует загруженную libfinia и разрешённый импорт.
    let seen = unsafe { finia_ctor_count() };
    FINIB_SEEN_FINIA.store(seen, Ordering::Relaxed);
    FINIB_CTORS.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(link_section = ".init_array")]
#[used]
static FINIB_INIT: extern "C" fn() = finib_ctor;

extern "C" fn finib_fini_array1() {
    marker("FINI libfinib array1\n");
}

#[unsafe(link_section = ".fini_array")]
#[used]
static FINIB_FINI_ARRAY: [extern "C" fn(); 1] = [finib_fini_array1];

/// DT_FINI: после FINI_ARRAY своей библиотеки, раньше fini зависимости.
#[unsafe(no_mangle)]
pub extern "C" fn libfinib_dt_fini() {
    marker("FINI libfinib dt_fini\n");
}

/// 42 = finia_value() + 2: вызов функции зависимости через libfinib.
#[unsafe(no_mangle)]
pub extern "C" fn finib_answer() -> i64 {
    // SAFETY: см. finib_ctor.
    unsafe { finia_value() }.wrapping_add(2)
}

/// Собственных конструкторов отработало (1).
#[unsafe(no_mangle)]
pub extern "C" fn finib_ctor_count() -> u64 {
    FINIB_CTORS.load(Ordering::Relaxed)
}

/// Счётчик libfinia, увиденный конструктором libfinib (1).
#[unsafe(no_mangle)]
pub extern "C" fn finib_seen_finia_ctors() -> u64 {
    FINIB_SEEN_FINIA.load(Ordering::Relaxed)
}
