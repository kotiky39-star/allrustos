//! libfinia.so — базовая библиотека цепочки WP11.1.4 (`libfinib.so`
//! зависит от неё через DT_NEEDED). Финализаторы обоих видов: массив
//! `.fini_array` из двух записей и DT_FINI (`-fini libfinia_dt_fini` в
//! Makefile). Порядок вызова по ABI — FINI_ARRAY в обратном порядке
//! массива, затем DT_FINI; каждый fini печатает маркер сырым `write`
//! (после выгрузки память библиотеки исчезнет, счётчик в ней порядок не
//! докажет). DT_FINI дополнительно пробует рекурсивно `load_so` и
//! `unload_so(0)`: во время каскада ядро обязано дать `-EBUSY`.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

/// Счётчик конструкторов: 1 после загрузки, после выгрузки и повторной
/// загрузки снова 1 (страницы и данные — с чистого листа).
static FINIA_CTORS: AtomicU64 = AtomicU64::new(0);

/// Сырой системный вызов из `.so`: библиотеки userland у стенда нет.
fn syscall(number: u64, a: u64, b: u64, c: u64) -> i64 {
    let ret: i64;
    // SAFETY: int 0x80 — шлюз системных вызовов ядра, регистры по ABI.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") number as i64 => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            options(nostack)
        )
    };
    ret
}

fn marker(text: &str) {
    // SYS_WRITE = 1, fd 1.
    syscall(1, 1, text.as_ptr() as u64, text.len() as u64);
}

extern "C" fn finia_ctor() {
    FINIA_CTORS.fetch_add(1, Ordering::Relaxed);
}

#[unsafe(link_section = ".init_array")]
#[used]
static FINIA_INIT: extern "C" fn() = finia_ctor;

extern "C" fn finia_fini_array1() {
    marker("FINI libfinia array1\n");
}

extern "C" fn finia_fini_array2() {
    marker("FINI libfinia array2\n");
}

/// Записи `.fini_array` в порядке массива [array1, array2]: вызываются
/// в обратном порядке — array2 раньше array1.
#[unsafe(link_section = ".fini_array")]
#[used]
static FINIA_FINI_ARRAY: [extern "C" fn(); 2] = [finia_fini_array1, finia_fini_array2];

/// DT_FINI: последний в библиотеке. Рекурсия из fini запрещена: сырые
/// `load_so` (41) и `unload_so(0)` (63) во время каскада/выхода — `-EBUSY`.
#[unsafe(no_mangle)]
pub extern "C" fn libfinia_dt_fini() {
    let path = "/lib/libfinia.so";
    let load = syscall(41, path.as_ptr() as u64, path.len() as u64, 0);
    let unload = syscall(63, 0, 0, 0);
    if load == -16 && unload == -16 {
        marker("FINI libfinia recurse EBUSY\n");
    } else {
        marker("FINI libfinia recurse NOT-EBUSY\n");
    }
    marker("FINI libfinia dt_fini\n");
}

/// Значение, которое libfinib использует через импорт.
#[unsafe(no_mangle)]
pub extern "C" fn finia_value() -> i64 {
    40
}

/// Счётчик конструкторов текущей загрузки (1).
#[unsafe(no_mangle)]
pub extern "C" fn finia_ctor_count() -> u64 {
    FINIA_CTORS.load(Ordering::Relaxed)
}
