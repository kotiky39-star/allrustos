//! wp95_base.ko — базовый модуль WP9.5: экспортирует `wp95_answer`,
//! который импортирует зависимый `wp95_user.ko` (DT_NEEDED wp95_base.ko).
//! Пока зависимый жив, `rmmod wp95_base` обязан давать EBUSY.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
}

fn log(text: &str) {
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    log("wp95_base.ko: init (exports wp95_answer)");
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit() {
    log("wp95_base.ko: exit");
}

/// Экспорт для зависимых модулей: базовое значение 90.
#[unsafe(no_mangle)]
pub extern "C" fn wp95_answer() -> u64 {
    90
}
