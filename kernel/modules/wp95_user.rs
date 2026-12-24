//! wp95_user.ko — зависимый модуль WP9.5. Собирается линковкой с
//! wp95_base.ko как с разделяемой библиотекой (см. Makefile), поэтому
//! несёт DT_NEEDED wp95_base.ko и импортирует `wp95_answer` из него:
//! без загруженного базового модуля insmod обязан отказать, а базовый
//! нельзя выгрузить (EBUSY), пока этот модуль жив.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
    fn cos_log_u64(ptr: *const u8, len: usize, value: u64);
    /// Экспорт wp95_base.ko (не ядра): резолвится через зависимость.
    fn wp95_answer() -> u64;
}

fn log(text: &str) {
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    // SAFETY: wp95_answer — экспорт зависимости, закреплённой ядром на
    // всё время жизни этого модуля; аргументов нет.
    let base = unsafe { wp95_answer() };
    log("wp95_user.ko: init (dependency wp95_base resolved)");
    let text = "wp95_user.ko: wp95_answer() = ";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log_u64(text.as_ptr(), text.len(), base) }
    if base == 90 { 0 } else { 1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit() {
    log("wp95_user.ko: exit");
}

/// Для `modcall wp95_user wp95_user_answer`: 90 (база) + 5 = 95.
#[unsafe(no_mangle)]
pub extern "C" fn wp95_user_answer() -> u64 {
    // SAFETY: см. cos_module_init.
    unsafe { wp95_answer() + 5 }
}
