//! piemissing — негативный стенд WP11.2.2: PIE с DT_NEEDED `libmissing.so`,
//! которой нет в `/lib` (линкуется со стабом, в образ стаб не попадает).
//! `exec` обязан честно вернуть -ENOEXEC, не запустив образ без зависимости;
//! проверяет это `piedep.elf`, сам стенд недостижим.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

unsafe extern "C" {
    fn missing_value() -> i64;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: недостижимо — загрузчик отказывает до entry.
    let _ = unsafe { missing_value() };
    loop {
        core::hint::spin_loop();
    }
}
