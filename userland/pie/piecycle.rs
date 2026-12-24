//! piecycle — негативный стенд WP11.2.2: PIE с DT_NEEDED `libcyca.so`, а та
//! с `libcycb.so` зависят друг от друга (циклическая пара WP11.1.1).
//! `exec` обязан честно вернуть -ELOOP, не зациклившись и не запустив образ;
//! проверяет это `piedep.elf`, сам стенд недостижим.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

unsafe extern "C" {
    fn cyca_value() -> i64;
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
    let _ = unsafe { cyca_value() };
    loop {
        core::hint::spin_loop();
    }
}
