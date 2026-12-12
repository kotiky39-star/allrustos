//! Обработчик паники ядра.

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::arch::{cpu, exceptions};

static PANICKING: AtomicBool = AtomicBool::new(false);

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    cpu::disable_interrupts();
    if PANICKING.swap(true, Ordering::SeqCst) {
        crate::serial::write_str("\n*** nested kernel panic, halting ***\n");
        cpu::halt_forever();
    }
    // SAFETY: система останавливается, владельцы замков вывода больше не продолжат работу.
    unsafe {
        crate::console::force_unlock();
        crate::serial::force_unlock();
    }
    crate::println!();
    crate::println!("\x1b[1;37;41m KERNEL PANIC \x1b[0m \x1b[1;31m{}\x1b[0m", info.message());
    if let Some(location) = info.location() {
        crate::println!("  at {}:{}:{}", location.file(), location.line(), location.column());
    }
    crate::println!("Backtrace:");
    exceptions::backtrace(cpu::read_rbp(), None);
    // WP3.3: дамп на диск (заголовок, регистры, трейс, стек, журнал).
    crate::crashdump::save_panic(info);
    crate::println!("\x1b[1;31mSystem halted.\x1b[0m");
    cpu::halt_forever();
}
