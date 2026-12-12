//! fault — намеренные исключения в ring 3; ядро убивает процесс и продолжает работу.
//! Варианты: `fault pf` (запись в память ядра), `fault null`, `fault gp` (cli),
//! `fault ud` (ud2), `fault de` (деление на ноль).
#![no_std]
#![no_main]

use userland::{Args, entry, println};

entry!(main);

fn main(args: Args) -> i32 {
    let kind = args.get(1).unwrap_or("pf");
    println!("fault: triggering '{}' in ring 3...", kind);
    // SAFETY: здесь намеренно выполняются запрещённые операции — ядро должно
    // перехватить исключение и завершить процесс, не затронув систему.
    unsafe {
        match kind {
            "null" => core::ptr::write_volatile(core::ptr::null_mut::<u64>(), 1),
            "gp" => core::arch::asm!("cli"),
            "ud" => core::arch::asm!("ud2"),
            "de" => core::arch::asm!("xor edx, edx", "xor eax, eax", "xor ecx, ecx", "div ecx", out("eax") _, out("edx") _, out("ecx") _),
            _ => core::ptr::write_volatile(0xFFFF_FFFF_8000_0000 as *mut u64, 0xDEAD),
        }
    }
    println!("fault: still alive?! (this line must not be printed)");
    1
}
