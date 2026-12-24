//! fault — намеренные исключения в ring 3; ядро убивает процесс и продолжает работу.
//! Варианты: `fault pf` (запись в память ядра), `fault null`, `fault gp` (cli),
//! `fault ud` (ud2), `fault de` (деление на ноль), `fault smash` (WP10.5:
//! переполнение буфера портит канарейку, рантайм печатает stack smashing
//! detected и завершает процесс с кодом 101, ядро не страдает).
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
            "smash" => { core::hint::black_box(smash()); }
            _ => core::ptr::write_volatile(0xFFFF_FFFF_8000_0000 as *mut u64, 0xDEAD),
        }
    }
    println!("fault: still alive?! (this line must not be printed)");
    1
}

/// WP10.5: переполнение локального буфера вверх по кадру портит канарейку;
/// эпилог обязан уйти в __stack_chk_fail раньше возврата.
#[inline(never)]
fn smash() -> u8 {
    let mut buf = [0u8; 64];
    let ptr = core::hint::black_box(buf.as_mut_ptr());
    // Цикл записи — на asm с указателем в регистре: компилятор вправе
    // заспилить ptr в слот сразу над буфером, и обычная запись по
    // переполнению испортила бы сам указатель раньше канарейки (#PF
    // вместо stack smashing). Здесь портится только кадр, не регистры.
    // SAFETY: намеренная порча собственного кадра ради проверки
    // канарейки WP10.5; запись идёт вверх по стеку (страницы отображены),
    // эпилог обнаружит испорченную канарейку и уйдёт в обработчик до
    // любого использования испорченных данных.
    unsafe {
        core::arch::asm!(
            "mov ecx, 64",
            "2: mov byte ptr [rax + rcx], 0x41",
            "inc rcx",
            "cmp rcx, 160",
            "jne 2b",
            in("rax") ptr,
            out("rcx") _,
            options(nostack),
        );
    }
    core::hint::black_box(buf[0])
}
