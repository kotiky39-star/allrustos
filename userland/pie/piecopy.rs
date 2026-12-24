//! piecopy — стенд R_X86_64_COPY WP11.2.2: объект собран с
//! `-C relocation-model=static` (не PIC), поэтому доступ к данным
//! зависимости `LIBB_DATA` линковщик оформляет COPY-релокацией: начальное
//! значение (7) ядро при exec копирует в слот главного образа. Вызов
//! `libb_answer()` идёт через PLT (JUMP_SLOT), конструктор libb (и liba
//! под ним) обязан отработать до entry трамплином, как у `piedep.elf`.
//!
//! Статическая модель: адреса собственных строк/статиков абсолютны и в
//! PIE не работают, поэтому маркер собирается на стеке по байтам, а
//! собственных статиков у стенда нет.
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;

unsafe extern "C" {
    fn libb_answer() -> i64;
    fn libb_ctor_count() -> u64;
    static LIBB_DATA: AtomicU64;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    exit(1)
}

fn write(data: &[u8]) {
    // SAFETY: int 0x80 — шлюз syscall ядра; буфер жив на время вызова.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") SYS_WRITE => _,
            in("rdi") 1u64,
            in("rsi") data.as_ptr() as u64,
            in("rdx") data.len() as u64,
            options(nostack)
        );
    }
}

fn exit(code: u64) -> ! {
    // SAFETY: SYS_EXIT не возвращается.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            in("rax") SYS_EXIT,
            in("rdi") code,
            options(nostack, noreturn)
        );
    }
}

/// Пишет строку, собранную на стеке (адрес .rodata в static-модели невалиден).
fn write_stack<const N: usize>(bytes: [u8; N]) {
    write(&bytes);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: импорты разрешены загрузчиком; LIBB_DATA — COPY-слот главного
    // образа с начальным значением зависимости.
    let (data, answer, ctors) = unsafe {
        (
            LIBB_DATA.load(Ordering::Relaxed),
            libb_answer(),
            libb_ctor_count(),
        )
    };
    if data != 7 {
        write_stack(*b"PIECOPY: FAIL COPY data\n");
        exit(1);
    }
    if answer != 42 || ctors != 1 {
        write_stack(*b"PIECOPY: FAIL import/ctors\n");
        exit(1);
    }
    write_stack(*b"PIECOPY: COPY LIBB_DATA=7 libb_answer=42 OK\n");
    write_stack(*b"PIECOPY: ALL OK\n");
    exit(0)
}
