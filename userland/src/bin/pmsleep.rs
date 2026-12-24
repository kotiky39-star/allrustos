//! Два обычных GETPID охватывают полный вызов SYS_SLEEP с возвратом в ring 3.
//! Между границами нет печати, доступа к памяти, часам или дополнительных системных вызовов.
#![no_std]
#![no_main]
use abi::{
    pm_sleep_plan::{REQUESTS_MS, TAG},
    sys::{SYS_GETPID, SYS_SLEEP},
};
use userland::{Args, entry};
entry!(main);

#[cfg(not(feature = "wp87-edge-wide"))]
fn main(_: Args) -> i32 {
    let mut previous = 0;
    for (i, ms) in REQUESTS_MS.into_iter().enumerate() {
        let pid: u64;
        let result: i64;
        // SAFETY: все три вызова используют нативный ABI int 0x80, сохраняющий
        // r8 и аргументы при переходе через ловушку. Нет указателей и доступа к стеку пользователя.
        unsafe {
            core::arch::asm!(
                "int 0x80",
                "mov eax, {sleep}",
                "int 0x80",
                "mov r8, rax",
                "mov eax, {getpid}",
                "int 0x80",
                sleep=const SYS_SLEEP, getpid=const SYS_GETPID,
                inlateout("rax")SYS_GETPID=>pid, in("rdi")ms,in("rsi")i as u64,in("rdx")TAG,
                inlateout("r8")-1i64=>result,options(nostack)
            )
        }
        if result != 0 || pid == 0 || (previous != 0 && previous != pid) {
            return 1;
        }
        previous = pid;
    }
    0
}

// Отдельная отрицательная проверка внешней границы. Первый вызов
// занят ограниченное число тактов до SYS_SLEEP. Измеряем только по PM; RDTSC
// создаёт задержку, а не измеряет интервал. При допустимых 16 млн тактов/мс
// задержка в 8 млн тактов не может намеренно оказаться меньше 0,5 мс.
#[cfg(feature = "wp87-edge-wide")]
fn main(_: Args) -> i32 {
    let mut previous = 0;
    for (i, ms) in REQUESTS_MS.into_iter().enumerate() {
        let pid: u64;
        let result: i64;
        let bound_failed: u64;
        // SAFETY: отдельный образ запускает замер на BSP в точном режиме
        // после проверки CR4.TSD, без доступа к портам PM или памяти пользователя.
        // Перед нативным int 0x80 помощник восстанавливает метку в RDX.
        unsafe {
            core::arch::asm!(
                "xor r11d, r11d",
                "int 0x80",
                ".byte 0xe9", ".long 21f - . - 4", // сохранённый RIP0 + 5 -> SYS_SLEEP
                "40:", "int 0x80",
                "mov r8, rax", "mov eax, {getpid}", "int 0x80",
                "jmp 23f",
                "21:",
                "test rsi, rsi", "jnz 22f",
                "lfence", "rdtsc", "lfence", "shl rdx, 32", "or rax, rdx",
                "mov r9, rax", "mov ecx, 2000000",
                "24:",
                "lfence", "rdtsc", "lfence", "shl rdx, 32", "or rax, rdx",
                "cmp rax, r9", "jb 25f",
                "sub rax, r9", "cmp rax, 8000000", "jae 22f",
                "pause", "dec ecx", "jnz 24b",
                "25:", "mov r11d, 1",
                "22:",
                "mov rdx, {tag}", "mov eax, {sleep}", "jmp 40b",
                "23:",
                tag=const TAG, sleep=const SYS_SLEEP, getpid=const SYS_GETPID,
                inlateout("rax")SYS_GETPID=>pid, in("rdi")ms,in("rsi")i as u64,
                inlateout("rdx")TAG=>_, inlateout("r8")-1i64=>result,
                lateout("r9")_, lateout("rcx")_, lateout("r11")bound_failed,options(nostack)
            )
        }
        if bound_failed != 0 || result != 0 || pid == 0 || (previous != 0 && previous != pid) {
            return 1;
        }
        previous = pid;
    }
    0
}
