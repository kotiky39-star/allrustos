//! hello.ko — демонстрационный модуль ядра WP3.1.
//!
//! Собирается вне cargo (см. Makefile) под `x86_64-unknown-none`: soft-float,
//! без red zone, PIC; затем `rust-lld -shared`. Импорты (`cos_*`) — неопределённые
//! символы, которые загрузчик разрешает по таблице экспортов ядра через PLT
//! (R_X86_64_JUMP_SLOT). core::fmt не используется: его код живёт в libcore
//! ядра и не входит в объект модуля — числа печатает `cos_log_u64`.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
    fn cos_log_u64(ptr: *const u8, len: usize, value: u64);
    fn cos_uptime_ms() -> u64;
}

/// Счётчик вызовов в .bss модуля (обнуляется при каждой загрузке).
static CALLS: AtomicU64 = AtomicU64::new(0);

fn log(text: &str) {
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) }
}

fn log_u64(text: &str, value: u64) {
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log_u64(text.as_ptr(), text.len(), value) }
}

/// Вызывается ядром при загрузке: 0 — успех.
#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    // SAFETY: экспорт ядра без аргументов.
    let now = unsafe { cos_uptime_ms() };
    log("hello.ko: init (kernel symbols resolved through PLT)");
    log_u64("hello.ko: uptime ms at init = ", now);
    0
}

/// Вызывается ядром при выгрузке.
#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit() {
    log_u64("hello.ko: exit after calls = ", CALLS.load(Ordering::Relaxed));
}

/// Для `modcall hello hello_answer`: всегда 42, считает вызовы.
#[unsafe(no_mangle)]
pub extern "C" fn hello_answer() -> u64 {
    CALLS.fetch_add(1, Ordering::Relaxed);
    // WP10.5: локальный массив заставляет stack-protector=strong поставить
    // канарейку: модуль импортирует __stack_chk_guard/__stack_chk_fail, и
    // загрузчик обязан разрешить их в адреса ядра (проверяется modcall).
    let mut buf = [0u8; 16];
    buf[0] = 42;
    core::hint::black_box(buf.as_mut_ptr());
    u64::from(buf[0])
}

/// Стенд 15.5 строки 10: намеренный #PF внутри модуля. Бэктрейс
/// исключения и dumpcat после перезагрузки обязаны показать кадр как
/// `hello:hello_crash+0x...`, а не сырой адрес области модулей.
/// Вызывать только из краш-фазы смоука: система останавливается.
#[unsafe(no_mangle)]
pub extern "C" fn hello_crash() -> u64 {
    log("hello.ko: crashing on purpose (module symbolization bench)");
    // SAFETY: намеренно неотображённый адрес — #PF в коде модуля.
    unsafe { core::ptr::read_volatile(0xFFFF_9000_DEAD_0000 as *const u64) }
}

/// Для `modcall hello hello_calls`: число вызовов `hello_answer`.
#[unsafe(no_mangle)]
pub extern "C" fn hello_calls() -> u64 {
    CALLS.load(Ordering::Relaxed)
}
