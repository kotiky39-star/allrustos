//! memlimit — проверка WP5.8: учёт памяти процесса и нехватка памяти.
//!
//! 1. Задаёт лимит пользовательских страниц (set_mem_limit).
//! 2. Пытается mmap с MAP_POPULATE región, явно превышающей лимит — ожидает ENOMEM.
//! 3. Проверяет, что процесс продолжает работать (ядро не падает).
//! 4. Выводит MEMLIMIT: ALL OK.
//!
#![no_std]
#![no_main]

use abi::sys::mman::{MAP_ANONYMOUS, MAP_PRIVATE, MAP_POPULATE, PROT_READ, PROT_WRITE};
use userland::{entry, mmap, munmap, set_mem_limit, println};

entry!(main);

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // ─── 1. Задаём лимит пользовательских страниц ─────────────────────────
    let limit_pages: u64 = 64;
    let r = set_mem_limit(limit_pages);
    if r < 0 {
        println!(
            "  WARN: memlimit: set_mem_limit({}) = {} (программа уже использует >= {} страниц)",
            limit_pages, r, limit_pages
        );
    } else {
        println!("  memlimit: set limit to {} pages: OK", limit_pages);
    }

    // ─── 2. Пытаемся выделить region явно больше лимита с MAP_POPULATE ───
    // 512 страниц = 2 MiB. Даже с пустым адресным пространством программы
    // это должно превысить любой разумный лимит.
    let big = mmap(
        0,
        512 * 4096,
        PROT_READ | PROT_WRITE,
        MAP_ANONYMOUS | MAP_PRIVATE | MAP_POPULATE,
        0,
        0,
    );
    if big < 0 {
        println!(
            "  memlimit: mmap(512 pages, POPULATE) rejected: {} (ENOMEM expected): OK",
            big
        );
    } else {
        // mmap прошёл — возможно, лимит ещё не достигнут (программа мала).
        // Освобождаем и считаем предупреждением, а не ошибкой.
        println!(
            "  WARN: memlimit: mmap(512 pages, POPULATE) accepted = {:#x}",
            big
        );
        munmap(big as u64, 512 * 4096);
        ok = false;
    }

    // ─── 3. Проверяем, что процесс живой (ядро не упало) ──────────────────
    println!("  memlimit: process still alive after limit test: OK");

    if ok {
        println!("MEMLIMIT: ALL OK");
        0
    } else {
        println!("MEMLIMIT: FAIL");
        1
    }
}