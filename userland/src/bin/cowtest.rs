//! cowtest — проверка WP5.1: copy-on-write fork.
//!
//! 1. Родитель заполняет страницу паттерном 0x42 иフォксится.
//! 2. Ребёнок читает паттерн (страницы ещё общие через COW).
//! 3. Ребёнок пишет в страницу — срабатывает #PF на COW-страницу,
//!    ядро выделяет приватную копию.
//! 4. Родитель ждёт ребёнка и проверяет, что его страница не изменилась (изоляция).
//! 5. Родитель пишет в свою страницу — тоже срабатывает COW.
//!
#![no_std]
#![no_main]

use abi::sys::mman::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use userland::{entry, exit, fork, mmap, munmap, println, wait};

entry!(main);

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // ─── 1. Выделяем страницу и пишем паттерн ─────────────────────────────
    let ptr = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    if ptr < 0 {
        println!("  FAIL: cow: mmap = {}", ptr);
        return 1;
    }
    let base = ptr as *mut u8;
    // SAFETY: base указывает на страницу, выделенную mmap (PROT_READ|PROT_WRITE, MAP_PRIVATE);
    // 4096 байт доступны для записи.
    unsafe {
        for i in 0..4096 {
            base.add(i).write(0x42);
        }
    }
    println!("  cow: parent filled page with 0x42: OK");

    // ─── 2. fork ──────────────────────────────────────────────────────────
    let pid = fork();
    if pid < 0 {
        println!("  FAIL: cow: fork = {}", pid);
        return 1;
    }

    if pid == 0 {
        // ---- ребёнок ----
        let mut child_ok = true;

        // Читаем паттерн — страницы ещё общие (RO + COW).
        let mut seen = true;
        // SAFETY: base указывает на страницу, выделенную mmap и доступную для чтения
        // (страницы после fork помечены RO + COW, чтение безопасно).
        unsafe {
            for i in 0..4096 {
                if base.add(i).read() != 0x42 {
                    seen = false;
                    break;
                }
            }
        }
        if seen {
            println!("  cow: child sees parent's pattern: OK");
        } else {
            println!("  FAIL: cow: child does not see pattern");
            child_ok = false;
        }

        // Пишем в страницу — должен сработать COW-фолт.
        // SAFETY: base указывает на страницу, выделенную mmap; запись в RO+COW страницу
        // вызывает #PF, ядро обрабатывает его через handle_cow_fault и выделяет приватную копию.
        unsafe {
            base.add(0).write(0x43);
        }
        // SAFETY: base указывает на страницу, выделенную mmap и доступную для чтения.
        unsafe {
            if base.add(0).read() == 0x43 {
                println!("  cow: child write triggers COW: OK");
            } else {
                println!("  FAIL: cow: child write not applied");
                child_ok = false;
            }
        }

        exit(if child_ok { 0 } else { 1 });
    }

    // ---- родитель ----
    let (_, status) = wait(pid).unwrap_or((0, 1));
    if status != 0 {
        println!("  FAIL: cow: child exited with {}", status);
        ok = false;
    } else {
        println!("  cow: child exited cleanly: OK");
    }

    // Проверяем изоляцию: родительская страница не изменилась.
    let mut isolated = true;
    // SAFETY: base указывает на страницу, выделенную mmap и доступную для чтения.
    unsafe {
        for i in 0..4096 {
            if base.add(i).read() != 0x42 {
                isolated = false;
                break;
            }
        }
    }
    if isolated {
        println!("  cow: parent page unchanged after child write: OK");
    } else {
        println!("  FAIL: cow: COW isolation violated — parent page modified");
        ok = false;
    }

    // Родитель пишет в свою страницу — срабатывает COW для родителя.
    // SAFETY: base указывает на страницу, выделенную mmap; запись в RO+COW страницу
    // вызывает #PF, ядро выделяет приватную копию для родителя.
    unsafe {
        base.add(1000).write(0x44);
    }
    // SAFETY: base указывает на страницу, выделенную mmap и доступную для чтения.
    unsafe {
        if base.add(1000).read() == 0x44 {
            println!("  cow: parent write triggers COW: OK");
        } else {
            println!("  FAIL: cow: parent write not applied");
            ok = false;
        }
    }

    munmap(ptr as u64, 4096);

    if ok {
        println!("COWTEST: ALL OK");
        0
    } else {
        println!("COWTEST: FAIL");
        1
    }
}