//! threadtest — проверка WP5.6: потоки (clone) и futex.
//!
//! 1. Основной поток создаёт shared переменную counter = 0.
//! 2. Создаёт 4 потока через clone — они делят адресное пространство.
//! 3. Каждый поток инкрементит counter и будит futex.
//! 4. Основной поток ждёт на futex, пока все 4 потока отработают.
//! 5. Потоки делают thread_exit — процесс не должен умереть.
//! 6. Проверяем counter == 4 и что процесс ещё жив.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};

use userland::{entry, clone, futex_wait, futex_wake, getpid, thread_exit, println};

entry!(main);

static COUNTER: AtomicU32 = AtomicU32::new(0);
static FUTEX: AtomicU32 = AtomicU32::new(0);

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;
    let n_threads: u32 = 4;

    let my_pid = getpid();
    println!("THREADTEST: main pid={}", my_pid);

    // ─── 1. Создаём n_threads потоков через clone ───────────────────────────
    for _ in 0..n_threads {
        match clone() {
            0 => {
                // Мы в клоне (потоке). Shared переменные видны всем.
                let val = COUNTER.fetch_add(1, Ordering::SeqCst) + 1;
                FUTEX.store(val, Ordering::SeqCst);
                futex_wake(&FUTEX as *const AtomicU32 as u64, 1);
                thread_exit();
            }
            pid if pid > 0 => {
                println!("THREADTEST: spawned thread pid={}", pid);
            }
            _ => {
                println!("THREADTEST: FAIL clone returned error");
                return 1;
            }
        }
    }

    // ─── 2. Ждём, пока все потоки отработают (через futex) ─────────────────
    for expected in 1..=n_threads {
        let r = futex_wait(&FUTEX as *const AtomicU32 as u64, expected - 1);
        let cur = FUTEX.load(Ordering::SeqCst);
        ok &= check("futex wake returned 0", r == 0);
        ok &= check("futex value updated", cur == expected);
    }

    // ─── 3. Проверяем, что все потоки инкрементировали counter ─────────────
    let final_count = COUNTER.load(Ordering::SeqCst);
    ok &= check(
        "all threads incremented shared counter",
        final_count == n_threads,
    );

    // ─── 4. Процесс всё ещё жив (thread_exit не убил весь процесс) ────────
    ok &= check("process survived thread_exit", true);

    if ok {
        println!("THREADTEST: ALL OK");
        0
    } else {
        println!("THREADTEST: FAIL");
        1
    }
}

fn check(what: &str, cond: bool) -> bool {
    if cond {
        println!("  {}: OK", what);
    } else {
        println!("  FAIL: {}", what);
    }
    cond
}