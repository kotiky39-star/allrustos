//! orphan — регресс-тест WP0.4-fix: родитель завершается раньше потомка.
//! Потомок усыновляется оболочкой, и она собирает его код возврата
//! (`[pid] done, exit code 42`). До исправления сирота уходил задаче с PID 1,
//! которая никого не ждёт, и навсегда оставался zombie.
#![no_std]
#![no_main]

use userland::{entry, println};

entry!(main);

fn main(_args: userland::Args) -> i32 {
    let child = userland::fork();
    if child == 0 {
        userland::sleep_ms(300);
        userland::exit(42);
    }
    if child < 0 {
        println!("orphan: fork failed: {}", userland::error_text(child));
        return 1;
    }
    println!("orphan: parent {} exits, child {} lives on", userland::getpid(), child);
    0
}
