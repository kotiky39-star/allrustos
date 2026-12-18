//! spin — счётная нагрузка без системных вызовов в цикле: показывает, что
//! таймер вытесняет пользовательский код. Запуск: `spin [секунд] [--quiet] &`.
#![no_std]
#![no_main]

use userland::{Args, entry, println};

entry!(main);

fn parse(s: &str) -> Option<u64> {
    let mut v: u64 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn main(args: Args) -> i32 {
    let seconds = args.get(1).and_then(parse).unwrap_or(10);
    // В фоне диагностические строки могут вклиниться в вывод других задач.
    // Явный --quiet меняет только вывод, сохраняя длительность и вычисления.
    let quiet = args.get(2) == Some("--quiet");
    let pid = userland::getpid();
    if !quiet {
        println!("[spin {}] busy loop for {} s (no syscalls inside the loop)", pid, seconds);
    }
    let mut x: u64 = 1;
    for second in 1..=seconds {
        let deadline = userland::uptime_ms() + 1000;
        while userland::uptime_ms() < deadline {
            for _ in 0..200_000 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            }
            // Даже без печати результата оптимизатор должен сохранить счётный цикл.
            core::hint::black_box(x);
        }
        if !quiet {
            println!("[spin {}] {} s, x = {:#018x}", pid, second, x);
        }
    }
    if !quiet {
        println!("[spin {}] done", pid);
    }
    0
}
