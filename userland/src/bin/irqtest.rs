//! irqtest — приёмка 15.5 строки 16 «SMP, IRQ и блокировки» со стороны
//! ring 3: маршруты IRQ читаются из `/proc/interrupts` (вид MSI/MSI-X,
//! назначение, счётчик доставок), привязка к CPU задаётся userland API
//! `cpu_affinity`/`set_cpu_affinity` (syscall 71) с миграцией задачи,
//! ошибками EINVAL/ESRCH и отказом EPERM чужому uid.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;

use userland::{check, entry, println};

entry!(main);

fn read_file(path: &str) -> String {
    let mut buf = [0u8; 8192];
    match userland::fs::read_bounded(path, &mut buf) {
        Ok(n) => String::from_utf8_lossy(&buf[..n]).into_owned(),
        Err(_) => String::new(),
    }
}

/// CPU задачи из `/proc/tasks` (колонка cpu = home_cpu планировщика).
fn own_cpu(pid: i64) -> Option<u64> {
    let text = read_file("/proc/tasks");
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        if fields.next().and_then(|f| f.parse::<i64>().ok()) == Some(pid) {
            let _ppid = fields.next()?;
            return fields.next().and_then(|f| f.parse::<u64>().ok());
        }
    }
    None
}

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;
    let pid = userland::getpid();

    // 1. Маршруты IRQ видны из ring 3: ISA-таймер, MSI диска, итоги по CPU.
    let interrupts = read_file("/proc/interrupts");
    ok &= check(
        "proc interrupts routes visible (irq 0, msi ahci, cpu totals)",
        interrupts.contains("\nirq 0 0x20 ")
            && interrupts.contains("\nmsi ahci 0x46 ")
            && interrupts.contains("\ncpu 0 irqs "),
    );

    // 2. Своя маска читается; онлайн-маска узнаётся запросом всех битов:
    // ядро пересекает с онлайн CPU и пишет применённую обратно.
    let initial = userland::cpu_affinity(0).unwrap_or([0; 4]);
    let online = userland::set_cpu_affinity(0, [u64::MAX; 4]).unwrap_or([0; 4]);
    ok &= check(
        &format!("cpu_affinity self mask {:#x}, online {:#x}", initial[0], online[0]),
        initial[0] & 1 != 0 && online[0] & 1 != 0 && online[1..] == [0; 3],
    );

    // 3. Привязка только к BSP применяется и читается обратно.
    let applied = userland::set_cpu_affinity(0, [1, 0, 0, 0]);
    ok &= check(
        "set_cpu_affinity cpu0 only applied+readback",
        applied == Ok([1, 0, 0, 0]) && userland::cpu_affinity(0) == Ok([1, 0, 0, 0]),
    );

    // 4. Привязка только к CPU1 мигрирует задачу (home_cpu в /proc/tasks).
    if online[0] & 0b10 != 0 {
        let applied = userland::set_cpu_affinity(0, [0b10, 0, 0, 0]);
        let mut migrated = false;
        for _ in 0..200 {
            userland::yield_now();
            if own_cpu(pid) == Some(1) {
                migrated = true;
                break;
            }
        }
        ok &= check(
            "set_cpu_affinity cpu1 only migrates task",
            applied == Ok([0b10, 0, 0, 0]) && migrated,
        );
    } else {
        println!("  cpu1 offline: migration check skipped");
    }

    // 5. Восстановление исходной маски; применённая пишется обратно.
    let restored = userland::set_cpu_affinity(0, online);
    ok &= check(
        "set_cpu_affinity restore online mask",
        restored == Ok(online) && userland::cpu_affinity(0) == Ok(online),
    );

    // 6. Ошибки без зависания и без изменения маски.
    ok &= check(
        "empty affinity mask EINVAL, mask unchanged",
        userland::set_cpu_affinity(0, [0; 4]) == Err(-22)
            && userland::cpu_affinity(0) == Ok(online),
    );
    ok &= check(
        "affinity of missing pid ESRCH",
        userland::cpu_affinity(999_999) == Err(-3),
    );

    // 7. Потомок наследует привязку; чужой uid не меняет привязку
    // родителя (EPERM), свою — меняет.
    if userland::getuid() == 0 {
        let _ = userland::set_cpu_affinity(0, [1, 0, 0, 0]);
        let child = userland::fork();
        if child == 0 {
            let inherited = userland::cpu_affinity(0) == Ok([1, 0, 0, 0]);
            let dropped = userland::setuid(1000) == 0;
            let foreign = userland::set_cpu_affinity(pid as u64, [1, 0, 0, 0]);
            let own = userland::set_cpu_affinity(0, [1, 0, 0, 0]);
            userland::exit(if inherited && dropped && foreign == Err(-1) && own == Ok([1, 0, 0, 0]) {
                42
            } else {
                43
            });
        }
        let waited = if child > 0 { userland::wait(child) } else { Err(-1) };
        let _ = userland::set_cpu_affinity(0, online);
        ok &= check(
            "affinity inherited by fork, foreign uid EPERM, own ok",
            waited == Ok((child, 42)),
        );
    } else {
        println!("  not root: foreign-uid check skipped");
    }

    if ok {
        println!("IRQTEST: ALL OK");
        0
    } else {
        println!("IRQTEST: FAIL");
        1
    }
}
