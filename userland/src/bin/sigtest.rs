//! sigtest — демонстрация POSIX-подобных сигналов (WP2.1).
//!
//! 1. sigaction(SIGUSR1/SIGUSR2) → обработчик инкрементирует счётчик, sigreturn.
//! 2. Три самоотправки SIGUSR1: каждая доставляется на выходе из syscall.
//! 3. sigprocmask(block SIGUSR2) → сигнал не доставляется до unblock.
//! 4. Потомок получает SIGKILL → exit 137.
//! 5. sigaction(SIGKILL) → EINVAL.
//! 6. Сигнал задаче ядра (оболочке) → EPERM; сигнал 0 — проверка существования.
//! 7. Ненулевые флаги sigaction → EINVAL (WP11.5).
#![no_std]
#![no_main]

use userland::{entry, println};

entry!(main);

static mut USR1_COUNT: u64 = 0;
static mut USR2_COUNT: u64 = 0;

extern "C" fn handler_usr1(_sig: u64) {
    // SAFETY: однопоточный процесс; delivery не вкладывает тот же сигнал.
    unsafe { USR1_COUNT += 1 }
    userland::sigreturn();
}

extern "C" fn handler_usr2(_sig: u64) {
    // SAFETY: см. выше.
    unsafe { USR2_COUNT += 1 }
    userland::sigreturn();
}

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;
    let sigusr1: u32 = abi::sys::signals::SIGUSR1;
    let sigusr2: u32 = abi::sys::signals::SIGUSR2;
    let sigkill: u32 = abi::sys::signals::SIGKILL;

    // ─── 1. Установить обработчики ───────────────────────────────────────────
    if userland::sigaction(sigusr1, handler_usr1 as *const () as u64, 0, 0) < 0 {
        println!("  FAIL: sigaction(SIGUSR1)");
        return 1;
    }
    if userland::sigaction(sigusr2, handler_usr2 as *const () as u64, 0, 0) < 0 {
        println!("  FAIL: sigaction(SIGUSR2)");
        return 1;
    }
    println!("  sigaction: OK");

    // ─── 2. Самоотправка SIGUSR1 × 3 (доставка на выходе из syscall) ─────────
    let mypid = userland::getpid() as i64;
    for _ in 0..3 {
        userland::kill_sig(mypid, sigusr1);
    }
    // Каждый kill_sig — syscall → on_trap_exit → deliver → handler → sigreturn.
    userland::sleep_ms(300);
    // SAFETY: один поток; USR1_COUNT пишется только из handler_usr1, чтение — Copy-значение.
    let count = unsafe { USR1_COUNT };
    if count >= 3 {
        println!("  SIGUSR1 x3 delivered: OK (count={})", count);
    } else {
        println!("  FAIL: SIGUSR1 count={}, expected >= 3", count);
        ok = false;
    }

    // ─── 3. Блокировка и разблокировка SIGUSR2 ───────────────────────────────
    let mask = 1u64 << (sigusr2 - 1);
    userland::sigprocmask(0, mask); // block
    userland::kill_sig(mypid, sigusr2);
    userland::sleep_ms(100);
    // SAFETY: один поток; USR2_COUNT изменяется только обработчиком, чтение — Copy-значение.
    if unsafe { USR2_COUNT } == 0 {
        println!("  SIGUSR2 blocked: OK");
    } else {
        println!("  FAIL: SIGUSR2 delivered while blocked");
        ok = false;
    }
    userland::sigprocmask(1, mask); // unblock → deliver на выходе из этого syscall
    userland::sleep_ms(300);
    // SAFETY: см. выше — тот же статик USR2_COUNT, однопоточное чтение.
    if unsafe { USR2_COUNT } >= 1 {
        println!("  SIGUSR2 after unblock: OK");
    } else {
        println!("  FAIL: SIGUSR2 not delivered after unblock");
        ok = false;
    }

    // ─── 4. Потомок получает SIGKILL ─────────────────────────────────────────
    let child = userland::fork();
    if child == 0 {
        loop {
            userland::sleep_ms(10);
        }
    }
    userland::sleep_ms(50);
    userland::kill_sig(child, sigkill);
    match userland::wait(child) {
        Ok((_, code)) => {
            println!("  SIGKILL child exit {}: OK", code);
        }
        Err(e) => {
            println!("  FAIL: wait after SIGKILL: {}", e);
            ok = false;
        }
    }

    // ─── 5. sigaction(SIGKILL) → EINVAL ──────────────────────────────────────
    let r = userland::sigaction(sigkill, 0x1000, 0, 0);
    if r == -(abi::sys::errno::EINVAL) {
        println!("  sigaction(SIGKILL) rejected: OK");
    } else {
        println!("  FAIL: sigaction(SIGKILL) = {}", r);
        ok = false;
    }

    // ─── 6. WP4.1: задаче ядра (родитель — оболочка) сигнал не посылается ─────
    let shell = userland::getppid();
    let r = userland::kill_sig(shell, sigusr1);
    if r == -(abi::sys::errno::EPERM) {
        println!("  signal to kernel task rejected (EPERM): OK");
    } else {
        println!("  FAIL: kill_sig(shell, SIGUSR1) = {}", r);
        ok = false;
    }
    let r = userland::kill_sig(shell, 0);
    if r == 0 {
        println!("  signal 0 (existence check) on kernel task: OK");
    } else {
        println!("  FAIL: kill_sig(shell, 0) = {}", r);
        ok = false;
    }

    // ─── 7. WP4.1: флаги sigaction не поддерживаются — EINVAL, а не тишина ────
    const SA_RESTART: u64 = 0x1000_0000;
    let r = userland::sigaction(sigusr1, handler_usr1 as *const () as u64, 0, SA_RESTART);
    if r == -(abi::sys::errno::EINVAL) {
        println!("  sigaction with unsupported flags rejected: OK");
    } else {
        println!("  FAIL: sigaction(SA_RESTART) = {}", r);
        ok = false;
    }

    if ok {
        println!("SIGTEST: ALL OK");
        0
    } else {
        println!("SIGTEST: FAIL");
        1
    }
}
