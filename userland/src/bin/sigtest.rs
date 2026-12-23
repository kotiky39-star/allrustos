//! sigtest — демонстрация POSIX-подобных сигналов (WP2.1).
//!
//! 1. sigaction(SIGUSR1/SIGUSR2) → обработчик инкрементирует счётчик, sigreturn.
//! 2. Три самоотправки SIGUSR1: каждая доставляется на выходе из syscall.
//! 3. sigprocmask(block SIGUSR2) → сигнал не доставляется до unblock.
//! 4. Потомок получает SIGKILL → exit 137.
//! 5. sigaction(SIGKILL) → EINVAL.
//! 6. Сигнал задаче ядра (оболочке) → EPERM; сигнал 0 — проверка существования.
//! 7. Неизвестные флаги sigaction → EINVAL.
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

use core::sync::atomic::{AtomicU64, Ordering};

static CHILD_COUNT: AtomicU64 = AtomicU64::new(0);
static CONT_COUNT: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler_child(_sig: u64) {
    CHILD_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}

extern "C" fn handler_cont(_sig: u64) {
    CONT_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}

/// Отдельный smoke-тест первой части WP11.5; обычный sigtest не изменён.
fn custom_delivery() -> Result<(), &'static str> {
    use abi::sys::signals::{SIGCHLD, SIGCONT};

    // Ребёнок завершается, пока SIGCHLD заблокирован: wait не должен быть
    // прерван сигналом и результат не зависит от того, кто запустится первым.
    let child_mask = 1u64 << (SIGCHLD - 1);
    if userland::sigaction(SIGCHLD, handler_child as *const () as u64, 0, 0) != 0
        || userland::sigprocmask(0, child_mask) != 0
    {
        return Err("SIGCHLD setup");
    }
    let child = userland::fork();
    if child == 0 {
        userland::exit(42);
    }
    if child < 0 || userland::wait(child) != Ok((child, 42)) {
        return Err("SIGCHLD child exit/wait");
    }
    if CHILD_COUNT.load(Ordering::Relaxed) != 0
        || userland::sigprocmask(1, child_mask) != 0
        || CHILD_COUNT.load(Ordering::Relaxed) != 1
    {
        return Err("SIGCHLD blocked delivery");
    }
    println!("  SIGCHLD from child exit after unblock: OK");

    let me = userland::getpid() as i64;
    let cont_mask = 1u64 << (SIGCONT - 1);
    if userland::sigaction(SIGCONT, handler_cont as *const () as u64, 0, 0) != 0
        || userland::sigprocmask(0, cont_mask) != 0
        || userland::kill_sig(me, SIGCONT) != 0
        || userland::kill_sig(me, SIGCONT) != 0
        || CONT_COUNT.load(Ordering::Relaxed) != 0
        || userland::sigprocmask(1, cont_mask) != 0
        || CONT_COUNT.load(Ordering::Relaxed) != 1
    {
        return Err("SIGCONT block/coalescing/unblock");
    }
    if userland::sigaction(SIGCONT, 1, 0, 0) != 0
        || userland::kill_sig(me, SIGCONT) != 0
        || CONT_COUNT.load(Ordering::Relaxed) != 1
    {
        return Err("SIGCONT explicit ignore");
    }
    println!("  SIGCONT coalesced, delivered after unblock and then ignored: OK");
    Ok(())
}

static ALARM_COUNT: AtomicU64 = AtomicU64::new(0);
static ALARM_GATE: AtomicU64 = AtomicU64::new(u64::MAX);
static ALARM_GATE_WRITTEN: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler_alarm(sig: u64) {
    if sig == u64::from(abi::sys::signals::SIGALRM) {
        ALARM_COUNT.fetch_add(1, Ordering::Relaxed);
        let gate = ALARM_GATE.load(Ordering::Relaxed);
        if gate != u64::MAX && userland::write(gate, b"S") == 1 {
            ALARM_GATE_WRITTEN.fetch_add(1, Ordering::Relaxed);
        }
    }
    userland::sigreturn();
}

fn alarm_delivery(restart: bool) -> Result<(), &'static str> {
    use abi::sys::{errno, poll::POLLIN, signals::{SA_RESTART, SIGALRM}};
    let flags = if restart { SA_RESTART } else { 0 };
    if userland::sigaction(SIGALRM, handler_alarm as *const () as u64, 0, flags) != 0
        || userland::alarm(2) != 0
        || !(1..=2).contains(&userland::alarm(1))
        || userland::alarm(u64::MAX) != -errno::EINVAL
        || userland::alarm(0) != 1
        || userland::alarm(0) != 0
    {
        return Err("alarm arm/replace/overflow/cancel");
    }
    userland::sleep_ms(2100);
    if ALARM_COUNT.load(Ordering::Relaxed) != 0 {
        return Err("alarm cancellation delivered a signal");
    }
    println!("  alarm arm/replace/cancel: OK");

    // Данные могут появиться только после подтверждения из SIGALRM-обработчика.
    // Если обработчик не исполнился, помощник закрывает писатель по таймауту;
    // отсутствие сигнала становится ошибкой, а не зависанием тестового read.
    let (reader, writer) = userland::pipe().map_err(|_| "data pipe")?;
    let (gate_reader, gate_writer) = userland::pipe().map_err(|_| "ack pipe")?;
    let child = userland::fork();
    if child == 0 {
        userland::close(reader);
        userland::close(gate_writer);
        let ready = userland::poll_fd(gate_reader, POLLIN, 5000);
        let mut ack = [0];
        let received = ready > 0 && ready & i64::from(POLLIN) != 0
            && userland::read(gate_reader, &mut ack) == 1 && ack == *b"S";
        userland::close(gate_reader);
        let wrote = received && (!restart || userland::write(writer, b"Q") == 1);
        userland::close(writer);
        userland::exit(if wrote { 0 } else { 1 });
    }
    userland::close(writer);
    userland::close(gate_reader);
    if child < 0 {
        userland::close(gate_writer);
        userland::close(reader);
        return Err("fork");
    }
    ALARM_GATE.store(gate_writer, Ordering::Relaxed);
    let started = userland::uptime_ms();
    let armed = userland::alarm(1);
    let mut buffer = [0];
    let rc = userland::read(reader, &mut buffer);
    let elapsed = userland::uptime_ms().saturating_sub(started);
    ALARM_GATE.store(u64::MAX, Ordering::Relaxed);
    userland::close(gate_writer);
    userland::close(reader);
    let waited = userland::wait(child);
    if armed != 0 || elapsed < 990 || ALARM_COUNT.load(Ordering::Relaxed) != 1
        || ALARM_GATE_WRITTEN.load(Ordering::Relaxed) != 1
    {
        return Err("SIGALRM did not arrive exactly once");
    }
    if restart {
        if rc != 1 || buffer != *b"Q" {
            return Err("pipe read did not resume and return the expected byte");
        }
        println!("  SIGALRM handler acknowledged; restarted read returned Q: OK");
    } else {
        if rc != -errno::EINTR {
            return Err("SIGALRM did not interrupt pipe read");
        }
        println!("  SIGALRM handler acknowledged; read returned EINTR: OK");
    }
    // Дожидаемся ещё одного интервала: не путаем «пока только один сигнал»
    // с одноразовым таймером, который ошибочно сработает снова через секунду.
    userland::sleep_ms(1100);
    if waited != Ok((child, 0))
        || ALARM_COUNT.load(Ordering::Relaxed) != 1 || userland::alarm(0) != 0
    {
        return Err("alarm is not one-shot");
    }
    println!("  alarm one-shot: OK");
    Ok(())
}

static NODEFER_PHASE: AtomicU64 = AtomicU64::new(0);
static NODEFER_OBSERVED: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler_nodefer(sig: u64) {
    if NODEFER_PHASE.fetch_add(1, Ordering::Relaxed) == 0 {
        let me = userland::getpid() as i64;
        if userland::kill_sig(me, sig as u32) != 0 {
            NODEFER_OBSERVED.store(u64::MAX, Ordering::Relaxed);
        } else {
            NODEFER_OBSERVED.store(NODEFER_PHASE.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
    userland::sigreturn();
}

fn nodefer_delivery() -> Result<(), &'static str> {
    use abi::sys::signals::{SA_NODEFER, SIGUSR1};
    let me = userland::getpid() as i64;
    let handler = handler_nodefer as *const () as u64;
    let bit = 1u64 << (SIGUSR1 - 1);
    for (flags, mask, expected) in [(0, 0, 1), (SA_NODEFER, 0, 2), (SA_NODEFER, bit, 1)] {
        NODEFER_PHASE.store(0, Ordering::Relaxed);
        NODEFER_OBSERVED.store(0, Ordering::Relaxed);
        if userland::sigaction(SIGUSR1, handler, mask, flags) != 0
            || userland::kill_sig(me, SIGUSR1) != 0
            || NODEFER_PHASE.load(Ordering::Relaxed) != 2
            || NODEFER_OBSERVED.load(Ordering::Relaxed) != expected
        {
            return Err("implicit mask / SA_NODEFER / explicit mask");
        }
    }
    println!("  SA_NODEFER nested; implicit and explicit masks checked: OK");
    Ok(())
}

fn main(args: userland::Args) -> i32 {
    if args.get(1) == Some("nodefer") {
        return match nodefer_delivery() {
            Ok(()) => {
                println!("SIGTEST NODEFER: ALL OK");
                0
            }
            Err(test) => {
                println!("SIGTEST NODEFER: FAIL ({})", test);
                1
            }
        };
    }
    if args.get(1) == Some("restart") {
        return match alarm_delivery(true) {
            Ok(()) => {
                println!("SIGTEST RESTART: ALL OK");
                0
            }
            Err(test) => {
                println!("SIGTEST RESTART: FAIL ({})", test);
                1
            }
        };
    }
    if args.get(1) == Some("alarm") {
        return match alarm_delivery(false) {
            Ok(()) => {
                println!("SIGTEST ALARM: ALL OK");
                0
            }
            Err(test) => {
                println!("SIGTEST ALARM: FAIL ({})", test);
                1
            }
        };
    }
    if args.get(1) == Some("delivery") {
        return match custom_delivery() {
            Ok(()) => {
                println!("SIGTEST DELIVERY: ALL OK");
                0
            }
            Err(test) => {
                println!("SIGTEST DELIVERY: FAIL ({})", test);
                1
            }
        };
    }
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

    // ─── 7. Неизвестные флаги sigaction — EINVAL, а не тишина ────────────────
    const UNKNOWN_FLAG: u64 = 1 << 63;
    let r = userland::sigaction(sigusr1, handler_usr1 as *const () as u64, 0, UNKNOWN_FLAG);
    if r == -(abi::sys::errno::EINVAL) {
        println!("  sigaction with unsupported flags rejected: OK");
    } else {
        println!("  FAIL: sigaction(UNKNOWN_FLAG) = {}", r);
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
