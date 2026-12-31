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


// ─── WP11.3.1: stopped-состояние (SIGSTOP/SIGTSTP/SIGCONT) ──────────────────

static STOP_CONT_FD: AtomicU64 = AtomicU64::new(u64::MAX);

extern "C" fn handler_cont_stop(_sig: u64) {
    let fd = STOP_CONT_FD.load(Ordering::Relaxed);
    if fd != u64::MAX {
        userland::write(fd, b"C");
    }
    userland::sigreturn();
}

/// Собирает байты канала `ms` миллисекунд: (тики ребёнка, байты обработчика).
fn collect(fd: u64, ms: u64) -> (u64, u64) {
    use abi::sys::poll::POLLIN;
    let deadline = userland::uptime_ms() + ms;
    let (mut ticks, mut conts) = (0u64, 0u64);
    loop {
        let now = userland::uptime_ms();
        if now >= deadline {
            return (ticks, conts);
        }
        let ready = userland::poll_fd(fd, POLLIN, (deadline - now).min(50) as i64);
        if ready > 0 && ready & i64::from(POLLIN) != 0 {
            let mut buf = [0u8; 64];
            let n = userland::read(fd, &mut buf);
            if n > 0 {
                for &b in &buf[..n as usize] {
                    if b == b'C' { conts += 1 } else { ticks += 1 }
                }
            }
        }
    }
}

/// Ребёнок тикает в канал; родитель останавливает его `sig`, проверяет
/// заморозку, возобновляет SIGCONT и добивает остановленного SIGKILL.
fn stop_phase(sig: u32, label: &str, cont_handler: bool) -> Result<(), &'static str> {
    use abi::sys::signals::{SIGCONT, SIGKILL, SIGSTOP};
    let (reader, writer) = userland::pipe().map_err(|_| "pipe")?;
    let child = userland::fork();
    if child == 0 {
        userland::close(reader);
        if cont_handler {
            STOP_CONT_FD.store(writer, Ordering::Relaxed);
            userland::sigaction(SIGCONT, handler_cont_stop as *const () as u64, 0, 0);
        }
        // Попытка заблокировать SIGSTOP обязана не сработать (POSIX).
        userland::sigprocmask(0, 1u64 << (SIGSTOP - 1));
        loop {
            userland::write(writer, b".");
            userland::sleep_ms(10);
        }
    }
    userland::close(writer);
    if child < 0 {
        userland::close(reader);
        return Err("fork");
    }
    let (ticks, _) = collect(reader, 500);
    if ticks < 5 {
        userland::kill_sig(child, SIGKILL);
        let _ = userland::wait(child);
        return Err("child did not tick before stop");
    }
    if userland::kill_sig(child, sig) != 0 {
        return Err("stop signal rejected");
    }
    // Остановка вступает в силу; уже записанные байты вычитываем.
    userland::sleep_ms(250);
    collect(reader, 250);
    let (frozen_ticks, frozen_conts) = collect(reader, 600);
    if frozen_ticks != 0 || frozen_conts != 0 {
        userland::kill_sig(child, SIGKILL);
        let _ = userland::wait(child);
        return Err("child advanced while stopped");
    }
    println!("STOPTEST: {} froze child OK", label);
    if userland::kill_sig(child, SIGCONT) != 0 {
        return Err("SIGCONT rejected");
    }
    let (ticks, conts) = collect(reader, 700);
    if ticks < 5 || (cont_handler && conts == 0) {
        userland::kill_sig(child, SIGKILL);
        let _ = userland::wait(child);
        return Err("child did not resume after SIGCONT");
    }
    println!("STOPTEST: SIGCONT resumed child OK");
    // SIGKILL добивает остановленного, wait не виснет.
    userland::kill_sig(child, SIGSTOP);
    userland::sleep_ms(250);
    collect(reader, 100);
    userland::kill_sig(child, SIGKILL);
    let waited = userland::wait(child);
    userland::close(reader);
    if waited != Ok((child, 137)) {
        return Err("SIGKILL of stopped child / wait");
    }
    println!("STOPTEST: SIGKILL reaped stopped child OK");
    Ok(())
}

fn stop_delivery() -> Result<(), &'static str> {
    use abi::sys::{errno, signals::{SIGCHLD, SIGSTOP, SIGTSTP}};
    if userland::sigaction(SIGSTOP, 0x1000, 0, 0) != -errno::EINVAL {
        return Err("sigaction(SIGSTOP) not rejected");
    }
    println!("STOPTEST: SIGSTOP cannot be caught OK");
    // Родитель узнаёт об остановке через SIGCHLD.
    CHILD_COUNT.store(0, Ordering::Relaxed);
    if userland::sigaction(SIGCHLD, handler_child as *const () as u64, 0, 0) != 0 {
        return Err("SIGCHLD setup");
    }
    stop_phase(SIGSTOP, "SIGSTOP", true)?;
    if CHILD_COUNT.load(Ordering::Relaxed) == 0 {
        return Err("parent got no SIGCHLD for stopped child");
    }
    println!("STOPTEST: parent notified via SIGCHLD OK");
    stop_phase(SIGTSTP, "SIGTSTP", false)?;
    Ok(())
}


// ─── WP11.3.2: waitpid WUNTRACED/WCONTINUED + фоновая задача для fg/bg ─────

/// WP11.3.2: статус stopped/continued/exited по POSIX, событие — один раз,
/// WNOHANG без события — None, чужие флаги — EINVAL, нет детей — ECHILD,
/// SIGCHLD родителю и при остановке, и при продолжении.
fn waitpid_delivery() -> Result<(), &'static str> {
    use abi::sys::{
        errno,
        signals::{SIGCHLD, SIGCONT, SIGKILL, SIGSTOP, SIGTSTP},
        wait::{wexitstatus, wifcontinued, wifexited, wifstopped, wstopsig, WCONTINUED, WNOHANG, WUNTRACED},
    };
    CHILD_COUNT.store(0, Ordering::Relaxed);
    if userland::sigaction(SIGCHLD, handler_child as *const () as u64, 0, 0) != 0 {
        return Err("SIGCHLD setup");
    }
    let child = userland::fork();
    if child == 0 {
        loop {
            userland::sleep_ms(10);
        }
    }
    if child < 0 {
        return Err("fork");
    }
    let fail = |why: &'static str| {
        userland::kill_sig(child, SIGKILL);
        let _ = userland::wait(child);
        why
    };
    if userland::waitpid(child, WNOHANG | WUNTRACED | WCONTINUED) != Ok(None) {
        return Err(fail("WNOHANG reported a running child"));
    }
    if userland::waitpid(child, 1 << 40) != Err(-errno::EINVAL) {
        return Err(fail("unknown waitpid options accepted"));
    }
    println!("WAITTEST: WNOHANG empty and bad options rejected OK");
    // Остановка: блокирующий waitpid(WUNTRACED) просыпается по SIGCHLD.
    if userland::kill_sig(child, SIGSTOP) != 0 {
        return Err(fail("SIGSTOP rejected"));
    }
    match userland::waitpid(child, WUNTRACED) {
        Ok(Some((pid, status))) if pid == child && wifstopped(status) && wstopsig(status) == SIGSTOP => {}
        _ => return Err(fail("waitpid did not report SIGSTOP stop")),
    }
    println!("WAITTEST: WIFSTOPPED SIGSTOP OK");
    // Событие потреблено один раз; без WUNTRACED остановка не сообщается.
    if userland::waitpid(child, WNOHANG | WUNTRACED) != Ok(None) {
        return Err(fail("stop reported twice"));
    }
    // Продолжение: SIGCHLD родителю и WIFCONTINUED один раз.
    let before = CHILD_COUNT.load(Ordering::Relaxed);
    if before == 0 {
        return Err(fail("parent got no SIGCHLD for stop"));
    }
    if userland::kill_sig(child, SIGCONT) != 0 {
        return Err(fail("SIGCONT rejected"));
    }
    match userland::waitpid(child, WCONTINUED) {
        Ok(Some((pid, status))) if pid == child && wifcontinued(status) => {}
        _ => return Err(fail("waitpid did not report continued")),
    }
    userland::sleep_ms(200);
    if CHILD_COUNT.load(Ordering::Relaxed) <= before {
        return Err(fail("parent got no SIGCHLD for continue"));
    }
    if userland::waitpid(child, WNOHANG | WCONTINUED) != Ok(None) {
        return Err(fail("continued reported twice"));
    }
    println!("WAITTEST: WIFCONTINUED and SIGCHLD on continue OK");
    // SIGTSTP по умолчанию — та же остановка, сигнал в статусе свой.
    if userland::kill_sig(child, SIGTSTP) != 0 {
        return Err(fail("SIGTSTP rejected"));
    }
    match userland::waitpid(child, WUNTRACED) {
        Ok(Some((pid, status))) if pid == child && wifstopped(status) && wstopsig(status) == SIGTSTP => {}
        _ => return Err(fail("waitpid did not report SIGTSTP stop")),
    }
    println!("WAITTEST: WIFSTOPPED SIGTSTP OK");
    // SIGKILL остановленного: выход важнее незабранных событий, статус POSIX.
    userland::kill_sig(child, SIGKILL);
    match userland::waitpid(child, WUNTRACED | WCONTINUED) {
        Ok(Some((pid, status))) if pid == child && wifexited(status) && wexitstatus(status) == 137 => {}
        _ => return Err("waitpid did not report exit 137"),
    }
    if userland::waitpid(child, WNOHANG) != Err(-errno::ECHILD) {
        return Err("waitpid without children not ECHILD");
    }
    println!("WAITTEST: WIFEXITED 137 and ECHILD OK");
    Ok(())
}

/// Фоновая задача для смоука shell fg/bg: ~5 с работы короткими снами
/// (остановка не съедает итерации), затем строка и код 7.
fn job_child() -> i32 {
    // WP11.3.3: смоук ждёт START, прежде чем слать Ctrl-Z: foreground PID
    // уже установлен при спавне, гонки с регистрацией нет.
    println!("JOBCHILD: START");
    for _ in 0..50 {
        userland::sleep_ms(100);
    }
    println!("JOBCHILD: DONE");
    7
}


// ─── 15.5 строка 6: группы процессов, SIGPIPE, SIGTTIN/SIGTTOU, флаги
// sigaction, дубликаты сокетов ─────────────────────────────────────────────

static TTIN_COUNT: AtomicU64 = AtomicU64::new(0);
static TTOU_COUNT: AtomicU64 = AtomicU64::new(0);
static PIPE_COUNT: AtomicU64 = AtomicU64::new(0);
static RESETHAND_COUNT: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler_ttin(_sig: u64) {
    TTIN_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}
extern "C" fn handler_ttou(_sig: u64) {
    TTOU_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}
extern "C" fn handler_pipe(_sig: u64) {
    PIPE_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}
extern "C" fn handler_resethand(_sig: u64) {
    RESETHAND_COUNT.fetch_add(1, Ordering::Relaxed);
    userland::sigreturn();
}

/// Ждёт событие waitpid с дедлайном: зависание сценария — ошибка, не вечный сон.
fn wait_event(pid: i64, options: u64) -> Option<(i64, i32)> {
    let deadline = userland::uptime_ms() + 5000;
    loop {
        match userland::waitpid(pid, options | abi::sys::wait::WNOHANG) {
            Ok(Some(event)) => return Some(event),
            Ok(None) if userland::uptime_ms() < deadline => userland::sleep_ms(10),
            _ => return None,
        }
    }
}

fn sleeper() -> ! {
    for _ in 0..2000 {
        userland::sleep_ms(10);
    }
    userland::exit(9);
}

fn posix_groups() -> Result<(), &'static str> {
    use abi::sys::{
        errno,
        signals::{SIGCONT, SIGKILL, SIGSTOP},
        wait::{wexitstatus, wifcontinued, wifexited, wifstopped, wstopsig, WCONTINUED, WNOHANG, WUNTRACED},
    };
    let me = userland::getpid();
    let my_pgid = userland::getpgrp();
    // Задание shell — собственная группа и передний план tty.
    if my_pgid != me || userland::getpgid(0) != my_pgid || userland::tcgetpgrp(0) != my_pgid {
        return Err("own job group / tcgetpgrp");
    }
    let (r, w) = userland::pipe().map_err(|_| "pipe")?;
    if userland::tcgetpgrp(r) != -errno::ENOTTY {
        return Err("tcgetpgrp(pipe) not ENOTTY");
    }
    userland::close(r);
    userland::close(w);
    if userland::setpgid(userland::getppid(), 0) != -errno::ESRCH {
        return Err("setpgid(non-child) not ESRCH");
    }
    let c1 = userland::fork();
    if c1 == 0 {
        sleeper();
    }
    let c2 = userland::fork();
    if c2 == 0 {
        sleeper();
    }
    if c1 < 0 || c2 < 0 {
        return Err("fork");
    }
    let fail = |why: &'static str| {
        userland::kill_sig(-c1, SIGKILL);
        userland::kill_sig(c2, SIGKILL);
        let _ = userland::wait(c1);
        let _ = userland::wait(c2);
        why
    };
    if userland::setpgid(c1, 0) != 0 || userland::getpgid(c1) != c1
        || userland::setpgid(c2, c1) != 0 || userland::getpgid(c2) != c1
    {
        return Err(fail("setpgid own/join group"));
    }
    if userland::setpgid(c1, 999_999) != -errno::EINVAL {
        return Err(fail("setpgid to nonexistent group not EINVAL"));
    }
    if userland::kill_sig(-c1, 0) != 0 || userland::kill_sig(-999_999, 0) != -errno::ESRCH {
        return Err(fail("kill(-pgid, 0) existence"));
    }
    // Остановка всей группы одним kill(-pgid).
    if userland::kill_sig(-c1, SIGSTOP) != 0 {
        return Err(fail("kill(-pgid, SIGSTOP)"));
    }
    let mut stopped = 0;
    for _ in 0..2 {
        match wait_event(-c1, WUNTRACED) {
            Some((pid, status)) if (pid == c1 || pid == c2)
                && wifstopped(status) && wstopsig(status) == SIGSTOP => stopped += 1,
            _ => return Err(fail("group stop not reported for both")),
        }
    }
    if stopped != 2 {
        return Err(fail("group stop count"));
    }
    // waitpid(0): детей в группе вызывающего нет — ECHILD.
    if userland::waitpid(0, WNOHANG) != Err(-errno::ECHILD) {
        return Err(fail("waitpid(0) without group children not ECHILD"));
    }
    println!("POSIXTEST: kill(-pgid, SIGSTOP) stopped whole group OK");
    if userland::kill_sig(-c1, SIGCONT) != 0 {
        return Err(fail("kill(-pgid, SIGCONT)"));
    }
    for _ in 0..2 {
        match wait_event(-c1, WCONTINUED) {
            Some((_, status)) if wifcontinued(status) => {}
            _ => return Err(fail("group continue not reported")),
        }
    }
    println!("POSIXTEST: kill(-pgid, SIGCONT) resumed whole group OK");
    if userland::kill_sig(-c1, SIGKILL) != 0 {
        return Err(fail("kill(-pgid, SIGKILL)"));
    }
    for child in [c1, c2] {
        match wait_event(child, 0) {
            Some((pid, status)) if pid == child && wifexited(status) && wexitstatus(status) == 137 => {}
            _ => return Err("group SIGKILL exit 137"),
        }
    }
    println!("POSIXTEST: kill(-pgid, SIGKILL) reaped group OK");
    Ok(())
}

/// Барьер второго канала для SIGPIPE-кейсов: ребёнок не пишет в проверяемый
/// pipe, пока родитель не закроет свой read-end и не пришлёт байт. Без
/// барьера ребёнок мог записать раньше родительского close(r): читатель ещё
/// существовал, запись проходила и кейс флакал (exit 3/4 вместо SIGPIPE).
fn sigpipe_barrier_wait(gate_r: u64) -> bool {
    let mut ack = [0u8; 1];
    loop {
        match userland::read(gate_r, &mut ack) {
            1 => return ack == *b"g",
            rc if rc == -abi::sys::errno::EINTR => continue,
            _ => return false,
        }
    }
}

fn posix_sigpipe() -> Result<(), &'static str> {
    use abi::sys::errno;
    // По умолчанию: запись без читателей убивает писателя (128+13).
    let (r, w) = userland::pipe().map_err(|_| "pipe")?;
    let (gate_r, gate_w) = userland::pipe().map_err(|_| "pipe")?;
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        userland::close(gate_w);
        if !sigpipe_barrier_wait(gate_r) {
            userland::exit(3);
        }
        userland::close(gate_r);
        userland::write(w, b"x");
        userland::exit(3);
    }
    userland::close(r);
    userland::close(w);
    // Read-end проверяемого pipe закрыт — только теперь отпускаем ребёнка.
    // Свой gate_r держим до записи: если ребёнок уже умер, запись в барьер
    // не убьёт родителя SIGPIPE, а wait ниже честно покажет провал кейса.
    userland::write(gate_w, b"g");
    userland::close(gate_w);
    userland::close(gate_r);
    if userland::wait(child) != Ok((child, 141)) {
        return Err("SIGPIPE default death 141");
    }
    println!("POSIXTEST: SIGPIPE kills writer by default (141) OK");
    // Обработчик: сигнал доставлен, запись даёт EPIPE, процесс жив.
    let (r, w) = userland::pipe().map_err(|_| "pipe")?;
    let (gate_r, gate_w) = userland::pipe().map_err(|_| "pipe")?;
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        userland::close(gate_w);
        userland::sigaction(abi::sys::signals::SIGPIPE, handler_pipe as *const () as u64, 0, 0);
        if !sigpipe_barrier_wait(gate_r) {
            userland::exit(4);
        }
        userland::close(gate_r);
        let rc = userland::write(w, b"x");
        let ok = rc == -errno::EPIPE && PIPE_COUNT.load(Ordering::Relaxed) == 1;
        userland::exit(if ok { 0 } else { 4 });
    }
    userland::close(r);
    userland::close(w);
    userland::write(gate_w, b"g");
    userland::close(gate_w);
    userland::close(gate_r);
    if userland::wait(child) != Ok((child, 0)) {
        return Err("SIGPIPE handler + EPIPE");
    }
    println!("POSIXTEST: SIGPIPE handler delivered, write EPIPE OK");
    // Конвейер: читатель уходит, писатель на полном канале умирает SIGPIPE.
    let (r, w) = userland::pipe().map_err(|_| "pipe")?;
    let reader = userland::fork();
    if reader == 0 {
        userland::close(w);
        let mut buf = [0u8; 1];
        userland::read(r, &mut buf);
        userland::exit(0);
    }
    let writer = userland::fork();
    if writer == 0 {
        userland::close(r);
        let chunk = [b'y'; 4096];
        loop {
            if userland::write(w, &chunk) < 0 {
                userland::exit(5);
            }
        }
    }
    userland::close(r);
    userland::close(w);
    let reader_ok = userland::wait(reader) == Ok((reader, 0));
    let writer_ok = wait_event(writer, 0)
        .is_some_and(|(_, status)| abi::sys::wait::wexitstatus(status) == 141);
    if !reader_ok || !writer_ok {
        userland::kill_sig(writer, abi::sys::signals::SIGKILL);
        let _ = userland::wait(writer);
        return Err("pipeline writer SIGPIPE death");
    }
    println!("POSIXTEST: pipeline writer dies of SIGPIPE after reader exit OK");
    Ok(())
}

fn posix_ttin_ttou() -> Result<(), &'static str> {
    use abi::sys::{
        errno,
        signals::{SIGKILL, SIGTTOU, SIGTTIN},
        wait::{wifstopped, wstopsig, WUNTRACED},
    };
    let my_pgid = userland::getpgrp();
    // SIGTTIN с обработчиком: фоновая группа читает tty — EIO + доставка.
    let child = userland::fork();
    if child == 0 {
        userland::setpgid(0, 0);
        userland::sigaction(SIGTTIN, handler_ttin as *const () as u64, 0, 0);
        let mut buf = [0u8; 8];
        let rc = userland::read(0, &mut buf);
        let ok = rc == -errno::EIO && TTIN_COUNT.load(Ordering::Relaxed) == 1;
        userland::exit(if ok { 0 } else { 4 });
    }
    if userland::wait(child) != Ok((child, 0)) {
        return Err("SIGTTIN handler + EIO");
    }
    println!("POSIXTEST: background tty read SIGTTIN handler + EIO OK");
    // SIGTTIN заблокирован: EIO без остановки.
    let child = userland::fork();
    if child == 0 {
        userland::setpgid(0, 0);
        userland::sigprocmask(0, 1u64 << (SIGTTIN - 1));
        let mut buf = [0u8; 8];
        let rc = userland::read(0, &mut buf);
        userland::exit(if rc == -errno::EIO { 0 } else { 4 });
    }
    if userland::wait(child) != Ok((child, 0)) {
        return Err("SIGTTIN blocked EIO");
    }
    println!("POSIXTEST: background tty read SIGTTIN blocked EIO OK");
    // SIGTTIN по умолчанию: фоновая группа останавливается (сигнал 21).
    let child = userland::fork();
    if child == 0 {
        userland::setpgid(0, 0);
        let mut buf = [0u8; 8];
        userland::read(0, &mut buf);
        userland::exit(4);
    }
    match wait_event(child, WUNTRACED) {
        Some((pid, status)) if pid == child && wifstopped(status) && wstopsig(status) == SIGTTIN => {}
        _ => {
            userland::kill_sig(child, SIGKILL);
            let _ = userland::wait(child);
            return Err("SIGTTIN default stop not reported");
        }
    }
    userland::kill_sig(child, SIGKILL);
    if userland::wait(child) != Ok((child, 137)) {
        return Err("SIGTTIN stopped child SIGKILL");
    }
    println!("POSIXTEST: background tty read stops group SIGTTIN OK");
    // SIGTTOU с обработчиком: tcsetpgrp из фона доставляет сигнал и
    // проходит; ребёнок возвращает передний план родителю.
    let child = userland::fork();
    if child == 0 {
        userland::setpgid(0, 0);
        userland::sigaction(SIGTTOU, handler_ttou as *const () as u64, 0, 0);
        let own = userland::getpgrp();
        let rc = userland::tcsetpgrp(0, own);
        let ok = rc == 0 && TTOU_COUNT.load(Ordering::Relaxed) == 1
            && userland::tcgetpgrp(0) == own;
        userland::tcsetpgrp(0, my_pgid);
        userland::exit(if ok { 0 } else { 4 });
    }
    if userland::wait(child) != Ok((child, 0)) || userland::tcgetpgrp(0) != my_pgid {
        return Err("SIGTTOU handler tcsetpgrp");
    }
    println!("POSIXTEST: background tcsetpgrp SIGTTOU handler OK");
    // SIGTTOU по умолчанию: tcsetpgrp из фона останавливает группу (22).
    let child = userland::fork();
    if child == 0 {
        userland::setpgid(0, 0);
        userland::tcsetpgrp(0, userland::getpgrp());
        userland::exit(4);
    }
    match wait_event(child, WUNTRACED) {
        Some((pid, status)) if pid == child && wifstopped(status) && wstopsig(status) == SIGTTOU => {}
        _ => {
            userland::kill_sig(child, SIGKILL);
            let _ = userland::wait(child);
            return Err("SIGTTOU default stop not reported");
        }
    }
    userland::kill_sig(child, SIGKILL);
    if userland::wait(child) != Ok((child, 137)) || userland::tcgetpgrp(0) != my_pgid {
        return Err("SIGTTOU stopped child SIGKILL / foreground kept");
    }
    println!("POSIXTEST: background tcsetpgrp stops group SIGTTOU OK");
    Ok(())
}

fn posix_sigaction_flags() -> Result<(), &'static str> {
    use abi::sys::{
        errno,
        signals::{SA_NOCLDSTOP, SA_RESETHAND, SIGCHLD, SIGKILL, SIGSTOP, SIGUSR1},
        wait::{wifcontinued, wifstopped, WCONTINUED, WUNTRACED},
    };
    // Неподдерживаемые флаги — честный EINVAL, не тишина.
    if userland::sigaction(SIGUSR1, handler_resethand as *const () as u64, 0, 0x4) != -errno::EINVAL
        || userland::sigaction(SIGCHLD, handler_child as *const () as u64, 0, 0x2) != -errno::EINVAL
    {
        return Err("SA_SIGINFO/SA_NOCLDWAIT not EINVAL");
    }
    println!("POSIXTEST: SA_SIGINFO/SA_NOCLDWAIT rejected EINVAL OK");
    // SA_RESETHAND: первый SIGUSR1 — обработчик, второй — смерть по умолчанию.
    let child = userland::fork();
    if child == 0 {
        userland::sigaction(SIGUSR1, handler_resethand as *const () as u64, 0, SA_RESETHAND);
        sleeper();
    }
    userland::sleep_ms(150);
    userland::kill_sig(child, SIGUSR1);
    userland::sleep_ms(250);
    userland::kill_sig(child, SIGUSR1);
    match wait_event(child, 0) {
        Some((_, status)) if abi::sys::wait::wexitstatus(status) == 138 => {}
        _ => {
            userland::kill_sig(child, SIGKILL);
            let _ = userland::wait(child);
            return Err("SA_RESETHAND second signal not default death");
        }
    }
    println!("POSIXTEST: SA_RESETHAND resets handler after delivery OK");
    // SA_NOCLDSTOP: остановка/продолжение без SIGCHLD, выход — с SIGCHLD.
    CHILD_COUNT.store(0, Ordering::Relaxed);
    if userland::sigaction(SIGCHLD, handler_child as *const () as u64, 0, SA_NOCLDSTOP) != 0 {
        return Err("SA_NOCLDSTOP setup");
    }
    let child = userland::fork();
    if child == 0 {
        sleeper();
    }
    let fail = |why: &'static str| {
        userland::kill_sig(child, SIGKILL);
        let _ = userland::wait(child);
        userland::sigaction(SIGCHLD, 0, 0, 0);
        why
    };
    userland::kill_sig(child, SIGSTOP);
    match wait_event(child, WUNTRACED) {
        Some((_, status)) if wifstopped(status) => {}
        _ => return Err(fail("SA_NOCLDSTOP stop event")),
    }
    userland::sleep_ms(200);
    if CHILD_COUNT.load(Ordering::Relaxed) != 0 {
        return Err(fail("SIGCHLD sent on stop despite SA_NOCLDSTOP"));
    }
    userland::kill_sig(child, abi::sys::signals::SIGCONT);
    match wait_event(child, WCONTINUED) {
        Some((_, status)) if wifcontinued(status) => {}
        _ => return Err(fail("SA_NOCLDSTOP continue event")),
    }
    userland::sleep_ms(200);
    if CHILD_COUNT.load(Ordering::Relaxed) != 0 {
        return Err(fail("SIGCHLD sent on continue despite SA_NOCLDSTOP"));
    }
    userland::kill_sig(child, SIGKILL);
    let waited = userland::wait(child);
    userland::sleep_ms(200);
    let count = CHILD_COUNT.load(Ordering::Relaxed);
    userland::sigaction(SIGCHLD, 0, 0, 0);
    if waited != Ok((child, 137)) || count == 0 {
        return Err("SIGCHLD on exit with SA_NOCLDSTOP");
    }
    println!("POSIXTEST: SA_NOCLDSTOP suppresses stop/cont SIGCHLD only OK");
    Ok(())
}

fn posix_socket_dup() -> Result<(), &'static str> {
    use abi::sys::errno;
    // UDP: дубликат переживает закрытие оригинала и держит порт.
    let s = userland::socket_udp();
    if s < 0 {
        return Err("udp socket");
    }
    let port = userland::bind(s as u64, 0);
    if port <= 0 || userland::dup2(s as u64, 20) != 20 {
        return Err("udp bind/dup2");
    }
    userland::close(s as u64);
    if userland::bind(20, 0) != port {
        return Err("udp dup lost binding after original close");
    }
    let s2 = userland::socket_udp();
    if s2 < 0 || userland::bind(s2 as u64, port as u16) != -errno::EADDRINUSE {
        return Err("udp dup does not hold port");
    }
    // Потомок закрывает унаследованный дубликат — наш сокет жив.
    let child = userland::fork();
    if child == 0 {
        userland::close(20);
        userland::exit(0);
    }
    if userland::wait(child) != Ok((child, 0)) || userland::bind(20, 0) != port {
        return Err("udp socket died with child dup close");
    }
    userland::close(20);
    if userland::bind(s2 as u64, port as u16) != port {
        return Err("udp port not freed after last close");
    }
    userland::close(s2 as u64);
    println!("POSIXTEST: UDP dup survives original and child close OK");
    // TCP listen: та же независимость дубликата.
    let t = userland::socket_tcp();
    if t < 0 {
        return Err("tcp socket");
    }
    let port = userland::bind(t as u64, 0);
    if port <= 0 || userland::listen(t as u64, 1) != port || userland::dup2(t as u64, 21) != 21 {
        return Err("tcp bind/listen/dup2");
    }
    userland::close(t as u64);
    if userland::bind(21, 0) != port {
        return Err("tcp dup lost binding after original close");
    }
    let t2 = userland::socket_tcp();
    if t2 < 0 || userland::bind(t2 as u64, port as u16) != -errno::EADDRINUSE {
        return Err("tcp dup does not hold port");
    }
    userland::close(21);
    userland::close(t2 as u64);
    println!("POSIXTEST: TCP listen dup survives original close OK");
    Ok(())
}

fn posix_wake() -> Result<(), &'static str> {
    // Читатель блокируется на канале, писатель будит его записью
    // (межъядерное пробуждение — reschedule-IPI в wake_on; конкретный CPU
    // гость не утверждает, проверяется само пробуждение без опроса).
    let (r, w) = userland::pipe().map_err(|_| "pipe")?;
    let child = userland::fork();
    if child == 0 {
        userland::close(w);
        let mut buf = [0u8; 4];
        let n = userland::read(r, &mut buf);
        userland::exit(if n == 4 && &buf == b"wake" { 0 } else { 4 });
    }
    userland::close(r);
    let started = userland::uptime_ms();
    userland::sleep_ms(150);
    userland::write(w, b"wake");
    userland::close(w);
    let waited = userland::wait(child);
    if waited != Ok((child, 0)) || userland::uptime_ms().saturating_sub(started) < 100 {
        return Err("blocked reader wake");
    }
    println!("POSIXTEST: blocked pipe reader woken by writer OK");
    Ok(())
}

fn posix_delivery() -> Result<(), &'static str> {
    posix_groups()?;
    posix_sigpipe()?;
    posix_ttin_ttou()?;
    posix_sigaction_flags()?;
    posix_socket_dup()?;
    posix_wake()?;
    Ok(())
}

fn main(args: userland::Args) -> i32 {
    if args.get(1) == Some("posix") {
        return match posix_delivery() {
            Ok(()) => {
                println!("POSIXTEST: ALL OK");
                0
            }
            Err(test) => {
                println!("POSIXTEST: FAIL ({})", test);
                1
            }
        };
    }
    if args.get(1) == Some("jobchild") {
        return job_child();
    }
    if args.get(1) == Some("waitpid") {
        return match waitpid_delivery() {
            Ok(()) => {
                println!("WAITTEST: ALL OK");
                0
            }
            Err(test) => {
                println!("WAITTEST: FAIL ({})", test);
                1
            }
        };
    }
    if args.get(1) == Some("stop") {
        return match stop_delivery() {
            Ok(()) => {
                println!("STOPTEST: ALL OK");
                0
            }
            Err(test) => {
                println!("STOPTEST: FAIL ({})", test);
                1
            }
        };
    }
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
