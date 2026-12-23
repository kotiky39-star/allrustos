//! pipetest — проверка WP6.6: каналы (pipe) и dup2.
//!
//! 1. 64 КиБ через буфер 4 КиБ: писатель-потомок блокируется на полном канале,
//!    читатель — на пустом; после выхода писателя чтение даёт 0 (EOF).
//! 2. Блокирующее чтение: потомок пишет через 100 мс — чтение ждёт без опроса.
//! 3. Запись без читателей — EPIPE.
//! 4. dup2(конец записи, 1): println! потомка уходит в канал.
//! 5. Сигнал с обработчиком прерывает ожидание (EINTR); игнорируемый SIGCHLD
//!    от вышедшего потомка — нет (проверено сценариями 1–2).
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, Ordering};

use userland::{entry, errno, println};

entry!(main);

const TOTAL: usize = 64 * 1024;

static GOT_USR1: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_sig: u64) {
    GOT_USR1.store(true, Ordering::Relaxed);
    userland::sigreturn();
}

fn check(what: &str, cond: bool) -> bool {
    if cond {
        println!("  {}: OK", what);
    } else {
        println!("  FAIL: {}", what);
    }
    cond
}

/// Читает канал до EOF; возвращает (байт, байт с верным узором).
fn drain(fd: u64) -> (usize, usize, [u8; 128]) {
    let mut buf = [0u8; 1000];
    let mut head = [0u8; 128];
    let (mut total, mut good) = (0usize, 0usize);
    loop {
        let n = userland::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        for &b in &buf[..n as usize] {
            if b == (total % 251) as u8 {
                good += 1;
            }
            if total < head.len() {
                head[total] = b;
            }
            total += 1;
        }
    }
    (total, good, head)
}

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // ─── 1. Объём больше буфера, EOF ────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else {
        println!("PIPETEST: FAIL (pipe)");
        return 1;
    };
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        let mut chunk = [0u8; 4096];
        let mut sent = 0usize;
        while sent < TOTAL {
            for (i, b) in chunk.iter_mut().enumerate() {
                *b = ((sent + i) % 251) as u8;
            }
            if userland::write(w, &chunk) != chunk.len() as i64 {
                userland::exit(2);
            }
            sent += chunk.len();
        }
        userland::exit(0);
    }
    userland::close(w);
    let (total, good, _) = drain(r);
    let code = userland::wait(child).map(|(_, c)| c).unwrap_or(-1);
    userland::close(r);
    ok &= check("64 KiB through a 4 KiB pipe, then EOF", total == TOTAL && good == TOTAL && code == 0);

    // ─── 2. Блокирующее чтение ──────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        userland::sleep_ms(100);
        userland::write(w, b"late");
        userland::exit(0);
    }
    userland::close(w);
    let t0 = userland::uptime_ms();
    let mut buf = [0u8; 8];
    let n = userland::read(r, &mut buf);
    let waited = userland::uptime_ms() - t0;
    let _ = userland::wait(child);
    userland::close(r);
    ok &= check("read blocks until the writer writes", n == 4 && &buf[..4] == b"late" && waited >= 50);

    // ─── 3. EPIPE ───────────────────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    userland::close(r);
    ok &= check("write without readers = EPIPE", userland::write(w, b"x") == -errno::EPIPE);
    userland::close(w);

    // ─── 4. dup2 на stdout ──────────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        if userland::dup2(w, 1) != 1 {
            userland::exit(3);
        }
        userland::close(w);
        println!("hello through dup2");
        userland::exit(0);
    }
    userland::close(w);
    let (total, _, head) = drain(r);
    let _ = userland::wait(child);
    userland::close(r);
    let text = core::str::from_utf8(&head[..total.min(head.len())]).unwrap_or("");
    ok &= check("dup2(pipe, stdout) redirects println!", text.starts_with("hello through dup2"));

    // ─── 5. Сигнал прерывает ожидание ───────────────────────────────────────
    let sigusr1 = abi::sys::signals::SIGUSR1;
    userland::sigaction(sigusr1, on_usr1 as *const () as u64, 0, 0);
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        userland::sleep_ms(100);
        userland::kill_sig(userland::getppid(), sigusr1);
        userland::sleep_ms(100);
        userland::exit(0);
    }
    userland::close(w);
    let mut buf = [0u8; 8];
    let n = userland::read(r, &mut buf);
    let _ = userland::wait(child);
    userland::close(r);
    ok &= check("signal with a handler interrupts a blocked read (EINTR)", n == -errno::EINTR && GOT_USR1.load(Ordering::Relaxed));

    // ─── 6. WP7.5: poll ─────────────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let po = i64::from(abi::sys::poll::POLLOUT);
    let pi = i64::from(abi::sys::poll::POLLIN);
    ok &= check("poll(write end) = POLLOUT", userland::poll_fd(w, abi::sys::poll::POLLOUT, 0) == po);
    let t0 = userland::uptime_ms();
    let idle = userland::poll_fd(r, abi::sys::poll::POLLIN, 50);
    let waited = userland::uptime_ms() - t0;
    ok &= check("poll(empty pipe) times out without spinning", idle == 0 && waited >= 40);
    userland::write(w, b"hi");
    ok &= check("poll(read end) = POLLIN after write", userland::poll_fd(r, abi::sys::poll::POLLIN, 0) == pi);
    let mut buf = [0u8; 8];
    let n = userland::read(r, &mut buf);
    userland::close(w);
    ok &= check(
        "poll(read end) = POLLIN at EOF",
        n == 2 && userland::poll_fd(r, abi::sys::poll::POLLIN, 0) == pi,
    );
    userland::close(r);

    if ok {
        println!("PIPETEST: ALL OK");
        0
    } else {
        println!("PIPETEST: FAIL");
        1
    }
}
