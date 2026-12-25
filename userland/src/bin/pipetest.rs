//! pipetest — проверка WP6.6: каналы (pipe) и dup2.
//!
//! 1. 64 КиБ через буфер 4 КиБ: писатель-потомок блокируется на полном канале,
//!    читатель — на пустом; после выхода писателя чтение даёт 0 (EOF).
//! 2. Блокирующее чтение: потомок пишет через 100 мс — чтение ждёт без опроса.
//! 3. Запись без читателей — EPIPE (SIGPIPE игнорируется: по умолчанию он
//!    убивает писателя, это проверяет `sigtest posix`, 15.5 строка 6).
//! 4. dup2(конец записи, 1): println! потомка уходит в канал.
//! 5. Сигнал с обработчиком прерывает ожидание (EINTR); игнорируемый SIGCHLD
//!    от вышедшего потомка — нет (проверено сценариями 1–2).
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, Ordering};

use userland::{entry, errno, io, println};

entry!(main);

const TOTAL: usize = 64 * 1024;

static GOT_USR1: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_sig: u64) {
    GOT_USR1.store(true, Ordering::Relaxed);
    userland::sigreturn();
}


/// Читает канал до EOF; возвращает (байт, байт с верным узором).
fn drain(fd: u64) -> io::Result<(usize, usize, [u8; 128])> {
    let mut buf = [0u8; 1000];
    let mut head = [0u8; 128];
    let (mut total, mut good) = (0usize, 0usize);
    loop {
        let n = io::read_fd(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if b == (total % 251) as u8 {
                good += 1;
            }
            if total < head.len() {
                head[total] = b;
            }
            total += 1;
        }
    }
    Ok((total, good, head))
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
            if io::write_all_fd(w, &chunk).is_err() {
                userland::exit(2);
            }
            sent += chunk.len();
        }
        userland::exit(0);
    }
    userland::close(w);
    let Ok((total, good, _)) = drain(r) else {
        println!("PIPETEST: FAIL (drain)");
        return 1;
    };
    let code = userland::wait(child).map(|(_, c)| c).unwrap_or(-1);
    userland::close(r);
    ok &= userland::check("64 KiB through a 4 KiB pipe, then EOF", total == TOTAL && good == TOTAL && code == 0);

    // ─── 2. Блокирующее чтение ──────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let child = userland::fork();
    if child == 0 {
        userland::close(r);
        userland::sleep_ms(100);
        userland::exit(if io::write_all_fd(w, b"late").is_ok() { 0 } else { 4 });
    }
    userland::close(w);
    let t0 = userland::time::Instant::now();
    let mut buf = [0u8; 8];
    let n = io::read_fd(r, &mut buf);
    let waited = t0.elapsed_ms();
    let _ = userland::wait(child);
    userland::close(r);
    ok &= userland::check("read blocks until the writer writes", n == Ok(4) && &buf[..4] == b"late" && waited >= 50);

    // ─── 3. EPIPE ───────────────────────────────────────────────────────────
    // 15.5 строка 6: без игнорирования SIGPIPE запись убила бы процесс.
    userland::sigaction(abi::sys::signals::SIGPIPE, 1, 0, 0);
    let Ok((r, w)) = userland::pipe() else { return 1 };
    userland::close(r);
    ok &= userland::check("write without readers = EPIPE", io::write_all_fd(w, b"x") == Err(io::Error::Os(errno::EPIPE)));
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
    let Ok((total, _, head)) = drain(r) else {
        println!("PIPETEST: FAIL (drain)");
        return 1;
    };
    let _ = userland::wait(child);
    userland::close(r);
    let text = core::str::from_utf8(&head[..total.min(head.len())]).unwrap_or("");
    ok &= userland::check("dup2(pipe, stdout) redirects println!", text.starts_with("hello through dup2"));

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
    let n = io::read_fd(r, &mut buf);
    let _ = userland::wait(child);
    userland::close(r);
    ok &= userland::check("signal with a handler interrupts a blocked read (EINTR)", n == Err(io::Error::Os(errno::EINTR)) && GOT_USR1.load(Ordering::Relaxed));

    // ─── 6. WP7.5: poll ─────────────────────────────────────────────────────
    let Ok((r, w)) = userland::pipe() else { return 1 };
    let po = i64::from(abi::sys::poll::POLLOUT);
    let pi = i64::from(abi::sys::poll::POLLIN);
    ok &= userland::check("poll(write end) = POLLOUT", userland::poll_fd(w, abi::sys::poll::POLLOUT, 0) == po);
    let t0 = userland::time::Instant::now();
    let idle = userland::poll_fd(r, abi::sys::poll::POLLIN, 50);
    let waited = t0.elapsed_ms();
    ok &= userland::check("poll(empty pipe) times out without spinning", idle == 0 && waited >= 40);
    let wrote = io::write_all_fd(w, b"hi").is_ok();
    ok &= userland::check("poll(read end) = POLLIN after write", userland::poll_fd(r, abi::sys::poll::POLLIN, 0) == pi);
    let mut buf = [0u8; 8];
    let n = io::read_fd(r, &mut buf);
    userland::close(w);
    // 15.5 row15: EOF канала — POLLIN|POLLHUP (HUP сообщается всегда).
    ok &= userland::check(
        "poll(read end) = POLLIN at EOF",
        wrote && n == Ok(2)
            && userland::poll_fd(r, abi::sys::poll::POLLIN, 0)
                == pi | i64::from(abi::sys::poll::POLLHUP),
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
