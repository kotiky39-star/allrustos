//! threadtest — проверка WP5.6: потоки (clone) и futex.
//!
//! 1. Основной поток создаёт shared переменную counter = 0.
//! 2. Создаёт 4 потока через clone — они делят адресное пространство.
//! 3. Каждый поток инкрементит counter и futex-слово и будит futex.
//! 4. Основной поток ждёт на futex, пока все 4 потока отработают.
//! 5. Потоки делают thread_exit — процесс не должен умереть.
//! 6. Проверяем counter == 4 и что процесс ещё жив.
//!
//! Аудит 2026-12-29: прежняя версия хранила в futex порядковый номер
//! потока (`store(val)`) и ждала точные значения 1,2,3,4 с возвратом 0.
//! На SMP потоки работают параллельно: значение прыгает через expected,
//! store может откатить его назад, а futex_wait честно отвечает
//! -EAGAIN, когда значение уже изменилось, — тест падал 10/10 на SMP=4
//! при исправном ядре (counter всегда сходился). Здесь futex-слово
//! монотонно растёт fetch_add, а ожидание — цикл «пока < N: futex_wait
//! на текущем значении», как положено по семантике futex.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};

use userland::{entry, clone, futex_wait, futex_wake, getpid, thread_exit, println};

entry!(main);

static COUNTER: AtomicU32 = AtomicU32::new(0);
static FUTEX: AtomicU32 = AtomicU32::new(0);

/// -EAGAIN: значение futex уже не равно ожидаемому (поток успел раньше).
const EAGAIN: i64 = -11;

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
                COUNTER.fetch_add(1, Ordering::SeqCst);
                FUTEX.fetch_add(1, Ordering::SeqCst);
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
    // Значение может прыгнуть сразу к n_threads, а futex_wait вправе
    // вернуть -EAGAIN (значение изменилось до засыпания) или проснуться
    // без изменения — цикл перепроверяет условие, а не точные шаги.
    let mut waits = 0u32;
    loop {
        let cur = FUTEX.load(Ordering::SeqCst);
        if cur >= n_threads {
            break;
        }
        let r = futex_wait(&FUTEX as *const AtomicU32 as u64, cur);
        waits += 1;
        if r != 0 && r != EAGAIN {
            ok &= userland::check("futex wait returned 0 or EAGAIN", false);
            break;
        }
        if waits > 10_000 {
            ok &= userland::check("futex wait makes progress", false);
            break;
        }
    }
    ok &= userland::check("futex value reached thread count", FUTEX.load(Ordering::SeqCst) == n_threads);

    // ─── 3. Проверяем, что все потоки инкрементировали counter ─────────────
    let final_count = COUNTER.load(Ordering::SeqCst);
    ok &= userland::check(
        "all threads incremented shared counter",
        final_count == n_threads,
    );

    // ─── 4. Процесс всё ещё жив (thread_exit не убил весь процесс) ────────
    ok &= userland::check("process survived thread_exit", true);

    if ok {
        println!("THREADTEST: ALL OK");
        0
    } else {
        println!("THREADTEST: FAIL");
        1
    }
}
