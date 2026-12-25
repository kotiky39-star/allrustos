//! vmtest — перепроверка виртуальной памяти, реестр 15.5 строка 2
//! (WP0.2/5.1–5.4/5.7): рост стека, COW против mprotect, demand paging
//! (в т.ч. в потоке), частичные munmap/mprotect, MAP_FIXED поверх двух
//! VMA, освобождение PT/PD/PDPT и числовая сверка фреймов по /proc/meminfo
//! до/после циклов. Базовые сценарии живут в mmaptest/cowtest, здесь —
//! то, чего там не было, и регрессии дефектов, найденных аудитом 15.5/2.
#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, Ordering};

use abi::sys::mman::*;
use userland::{check, entry, expect, println};

entry!(main);

const PAGE: u64 = 4096;
const RW: u64 = PROT_READ | PROT_WRITE;
const ANON: u64 = MAP_ANONYMOUS | MAP_PRIVATE;

fn child_code(f: impl FnOnce()) -> i32 {
    let pid = userland::fork();
    if pid == 0 {
        f();
        userland::exit(0);
    }
    match userland::wait(pid) {
        Ok((_, code)) => code,
        Err(e) => e as i32,
    }
}

/// Свободные фреймы из /proc/meminfo (MemFree KiB / 4).
fn free_frames() -> i64 {
    let mut buf = [0u8; 256];
    let Ok(n) = userland::fs::read_bounded("/proc/meminfo", &mut buf) else { return -1 };
    let text = &buf[..n];
    let needle = b"MemFree: ";
    let Some(pos) = text.windows(needle.len()).position(|w| w == needle) else { return -1 };
    let mut value: i64 = 0;
    for &b in &text[pos + needle.len()..] {
        if !b.is_ascii_digit() {
            break;
        }
        value = value * 10 + i64::from(b - b'0');
    }
    value / 4
}

/// Максимум из нескольких замеров: фоновые задачи могут держать фрейм
/// транзиентно, утечка же не возвращается ни в одном замере.
fn settled_free() -> i64 {
    let mut best = free_frames();
    for _ in 0..4 {
        userland::sleep_ms(20);
        best = best.max(free_frames());
    }
    best
}

/// Сверка фреймов: после циклов свободно не меньше, чем до, минус допуск
/// на фон. Утечка в цикле умножается и допуск перекрывает с запасом.
fn frames_kept(what: &str, before: i64) -> bool {
    let after = settled_free();
    println!("  frames {}: before={} after={} delta={}", what, before, after, after - before);
    check(what, before > 0 && after >= before - 8)
}

fn map(len: u64, prot: u64) -> u64 {
    let p = userland::mmap(0, len, prot, ANON, 0, 0);
    if p <= 0 {
        println!("  FAIL: mmap({}) = {}", len, p);
        userland::exit(1);
    }
    p as u64
}

// SAFETY-обёртки: вызывающие гарантируют, что страница отображена RW/RO
// соответственно; намеренные фолты делаются только в потомках.
fn put(addr: u64, value: u64) {
    // SAFETY: см. выше.
    unsafe { core::ptr::write_volatile(addr as *mut u64, value) }
}
fn get(addr: u64) -> u64 {
    // SAFETY: см. выше.
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Рекурсия с кадром ~1 КиБ: глубина 400 — заметно больше начальных 64 КиБ.
#[inline(never)]
fn deep(depth: u64) -> u64 {
    let mut buf = [0u64; 128];
    buf[0] = depth;
    buf[127] = depth.wrapping_mul(3);
    core::hint::black_box(&buf);
    if depth == 0 {
        return buf[0] + buf[127];
    }
    let below = deep(depth - 1);
    // Кадр обязан пережить рекурсию: стек вырос, а не перезаписался.
    below + buf[0]
}

static THREAD_DONE: AtomicU32 = AtomicU32::new(0);

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;
    let fault = abi::sys::EXIT_FAULT;

    // ─── 1. Рост стека за начальные 64 КиБ и защитная дыра ────────────────
    let sum = deep(400);
    ok &= check("stack grows past 64KiB (deep recursion)", sum == 400 * 401 / 2);
    let local = 0u64;
    let rspish = &local as *const u64 as u64;
    // Дикий указатель глубоко в резерв роста не отображает страницу молча.
    let wild = child_code(|| {
        get(rspish - 4 * 1024 * 1024);
    });
    ok &= check("wild pointer into stack reserve faults", wild == fault);
    let below = child_code(|| {
        get(rspish - 16 * 1024 * 1024);
    });
    ok &= check("below stack reserve faults", below == fault);

    // ─── 2. Подсказка mmap не ложится на живые страницы вне VMA ───────────
    // Текст и стек: раньше lazy-VMA вставала поверх, munmap снимал чужое.
    let text_page = (main as *const () as usize as u64) & !(PAGE - 1);
    let hinted = userland::mmap(text_page, PAGE, RW, ANON, 0, 0);
    ok &= check(
        "mmap hint over text relocated",
        hinted > 0 && (hinted as u64) != text_page,
    );
    if hinted > 0 {
        put(hinted as u64, 7);
        userland::munmap(hinted as u64, PAGE);
    }
    let stack_page = rspish & !(PAGE - 1);
    let hinted = userland::mmap(stack_page, PAGE, RW, ANON, 0, 0);
    ok &= check(
        "mmap hint over stack relocated",
        hinted > 0 && (hinted as u64) != stack_page,
    );
    if hinted > 0 {
        userland::munmap(hinted as u64, PAGE);
    }

    // ─── 3. Demand: ноль, права до выделения, mprotect нетронутой ─────────
    let lazy = map(3 * PAGE, PROT_READ);
    ok &= check("demand read gives zero page", get(lazy) == 0 && get(lazy + 2 * PAGE) == 0);
    let ro_write = child_code(|| put(lazy + PAGE, 1));
    ok &= check("demand PROT_READ write faults", ro_write == fault);
    ok &= check("mprotect untouched lazy RO->RW", userland::mprotect(lazy + PAGE, PAGE, RW) == 0);
    put(lazy + PAGE, 0xD00D);
    ok &= check("write after mprotect of untouched page", get(lazy + PAGE) == 0xD00D);
    // Частичный mprotect: середина RO, края RW (разрез VMA на три части).
    let trio = map(3 * PAGE, RW);
    for i in 0..3 {
        put(trio + i * PAGE, 0x700 + i);
    }
    ok &= check("mprotect middle third RO", userland::mprotect(trio + PAGE, PAGE, PROT_READ) == 0);
    let mid = child_code(|| put(trio + PAGE, 1));
    let edges = child_code(|| {
        put(trio, 1);
        put(trio + 2 * PAGE, 1);
    });
    ok &= check("partial mprotect: middle RO, edges RW", mid == fault && edges == 0);
    ok &= check(
        "partial mprotect keeps content",
        get(trio) == 0x700 && get(trio + PAGE) == 0x701 && get(trio + 2 * PAGE) == 0x702,
    );
    userland::munmap(lazy, 3 * PAGE);
    userland::munmap(trio, 3 * PAGE);

    // ─── 4. Частичные munmap головы и хвоста ──────────────────────────────
    let five = map(5 * PAGE, RW);
    for i in 0..5 {
        put(five + i * PAGE, 0x900 + i);
    }
    ok &= expect("munmap head 2", userland::munmap(five, 2 * PAGE) == 0);
    ok &= expect("munmap tail 1", userland::munmap(five + 4 * PAGE, PAGE) == 0);
    ok &= check(
        "partial munmap keeps middle",
        get(five + 2 * PAGE) == 0x902 && get(five + 3 * PAGE) == 0x903,
    );
    let head = child_code(|| {
        get(five);
    });
    let tail = child_code(|| {
        get(five + 4 * PAGE);
    });
    ok &= check("partial munmap head/tail fault", head == fault && tail == fault);
    userland::munmap(five + 2 * PAGE, 2 * PAGE);

    // ─── 5. COW против mprotect (регрессии аудита) ────────────────────────
    // а) Потомок возвращает PROT_WRITE через mprotect и пишет: родитель
    //    не должен увидеть запись (раньше WRITABLE ставился на общий фрейм).
    let cow = map(PAGE, RW);
    put(cow, 0xAAAA);
    let code = child_code(|| {
        if userland::mprotect(cow, PAGE, RW) != 0 {
            userland::exit(2);
        }
        put(cow, 0xBBBB);
    });
    ok &= check("cow+mprotect RW child writes own copy", code == 0 && get(cow) == 0xAAAA);
    // б) Потомок ставит RO и пишет: фолт, а не COW-копия с writable.
    let code = child_code(|| {
        if userland::mprotect(cow, PAGE, PROT_READ) != 0 {
            userland::exit(2);
        }
        put(cow, 0xCCCC);
    });
    ok &= check("cow+mprotect RO write faults", code == fault && get(cow) == 0xAAAA);
    // в) Страница RO до fork, потомок mprotect RW и пишет — изоляция цела.
    let ro = map(PAGE, RW);
    put(ro, 0x1111);
    userland::mprotect(ro, PAGE, PROT_READ);
    let code = child_code(|| {
        if userland::mprotect(ro, PAGE, RW) != 0 {
            userland::exit(2);
        }
        put(ro, 0x2222);
        if get(ro) != 0x2222 {
            userland::exit(3);
        }
    });
    ok &= check("RO-before-fork + mprotect RW isolated", code == 0 && get(ro) == 0x1111);
    userland::munmap(ro, PAGE);
    // г) Повторный fork после COW-разрешения родителя.
    put(cow, 0xDDDD);
    let code = child_code(|| {
        if get(cow) != 0xDDDD {
            userland::exit(2);
        }
        put(cow, 0xEEEE);
    });
    ok &= check("repeated fork COW isolated", code == 0 && get(cow) == 0xDDDD);
    // д) Нетронутые lazy-страницы при fork: потомок и родитель demand-ят
    //    свои фреймы, записи не видны друг другу.
    let untouched = map(2 * PAGE, RW);
    let code = child_code(|| {
        put(untouched, 0xF00D);
        if get(untouched + PAGE) != 0 {
            userland::exit(2);
        }
    });
    ok &= check(
        "fork of untouched lazy pages isolated",
        code == 0 && get(untouched) == 0,
    );
    userland::munmap(untouched, 2 * PAGE);
    userland::munmap(cow, PAGE);

    // ─── 6. MAP_FIXED поверх двух VMA, соседи неизменны ───────────────────
    let base = 0x21_0000_0000u64; // свой PDPT/PD, вдали от окон ASLR
    let a = userland::mmap(base, 2 * PAGE, RW, ANON, 0, 0);
    let b = userland::mmap(base + 2 * PAGE, 2 * PAGE, RW, ANON, 0, 0);
    let guard_lo = userland::mmap(base - PAGE, PAGE, RW, ANON, 0, 0);
    let guard_hi = userland::mmap(base + 4 * PAGE, PAGE, RW, ANON, 0, 0);
    ok &= expect(
        "fixed-address neighbours mapped",
        a == base as i64
            && b == (base + 2 * PAGE) as i64
            && guard_lo == (base - PAGE) as i64
            && guard_hi == (base + 4 * PAGE) as i64,
    );
    for i in 0..4 {
        put(base + i * PAGE, 0x600 + i);
    }
    put(base - PAGE, 0x6F0);
    put(base + 4 * PAGE, 0x6F1);
    let fixed = userland::mmap(base + PAGE, 2 * PAGE, RW, ANON | MAP_FIXED, 0, 0);
    ok &= check("MAP_FIXED spanning two VMAs zeroed", fixed == (base + PAGE) as i64
        && get(base + PAGE) == 0 && get(base + 2 * PAGE) == 0);
    ok &= check(
        "MAP_FIXED neighbours unchanged",
        get(base) == 0x600
            && get(base + 3 * PAGE) == 0x603
            && get(base - PAGE) == 0x6F0
            && get(base + 4 * PAGE) == 0x6F1,
    );
    put(base + PAGE, 0x601);
    put(base + 2 * PAGE, 0x602);
    ok &= check("MAP_FIXED range writable", get(base + PAGE) == 0x601 && get(base + 2 * PAGE) == 0x602);
    userland::munmap(base - PAGE, 6 * PAGE);

    // ─── 7. Числовая сверка фреймов ───────────────────────────────────────
    // а) Нетронутый lazy mmap фреймов не ест, munmap ничего не теряет.
    let before = settled_free();
    let big_lazy = map(256 * PAGE, RW);
    let during = free_frames();
    println!("  frames lazy untouched: before={} during={}", before, during);
    ok &= check("untouched lazy mmap allocates no frames", during >= before - 8);
    userland::munmap(big_lazy, 256 * PAGE);
    ok &= frames_kept("lazy munmap frames kept", before);

    // б) Цикл 2-МиБ области в своём PDPT: страницы + PT + PD + PDPT
    //    обязаны возвращаться каждый раз (утечка таблиц = -3/цикл).
    let before = settled_free();
    let far = 0x100_0000_0000u64; // 1 ТиБ: отдельный PML4-слот
    for _ in 0..16 {
        let p = userland::mmap(far, 512 * PAGE, RW, ANON, 0, 0);
        if p != far as i64 {
            ok &= check("far 2MiB mmap at hint", false);
            break;
        }
        put(far, 1);
        put(far + 511 * PAGE, 2);
        userland::munmap(far, 512 * PAGE);
    }
    ok &= frames_kept("PT/PD/PDPT freed over 16 cycles", before);

    // в) Цикл заполненных страниц: утечка страниц = -64/цикл.
    let before = settled_free();
    for _ in 0..8 {
        let p = map(64 * PAGE, RW);
        for i in 0..64 {
            put(p + i * PAGE, i);
        }
        userland::munmap(p, 64 * PAGE);
    }
    ok &= frames_kept("touched pages freed over 8 cycles", before);

    // г) MAP_FIXED-замена одного диапазона: старый фрейм не утекает.
    let before = settled_free();
    let slot = map(8 * PAGE, RW);
    for cycle in 0..16u64 {
        let p = userland::mmap(slot, 8 * PAGE, RW, ANON | MAP_FIXED, 0, 0);
        if p != slot as i64 {
            ok &= check("MAP_FIXED replace same range", false);
            break;
        }
        for i in 0..8 {
            put(slot + i * PAGE, cycle);
        }
    }
    userland::munmap(slot, 8 * PAGE);
    ok &= frames_kept("MAP_FIXED replace leaks nothing", before);

    // д) fork+COW+exit потомка: таблицы и копия потомка возвращаются.
    let before = settled_free();
    let shared_cow = map(16 * PAGE, RW);
    for i in 0..16 {
        put(shared_cow + i * PAGE, i);
    }
    for _ in 0..8 {
        let code = child_code(|| {
            for i in 0..16 {
                put(shared_cow + i * PAGE, 0xBEEF);
            }
        });
        if code != 0 {
            ok &= check("fork cow child exits clean", false);
            break;
        }
    }
    userland::munmap(shared_cow, 16 * PAGE);
    ok &= frames_kept("fork COW exit frames kept", before);

    // ─── 8. Demand и COW в потоке разделяемого пространства ───────────────
    // Раньше обработчик фолта паниковал на Arc::get_mut, если пространство
    // разделяли потоки. Потомок уже вышел: страница родителя RO+COW, ref=1.
    let cow_page = map(PAGE, RW);
    put(cow_page, 0x1234);
    let code = child_code(|| {});
    ok &= expect("fork for thread COW setup", code == 0);
    let lazy_page = map(PAGE, RW);
    match userland::clone() {
        0 => {
            // Поток: demand-фолт нетронутой страницы и COW-фолт страницы
            // родителя в разделяемом пространстве.
            put(lazy_page, 0x77);
            put(cow_page, 0x5678);
            THREAD_DONE.store(1, Ordering::SeqCst);
            userland::futex_wake(&THREAD_DONE as *const AtomicU32 as u64, 1);
            userland::thread_exit();
        }
        pid if pid > 0 => {
            let _ = userland::futex_wait(&THREAD_DONE as *const AtomicU32 as u64, 0);
            ok &= check(
                "demand+COW fault in thread",
                THREAD_DONE.load(Ordering::SeqCst) == 1
                    && get(lazy_page) == 0x77
                    && get(cow_page) == 0x5678,
            );
        }
        _ => {
            ok &= check("clone for thread fault test", false);
        }
    }

    if ok {
        println!("VMTEST: ALL OK");
        0
    } else {
        println!("VMTEST: FAIL");
        1
    }
}
