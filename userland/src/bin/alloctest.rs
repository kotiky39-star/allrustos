//! alloctest — приёмка 15.5 строки 4 «Аллокатор и инструменты»
//! (WP5.5/5.6/5.8): возврат арен и крупных блоков с замером RSS через
//! `mem_info`, выравнивание больше страницы, параллельное выделение из
//! потоков clone (собственные стеки), обработчик сигнала на предвыделенном
//! резерве без выделения из обработчика и без зависания.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::vec::Vec;
use core::alloc::Layout;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use userland::{entry, heap, println};

entry!(main);

fn rss_pages() -> u64 {
    userland::mem_info().map(|m| m.rss_pages).unwrap_or(0)
}

// ─── Потоки ────────────────────────────────────────────────────────────────

static NEXT_THREAD: AtomicU32 = AtomicU32::new(0);
static THREADS_DONE: AtomicU32 = AtomicU32::new(0);
static THREAD_SUMS: [AtomicU64; 4] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
static THREAD_ERRORS: AtomicU32 = AtomicU32::new(0);

fn thread_worker() -> ! {
    let index = NEXT_THREAD.fetch_add(1, Ordering::SeqCst) as usize;
    let mut sum = 0u64;
    for i in 0..20_000u64 {
        let b = Box::new([i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7]);
        if b[0] + 7 != b[7] {
            THREAD_ERRORS.fetch_add(1, Ordering::SeqCst);
        }
        sum += b[3];
        if i % 10 == 0 {
            let mut v: Vec<u8> = Vec::with_capacity(3000);
            v.resize(3000, (i % 251) as u8);
            if v[0] != v[2999] {
                THREAD_ERRORS.fetch_add(1, Ordering::SeqCst);
            }
            sum += u64::from(v[1234]);
        }
        if i % 5000 == 0 {
            sum += format!("thread{}-{}", index, i).len() as u64;
        }
    }
    if index < 4 {
        THREAD_SUMS[index].store(sum, Ordering::SeqCst);
    }
    THREADS_DONE.fetch_add(1, Ordering::SeqCst);
    userland::futex_wake(&THREADS_DONE as *const AtomicU32 as u64, 1);
    userland::thread_exit();
}

// ─── Сигнал ────────────────────────────────────────────────────────────────

static SIGNAL_HANDLED: AtomicU64 = AtomicU64::new(0);
static SIGNAL_LOST: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler_usr1(_sig: u64) {
    // Безопасная альтернатива выделению из обработчика: предвыделенный
    // резерв (только атомарный CAS), никакой кучи и format!.
    let block = heap::signal_reserve_alloc();
    if block.is_null() {
        SIGNAL_LOST.fetch_add(1, Ordering::Relaxed);
    } else {
        // SAFETY: блок резерва наш, размер SIGNAL_RESERVE_BLOCK.
        unsafe {
            core::ptr::write_bytes(block, 0xA5, heap::SIGNAL_RESERVE_BLOCK);
            if *block != 0xA5 || *block.add(heap::SIGNAL_RESERVE_BLOCK - 1) != 0xA5 {
                SIGNAL_LOST.fetch_add(1, Ordering::Relaxed);
            }
            heap::signal_reserve_free(block);
        }
        SIGNAL_HANDLED.fetch_add(1, Ordering::Relaxed);
    }
    userland::sigreturn();
}

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // 1. RSS читается из своего процесса: текущее, пик, лимит.
    let info = userland::mem_info();
    ok &= userland::check(
        &format!(
            "mem_info rss={} KiB peak={} KiB limit={} pages",
            info.map(|m| m.rss_kib()).unwrap_or(0),
            info.map(|m| m.rss_peak_kib()).unwrap_or(0),
            info.map(|m| m.mem_limit_pages).unwrap_or(0)
        ),
        info.is_some_and(|m| m.rss_pages > 0 && m.rss_peak_pages >= m.rss_pages && m.mem_limit_pages > 0),
    );

    // 2. Крупные блоки: RSS растёт под нагрузкой и возвращается после.
    let rss0 = rss_pages();
    let large0 = heap::stats().large_bytes;
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for i in 0..16u8 {
        let mut b = Vec::with_capacity(1 << 20);
        b.resize(1 << 20, i);
        blocks.push(b);
    }
    let rss_peak = rss_pages();
    drop(blocks);
    let rss1 = rss_pages();
    ok &= userland::check(
        &format!(
            "large RSS {} -> {} -> {} pages (16 MiB load returned)",
            rss0, rss_peak, rss1
        ),
        rss_peak >= rss0 + 3072 && rss1 <= rss0 + 256 && heap::stats().large_bytes == large0,
    );

    // 3. Арены малых блоков возвращаются ядру после нагрузки.
    for i in 0..100u64 {
        let _ = Box::new([i; 8]);
    }
    let st0 = heap::stats();
    let rss0 = rss_pages();
    let mut small: Vec<Box<[u64; 8]>> = Vec::with_capacity(16_384);
    for i in 0..16_384u64 {
        small.push(Box::new([i; 8]));
    }
    let st_peak = heap::stats();
    let rss_peak = rss_pages();
    let intact = small[0][0] == 0 && small[16_383][7] == 16_383;
    drop(small);
    let st1 = heap::stats();
    let rss1 = rss_pages();
    ok &= userland::check(
        &format!(
            "arenas {} -> {} -> {} KiB, RSS {} -> {} -> {} pages, returned +{} KiB",
            st0.arena_bytes / 1024,
            st_peak.arena_bytes / 1024,
            st1.arena_bytes / 1024,
            rss0,
            rss_peak,
            rss1,
            (st1.returned_bytes - st0.returned_bytes) / 1024
        ),
        intact
            && st_peak.arena_bytes >= st0.arena_bytes + 512 * 1024
            && st1.arena_bytes <= st0.arena_bytes + 64 * 1024
            && st1.returned_bytes >= st0.returned_bytes + 256 * 1024
            && rss_peak >= rss0 + 128
            && rss1 <= rss0 + 160
            && st1.munmap_failures == 0,
    );
    // trim возвращает и запасную арену; куча после этого работает.
    let trimmed = heap::trim();
    let after_trim = Box::new([42u64; 8]);
    ok &= userland::check(
        &format!("heap trim returned {} KiB, alloc still works", trimmed / 1024),
        after_trim[0] == 42 && heap::stats().munmap_failures == 0,
    );
    drop(after_trim);

    // 4. Выравнивание больше страницы, включая realloc и alloc_zeroed.
    let mut align_ok = true;
    for (size, align) in [(100usize, 8192usize), (100, 65_536), (5000, 262_144), (100, 1 << 20), (3000, 8192)] {
        let layout = Layout::from_size_align(size, align).unwrap();
        // SAFETY: layout валиден; блок освобождается тем же layout.
        unsafe {
            let ptr = alloc::alloc::alloc(layout);
            if ptr.is_null() || ptr as usize % align != 0 {
                align_ok = false;
                continue;
            }
            core::ptr::write_bytes(ptr, 0x5A, size);
            if *ptr != 0x5A || *ptr.add(size - 1) != 0x5A {
                align_ok = false;
            }
            alloc::alloc::dealloc(ptr, layout);
        }
    }
    // SAFETY: layout валиден; realloc сохраняет выравнивание и данные.
    unsafe {
        let layout = Layout::from_size_align(100, 65_536).unwrap();
        let ptr = alloc::alloc::alloc_zeroed(layout);
        align_ok &= !ptr.is_null() && ptr as usize % 65_536 == 0 && *ptr == 0 && *ptr.add(99) == 0;
        if !ptr.is_null() {
            *ptr = 7;
            let grown = alloc::alloc::realloc(ptr, layout, 5000);
            align_ok &= !grown.is_null() && grown as usize % 65_536 == 0 && *grown == 7;
            if !grown.is_null() {
                alloc::alloc::dealloc(grown, Layout::from_size_align(5000, 65_536).unwrap());
            }
        }
    }
    ok &= userland::check("alignment 8 KiB..1 MiB alloc/realloc/zeroed", align_ok);

    // 5. Параллельное выделение из 4 потоков clone.
    let mut spawned = 0;
    for _ in 0..4 {
        match userland::clone() {
            0 => thread_worker(),
            pid if pid > 0 => spawned += 1,
            _ => {}
        }
    }
    let deadline = userland::uptime_ms() + 30_000;
    while THREADS_DONE.load(Ordering::SeqCst) < 4 && userland::uptime_ms() < deadline {
        let done = THREADS_DONE.load(Ordering::SeqCst);
        userland::futex_wait(&THREADS_DONE as *const AtomicU32 as u64, done);
    }
    let sums: Vec<u64> = THREAD_SUMS.iter().map(|s| s.load(Ordering::SeqCst)).collect();
    ok &= userland::check(
        &format!(
            "4 threads x 20000 parallel alloc/free (done={}, errors={}, sums nonzero={})",
            THREADS_DONE.load(Ordering::SeqCst),
            THREAD_ERRORS.load(Ordering::SeqCst),
            sums.iter().filter(|&&s| s > 0).count()
        ),
        spawned == 4
            && THREADS_DONE.load(Ordering::SeqCst) == 4
            && THREAD_ERRORS.load(Ordering::SeqCst) == 0
            && sums.iter().all(|&s| s > 0),
    );

    // 6. Сигнал во время нагрузки кучи: обработчик на резерве, без зависания.
    let sigusr1 = abi::sys::signals::SIGUSR1;
    let parent = userland::getpid() as i64;
    let handler_ok = userland::sigaction(sigusr1, handler_usr1 as *const () as u64, 0, 0) == 0;
    let child = if handler_ok { userland::fork() } else { -1 };
    if child == 0 {
        // Много посылок: сигналы коалесцируются между тиками таймера,
        // доставленных обработчику должно хватить с запасом.
        for _ in 0..300 {
            userland::kill_sig(parent, sigusr1);
            userland::sleep_ms(2);
        }
        userland::exit(0);
    }
    let deadline = userland::uptime_ms() + 15_000;
    let mut iterations = 0u64;
    while SIGNAL_HANDLED.load(Ordering::Relaxed) < 20 && userland::uptime_ms() < deadline {
        for i in 0..5000u64 {
            let b = Box::new([i, i + 1, i + 2, i + 3]);
            if b[0] + 3 != b[3] {
                SIGNAL_LOST.fetch_add(1, Ordering::Relaxed);
            }
            iterations += 1;
        }
        if iterations % 50_000 == 0 {
            let mut v: Vec<u8> = Vec::with_capacity(3000);
            v.resize(3000, 1);
        }
    }
    let waited = if child > 0 { userland::wait(child) } else { Err(-1) };
    ok &= userland::check(
        &format!(
            "signal during heap load: handled={} lost={} reserve_free={} iterations={}",
            SIGNAL_HANDLED.load(Ordering::Relaxed),
            SIGNAL_LOST.load(Ordering::Relaxed),
            heap::signal_reserve_free_count(),
            iterations
        ),
        handler_ok
            && waited == Ok((child, 0))
            && SIGNAL_HANDLED.load(Ordering::Relaxed) >= 20
            && SIGNAL_LOST.load(Ordering::Relaxed) == 0
            && heap::signal_reserve_free_count() == heap::SIGNAL_RESERVE_BLOCKS,
    );

    if ok {
        println!("ALLOCTEST: ALL OK");
        0
    } else {
        println!("ALLOCTEST: FAIL");
        1
    }
}
