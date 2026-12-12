//! mmaptest — демонстрация WP2.2: mmap, munmap, mprotect.
#![no_std]
#![no_main]

use userland::{entry, println};
use abi::sys::mman::*;

entry!(main);

fn main(_args: userland::Args) -> i32 {
    let mut ok = true;

    // ─── 1. Анонимный mmap: 4 страницы RW ────────────────────────────────────
    let ptr = userland::mmap(0, 4 * 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    if ptr < 0 {
        println!("  FAIL: mmap(anonymous) = {}", ptr);
        return 1;
    }
    println!("  mmap(4 pages anon) = {:#x}: OK", ptr);

    // Записываем/читаем паттерн.
    let base = ptr as *mut u8;
    // SAFETY: ptr возвращён mmap, 4*4096 байт доступны для записи.
    unsafe {
        for i in 0..(4 * 4096) {
            *base.add(i) = (i & 0xFF) as u8;
        }
        let mut bad = 0;
        for i in 0..(4 * 4096) {
            if *base.add(i) != (i & 0xFF) as u8 {
                bad += 1;
            }
        }
        if bad == 0 {
            println!("  anon read/write pattern: OK");
        } else {
            println!("  FAIL: {} mismatches", bad);
            ok = false;
        }
    }

    // ─── 2. mprotect: только чтение ─────────────────────────────────────────
    let r = userland::mprotect(ptr as u64, 4096, PROT_READ);
    if r < 0 {
        println!("  FAIL: mprotect(RO) = {}", r);
        ok = false;
    } else {
        println!("  mprotect(RO): OK");
    }

    // ─── 3. munmap ───────────────────────────────────────────────────────────
    let r = userland::munmap(ptr as u64, 4 * 4096);
    if r < 0 {
        println!("  FAIL: munmap = {}", r);
        ok = false;
    } else {
        println!("  munmap(4 pages): OK");
    }

    // ─── 4. Файловый mmap (MAP_SHARED) ───────────────────────────────────────
    // Создаём файл через write syscall.
    let data = b"Hello mmap file test data for shared mapping!";
    let fd = userland::open("/mmaptest.txt", userland::open_flags::O_WRONLY | userland::open_flags::O_CREAT);
    if fd >= 0 {
        userland::write(fd as u64, data);
        userland::close(fd as u64);
    }
    let fd = userland::open("/mmaptest.txt", userland::open_flags::O_RDONLY);
    if fd < 0 {
        println!("  FAIL: open /mmaptest.txt");
        return 1;
    }
    let fptr = userland::mmap(0, 4096, PROT_READ, MAP_SHARED, fd as u64, 0);
    if fptr < 0 {
        println!("  FAIL: mmap(file) = {}", fptr);
        userland::close(fd as u64);
        return 1;
    }
    // SAFETY: fptr указывает на страницу с данными файла.
    let text = unsafe {
        let slice = core::slice::from_raw_parts(fptr as *const u8, data.len());
        slice
    };
    if text == data {
        println!("  file mmap content: OK");
    } else {
        println!("  FAIL: file mmap content mismatch");
        ok = false;
    }
    userland::munmap(fptr as u64, 4096);
    userland::close(fd as u64);
    userland::unlink("/mmaptest.txt");

    // ─── 5. Множественные mmap ───────────────────────────────────────────────
    let p1 = userland::mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    let p2 = userland::mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    if p1 > 0 && p2 > 0 && p1 != p2 {
        println!("  multi mmap distinct: OK ({:#x}, {:#x})", p1, p2);
    } else {
        println!("  FAIL: multi mmap (p1={:#x} p2={:#x})", p1, p2);
        ok = false;
    }
    if p1 > 0 { userland::munmap(p1 as u64, 8192); }
    if p2 > 0 { userland::munmap(p2 as u64, 8192); }

    // ─── 6. WP2.2-fix: адреса ядра, переполнение и нулевая длина отвергаются ──
    let einval = -(userland::errno::EINVAL);
    let kheap = 0xFFFF_C000_0000_0000u64;
    let rw = PROT_READ | PROT_WRITE;
    let checks = [
        ("munmap(kernel heap)", userland::munmap(kheap, 4096)),
        ("mprotect(kernel heap)", userland::mprotect(kheap, 4096, PROT_READ)),
        ("mmap(MAP_FIXED, kernel)", userland::mmap(0xFFFF_D000_0000_0000, 4096, rw, MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED, 0, 0)),
        ("munmap(across user end)", userland::munmap(0x7FFF_FFFF_F000, 0x2000)),
        ("munmap(len 0)", userland::munmap(0x4000_0000, 0)),
    ];
    let mut rejected = true;
    for (what, r) in checks {
        if r != einval {
            println!("  FAIL: {} = {} (want {})", what, r, einval);
            rejected = false;
        }
    }
    // Подсказка вне пространства пользователя игнорируется — адрес выбирает ядро.
    let p = userland::mmap(0xFFFF_FFFF_FFFF_F000, 0x2000, rw, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    if p <= 0 || p as u64 >= 0x0000_8000_0000_0000 {
        println!("  FAIL: mmap(kernel hint) = {:#x}", p);
        rejected = false;
    } else {
        userland::munmap(p as u64, 0x2000);
    }
    if rejected {
        println!("  kernel range rejected: OK");
    } else {
        ok = false;
    }

    // ─── 7. WP5.3: частичные munmap/mprotect, MAP_FIXED, PROT_NONE ────────────
    if vma_split() {
        println!("  vma split: OK");
    } else {
        ok = false;
    }

    // ─── 8. WP5.2: отложенное выделение (demand paging) ─────────────────────
    // Анонимный mmap без MAP_POPULATE не выделяет фреймы сразу;
    // фрейм выделяется при первом обращении (#PF внутри VMA).
    let lazy = userland::mmap(
        0,
        4 * 4096,
        PROT_READ | PROT_WRITE,
        MAP_ANONYMOUS | MAP_PRIVATE,
        0,
        0,
    );
    if lazy < 0 {
        println!("  FAIL: mmap(lazy) = {}", lazy);
        ok = false;
    } else {
        // До первого обращения страница ещё не отображена (PTE absent).
        // Первое чтение/запись вызывает handle_demand_page_fault,
        // который выделяет обнулённый фрейм.
        let base = lazy as *mut u8;
        for i in 0..4 {
            // SAFETY: первый доступ к странице — вызовет demand-page фолт,
            // ядро выделит обнулённый фрейм, затем запись произойдёт.
            unsafe { base.add(i * 4096).write(i as u8) };
        }
        // Проверяем, что данные записались и читаются.
        let mut verified = true;
        for i in 0..4 {
            // SAFETY: страницы только что записаны (вызван demand-page фолт, фреймы выделены),
            // чтение безопасно.
            unsafe {
                if base.add(i * 4096).read() != i as u8 {
                    verified = false;
                }
            }
        }
        if verified {
            println!("  mmap lazy + demand page fault: OK");
        } else {
            println!("  FAIL: mmap lazy data mismatch");
            ok = false;
        }
        userland::munmap(lazy as u64, 4 * 4096);
    }

    // ─── 9. WP5.7: освобождение пустых таблиц после munmap ──────────────────
    // Функциональная проверка: mmap → munmap → повторный mmap должен работать.
    // Если бы таблицы страниц не освобождались/не переиспользовались корректно,
    // повторный mmap мог бы упасть.
    let rt = userland::mmap(
        0,
        4096,
        PROT_READ | PROT_WRITE,
        MAP_ANONYMOUS | MAP_PRIVATE,
        0,
        0,
    );
    if rt < 0 {
        println!("  FAIL: mmap(1 page, first) = {}", rt);
        ok = false;
    } else {
        userland::munmap(rt as u64, 4096);
        let rt2 = userland::mmap(
            0,
            4096,
            PROT_READ | PROT_WRITE,
            MAP_ANONYMOUS | MAP_PRIVATE,
            0,
            0,
        );
        if rt2 < 0 {
            println!("  FAIL: mmap(1 page, after munmap) = {}", rt2);
            ok = false;
        } else {
            println!("  mmap/munmap/mmap round trip: OK");
            userland::munmap(rt2 as u64, 4096);
        }
    }

    // ─── 10. WP5.4: MAP_SHARED файла: запись видна в файле после msync ───────
    if shared_file_writeback() {
        println!("  shared file write-back: OK");
    } else {
        ok = false;
    }

    // ─── 11. WP5.4: MAP_SHARED anon: запись потомка видна родителю ───────────
    if shared_anon_across_fork() {
        println!("  shared anon across fork: OK");
    } else {
        ok = false;
    }

    if ok {
        println!("MMAPTEST: ALL OK");
        0
    } else {
        println!("MMAPTEST: FAIL");
        1
    }
}

/// WP5.4: MAP_SHARED файла — запись через отображение попадает в файл по msync.
fn shared_file_writeback() -> bool {
    let page = 4096u64;
    let data = b"shared mapping original content";
    let fd = userland::open("/sharedtest.txt", userland::open_flags::O_WRONLY | userland::open_flags::O_CREAT);
    if fd < 0 {
        return expect("open(/sharedtest.txt, create)", false);
    }
    userland::write(fd as u64, data);
    userland::close(fd as u64);
    let fd = userland::open("/sharedtest.txt", userland::open_flags::O_RDWR);
    if fd < 0 {
        userland::unlink("/sharedtest.txt");
        return expect("open(/sharedtest.txt, O_RDWR)", false);
    }
    let p = userland::mmap(0, page, PROT_READ | PROT_WRITE, MAP_SHARED, fd as u64, 0);
    userland::close(fd as u64);
    if p <= 0 {
        userland::unlink("/sharedtest.txt");
        return expect("mmap(file, MAP_SHARED)", false);
    }
    // SAFETY: страница отображена RW.
    unsafe { core::ptr::write_volatile(p as *mut u8, b'S') };
    let synced = expect("msync = 0", userland::msync(p as u64, page) == 0);
    // Читаем файл заново, пока отображение ещё живо: msync уже записал данные.
    let mut buf = [0u8; 8];
    let fd = userland::open("/sharedtest.txt", userland::open_flags::O_RDONLY);
    let mut in_file = false;
    if fd >= 0 {
        let n = userland::read(fd as u64, &mut buf);
        userland::close(fd as u64);
        in_file = n > 0 && buf[0] == b'S';
    }
    userland::munmap(p as u64, page);
    userland::unlink("/sharedtest.txt");
    synced && expect("file contains the mapped write", in_file)
}

/// WP5.4: MAP_SHARED anon — потомок после fork пишет, родитель видит запись.
fn shared_anon_across_fork() -> bool {
    let page = 4096u64;
    let p = userland::mmap(0, page, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_SHARED, 0, 0);
    if p <= 0 {
        return expect("mmap(anon shared)", false);
    }
    // SAFETY: страница отображена RW.
    unsafe { core::ptr::write_volatile(p as *mut u64, 11) };
    let code = child_code(|| {
        // SAFETY: страница унаследована через fork и разделяется с родителем.
        unsafe { core::ptr::write_volatile(p as *mut u64, 42) };
    });
    // SAFETY: страница отображена RW.
    let seen = unsafe { core::ptr::read_volatile(p as *const u64) };
    userland::munmap(p as u64, page);
    expect("child exited 0", code == 0) && expect("parent sees child's write", seen == 42)
}

/// Код завершения потомка, выполнившего `f` (139 — убит по #PF).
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

/// Проверка с печатью.
fn expect(what: &str, cond: bool) -> bool {
    if !cond {
        println!("  FAIL: {}", what);
    }
    cond
}

/// WP5.3: разрез VMA при частичных munmap/mprotect, замена MAP_FIXED, PROT_NONE.
fn vma_split() -> bool {
    let page = 4096u64;
    let rw = PROT_READ | PROT_WRITE;
    let anon = MAP_ANONYMOUS | MAP_PRIVATE;
    let fault = abi::sys::EXIT_FAULT;
    let p = userland::mmap(0, 3 * page, rw, anon, 0, 0);
    if p <= 0 {
        println!("  FAIL: mmap(3 pages) = {}", p);
        return false;
    }
    let p = p as u64;
    for i in 0..3 {
        // SAFETY: три страницы RW только что отображены.
        unsafe { core::ptr::write_volatile((p + i * page) as *mut u64, 0x5A00 + i) };
    }
    let mut ok = expect("munmap(middle) = 0", userland::munmap(p + page, page) == 0);
    // SAFETY: первая и третья страницы остаются отображёнными.
    let edges = unsafe {
        core::ptr::read_volatile(p as *const u64) == 0x5A00
            && core::ptr::read_volatile((p + 2 * page) as *const u64) == 0x5A02
    };
    ok &= expect("edges survive partial munmap", edges);
    // SAFETY: намеренное чтение снятой страницы — ожидается #PF в потомке.
    let middle = child_code(|| unsafe {
        core::ptr::read_volatile((p + page) as *const u64);
    });
    ok &= expect("middle page unmapped (child killed by #PF)", middle == fault);
    // Края по-прежнему учтены как VMA: подсказка p даёт адрес дыры, а не p
    // (на старом коде выдавался p, и отображение падало с ENOMEM).
    let hole = userland::mmap(p, page, rw, anon, 0, 0);
    ok &= expect("mmap(hint p) fills the hole", hole == (p + page) as i64);
    // MAP_FIXED поверх существующей страницы заменяет её обнулённой.
    let fixed = userland::mmap(p, page, rw, anon | MAP_FIXED, 0, 0);
    // SAFETY: страница p только что заменена (RW).
    let zeroed = fixed == p as i64 && unsafe { core::ptr::read_volatile(p as *const u64) } == 0;
    ok &= expect("MAP_FIXED replaces the mapping", zeroed);
    // Снова дыра в середине; mprotect через дыру — ENOMEM без частичных изменений.
    ok &= expect("munmap(hole) = 0", userland::munmap(p + page, page) == 0);
    ok &= expect("mprotect across a hole = ENOMEM", userland::mprotect(p, 3 * page, PROT_READ) == -userland::errno::ENOMEM);
    // SAFETY: p по-прежнему RW — запись в потомке без #PF.
    let still_rw = child_code(|| unsafe { core::ptr::write_volatile(p as *mut u64, 1) });
    ok &= expect("no partial change after ENOMEM", still_rw == 0);
    userland::munmap(p, 3 * page);

    // mprotect половины области: первая страница RO, вторая RW.
    let q = userland::mmap(0, 2 * page, rw, anon, 0, 0);
    if q <= 0 {
        println!("  FAIL: mmap(2 pages) = {}", q);
        return false;
    }
    let q = q as u64;
    ok &= expect("mprotect(first half, RO) = 0", userland::mprotect(q, page, PROT_READ) == 0);
    // SAFETY: намеренная запись в RO-страницу — ожидается #PF в потомке.
    let ro = child_code(|| unsafe { core::ptr::write_volatile(q as *mut u64, 1) });
    ok &= expect("RO half rejects writes", ro == fault);
    // SAFETY: вторая страница RW.
    let rw_half = child_code(|| unsafe { core::ptr::write_volatile((q + page) as *mut u64, 1) });
    ok &= expect("RW half accepts writes", rw_half == 0);
    // PROT_NONE и обратно: содержимое и фрейм сохраняются.
    // SAFETY: вторая страница RW.
    unsafe { core::ptr::write_volatile((q + page) as *mut u64, 77) };
    ok &= expect("mprotect(PROT_NONE) = 0", userland::mprotect(q + page, page, PROT_NONE) == 0);
    // SAFETY: намеренное чтение PROT_NONE-страницы — ожидается #PF в потомке.
    let none = child_code(|| unsafe {
        core::ptr::read_volatile((q + page) as *const u64);
    });
    ok &= expect("PROT_NONE page faults", none == fault);
    ok &= expect("mprotect(PROT_NONE -> RW) = 0", userland::mprotect(q + page, page, rw) == 0);
    // SAFETY: права возвращены (RW).
    let kept = unsafe { core::ptr::read_volatile((q + page) as *const u64) } == 77;
    ok &= expect("content kept across PROT_NONE", kept);
    userland::munmap(q, 2 * page);
    ok
}
