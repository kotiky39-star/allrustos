//! mmaptest — демонстрация WP2.2: mmap, munmap, mprotect. WP10.2: первый
//! запуск exec-ит себя с базой mmap без подсказки и адресом стека, второй
//! проверяет, что обе базы другие и в своих окнах ASLR.
#![no_std]
#![no_main]

extern crate alloc;

use userland::{entry, expect, println};
use abi::sys::mman::*;

entry!(main);

fn main(args: userland::Args) -> i32 {
    let mut ok = true;

    // ─── 0. WP10.2: ASLR подсказки mmap и вершины стека ─────────────────────
    // mmap без подсказки обязан попасть в окно mmap, стек — в своё окно;
    // второй запуск (exec себя) сравнивает базы с первым.
    let probe = userland::mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
    let stack_mark = 0u64;
    let stack_addr = &stack_mark as *const u64 as u64;
    if probe <= 0 {
        println!("  FAIL: ASLR mmap probe = {}", probe);
        return 1;
    }
    if args.get(1) != Some("aslr2") {
        let prev = alloc::format!("aslr2 {} {}", probe, stack_addr);
        let err = userland::exec("/bin/mmaptest.elf", &prev);
        println!("  FAIL: exec mmaptest aslr2 = {}", err);
        return 1;
    }
    let (mmap_lo, mmap_hi) = abi::aslr::MMAP_WINDOW;
    let prev_mmap = args.decimal_u64(2).unwrap_or(0);
    let prev_stack = args.decimal_u64(3).unwrap_or(0);
    let probe = probe as u64;
    if prev_mmap != 0 && prev_mmap != probe && probe % 4096 == 0
        && (mmap_lo..mmap_hi).contains(&probe) && (mmap_lo..mmap_hi).contains(&prev_mmap)
    {
        println!("  ASLR mmap base different in window: OK");
    } else {
        println!("  FAIL: ASLR mmap bases {:#x} -> {:#x}", prev_mmap, probe);
        ok = false;
    }
    let stack_lo = abi::aslr::STACK_TOP_MIN - 64 * 1024;
    if prev_stack != 0 && prev_stack != stack_addr
        && (stack_lo..abi::aslr::STACK_TOP_MAX).contains(&stack_addr)
        && (stack_lo..abi::aslr::STACK_TOP_MAX).contains(&prev_stack)
    {
        println!("  ASLR stack different in window: OK");
    } else {
        println!("  FAIL: ASLR stack {:#x} -> {:#x}", prev_stack, stack_addr);
        ok = false;
    }
    userland::munmap(probe, 4096);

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
    // WP11.4.2: создаём файл библиотечным fs::write.
    let data = b"Hello mmap file test data for shared mapping!";
    let _ = userland::fs::write("/mmaptest.txt", data);
    let file = match userland::io::File::open("/mmaptest.txt", userland::open_flags::O_RDONLY) {
        Ok(file) => file,
        Err(_) => {
            println!("  FAIL: open /mmaptest.txt");
            return 1;
        }
    };
    let fptr = userland::mmap(0, 4096, PROT_READ, MAP_SHARED, file.as_raw_fd(), 0);
    if fptr < 0 {
        println!("  FAIL: mmap(file) = {}", fptr);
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
    drop(file);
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

    if independent_maps() {
        println!("  independent shared file mappings: OK");
    } else {
        ok = false;
    }

    if row3() {
        println!("  15.5 row3 unlink/truncate/SIGBUS/threads: OK");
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

/// Оба процесса вызывают mmap ПОСЛЕ fork. Передаём через канал
/// только сигнал готовности. Данные должны попасть в другой процесс
/// через общий кадр, без промежуточных msync или munmap.
fn independent_maps() -> bool {
    use userland::{open, close, read, write, seek, mmap, munmap, msync, mprotect, unlink};
    use userland::open_flags::*;
    use userland::seek::{SEEK_SET, SEEK_END};
    use userland::errno::{EINVAL, EPERM};
    const FILE: &str = "/twomaps.bin";
    const PAGE: u64 = 4096;
    let rw = PROT_READ | PROT_WRITE;
    let fd = open(FILE, O_CREAT | O_TRUNC | O_RDWR);
    if fd < 0 {
        return expect("create twomaps", false);
    }
    let fd = fd as u64;
    let pattern = [0x55; 4096];
    if write(fd, &pattern) != 4096 || write(fd, b"abc") != 3 {
        return expect("seed twomaps", false);
    }
    let Ok((rx, tx)) = userland::pipe() else { return expect("pipe for mmap", false) };
    let pid = userland::fork();
    if pid == 0 {
        close(tx);
        close(fd);
        let mut ready = [0u8];
        if read(rx, &mut ready) != 1 {
            userland::exit(2);
        }
        let other = open("/TWOMAPS.BIN", O_RDWR);
        if other < 0 {
            userland::exit(3);
        }
        let q = mmap(0, PAGE, rw, MAP_SHARED, other as u64, PAGE);
        close(other as u64);
        if q <= 0 {
            userland::exit(4);
        }
        // SAFETY: второй процесс независимо отобразил страницу RW.
        unsafe {
            if (q as *const u8).read_volatile() != b'X' {
                userland::exit(5);
            }
            (q as *mut u8).add(1).write_volatile(b'Y');
        }
        userland::exit(0);
    }
    close(rx);
    if pid < 0 {
        return expect("fork before mmap", false);
    }
    let base = mmap(0, 2 * PAGE, rw, MAP_SHARED, fd, 0);
    if base <= 0 {
        close(tx);
        userland::wait(pid).ok();
        return expect("parent two-page shared mmap", false);
    }
    let base = base as u64;
    let second = base + PAGE;
    let mut ok = expect("unaligned file offset rejected", mmap(0, PAGE, rw, MAP_SHARED, fd, 1) == -EINVAL);
    // 15.5 строка 3: целая страница за EOF отображается, доступ — SIGBUS (row3).
    let past = mmap(0, PAGE, rw, MAP_SHARED, fd, PAGE * 2);
    ok &= expect("whole page past EOF maps", past > 0 && munmap(past as u64, PAGE) == 0);
    ok &= expect("map does not move fd", seek(fd, 0, userland::seek::SEEK_CUR) == 4099);
    // SAFETY: обе страницы RW, хвост последней страницы доступен до её границы.
    unsafe {
        (second as *mut u8).write_volatile(b'X');
        (second as *mut u8).add(511).write_volatile(b'!');
    }
    ok &= expect("signal child", write(tx, b"1") == 1);
    close(tx);
    ok &= expect("other process reads first write", userland::wait(pid) == Ok((pid, 0)));
    // SAFETY: родитель сохраняет свою PTE после завершения потомка.
    ok &= expect("child write immediately visible", unsafe { (second as *const u8).add(1).read_volatile() } == b'Y');
    let ro = open(FILE, O_RDONLY);
    if ro < 0 {
        return expect("reopen twomaps", false);
    }
    let ro = ro as u64;
    ok &= expect("read-only fd cannot map RW", mmap(0, PAGE, rw, MAP_SHARED, ro, PAGE) == -EPERM);
    let alias = mmap(0, PAGE, PROT_READ, MAP_SHARED, ro, PAGE);
    let private = mmap(0, PAGE, rw, MAP_PRIVATE, ro, PAGE);
    close(ro);
    if alias <= 0 || private <= 0 {
        return expect("independent alias and private snapshot", false);
    }
    ok &= expect("alias cannot gain write", mprotect(alias as u64, PAGE, rw) == -EPERM);
    // 15.5 строка 3: unlink/truncate отображённого файла больше не EBUSY —
    // отдельный сценарий row3() ниже, здесь файл доживает до конца проверки.
    // SAFETY: независимая копия доступна на запись, alias и second на чтение.
    unsafe {
        (private as *mut u8).write_volatile(b'P');
        (second as *mut u8).write_volatile(b'Z');
        ok &= expect("private isolated", (private as *const u8).read_volatile() == b'P');
        ok &= expect("alias sees write", (alias as *const u8).read_volatile() == b'Z');
    }
    let mut data = [0u8; 4];
    ok &= expect("read sees unsynced map", seek(fd, 4096, SEEK_SET) == 4096
        && read(fd, &mut data) == 3 && &data[..3] == b"ZYc");
    ok &= expect("write through descriptor", seek(fd, 4098, SEEK_SET) == 4098 && write(fd, b"W") == 1);
    // SAFETY: третий байт лежит внутри страницы alias с правом чтения.
    ok &= expect("alias sees descriptor write", unsafe { (alias as *const u8).add(2).read_volatile() } == b'W');
    ok &= expect("split shared vma", mprotect(base, PAGE, PROT_READ) == 0 && munmap(base, PAGE) == 0);
    ok &= expect("sync shared tail", msync(second, PAGE) == 0);
    ok &= expect("drop aliases", munmap(alias as u64, PAGE) == 0 && munmap(private as u64, PAGE) == 0);
    ok &= expect("unmap last mapping", munmap(second, PAGE) == 0);
    // Открываем заново без живых отображений, исключая ответ из общего кадра.
    close(fd);
    let fresh = open(FILE, O_RDONLY);
    let fd = fresh as u64;
    ok &= expect("sync preserves EOF", fresh >= 0 && seek(fd, 0, SEEK_END) == 4099);
    ok &= expect("first page preserved", seek(fd, 0, SEEK_SET) == 0 && read(fd, &mut data) == 4 && data == [0x55; 4]);
    ok &= expect("tail persisted at original offset", seek(fd, 4096, SEEK_SET) == 4096
        && read(fd, &mut data) == 3 && &data[..3] == b"ZYW");
    close(fd);
    ok &= expect("last mapping released", unlink(FILE) == 0);
    ok
}

/// WP5.4: MAP_SHARED файла — запись через отображение попадает в файл по msync.
fn shared_file_writeback() -> bool {
    let page = 4096u64;
    let data = b"shared mapping original content";
    if userland::fs::write("/sharedtest.txt", data).is_err() {
        return expect("open(/sharedtest.txt, create)", false);
    }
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
    let mut buf = [0u8; 64];
    let in_file = matches!(userland::fs::read_bounded("/sharedtest.txt", &mut buf), Ok(n) if n > 0 && buf[0] == b'S');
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

// ─── 15.5 строка 3: unlink/truncate открытых отображений, SIGBUS за EOF,
// псевдофайлы, общая карта потоков ─────────────────────────────────────────

extern "C" fn on_sigbus(_sig: u64) {
    userland::exit(42);
}

/// Потомок читает байт по адресу; 42 — SIGBUS, 139 — SIGSEGV, 0 — прочитал.
fn child_read_code(addr: u64) -> i32 {
    child_code(|| {
        userland::sigaction(abi::sys::signals::SIGBUS, on_sigbus as *const () as u64, 0, 0);
        // SAFETY: намеренное чтение; ожидается SIGBUS или успешное чтение.
        unsafe { core::ptr::read_volatile(addr as *const u8) };
    })
}

fn row3() -> bool {
    use userland::{open, close, read, write, seek, mmap, munmap, msync, unlink};
    use userland::open_flags::*;
    use userland::seek::SEEK_SET;
    use userland::errno::{ENODEV, ENOENT};
    const PAGE: u64 = 4096;
    let rw = PROT_READ | PROT_WRITE;
    let mut ok = true;

    // Псевдофайлы не отображаются: ENODEV и shared, и private, без фиктивных данных.
    for path in ["/dev/zero", "/dev/null", "/proc/meminfo"] {
        let fd = open(path, O_RDONLY);
        if fd < 0 {
            ok &= expect("open pseudo", false);
            continue;
        }
        let fd = fd as u64;
        ok &= expect("pseudo shared mmap ENODEV", mmap(0, PAGE, PROT_READ, MAP_SHARED, fd, 0) == -ENODEV);
        ok &= expect("pseudo private mmap ENODEV", mmap(0, PAGE, PROT_READ, MAP_PRIVATE, fd, 0) == -ENODEV);
        close(fd);
    }
    if ok {
        println!("  pseudo mmap ENODEV: OK");
    }

    // unlink открытого отображённого файла: объект живёт, имя свободно.
    let fd = open("/orphan.bin", O_CREAT | O_TRUNC | O_RDWR);
    if fd < 0 {
        return expect("create orphan", false);
    }
    let fd = fd as u64;
    let mut seed = [b'A'; 8192];
    seed[4096] = b'B';
    ok &= expect("seed orphan", write(fd, &seed) == 8192);
    let base = mmap(0, 2 * PAGE, rw, MAP_SHARED, fd, 0);
    if base <= 0 {
        return expect("mmap orphan", false);
    }
    let base = base as u64;
    ok &= expect("unlink mapped file", unlink("/orphan.bin") == 0);
    ok &= expect("unlinked name gone", open("/orphan.bin", O_RDONLY) == -ENOENT);
    // SAFETY: отображение живо после unlink, обе страницы RW.
    unsafe {
        ok &= expect("orphan map readable", (base as *const u8).read_volatile() == b'A'
            && ((base + PAGE) as *const u8).read_volatile() == b'B');
        (base as *mut u8).write_volatile(b'Y');
    }
    let mut buf = [0u8; 4];
    ok &= expect("orphan fd sees map write", seek(fd, 0, SEEK_SET) == 0
        && read(fd, &mut buf) == 4 && buf[0] == b'Y');
    ok &= expect("orphan fd write", seek(fd, 4096, SEEK_SET) == 4096 && write(fd, b"Z") == 1);
    // SAFETY: вторая страница отображения RW.
    ok &= expect("orphan map sees fd write", unsafe { ((base + PAGE) as *const u8).read_volatile() } == b'Z');
    // Новое имя — новый объект: старый msync его не портит.
    let nfd = open("/orphan.bin", O_CREAT | O_RDWR);
    if nfd < 0 {
        return expect("recreate orphan name", false);
    }
    let nfd = nfd as u64;
    ok &= expect("write new file", write(nfd, b"new!") == 4);
    ok &= expect("orphan msync", msync(base, 2 * PAGE) == 0);
    let mut nbuf = [0u8; 4];
    ok &= expect("new file intact after orphan msync", seek(nfd, 0, SEEK_SET) == 0
        && read(nfd, &mut nbuf) == 4 && &nbuf == b"new!");
    ok &= expect("munmap orphan", munmap(base, 2 * PAGE) == 0);
    close(fd);
    close(nfd);
    ok &= expect("unlink recreated", unlink("/orphan.bin") == 0);
    if ok {
        println!("  unlink mapped keeps object: OK");
    }

    // mmap за EOF разрешён, доступ за EOF — SIGBUS (shared и private).
    let fd = open("/trunc.bin", O_CREAT | O_TRUNC | O_RDWR);
    if fd < 0 {
        return expect("create trunc", false);
    }
    let fd = fd as u64;
    ok &= expect("seed trunc", write(fd, &[b'C'; 8192]) == 8192);
    let base = mmap(0, 3 * PAGE, rw, MAP_SHARED, fd, 0);
    if base <= 0 {
        return expect("mmap past EOF allowed", false);
    }
    let base = base as u64;
    ok &= expect("shared past EOF SIGBUS", child_read_code(base + 2 * PAGE) == 42);
    let priv_map = mmap(0, 3 * PAGE, rw, MAP_PRIVATE, fd, 0);
    if priv_map <= 0 {
        return expect("private mmap past EOF allowed", false);
    }
    ok &= expect("private past EOF SIGBUS", child_read_code(priv_map as u64 + 2 * PAGE) == 42);
    ok &= expect("munmap private past EOF", munmap(priv_map as u64, 3 * PAGE) == 0);

    // truncate открытого отображённого файла: доступ за новым EOF — SIGBUS,
    // рост файла поднимает страницы обратно с новыми данными.
    let tfd = open("/trunc.bin", O_TRUNC | O_RDWR);
    ok &= expect("truncate mapped file", tfd >= 0);
    if tfd >= 0 {
        close(tfd as u64);
    }
    ok &= expect("after truncate SIGBUS", child_read_code(base) == 42);
    ok &= expect("regrow trunc", seek(fd, 0, SEEK_SET) == 0 && write(fd, &[b'D'; 8192]) == 8192);
    // SAFETY: файл снова 8192 байт, страницы поднимаются по #PF.
    unsafe {
        ok &= expect("regrown map readable", (base as *const u8).read_volatile() == b'D'
            && ((base + PAGE) as *const u8).read_volatile() == b'D');
        (base as *mut u8).write_volatile(b'E');
    }
    ok &= expect("msync regrown", msync(base, 2 * PAGE) == 0);
    ok &= expect("regrown write persisted", seek(fd, 0, SEEK_SET) == 0
        && read(fd, &mut buf) == 4 && buf[0] == b'E');
    ok &= expect("still past EOF SIGBUS", child_read_code(base + 2 * PAGE) == 42);
    ok &= expect("munmap trunc", munmap(base, 3 * PAGE) == 0);
    close(fd);
    ok &= expect("unlink trunc", unlink("/trunc.bin") == 0);
    if ok {
        println!("  truncate mapped + SIGBUS + regrow: OK");
    }

    ok &= row3_threads();
    ok
}

// Потоки: свой стек на поток (clone стек не выделяет), запуск сериализован
// флагом started, дальше потоки работают параллельно.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
static THR_TOP: AtomicU64 = AtomicU64::new(0);
static THR_ENTRY: AtomicU64 = AtomicU64::new(0);
static THR_SLOT: AtomicU32 = AtomicU32::new(0);
static THR_STARTED: AtomicU32 = AtomicU32::new(0);
static THR_DONE: AtomicU32 = AtomicU32::new(0);
static THR_FAIL: AtomicU32 = AtomicU32::new(0);
static THR_FILE_ADDR: AtomicU64 = AtomicU64::new(0);
static THR_PHASE: AtomicU32 = AtomicU32::new(0);
static THR_SHARED_BASE: AtomicU64 = AtomicU64::new(0);

fn spawn_thread(entry: extern "C" fn(), slot: u32, stack_top: u64) -> bool {
    THR_TOP.store(stack_top, Ordering::SeqCst);
    THR_ENTRY.store(entry as *const () as u64, Ordering::SeqCst);
    THR_SLOT.store(slot, Ordering::SeqCst);
    let before = THR_STARTED.load(Ordering::SeqCst);
    match userland::clone() {
        0 => {
            let top = THR_TOP.load(Ordering::SeqCst);
            let entry = THR_ENTRY.load(Ordering::SeqCst);
            // SAFETY: стек потока выделен родителем mmap-ом и жив весь тест;
            // entry завершается thread_exit и не возвращается.
            unsafe {
                core::arch::asm!(
                    "mov rsp, {top}",
                    "call {entry}",
                    "ud2",
                    top = in(reg) top,
                    entry = in(reg) entry,
                    options(noreturn)
                );
            }
        }
        pid if pid > 0 => {
            for _ in 0..5000 {
                if THR_STARTED.load(Ordering::SeqCst) > before {
                    return true;
                }
                userland::sleep_ms(1);
            }
            false
        }
        _ => false,
    }
}

extern "C" fn load_thread() {
    let slot = THR_SLOT.load(Ordering::SeqCst);
    THR_STARTED.fetch_add(1, Ordering::SeqCst);
    let rw = PROT_READ | PROT_WRITE;
    for i in 0..40u64 {
        let p = userland::mmap(0, 8192, rw, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
        if p <= 0 {
            THR_FAIL.fetch_add(1, Ordering::SeqCst);
            break;
        }
        // SAFETY: две страницы только что отображены RW этим потоком.
        unsafe { (p as *mut u8).write_volatile((slot as u8) ^ (i as u8)) };
        if userland::mprotect(p as u64, 4096, PROT_READ) != 0
            || userland::munmap(p as u64, 8192) != 0
        {
            THR_FAIL.fetch_add(1, Ordering::SeqCst);
            break;
        }
    }
    // Запись в общее файловое отображение родителя — свой байт на поток.
    let base = THR_SHARED_BASE.load(Ordering::SeqCst);
    if base != 0 {
        // SAFETY: родитель держит отображение RW весь тест потоков.
        unsafe { ((base + u64::from(slot)) as *mut u8).write_volatile(b'0' + slot as u8) };
    }
    THR_DONE.fetch_add(1, Ordering::SeqCst);
    userland::futex_wake(&THR_DONE as *const AtomicU32 as u64, 1);
    userland::thread_exit();
}

extern "C" fn file_thread() {
    THR_STARTED.fetch_add(1, Ordering::SeqCst);
    let fd = userland::open("/thr.bin", userland::open_flags::O_RDWR);
    if fd < 0 {
        THR_FAIL.fetch_add(1, Ordering::SeqCst);
        THR_PHASE.store(2, Ordering::SeqCst);
        userland::thread_exit();
    }
    let p = userland::mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd as u64, 0);
    userland::close(fd as u64);
    if p <= 0 {
        THR_FAIL.fetch_add(1, Ordering::SeqCst);
        THR_PHASE.store(2, Ordering::SeqCst);
        userland::thread_exit();
    }
    // SAFETY: страница файла отображена RW этим потоком.
    unsafe { (p as *mut u8).write_volatile(b'T') };
    THR_FILE_ADDR.store(p as u64, Ordering::SeqCst);
    THR_PHASE.store(1, Ordering::SeqCst);
    while THR_PHASE.load(Ordering::SeqCst) == 1 {
        userland::sleep_ms(1);
    }
    if userland::munmap(p as u64, 4096) != 0 {
        THR_FAIL.fetch_add(1, Ordering::SeqCst);
    }
    THR_PHASE.store(3, Ordering::SeqCst);
    userland::thread_exit();
}

fn row3_threads() -> bool {
    use userland::open_flags::*;
    let rw = PROT_READ | PROT_WRITE;
    let mut ok = true;
    let fd = userland::open("/thr.bin", O_CREAT | O_TRUNC | O_RDWR);
    if fd < 0 {
        return expect("create thr", false);
    }
    let fd = fd as u64;
    ok &= expect("seed thr", userland::write(fd, &[b'.'; 4096]) == 4096);
    let base = userland::mmap(0, 4096, rw, MAP_SHARED, fd, 0);
    if base <= 0 {
        return expect("mmap thr", false);
    }
    let base = base as u64;
    THR_SHARED_BASE.store(base, Ordering::SeqCst);

    // Стеки потоков — анонимные отображения родителя.
    let mut tops = [0u64; 4];
    for top in &mut tops {
        let stack = userland::mmap(0, 65536, rw, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
        if stack <= 0 {
            return expect("thread stack mmap", false);
        }
        *top = (stack as u64 + 65536) & !15;
    }
    // Поток сам отображает файл; родитель видит запись по тому же адресу.
    ok &= expect("spawn file thread", spawn_thread(file_thread, 0, tops[0]));
    for _ in 0..5000 {
        if THR_PHASE.load(Ordering::SeqCst) >= 1 {
            break;
        }
        userland::sleep_ms(1);
    }
    let thr_addr = THR_FILE_ADDR.load(Ordering::SeqCst);
    // SAFETY: поток держит отображение до фазы 2, адрес общий для процесса.
    let thr_byte = if thr_addr != 0 { unsafe { (thr_addr as *const u8).read_volatile() } } else { 0 };
    ok &= expect("parent sees thread mmap write", thr_byte == b'T');
    THR_PHASE.store(2, Ordering::SeqCst);
    for _ in 0..5000 {
        if THR_PHASE.load(Ordering::SeqCst) == 3 {
            break;
        }
        userland::sleep_ms(1);
    }
    ok &= expect("thread munmap done", THR_PHASE.load(Ordering::SeqCst) == 3);

    // Параллельная нагрузка: 4 потока mmap/mprotect/munmap + родитель.
    THR_DONE.store(0, Ordering::SeqCst);
    for slot in 0..4u32 {
        ok &= expect("spawn load thread", spawn_thread(load_thread, slot, tops[slot as usize]));
    }
    for i in 0..40u64 {
        let p = userland::mmap(0, 8192, rw, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
        if p <= 0 || userland::munmap(p as u64, 8192) != 0 {
            ok &= expect("parent parallel mmap", false);
            break;
        }
        let _ = i;
    }
    for _ in 0..10000 {
        if THR_DONE.load(Ordering::SeqCst) >= 4 {
            break;
        }
        userland::sleep_ms(1);
    }
    ok &= expect("all load threads done", THR_DONE.load(Ordering::SeqCst) == 4);
    ok &= expect("no thread failures", THR_FAIL.load(Ordering::SeqCst) == 0);
    // SAFETY: общее отображение родителя RW, потоки писали байты 0..4.
    let bytes_ok = unsafe {
        (0..4u64).all(|i| ((base + i) as *const u8).read_volatile() == b'0' + i as u8)
    };
    ok &= expect("thread writes in shared map", bytes_ok);
    ok &= expect("parent munmap after threads", userland::munmap(base, 4096) == 0);
    userland::close(fd);
    ok &= expect("unlink thr", userland::unlink("/thr.bin") == 0);
    if ok {
        println!("  threads shared map + parallel mmap: OK");
    }
    ok
}
