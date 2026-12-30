//! copytest — 15.5 строка 18 (WP10.1): безопасные обращения ядра к
//! памяти пользователя при потоках и нескольких CPU.
//!
//! До среза `copy_from_user`/`copy_to_user` проверяли диапазон заранее и
//! копировали без перехвата #PF: буфер в ленивой (demand) или COW-странице
//! получал `-EFAULT`, а соседний поток, снимавший страницу между проверкой
//! и копией, ронял ядро. Здесь: fault-in ленивого и COW-буфера,
//! отрицательные указатели (`-EFAULT`, процесс жив) и гонка
//! munmap/mmap соседа против записи из той же страницы (только полный
//! успех или `-EFAULT`, никогда падение ядра).

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::sys::mman::*;
use userland::{entry, eprintln, println, Args};

entry!(main);

const PAGE: u64 = 4096;
const RW: u64 = PROT_READ | PROT_WRITE;
const ANON: u64 = MAP_ANONYMOUS | MAP_PRIVATE;
const EFAULT: i64 = -14;


/// Срез по адресу из mmap (или заведомо плохому адресу для отрицательных
/// тестов: сам срез не разыменовывается в ring 3, указатель уходит ядру,
/// которое обязано ответить -EFAULT).
fn slice_at<'a>(addr: u64, len: usize) -> &'a [u8] {
    // SAFETY: вызывающие либо держат живую mmap-страницу, либо передают
    // срез только ядру как плохой указатель и не читают его сами.
    unsafe { core::slice::from_raw_parts(addr as *const u8, len) }
}

fn slice_at_mut<'a>(addr: u64, len: usize) -> &'a mut [u8] {
    // SAFETY: см. slice_at; для живых страниц вызывающий — единственный
    // владелец в этот момент (COW-ребёнок пишет в свою копию).
    unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) }
}

fn fill(addr: u64, byte: u8, len: usize) {
    // SAFETY: страница только что отображена MAP_POPULATE RW этим процессом.
    unsafe { core::ptr::write_bytes(addr as *mut u8, byte, len) }
}

fn fail(what: &str) -> i32 {
    eprintln!("COPYTEST FAIL: {}", what);
    2
}

/// Ленивый буфер: страница не тронута ring 3, ядро обязано поднять её
/// само в обе стороны (copy_from_user и copy_to_user).
fn lazy_faultin() -> bool {
    // Подшаги печатают код возврата: аудит 2026-12-29 видел отказ этой
    // стадии на SMP=4 без указания, какой именно вызов упал.
    let addr = userland::mmap(0, PAGE, RW, ANON, 0, 0);
    if addr <= 0 {
        eprintln!("COPYTEST lazy mmap1 = {}", addr);
        return false;
    }
    let Ok((r, w)) = userland::pipe() else { return false };
    // copy_from_user из нетронутой страницы: нули demand-страницы.
    let slice = slice_at(addr as u64, 16);
    let n = userland::write(w, slice);
    if n != 16 {
        eprintln!("COPYTEST lazy write-from-demand = {}", n);
        return false;
    }
    let mut buf = [0xAAu8; 16];
    let n = userland::read(r, &mut buf);
    if n != 16 || buf != [0u8; 16] {
        eprintln!("COPYTEST lazy read-back = {} buf0={}", n, buf[0]);
        return false;
    }
    // copy_to_user в другую нетронутую страницу.
    let addr2 = userland::mmap(0, PAGE, RW, ANON, 0, 0);
    if addr2 <= 0 {
        eprintln!("COPYTEST lazy mmap2 = {}", addr2);
        return false;
    }
    let n = userland::write(w, b"lazy-copy-to-user!");
    if n != 18 {
        eprintln!("COPYTEST lazy write-plain = {}", n);
        return false;
    }
    let dst = slice_at_mut(addr2 as u64, 18);
    let n = userland::read(r, dst);
    if n != 18 {
        eprintln!("COPYTEST lazy read-to-demand = {}", n);
        return false;
    }
    let got = slice_at(addr2 as u64, 18);
    if got != b"lazy-copy-to-user!" {
        eprintln!("COPYTEST lazy content mismatch");
        return false;
    }
    true
}

/// COW-буфер: потомок читает из канала в унаследованную страницу;
/// ядро обязано разорвать COW, родитель видит прежнее содержимое.
fn cow_copy_to() -> bool {
    let addr = userland::mmap(0, PAGE, RW, ANON | MAP_POPULATE, 0, 0);
    if addr <= 0 {
        return false;
    }
    fill(addr as u64, b'P', 32);
    let Ok((r, w)) = userland::pipe() else { return false };
    let pid = userland::fork();
    if pid == 0 {
        let dst = slice_at_mut(addr as u64, 8);
        let n = userland::read(r, dst);
        let ok = n == 8
            && slice_at(addr as u64, 8) == b"cow-kid!";
        userland::exit(if ok { 0 } else { 3 });
    }
    if pid < 0 {
        eprintln!("COPYTEST cow fork = {}", pid);
        return false;
    }
    let n = userland::write(w, b"cow-kid!");
    if n != 8 {
        eprintln!("COPYTEST cow parent write = {}", n);
        return false;
    }
    let code = match userland::wait(pid) {
        Ok((_, code)) => code,
        Err(e) => {
            eprintln!("COPYTEST cow wait err = {}", e);
            -1
        }
    };
    let parent = slice_at(addr as u64, 8);
    if code != 0 || parent != b"PPPPPPPP" {
        // code=3: потомок получил не 8 байт или не то содержимое;
        // parent != PPPP при code=0: COW не разорвался, запись ушла
        // в общий фрейм.
        eprintln!(
            "COPYTEST cow child code={} parent0={}",
            code, parent[0]
        );
        return false;
    }
    true
}

/// Отрицательные указатели: ядро, неотображённая страница, PROT_NONE и
/// RO-буфер на запись — везде `-EFAULT`, процесс продолжает работу.
fn bad_pointers() -> bool {
    let mut buf = [0u8; 8];
    // Адрес ядра как буфер чтения и записи.
    let kern = slice_at(0xFFFF_FFFF_8000_0000u64, 8);
    if userland::write(1, kern) != EFAULT {
        return false;
    }
    let kern_mut =
        slice_at_mut(0xFFFF_FFFF_8000_0000u64, 8);
    let Ok((r, w)) = userland::pipe() else { return false };
    if userland::write(w, b"12345678") != 8 || userland::read(r, kern_mut) != EFAULT {
        return false;
    }
    // Отказ не съел данные канала — дренируем перед следующим сценарием.
    if userland::read(r, &mut buf) != 8 {
        return false;
    }
    // Неотображённая пользовательская страница.
    let unmapped = userland::mmap(0, PAGE, RW, ANON, 0, 0);
    if unmapped <= 0 || userland::munmap(unmapped as u64, PAGE) != 0 {
        return false;
    }
    let gone = slice_at(unmapped as u64, 8);
    if userland::write(1, gone) != EFAULT {
        return false;
    }
    // PROT_NONE и RO на запись.
    let none = userland::mmap(0, PAGE, PROT_NONE, ANON, 0, 0);
    let ro = userland::mmap(0, PAGE, PROT_READ, ANON | MAP_POPULATE, 0, 0);
    if none <= 0 || ro <= 0 {
        return false;
    }
    let none_slice = slice_at(none as u64, 8);
    if userland::write(1, none_slice) != EFAULT {
        return false;
    }
    if userland::write(w, b"12345678") != 8 {
        return false;
    }
    let ro_dst = slice_at_mut(ro as u64, 8);
    if userland::read(r, ro_dst) != EFAULT || userland::read(r, &mut buf) != 8 {
        return false;
    }
    // Процесс жив и обычный буфер по-прежнему работает.
    userland::write(w, b"alive!!!") == 8 && userland::read(r, &mut buf) == 8 && &buf == b"alive!!!"
}

static RACE_STOP: AtomicU32 = AtomicU32::new(0);
static RACE_ADDR: AtomicU64 = AtomicU64::new(0);

/// Гонка: соседний поток снимает и возвращает страницу, главный пишет
/// из неё в /dev/null. Допустимы только полная запись и `-EFAULT`.
fn thread_race() -> Option<(u32, u32)> {
    let addr = userland::mmap(0, PAGE, RW, ANON | MAP_POPULATE, 0, 0);
    if addr <= 0 {
        return None;
    }
    fill(addr as u64, b'R', PAGE as usize);
    let null = userland::open("/dev/null", abi::sys::open_flags::O_WRONLY);
    if null < 0 {
        return None;
    }
    RACE_ADDR.store(addr as u64, Ordering::Relaxed);
    RACE_STOP.store(0, Ordering::Relaxed);
    let tid = userland::clone();
    if tid == 0 {
        let a = RACE_ADDR.load(Ordering::Relaxed);
        while RACE_STOP.load(Ordering::Relaxed) == 0 {
            userland::munmap(a, PAGE);
            userland::mmap(a, PAGE, RW, ANON | MAP_FIXED, 0, 0);
        }
        userland::thread_exit();
    }
    if tid < 0 {
        return None;
    }
    let slice = slice_at(addr as u64, PAGE as usize);
    let (mut ok, mut efault) = (0u32, 0u32);
    for _ in 0..300 {
        match userland::write(null as u64, slice) {
            n if n == PAGE as i64 => ok += 1,
            EFAULT => efault += 1,
            _ => {
                RACE_STOP.store(1, Ordering::Relaxed);
                return None;
            }
        }
    }
    RACE_STOP.store(1, Ordering::Relaxed);
    // Поток мог оставить страницу снятой; финальная проверка детерминирована.
    userland::sleep_ms(50);
    userland::munmap(addr as u64, PAGE);
    if userland::write(null as u64, slice) != EFAULT {
        return None;
    }
    Some((ok, efault))
}

/// 15.5 строка 18 (W^X): WRITE+EXEC и неизвестные биты prot — EINVAL в
/// mmap и mprotect; RW-страница не исполняется, RX не пишется, переход
/// RW->RX работает и код оттуда выполняется.
fn wx() -> bool {
    const EINVAL: i64 = -22;
    if userland::mmap(0, PAGE, RW | PROT_EXEC, ANON, 0, 0) != EINVAL
        || userland::mmap(0, PAGE, 0x8, ANON, 0, 0) != EINVAL
    {
        return false;
    }
    let addr = userland::mmap(0, PAGE, RW, ANON | MAP_POPULATE, 0, 0);
    if addr <= 0 {
        return false;
    }
    let addr = addr as u64;
    // ret
    fill(addr, 0xC3, 1);
    if userland::mprotect(addr, PAGE, RW | PROT_EXEC) != EINVAL
        || userland::mprotect(addr, PAGE, 0x8) != EINVAL
    {
        return false;
    }
    // Исполнение RW-страницы — фолт потомка, не успех.
    let pid = userland::fork();
    if pid == 0 {
        // SAFETY: намеренно исполняем NX-страницу; ядро обязано убить
        // потомка фолтом, сюда управление не вернётся при исправном NX.
        let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
        f();
        userland::exit(3);
    }
    if pid < 0 || !matches!(userland::wait(pid), Ok((_, c)) if c == abi::sys::EXIT_FAULT) {
        return false;
    }
    // RW -> RX: код выполняется, запись теперь запрещена.
    if userland::mprotect(addr, PAGE, PROT_READ | PROT_EXEC) != 0 {
        return false;
    }
    // SAFETY: страница RX с одним ret, отображена этим процессом.
    let f: extern "C" fn() = unsafe { core::mem::transmute(addr as usize) };
    f();
    let pid = userland::fork();
    if pid == 0 {
        fill(addr, 0x90, 1);
        userland::exit(3);
    }
    pid > 0 && matches!(userland::wait(pid), Ok((_, c)) if c == abi::sys::EXIT_FAULT)
}

/// 15.5 строка 18 (guard): страница под резервом главного стека не
/// отдаётся MAP_FIXED/munmap/mprotect (EPERM). Точный адрес вершины
/// стека гость не знает (ASLR), поэтому потомок перебирает кандидатов
/// в окне 64 КиБ под резервом: ровно один обязан дать EPERM, остальные
/// — обычное отображение глубокой части резерва (снимается сразу).
fn guard_page() -> bool {
    let pid = userland::fork();
    if pid == 0 {
        let local = 0u64;
        let rspish = &local as *const u64 as u64;
        let base = (rspish & !(PAGE - 1)) - 8 * 1024 * 1024 - PAGE;
        let mut eperm = 0;
        for i in 0..17u64 {
            let cand = base + i * PAGE;
            let r = userland::mmap(cand, PAGE, RW, ANON | MAP_FIXED, 0, 0);
            if r == -1 {
                eperm += 1;
                if userland::munmap(cand, PAGE) != -1
                    || userland::mprotect(cand, PAGE, RW) != -1
                {
                    userland::exit(4);
                }
            } else if r == cand as i64 {
                userland::munmap(cand, PAGE);
            } else {
                userland::exit(5);
            }
        }
        userland::exit(if eperm == 1 { 0 } else { 6 });
    }
    pid > 0 && matches!(userland::wait(pid), Ok((_, 0)))
}

fn main(_args: Args) -> i32 {
    if !lazy_faultin() {
        return fail("lazy demand buffer copy_from/to_user");
    }
    println!("COPYTEST lazy fault-in: OK");
    if !cow_copy_to() {
        return fail("COW buffer copy_to_user");
    }
    println!("COPYTEST cow copy_to: OK");
    if !bad_pointers() {
        return fail("bad pointers must give EFAULT");
    }
    println!("COPYTEST bad pointers EFAULT: OK");
    match thread_race() {
        Some((ok, efault)) => {
            println!("COPYTEST thread munmap race: OK (ok={} efault={})", ok, efault);
        }
        None => return fail("thread munmap race"),
    }
    if !wx() {
        return fail("W^X mmap/mprotect/exec/write");
    }
    println!("COPYTEST wx: OK");
    if !guard_page() {
        return fail("stack guard page");
    }
    println!("COPYTEST guard page: OK");
    println!("COPYTEST: ALL OK");
    0
}
