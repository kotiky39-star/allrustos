//! dynload — демонстрация WP2.3: загрузка `/lib/libdemo.so`, dlsym и вызовы.
//!
//! Проверяет каждый тип релокации (см. `userland/so/libdemo.rs`), RELRO,
//! наследование библиотек при fork и ошибки загрузчика.
#![no_std]
#![no_main]

use abi::sys::{EXIT_FAULT, errno};
use userland::{entry, println};

entry!(main);

type BinFn = extern "C" fn(i64, i64) -> i64;
type IncFn = extern "C" fn() -> u64;
type ApplyFn = extern "C" fn(u64, i64, i64) -> i64;

const LIB: &str = "/lib/libdemo.so";

/// Адрес символа или None (с сообщением).
fn sym(base: u64, name: &str) -> Option<u64> {
    let addr = userland::dlsym(base, name);
    if addr <= 0 {
        println!("  FAIL: dlsym({}) = {}", name, addr);
        return None;
    }
    Some(addr as u64)
}

/// Проверка: печатает результат и возвращает признак успеха.
fn check(what: &str, got: i64, want: i64) -> bool {
    if got == want {
        println!("  {} = {}: OK", what, got);
        true
    } else {
        println!("  FAIL: {} = {} (want {})", what, got, want);
        false
    }
}

fn main(_args: userland::Args) -> i32 {
    let base = userland::load_so(LIB);
    if base <= 0 {
        println!("  FAIL: load_so({}) = {} ({})", LIB, base, userland::error_text(base));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let base = base as u64;
    println!("  load_so({}) = {:#x}", LIB, base);
    let mut ok = true;

    let (Some(add), Some(inc), Some(twice), Some(apply), Some(counter), Some(add_ptr)) = (
        sym(base, "cos_add"),
        sym(base, "cos_inc"),
        sym(base, "cos_twice_add"),
        sym(base, "cos_apply"),
        sym(base, "COS_COUNTER"),
        sym(base, "COS_ADD_PTR"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами (extern "C").
    let (add_fn, inc_fn, twice_fn, apply_fn) = unsafe {
        (
            core::mem::transmute::<usize, BinFn>(add as usize),
            core::mem::transmute::<usize, IncFn>(inc as usize),
            core::mem::transmute::<usize, BinFn>(twice as usize),
            core::mem::transmute::<usize, ApplyFn>(apply as usize),
        )
    };

    // Прямой вызов экспорта.
    ok &= check("cos_add(2, 3)", add_fn(2, 3), 5);
    // R_X86_64_GLOB_DAT: счётчик в .bss библиотеки виден через GOT и через dlsym.
    ok &= check("cos_inc() #1", inc_fn() as i64, 1);
    ok &= check("cos_inc() #2", inc_fn() as i64, 2);
    // SAFETY: COS_COUNTER — u64 (AtomicU64) в данных библиотеки.
    let seen = unsafe { core::ptr::read_volatile(counter as *const u64) };
    ok &= check("*COS_COUNTER (GLOB_DAT)", seen as i64, 2);
    // R_X86_64_JUMP_SLOT: вызов cos_add через PLT.
    ok &= check("cos_twice_add(2, 3) (JUMP_SLOT)", twice_fn(2, 3), 10);
    // R_X86_64_RELATIVE: таблица указателей на локальные функции.
    ok &= check("cos_apply(sub, 7, 3) (RELATIVE)", apply_fn(0, 7, 3), 4);
    ok &= check("cos_apply(mul, 7, 3) (RELATIVE)", apply_fn(1, 7, 3), 21);
    // R_X86_64_64: указатель на экспорт в данных равен адресу из dlsym.
    // SAFETY: COS_ADD_PTR — 8-байтовый указатель в данных библиотеки.
    let stored = unsafe { core::ptr::read_volatile(add_ptr as *const u64) };
    ok &= check("*COS_ADD_PTR == dlsym(cos_add) (R_X86_64_64)", (stored == add) as i64, 1);

    // dlsym с base = 0 ищет во всех библиотеках; повторная загрузка — та же база.
    ok &= check("dlsym(0, cos_add) == dlsym(base, cos_add)", (userland::dlsym(0, "cos_add") == add as i64) as i64, 1);
    ok &= check("load_so again == base", (userland::load_so(LIB) == base as i64) as i64, 1);

    // Ошибки: нет символа, не ELF, нет файла.
    ok &= check("dlsym(missing)", userland::dlsym(base, "no_such_symbol"), -errno::ESRCH);
    ok &= check("load_so(text file)", userland::load_so("/hello.txt"), -errno::ENOEXEC);
    ok &= check("load_so(missing)", userland::load_so("/lib/nope.so"), -errno::ENOENT);

    // fork: потомок наследует библиотеку (те же адреса, своя копия памяти).
    let pid = userland::fork();
    if pid == 0 {
        let a = userland::dlsym(base, "cos_add");
        if a <= 0 {
            userland::exit(1);
        }
        // SAFETY: адрес функции cos_add из dlsym.
        let f = unsafe { core::mem::transmute::<usize, BinFn>(a as usize) };
        userland::exit(f(20, 22) as i32);
    }
    match userland::wait(pid) {
        Ok((_, code)) => ok &= check("fork child: dlsym + cos_add(20, 22)", code as i64, 42),
        Err(e) => {
            println!("  FAIL: fork/wait = {}", e);
            ok = false;
        }
    }

    // RELRO: запись в COS_ADD_PTR после релокаций — page fault (в потомке).
    let pid = userland::fork();
    if pid == 0 {
        // SAFETY: намеренная запись в страницу только для чтения: ожидается #PF.
        unsafe { core::ptr::write_volatile(add_ptr as *mut u64, 0) };
        userland::exit(0);
    }
    match userland::wait(pid) {
        Ok((_, code)) => ok &= check("RELRO write -> killed by #PF", code as i64, EXIT_FAULT as i64),
        Err(e) => {
            println!("  FAIL: fork/wait = {}", e);
            ok = false;
        }
    }

    if ok {
        println!("DYNLOAD: ALL OK");
        0
    } else {
        println!("DYNLOAD: FAIL");
        1
    }
}
