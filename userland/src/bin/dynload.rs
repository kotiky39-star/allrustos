//! dynload — демонстрация WP2.3: загрузка `/lib/libdemo.so`, dlsym и вызовы.
//!
//! Проверяет каждый тип релокации (см. `userland/so/libdemo.rs`), RELRO,
//! наследование библиотек при fork и ошибки загрузчика. WP11.1.1: цепочка
//! DT_NEEDED libb→liba, конструкторы DT_INIT/INIT_ARRAY в порядке
//! «зависимости раньше зависимых», отсутствующая зависимость и цикл.
//! WP11.1.2: libgnu только с DT_GNU_HASH (без SysV DT_HASH) и libgnubad
//! с битой корзиной .gnu.hash (ENOEXEC, не паника). WP10.2: первый запуск
//! exec-ит себя со своей базой libdemo.so, второй сравнивает базы (приёмка
//! ASLR: разные базы, обе в окне .so) и только потом идёт полный набор.
//! WP11.1.3: собственный `thread_local` главного ET_EXEC-образа (local-exec),
//! `libtls.so` (initial-exec, TPOFF64) и `libtlsuser.so` (global-dynamic,
//! `__tls_get_addr`, DTPMOD/DTPOFF по своему и чужому символу), блок потока
//! при `clone` (шаблоны, изоляция), COW при `fork`, `dlsym` TLS-переменной
//! и негативы битого `PT_TLS` (`libtlsbad1/2.so` — ENOEXEC).
//! 15.5 строка 7: ленивое связывание PLT (первый вызов в потомке и в
//! родителе, сохранение аргументов, COW GOT), режимы lazy/now на
//! отсутствующем сильном символе, слабые символы (неопределённые — нули,
//! определённое уступает сильному зависимости), IFUNC/IRELATIVE до
//! конструкторов, неподдерживаемый ABI — ENOEXEC, hidden не экспортируется.
//! WP11.1.4: `DT_FINI`/`FINI_ARRAY` и выгрузка: fini при выходе через
//! обёртку `exit` (потомок), каскад libfinib→libfinia с маркерами порядка
//! (зависимые раньше зависимостей, FINI_ARRAY обратный, DT_FINI последним,
//! рекурсия из fini — EBUSY), refcount явных ссылок и живых зависимых
//! (liba/libb), двойная выгрузка и dlsym после выгрузки — честные ошибки,
//! выгрузка TLS-библиотек и повторная загрузка с чистого листа.
#![feature(thread_local)]
#![no_std]
#![no_main]

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};

use abi::sys::{EXIT_FAULT, errno};
use userland::{check_eq as check, entry, println};

/// WP11.1.3: переменные главного образа (local-exec): шаблон 100 и .tbss.
#[thread_local]
static mut MAIN_VAL: u64 = 100;
#[thread_local]
static mut MAIN_ZERO: u64 = 0;

/// Результаты clone-потока для родителя.
static CHILD_MAIN: AtomicU64 = AtomicU64::new(0);
static CHILD_TLS: AtomicU64 = AtomicU64::new(0);
static CHILD_OWN: AtomicU64 = AtomicU64::new(0);
static CHILD_ZERO: AtomicU64 = AtomicU64::new(999);
static CHILD_DONE: AtomicU64 = AtomicU64::new(0);

/// Стек clone-потока: clone наследует RSP родителя, свой стек обязателен.
#[repr(C, align(16))]
struct ChildStack([u8; 16384]);
static mut CHILD_STACK: ChildStack = ChildStack([0; 16384]);

type GetFn = extern "C" fn() -> u64;
type SetFn = extern "C" fn(u64);

/// Тело clone-потока WP11.1.3: стартует с шаблонов всех модулей, меняет
/// только свои копии. Адреса функций переданы родителем через статики:
/// поток делит адресное пространство, указатели те же.
static CHILD_FNS: AtomicU64 = AtomicU64::new(0);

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

extern "C" fn tls_child_main() {
    // CHILD_FNS — указатель на массив [tls_get, tls_inc, tls_zero,
    // tlsuser_own_get, tlsuser_own_inc] родителя (общее пространство).
    let fns = CHILD_FNS.load(Ordering::Relaxed) as *const u64;
    // SAFETY: массив жив в кадре родителя, родитель ждёт CHILD_DONE.
    let (tls_get, tls_inc, tls_zero, own_get, own_inc) = unsafe {
        (
            core::mem::transmute::<usize, GetFn>(*fns as usize),
            core::mem::transmute::<usize, GetFn>(*fns.add(1) as usize),
            core::mem::transmute::<usize, GetFn>(*fns.add(2) as usize),
            core::mem::transmute::<usize, GetFn>(*fns.add(3) as usize),
            core::mem::transmute::<usize, GetFn>(*fns.add(4) as usize),
        )
    };
    // SAFETY: MAIN_VAL/MAIN_ZERO — переменные текущего потока.
    let (main, zero) = unsafe { (MAIN_VAL, MAIN_ZERO) };
    CHILD_MAIN.store(main, Ordering::Relaxed);
    CHILD_TLS.store(tls_get(), Ordering::Relaxed);
    CHILD_OWN.store(own_get(), Ordering::Relaxed);
    CHILD_ZERO.store(zero + tls_zero(), Ordering::Relaxed);
    // Меняем только свои копии.
    // SAFETY: см. выше.
    unsafe {
        MAIN_VAL = 200;
        MAIN_ZERO = 9;
    }
    tls_inc();
    own_inc();
    CHILD_DONE.store(1, Ordering::Release);
}

fn main(args: userland::Args) -> i32 {
    // WP11.1.3: шаблон главного образа при каждом exec — 100 и .tbss-нуль;
    // значение 101 обязано пережить расширение блока при load_so ниже.
    // SAFETY: переменные главного потока, блок установлен ядром до entry.
    let (main_val, main_zero) = unsafe { (MAIN_VAL, MAIN_ZERO) };
    if main_val != 100 || main_zero != 0 {
        println!("  FAIL: main thread_local template = {main_val}/{main_zero} (want 100/0)");
        println!("DYNLOAD: FAIL");
        return 1;
    }
    // SAFETY: см. выше.
    unsafe {
        MAIN_VAL = 101;
        MAIN_ZERO = 5;
    }
    println!("  main thread_local template 100/0: OK");
    let base = userland::load_so(LIB);
    if base <= 0 {
        println!("  FAIL: load_so({}) = {} ({})", LIB, base, userland::error_text(base));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let mut base = base as u64;
    println!("  load_so({}) = {:#x}", LIB, base);
    let mut ok = true;
    // WP10.2 (приёмка): два запуска dynload — разные базы libdemo.so.
    // Первый запуск передаёт свою базу второму через argv exec.
    if args.get(1) != Some("aslr2") {
        let prev = alloc::format!("aslr2 {}", base);
        let err = userland::exec("/bin/dynload.elf", &prev);
        println!("  FAIL: exec dynload aslr2 = {}", err);
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let (so_lo, so_hi) = abi::aslr::SO_WINDOW;
    let prev = args.decimal_u64(2).unwrap_or(0);
    if prev != 0 && prev != base && base % 4096 == 0
        && (so_lo..so_hi).contains(&base) && (so_lo..so_hi).contains(&prev)
    {
        println!("  ASLR so base different in window: OK");
    } else {
        println!("  FAIL: ASLR so bases {:#x} -> {:#x}", prev, base);
        ok = false;
    }

    let (Some(add), Some(inc), Some(twice), Some(apply), Some(counter), Some(mut add_ptr)) = (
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

    // WP11.1.1: libb зависит от liba (DT_NEEDED). Одна загрузка libb тянет
    // liba из /lib, разрешает импорты по её экспортам и вызывает
    // конструкторы: liba (DT_INIT + INIT_ARRAY = 11) раньше libb.
    let libb = userland::load_so("/lib/libb.so");
    if libb <= 0 {
        println!("  FAIL: load_so(/lib/libb.so) = {} ({})", libb, userland::error_text(libb));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let libb = libb as u64;
    println!("  load_so(/lib/libb.so) = {:#x} (liba pulled via DT_NEEDED)", libb);
    let (Some(answer), Some(libb_ctors), Some(seen), Some(liba_ctors), Some(dt_seen)) = (
        sym(libb, "libb_answer"),
        sym(libb, "libb_ctor_count"),
        sym(libb, "libb_seen_liba_ctors"),
        sym(0, "liba_ctor_count"),
        sym(0, "liba_dt_init_seen"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами (extern "C").
    let (answer_fn, libb_ctors_fn, seen_fn, liba_ctors_fn, dt_seen_fn) = unsafe {
        (
            core::mem::transmute::<usize, IncFn>(answer as usize),
            core::mem::transmute::<usize, IncFn>(libb_ctors as usize),
            core::mem::transmute::<usize, IncFn>(seen as usize),
            core::mem::transmute::<usize, IncFn>(liba_ctors as usize),
            core::mem::transmute::<usize, IncFn>(dt_seen as usize),
        )
    };
    ok &= check("libb_answer() via liba", answer_fn() as i64, 42);
    ok &= check("liba ctors DT_INIT+INIT_ARRAY", liba_ctors_fn() as i64, 11);
    ok &= check("liba DT_INIT before INIT_ARRAY", (dt_seen_fn() == 0) as i64, 1);
    ok &= check("libb ctor count", libb_ctors_fn() as i64, 1);
    ok &= check("libb ctor saw liba ctors", seen_fn() as i64, 11);
    // Повторная загрузка: та же база, конструкторы не повторяются; liba,
    // подтянутая как зависимость, находится и по прямому пути.
    ok &= check("load_so(libb) again == base", (userland::load_so("/lib/libb.so") == libb as i64) as i64, 1);
    ok &= check("liba ctors after reload", liba_ctors_fn() as i64, 11);
    ok &= check("libb ctors after reload", libb_ctors_fn() as i64, 1);
    let liba = userland::load_so("/lib/liba.so");
    ok &= check(
        "dlsym(liba base, liba_ctor_count) == dlsym(0, ...)",
        (liba > 0 && userland::dlsym(liba as u64, "liba_ctor_count") == liba_ctors as i64) as i64,
        1,
    );

    // WP11.1.1 негативы: нет зависимости в /lib и взаимная зависимость —
    // честный отказ без паники и без частично загруженных библиотек.
    ok &= check("load_so(missing dependency)", userland::load_so("/lib/libneedmissing.so"), -errno::ENOENT);
    ok &= check("load_so(missing dependency) again", userland::load_so("/lib/libneedmissing.so"), -errno::ENOENT);
    ok &= check("load_so(dependency cycle)", userland::load_so("/lib/libcyca.so"), -errno::ELOOP);
    ok &= check("load_so(dependency cycle) other side", userland::load_so("/lib/libcycb.so"), -errno::ELOOP);
    ok &= check("libb_answer() after failed loads", answer_fn() as i64, 42);

    // WP11.1.2: libgnu собрана с --hash-style=gnu — DT_HASH в файле нет,
    // символы ищутся по .gnu.hash (bloom + bucket/chain), число символов
    // загрузчик выводит из таблицы. SysV-путь выше (libdemo/liba/libb)
    // при этом не сломан.
    let libgnu = userland::load_so("/lib/libgnu.so");
    if libgnu <= 0 {
        println!("  FAIL: load_so(/lib/libgnu.so) = {} ({})", libgnu, userland::error_text(libgnu));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let libgnu = libgnu as u64;
    println!("  load_so(/lib/libgnu.so) = {:#x} (DT_GNU_HASH only, no DT_HASH)", libgnu);
    let (Some(gnu_answer), Some(gnu_add), Some(gnu_inc)) = (
        sym(libgnu, "gnu_answer"),
        sym(libgnu, "gnu_add"),
        sym(libgnu, "gnu_inc"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами (extern "C").
    let (gnu_answer_fn, gnu_add_fn, gnu_inc_fn) = unsafe {
        (
            core::mem::transmute::<usize, IncFn>(gnu_answer as usize),
            core::mem::transmute::<usize, BinFn>(gnu_add as usize),
            core::mem::transmute::<usize, IncFn>(gnu_inc as usize),
        )
    };
    ok &= check("gnu_answer() (DT_GNU_HASH only)", gnu_answer_fn() as i64, 42);
    ok &= check("gnu_add(20, 22) (DT_GNU_HASH only)", gnu_add_fn(20, 22), 42);
    ok &= check("gnu_inc() #1 (DT_GNU_HASH only)", gnu_inc_fn() as i64, 1);
    ok &= check("dlsym(gnu, missing)", userland::dlsym(libgnu, "no_such_symbol"), -errno::ESRCH);
    ok &= check(
        "dlsym(0, gnu_answer) == dlsym(libgnu, gnu_answer)",
        (userland::dlsym(0, "gnu_answer") == gnu_answer as i64) as i64,
        1,
    );
    // WP11.1.2 негатив: битая корзина .gnu.hash — ENOEXEC при загрузке,
    // повторно тоже, а уже загруженная libgnu продолжает работать.
    ok &= check("load_so(broken GNU hash)", userland::load_so("/lib/libgnubad.so"), -errno::ENOEXEC);
    ok &= check("load_so(broken GNU hash) again", userland::load_so("/lib/libgnubad.so"), -errno::ENOEXEC);
    ok &= check("gnu_answer() after broken GNU hash", gnu_answer_fn() as i64, 42);

    // WP11.1.3: libtlsuser (global-dynamic) тянет libtls (initial-exec)
    // по DT_NEEDED. Блок главного потока расширяется: значения главного
    // образа (101/5) и уже загруженных библиотек сохраняются, новые модули
    // получают шаблоны .tdata и нули .tbss.
    let libtlsuser = userland::load_so("/lib/libtlsuser.so");
    if libtlsuser <= 0 {
        println!("  FAIL: load_so(/lib/libtlsuser.so) = {} ({})", libtlsuser, userland::error_text(libtlsuser));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let libtlsuser = libtlsuser as u64;
    println!("  load_so(/lib/libtlsuser.so) = {:#x} (libtls pulled via DT_NEEDED)", libtlsuser);
    let (Some(tls_get), Some(tls_inc), Some(tls_zero), Some(tls_set_zero),
         Some(own_get), Some(own_inc), Some(own_zero), Some(own_set_zero),
         Some(ext_get), Some(ext_add)) = (
        sym(0, "tls_get"), sym(0, "tls_inc"), sym(0, "tls_zero"), sym(0, "tls_set_zero"),
        sym(libtlsuser, "tlsuser_own_get"), sym(libtlsuser, "tlsuser_own_inc"),
        sym(libtlsuser, "tlsuser_zero"), sym(libtlsuser, "tlsuser_set_zero"),
        sym(libtlsuser, "tlsuser_ext_get"), sym(libtlsuser, "tlsuser_ext_add"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами.
    let tls_get_fn = unsafe { core::mem::transmute::<usize, GetFn>(tls_get as usize) };
    // SAFETY: см. выше.
    let tls_inc_fn = unsafe { core::mem::transmute::<usize, GetFn>(tls_inc as usize) };
    // SAFETY: см. выше.
    let tls_zero_fn = unsafe { core::mem::transmute::<usize, GetFn>(tls_zero as usize) };
    // SAFETY: см. выше.
    let tls_set_zero_fn = unsafe { core::mem::transmute::<usize, SetFn>(tls_set_zero as usize) };
    // SAFETY: см. выше.
    let own_get_fn = unsafe { core::mem::transmute::<usize, GetFn>(own_get as usize) };
    // SAFETY: см. выше.
    let own_inc_fn = unsafe { core::mem::transmute::<usize, GetFn>(own_inc as usize) };
    // SAFETY: см. выше.
    let own_zero_fn = unsafe { core::mem::transmute::<usize, GetFn>(own_zero as usize) };
    // SAFETY: см. выше.
    let own_set_zero_fn = unsafe { core::mem::transmute::<usize, SetFn>(own_set_zero as usize) };
    // SAFETY: см. выше.
    let ext_get_fn = unsafe { core::mem::transmute::<usize, GetFn>(ext_get as usize) };
    // SAFETY: ext_add принимает u64 и возвращает u64 (см. libtlsuser.rs).
    let ext_add_fn = unsafe { core::mem::transmute::<usize, extern "C" fn(u64) -> u64>(ext_add as usize) };

    // Initial-exec зависимость: шаблон 41, .tbss 0.
    ok &= check("tls_get() template (initial-exec)", tls_get_fn() as i64, 41);
    ok &= check("tls_zero() tbss (initial-exec)", tls_zero_fn() as i64, 0);
    ok &= check("tls_inc() (initial-exec)", tls_inc_fn() as i64, 42);
    tls_set_zero_fn(5);
    ok &= check("tls_zero() after set", tls_zero_fn() as i64, 5);
    // Global-dynamic своя переменная: шаблон 7, .tbss 0, __tls_get_addr ядра.
    ok &= check("tlsuser_own_get() template (global-dynamic)", own_get_fn() as i64, 7);
    ok &= check("tlsuser_zero() tbss (global-dynamic)", own_zero_fn() as i64, 0);
    ok &= check("tlsuser_own_inc() (global-dynamic)", own_inc_fn() as i64, 8);
    own_set_zero_fn(6);
    ok &= check("tlsuser_zero() after set", own_zero_fn() as i64, 6);
    // Global-dynamic по чужому символу: та же переменная, что у tls_get.
    ok &= check("tlsuser_ext_get() == tls_get()", ext_get_fn() as i64, 42);
    ok &= check("tlsuser_ext_add(1)", ext_add_fn(1) as i64, 43);
    ok &= check("tls_get() after ext_add", tls_get_fn() as i64, 43);
    // Значения главного образа расширение блока не потеряло.
    // SAFETY: переменные главного потока.
    let (main_val, main_zero) = unsafe { (MAIN_VAL, MAIN_ZERO) };
    ok &= check("main thread_local preserved over load_so", main_val as i64, 101);
    ok &= check("main tbss preserved over load_so", main_zero as i64, 5);
    // TCB variant II: fs:[0] — указатель на себя.
    let tp = userland::tls_self();
    // SAFETY: tp — TCB главного потока, первое слово — он сам.
    let self_ptr = if tp != 0 { unsafe { core::ptr::read_volatile(tp as *const u64) } } else { 0 };
    ok &= check("tcb self pointer fs:[0]", (tp != 0 && self_ptr == tp) as i64, 1);
    // dlsym TLS-переменной: адрес в блоке вызывающего потока (окно TLS),
    // запись через него видна tls_get.
    let tls_val_addr = userland::dlsym(0, "TLS_VAL");
    let (tls_lo, tls_hi) = abi::aslr::TLS_WINDOW;
    // SAFETY: адрес выдан dlsym для u64-переменной текущего потока.
    let via_dlsym = if tls_val_addr > 0 {
        // SAFETY: адрес выдан dlsym для u64-переменной текущего потока.
        unsafe { core::ptr::read_volatile(tls_val_addr as *const u64) }
    } else {
        0
    };
    ok &= check("dlsym(TLS_VAL) in TLS window", (tls_val_addr > 0 && (tls_lo..tls_hi).contains(&(tls_val_addr as u64))) as i64, 1);
    ok &= check("*dlsym(TLS_VAL) == tls_get()", via_dlsym as i64, 43);
    if tls_val_addr > 0 {
        // SAFETY: см. выше.
        unsafe { core::ptr::write_volatile(tls_val_addr as *mut u64, 44) };
    }
    ok &= check("tls_get() after dlsym write", tls_get_fn() as i64, 44);
    // Повторная загрузка: та же база, значения не сбрасываются.
    ok &= check("load_so(libtlsuser) again == base", (userland::load_so("/lib/libtlsuser.so") == libtlsuser as i64) as i64, 1);
    ok &= check("tls_get() after reload", tls_get_fn() as i64, 44);

    // clone: поток стартует с шаблонов всех модулей и меняет только свои
    // копии; родитель после потока видит свои значения.
    let child_fns = [tls_get, tls_inc, tls_zero, own_get, own_inc];
    CHILD_FNS.store(child_fns.as_ptr() as u64, Ordering::Relaxed);
    match userland::clone() {
        0 => {
            // Поток: сразу на свой стек, затем тело и thread_exit.
            // SAFETY: CHILD_STACK жив весь процесс, вершина выровнена;
            // SYS_THREAD_EXIT=49 не возвращается.
            unsafe {
                core::arch::asm!(
                    "mov rsp, {stack}",
                    "call {child}",
                    "mov rax, 49",
                    "int 0x80",
                    "ud2",
                    stack = in(reg) (&raw const CHILD_STACK as u64) + 16384,
                    child = sym tls_child_main,
                    options(noreturn)
                );
            }
        }
        pid if pid > 0 => {
            for _ in 0..5000 {
                if CHILD_DONE.load(Ordering::Acquire) == 1 {
                    break;
                }
                userland::sleep_ms(1);
            }
            ok &= check("clone thread finished", (CHILD_DONE.load(Ordering::Acquire) == 1) as i64, 1);
            ok &= check("clone thread main template", CHILD_MAIN.load(Ordering::Relaxed) as i64, 100);
            ok &= check("clone thread tls template", CHILD_TLS.load(Ordering::Relaxed) as i64, 41);
            ok &= check("clone thread own template", CHILD_OWN.load(Ordering::Relaxed) as i64, 7);
            ok &= check("clone thread tbss zeros", CHILD_ZERO.load(Ordering::Relaxed) as i64, 0);
            // SAFETY: переменные главного потока.
            let (main_val, main_zero) = unsafe { (MAIN_VAL, MAIN_ZERO) };
            ok &= check("parent main after clone", main_val as i64, 101);
            ok &= check("parent main tbss after clone", main_zero as i64, 5);
            ok &= check("parent tls_get after clone", tls_get_fn() as i64, 44);
            ok &= check("parent own after clone", own_get_fn() as i64, 8);
            ok &= check("parent tls_zero after clone", tls_zero_fn() as i64, 5);
        }
        _ => {
            println!("  FAIL: clone returned error");
            ok = false;
        }
    }

    // fork: потомок видит значения вызывающего потока (COW-копия блока),
    // меняет свои, родитель не меняется.
    let pid = userland::fork();
    if pid == 0 {
        // SAFETY: переменные потока потомка после fork.
        let seen = unsafe { MAIN_VAL };
        if seen != 101 || tls_get_fn() != 44 {
            userland::exit(1);
        }
        // SAFETY: см. выше.
        unsafe { MAIN_VAL = 300 };
        tls_inc_fn();
        userland::exit(42);
    }
    match userland::wait(pid) {
        Ok((_, code)) => ok &= check("fork child: TLS values inherited", code as i64, 42),
        Err(e) => {
            println!("  FAIL: fork/wait = {}", e);
            ok = false;
        }
    }
    // SAFETY: переменные главного потока.
    ok &= check("parent main after fork", unsafe { MAIN_VAL } as i64, 101);
    ok &= check("parent tls_get after fork", tls_get_fn() as i64, 44);

    // WP11.1.3 негативы: битый PT_TLS — ENOEXEC, повторно тоже, живые
    // библиотеки продолжают работать.
    ok &= check("load_so(broken PT_TLS filesz)", userland::load_so("/lib/libtlsbad1.so"), -errno::ENOEXEC);
    ok &= check("load_so(broken PT_TLS align)", userland::load_so("/lib/libtlsbad2.so"), -errno::ENOEXEC);
    ok &= check("load_so(broken PT_TLS filesz) again", userland::load_so("/lib/libtlsbad1.so"), -errno::ENOEXEC);
    ok &= check("tls_get() after broken PT_TLS", tls_get_fn() as i64, 44);

    // 15.5 строка 7: ленивое связывание, слабые символы, IFUNC и честная
    // диагностика неподдерживаемого ABI.
    let liblazy = userland::load_so("/lib/liblazy.so");
    if liblazy <= 0 {
        println!("  FAIL: load_so(/lib/liblazy.so) = {} ({})", liblazy, userland::error_text(liblazy));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let liblazy = liblazy as u64;
    println!("  load_so(/lib/liblazy.so) = {:#x} (-z lazy, liba via DT_NEEDED)", liblazy);
    let (Some(lazy_answer), Some(lazy_sum6), Some(lazy_weak), Some(lazy_override)) = (
        sym(liblazy, "lazy_answer"),
        sym(liblazy, "lazy_sum6"),
        sym(liblazy, "lazy_weak_missing"),
        sym(liblazy, "lazy_weak_override"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами.
    let lazy_answer_fn = unsafe { core::mem::transmute::<usize, IncFn>(lazy_answer as usize) };
    // SAFETY: см. выше.
    let lazy_sum6_fn: extern "C" fn(i64, i64, i64, i64, i64, i64) -> i64 = unsafe { core::mem::transmute(lazy_sum6 as usize) };
    // SAFETY: см. выше.
    let lazy_weak_fn = unsafe { core::mem::transmute::<usize, IncFn>(lazy_weak as usize) };
    // SAFETY: см. выше.
    let lazy_override_fn = unsafe { core::mem::transmute::<usize, IncFn>(lazy_override as usize) };
    // Первый вызов через ленивый PLT — в потомке: резолвер пишет GOT-слот
    // COW-копии потомка, аргументные регистры сохранены (сумма 21).
    let pid = userland::fork();
    if pid == 0 {
        userland::exit(lazy_sum6_fn(1, 2, 3, 4, 5, 6) as i32);
    }
    match userland::wait(pid) {
        Ok((_, code)) => ok &= check("lazy PLT first call in fork child (args preserved)", code as i64, 21),
        Err(e) => {
            println!("  FAIL: fork/wait lazy = {}", e);
            ok = false;
        }
    }
    // Слот родителя потомок не тронул: первый вызов родителя тоже идёт
    // через резолвер и даёт тот же результат, второй — по заполненному GOT.
    ok &= check("lazy_sum6() first call parent (lazy PLT)", lazy_sum6_fn(1, 2, 3, 4, 5, 6), 21);
    ok &= check("lazy_answer() via liba (lazy PLT)", lazy_answer_fn() as i64, 42);
    ok &= check("lazy_answer() again (filled GOT)", lazy_answer_fn() as i64, 42);
    ok &= check("weak missing fn+data pointers are null", lazy_weak_fn() as i64, 3);
    ok &= check("weak defined yields to strong liba", lazy_override_fn() as i64, 42);
    ok &= check("unload liblazy", userland::unload_so(liblazy), 0);
    ok &= check("libb_answer() after unload liblazy", answer_fn() as i64, 42);

    // Режимы связывания на отсутствующем сильном символе: -z now обязан
    // отказать при загрузке, -z lazy загружается и работает, пока символ
    // не вызовут; вызов в потомке завершается фолтом резолвера.
    ok &= check("load_so(now missing symbol)", userland::load_so("/lib/libnowmissing.so"), -errno::ENOEXEC);
    let lazymissing = userland::load_so("/lib/liblazymissing.so");
    ok &= check("load_so(lazy missing symbol) loads", (lazymissing > 0) as i64, 1);
    if lazymissing > 0 {
        let lazymissing = lazymissing as u64;
        let (Some(bind_answer), Some(bind_call)) =
            (sym(lazymissing, "bind_answer"), sym(lazymissing, "bind_call_missing"))
        else {
            println!("DYNLOAD: FAIL");
            return 1;
        };
        // SAFETY: адреса получены от dlsym для функций с этими сигнатурами.
        let bind_answer_fn = unsafe { core::mem::transmute::<usize, IncFn>(bind_answer as usize) };
        // SAFETY: см. выше.
        let bind_call_fn = unsafe { core::mem::transmute::<usize, IncFn>(bind_call as usize) };
        ok &= check("lazy missing: bind_answer() without missing symbol", bind_answer_fn() as i64, 42);
        let pid = userland::fork();
        if pid == 0 {
            userland::exit(bind_call_fn() as i32);
        }
        match userland::wait(pid) {
            Ok((_, code)) => {
                ok &= check("lazy missing: call in child faults", code as i64, EXIT_FAULT as i64)
            }
            Err(e) => {
                println!("  FAIL: fork/wait lazy missing = {}", e);
                ok = false;
            }
        }
        ok &= check("lazy missing: parent alive after child fault", bind_answer_fn() as i64, 42);
        ok &= check("unload liblazymissing", userland::unload_so(lazymissing), 0);
    }

    // IFUNC/IRELATIVE: резолвер вызван обёрткой load_so до конструкторов,
    // по одному разу на слот (PLT + указатель в данных).
    let libifunc = userland::load_so("/lib/libifunc.so");
    if libifunc <= 0 {
        println!("  FAIL: load_so(/lib/libifunc.so) = {} ({})", libifunc, userland::error_text(libifunc));
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let libifunc = libifunc as u64;
    let (Some(ifunc_probe), Some(ifunc_ptr), Some(ifunc_count), Some(ifunc_seen), Some(ifunc_impl)) = (
        sym(libifunc, "ifunc_probe"),
        sym(libifunc, "ifunc_ptr"),
        sym(libifunc, "ifunc_resolved_count"),
        sym(libifunc, "ifunc_ctor_seen"),
        sym(libifunc, "ifunc_impl"),
    ) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами.
    let ifunc_probe_fn = unsafe { core::mem::transmute::<usize, IncFn>(ifunc_probe as usize) };
    // SAFETY: см. выше.
    let ifunc_ptr_fn = unsafe { core::mem::transmute::<usize, IncFn>(ifunc_ptr as usize) };
    // SAFETY: см. выше.
    let ifunc_count_fn = unsafe { core::mem::transmute::<usize, IncFn>(ifunc_count as usize) };
    // SAFETY: см. выше.
    let ifunc_seen_fn = unsafe { core::mem::transmute::<usize, IncFn>(ifunc_seen as usize) };
    ok &= check("ifunc_probe() via IRELATIVE slot", ifunc_probe_fn() as i64, 42);
    ok &= check("ifunc_ptr() == dlsym(ifunc_impl)", (ifunc_ptr_fn() == ifunc_impl) as i64, 1);
    ok &= check("ifunc resolver called once per slot", ifunc_count_fn() as i64, 2);
    ok &= check("ifunc resolved before ctor", ifunc_seen_fn() as i64, 42);
    ok &= check("ifunc_probe() again", ifunc_probe_fn() as i64, 42);
    ok &= check("ifunc resolver not called again", ifunc_count_fn() as i64, 2);
    ok &= check("unload libifunc", userland::unload_so(libifunc), 0);

    // Неподдерживаемый ABI диагностируется ENOEXEC при загрузке, а не
    // компонуется молча неверно; живые библиотеки продолжают работать.
    for (mode, path) in [
        ("osabi", "/lib/libbadabi-osabi.so"),
        ("flags1 NODELETE", "/lib/libbadabi-flags1.so"),
        ("symbolic", "/lib/libbadabi-symbolic.so"),
        ("verneed", "/lib/libbadabi-verneed.so"),
        ("textrel", "/lib/libbadabi-textrel.so"),
        ("relr", "/lib/libbadabi-relr.so"),
        ("rpath", "/lib/libbadabi-rpath.so"),
        ("execstack", "/lib/libbadabi-execstack.so"),
    ] {
        ok &= check(
            &alloc::format!("load_so(unsupported ABI {mode})"),
            userland::load_so(path),
            -errno::ENOEXEC,
        );
    }
    ok &= check("libb_answer() after unsupported ABI loads", answer_fn() as i64, 42);
    // Hidden-символ не экспортируется: библиотека грузится и работает,
    // но dlsym по hidden-имени — ESRCH.
    let hidden = userland::load_so("/lib/libbadabi-hidden.so");
    ok &= check("load_so(hidden symbol lib) loads", (hidden > 0) as i64, 1);
    if hidden > 0 {
        let hidden = hidden as u64;
        ok &= check("dlsym(hidden cos_add)", userland::dlsym(hidden, "cos_add"), -errno::ESRCH);
        let Some(twice_hidden) = sym(hidden, "cos_twice_add") else {
            println!("DYNLOAD: FAIL");
            return 1;
        };
        // SAFETY: адрес получен от dlsym для функции с этой сигнатурой.
        let twice_hidden_fn = unsafe { core::mem::transmute::<usize, BinFn>(twice_hidden as usize) };
        ok &= check("hidden lib cos_twice_add(20, 1)", twice_hidden_fn(20, 1), 42);
        ok &= check("unload hidden lib", userland::unload_so(hidden), 0);
    }

    // WP11.1.4: fini при выходе. Потомок грузит libfinia и выходит через
    // обёртку exit: FINI_ARRAY (array2, array1), рекурсия из DT_FINI —
    // EBUSY, DT_FINI; маркеры печатает сама библиотека, код выхода 42.
    let pid = userland::fork();
    if pid == 0 {
        if userland::load_so("/lib/libfinia.so") <= 0 {
            userland::exit(1);
        }
        userland::exit(42);
    }
    match userland::wait(pid) {
        Ok((_, code)) => ok &= check("exit fini child code", code as i64, 42),
        Err(e) => {
            println!("  FAIL: fork/wait exit fini = {}", e);
            ok = false;
        }
    }

    // WP11.1.4: цепочка libfinib→libfinia, refcount и каскад выгрузки.
    let finib = userland::load_so("/lib/libfinib.so");
    if finib <= 0 {
        println!("  FAIL: load_so(/lib/libfinib.so) = {}", finib);
        println!("DYNLOAD: FAIL");
        return 1;
    }
    let finib = finib as u64;
    println!("  load_so(/lib/libfinib.so) = {:#x} (libfinia pulled via DT_NEEDED)", finib);
    let (Some(finib_answer), Some(finia_ctors)) =
        (sym(finib, "finib_answer"), sym(0, "finia_ctor_count"))
    else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym для функций с этими сигнатурами.
    let finib_answer_fn = unsafe { core::mem::transmute::<usize, IncFn>(finib_answer as usize) };
    // SAFETY: см. выше.
    let finia_ctors_fn = unsafe { core::mem::transmute::<usize, IncFn>(finia_ctors as usize) };
    ok &= check("finib_answer() via finia", finib_answer_fn() as i64, 42);
    ok &= check("finia ctors", finia_ctors_fn() as i64, 1);
    // Явные ссылки: libfinib дважды, libfinia один раз напрямую.
    ok &= check("load_so(libfinib) again == base", (userland::load_so("/lib/libfinib.so") == finib as i64) as i64, 1);
    let finia = userland::load_so("/lib/libfinia.so");
    ok &= check("load_so(libfinia) direct", (finia > 0) as i64, 1);
    let finia = finia as u64;
    // Выгрузка зависимости при живом зависимом: явная ссылка снята, но
    // libfinib держит libfinia — fini не вызываются, вызовы работают.
    ok &= check("unload finia held by finib", userland::unload_so(finia), 0);
    ok &= check("finib_answer() after unload finia held", finib_answer_fn() as i64, 42);
    // Одна явная ссылка libfinib осталась — библиотека жива.
    ok &= check("unload finib one ref remains", userland::unload_so(finib), 0);
    ok &= check("finib_answer() after unload one ref", finib_answer_fn() as i64, 42);
    // Последняя ссылка: каскад libfinib+libfinia, маркеры fini в порядке
    // finib array1, finib dt_fini, finia array2, finia array1,
    // finia recurse EBUSY, finia dt_fini.
    ok &= check("unload finib cascade", userland::unload_so(finib), 0);
    ok &= check("dlsym after unload", userland::dlsym(finib, "finib_answer"), -errno::EINVAL);
    ok &= check("dlsym(0, finia_value) after unload", userland::dlsym(0, "finia_value"), -errno::ESRCH);
    ok &= check("double unload", userland::unload_so(finib), -errno::EINVAL);
    ok &= check("unload finia after cascade", userland::unload_so(finia), -errno::EINVAL);
    // Повторная загрузка после выгрузки: конструкторы с чистого листа.
    let finib2 = userland::load_so("/lib/libfinib.so");
    ok &= check("load_so(libfinib) after unload", (finib2 > 0) as i64, 1);
    let (Some(finib_answer2), Some(finia_ctors2)) =
        (sym(finib2 as u64, "finib_answer"), sym(0, "finia_ctor_count"))
    else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym после повторной загрузки.
    let finib_answer2_fn = unsafe { core::mem::transmute::<usize, IncFn>(finib_answer2 as usize) };
    // SAFETY: см. выше.
    let finia_ctors2_fn = unsafe { core::mem::transmute::<usize, IncFn>(finia_ctors2 as usize) };
    ok &= check("finib_answer() after reload", finib_answer2_fn() as i64, 42);
    ok &= check("finia ctors after reload", finia_ctors2_fn() as i64, 1);
    // Одна явная ссылка: каскад сразу (у libfinia явных ссылок нет).
    ok &= check("unload finib after reload", userland::unload_so(finib2 as u64), 0);
    ok &= check("dlsym(0, finia_value) after second unload", userland::dlsym(0, "finia_value"), -errno::ESRCH);

    // WP11.1.4: refcount на цепочке libb→liba. Состояние ссылок: libb
    // загружалась явно дважды, liba — один раз напрямую.
    ok &= check("unload liba held by libb", userland::unload_so(liba as u64), 0);
    ok &= check("libb_answer() after unload liba held", answer_fn() as i64, 42);
    ok &= check("unload libb one ref remains", userland::unload_so(libb), 0);
    ok &= check("libb_answer() after unload libb one ref", answer_fn() as i64, 42);
    ok &= check("unload libb cascade liba", userland::unload_so(libb), 0);
    ok &= check("dlsym(0, liba_ctor_count) after unload", userland::dlsym(0, "liba_ctor_count"), -errno::ESRCH);
    let libb2 = userland::load_so("/lib/libb.so");
    ok &= check("load_so(libb) after unload", (libb2 > 0) as i64, 1);
    let (Some(answer2), Some(liba_ctors2)) =
        (sym(libb2 as u64, "libb_answer"), sym(0, "liba_ctor_count"))
    else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym после повторной загрузки.
    let answer2_fn = unsafe { core::mem::transmute::<usize, IncFn>(answer2 as usize) };
    // SAFETY: см. выше.
    let liba_ctors2_fn = unsafe { core::mem::transmute::<usize, IncFn>(liba_ctors2 as usize) };
    ok &= check("libb_answer() after reload", answer2_fn() as i64, 42);
    ok &= check("liba ctors fresh after unload reload", liba_ctors2_fn() as i64, 11);

    // WP11.1.4: выгрузка TLS-библиотек каскадом (libtlsuser загружалась
    // явно дважды, libtls держит DT_NEEDED): первая выгрузка оставляет
    // цепочку живой, вторая освобождает TLS-модули, блок потока
    // переставляется, значения главного образа сохраняются.
    ok &= check("unload libtlsuser one ref remains", userland::unload_so(libtlsuser), 0);
    ok &= check("tls_get() after unload one ref", tls_get_fn() as i64, 44);
    ok &= check("unload libtlsuser cascade libtls", userland::unload_so(libtlsuser), 0);
    ok &= check("dlsym TLS_VAL after unload", userland::dlsym(0, "TLS_VAL"), -errno::ESRCH);
    ok &= check("dlsym libtlsuser base after unload", userland::dlsym(libtlsuser, "tlsuser_own_get"), -errno::EINVAL);
    // SAFETY: переменные главного потока.
    ok &= check("main thread_local after tls unload", unsafe { MAIN_VAL } as i64, 101);
    let libtlsuser2 = userland::load_so("/lib/libtlsuser.so");
    ok &= check("load_so(libtlsuser) after unload", (libtlsuser2 > 0) as i64, 1);
    let (Some(tls_get2), Some(own_get2)) =
        (sym(0, "tls_get"), sym(libtlsuser2 as u64, "tlsuser_own_get"))
    else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    // SAFETY: адреса получены от dlsym после повторной загрузки.
    let tls_get2_fn = unsafe { core::mem::transmute::<usize, GetFn>(tls_get2 as usize) };
    // SAFETY: см. выше.
    let own_get2_fn = unsafe { core::mem::transmute::<usize, GetFn>(own_get2 as usize) };
    ok &= check("tls_get() template after unload reload", tls_get2_fn() as i64, 41);
    ok &= check("tlsuser_own_get() template after unload reload", own_get2_fn() as i64, 7);
    // SAFETY: переменные главного потока.
    ok &= check("main thread_local after tls reload", unsafe { MAIN_VAL } as i64, 101);

    // WP11.1.4: libdemo загружалась явно дважды: первая выгрузка оставляет
    // её живой, вторая снимает; повторная загрузка — счётчик с нуля.
    ok &= check("unload libdemo one ref remains", userland::unload_so(base), 0);
    ok &= check("cos_add after unload one ref", add_fn(20, 22), 42);
    ok &= check("unload libdemo last ref", userland::unload_so(base), 0);
    ok &= check("dlsym libdemo base after unload", userland::dlsym(base, "cos_add"), -errno::EINVAL);
    let demo2 = userland::load_so(LIB);
    ok &= check("load_so(libdemo) after unload", (demo2 > 0) as i64, 1);
    base = demo2 as u64;
    let (Some(inc2), Some(add_ptr2)) = (sym(base, "cos_inc"), sym(base, "COS_ADD_PTR")) else {
        println!("DYNLOAD: FAIL");
        return 1;
    };
    add_ptr = add_ptr2;
    // SAFETY: адрес получен от dlsym после повторной загрузки.
    let inc2_fn = unsafe { core::mem::transmute::<usize, IncFn>(inc2 as usize) };
    ok &= check("cos_inc() fresh after unload reload", inc2_fn() as i64, 1);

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
