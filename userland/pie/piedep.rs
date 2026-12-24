//! piedep — PIE-программа с зависимостями WP11.2.2 (ET_DYN + DT_NEEDED).
//!
//! Линкуется с `libb.so` и `liba.so` (цепочка libb → liba из WP11.1.1) и
//! `--dynamic-linker /lib/ld-qah.so` (PT_INTERP: компонует ядро, отдельного
//! ld.so нет). Ядро при exec читает зависимости из `/lib`, компонует их
//! раньше главного образа, разрешает импорты главного образа и до entry
//! трамплином вызывает конструкторы в порядке «зависимости раньше
//! зависимых, главный образ последним». Программа проверяет именно это:
//! * конструкторы liba (DT_INIT + INIT_ARRAY = 11) раньше libb (видел 11),
//!   оба раньше DT_INIT главного образа, тот — раньше его INIT_ARRAY,
//!   оба — раньше `_start`;
//! * импорты: `libb_answer()` = 42 (JUMP_SLOT, внутри libb → liba),
//!   `liba_value()` = 40, `LIBB_DATA` = 7 (GLOB_DAT), указатель на импорт
//!   в `.data.rel.ro` (R_X86_64_64);
//! * негативы exec: отсутствующая зависимость (`piemissing.elf`) —
//!   -ENOEXEC, цикл зависимостей (`piecycle.elf`) — -ELOOP, процесс жив.
//!
//! Номера syscall — реестр §7.4 / `abi::sys` (файл собирается отдельным
//! rustc без крейтов, как userland/so/*.rs): exit=0, write=1, exec=12.
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_EXEC: u64 = 12;
/// `abi::sys::errno::{ENOEXEC, ELOOP}`.
const ENOEXEC: i64 = 8;
const ELOOP: i64 = 40;

unsafe extern "C" {
    fn liba_value() -> i64;
    fn liba_ctor_count() -> u64;
    fn libb_answer() -> i64;
    fn libb_ctor_count() -> u64;
    fn libb_seen_liba_ctors() -> u64;
    static LIBB_DATA: AtomicU64;
}

/// Счётчик liba, увиденный DT_INIT главного образа (11 = зависимости раньше).
static MAIN_DT_INIT_SEEN_LIBA: AtomicU64 = AtomicU64::new(999);
/// Счётчик libb, увиденный DT_INIT главного образа (1 = libb раньше главного).
static MAIN_DT_INIT_SEEN_LIBB: AtomicU64 = AtomicU64::new(999);
/// 10 за DT_INIT главного образа + 1 за INIT_ARRAY; до конструкторов 0.
static MAIN_CTORS: AtomicU64 = AtomicU64::new(0);
/// Значение MAIN_CTORS в момент INIT_ARRAY (10 = DT_INIT отработал раньше).
static MAIN_INIT_ARRAY_SEEN: AtomicU64 = AtomicU64::new(999);

/// DT_INIT главного образа (`-init piedep_dt_init` в Makefile).
#[unsafe(no_mangle)]
pub extern "C" fn piedep_dt_init() {
    // SAFETY: зависимости скомпонованы и их конструкторы уже вызваны
    // трамплином раньше конструкторов главного образа (порядок очереди).
    let (liba, libb) = unsafe { (liba_ctor_count(), libb_ctor_count()) };
    MAIN_DT_INIT_SEEN_LIBA.store(liba, Ordering::Relaxed);
    MAIN_DT_INIT_SEEN_LIBB.store(libb, Ordering::Relaxed);
    MAIN_CTORS.fetch_add(10, Ordering::Relaxed);
}

extern "C" fn piedep_ctor() {
    MAIN_INIT_ARRAY_SEEN.store(MAIN_CTORS.load(Ordering::Relaxed), Ordering::Relaxed);
    MAIN_CTORS.fetch_add(1, Ordering::Relaxed);
}

/// Запись `.init_array` главного образа.
#[unsafe(link_section = ".init_array")]
#[used]
static PIEDEP_INIT: extern "C" fn() = piedep_ctor;

/// Указатель на импортированную функцию (R_X86_64_64 по символу зависимости).
static ANSWER_PTR: unsafe extern "C" fn() -> i64 = libb_answer;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    write(b"PIEDEP: PANIC\n");
    exit(1)
}

fn write(data: &[u8]) {
    // SAFETY: int 0x80 — шлюз syscall ядра; буфер жив на время вызова.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") SYS_WRITE => _,
            in("rdi") 1u64,
            in("rsi") data.as_ptr() as u64,
            in("rdx") data.len() as u64,
            options(nostack)
        );
    }
}

fn exit(code: u64) -> ! {
    // SAFETY: SYS_EXIT не возвращается.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            in("rax") SYS_EXIT,
            in("rdi") code,
            options(nostack, noreturn)
        );
    }
}

fn exec(path: &str, args: &str) -> i64 {
    let ret: i64;
    // SAFETY: строки живы на время вызова; при успехе вызов не возвращается.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") SYS_EXEC as i64 => ret,
            in("rdi") path.as_ptr() as u64,
            in("rsi") path.len() as u64,
            in("rdx") args.as_ptr() as u64,
            in("r10") args.len() as u64,
            options(nostack)
        );
    }
    ret
}

fn fail(what: &[u8]) -> ! {
    write(b"PIEDEP: FAIL ");
    write(what);
    write(b"\n");
    exit(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // Конструкторы обязаны отработать до entry: зависимости (liba 11,
    // libb видел 11 и сам 1), затем главный образ (DT_INIT видел 11/1,
    // INIT_ARRAY видел 10, итог 11).
    // SAFETY: импорты разрешены загрузчиком до трамплина конструкторов.
    let (liba, libb, libb_seen) = unsafe { (liba_ctor_count(), libb_ctor_count(), libb_seen_liba_ctors()) };
    if liba != 11 || libb != 1 || libb_seen != 11 {
        fail(b"dependency ctor order");
    }
    if MAIN_DT_INIT_SEEN_LIBA.load(Ordering::Relaxed) != 11
        || MAIN_DT_INIT_SEEN_LIBB.load(Ordering::Relaxed) != 1
        || MAIN_INIT_ARRAY_SEEN.load(Ordering::Relaxed) != 10
        || MAIN_CTORS.load(Ordering::Relaxed) != 11
    {
        fail(b"main ctor order");
    }
    write(b"PIEDEP: ctor order liba libb main OK\n");

    // SAFETY: см. выше; LIBB_DATA — экспорт libb, доступ через GOT.
    let (answer, value, data) = unsafe { (libb_answer(), liba_value(), LIBB_DATA.load(Ordering::Relaxed)) };
    if answer != 42 || value != 40 || data != 7 {
        fail(b"imported function/data");
    }
    // SAFETY: volatile — иначе оптимизатор свернёт указатель и проверка
    // R_X86_64_64 станет фикцией.
    let via_ptr = unsafe { core::ptr::read_volatile(&ANSWER_PTR) };
    // SAFETY: указатель разрешён загрузчиком (R_X86_64_64 на экспорт libb).
    if unsafe { via_ptr() } != 42 {
        fail(b"R_X86_64_64 import pointer");
    }
    write(b"PIEDEP: imports libb_answer=42 liba_value=40 LIBB_DATA=7 OK\n");

    // Негативы: отсутствующая зависимость — ENOEXEC, цикл — ELOOP;
    // процесс после обоих отказов жив (exec не заменил образ).
    if exec("/bin/piemissing.elf", "piemissing") != -ENOEXEC {
        fail(b"missing dependency exec");
    }
    write(b"PIEDEP: missing dependency exec = -8 OK\n");
    if exec("/bin/piecycle.elf", "piecycle") != -ELOOP {
        fail(b"dependency cycle exec");
    }
    write(b"PIEDEP: dependency cycle exec = -40 OK\n");
    write(b"PIEDEP: ALL OK\n");
    exit(0)
}
