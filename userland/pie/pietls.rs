//! pietls — PIE-стенд WP11.1.3: `PT_TLS` главного образа и зависимости.
//!
//! Главный образ собран в модели по умолчанию (local-exec: смещение
//! переменной зашито в код, блок главного образа обязан примыкать к TP),
//! зависимость `libtls.so` — initial-exec (`TPOFF64`). Ядро при exec
//! назначает главный модуль первым, устанавливает блок главного потока до
//! конструкторов и entry. Проверка: конструктор видит шаблон главного
//! образа, главный поток меняет свои значения, `clone`-поток стартует с
//! шаблонов (не со значений родителя) и меняет только свои, родитель после
//! потока видит свои значения неизменными.
//!
//! Номера syscall — реестр §7.4 / `abi::sys` (файл собирается отдельным
//! rustc без крейтов, как userland/pie/*.rs): exit=0, write=1, yield=5,
//! sleep=9, clone=46, thread_exit=49.
#![feature(thread_local)]
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_SLEEP: u64 = 9;
const SYS_CLONE: u64 = 46;
const SYS_THREAD_EXIT: u64 = 49;

unsafe extern "C" {
    fn tls_inc() -> u64;
    fn tls_get() -> u64;
    fn tls_zero() -> u64;
    fn tls_set_zero(value: u64);
}

/// Переменная главного образа (local-exec): шаблон 100, `.tbss` рядом — 0.
#[thread_local]
static mut MAIN_VAL: u64 = 100;
#[thread_local]
static mut MAIN_ZERO: u64 = 0;

/// Что конструктор увидел в `MAIN_VAL` (100 = блок стоял до конструкторов).
static CTOR_SEEN: AtomicU64 = AtomicU64::new(999);
/// Результаты потока для родителя.
static CHILD_MAIN: AtomicU64 = AtomicU64::new(0);
static CHILD_DEP: AtomicU64 = AtomicU64::new(0);
static CHILD_ZERO: AtomicU64 = AtomicU64::new(999);
static CHILD_DONE: AtomicU64 = AtomicU64::new(0);

extern "C" fn pietls_ctor() {
    // SAFETY: блок главного потока ядро устанавливает до трамплина
    // конструкторов; MAIN_VAL — переменная этого потока.
    CTOR_SEEN.store(unsafe { MAIN_VAL }, Ordering::Relaxed);
}

/// Запись `.init_array` главного образа.
#[unsafe(link_section = ".init_array")]
#[used]
static PIETLS_INIT: extern "C" fn() = pietls_ctor;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    write(b"PIETLS: PANIC\n");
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

fn syscall0(number: u64) -> i64 {
    let ret: i64;
    // SAFETY: int 0x80 — шлюз syscall ядра; аргументов нет.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") number as i64 => ret,
            options(nostack)
        );
    }
    ret
}

fn sleep_ms(ms: u64) {
    // SAFETY: int 0x80 — шлюз syscall ядра.
    unsafe {
        core::arch::asm!(
            "int 0x80",
            inlateout("rax") SYS_SLEEP => _,
            in("rdi") ms,
            options(nostack)
        );
    }
}

/// TP текущего потока (`fs:[0]` — указатель на себя по variant II).
fn tls_self() -> u64 {
    let tp: u64;
    // SAFETY: чтение fs:[0] разрешено в ring 3; ядро поставило FS на TCB.
    unsafe {
        core::arch::asm!(
            "mov {tp}, fs:[0]",
            tp = out(reg) tp,
            options(nostack, preserves_flags)
        );
    }
    tp
}

fn fail(what: &[u8]) -> ! {
    write(b"PIETLS: FAIL ");
    write(what);
    write(b"\n");
    exit(1)
}

/// Стек потока: clone наследует RSP родителя, свой стек обязателен.
#[repr(C, align(16))]
struct ChildStack([u8; 16384]);
static mut CHILD_STACK: ChildStack = ChildStack([0; 16384]);

extern "C" fn child_main() {
    // Поток стартует с шаблонов: главный образ 100, зависимость 41, .tbss 0,
    // а не со значений родителя (101 / 42 / 5 к моменту clone).
    // SAFETY: переменные текущего потока; импорты разрешены загрузчиком.
    let (main, dep, zero) = unsafe { (MAIN_VAL, tls_get(), tls_zero()) };
    CHILD_MAIN.store(main, Ordering::Relaxed);
    CHILD_DEP.store(dep, Ordering::Relaxed);
    CHILD_ZERO.store(zero, Ordering::Relaxed);
    // Меняем только свои копии.
    // SAFETY: см. выше.
    unsafe {
        MAIN_VAL = 200;
        MAIN_ZERO = 9;
        tls_inc();
        tls_set_zero(9);
    }
    CHILD_DONE.store(1, Ordering::Release);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // Конструктор и entry видят шаблон главного образа и .tbss-нули.
    // SAFETY: переменные главного потока; блок установлен ядром до entry.
    let (main, zero) = unsafe { (MAIN_VAL, MAIN_ZERO) };
    if CTOR_SEEN.load(Ordering::Relaxed) != 100 || main != 100 || zero != 0 {
        fail(b"main template/ctor");
    }
    let tp = tls_self();
    if tp == 0 {
        fail(b"fs base is zero");
    }
    // SAFETY: fs:[0] по variant II — указатель на сам TCB.
    if unsafe { core::ptr::read_volatile(tp as *const u64) } != tp {
        fail(b"tcb self pointer");
    }
    write(b"PIETLS: main local-exec template and ctor OK\n");

    // Зависимость initial-exec: шаблон 41, .tbss 0; меняем свои значения.
    // SAFETY: импорты разрешены загрузчиком до entry.
    let (dep_inc, dep_zero) = unsafe { (tls_inc(), tls_zero()) };
    if dep_inc != 42 || dep_zero != 0 {
        fail(b"dependency initial-exec template");
    }
    // SAFETY: см. выше.
    unsafe {
        MAIN_VAL = 101;
        MAIN_ZERO = 5;
        tls_set_zero(5);
    }
    write(b"PIETLS: dependency initial-exec OK\n");

    let pid = syscall0(SYS_CLONE);
    if pid == 0 {
        // Поток: сразу на свой стек, затем child_main и thread_exit.
        // SAFETY: CHILD_STACK жив весь процесс, вершина выровнена на 16;
        // после call стек не нужен — thread_exit не возвращается.
        unsafe {
            core::arch::asm!(
                "mov rsp, {stack}",
                "call {child}",
                "mov rax, {exit}",
                "int 0x80",
                "ud2",
                stack = in(reg) (&raw const CHILD_STACK as u64) + 16384,
                child = sym child_main,
                exit = const SYS_THREAD_EXIT,
                options(noreturn)
            );
        }
    }
    if pid < 0 {
        fail(b"clone");
    }
    for _ in 0..5000 {
        if CHILD_DONE.load(Ordering::Acquire) == 1 {
            break;
        }
        sleep_ms(1);
    }
    if CHILD_DONE.load(Ordering::Acquire) != 1 {
        fail(b"child timeout");
    }
    if CHILD_MAIN.load(Ordering::Relaxed) != 100
        || CHILD_DEP.load(Ordering::Relaxed) != 41
        || CHILD_ZERO.load(Ordering::Relaxed) != 0
    {
        fail(b"child templates");
    }
    write(b"PIETLS: clone thread templates OK\n");

    // Значения родителя поток не тронул.
    // SAFETY: переменные главного потока.
    let (main, zero, dep, dep_zero) = unsafe { (MAIN_VAL, MAIN_ZERO, tls_get(), tls_zero()) };
    if main != 101 || zero != 5 || dep != 42 || dep_zero != 5 {
        fail(b"parent values after clone");
    }
    write(b"PIETLS: parent values isolated OK\n");
    write(b"PIETLS: ALL OK\n");
    exit(0)
}
