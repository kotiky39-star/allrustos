//! pietest — PIE-программа WP11.2.1 (ET_DYN без зависимостей).
//!
//! Собирается вне cargo (см. Makefile), как `.so`: объект с PIC
//! (`-C relocation-model=pic -Z plt=yes`), затем `rust-lld -pie
//! --hash-style=sysv -z relro -z now`. Ядро грузит её по фиксированной
//! базе `ld::PIE_BASE` (0x0800_0000) и применяет релокации главного
//! образа до entry; программа проверяет именно это:
//! * таблица указателей на локальные функции — R_X86_64_RELATIVE;
//! * указатель на строку в `.data.rel.ro` — тоже RELATIVE;
//! * экспортируемый счётчик через GOT — GLOB_DAT/RELATIVE линковщика;
//! * адрес функции внутри окна PIE, а не 0x400000; первый запуск exec-ит
//!   себя со своим адресом, второй проверяет, что база другая (WP10.2);
//! * негатив: `exec` битого ET_DYN (`/bin/piebad.elf`, порченый
//!   DT_RELA — tools/pie_break.py) возвращает -ENOEXEC, процесс жив.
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
/// `abi::sys::errno::ENOEXEC`.
const ENOEXEC: i64 = 8;
/// Окно PIE (abi::aslr::PIE_WINDOW, реестр §7.2); файл собирается без
/// крейтов, поэтому константы продублированы.
const PIE_BASE: u64 = 0x0800_0000;
const PIE_LIMIT: u64 = 0x4000_0000;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    write(b"PIETEST: PANIC\n");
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
    exec_bytes(path, args.as_bytes())
}

fn exec_bytes(path: &str, args: &[u8]) -> i64 {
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

fn write_hex(value: u64) {
    let mut buf = [b'0'; 10];
    buf[1] = b'x';
    for i in 0..8 {
        let nibble = ((value >> (28 - i * 4)) & 0xF) as u8;
        buf[2 + i] = if nibble < 10 { b'0' + nibble } else { b'a' + nibble - 10 };
    }
    write(&buf);
}

extern "C" fn add(a: i64, b: i64) -> i64 {
    a.wrapping_add(b)
}

extern "C" fn mul(a: i64, b: i64) -> i64 {
    a.wrapping_mul(b)
}

/// Абсолютные адреса локальных функций в `.data.rel.ro` (RELATIVE).
static OPS: [extern "C" fn(i64, i64) -> i64; 2] = [add, mul];

/// Указатель на данные в `.data.rel.ro` (RELATIVE).
static MSG: &[u8] = b"PIETEST: RELATIVE data OK\n";

/// Экспорт: доступ изнутри идёт через GOT.
#[unsafe(no_mangle)]
pub static PIE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fail(what: &[u8]) -> ! {
    write(b"PIETEST: FAIL ");
    write(what);
    write(b"\n");
    exit(1)
}

/// Десятичное число из C-строки argv (None — нет/битое).
fn parse_decimal(ptr: *const u8) -> Option<u64> {
    if ptr.is_null() {
        return None;
    }
    let mut value: u64 = 0;
    let mut i = 0;
    // SAFETY: argv-строки ядра NUL-терминированы и лежат на стеке процесса.
    unsafe {
        while *ptr.add(i) != 0 {
            let digit = *ptr.add(i);
            if !digit.is_ascii_digit() {
                return None;
            }
            value = value.checked_mul(10)?.checked_add(u64::from(digit - b'0'))?;
            i += 1;
        }
    }
    if i == 0 { None } else { Some(value) }
}

/// Точка входа PIE: ядро передаёт argc/argv как ET_EXEC-программам
/// (rdi/rsi); argv[1] — адрес функции из первого запуска (WP10.2).
#[unsafe(no_mangle)]
pub extern "C" fn _start(argc: u64, argv: *const *const u8) -> ! {
    // Негатив первым: битый ET_DYN обязан дать ENOEXEC, а не панику ядра
    // и не запуск с неприменёнными релокациями.
    if exec("/bin/piebad.elf", "piebad") != -ENOEXEC {
        fail(b"broken ET_DYN exec");
    }
    write(b"PIETEST: broken ET_DYN exec = -8 OK\n");

    // SAFETY: volatile — иначе оптимизатор свернёт таблицу и проверка
    // релокаций станет фикцией; индекс в границах.
    let (f_add, f_mul) = unsafe {
        (
            core::ptr::read_volatile(&OPS[0]),
            core::ptr::read_volatile(&OPS[1]),
        )
    };
    let f_addr = f_add as usize as u64;
    write(b"PIETEST: loaded at ");
    write_hex(f_addr);
    write(b"\n");
    if !(PIE_BASE..PIE_LIMIT).contains(&f_addr) {
        fail(b"function address outside PIE window");
    }
    // WP10.2: первый запуск exec-ит себя со своим адресом; второй обязан
    // оказаться по другой базе того же окна (совпадение ~4e-6).
    // SAFETY: argv — массив из argc указателей ядра; индекс проверен.
    let prev = if argc >= 2 { parse_decimal(unsafe { *argv.add(1) }) } else { None };
    match prev {
        None => {
            let mut buf = [b'0'; 20];
            let mut n = f_addr;
            let mut i = buf.len();
            while n > 0 {
                i -= 1;
                // SAFETY: i < buf.len(): цифр у u64 не больше 20.
                unsafe { *buf.as_mut_ptr().add(i) = b'0' + (n % 10) as u8 };
                n /= 10;
            }
            // SAFETY: i <= buf.len() по построению цикла выше.
            exec_bytes("/bin/pietest.elf", unsafe { core::slice::from_raw_parts(buf.as_ptr().add(i), buf.len() - i) });
            fail(b"exec pietest aslr2");
        }
        Some(prev) if prev != f_addr && (PIE_BASE..PIE_LIMIT).contains(&prev) => {
            write(b"PIETEST: ASLR base different in window OK\n");
        }
        Some(_) => fail(b"ASLR base repeated"),
    }
    if f_add(20, 22) != 42 || f_mul(6, 7) != 42 {
        fail(b"RELATIVE function table");
    }
    // SAFETY: см. выше; срез указывает в .rodata этого же образа.
    let msg = unsafe { core::ptr::read_volatile(&MSG) };
    write(msg);
    if PIE_COUNTER.fetch_add(1, Ordering::Relaxed) != 0
        || PIE_COUNTER.load(Ordering::Relaxed) != 1
    {
        fail(b"GOT counter");
    }
    write(b"PIETEST: GOT counter OK\n");
    write(b"PIETEST: ALL OK\n");
    exit(0)
}
