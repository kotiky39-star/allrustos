//! pielazy — PIE с ленивым связыванием, слабыми символами и IFUNC
//! главного образа (15.5 строка 7). Линкуется `-pie -z lazy -z relro`
//! с DT_NEEDED liba.so и PT_INTERP /lib/ld-qah.so: вызов `liba_value`
//! через PLT главного образа разрешается резолвером ядра при первом
//! вызове, IFUNC-слоты трамплин заполняет до конструкторов, слабый
//! неопределённый указатель — ноль. (Слабое определение, уступающее
//! сильному определению зависимости, проверяет liblazy.so: в главном
//! образе собственное определение побеждает по порядку scope.)
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_EXIT: u64 = 0;
const SYS_WRITE: u64 = 1;

unsafe extern "C" {
    fn liba_value() -> i64;
    fn ifunc_answer() -> i64;
    static pielazy_weak_ptr: u64;
}

core::arch::global_asm!(
    ".weak PIELAZY_WEAK_MISSING",
    ".globl pielazy_weak_ptr",
    ".data",
    "pielazy_weak_ptr: .quad PIELAZY_WEAK_MISSING",
    ".text",
    ".globl ifunc_answer",
    ".type ifunc_answer, @gnu_indirect_function",
    ".set ifunc_answer, pielazy_ifunc_resolver",
);

static RESOLVED: AtomicU64 = AtomicU64::new(0);
static CTOR_SEEN: AtomicU64 = AtomicU64::new(999);

#[unsafe(no_mangle)]
pub extern "C" fn pielazy_ifunc_impl() -> i64 {
    42
}

#[unsafe(no_mangle)]
pub extern "C" fn pielazy_ifunc_resolver() -> usize {
    RESOLVED.fetch_add(1, Ordering::Relaxed);
    pielazy_ifunc_impl as *const () as usize
}

extern "C" fn pielazy_ctor() {
    // SAFETY: трамплин дренирует IRELATIVE раньше конструкторов.
    let seen = unsafe { ifunc_answer() };
    CTOR_SEEN.store(seen as u64, Ordering::Relaxed);
}

#[unsafe(link_section = ".init_array")]
#[used]
static PIELAZY_INIT: extern "C" fn() = pielazy_ctor;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    write(b"PIELAZY: PANIC\n");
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

fn fail(what: &[u8]) -> ! {
    write(b"PIELAZY: FAIL ");
    write(what);
    write(b"\n");
    exit(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // IFUNC главного образа разрешён трамплином до конструктора.
    if CTOR_SEEN.load(Ordering::Relaxed) != 42 || RESOLVED.load(Ordering::Relaxed) != 1 {
        fail(b"ifunc before ctor");
    }
    // SAFETY: слот PLT заполнен результатом резолвера.
    if unsafe { ifunc_answer() } != 42 {
        fail(b"ifunc call");
    }
    write(b"PIELAZY: ifunc resolved before ctor OK\n");

    // Ленивый PLT главного образа: первый вызов — через резолвер ядра,
    // второй — по уже заполненному GOT-слоту.
    // SAFETY: DT_NEEDED liba гарантирует импорт; разрешение ленивое.
    let (first, second) = unsafe { (liba_value(), liba_value()) };
    if first != 40 || second != 40 {
        fail(b"lazy plt import");
    }
    write(b"PIELAZY: lazy PLT liba_value=40 OK\n");

    // Слабый неопределённый указатель — ноль.
    // SAFETY: слот заполнен загрузчиком нулём; volatile против сворачивания.
    let weak_ptr = unsafe { core::ptr::read_volatile(&raw const pielazy_weak_ptr) };
    if weak_ptr != 0 {
        fail(b"weak missing");
    }
    write(b"PIELAZY: weak missing OK\n");
    write(b"PIELAZY: ALL OK\n");
    exit(0)
}
