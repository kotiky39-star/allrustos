//! libifunc.so — стенд GNU IFUNC / R_X86_64_IRELATIVE (15.5 строка 7).
//! `ifunc_answer` — STT_GNU_IFUNC: st_value указывает на резолвер,
//! реализацию выбирает он. Слоты PLT и указателя в данных загрузчик
//! ставит в IRELATIVE-очередь, обёртка `load_so` вызывает резолвер в
//! ring 3 до конструкторов: конструктор уже видит ifunc_answer() == 42.
#![no_std]

use core::sync::atomic::{AtomicU64, Ordering};

static RESOLVED: AtomicU64 = AtomicU64::new(0);
static CTOR_SEEN: AtomicU64 = AtomicU64::new(999);

/// Реализация, которую выбирает резолвер.
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_impl() -> i64 {
    42
}

/// Резолвер IFUNC: считает вызовы и возвращает адрес реализации.
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_resolver() -> usize {
    RESOLVED.fetch_add(1, Ordering::Relaxed);
    ifunc_impl as *const () as usize
}

core::arch::global_asm!(
    ".globl ifunc_answer",
    ".type ifunc_answer, @gnu_indirect_function",
    ".set ifunc_answer, ifunc_resolver",
    ".globl ifunc_ptr_slot",
    ".data",
    "ifunc_ptr_slot: .quad ifunc_answer",
    ".text",
);

unsafe extern "C" {
    fn ifunc_answer() -> i64;
    static ifunc_ptr_slot: u64;
}

extern "C" fn ifunc_ctor() {
    // SAFETY: IRELATIVE-слоты заполнены обёрткой load_so до конструкторов.
    let seen = unsafe { ifunc_answer() };
    CTOR_SEEN.store(seen as u64, Ordering::Relaxed);
}

/// Конструктор проверяет, что IFUNC разрешён раньше него.
#[unsafe(link_section = ".init_array")]
#[used]
static IFUNC_INIT: extern "C" fn() = ifunc_ctor;

/// Вызов IFUNC через PLT: 42.
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_probe() -> i64 {
    // SAFETY: слот PLT заполнен результатом резолвера при загрузке.
    unsafe { ifunc_answer() }
}

/// Указатель на IFUNC из данных (R_X86_64_64): адрес реализации.
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_ptr() -> u64 {
    // SAFETY: слот заполнен результатом резолвера; volatile против
    // сворачивания проверки в фикцию.
    unsafe { core::ptr::read_volatile(&raw const ifunc_ptr_slot) }
}

/// Сколько раз вызывался резолвер (по одному на каждый IFUNC-слот).
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_resolved_count() -> u64 {
    RESOLVED.load(Ordering::Relaxed)
}

/// Что видел конструктор: 42 означает разрешение до конструкторов.
#[unsafe(no_mangle)]
pub extern "C" fn ifunc_ctor_seen() -> u64 {
    CTOR_SEEN.load(Ordering::Relaxed)
}
