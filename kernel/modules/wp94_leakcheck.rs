//! Только для приёмки WP9.4. Нет отложенных пользователей и других
//! импортов ядра. Оставляет 63 байта намеренно для проверки rmmod.
#![no_std]

#[path = "../../abi/src/module_alloc.rs"]
mod api;
use api::{ModuleAllocation, Scope};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

unsafe extern "C" {
    fn cos_alloc(scope: Scope, size: usize, align: usize) -> ModuleAllocation;
    fn cos_free(scope: Scope, token: u64) -> i32;
}

static RESIDUAL: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static EXIT_TOKEN: AtomicU64 = AtomicU64::new(0);

fn allocate(scope: Scope, size: usize, align: usize) -> ModuleAllocation {
    // SAFETY: модуль вызывает экспорт только из своих синхронных функций.
    unsafe { cos_alloc(scope, size, align) }
}

fn release(scope: Scope, token: u64) -> i32 {
    // SAFETY: токен получен для этого владельца либо равен нулю (будет отклонён).
    unsafe { cos_free(scope, token) }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init_heap_v1(scope: Scope) -> i32 {
    let owned = allocate(scope, 63, 64);
    if owned.pointer == ModuleAllocation::NONE.pointer || owned.token == 0 {
        return 1;
    }
    // SAFETY: живой уникальный блок содержит 63 доступных байта.
    if unsafe { owned.pointer.read_volatile() } != 0 || (owned.pointer as usize) % 64 != 0 {
        return 2;
    }
    // SAFETY: нулевой байт внутри выделения, которое остаётся живым до выгрузки.
    unsafe { owned.pointer.write_volatile(0x5a) };
    RESIDUAL.store(owned.pointer, Ordering::Relaxed);

    let temporary = allocate(scope, 29, 8);
    if temporary.token == 0 || release(scope, temporary.token) != 0 {
        return 3;
    }
    let for_exit = allocate(scope, 11, 16);
    if for_exit.token == 0 {
        return 4;
    }
    EXIT_TOKEN.store(for_exit.token, Ordering::Relaxed);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_call_heap_v1(scope: Scope) -> u64 {
    let owned = RESIDUAL.load(Ordering::Relaxed);
    // SAFETY: вызов разрешён после успешного init и до exit; выделение
    // по-прежнему принадлежит этому поколению модуля.
    if owned.is_null() || unsafe { owned.read_volatile() } != 0x5a {
        return 0;
    }
    let scratch = allocate(scope, 17, 16);
    if scratch.token == 0 || release(scope, scratch.token) != 0 {
        return 0;
    }
    // WP10.5: локальный массив -> канарейка в heap-модуле. Импорт
    // __stack_chk_guard не должен считаться legacy-импортом, иначе
    // контракт WP9.4 отклонил бы модуль при insmod.
    let mut tag = [0u8; 16];
    tag[0] = 0x5a;
    core::hint::black_box(tag.as_mut_ptr());
    if tag[0] != 0x5a {
        return 0;
    }
    63
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit_heap_v1(scope: Scope) {
    RESIDUAL.store(ptr::null_mut(), Ordering::Relaxed);
    let token = EXIT_TOKEN.swap(0, Ordering::Relaxed);
    let _ = release(scope, token);
    // Оставшийся блок остаётся в учёте для проверки выгрузки.
}
