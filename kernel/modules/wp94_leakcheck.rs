//! Built only in the WP9.4 qualification image. No asynchronous users or
//! non-allocator kernel imports. Keep 63 bytes intentionally for rmmod.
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
    // SAFETY: this fixture calls only from its synchronous versioned hooks.
    unsafe { cos_alloc(scope, size, align) }
}

fn release(scope: Scope, token: u64) -> i32 {
    // SAFETY: token was obtained for this owner or is a sentinel (rejected).
    unsafe { cos_free(scope, token) }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init_heap_v1(scope: Scope) -> i32 {
    let owned = allocate(scope, 63, 64);
    if owned.pointer == ModuleAllocation::NONE.pointer || owned.token == 0 {
        return 1;
    }
    // SAFETY: the unique block is live and has 63 usable bytes.
    if unsafe { owned.pointer.read_volatile() } != 0 || (owned.pointer as usize) % 64 != 0 {
        return 2;
    }
    // SAFETY: byte zero is inside the owned block, live until unload.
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
    // SAFETY: a call is allowed only after successful init and before exit;
    // init's allocation remains owned by this module generation.
    if owned.is_null() || unsafe { owned.read_volatile() } != 0x5a {
        return 0;
    }
    let scratch = allocate(scope, 17, 16);
    if scratch.token == 0 || release(scope, scratch.token) != 0 {
        return 0;
    }
    63
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit_heap_v1(scope: Scope) {
    RESIDUAL.store(ptr::null_mut(), Ordering::Relaxed);
    let token = EXIT_TOKEN.swap(0, Ordering::Relaxed);
    let _ = release(scope, token);
    // The remaining allocation stays in the ledger for the unload witness.
}
