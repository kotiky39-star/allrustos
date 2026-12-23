//! WP9.4 qualification module: fail after one real allocation.
#![no_std]

#[path = "../../abi/src/module_alloc.rs"]
mod api;
use api::{ModuleAllocation, Scope};

unsafe extern "C" {
    fn cos_alloc(scope: Scope, size: usize, align: usize) -> ModuleAllocation;
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init_heap_v1(scope: Scope) -> i32 {
    // SAFETY: called only by the loader with a synchronous scope reserved for init.
    let a = unsafe { cos_alloc(scope, 87, 32) };
    if a.pointer == ModuleAllocation::NONE.pointer || a.token == 0 {
        8
    } else {
        9
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_call_heap_v1(_scope: Scope) -> u64 {
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit_heap_v1(_scope: Scope) {
    // Never called for a failed initialization.
}
