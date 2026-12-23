//! WP9.4 opt-in ABI for trusted, synchronous kernel modules (x86-64 SysV).
//!
//! A module declares three distinct C hooks: `cos_module_init_heap_v1`
//! (Scope -> i32), `cos_module_call_heap_v1` (Scope -> u64), and
//! `cos_module_exit_heap_v1` (Scope -> ()). Each scope word is valid only
//! for its own invocation and must not be stored. Allocations can survive
//! between callbacks, owned by a kernel-issued generation, until explicitly
//! freed or reclaimed on failed init/unload. No IRQ, async, DMA, or live-patch
//! use. See docs/wp94-module-heap.md for the exact contract.

/// Opaque per-invocation scope. Zero does not identify a live invocation.
pub type Scope = u64;

/// Pair returned by `cos_alloc`. Only (non-null, nonzero) denotes success.
/// The pointer is usable only under the trusted synchronous hook contract.
/// Release by token with `cos_free`, never with a pointer or another layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModuleAllocation {
    pub pointer: *mut u8,
    pub token: u64,
}

impl ModuleAllocation {
    pub const NONE: Self = Self {
        pointer: core::ptr::null_mut(),
        token: 0,
    };
}
