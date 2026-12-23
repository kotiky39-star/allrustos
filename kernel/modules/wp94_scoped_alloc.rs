//! Audited qualification fixture, built into the kernel's exact-byte allowlist.
//! No imports, interrupt/control changes, DMA, new tasks, async hooks, retained
//! pointers or retained scope cookies. Owner and allocation id only.
#![no_std]
#[path = "../../abi/src/module_alloc_v2.rs"]
#[allow(dead_code)]
mod api;

use api::{Alloc, Free};
use core::sync::atomic::{AtomicU64, Ordering};
static OWNER: AtomicU64 = AtomicU64::new(0);
static KEPT: AtomicU64 = AtomicU64::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init_scoped_v2(
    owner: u64,
    scope: u64,
    alloc: Alloc,
    free: Free,
) -> i32 {
    let a = alloc(scope, 63, 64);
    if a.pointer.is_null() || a.token == 0 {
        return 1;
    }
    // SAFETY: the live scope returned a non-null owned 63-byte allocation.
    // The fixture uses this bounded store synchronously and never retains the pointer.
    unsafe {
        a.pointer.write_volatile(0xa6);
    }
    let b = alloc(scope, 29, 16);
    if b.pointer.is_null() || b.token == 0 {
        return 2;
    } // rollback must free a
    if free(scope, b.token) != 0 {
        return 3;
    }
    OWNER.store(owner, Ordering::Relaxed);
    KEPT.store(a.token, Ordering::Relaxed);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_call_scoped_v2(
    owner: u64,
    scope: u64,
    alloc: Alloc,
    free: Free,
) -> u64 {
    if OWNER.load(Ordering::Relaxed) != owner || KEPT.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    let a = alloc(scope, 17, 8);
    if a.pointer.is_null() || a.token == 0 {
        return 0;
    }
    // SAFETY: allocation is live, uniquely owned and at least 17 bytes. Read
    // only the first byte to confirm the new storage was zero-initialized.
    let zero = unsafe { a.pointer.read_volatile() } == 0;
    let ok = free(scope, a.token) == 0;
    if zero && ok { 42 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_exit_scoped_v2(owner: u64, _: u64, _: Alloc, _: Free) {
    if OWNER.load(Ordering::Relaxed) == owner {
        // Deliberately leave exactly 63 requested bytes for owner reclaim.
        KEPT.store(0, Ordering::Relaxed);
        OWNER.store(0, Ordering::Relaxed);
    }
}

const _: api::Init = cos_module_init_scoped_v2;
const _: api::Call = cos_module_call_scoped_v2;
const _: api::Exit = cos_module_exit_scoped_v2;
