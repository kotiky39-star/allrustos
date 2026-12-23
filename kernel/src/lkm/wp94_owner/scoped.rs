//! Only the embedded exact fixture can be handed these C function pointers.
//! Raw module pointers never enter the kernel allocator's free path.
use super::BOOK;
use crate::arch::{cpu, percpu};
use crate::memory::heap;
use crate::sync::SpinLock;
use abi::module_alloc_v2 as api;
use abi::module_heap::{Allocation, Owner};
use abi::sys::errno;
use alloc::alloc::dealloc;
use core::alloc::Layout;
use core::ptr::NonNull;
use core::sync::atomic::Ordering;

pub(super) const REFERENCE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/wp94-scoped.ko"));
pub(in crate::lkm) const NAME: &str = "wp94-scoped";
pub(in crate::lkm) const CALL: &str = "cos_module_call_scoped_v2";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Context {
    cpu: usize,
    pid: u32,
    switches: u64,
}

fn context() -> Option<Context> {
    if cpu::interrupts_enabled() || !percpu::ready() {
        return None;
    }
    let pc = percpu::current();
    let pid = pc.current_pid.load(Ordering::Relaxed);
    if pid == 0 || pid == pc.idle_pid.load(Ordering::Relaxed) {
        return None;
    }
    Some(Context {
        cpu: pc as *const _ as usize,
        pid,
        switches: pc.context_switches.load(Ordering::Relaxed),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::lkm) enum ScopeError {
    Rejected,
    Poisoned,
}

#[derive(Clone, Copy)]
struct Active {
    nonce: u64,
    owner: Owner,
    context: Context,
}

struct Scopes {
    next: u64,
    active: Option<Active>,
    poisoned: bool,
}

static SCOPES: SpinLock<Scopes> = SpinLock::new(
    "lkm-scoped-callback",
    Scopes {
        next: 1,
        active: None,
        poisoned: false,
    },
);

fn open(owner: Owner, entry: Context) -> Result<u64, ScopeError> {
    let mut scopes = SCOPES.lock();
    if scopes.active.is_some() || scopes.poisoned {
        return Err(ScopeError::Rejected);
    }
    let nonce = scopes.next;
    scopes.next = nonce.checked_add(1).ok_or(ScopeError::Rejected)?;
    scopes.active = Some(Active {
        nonce,
        owner,
        context: entry,
    });
    Ok(nonce)
}

fn close(nonce: u64, exit: Option<Context>) -> Result<(), ScopeError> {
    let mut scopes = SCOPES.lock();
    let valid = scopes
        .active
        .is_some_and(|a| a.nonce == nonce && Some(a.context) == exit);
    scopes.active = None;
    if !valid {
        scopes.poisoned = true;
        return Err(ScopeError::Poisoned);
    }
    Ok(())
}

fn checked_owner(nonce: u64) -> Option<Owner> {
    let current = context()?;
    SCOPES
        .lock()
        .active
        .filter(|a| a.nonce == nonce && a.context == current)
        .map(|a| a.owner)
}

fn invoke<T>(owner: Owner, f: impl FnOnce(u64) -> T) -> Result<T, ScopeError> {
    let enabled = cpu::irq_save();
    if !enabled {
        return Err(ScopeError::Rejected);
    }
    let Some(entry) = context() else {
        cpu::irq_restore(enabled);
        return Err(ScopeError::Rejected);
    };
    let nonce = match open(owner, entry) {
        Ok(nonce) => nonce,
        Err(e) => {
            cpu::irq_restore(enabled);
            return Err(e);
        }
    };
    let result = f(nonce);
    let at_exit = context();
    let finished = close(nonce, at_exit);
    if at_exit == Some(entry) {
        cpu::irq_restore(enabled);
    }
    finished?;
    Ok(result)
}

pub(super) struct Backing {
    pointer: NonNull<u8>,
    layout: Layout,
}

// SAFETY: one ledger record owns each global-heap allocation. Moving its
// owner record between CPUs does not move bytes or create Rust references;
// the allowed synchronous ABI and callers govern access to the byte storage.
unsafe impl Send for Backing {}

impl Drop for Backing {
    fn drop(&mut self) {
        // SAFETY: this record consumes the exact owned allocation from the
        // kernel's existing global heap, once, with its original layout.
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
    }
}

extern "C" fn allocate(nonce: u64, size: usize, align: usize) -> api::Allocation {
    let Some(owner) = checked_owner(nonce) else {
        return api::Allocation::NONE;
    };
    let Ok(layout) = Layout::from_size_align(size, align) else {
        return api::Allocation::NONE;
    };
    let permit = {
        let mut book = BOOK.lock();
        book.ledger.reserve(owner, layout)
    };
    let Ok(permit) = permit else {
        return api::Allocation::NONE;
    };
    let layout = permit.layout();
    let Some(pointer) = heap::scoped_alloc_existing(layout) else {
        let _ = BOOK.lock().ledger.cancel(permit);
        return api::Allocation::NONE;
    };
    let backing = Backing { pointer, layout };
    let commit = {
        let mut book = BOOK.lock();
        book.ledger.commit(permit, backing)
    };
    match commit {
        Ok(token) => api::Allocation {
            pointer: pointer.as_ptr(),
            token: token.word(),
        },
        Err((_, backing)) => {
            drop(backing);
            api::Allocation::NONE
        }
    }
}

extern "C" fn free(nonce: u64, id: u64) -> i32 {
    let Some(owner) = checked_owner(nonce) else {
        return -(errno::EPERM as i32);
    };
    let Some(id) = Allocation::from_word(id) else {
        return -(errno::EINVAL as i32);
    };
    let work = {
        let mut book = BOOK.lock();
        book.ledger.take_free(owner, id)
    };
    let Ok(work) = work else {
        return -(errno::EINVAL as i32);
    };
    let completion = work.release();
    if BOOK.lock().ledger.finish_free(completion).is_ok() {
        0
    } else {
        -(errno::EBUSY as i32)
    }
}

/// SAFETY: callers verify the exact embedded bytes, declared hook version,
/// full RX range and live owner or load reservation before entering.
pub(in crate::lkm) unsafe fn init(owner: Owner, address: u64) -> Result<i32, ScopeError> {
    // SAFETY: the caller holds the exact fixture's validated v2 init mapping.
    let hook = unsafe { core::mem::transmute::<usize, api::Init>(address as usize) };
    invoke(owner, |nonce| hook(owner.word(), nonce, allocate, free))
}

/// SAFETY: caller holds the exact v2 module generation pinned throughout.
pub(in crate::lkm) unsafe fn call(owner: Owner, address: u64) -> Result<u64, ScopeError> {
    // SAFETY: the caller holds the exact fixture's validated v2 call mapping.
    let hook = unsafe { core::mem::transmute::<usize, api::Call>(address as usize) };
    invoke(owner, |nonce| hook(owner.word(), nonce, allocate, free))
}

/// SAFETY: caller holds the exact fixture, excludes all pins, and entered the
/// ledger's exit phase, which denies new allocations but allows free.
pub(in crate::lkm) unsafe fn exit(owner: Owner, address: u64) -> Result<(), ScopeError> {
    // SAFETY: the caller retains the exact fixture's validated v2 exit mapping.
    let hook = unsafe { core::mem::transmute::<usize, api::Exit>(address as usize) };
    invoke(owner, |nonce| hook(owner.word(), nonce, allocate, free))
}
