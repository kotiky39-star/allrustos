//! Lifetime-stable per-slot storage; the BSP is a distinct early static allocation.
use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::{align_of, offset_of, size_of};
use core::ptr::{addr_of, addr_of_mut};

pub(super) const TSS_SELECTOR: u16 = 0x28;
pub(super) const GDT_LIMIT: u16 = (size_of::<[u64; 7]>() - 1) as u16;
pub(super) const IST_BYTES: usize = 16 * 1024;
const N_IST: usize = 3;

#[repr(C, packed(4))]
struct Tss {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}
#[repr(C, align(16))]
struct Stack([u8; IST_BYTES]);
#[repr(C)]
pub(super) struct Tables {
    gdt: [u64; 7],
    tss: Tss,
    ist: [Stack; N_IST],
}
const _: () = {
    assert!(size_of::<Tss>() == 104 && offset_of!(Tss, rsp) == 4 && offset_of!(Tss, ist) == 36 && offset_of!(Tss, iomap_base) == 102);
    assert!(offset_of!(Tables, gdt) == 0 && offset_of!(Tables, tss) == 56 && offset_of!(Tables, ist) == 160);
    assert!(align_of::<Tables>() == 16 && size_of::<Tables>() == 160 + N_IST * IST_BYTES);
};
#[repr(transparent)]
pub(super) struct Slot(UnsafeCell<Tables>);
// SAFETY: safe operations return only raw pointers. The setup path writes each
// slot on its owning CPU with interrupts disabled. Once loaded, that CPU alone
// updates its RSP0; hardware writes to the GDT/TSS and active stacks are never
// aliased by a Rust reference to Tables or the directory contents.
unsafe impl Sync for Slot {}
impl Slot {
    /// Static, heap-free bootstrap storage; never moved after being loaded.
    pub(super) const fn zeroed() -> Self {
        Self(UnsafeCell::new(Tables {
            gdt: [0; 7],
            tss: Tss { reserved0: 0, rsp: [0; 3], reserved1: 0, ist: [0; 7],
                reserved2: 0, reserved3: 0, iomap_base: 0 },
            ist: [const { Stack([0; IST_BYTES]) }; N_IST],
        }))
    }
    pub(super) fn ptr(&self) -> *mut Tables { self.0.get() }
}

pub(super) struct ApTables { slots: Vec<Slot> }
impl ApTables {
    pub(super) fn new(count: usize) -> Result<Self, TryReserveError> {
        let mut slots: Vec<Slot> = Vec::new();
        slots.try_reserve_exact(count)?;
        if count != 0 {
            // SAFETY: the successful reservation owns count writable, aligned
            // slots. All bits zero is valid for this integer/UnsafeCell-only
            // layout. Initialize directly in the backing allocation, never on a
            // boot stack. The vector never grows or changes after this call.
            unsafe { slots.as_mut_ptr().write_bytes(0, count); slots.set_len(count); }
        }
        Ok(Self { slots })
    }
    pub(super) fn len(&self) -> usize { self.slots.len() }
    pub(super) fn slot(&self, logical: u32) -> Option<&Slot> {
        let index = usize::try_from(logical.checked_sub(1)?).ok()?;
        self.slots.get(index)
    }
}
const KCODE: u64 = 0x00AF_9A00_0000_FFFF;
const KDATA: u64 = 0x00CF_9200_0000_FFFF;
const UDATA: u64 = 0x00CF_F200_0000_FFFF;
const UCODE: u64 = 0x00AF_FA00_0000_FFFF;
fn tss_descriptor(base: u64, busy: bool) -> (u64, u64) {
    let limit = (size_of::<Tss>() - 1) as u64;
    let kind = if busy { 0x8B } else { 0x89 };
    (limit & 0xFFFF | (base & 0xFF_FFFF) << 16 | kind << 40
        | (limit >> 16 & 15) << 48 | (base >> 24 & 0xFF) << 56, base >> 32)
}
impl Tables {
    /// Computes addresses without borrowing an active interrupt stack.
    /// # Safety
    /// The pointer must be a live, pinned Tables allocation.
    pub(super) unsafe fn stack_range(p: *mut Self, number: u8) -> Option<(u64,u64)> {
        let i = usize::from(number.checked_sub(1)?);
        if i >= N_IST { return None }
        // SAFETY: p is live and i is within the inline array. No stack memory is read.
        let lo = unsafe { addr_of!((*p).ist[i]) as u64 };
        Some((lo, lo + IST_BYTES as u64))
    }
    /// # Safety
    /// The caller owns an initialized zeroed slot with its final address and no
    /// hardware users. No allocated slot may ever move once prepared.
    pub(super) unsafe fn prepare(p: *mut Self) {
        // SAFETY: typed initialization is restricted to this still-unloaded slot.
        unsafe {
            let (lo, hi) = tss_descriptor(addr_of!((*p).tss) as u64, false);
            addr_of_mut!((*p).gdt).write([0, KCODE, KDATA, UDATA, UCODE, lo, hi]);
            let mut tops = [0; 7];
            for (i, top) in tops.iter_mut().take(N_IST).enumerate() {
                *top = Self::stack_range(p,(i + 1) as u8).unwrap().1;
            }
            addr_of_mut!((*p).tss.ist).write_unaligned(tops);
            addr_of_mut!((*p).tss.iomap_base).write_unaligned(size_of::<Tss>() as u16);
        }
    }
    /// # Safety
    /// Only the currently executing owner may update this pinned slot's RSP0.
    pub(super) unsafe fn set_rsp0(p: *mut Self, top: u64) {
        // SAFETY: the packed RSP0 is written with no aliasing reference, using an unaligned store.
        unsafe { addr_of_mut!((*p).tss.rsp).cast::<u64>().write_unaligned(top); }
    }
    /// Verifies the CPU-selected GDT, busy TSS descriptor and all seven IST
    /// values, without modifying, or borrowing, the active interrupt stacks.
    /// # Safety
    /// p is the caller's pinned slot. Call immediately after LGDT/LTR on that
    /// CPU, before task switches or interrupts can start using its stacks.
    pub(super) unsafe fn matches(p: *mut Self, gdtr_base: u64, gdtr_limit: u16, tr: u16) -> bool {
        if gdtr_base != p as u64 || gdtr_limit != GDT_LIMIT || tr != TSS_SELECTOR { return false }
        // SAFETY: p is live and owned as described; the processor's LTR busy-bit
        // change is read back from memory, and packed fields are read unaligned.
        unsafe {
            let (lo, hi) = tss_descriptor(addr_of!((*p).tss) as u64, true);
            let d = addr_of!((*p).gdt).cast::<u64>();
            if d.add(5).read_volatile() != lo || d.add(6).read_volatile() != hi
                || addr_of!((*p).tss.iomap_base).read_unaligned() != size_of::<Tss>() as u16 { return false }
            let tops = addr_of!((*p).tss.ist).read_unaligned();
            tops.iter().enumerate().all(|(i,&top)| {
                if i < N_IST {
                    let (bottom,end) = Self::stack_range(p,(i+1) as u8).unwrap();
                    top == end && bottom & 15 == 0 && end & 15 == 0
                } else { top == 0 }
            })
        }
    }
}
