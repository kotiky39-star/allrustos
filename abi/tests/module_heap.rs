use abi::module_heap::{
    Allocation, Error, Ledger, MAX_REQUEST_ALIGN, MAX_REQUEST_BYTES, Owner, Usage,
};
use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::cell::Cell;
use std::ptr::NonNull;
use std::rc::Rc;

#[derive(Debug)]
struct Backing {
    pointer: NonNull<u8>,
    layout: Layout,
    freed: Rc<Cell<usize>>,
}

impl Backing {
    fn new(layout: Layout, freed: &Rc<Cell<usize>>) -> Self {
        // SAFETY: layout comes from a nonzero, bounded accepted reservation.
        let pointer = NonNull::new(unsafe { alloc_zeroed(layout) }).expect("host allocation");
        assert_eq!(pointer.as_ptr() as usize % layout.align(), 0);
        Self {
            pointer,
            layout,
            freed: freed.clone(),
        }
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        // SAFETY: this Backing exclusively owns the allocation from alloc_zeroed,
        // with the exact canonical Layout. Ledger ownership is transferred, not cloned.
        unsafe { dealloc(self.pointer.as_ptr(), self.layout) };
        self.freed.set(self.freed.get() + 1);
    }
}

fn layout(bytes: usize) -> Layout {
    Layout::from_size_align(bytes, 64).unwrap()
}
type M = Ledger<Backing, 2, 4>;
fn allocate(m: &mut M, owner: Owner, bytes: usize, freed: &Rc<Cell<usize>>) -> Allocation {
    let permit = m.reserve(owner, layout(bytes)).unwrap();
    let backing = Backing::new(permit.layout(), freed);
    m.commit(permit, backing).unwrap()
}

#[test]
fn init_then_live_and_exit_report_only_residual_requested_bytes() {
    let mut m = M::new(256);
    let freed = Rc::new(Cell::new(0));
    let owner = m.begin_init(0).unwrap();
    let early = allocate(&mut m, owner, 19, &freed);
    m.finish_init(owner).unwrap();
    let by_exit = allocate(&mut m, owner, 31, &freed);
    let _intentional = allocate(&mut m, owner, 63, &freed);
    let free = m.take_free(owner, early).ok().unwrap();
    assert_eq!(
        m.usage(owner),
        Ok(Usage {
            blocks: 3,
            bytes: 113
        })
    );
    let done = free.release();
    assert_eq!(freed.get(), 1);
    m.finish_free(done).unwrap();
    m.begin_exit(owner).unwrap();
    assert_eq!(m.reserve(owner, layout(34)).err(), Some(Error::Phase));
    let done = m.take_free(owner, by_exit).ok().unwrap().release();
    m.finish_free(done).unwrap();
    let work = m.take_reclaim(owner).ok().unwrap();
    assert_eq!(freed.get(), 2);
    assert_eq!(m.begin_init(0), Err(Error::Slot));
    assert_eq!(
        m.usage(owner),
        Ok(Usage {
            blocks: 1,
            bytes: 63
        })
    );
    let done = work.release();
    assert_eq!(freed.get(), 3);
    assert_eq!(m.begin_init(0), Err(Error::Slot));
    assert_eq!(
        m.finish_reclaim(done),
        Ok(Usage {
            blocks: 1,
            bytes: 63
        })
    );
    assert_eq!(m.usage(owner), Err(Error::Owner));
    assert_ne!(m.begin_init(0).unwrap(), owner);
}

#[test]
fn failed_init_uses_reclaim_without_needing_exit_callback() {
    let mut m = M::new(256);
    let count = Rc::new(Cell::new(0));
    let owner = m.begin_init(1).unwrap();
    let _ = allocate(&mut m, owner, 42, &count);
    let _ = allocate(&mut m, owner, 45, &count);
    m.begin_exit(owner).unwrap();
    let done = m.take_reclaim(owner).ok().unwrap().release();
    assert_eq!(
        m.finish_reclaim(done),
        Ok(Usage {
            blocks: 2,
            bytes: 87
        })
    );
    assert_eq!(count.get(), 2);
    assert!(m.begin_init(1).is_ok());
}

#[test]
fn in_flight_allocations_block_publication_and_teardown_then_oom_cancels() {
    let mut m = M::new(24);
    let owner = m.begin_init(0).unwrap();
    let permit = m.reserve(owner, layout(23)).unwrap();
    assert_eq!(m.finish_init(owner), Err(Error::InFlight));
    assert_eq!(m.begin_exit(owner), Err(Error::InFlight));
    assert_eq!(m.reserve(owner, layout(2)).err(), Some(Error::Capacity));
    m.cancel(permit).unwrap();
    assert_eq!(
        m.usage(owner),
        Ok(Usage {
            blocks: 0,
            bytes: 0
        })
    );
    m.finish_init(owner).unwrap();
    m.begin_exit(owner).unwrap();
    let done = m.take_reclaim(owner).ok().unwrap().release();
    assert_eq!(m.finish_reclaim(done), Ok(Usage::default()));
}

#[test]
fn in_flight_free_blocks_exit_and_counts_against_limit() {
    let mut m = M::new(16);
    let count = Rc::new(Cell::new(0));
    let owner = m.begin_init(0).unwrap();
    m.finish_init(owner).unwrap();
    let id = allocate(&mut m, owner, 16, &count);
    let work = m.take_free(owner, id).ok().unwrap();
    assert_eq!(m.begin_exit(owner), Err(Error::InFlight));
    assert_eq!(m.reserve(owner, layout(1)).err(), Some(Error::Capacity));
    assert_eq!(m.take_free(owner, id).err(), Some(Error::Allocation));
    let done = work.release();
    assert_eq!(count.get(), 1);
    assert_eq!(m.begin_exit(owner), Err(Error::InFlight));
    m.finish_free(done).unwrap();
    assert!(m.begin_exit(owner).is_ok());
}

#[test]
fn exit_hook_free_must_finish_before_bulk_reclaim() {
    let mut m = M::new(64);
    let count = Rc::new(Cell::new(0));
    let owner = m.begin_init(0).unwrap();
    m.finish_init(owner).unwrap();
    let id = allocate(&mut m, owner, 16, &count);
    m.begin_exit(owner).unwrap();
    let work = m.take_free(owner, id).ok().unwrap();
    assert_eq!(m.take_reclaim(owner).err(), Some(Error::InFlight));
    m.finish_free(work.release()).unwrap();
    let done = m.take_reclaim(owner).ok().unwrap().release();
    assert_eq!(m.finish_reclaim(done), Ok(Usage::default()));
    assert_eq!(count.get(), 1);
}

#[test]
fn wrong_owner_and_repeated_free_leave_another_modules_bytes_untouched() {
    let mut m = M::new(64);
    let count = Rc::new(Cell::new(0));
    let a = m.begin_init(0).unwrap();
    let b = m.begin_init(1).unwrap();
    let id = allocate(&mut m, a, 17, &count);
    let other = allocate(&mut m, b, 21, &count);
    assert_ne!(id, other);
    assert_eq!(m.take_free(b, id).err(), Some(Error::Allocation));
    assert_eq!(m.take_free(a, other).err(), Some(Error::Allocation));
    assert_eq!(count.get(), 0);
    let work = m.take_free(a, id).ok().unwrap();
    assert_eq!(m.take_free(a, id).err(), Some(Error::Allocation));
    m.finish_free(work.release()).unwrap();
    assert_eq!(m.take_free(a, id).err(), Some(Error::Allocation));
    assert_eq!(
        m.usage(b),
        Ok(Usage {
            blocks: 1,
            bytes: 21
        })
    );
    assert_eq!(count.get(), 1);
}

#[test]
fn stale_module_and_stale_allocation_do_not_gain_authority_after_reuse() {
    let mut m = Ledger::<u64, 1, 1>::new(16);
    let original = m.begin_init(0).unwrap();
    let p = m.reserve(original, layout(16)).unwrap();
    let id = m.commit(p, 0xdead_cafe).unwrap();
    m.begin_exit(original).unwrap();
    let done = m.take_reclaim(original).ok().unwrap().release();
    m.finish_reclaim(done).unwrap();
    let next = m.begin_init(0).unwrap();
    let p = m.reserve(next, layout(16)).unwrap();
    let new_id = m.commit(p, 0xdead_cafe).unwrap(); // same backing identity, different ownership
    assert_ne!(next, original);
    assert_ne!(id, new_id);
    assert_eq!(m.reserve(original, layout(16)).err(), Some(Error::Owner));
    assert_eq!(m.take_free(original, new_id).err(), Some(Error::Owner));
    assert_eq!(m.take_free(next, id).err(), Some(Error::Allocation));
    assert_eq!(
        m.usage(next),
        Ok(Usage {
            blocks: 1,
            bytes: 16
        })
    );
}

#[test]
fn zero_overflow_alignment_and_record_limits_fail_without_changing_counters() {
    let mut m = Ledger::<u64, 1, 2>::new(2 * MAX_REQUEST_BYTES);
    let owner = m.begin_init(0).unwrap();
    assert_eq!(m.reserve(owner, layout(0)).err(), Some(Error::Layout));
    assert_eq!(
        m.reserve(owner, layout(MAX_REQUEST_BYTES + 1)).err(),
        Some(Error::Layout)
    );
    let unacceptable = Layout::from_size_align(1, 2 * MAX_REQUEST_ALIGN).unwrap();
    assert_eq!(m.reserve(owner, unacceptable).err(), Some(Error::Layout));
    assert_eq!(m.usage(owner), Ok(Usage::default()));
    let first = m.reserve(owner, layout(7)).unwrap();
    let second = m.reserve(owner, layout(5)).unwrap();
    assert_eq!(m.reserve(owner, layout(5)).err(), Some(Error::Capacity));
    assert_eq!(
        m.usage(owner),
        Ok(Usage {
            blocks: 2,
            bytes: 12
        })
    );
    m.cancel(first).unwrap();
    m.cancel(second).unwrap();
    assert_eq!(m.usage(owner), Ok(Usage::default()));
}

#[test]
fn dropping_work_without_acknowledgement_does_not_authorize_slot_reuse() {
    let mut m = M::new(32);
    let count = Rc::new(Cell::new(0));
    let owner = m.begin_init(0).unwrap();
    let _ = allocate(&mut m, owner, 17, &count);
    m.begin_exit(owner).unwrap();
    let work = m.take_reclaim(owner).ok().unwrap();
    drop(work);
    assert_eq!(count.get(), 1);
    assert_eq!(m.begin_init(0), Err(Error::Slot));
    assert_eq!(m.take_reclaim(owner).err(), Some(Error::Phase));
}

#[test]
fn fresh_ids_and_totals_hold_across_2048_module_reuses() {
    let freed = Rc::new(Cell::new(0));
    let mut m = M::new(8192);
    let mut max_tag = 0;
    for i in 0..2048 {
        let o = m.begin_init(i % 2).unwrap();
        assert!(o.word() > max_tag);
        assert_eq!(Owner::from_word(o.word()), Some(o));
        let id = allocate(&mut m, o, 1 + i % 256, &freed);
        assert!(id.word() > o.word());
        assert_eq!(Allocation::from_word(id.word()), Some(id));
        max_tag = id.word();
        m.finish_init(o).unwrap();
        m.begin_exit(o).unwrap();
        let done = m.take_reclaim(o).ok().unwrap().release();
        assert_eq!(
            m.finish_reclaim(done),
            Ok(Usage {
                blocks: 1,
                bytes: 1 + i % 256
            })
        );
    }
    assert_eq!(freed.get(), 2048);
    assert_eq!(Owner::from_word(0), None);
    assert_eq!(Allocation::from_word(0), None);
}
