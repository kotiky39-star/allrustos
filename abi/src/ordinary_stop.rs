//! A single-owner ordinary STOP rendezvous. The transport must dispatch at
//! most one fixed IPI per armed target; only an EOI-complete generation can
//! be reused. Uncertain delivery permanently disables further rendezvous.
use crate::cpuset::{slot_index, CpuSet, CAPACITY};
use core::sync::atomic::{AtomicU64, Ordering};

const IDLE: u64 = 0;
const PREPARE: u64 = 1;
const WAIT: u64 = 2;
const RELEASE: u64 = 3;
const POISON: u64 = 4;
const PHASE: u64 = 7;

#[derive(Clone, Copy)]
pub struct Ticket(u64);
pub struct OrdinaryStop {
    state: AtomicU64,
    slots: [AtomicU64; CAPACITY],
}
impl OrdinaryStop {
    pub const fn new() -> Self {
        Self { state: AtomicU64::new(0), slots: [const { AtomicU64::new(0) }; CAPACITY] }
    }

    pub fn begin(&self, targets: &CpuSet) -> Option<Ticket> {
        let old = self.state.load(Ordering::Acquire);
        if old & PHASE != IDLE { return None; }
        let Some(generation) = old.checked_add(8) else {
            let _ = self.state.compare_exchange(old, old | POISON, Ordering::AcqRel, Ordering::Acquire);
            return None;
        };
        self.state.compare_exchange(old, generation | PREPARE, Ordering::AcqRel, Ordering::Acquire).ok()?;
        for slot in targets.iter() {
            self.slots[slot as usize].store(generation | 1, Ordering::Relaxed);
        }
        self.state.store(generation | WAIT, Ordering::Release);
        Some(Ticket(generation))
    }

    /// The handler owns its payload only after this CAS. Unarmed, aborted
    /// and duplicate deliveries cannot publish a receipt.
    pub fn claim(&self, slot: u32) -> Option<Ticket> {
        let i = slot_index(slot, CAPACITY)?;
        let state = self.state.load(Ordering::Acquire);
        if state & PHASE != WAIT { return None; }
        let generation = state & !PHASE;
        self.slots[i].compare_exchange(generation | 1, generation | 2,
            Ordering::AcqRel, Ordering::Acquire).ok()?;
        Some(Ticket(generation))
    }

    pub fn park(&self, slot: u32, ticket: Ticket) -> bool {
        self.advance(slot, ticket, 2, 3)
    }

    pub fn wait_parked(&self, ticket: Ticket, targets: &CpuSet, budget: u64) -> bool {
        self.wait_parked_until(ticket, targets, budget, || true)
    }

    pub fn wait_parked_until(&self, ticket: Ticket, targets: &CpuSet, budget: u64,
                             ongoing: impl FnMut() -> bool) -> bool {
        self.wait_at(ticket, targets, budget, WAIT, 3, ongoing)
    }

    pub fn wait_departed_until(&self, ticket: Ticket, targets: &CpuSet, budget: u64,
                               ongoing: impl FnMut() -> bool) -> bool {
        self.wait_at(ticket, targets, budget, RELEASE, 4, ongoing)
    }

    fn wait_at(&self, ticket: Ticket, targets: &CpuSet, budget: u64,
               state: u64, receipt: u64, ongoing: impl FnMut() -> bool) -> bool {
        // Only the owner writes global phase. It does not transition during
        // this wait, so each observed per-slot receipt remains valid.
        if self.state.load(Ordering::Acquire) != ticket.0 | state { return false; }
        crate::stop_wait::wait_monotonic_until(targets, budget, |slot| {
            self.slots[slot as usize].load(Ordering::Acquire) == ticket.0 | receipt
        }, ongoing)
    }

    pub fn all_parked(&self, ticket: Ticket, targets: &CpuSet) -> bool {
        self.state.load(Ordering::Acquire) == ticket.0 | WAIT && self.all_at(targets, ticket, 3)
    }

    pub fn release(&self, ticket: Ticket, targets: &CpuSet) -> bool {
        self.all_parked(ticket, targets) &&
            self.state.compare_exchange(ticket.0 | WAIT, ticket.0 | RELEASE,
                Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub fn poison(&self, ticket: Ticket) {
        for phase in [WAIT, RELEASE] {
            if self.state.compare_exchange(ticket.0 | phase, ticket.0 | POISON,
                Ordering::AcqRel, Ordering::Acquire).is_ok() { break; }
        }
    }

    /// True only after the owner has explicitly released or cancelled.
    pub fn may_leave(&self, ticket: Ticket) -> bool {
        let state = self.state.load(Ordering::Acquire);
        state == ticket.0 | RELEASE || state == ticket.0 | POISON
    }

    pub fn committed(&self, ticket: Ticket) -> bool {
        self.state.load(Ordering::Acquire) == ticket.0 | RELEASE
    }

    pub fn parked(&self, slot: u32) -> bool {
        let Some(i) = slot_index(slot, CAPACITY) else { return false; };
        let state = self.state.load(Ordering::Acquire);
        state & PHASE == WAIT &&
            self.slots[i].load(Ordering::Acquire) == (state & !PHASE) | 3
    }

    /// Caller publishes this only after serialization, probe and LAPIC EOI.
    pub fn departed(&self, slot: u32, ticket: Ticket) -> bool {
        self.may_leave(ticket) && self.advance(slot, ticket, 3, 4)
    }

    pub fn all_departed(&self, ticket: Ticket, targets: &CpuSet) -> bool {
        self.state.load(Ordering::Acquire) == ticket.0 | RELEASE && self.all_at(targets, ticket, 4)
    }

    pub fn finish(&self, ticket: Ticket, targets: &CpuSet) -> bool {
        self.all_departed(ticket, targets) &&
            self.state.compare_exchange(ticket.0 | RELEASE, ticket.0,
                Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    fn all_at(&self, targets: &CpuSet, ticket: Ticket, phase: u64) -> bool {
        targets.iter().all(|slot| self.slots[slot as usize].load(Ordering::Acquire) == ticket.0 | phase)
    }

    fn advance(&self, slot: u32, ticket: Ticket, from: u64, to: u64) -> bool {
        let Some(i) = slot_index(slot, CAPACITY) else { return false; };
        self.slots[i].compare_exchange(ticket.0 | from, ticket.0 | to,
            Ordering::AcqRel, Ordering::Acquire).is_ok()
    }
}
