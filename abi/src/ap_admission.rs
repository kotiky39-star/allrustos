//! Fixed-size offline plan. Firmware hardware IDs are not logical indexes.
use crate::cpuset::CAPACITY;
use core::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct FirmwareCpus {
    ids: [u32; CAPACITY],
    len: usize,
    pub truncated: bool,
}
impl Default for FirmwareCpus {
    fn default() -> Self { Self { ids: [0; CAPACITY], len: 0, truncated: false } }
}
impl FirmwareCpus {
    pub fn record(&mut self, id: u32) {
        if id == u32::MAX || self.as_slice().contains(&id) { return; }
        if self.len == CAPACITY { self.truncated = true; return; }
        self.ids[self.len] = id;
        self.len += 1;
    }
    pub fn as_slice(&self) -> &[u32] { &self.ids[..self.len] }
    pub fn plan(&self, bsp: u32, capacity: usize, accepts: impl Fn(u32)->bool) -> Self {
        let mut plan = Self::default();
        if capacity == 0 || !accepts(bsp) || bsp == u32::MAX { return plan; }
        plan.record(bsp);
        let mut ordered = self.ids;
        let ordered = &mut ordered[..self.len];
        ordered.sort_unstable();
        for &id in ordered.iter() {
            if id == bsp || !accepts(id) { continue; }
            if plan.len == capacity.min(CAPACITY) { plan.truncated = true; break; }
            plan.record(id);
        }
        plan
    }
}

pub const EMPTY: u32 = 0;
pub const STARTING: u32 = 1;
pub const ARMED: u32 = 2;
pub const ADMITTED: u32 = 3;
pub const FAILED: u32 = 4;
pub const EXPIRED: u32 = 5;

pub fn advance(state: &AtomicU32, from: u32, to: u32) -> bool {
    state.compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire).is_ok()
}

/// Both receipts must refer to this immutable slot's own ISR counters and be
/// newer than the snapshots taken before INIT. Issuance alone is not delivery.
pub fn admit(state: &AtomicU32, sent: bool, old: (u64,u64), new: (u64,u64)) -> bool {
    sent && old.0 != new.0 && old.1 != new.1 && advance(state, ARMED, ADMITTED)
}
