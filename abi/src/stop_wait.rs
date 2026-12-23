//! Bounded acknowledgement wait for a single immutable target roster.
//! A successful receipt must remain true until the owner ends this phase.
use crate::cpuset::CpuSet;

pub struct Deadline { end: u64, previous: u64 }
impl Deadline {
    pub fn from_ticks(now: u64, limit: u64) -> Option<Self> {
        if limit == 0 { return None; }
        Some(Self { end: now.checked_add(limit)?, previous: now })
    }

    /// Missing or regressing readings invalidate an already-adopted deadline.
    pub fn ongoing(&mut self, now: Option<u64>) -> bool {
        let Some(now) = now else { return false; };
        if now < self.previous || now >= self.end { return false; }
        self.previous = now;
        true
    }
}

pub enum ClockDeadline { Unavailable, Timed(Deadline), Invalid }
impl ClockDeadline {
    pub fn new(limit: Option<u64>, now: Option<u64>) -> Self {
        match limit {
            None => Self::Unavailable,
            Some(limit) => now.and_then(|now| Deadline::from_ticks(now, limit))
                .map_or(Self::Invalid, Self::Timed),
        }
    }

    pub fn ongoing(&mut self, now: impl FnOnce() -> Option<u64>) -> bool {
        match self {
            Self::Unavailable => true,
            Self::Timed(deadline) => deadline.ongoing(now()),
            Self::Invalid => false,
        }
    }
}

pub fn wait_monotonic(targets: &CpuSet, budget: u64, received: impl FnMut(u32) -> bool) -> bool {
    wait_monotonic_until(targets, budget, received, || true)
}

pub fn wait_monotonic_until(
    targets: &CpuSet, budget: u64, mut received: impl FnMut(u32) -> bool,
    mut ongoing: impl FnMut() -> bool,
) -> bool {
    let mut remaining = budget;
    for slot in targets.iter() {
        loop {
            if remaining == 0 || (remaining & 1023 == 0 && !ongoing()) { return false; }
            remaining -= 1;
            // Do not accept a last-minute receipt after the sampled deadline.
            if received(slot) { if !ongoing() { return false; } break; }
            core::hint::spin_loop();
        }
    }
    true
}
