//! One terminal stop epoch, isolated from the reusable ordinary rendezvous.
use crate::cpuset::{slot_index, CpuSet, CAPACITY};
use core::sync::atomic::{AtomicU16, AtomicU8, Ordering};

const INITIAL: u8 = 0;
const PREPARING: u8 = 1;
const ACTIVE: u8 = 2;
const TARGET: u8 = 1;
const SAMPLE: u8 = 2;
const ENTERED: u8 = 3;
const NMI: u8 = 4;
const SAMPLE_NMI: u8 = 5;
const STOPPED: u8 = 6;
const SAMPLE_STOPPED: u8 = 7;
const UNSAFE_STOPPED: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cooperative { Unrelated, ParkForSample, Halt }
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Evidence { Pending, Safe { acknowledged: u32, sampled: bool }, Unsafe }

pub struct TerminalStop {
    state: AtomicU8,
    count: AtomicU16,
    slots: [AtomicU8; CAPACITY],
}
impl TerminalStop {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(INITIAL), count: AtomicU16::new(0), slots: [const { AtomicU8::new(0) }; CAPACITY] }
    }

    pub fn publish(&self, targets: &CpuSet, sample: Option<u32>) -> bool {
        if sample.is_some_and(|s| !targets.contains(s)) ||
            self.state.compare_exchange(INITIAL, PREPARING, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return false;
        }
        for slot in targets.iter() {
            self.slots[slot as usize].store(if sample == Some(slot) { SAMPLE } else { TARGET }, Ordering::Relaxed);
        }
        self.count.store(targets.iter().count() as u16, Ordering::Relaxed);
        self.state.store(ACTIVE, Ordering::Release);
        true
    }

    pub fn has_targets(&self) -> bool {
        self.state.load(Ordering::Acquire) == ACTIVE && self.count.load(Ordering::Relaxed) != 0
    }

    fn cell(&self, slot: u32) -> Option<&AtomicU8> {
        if self.state.load(Ordering::Acquire) != ACTIVE { return None; }
        Some(&self.slots[slot_index(slot, CAPACITY)?])
    }

    pub fn contains(&self, slot: u32) -> bool {
        self.cell(slot).is_some_and(|c| c.load(Ordering::Relaxed) != 0)
    }

    /// The caller has sent EOI and must never resume on either positive outcome.
    pub fn cooperative(&self, slot: u32) -> Cooperative {
        let Some(cell) = self.cell(slot) else { return Cooperative::Unrelated; };
        let mut old = cell.load(Ordering::Acquire);
        loop {
            let (next, answer) = match old {
                TARGET | NMI => (STOPPED, Cooperative::Halt),
                SAMPLE => (ENTERED, Cooperative::ParkForSample),
                0 => return Cooperative::Unrelated,
                _ => return Cooperative::Halt,
            };
            match cell.compare_exchange(old, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return answer,
                Err(now) => old = now,
            }
        }
    }

    /// A temporary sample park is enough to start NMI fallback, not to
    /// authorize disk I/O or to count the peer as terminally stopped.
    pub fn all_reached(&self, targets: &CpuSet) -> bool {
        targets.iter().all(|slot| self.cell(slot).is_some_and(|cell|
            matches!(cell.load(Ordering::Acquire), ENTERED | STOPPED | SAMPLE_STOPPED | UNSAFE_STOPPED)))
    }

    pub fn wait_reached(&self, targets: &CpuSet, budget: u64) -> bool {
        if self.state.load(Ordering::Acquire) != ACTIVE { return false; }
        crate::stop_wait::wait_monotonic(targets, budget, |slot| {
            matches!(self.slots[slot as usize].load(Ordering::Acquire),
                     ENTERED | SAMPLE_NMI | STOPPED | SAMPLE_STOPPED | UNSAFE_STOPPED)
        })
    }

    pub fn wait_terminal(&self, targets: &CpuSet, budget: u64) -> bool {
        self.wait_terminal_until(targets, budget, || true)
    }

    pub fn wait_terminal_until(&self, targets: &CpuSet, budget: u64,
                               ongoing: impl FnMut() -> bool) -> bool {
        if self.state.load(Ordering::Acquire) != ACTIVE { return false; }
        crate::stop_wait::wait_monotonic_until(targets, budget, |slot| {
            matches!(self.slots[slot as usize].load(Ordering::Acquire),
                     STOPPED | SAMPLE_STOPPED | UNSAFE_STOPPED)
        }, ongoing)
    }

    /// Arm one fallback for a pending peer, before dispatch. Not rearmable.
    pub fn arm_nmi(&self, slot: u32) -> bool {
        let Some(cell) = self.cell(slot) else { return false; };
        let mut old = cell.load(Ordering::Acquire);
        loop {
            let next = match old { TARGET | SAMPLE => NMI, ENTERED => SAMPLE_NMI, _ => return false };
            match cell.compare_exchange(old, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => old = now,
            }
        }
    }

    /// An NMI carries no sender/epoch; only a published, fallback-armed peer
    /// can claim the one terminal transition. The caller must halt on success.
    /// Safe sampling additionally requires prior cooperative entry and IF=0.
    pub fn acknowledge_nmi(&self, slot: u32, interrupts_masked: bool) -> bool {
        let Some(cell) = self.cell(slot) else { return false; };
        let old = cell.load(Ordering::Acquire);
        let next = match old {
            NMI => UNSAFE_STOPPED,
            SAMPLE_NMI if interrupts_masked => SAMPLE_STOPPED,
            SAMPLE_NMI => UNSAFE_STOPPED,
            _ => return false,
        };
        cell.compare_exchange(old, next, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    pub fn evidence(&self, targets: &CpuSet) -> Evidence {
        if self.state.load(Ordering::Acquire) != ACTIVE { return Evidence::Pending; }
        let mut acknowledged = 0;
        let mut sampled = false;
        let mut unsafe_stop = false;
        for slot in targets.iter() {
            match self.slots[slot as usize].load(Ordering::Acquire) {
                STOPPED => acknowledged += 1,
                SAMPLE_STOPPED => { acknowledged += 1; sampled = true; }
                UNSAFE_STOPPED => { acknowledged += 1; unsafe_stop = true; }
                _ => return Evidence::Pending,
            }
        }
        if self.count.load(Ordering::Relaxed) as u32 != acknowledged { return Evidence::Pending; }
        if unsafe_stop { Evidence::Unsafe } else { Evidence::Safe { acknowledged, sampled } }
    }
}
