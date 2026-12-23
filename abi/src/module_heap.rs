//! Bounded ledger for the WP9.4 trusted in-kernel module allocator.
//!
//! Use one ledger per boot. Owner and allocation words share a never-reused
//! counter; neither a recycled module slot nor a recycled pointer confers
//! ownership. This is bookkeeping for trusted ring-0 modules, not a sandbox.
//! The caller serializes access, executes backing alloc/drop outside its lock,
//! and must establish module quiescence before calling begin_exit. The ledger
//! additionally refuses exit while *its own* allocations/frees are in flight.

use core::alloc::Layout;
use core::num::NonZeroU64;

pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_REQUEST_ALIGN: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner(NonZeroU64);

impl Owner {
    pub fn from_word(word: u64) -> Option<Self> {
        NonZeroU64::new(word).map(Self)
    }
    pub const fn word(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation(NonZeroU64);

impl Allocation {
    pub fn from_word(word: u64) -> Option<Self> {
        NonZeroU64::new(word).map(Self)
    }
    pub const fn word(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Slot,
    Owner,
    Allocation,
    Phase,
    InFlight,
    Capacity,
    Layout,
    CounterExhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Init,
    Live,
    Exit,
    Reclaim,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub blocks: usize,
    pub bytes: usize,
}

#[must_use = "complete with commit or cancel; abandoning it deliberately blocks unload"]
pub struct Reservation {
    owner: Owner,
    id: Allocation,
    layout: Layout,
}

impl Reservation {
    pub fn layout(&self) -> Layout {
        self.layout
    }
}

#[must_use = "release backing allocation outside the ledger lock, then acknowledge"]
pub struct FreeWork<T> {
    owner: Owner,
    layout: Layout,
    backing: T,
}

#[must_use = "acknowledge the finished free in its ledger"]
pub struct FreeDone {
    owner: Owner,
    layout: Layout,
}

impl<T> FreeWork<T> {
    pub fn release(self) -> FreeDone {
        let Self {
            owner,
            layout,
            backing,
        } = self;
        drop(backing);
        FreeDone { owner, layout }
    }
}

#[must_use = "release backing allocations outside the ledger lock, then acknowledge"]
pub struct ReclaimWork<T, const N: usize> {
    owner: Owner,
    totals: Usage,
    records: [Record<T>; N],
}

#[must_use = "acknowledge finished reclaim before reusing the module slot"]
pub struct ReclaimDone {
    owner: Owner,
    totals: Usage,
}

impl<T, const N: usize> ReclaimWork<T, N> {
    pub fn release(self) -> ReclaimDone {
        let Self {
            owner,
            totals,
            records,
        } = self;
        drop(records);
        ReclaimDone { owner, totals }
    }
}

enum Record<T> {
    Empty,
    Pending {
        id: Allocation,
        layout: Layout,
    },
    Live {
        id: Allocation,
        layout: Layout,
        backing: T,
    },
}

struct Slot<T, const N: usize> {
    owner: Option<Owner>,
    phase: Phase,
    usage: Usage,
    pending_alloc: usize,
    pending_free: usize,
    records: [Record<T>; N],
}

impl<T, const N: usize> Slot<T, N> {
    const fn new() -> Self {
        Self {
            owner: None,
            phase: Phase::Init,
            usage: Usage {
                blocks: 0,
                bytes: 0,
            },
            pending_alloc: 0,
            pending_free: 0,
            records: [const { Record::Empty }; N],
        }
    }

    fn quiescent(&self) -> Result<(), Error> {
        (self.pending_alloc == 0 && self.pending_free == 0)
            .then_some(())
            .ok_or(Error::InFlight)
    }

    fn pending_record(&self, permit: &Reservation) -> Result<usize, Error> {
        self.records
            .iter()
            .position(|record| {
                matches!(record,
                    Record::Pending { id, layout } if *id == permit.id && *layout == permit.layout
                )
            })
            .ok_or(Error::Allocation)
    }

    fn subtract(&mut self, layout: Layout) {
        self.usage.bytes -= layout.size();
        self.usage.blocks -= 1;
    }
}

/// Backing T owns the actual allocation and stores its canonical Layout for Drop.
/// Reserve first, allocate via the agreed allocator with exactly Reservation::layout,
/// then commit or cancel. An uncommitted allocation is never returned to module code.
pub struct Ledger<T, const S: usize, const N: usize> {
    next: u64,
    per_owner_bytes: usize,
    slots: [Slot<T, N>; S],
}

impl<T, const S: usize, const N: usize> Ledger<T, S, N> {
    pub const fn new(per_owner_bytes: usize) -> Self {
        Self {
            next: 1,
            per_owner_bytes,
            slots: [const { Slot::new() }; S],
        }
    }

    fn id(&mut self) -> Result<NonZeroU64, Error> {
        let id = NonZeroU64::new(self.next).ok_or(Error::CounterExhausted)?;
        self.next = self.next.checked_add(1).ok_or(Error::CounterExhausted)?;
        Ok(id)
    }

    fn slot(&self, owner: Owner) -> Result<usize, Error> {
        self.slots
            .iter()
            .position(|s| s.owner == Some(owner))
            .ok_or(Error::Owner)
    }

    pub fn begin_init(&mut self, slot: usize) -> Result<Owner, Error> {
        let s = self.slots.get(slot).ok_or(Error::Slot)?;
        if s.owner.is_some() {
            return Err(Error::Slot);
        }
        let owner = Owner(self.id()?);
        self.slots[slot].owner = Some(owner);
        Ok(owner)
    }

    pub fn finish_init(&mut self, owner: Owner) -> Result<(), Error> {
        let i = self.slot(owner)?;
        let s = &mut self.slots[i];
        if s.phase != Phase::Init {
            return Err(Error::Phase);
        }
        s.quiescent()?;
        s.phase = Phase::Live;
        Ok(())
    }

    pub fn reserve(&mut self, owner: Owner, layout: Layout) -> Result<Reservation, Error> {
        if layout.size() == 0
            || layout.size() > MAX_REQUEST_BYTES
            || layout.align() > MAX_REQUEST_ALIGN
        {
            return Err(Error::Layout);
        }
        let slot = self.slot(owner)?;
        let s = &self.slots[slot];
        if !matches!(s.phase, Phase::Init | Phase::Live) {
            return Err(Error::Phase);
        }
        let bytes = s
            .usage
            .bytes
            .checked_add(layout.size())
            .ok_or(Error::Capacity)?;
        if s.usage.blocks >= N || bytes > self.per_owner_bytes {
            return Err(Error::Capacity);
        }
        let record = s
            .records
            .iter()
            .position(|e| matches!(e, Record::Empty))
            .ok_or(Error::Capacity)?;
        let id = Allocation(self.id()?);
        let s = &mut self.slots[slot];
        s.records[record] = Record::Pending { id, layout };
        s.usage.blocks += 1;
        s.usage.bytes = bytes;
        s.pending_alloc += 1;
        Ok(Reservation { owner, id, layout })
    }

    pub fn cancel(&mut self, permit: Reservation) -> Result<(), Error> {
        let i = self.slot(permit.owner)?;
        let s = &mut self.slots[i];
        let r = s.pending_record(&permit)?;
        s.records[r] = Record::Empty;
        s.pending_alloc -= 1;
        s.subtract(permit.layout);
        Ok(())
    }

    /// On rejection ownership stays with the caller; never drop T under the ledger lock.
    pub fn commit(&mut self, permit: Reservation, backing: T) -> Result<Allocation, (Error, T)> {
        let i = match self.slot(permit.owner) {
            Ok(i) => i,
            Err(e) => return Err((e, backing)),
        };
        let s = &mut self.slots[i];
        let r = match s.pending_record(&permit) {
            Ok(r) => r,
            Err(e) => return Err((e, backing)),
        };
        s.records[r] = Record::Live {
            id: permit.id,
            layout: permit.layout,
            backing,
        };
        s.pending_alloc -= 1;
        Ok(permit.id)
    }

    pub fn take_free(&mut self, owner: Owner, id: Allocation) -> Result<FreeWork<T>, Error> {
        let i = self.slot(owner)?;
        let s = &mut self.slots[i];
        if s.phase == Phase::Reclaim {
            return Err(Error::Phase);
        }
        let r = s
            .records
            .iter()
            .position(|record| {
                matches!(record,
                    Record::Live { id: current, .. } if *current == id
                )
            })
            .ok_or(Error::Allocation)?;
        let Record::Live {
            layout, backing, ..
        } = core::mem::replace(&mut s.records[r], Record::Empty)
        else {
            unreachable!("matched live record")
        };
        s.pending_free += 1;
        Ok(FreeWork {
            owner,
            layout,
            backing,
        })
    }

    pub fn finish_free(&mut self, done: FreeDone) -> Result<(), Error> {
        let i = self.slot(done.owner)?;
        let s = &mut self.slots[i];
        if s.pending_free == 0 {
            return Err(Error::InFlight);
        }
        s.pending_free -= 1;
        s.subtract(done.layout);
        Ok(())
    }

    /// Call only after the external user/callback quiescence gate. Pending
    /// reservations/frees are checked here but cannot prove guest frames safe.
    /// Init failure uses the same path; caller need not execute an exit hook.
    pub fn begin_exit(&mut self, owner: Owner) -> Result<(), Error> {
        let i = self.slot(owner)?;
        let s = &mut self.slots[i];
        if !matches!(s.phase, Phase::Init | Phase::Live) {
            return Err(Error::Phase);
        }
        s.quiescent()?;
        s.phase = Phase::Exit;
        Ok(())
    }

    /// After exit callback (which may free but not allocate). Transfer all live
    /// records, so potentially taking the allocator lock never nests with LKM.
    pub fn take_reclaim(&mut self, owner: Owner) -> Result<ReclaimWork<T, N>, Error> {
        let i = self.slot(owner)?;
        let s = &mut self.slots[i];
        if s.phase != Phase::Exit {
            return Err(Error::Phase);
        }
        s.quiescent()?;
        s.phase = Phase::Reclaim;
        let records = core::mem::replace(&mut s.records, [const { Record::Empty }; N]);
        Ok(ReclaimWork {
            owner,
            totals: s.usage,
            records,
        })
    }

    pub fn finish_reclaim(&mut self, done: ReclaimDone) -> Result<Usage, Error> {
        let i = self.slot(done.owner)?;
        let s = &mut self.slots[i];
        if s.phase != Phase::Reclaim || s.usage != done.totals {
            return Err(Error::Phase);
        }
        *s = Slot::new();
        Ok(done.totals)
    }

    /// Includes reserved and in-flight deallocation bytes until acknowledged.
    pub fn usage(&self, owner: Owner) -> Result<Usage, Error> {
        Ok(self.slots[self.slot(owner)?].usage)
    }
}
