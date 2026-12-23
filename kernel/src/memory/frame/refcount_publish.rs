//! WP13.1 Live-only publication probe. No globals or startup/heap binding.
//! Operates on opt-in, caller-owned locks and a fallible scratch-buffer provider.
use super::{FrameAllocator, PAGE_SIZE, Span};
use crate::{live_wire::ptree::MAX_DIRECT, sync::SpinLock};
use core::{alloc::Layout, sync::atomic::{AtomicU32, Ordering}};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EpochGeometry {
    epoch: u64,
    frames: u64,
    used_words: usize,
    eligible_words: usize,
    bitmaps: [Span; 2],
}

impl EpochGeometry {
    fn capture(a: &FrameAllocator) -> Self {
        Self {
            epoch: a.ownership.epoch,
            frames: a.total_frames,
            used_words: a.words,
            eligible_words: a.ownership.words,
            bitmaps: a.ownership.bitmap_spans,
        }
    }

    fn request(self) -> Result<Request, Fault> {
        if self.epoch == 0 || self.frames == 0 || self.frames > MAX_DIRECT / PAGE_SIZE {
            return Err(Fault::Geometry);
        }
        let words = usize::try_from(self.frames.div_ceil(64)).map_err(|_| Fault::Geometry)?;
        if self.used_words != words || self.eligible_words != words {
            return Err(Fault::Geometry);
        }
        let entries = usize::try_from(self.frames).map_err(|_| Fault::Geometry)?;
        let layout = Layout::array::<AtomicU32>(entries).map_err(|_| Fault::Geometry)?;
        Ok(Request { entries, layout })
    }
}

/// Caller-side readiness/allowed contiguous request budget, not an actual Heap check.
#[derive(Clone, Copy)]
pub(super) enum Admission {
    NotReady,
    Ready { budget: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Request {
    pub entries: usize,
    pub layout: Layout,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Init {
    Published,
    Already,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Fault {
    NoFrameAllocator,
    HeapNotQualified,
    Geometry,
    Budget,
    Oom,
    BufferLength,
    StaleGeometryOrEpoch,
    OtherLedgerPresent,
}

pub(super) struct AllocationFailed;

struct Ledger<B> {
    geometry: EpochGeometry,
    buffer: B,
}

/// Separate one-shot candidate slot. Never the live COW REF_COUNTS Vec.
pub(super) struct RefCountSlot<B>(Option<Ledger<B>>);

impl<B> RefCountSlot<B> {
    pub const fn empty() -> Self { Self(None) }

    fn current(&self, stamp: EpochGeometry) -> Result<bool, Fault> {
        match self.0.as_ref() {
            None => Ok(false),
            Some(l) if l.geometry == stamp => Ok(true),
            Some(_) => Err(Fault::OtherLedgerPresent),
        }
    }
}

fn snapshot<B>(
    frames: &SpinLock<Option<FrameAllocator>>,
    refs: &SpinLock<RefCountSlot<B>>,
) -> Result<(EpochGeometry, bool), Fault> {
    let owned_frames = frames.lock();
    let live = owned_frames.as_ref().ok_or(Fault::NoFrameAllocator)?;
    let stamp = EpochGeometry::capture(live);
    let refs = refs.lock();
    Ok((stamp, refs.current(stamp)?))
}

pub(super) fn publish<B: AsMut<[AtomicU32]>>(
    frames: &SpinLock<Option<FrameAllocator>>,
    refs: &SpinLock<RefCountSlot<B>>,
    admission: Admission,
    allocate: impl FnOnce(Request) -> Result<B, AllocationFailed>,
) -> Result<Init, Fault> {
    let (observed, already) = snapshot(frames, refs)?;
    if already {
        return Ok(Init::Already);
    }
    let request = observed.request()?;
    let Admission::Ready { budget } = admission else {
        return Err(Fault::HeapNotQualified);
    };
    if request.layout.size() > budget {
        return Err(Fault::Budget);
    }

    // Preparation can grow a heap (which can legitimately enter FRAMES).
    // No guards from snapshot survive this point. Scratch ownership lives
    // OUTSIDE the commit scope, including on mismatch and Already.
    let mut buffer = allocate(request).map_err(|_| Fault::Oom)?;
    let cells = buffer.as_mut();
    if cells.len() != request.entries {
        return Err(Fault::BufferLength);
    }
    for cell in cells {
        cell.store(0, Ordering::Relaxed);
    }

    let (result, unused) = commit(frames, refs, observed, buffer);
    drop(unused);
    result
}

fn commit<B>(
    frames: &SpinLock<Option<FrameAllocator>>,
    refs: &SpinLock<RefCountSlot<B>>,
    observed: EpochGeometry,
    buffer: B,
) -> (Result<Init, Fault>, Option<B>) {
    let held_frames = frames.lock();
    let now = held_frames.as_ref().map(EpochGeometry::capture);
    let mut held_refs = refs.lock();
    if now != Some(observed) {
        return (Err(Fault::StaleGeometryOrEpoch), Some(buffer));
    }
    match held_refs.current(observed) {
        Ok(true) => (Ok(Init::Already), Some(buffer)),
        Err(err) => (Err(err), Some(buffer)),
        Ok(false) => {
            // The slot is empty under both guards; never drop old storage here.
            held_refs.0 = Some(Ledger { geometry: observed, buffer });
            (Ok(Init::Published), None)
        }
    }
    // Return the unused buffer, if any. REF_COUNTS then FRAMES unlock here,
    // before the caller can call Drop or any other allocator operation.
}

#[cfg(test)]
#[path = "refcount_publish_cases.rs"]
mod tests;
