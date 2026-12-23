//! Live-only allocator ownership. This module has no caller from the Live entry.
use core::sync::atomic::{AtomicU64, Ordering};
use crate::live_wire::{Span, packet::VerifiedFrameMap, ptree::MAX_ARENA_PAGES};
use crate::sync::SpinLockGuard;
use super::{FRAMES, FrameAllocator, LOW_RESERVED, PAGE_SIZE, REF_COUNTS, phys_to_virt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LiveFrameError {
    NotInitialized,
    AlreadyInitialized,
    EpochExhausted,
    Geometry,
    NoBitmapStorage,
    Unmanaged,
    NotAllocated,
    FinalPinned,
    FinalAlreadyReserved,
    NoFinalRun,
    WrongRoot,
    ForeignToken,
    DamagedReservation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pin {
    epoch: u64,
    pages: Span,
}

#[must_use = "the final CR3 arena stays pinned for the whole Live epoch"]
pub(crate) struct FinalCr3Frames {
    pin: Pin,
}

/// Describes regions for an independent future mapping proof, not another owner.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub(crate) struct FinalCr3Layout {
    pub tables: Span,
    pub used_bitmap: Span,
    pub eligible_bitmap: Span,
}

// No Drop transition. The token can be moved but not replicated, reconstructed
// from a raw PA, or used to make the frame available to any other owner.
impl FinalCr3Frames {
    pub(crate) fn checked_span(&self, claimed_cr3: u64) -> Result<Span, LiveFrameError> {
        Ok(self.checked_layout(claimed_cr3)?.tables)
    }

    pub(crate) fn checked_layout(&self, claimed_cr3: u64) -> Result<FinalCr3Layout, LiveFrameError> {
        if claimed_cr3 != self.pin.pages.start() {
            return Err(LiveFrameError::WrongRoot);
        }
        let guard = FRAMES.lock();
        let a = guard.as_ref().ok_or(LiveFrameError::NotInitialized)?;
        if a.ownership.final_pin != Some(self.pin) || a.ownership.epoch != self.pin.epoch {
            return Err(LiveFrameError::ForeignToken);
        }
        let refs = REF_COUNTS.lock();
        let first = self.pin.pages.start() / PAGE_SIZE;
        let end = self.pin.pages.end() / PAGE_SIZE;
        if (first..end).any(|f| f >= a.total_frames || !a.ownership.managed(f) || !a.is_used(f) ||
            refs.get(f as usize).is_some_and(|c| c.load(Ordering::Acquire) != 0))
        {
            return Err(LiveFrameError::DamagedReservation);
        }
        let [used_bitmap,eligible_bitmap]=a.ownership.bitmap_spans;
        Ok(FinalCr3Layout{tables:self.pin.pages,used_bitmap,eligible_bitmap})
    }
}

pub(super) struct State {
    // Owned by the same allocator; never handed out by it. Only initialization
    // writes eligibility. Thereafter all access is checked by the frame lock.
    allowed: *const u64,
    words: usize,
    bitmap_spans: [Span;2],
    epoch: u64,
    final_pin: Option<Pin>,
}
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

impl State {
    fn pin_range(&self) -> Option<(u64,u64)> {
        self.final_pin.map(|pin| (pin.pages.start()/PAGE_SIZE, pin.pages.end()/PAGE_SIZE))
    }

    fn pinned(&self, frame: u64) -> bool {
        self.pin_range().is_some_and(|(lo,hi)| (lo..hi).contains(&frame))
    }

    fn allowed_word(&self, index: usize) -> u64 {
        // SAFETY: this storage is permanently excluded from admission. The
        // physical map is typed and bounds were checked before initializing it.
        if index < self.words { unsafe { self.allowed.add(index).read() } } else { 0 }
    }

    fn managed(&self, frame: u64) -> bool {
        self.allowed_word((frame/64) as usize) & (1u64 << (frame%64)) != 0
    }

    pub(super) fn ordinary_frame(&self, frame: u64) -> bool {
        self.managed(frame) && !self.pinned(frame)
    }

    pub(super) fn ordinary_word(&self, index: usize) -> u64 {
        let eligible = self.allowed_word(index);
        let Some((lo,hi)) = self.pin_range() else { return eligible };
        let start = index as u64 * 64;
        let lo = lo.saturating_sub(start).min(64);
        let hi = hi.saturating_sub(start).min(64);
        if hi <= lo {
            return eligible;
        }
        let take_out = (u64::MAX << lo) & (u64::MAX >> (64-hi));
        eligible & !take_out
    }

    fn permit_ordinary(&self, frame: u64) -> Result<(), LiveFrameError> {
        if self.pinned(frame) { return Err(LiveFrameError::FinalPinned); }
        if !self.managed(frame) { return Err(LiveFrameError::Unmanaged); }
        Ok(())
    }
}

fn storage_words(frames: u64) -> Result<(usize,u64), LiveFrameError> {
    let words = frames.div_ceil(64);
    if words == 0 { return Err(LiveFrameError::Geometry); }
    let bytes = words.checked_mul(8).ok_or(LiveFrameError::Geometry)?;
    // Both maps are page-separated, so a future root can make the immutable
    // eligibility alias RO+NX without write-protecting the ordinary used map.
    Ok((usize::try_from(words).map_err(|_| LiveFrameError::Geometry)?,bytes.div_ceil(PAGE_SIZE)))
}

/// # Safety
/// The verified map comes from the current exact Live handoff, the
/// running CR3 exposes the admitted Conventional spans as writable RAM under
/// phys_to_virt, only the BSP is active, and the early fault/NMI gate has
/// already been qualified and installed. This host-only change does not wire
/// any such runtime caller. A verified byte map alone cannot prove those facts.
pub(crate) unsafe fn init_live_allocator(proof: VerifiedFrameMap<'_>) -> Result<(), LiveFrameError> {
    let mut slot = FRAMES.lock();
    if slot.is_some() { return Err(LiveFrameError::AlreadyInitialized); }
    let ceiling = proof.conventional_end();
    let total_frames = ceiling / PAGE_SIZE;
    let (words, bitmap_pages) = storage_words(total_frames)?;
    let storage_pages=bitmap_pages.checked_mul(2).ok_or(LiveFrameError::Geometry)?;
    let storage_len=storage_pages.checked_mul(PAGE_SIZE).ok_or(LiveFrameError::Geometry)?;
    let storage_pa = proof.admitted().find_map(|s| {
        let start = s.start().max(LOW_RESERVED);
        if s.end().checked_sub(start)? < storage_len { return None; }
        Some(start)
    }).ok_or(LiveFrameError::NoBitmapStorage)?;
    let storage_end = storage_pa.checked_add(storage_len).ok_or(LiveFrameError::Geometry)?;
    if storage_end > ceiling { return Err(LiveFrameError::Geometry); }
    let map_len=bitmap_pages*PAGE_SIZE;
    let bitmap=Span::from_len(storage_pa,map_len).ok_or(LiveFrameError::Geometry)?;
    let eligible=Span::from_len(bitmap.end(),map_len).ok_or(LiveFrameError::Geometry)?;
    let va=phys_to_virt(bitmap.start());
    let allow=phys_to_virt(eligible.start());
    if va % core::mem::align_of::<u64>() as u64 != 0 ||
        va.checked_add(storage_len).is_none() || va.checked_add(map_len)!=Some(allow) {
        return Err(LiveFrameError::Geometry);
    }
    let storage=va as *mut u64;
    let allowed=allow as *mut u64;
    // FRAMES serializes all callers for this singleton epoch, including the
    // publication below. The atomic value cannot authorize memory by itself.
    let epoch=NEXT_EPOCH.load(Ordering::Relaxed);
    let next=epoch.checked_add(1).ok_or(LiveFrameError::EpochExhausted)?;
    NEXT_EPOCH.store(next,Ordering::Relaxed);
    // SAFETY: Both word arrays fit the one chosen allocation. The retained
    // verified memory map, caller's mapping contract and FRAMES singleton
    // make these pages exclusive. They are never exposed to ordinary owners.
    unsafe {
        core::ptr::write_bytes(storage,0xff,words);
        core::ptr::write_bytes(allowed,0,words);
    }
    let mut a = FrameAllocator {
        bitmap: storage,words,total_frames,usable_frames:0,free_frames:0,
        next_word: (LOW_RESERVED/PAGE_SIZE/64) as usize,
        ownership: State {allowed,words,bitmap_spans:[bitmap,eligible],epoch,final_pin:None}
    };
    for s in proof.admitted() {
        let first = s.start().max(LOW_RESERVED)/PAGE_SIZE;
        let end = s.end()/PAGE_SIZE;
        for f in first..end {
            if (storage_pa/PAGE_SIZE..storage_end/PAGE_SIZE).contains(&f) { continue; }
            // SAFETY: f < total_frames, so the eligibility word is in the
            // reserved second array. No public method can make it mutable.
            unsafe { *allowed.add((f/64) as usize) |= 1u64 << (f%64); }
            a.set_free(f);
        }
    }
    a.usable_frames = a.free_frames + storage_pages;
    *slot = Some(a);
    Ok(())
}

pub(crate) fn reserve_final_cr3_frames() -> Result<FinalCr3Frames, LiveFrameError> {
    let mut guard = FRAMES.lock();
    let a = guard.as_mut().ok_or(LiveFrameError::NotInitialized)?;
    if a.ownership.final_pin.is_some() { return Err(LiveFrameError::FinalAlreadyReserved); }
    let refs = REF_COUNTS.lock();
    let pages = MAX_ARENA_PAGES;
    let first = a.find_live_run(pages, |frame| {
        refs.get(frame as usize).is_none_or(|r| r.load(Ordering::Acquire)==0)
    }).ok_or(LiveFrameError::NoFinalRun)?;
    let addr = first.checked_mul(PAGE_SIZE).ok_or(LiveFrameError::Geometry)?;
    let shape = Span::from_len(addr,pages*PAGE_SIZE).ok_or(LiveFrameError::Geometry)?;
    let pin = Pin {epoch:a.ownership.epoch,pages:shape};
    // One lock from selection through publication; never any ownership gap.
    for f in first..first+pages { a.set_used(f); }
    a.ownership.final_pin=Some(pin);
    // This function does not zero memory or install CR3. A future caller must
    // first prove that an arena accessor implements the independent table policy.
    Ok(FinalCr3Frames{pin})
}

fn checked_page(phys: u64, a: &FrameAllocator) -> Result<u64, LiveFrameError> {
    if phys % PAGE_SIZE != 0 || phys < LOW_RESERVED || phys/PAGE_SIZE >= a.total_frames {
        return Err(LiveFrameError::Unmanaged);
    }
    let frame = phys/PAGE_SIZE;
    a.ownership.permit_ordinary(frame)?;
    if !a.is_used(frame) { return Err(LiveFrameError::NotAllocated); }
    Ok(frame)
}

pub(crate) fn try_release_live_frame(phys: u64) -> Result<(), LiveFrameError> {
    let mut guard = FRAMES.lock();
    let a = guard.as_mut().ok_or(LiveFrameError::NotInitialized)?;
    let f = checked_page(phys,a)?;
    a.set_free(f);
    a.next_word=a.next_word.min((f/64) as usize);
    Ok(())
}

// Keep the global allocator guard held across a subsequent REF_COUNTS
// operation. The same lock order is used by reserve_final_cr3_frames().
pub(super) fn lock_ref_owner(phys: u64) -> Result<SpinLockGuard<'static,Option<FrameAllocator>>,LiveFrameError> {
    let guard=FRAMES.lock();
    let a=guard.as_ref().ok_or(LiveFrameError::NotInitialized)?;
    checked_page(phys,a)?;
    Ok(guard)
}

#[cfg(feature = "wp131-live-refcount-probe")]
#[path = "refcount_publish.rs"]
#[allow(dead_code)] // The probe has no runtime entry and never touches the production COW table.
mod refcount_publish;

#[cfg(test)]
#[path = "owner_cases.rs"]
mod owner_cases;
