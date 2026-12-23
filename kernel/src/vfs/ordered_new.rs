//! Dormant live-VFS bridge for WP16.1 ordered FAT create.
//! No syscall or Notes call site may use this until a separate integration
//! review verifies crash recovery, disk contracts and user-facing behavior.

use core::sync::atomic::{AtomicUsize, Ordering};
use fat::ordered_create::{MAX_ORDERED_BYTES, OrderedCreateError, create_ordered};
use fat::{DurableBlockDevice, FatError, FatFs};

pub(super) struct LeaseCounter(AtomicUsize);

impl LeaseCounter {
    pub(super) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// The first lease is only constructed while holding the volume lock.
    /// Clones may be made anywhere: if a clone is possible, count is nonzero.
    pub(super) fn acquire_locked(&self) -> OpenLease<'_> {
        self.retain();
        OpenLease(self)
    }

    fn retain(&self) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn release(&self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }

    fn busy_locked(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }
}

pub(super) struct OpenLease<'a>(&'a LeaseCounter);

impl Clone for OpenLease<'_> {
    fn clone(&self) -> Self {
        self.0.retain();
        Self(self.0)
    }
}

impl Drop for OpenLease<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    NotMounted,
    Busy,
    OutsideScope,
    TooLarge,
    Prepare(FatError),
    BeforeWrites(FatError),
    /// A later use of this volume must go through separate recovery.
    Quarantined(Quarantine),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Quarantine {
    Publication(OrderedCreateError),
    Remount(FatError),
    WrongFile,
}

fn scoped(path: &str) -> bool {
    if let Some(name) = path.strip_prefix("/docs/") {
        !matches!(name, "" | "." | "..")
            && name.is_ascii() && name.len() <= 12
            && name.bytes().all(|c| !c.is_ascii_control() && !matches!(c, b'/' | b'\\' | b':' | b' '))
    } else {
        false
    }
}

/// Caller holds the sole volume mutex throughout, including its mmap check.
/// Clone must be another handle to the **same device**, never a copied
/// filesystem or a different device. Current kernel Disk is a copyable
/// descriptor for the same controller/port/namespace.
pub(super) fn create_locked<D: DurableBlockDevice + Clone>(
    volume: &mut Option<FatFs<D>>,
    leases: &LeaseCounter,
    has_mapping: bool,
    path: &str,
    data: &[u8],
) -> core::result::Result<(), Error> {
    if !scoped(path) {
        return Err(Error::OutsideScope);
    }
    if data.len() > MAX_ORDERED_BYTES {
        return Err(Error::TooLarge);
    }
    if leases.busy_locked() || has_mapping {
        return Err(Error::Busy);
    }
    let old = volume.as_mut().ok_or(Error::NotMounted)?;
    match old.lookup(path) {
        Ok(_) => return Err(Error::BeforeWrites(FatError::AlreadyExists)),
        Err(FatError::NotFound) => {}
        Err(e) => return Err(Error::BeforeWrites(e)),
    }
    // Drain any writes by already-closed descriptors before reading the raw
    // device. Keeping the last FAT view clean also makes Drop safe if we must
    // quarantine. No regular VFS opener or mapper can enter this interval.
    old.quiesce_for_ordered_handoff().map_err(Error::Prepare)?;
    let mut device = old.device().clone();
    let expected = match create_ordered(&mut device, path, data) {
        Ok(entry) => entry,
        Err(OrderedCreateError::Preflight(e)) => return Err(Error::BeforeWrites(e)),
        Err(uncertain) => {
            *volume = None;
            return Err(Error::Quarantined(Quarantine::Publication(uncertain)));
        }
    };
    // Never use the preceding cache again after a non-preflight outcome.
    // Re-open this same device independently, not a second live writable view.
    *volume = None;
    let mut reopened = FatFs::mount(device).map_err(|e| Error::Quarantined(Quarantine::Remount(e)))?;
    let found = reopened.lookup(path).map_err(|e| Error::Quarantined(Quarantine::Remount(e)))?;
    if found.is_dir() || found.pos != expected.pos || found.short_name != expected.short_name
        || found.name != expected.name || found.first_cluster != expected.first_cluster
        || found.size != expected.size || found.size as usize != data.len()
        || reopened.read_all(&found).map_err(|e| Error::Quarantined(Quarantine::Remount(e)))? != data {
        return Err(Error::Quarantined(Quarantine::WrongFile));
    }
    *volume = Some(reopened);
    Ok(())
}
