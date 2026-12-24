//! Ownership of the root FAT mount during an explicit terminal transition.
use core::fmt;
use fat::{DurableBlockDevice, DurableCloseError, DurableCloseFailure, FatError, FatFs};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseError {
    NotMounted,
    LiveMappings,
    Closing,
    Closed,
    Storage(DurableCloseError),
}

impl fmt::Display for CloseError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (phase, cause) = match *self {
            Self::NotMounted => return out.write_str("no root filesystem is mounted"),
            Self::LiveMappings => return out.write_str("close applications with shared file mappings and retry"),
            Self::Closing => return out.write_str("another root filesystem close is in progress"),
            Self::Closed => return out.write_str("the root filesystem is already closed for power transition"),
            Self::Storage(DurableCloseError::Drain(e)) => ("draining filesystem writes", e),
            Self::Storage(DurableCloseError::BeforeCleanBarrier(e)) => ("data barrier before clean marker", e),
            Self::Storage(DurableCloseError::CleanMarkerUncertain(e)) => ("clean marker write is unconfirmed", e),
            Self::Storage(DurableCloseError::CleanBarrierUncertain(e)) => ("clean marker barrier is unconfirmed", e),
        };
        let reason = if cause == FatError::Unsupported { "device operation unsupported" } else { cause.as_str() };
        write!(out, "{phase}: {reason}; root filesystem quarantined until retry")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AccessError {
    NotMounted,
    Unavailable,
}

pub(super) enum RootVolume<D: DurableBlockDevice> {
    NotMounted,
    Mounted(FatFs<D>),
    Closing,
    Quarantined(DurableCloseFailure<D>),
    Closed,
}

/// Run a short state transition under the existing sleeping VFS mutex.
pub(super) trait Registry<D: DurableBlockDevice> {
    fn locked<R>(&self, f: impl FnOnce(&mut RootVolume<D>) -> R) -> R;
}

enum CloseWork<D: DurableBlockDevice> {
    Initial(FatFs<D>),
    Retry(DurableCloseFailure<D>),
}

impl<D: DurableBlockDevice> RootVolume<D> {
    pub(super) fn install(&mut self, volume: FatFs<D>) -> Result<(), FatFs<D>> {
        if !matches!(self, Self::NotMounted) { return Err(volume); }
        *self = Self::Mounted(volume);
        Ok(())
    }

    pub(super) fn ordinary(&mut self) -> Result<&mut FatFs<D>, AccessError> {
        match self {
            Self::Mounted(fs) => Ok(fs),
            Self::NotMounted => Err(AccessError::NotMounted),
            Self::Closing | Self::Quarantined(_) | Self::Closed => Err(AccessError::Unavailable),
        }
    }

    fn detach(&mut self, has_live_mappings: impl FnOnce() -> bool) -> Result<CloseWork<D>, CloseError> {
        match self {
            Self::NotMounted => return Err(CloseError::NotMounted),
            Self::Closing => return Err(CloseError::Closing),
            Self::Closed => return Err(CloseError::Closed),
            Self::Mounted(_) | Self::Quarantined(_) => {}
        }
        // Acquire/publish of mapped file pages uses the same VFS lock.
        // Cloning a live page is covered by the existing strong reference.
        if has_live_mappings() { return Err(CloseError::LiveMappings); }
        match core::mem::replace(self, Self::Closing) {
            Self::Mounted(fs) => Ok(CloseWork::Initial(fs)),
            Self::Quarantined(failure) => Ok(CloseWork::Retry(failure)),
            _ => unreachable!("checked root volume state under its mutex"),
        }
    }

    fn complete(&mut self, result: Result<(), DurableCloseFailure<D>>) -> Result<(), CloseError> {
        assert!(matches!(self, Self::Closing));
        match result {
            Ok(()) => {
                *self = Self::Closed;
                Ok(())
            }
            Err(failure) => {
                let reason = failure.reason();
                *self = Self::Quarantined(failure);
                Err(CloseError::Storage(reason))
            }
        }
    }
}

pub(super) fn close_root<D: DurableBlockDevice>(
    registry: &impl Registry<D>,
    has_live_mappings: impl FnOnce() -> bool,
) -> Result<(), CloseError> {
    let work = registry.locked(|state| state.detach(has_live_mappings))?;
    // The owner has detached. Do not retain VOLUME, PAGES, or SCHED while
    // issuing disk I/O. Other requests see Closing instead of a mount.
    let result = match work {
        CloseWork::Initial(fs) => fs.close_durable(),
        CloseWork::Retry(failure) => failure.retry(),
    };
    registry.locked(|state| state.complete(result))
}
