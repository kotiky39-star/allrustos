//! Explicit clean-close ordering for an exclusively detached volume.
use super::{DurableBlockDevice, FatError, FatFs};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableCloseError {
    /// Draining FAT's cache or pending FSInfo failed before any clean marker was attempted.
    Drain(FatError),
    /// The pre-marker device barrier did not confirm completion; no clean marker was attempted.
    BeforeCleanBarrier(FatError),
    /// The clean marker may have reached zero, some or all FAT copies.
    CleanMarkerUncertain(FatError),
    /// The device did not confirm the final barrier. Marker persistence is unknown.
    CleanBarrierUncertain(FatError),
}

/// Retains the exclusively owned volume after an incomplete close. The caller
/// can retry close explicitly but cannot accidentally resume I/O via this
/// volume once any clean marker might have been sent.
#[must_use = "an incomplete volume close is not a successful durability barrier"]
pub struct DurableCloseFailure<D: DurableBlockDevice> {
    reason: DurableCloseError,
    volume: FatFs<D>,
}

impl<D: DurableBlockDevice> DurableCloseFailure<D> {
    pub fn reason(&self) -> DurableCloseError {
        self.reason
    }

    /// Retrying starts at the initial drain/barrier, not a guessed phase.
    pub fn retry(self) -> core::result::Result<(), Self> {
        self.volume.close_durable()
    }
}

impl<D: DurableBlockDevice> FatFs<D> {
    /// Consume the quiesced volume; drain data/FSInfo, wait for the data
    /// barrier, write every clean marker, and wait for the marker barrier.
    ///
    /// Ownership excludes safe users of this FAT instance. A caller must
    /// separately exclude all writers through other mounts/raw handles and
    /// must keep the block device available throughout. The result is a
    /// report by that device, not atomic replacement, independent media
    /// readback or a physical power-loss guarantee. On incomplete close,
    /// keep the failed volume quiesced; simply dropping it may still attempt
    /// the pre-existing best-effort drain but never confirms either barrier.
    pub fn close_durable(mut self) -> core::result::Result<(), DurableCloseFailure<D>> {
        match self.finish_durable_close() {
            Ok(()) => Ok(()),
            Err(reason) => Err(DurableCloseFailure { reason, volume: self }),
        }
    }

    fn finish_durable_close(&mut self) -> core::result::Result<(), DurableCloseError> {
        self.sync().and_then(|_| self.sync_fsinfo()).map_err(DurableCloseError::Drain)?;
        self.dev.flush_persistent().map_err(DurableCloseError::BeforeCleanBarrier)?;
        self.set_clean(true).map_err(DurableCloseError::CleanMarkerUncertain)?;
        self.dev.flush_persistent().map_err(DurableCloseError::CleanBarrierUncertain)
    }
}
