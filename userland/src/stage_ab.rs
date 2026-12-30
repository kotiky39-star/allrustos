//! WP16.3 stage-ab writer: install into the inactive slot only.
//!
//! Input contract (the WP16.2 integration point): the caller has already
//! verified the signed release manifest and hands over the component list
//! exactly as the manifest binds it — role order, exact sizes, SHA-256 of
//! every component — plus the candidate sequence. This writer trusts none
//! of the bytes: it re-hashes each component while writing and again on
//! reread from the device, and only then commits the trial boot. It does
//! not verify signatures itself; until WP16.2 lands, the shell command
//! takes the hashes from its arguments, which proves mechanics, not
//! authenticity.
//!
//! Commit boundaries, in order; a crash or error at any of them leaves the
//! confirmed slot selected and the unfinished slot unselected:
//!   1. layout + capacity + boot-control checks (no writes at all);
//!   2. if the target slot is currently armed as trial, a disarm record
//!      (next generation, no trial) is committed first, so overwriting the
//!      target can never leave a record pointing at half-written bytes;
//!   3. payload sectors are written into the inactive slot only — the
//!      active slot, DATA and GPT metadata are never write targets;
//!   4. flush, then every component is reread and re-hashed;
//!   5. the trial record (next generation) is written to the boot-control
//!      copy that is not authoritative: that one sector is the atomic
//!      commit. A torn write fails CRC and the old copy keeps selecting
//!      the confirmed slot;
//!   6. flush and reread both copies; the new record must be the chosen
//!      one, otherwise the outcome is reported as uncertain, not success.
//!
//! The device is an abstract 512-byte-sector endpoint. The guest binding
//! today is a regular GPT image file (like slot-preview): ring 3 has no
//! raw boot-disk endpoint, so staging onto the running disk still goes
//! through an image/installer path, while the loader and kernel operate
//! on the same record format on the real `QAH-BOOTCTRL` partition. In
//! Live/RAM mode the kernel write gate rejects the underlying writes
//! with EROFS and staging refuses read-only.

// The preview half of slot_layout is used by slot-preview, not here.
#[allow(dead_code)]
#[path = "slot_layout.rs"]
pub mod layout;

use abi::boot_control::DEFAULT_TRIES;
use abi::stage_control::{self, ComponentInfo, Copies, Record, SlotId, MAX_COMPONENTS};
use layout::{Image, Layout, Reject as LayoutReject, Slot, SECTOR};
use abi::release::sha256::Sha256;

pub use layout::Region;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DevError {
    Io,
    /// The endpoint refused the write as read-only (Live/RAM EROFS gate).
    ReadOnly,
}

/// A 512-byte-sector device the writer may read and write. Implementations
/// must confine themselves to one endpoint: capacity, reads and writes all
/// refer to the same image/disk for the whole staging run.
pub trait Device {
    fn len(&mut self) -> Result<u64, DevError>;
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), DevError>;
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR]) -> Result<(), DevError>;
    /// Make prior writes durable before the next commit boundary.
    fn flush(&mut self) -> Result<(), DevError>;
}

/// Streaming component source; returns 0 exactly at EOF.
pub trait Source {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, DevError>;
}

pub struct Component<'a> {
    pub size: u64,
    pub sha256: [u8; 32],
    pub source: &'a mut dyn Source,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageError {
    Layout(LayoutReject),
    Arguments,
    NoBootControl,
    BootControlTooSmall,
    BootControlAmbiguous,
    ActiveMismatch,
    SequenceRollback,
    InsufficientSpace,
    SourceSize(usize),
    SourceDigest(usize),
    VerifyDigest(usize),
    ReadOnly,
    Io,
    /// The commit sector was written but could not be confirmed on reread:
    /// the trial may or may not be armed. Never reported as success.
    CommitUncertain,
}
impl StageError {
    /// Stable refusal label for the shell command (unused in host tests).
    #[allow(dead_code)]
    pub fn label(self) -> &'static str {
        match self {
            Self::Layout(why) => why.label(),
            Self::Arguments => "arguments",
            Self::NoBootControl => "no-boot-control",
            Self::BootControlTooSmall => "boot-control-too-small",
            Self::BootControlAmbiguous => "boot-control-ambiguous",
            Self::ActiveMismatch => "active-slot-mismatch",
            Self::SequenceRollback => "sequence-rollback",
            Self::InsufficientSpace => "insufficient-space",
            Self::SourceSize(_) => "source-size",
            Self::SourceDigest(_) => "source-digest",
            Self::VerifyDigest(_) => "verify-digest",
            Self::ReadOnly => "read-only",
            Self::Io => "io-error",
            Self::CommitUncertain => "commit-uncertain",
        }
    }
}
impl From<DevError> for StageError {
    fn from(value: DevError) -> Self {
        match value {
            DevError::Io => Self::Io,
            DevError::ReadOnly => Self::ReadOnly,
        }
    }
}
impl From<LayoutReject> for StageError {
    fn from(value: LayoutReject) -> Self {
        Self::Layout(value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Staged {
    pub target: Slot,
    pub generation: u64,
    pub disarmed_first: bool,
    pub bytes: u64,
}

fn slot_id(slot: Slot) -> SlotId {
    match slot {
        Slot::A => SlotId::A,
        Slot::B => SlotId::B,
    }
}
fn slot_of(id: SlotId) -> Slot {
    match id {
        SlotId::A => Slot::A,
        SlotId::B => Slot::B,
    }
}

struct ImageView<'a, D>(&'a mut D);
impl<D: Device> Image for ImageView<'_, D> {
    fn len(&mut self) -> Result<u64, LayoutReject> {
        self.0.len().map_err(|_| LayoutReject::Io)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8; SECTOR]) -> Result<(), LayoutReject> {
        if !offset.is_multiple_of(SECTOR as u64) {
            return Err(LayoutReject::Io);
        }
        self.0
            .read_sector(offset / SECTOR as u64, buf)
            .map_err(|_| LayoutReject::Io)
    }
}

/// Read-only boot-control state of an image, for `stage-ab --check` and for
/// tests asserting what a crash left selected.
pub fn inspect_boot_control<D: Device>(dev: &mut D) -> Result<(Layout, Copies), StageError> {
    let layout = layout::inspect_layout(&mut ImageView(dev))?;
    let copies = read_copies(dev, &layout)?;
    Ok((layout, copies))
}

fn bootctrl_region(layout: &Layout) -> Result<Region, StageError> {
    let region = layout.bootctrl.ok_or(StageError::NoBootControl)?;
    if region.last_lba - region.first_lba + 1 < 2 {
        return Err(StageError::BootControlTooSmall);
    }
    Ok(region)
}

/// The two record copies live in the partition's first and last sectors.
fn copy_lba(region: Region, copy: usize) -> u64 {
    if copy == 0 { region.first_lba } else { region.last_lba }
}

fn read_copies<D: Device>(dev: &mut D, layout: &Layout) -> Result<Copies, StageError> {
    let region = bootctrl_region(layout)?;
    let (mut first, mut last) = ([0u8; SECTOR], [0u8; SECTOR]);
    dev.read_sector(copy_lba(region, 0), &mut first)?;
    dev.read_sector(copy_lba(region, 1), &mut last)?;
    Ok(stage_control::classify([&first, &last]))
}

fn aligned(size: u64) -> Option<u64> {
    size.checked_add(SECTOR as u64 - 1)
        .map(|n| n & !(SECTOR as u64 - 1))
}

/// Stage `components` into the slot inactive under `assumed_active` and arm
/// it as the trial boot. See the module docs for the commit boundaries.
pub fn stage<D: Device>(
    dev: &mut D,
    assumed_active: Slot,
    candidate_sequence: u64,
    components: &mut [Component<'_>],
) -> Result<Staged, StageError> {
    stage_with_tries(dev, assumed_active, candidate_sequence, DEFAULT_TRIES, components)
}

/// As [`stage`], with an explicit trial-boot budget recorded in the
/// boot-control record for the loader to consume.
pub fn stage_with_tries<D: Device>(
    dev: &mut D,
    assumed_active: Slot,
    candidate_sequence: u64,
    tries: u8,
    components: &mut [Component<'_>],
) -> Result<Staged, StageError> {
    // Boundary 1: every check that can refuse before the first write.
    if candidate_sequence == 0
        || tries == 0
        || tries > abi::boot_control::MAX_TRIES
        || components.is_empty()
        || components.len() > MAX_COMPONENTS
        || components.iter().any(|c| c.size == 0 || c.sha256 == [0; 32])
    {
        return Err(StageError::Arguments);
    }
    let layout = layout::inspect_layout(&mut ImageView(dev))?;
    let bootctrl = bootctrl_region(&layout)?;
    let target = assumed_active.other();
    let target_region = layout.region(target);
    let mut needed = 0u64;
    for component in components.iter() {
        needed = aligned(component.size)
            .and_then(|n| needed.checked_add(n))
            .ok_or(StageError::InsufficientSpace)?;
    }
    if needed > layout::capacity(target_region) {
        return Err(StageError::InsufficientSpace);
    }

    let (mut current, mut authoritative_copy) = match read_copies(dev, &layout)? {
        Copies::Uninitialized => (None, 1usize),
        Copies::TornFirstCommit { torn_copy } => (None, 1 - torn_copy),
        Copies::Current { record, copy } => (Some(record), copy),
        Copies::Ambiguous => return Err(StageError::BootControlAmbiguous),
    };
    let mut disarmed_first = false;
    if let Some(record) = current {
        if record.active != slot_id(assumed_active) {
            return Err(StageError::ActiveMismatch);
        }
        if candidate_sequence <= record.active_sequence
            || (record.trial.is_some() && candidate_sequence < record.trial_sequence)
        {
            return Err(StageError::SequenceRollback);
        }
        // Boundary 2: never overwrite a slot a live record still selects.
        if record.trial == Some(slot_id(target)) {
            let disarm = record.disarm().ok_or(StageError::BootControlAmbiguous)?;
            let copy = 1 - authoritative_copy;
            write_record(dev, bootctrl, copy, &disarm)?;
            current = Some(disarm);
            authoritative_copy = copy;
            disarmed_first = true;
        }
    }

    // Boundary 3: payload into the inactive slot only, hashing as written.
    let mut lba = target_region.first_lba;
    let mut infos = [ComponentInfo::default(); MAX_COMPONENTS];
    for (index, component) in components.iter_mut().enumerate() {
        let mut sha = Sha256::new();
        let mut left = component.size;
        while left > 0 {
            let mut sector = [0u8; SECTOR];
            let want = left.min(SECTOR as u64) as usize;
            let mut filled = 0;
            while filled < want {
                let n = component.source.read(&mut sector[filled..want])?;
                if n == 0 || n > want - filled {
                    return Err(StageError::SourceSize(index));
                }
                filled += n;
            }
            sha.update(&sector[..want]).ok_or(StageError::Arguments)?;
            dev.write_sector(lba, &sector)?;
            lba += 1;
            left -= want as u64;
        }
        // The declared size must be exact: one extra byte refuses the stage
        // (the partial payload in the inactive slot stays unselected).
        let mut extra = [0u8; 1];
        if component.source.read(&mut extra)? != 0 {
            return Err(StageError::SourceSize(index));
        }
        if sha.finish() != component.sha256 {
            return Err(StageError::SourceDigest(index));
        }
        infos[index] = ComponentInfo { size: component.size, sha256: component.sha256 };
    }
    dev.flush()?;

    // Boundary 4: reread from the device and re-hash every component.
    let mut lba = target_region.first_lba;
    for (index, component) in components.iter().enumerate() {
        let mut sha = Sha256::new();
        let mut left = component.size;
        while left > 0 {
            let mut sector = [0u8; SECTOR];
            dev.read_sector(lba, &mut sector)?;
            let take = left.min(SECTOR as u64) as usize;
            sha.update(&sector[..take]).ok_or(StageError::Arguments)?;
            lba += 1;
            left -= take as u64;
        }
        if sha.finish() != component.sha256 {
            return Err(StageError::VerifyDigest(index));
        }
    }

    // Boundary 5+6: commit the trial record to the non-authoritative copy,
    // then confirm it is the record the selection rule now chooses.
    // First-ever commit is generation 1: arm from a generation-0 base.
    let base = match current {
        Some(record) => record,
        None => {
            let mut record = Record::initial(slot_id(assumed_active), 0);
            record.generation = 0;
            record
        }
    };
    if candidate_sequence <= base.active_sequence {
        return Err(StageError::SequenceRollback);
    }
    let commit = base
        .arm_trial(
            slot_id(target),
            candidate_sequence,
            tries,
            infos,
            components.len() as u8,
        )
        .ok_or(StageError::Arguments)?;
    let generation = commit.generation;
    let copy = 1 - authoritative_copy;
    let raw = commit.encode().ok_or(StageError::Arguments)?;
    dev.write_sector(copy_lba(bootctrl, copy), &raw)
        .map_err(|_| StageError::CommitUncertain)?;
    dev.flush().map_err(|_| StageError::CommitUncertain)?;
    match read_copies(dev, &layout) {
        Ok(Copies::Current { record, copy: chosen }) if record == commit && chosen == copy => {
            Ok(Staged {
                target,
                generation,
                disarmed_first,
                bytes: components.iter().map(|c| c.size).sum(),
            })
        }
        _ => Err(StageError::CommitUncertain),
    }
}

/// Write a record copy and confirm it reads back as written. Used for the
/// disarm boundary, where failure must stop staging before payload writes.
fn write_record<D: Device>(
    dev: &mut D,
    bootctrl: Region,
    copy: usize,
    record: &Record,
) -> Result<(), StageError> {
    let raw = record.encode().ok_or(StageError::Arguments)?;
    dev.write_sector(copy_lba(bootctrl, copy), &raw)?;
    dev.flush()?;
    let mut back = [0u8; SECTOR];
    dev.read_sector(copy_lba(bootctrl, copy), &mut back)?;
    if Record::decode(&back) != Some(*record) {
        return Err(StageError::Io);
    }
    Ok(())
}

/// What the boot side would select right now, if a record decides it.
/// Used by the host interruption tests; the shell command prints the
/// record itself instead.
#[allow(dead_code)]
pub fn selected_slot(copies: &Copies) -> Option<Slot> {
    match copies {
        Copies::Current { record, .. } => Some(slot_of(record.selected())),
        _ => None,
    }
}
