//! Unified A/B boot-control record (`QAH-BOOTCTRL` GPT partition).
//!
//! One record is the single source of truth for slot selection, shared by
//! every actor that used to keep its own copy of the truth:
//!   * the WP16.3 stage-ab writer arms a trial slot (payload components,
//!     sizes and SHA-256 from the verified manifest);
//!   * the UEFI loader reads the record, consumes one trial try *before*
//!     starting the candidate (or rolls back when tries are exhausted),
//!     and loads `kernel.elf` from the selected GPT system partition;
//!   * the kernel confirms / manually rolls back / re-arms by rewriting
//!     this same record, so `stage-ab --check`, `boot-status` and the
//!     loader can never disagree about which slot is selected.
//!
//! The record lives in a dedicated `QAH-BOOTCTRL` GPT partition as two
//! copies, one in the partition's first sector and one in its last. A
//! writer never overwrites the copy that currently decides the boot: it
//! writes the next generation into the other copy, so a torn write
//! invalidates only the new copy (CRC mismatch) and the previous
//! generation keeps selecting the confirmed slot. The single sector
//! write of the new copy is the atomic commit point; everything before
//! it (payload writes, reread verification) leaves the selection
//! unchanged, and a transition is only reported once the new copy reads
//! back as the authoritative one.
//!
//! CRC32 is a torn-write/corruption check, not authentication: who may
//! stage is the signed-manifest policy of WP16.2, enforced before this
//! record is ever written.
//!
//! Wire format v2 uses the bytes v1 reserved for WP16.4 trial counters
//! (27 = tries left, 28 = rollback reason, 29 = previous slot). A v1
//! record still decodes: previous/reason are empty and an armed v1 trial
//! is granted [`DEFAULT_TRIES`] tries, because the v1 loader never
//! consumed any. Encoding always writes v2.
//!
//! `abi::boot_control` (the WP16.4 state machine persisted as files on
//! the root volume) remains only for the legacy single-volume layout
//! with no GPT slots; on a GPT disk it is not consulted.

use crate::boot_control::{DEFAULT_TRIES, MAX_TRIES, Reason};

pub const SECTOR: usize = 512;
pub const MAX_COMPONENTS: usize = 3;
const MAGIC: [u8; 8] = *b"QAHBC001";
const VERSION: u32 = 2;
/// Bytes of the sector the record occupies; the rest must stay zero.
const RECORD_LEN: usize = 256;
const CRC_AT: usize = RECORD_LEN - 4;
const COMPONENTS_AT: usize = 48;
const COMPONENT_LEN: usize = 8 + 32;

/// GPT partition type GUIDs of the A/B layout, in the byte order stored
/// in a GPT entry (mixed-endian UUID). The partition *names* are part of
/// the profile too: a role is only recognised when type GUID and name
/// agree, so a foreign partition cannot impersonate a slot by name alone
/// or by GUID alone.
pub const SYSTEM_A_TYPE_GUID: [u8; 16] = [
    0x30, 0x8e, 0xd4, 0xa2, 0x98, 0xca, 0x14, 0x41, 0x98, 0xf0, 0x13, 0x20, 0x60, 0x87, 0xc3, 0xef,
];
pub const SYSTEM_B_TYPE_GUID: [u8; 16] = [
    0x49, 0x72, 0xd1, 0xbf, 0x05, 0xc4, 0xac, 0x45, 0x91, 0x3f, 0x35, 0xab, 0x58, 0xdb, 0xf2, 0x10,
];
pub const DATA_TYPE_GUID: [u8; 16] = [
    0x95, 0x74, 0x69, 0xc1, 0x5b, 0xcb, 0x7d, 0x4d, 0x98, 0x94, 0xdd, 0xb5, 0x51, 0x7c, 0x25, 0x04,
];
// QAH-BOOTCTRL type GUID eab8b62f-534b-5bc7-a49f-94811b83375e
// (uuid5 of "qah-os/bootctrl"); holds the two boot-control record copies.
pub const BOOTCTRL_TYPE_GUID: [u8; 16] = [
    0x2f, 0xb6, 0xb8, 0xea, 0x4b, 0x53, 0xc7, 0x5b, 0xa4, 0x9f, 0x94, 0x81, 0x1b, 0x83, 0x37, 0x5e,
];
/// EFI System Partition type GUID (c12a7328-f81f-11d2-ba4b-00a0c93ec93b).
pub const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
pub const SYSTEM_A_NAME: &[u8] = b"QAH-SYSTEM-A";
pub const SYSTEM_B_NAME: &[u8] = b"QAH-SYSTEM-B";
pub const DATA_NAME: &[u8] = b"QAH-DATA";
pub const BOOTCTRL_NAME: &[u8] = b"QAH-BOOTCTRL";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SlotId {
    A,
    B,
}

impl SlotId {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
    /// Wire code used in the record and in `BootSlotInfo` (1 = A, 2 = B).
    pub fn code(self) -> u8 {
        match self {
            Self::A => 1,
            Self::B => 2,
        }
    }
    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::A),
            2 => Some(Self::B),
            _ => None,
        }
    }
}

/// One staged component as the externally verified manifest described it:
/// exact size and SHA-256. The writer hashes while writing and again on
/// reread; the loader re-hashes the first component (the slot payload
/// image) before trusting a trial boot when components are recorded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ComponentInfo {
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub generation: u64,
    /// Last confirmed (known-good) slot; the fallback that must stay bootable.
    pub active: SlotId,
    pub active_sequence: u64,
    /// Slot staged for trial boots, if any. Never equal to `active`.
    pub trial: Option<SlotId>,
    pub trial_sequence: u64,
    /// Trial boots remaining. Consumed by the loader before the candidate
    /// runs, so a crash/hang/power loss during the trial costs one try.
    /// Zero with a trial armed means the next boot rolls back.
    pub tries_left: u8,
    /// Slot confirmed before `active`, retained for manual rollback.
    pub previous: Option<SlotId>,
    /// Why the last rollback happened; survives the reboot that did it.
    pub reason: Reason,
    pub components: [ComponentInfo; MAX_COMPONENTS],
    pub component_count: u8,
}

/// What the loader should boot, decided by [`Record::begin_boot`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootDecision {
    /// Boot the confirmed known-good slot; record unchanged.
    KnownGood(SlotId),
    /// Boot the pending candidate; `tries_left` remain after this boot.
    /// The returned record (try consumed) must be persisted *before* the
    /// candidate starts.
    Trial { slot: SlotId, tries_left: u8 },
    /// Tries exhausted: candidate dropped, boot the known-good slot.
    /// Idempotent in effect: the trial is cleared in the same transition,
    /// so recovery can never loop back into the candidate.
    RolledBack { to: SlotId, from: SlotId },
}

impl Record {
    /// Fresh record for a first install: `active` is known-good.
    pub fn initial(active: SlotId, active_sequence: u64) -> Self {
        Self {
            generation: 1,
            active,
            active_sequence,
            trial: None,
            trial_sequence: 0,
            tries_left: 0,
            previous: None,
            reason: Reason::None,
            components: [ComponentInfo::default(); MAX_COMPONENTS],
            component_count: 0,
        }
    }

    /// Slot the *next* boot picks if nothing is confirmed meanwhile: the
    /// trial candidate while it still has tries, otherwise the confirmed
    /// slot. This is what `stage-ab --check` reports as `selected=`.
    pub fn selected(&self) -> SlotId {
        match self.trial {
            Some(trial) if self.tries_left > 0 => trial,
            _ => self.active,
        }
    }

    fn consistent(&self) -> bool {
        if self.generation == 0 || self.previous == Some(self.active) {
            return false;
        }
        match self.trial {
            None => {
                self.trial_sequence == 0
                    && self.tries_left == 0
                    && self.component_count == 0
                    && self.components.iter().all(|c| *c == ComponentInfo::default())
            }
            Some(trial) => {
                trial != self.active
                    && self.trial_sequence > self.active_sequence
                    && self.tries_left <= MAX_TRIES
                    // Zero components = a bare re-arm of an already
                    // installed slot (kernel boot-stage); the stage-ab
                    // writer always records the payload it wrote.
                    && self.component_count <= MAX_COMPONENTS as u8
                    && self.components[..self.component_count as usize]
                        .iter()
                        .all(|c| c.size > 0 && c.sha256 != [0; 32])
                    && self.components[self.component_count as usize..]
                        .iter()
                        .all(|c| *c == ComponentInfo::default())
            }
        }
    }

    fn next(&self) -> Option<Self> {
        let mut record = *self;
        record.generation = self.generation.checked_add(1)?;
        Some(record)
    }

    fn clear_trial(&mut self) {
        self.trial = None;
        self.trial_sequence = 0;
        self.tries_left = 0;
        self.components = [ComponentInfo::default(); MAX_COMPONENTS];
        self.component_count = 0;
    }

    /// Decide this boot. When the returned record differs from `self`
    /// (try consumed or rollback performed) the caller must persist it
    /// to the non-authoritative copy and flush before starting the
    /// chosen slot; if persisting a consumed try fails, the candidate
    /// must not run (boot `active` instead), otherwise a crash would
    /// not consume the try and recovery could loop.
    pub fn begin_boot(&self) -> Option<(Self, BootDecision)> {
        let Some(candidate) = self.trial else {
            return Some((*self, BootDecision::KnownGood(self.active)));
        };
        let mut record = self.next()?;
        if self.tries_left == 0 {
            record.clear_trial();
            record.reason = Reason::TrialExhausted;
            return Some((
                record,
                BootDecision::RolledBack { to: self.active, from: candidate },
            ));
        }
        record.tries_left = self.tries_left - 1;
        Some((
            record,
            BootDecision::Trial { slot: candidate, tries_left: record.tries_left },
        ))
    }

    /// Promote the trial candidate to known-good. Health gating is the
    /// caller's job (the kernel checks volumes/input/shell/application
    /// in the trial boot itself, and that the booted slot really is the
    /// candidate). The old confirmed slot becomes `previous`.
    pub fn confirm(&self) -> Option<Self> {
        let candidate = self.trial?;
        let mut record = self.next()?;
        record.previous = Some(self.active);
        record.active = candidate;
        record.active_sequence = self.trial_sequence;
        record.clear_trial();
        record.reason = Reason::None;
        Some(record)
    }

    /// Drop the trial candidate because health checks failed.
    pub fn fail_trial(&self) -> Option<Self> {
        self.trial?;
        let mut record = self.next()?;
        record.clear_trial();
        record.reason = Reason::HealthFailed;
        Some(record)
    }

    /// Manual rollback, offline: with a trial armed it is dropped; after
    /// confirmation the confirmed and previous slots swap. User data
    /// lives on the separate DATA partition and is not touched.
    /// `active_sequence` is a monotonic install counter and is kept, so
    /// an old candidate sequence can never be replayed after a rollback.
    pub fn manual_rollback(&self) -> Option<Self> {
        let mut record = self.next()?;
        if self.trial.is_some() {
            record.clear_trial();
        } else {
            let previous = self.previous?;
            record.previous = Some(self.active);
            record.active = previous;
        }
        record.reason = Reason::Manual;
        Some(record)
    }

    /// Arm `candidate` for trial boots. Refused when a trial is already
    /// armed (the stage-ab writer disarms first when it must overwrite
    /// the armed slot), when the candidate is the confirmed slot, when
    /// the sequence does not advance, or when tries are out of range.
    pub fn arm_trial(
        &self,
        candidate: SlotId,
        sequence: u64,
        tries: u8,
        components: [ComponentInfo; MAX_COMPONENTS],
        component_count: u8,
    ) -> Option<Self> {
        if candidate == self.active
            || self.trial.is_some()
            || sequence <= self.active_sequence
            || tries == 0
            || tries > MAX_TRIES
        {
            return None;
        }
        let mut record = self.next()?;
        record.trial = Some(candidate);
        record.trial_sequence = sequence;
        record.tries_left = tries;
        record.components = components;
        record.component_count = component_count;
        record.consistent().then_some(record)
    }

    /// Disarm an armed trial without touching anything else. The
    /// stage-ab writer commits this before overwriting the armed slot,
    /// so no live record ever points at half-written bytes.
    pub fn disarm(&self) -> Option<Self> {
        self.trial?;
        let mut record = self.next()?;
        record.clear_trial();
        Some(record)
    }

    pub fn encode(&self) -> Option<[u8; SECTOR]> {
        if !self.consistent() {
            return None;
        }
        let mut out = [0u8; SECTOR];
        out[..8].copy_from_slice(&MAGIC);
        out[8..12].copy_from_slice(&VERSION.to_le_bytes());
        out[12..16].copy_from_slice(&(RECORD_LEN as u32).to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24] = self.active.code();
        out[25] = self.trial.map_or(0, SlotId::code);
        out[26] = self.component_count;
        out[27] = self.tries_left;
        out[28] = self.reason as u8;
        out[29] = self.previous.map_or(0, SlotId::code);
        // 30..32 reserved; must stay zero.
        out[32..40].copy_from_slice(&self.active_sequence.to_le_bytes());
        out[40..48].copy_from_slice(&self.trial_sequence.to_le_bytes());
        for (i, component) in self.components.iter().enumerate() {
            let at = COMPONENTS_AT + i * COMPONENT_LEN;
            out[at..at + 8].copy_from_slice(&component.size.to_le_bytes());
            out[at + 8..at + COMPONENT_LEN].copy_from_slice(&component.sha256);
        }
        let crc = crc32(&out[..CRC_AT]);
        out[CRC_AT..RECORD_LEN].copy_from_slice(&crc.to_le_bytes());
        Some(out)
    }

    /// Strict decode: any deviation (magic, version, reserved bytes, CRC,
    /// inconsistent fields) makes the copy invalid, never partially trusted.
    pub fn decode(raw: &[u8; SECTOR]) -> Option<Self> {
        let version = u32_at(raw, 8);
        if raw[..8] != MAGIC
            || !matches!(version, 1 | 2)
            || u32_at(raw, 12) != RECORD_LEN as u32
            || (version == 1 && raw[27..32].iter().any(|&b| b != 0))
            || (version == 2 && raw[30..32].iter().any(|&b| b != 0))
            || raw[COMPONENTS_AT + MAX_COMPONENTS * COMPONENT_LEN..CRC_AT]
                .iter()
                .any(|&b| b != 0)
            || raw[RECORD_LEN..].iter().any(|&b| b != 0)
            || crc32(&raw[..CRC_AT]) != u32_at(raw, CRC_AT)
        {
            return None;
        }
        let mut components = [ComponentInfo::default(); MAX_COMPONENTS];
        for (i, component) in components.iter_mut().enumerate() {
            let at = COMPONENTS_AT + i * COMPONENT_LEN;
            component.size = u64_at(raw, at);
            component.sha256.copy_from_slice(&raw[at + 8..at + COMPONENT_LEN]);
        }
        let trial = match raw[25] {
            0 => None,
            code => Some(SlotId::from_code(code)?),
        };
        let record = Self {
            generation: u64_at(raw, 16),
            active: SlotId::from_code(raw[24])?,
            active_sequence: u64_at(raw, 32),
            trial,
            trial_sequence: u64_at(raw, 40),
            // v1 never consumed a try; grant the default budget.
            tries_left: if version == 1 {
                if trial.is_some() { DEFAULT_TRIES } else { 0 }
            } else {
                raw[27]
            },
            previous: if version == 1 {
                None
            } else {
                match raw[29] {
                    0 => None,
                    code => Some(SlotId::from_code(code)?),
                }
            },
            reason: if version == 1 {
                Reason::None
            } else {
                Reason::from_wire(raw[28])?
            },
            components,
            component_count: raw[26],
        };
        record.consistent().then_some(record)
    }
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}
fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}

/// CRC-32 (IEEE, as in GPT and zlib.crc32) over the record before its CRC.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let bit = crc & 1;
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(bit));
        }
    }
    !crc
}

/// What the two copies on disk amount to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Copies {
    /// Both sectors all zero: a fresh disk, nothing staged or confirmed.
    Uninitialized,
    /// One copy torn/invalid, the other all zero: an interrupted first
    /// commit. Staging may be retried; no slot is selected by record.
    TornFirstCommit { torn_copy: usize },
    /// Exactly one authoritative record; `copy` is where it lives and the
    /// next generation must go to the other copy.
    Current { record: Record, copy: usize },
    /// Both copies hold non-zero garbage, or the same generation with
    /// different contents: refuse to guess, staging must not proceed.
    Ambiguous,
}

pub fn classify(copies: [&[u8; SECTOR]; 2]) -> Copies {
    let decoded = [Record::decode(copies[0]), Record::decode(copies[1])];
    let zero = [copies[0].iter().all(|&b| b == 0), copies[1].iter().all(|&b| b == 0)];
    match decoded {
        [Some(a), Some(b)] => {
            if a.generation > b.generation {
                Copies::Current { record: a, copy: 0 }
            } else if b.generation > a.generation {
                Copies::Current { record: b, copy: 1 }
            } else if a == b {
                Copies::Current { record: a, copy: 0 }
            } else {
                Copies::Ambiguous
            }
        }
        [Some(record), None] => Copies::Current { record, copy: 0 },
        [None, Some(record)] => Copies::Current { record, copy: 1 },
        [None, None] => match zero {
            [true, true] => Copies::Uninitialized,
            [false, true] => Copies::TornFirstCommit { torn_copy: 0 },
            [true, false] => Copies::TornFirstCommit { torn_copy: 1 },
            [false, false] => Copies::Ambiguous,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staged(generation: u64) -> Record {
        let mut components = [ComponentInfo::default(); MAX_COMPONENTS];
        components[0] = ComponentInfo { size: 20_000, sha256: [7; 32] };
        Record {
            generation,
            active: SlotId::A,
            active_sequence: 41,
            trial: Some(SlotId::B),
            trial_sequence: 42,
            tries_left: 2,
            previous: None,
            reason: Reason::None,
            components,
            component_count: 1,
        }
    }
    fn confirmed(generation: u64) -> Record {
        Record {
            generation,
            active: SlotId::A,
            active_sequence: 41,
            trial: None,
            trial_sequence: 0,
            tries_left: 0,
            previous: None,
            reason: Reason::None,
            components: [ComponentInfo::default(); MAX_COMPONENTS],
            component_count: 0,
        }
    }

    #[test]
    fn roundtrip_and_selection() {
        for record in [staged(2), confirmed(1)] {
            assert_eq!(Record::decode(&record.encode().unwrap()), Some(record));
        }
        assert_eq!(staged(2).selected(), SlotId::B);
        assert_eq!(confirmed(1).selected(), SlotId::A);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        // An exhausted trial no longer selects the candidate.
        let mut exhausted = staged(2);
        exhausted.tries_left = 0;
        assert_eq!(exhausted.selected(), SlotId::A);
    }

    #[test]
    fn v1_record_decodes_with_default_tries() {
        // The exact v1 bytes the stage-ab fixtures write (gen 1, A/41).
        let mut raw = [0u8; SECTOR];
        raw[..8].copy_from_slice(b"QAHBC001");
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[12..16].copy_from_slice(&256u32.to_le_bytes());
        raw[16..24].copy_from_slice(&1u64.to_le_bytes());
        raw[24] = 1;
        raw[32..40].copy_from_slice(&41u64.to_le_bytes());
        let crc = crc32(&raw[..252]);
        raw[252..256].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(Record::decode(&raw), Some(confirmed(1)));
        // A v1 trial is granted the default try budget on migration.
        raw[25] = 2;
        raw[26] = 1;
        raw[40..48].copy_from_slice(&42u64.to_le_bytes());
        raw[48..56].copy_from_slice(&20_000u64.to_le_bytes());
        raw[56..88].copy_from_slice(&[7; 32]);
        let crc = crc32(&raw[..252]);
        raw[252..256].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(Record::decode(&raw), Some(staged(1)));
    }

    #[test]
    fn any_single_byte_damage_invalidates_the_copy() {
        let raw = staged(2).encode().unwrap();
        for at in 0..SECTOR {
            let mut bad = raw;
            bad[at] ^= 1;
            assert_eq!(Record::decode(&bad), None, "byte {at}");
        }
    }

    #[test]
    fn inconsistent_records_do_not_encode() {
        let mut bad = staged(2);
        bad.trial = Some(SlotId::A);
        assert_eq!(bad.encode(), None);
        let mut bad = staged(2);
        bad.trial_sequence = 41;
        assert_eq!(bad.encode(), None);
        let mut bad = staged(2);
        bad.tries_left = MAX_TRIES + 1;
        assert_eq!(bad.encode(), None);
        let mut bad = confirmed(1);
        bad.component_count = 1;
        assert_eq!(bad.encode(), None);
        let mut bad = confirmed(1);
        bad.previous = Some(SlotId::A);
        assert_eq!(bad.encode(), None);
        assert_eq!(confirmed(0).encode(), None);
    }

    #[test]
    fn trial_consumption_rollback_and_confirm() {
        // Two tries: each begin_boot consumes one before the candidate.
        let (r, d) = staged(2).begin_boot().unwrap();
        assert_eq!(d, BootDecision::Trial { slot: SlotId::B, tries_left: 1 });
        assert_eq!(r.generation, 3);
        let (r, d) = r.begin_boot().unwrap();
        assert_eq!(d, BootDecision::Trial { slot: SlotId::B, tries_left: 0 });
        // Exhausted: automatic rollback, candidate cleared, no loop.
        let (r, d) = r.begin_boot().unwrap();
        assert_eq!(d, BootDecision::RolledBack { to: SlotId::A, from: SlotId::B });
        assert_eq!(r.trial, None);
        assert_eq!(r.reason, Reason::TrialExhausted);
        let (r2, d) = r.begin_boot().unwrap();
        assert_eq!(d, BootDecision::KnownGood(SlotId::A));
        assert_eq!(r2, r, "known-good boot must not bump the generation");

        // Confirm promotes the candidate and keeps the old slot previous;
        // selected() then agrees with the confirmed slot (the --check bug).
        let r = staged(2).confirm().unwrap();
        assert_eq!(r.active, SlotId::B);
        assert_eq!(r.active_sequence, 42);
        assert_eq!(r.previous, Some(SlotId::A));
        assert_eq!(r.selected(), SlotId::B);
        // Manual rollback swaps back, and again (both directions).
        let r = r.manual_rollback().unwrap();
        assert_eq!((r.active, r.previous, r.reason), (SlotId::A, Some(SlotId::B), Reason::Manual));
        let r = r.manual_rollback().unwrap();
        assert_eq!((r.active, r.previous), (SlotId::B, Some(SlotId::A)));
        // Manual rollback with a trial armed drops the trial.
        let r = staged(2).manual_rollback().unwrap();
        assert_eq!((r.active, r.trial, r.reason), (SlotId::A, None, Reason::Manual));
        // Nothing to roll back to on a fresh record.
        assert_eq!(confirmed(1).manual_rollback(), None);
    }

    #[test]
    fn arm_trial_guards() {
        let base = confirmed(1);
        let bare = base
            .arm_trial(SlotId::B, 42, 2, [ComponentInfo::default(); MAX_COMPONENTS], 0)
            .unwrap();
        assert_eq!(bare.selected(), SlotId::B);
        assert_eq!(base.arm_trial(SlotId::A, 42, 2, Default::default(), 0), None);
        assert_eq!(base.arm_trial(SlotId::B, 41, 2, Default::default(), 0), None);
        assert_eq!(base.arm_trial(SlotId::B, 42, 0, Default::default(), 0), None);
        assert_eq!(base.arm_trial(SlotId::B, 42, MAX_TRIES + 1, Default::default(), 0), None);
        assert_eq!(bare.arm_trial(SlotId::A, 43, 2, Default::default(), 0), None);
        assert_eq!(bare.disarm().unwrap().trial, None);
        assert_eq!(base.disarm(), None);
    }

    #[test]
    fn classify_picks_highest_generation_and_refuses_ambiguity() {
        let zero = [0u8; SECTOR];
        let gen1 = confirmed(1).encode().unwrap();
        let gen2 = staged(2).encode().unwrap();
        let mut torn = gen2;
        torn[100] ^= 1;
        assert_eq!(classify([&zero, &zero]), Copies::Uninitialized);
        assert_eq!(
            classify([&torn, &zero]),
            Copies::TornFirstCommit { torn_copy: 0 }
        );
        assert_eq!(
            classify([&gen1, &torn]),
            Copies::Current { record: confirmed(1), copy: 0 }
        );
        assert_eq!(
            classify([&gen1, &gen2]),
            Copies::Current { record: staged(2), copy: 1 }
        );
        assert_eq!(
            classify([&gen2, &gen2]),
            Copies::Current { record: staged(2), copy: 0 }
        );
        let mut other = staged(2);
        other.trial_sequence = 43;
        assert_eq!(classify([&gen2, &other.encode().unwrap()]), Copies::Ambiguous);
        assert_eq!(classify([&torn, &torn]), Copies::Ambiguous);
    }
}
