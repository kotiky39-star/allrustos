//! WP16.3 boot-control record: which slot boots, and which slot is on trial.
//!
//! The record lives in a dedicated `QAH-BOOTCTRL` GPT partition as two
//! copies, one in the partition's first sector and one in its last. A writer
//! never overwrites the copy that currently decides the boot: it writes the
//! next generation into the other copy, so a torn write invalidates only the
//! new copy (CRC mismatch) and the previous generation keeps selecting the
//! confirmed slot. The single sector write of the new copy is the atomic
//! commit point of staging a trial slot; everything before it (payload
//! writes, reread verification) leaves the selection unchanged.
//!
//! CRC32 is a torn-write/corruption check, not authentication: who may
//! stage is the signed-manifest policy of WP16.2, enforced before this
//! record is ever written. Confirming or rolling back a trial boot is
//! WP16.4; this module only defines the record and the selection rule.

pub const SECTOR: usize = 512;
pub const MAX_COMPONENTS: usize = 3;
const MAGIC: [u8; 8] = *b"QAHBC001";
const VERSION: u32 = 1;
/// Bytes of the sector the record occupies; the rest must stay zero.
const RECORD_LEN: usize = 256;
const CRC_AT: usize = RECORD_LEN - 4;
const COMPONENTS_AT: usize = 48;
const COMPONENT_LEN: usize = 8 + 32;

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
    fn code(self) -> u8 {
        match self {
            Self::A => 1,
            Self::B => 2,
        }
    }
    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::A),
            2 => Some(Self::B),
            _ => None,
        }
    }
}

/// One staged component as the externally verified manifest described it:
/// exact size and SHA-256. The writer hashes while writing and again on
/// reread; the boot side (WP16.4) can re-hash before trusting the trial.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ComponentInfo {
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub generation: u64,
    /// Last confirmed slot; the fallback that must stay bootable.
    pub active: SlotId,
    pub active_sequence: u64,
    /// Slot staged for one trial boot, if any. Never equal to `active`.
    pub trial: Option<SlotId>,
    pub trial_sequence: u64,
    pub components: [ComponentInfo; MAX_COMPONENTS],
    pub component_count: u8,
}

impl Record {
    pub fn selected(&self) -> SlotId {
        self.trial.unwrap_or(self.active)
    }

    fn consistent(&self) -> bool {
        if self.generation == 0 {
            return false;
        }
        match self.trial {
            None => {
                self.trial_sequence == 0
                    && self.component_count == 0
                    && self.components.iter().all(|c| *c == ComponentInfo::default())
            }
            Some(trial) => {
                trial != self.active
                    && self.trial_sequence > self.active_sequence
                    && (1..=MAX_COMPONENTS as u8).contains(&self.component_count)
                    && self.components[..self.component_count as usize]
                        .iter()
                        .all(|c| c.size > 0 && c.sha256 != [0; 32])
                    && self.components[self.component_count as usize..]
                        .iter()
                        .all(|c| *c == ComponentInfo::default())
            }
        }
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
        // 27..32 reserved for WP16.4 trial counters; must stay zero in v1.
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
        if raw[..8] != MAGIC
            || u32_at(raw, 8) != VERSION
            || u32_at(raw, 12) != RECORD_LEN as u32
            || raw[27..32].iter().any(|&b| b != 0)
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
        let record = Self {
            generation: u64_at(raw, 16),
            active: SlotId::from_code(raw[24])?,
            active_sequence: u64_at(raw, 32),
            trial: match raw[25] {
                0 => None,
                code => Some(SlotId::from_code(code)?),
            },
            trial_sequence: u64_at(raw, 40),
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
        let mut bad = confirmed(1);
        bad.component_count = 1;
        assert_eq!(bad.encode(), None);
        assert_eq!(confirmed(0).encode(), None);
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
