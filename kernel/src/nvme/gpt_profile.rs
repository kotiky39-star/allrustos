//! Admission for one already-selected NVMe namespace, not general discovery.
//! Written against NVM Command Set 1.2 Identify Namespace (FLBAS, DPS, LBAF).
//! This deliberately admits only index zero, no separate/extended metadata,
//! and 512-byte logical data. Merely finding LBAF0's size is not sufficient.

pub(super) const FLBAS_OFFSET: u64 = 26;
pub(super) const DPS_OFFSET: u64 = 29;
const MIN_BLOCKS: u64 = 70;
const MAX_BLOCKS: u64 = u32::MAX as u64 / 512;

// Only metadata positions of the exact fixed-profile verifier can be read.
// This independent command-boundary check also guards future caller regressions.
pub(super) fn allowed_metadata_lba(blocks: u64, lba: u64) -> bool {
    (MIN_BLOCKS..=MAX_BLOCKS).contains(&blocks) && (lba <= 33 || (blocks - 33..blocks).contains(&lba))
}

pub(super) fn admit(blocks: u64, flbas: u8, dps: u8, lbaf0: u32) -> Option<u64> {
    let ms = lbaf0 & 0xFFFF;
    let lbads = (lbaf0 >> 16) & 0xFF;
    (flbas == 0 && dps == 0 && lbads == 9 && ms == 0 && (MIN_BLOCKS..=MAX_BLOCKS).contains(&blocks))
        .then_some(blocks)
}
