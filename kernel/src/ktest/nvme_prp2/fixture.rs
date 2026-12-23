//! Pure description and byte oracle for the opt-in disposable fixture.
//! Nothing here establishes a host file's identity or authenticates hardware.

#[cfg(test)]
extern crate alloc;

use alloc::vec;

pub(super) const SECTOR: usize = 512;
const PAGE: usize = 8 * SECTOR;
pub(super) const LABEL: &str = "QAPRPTAIL01";
pub(super) const ROOT_CLUSTER: u32 = 2;
const ROOT_SECTORS: u64 = 131_072;
const TAIL_SECTORS: u64 = 64;
const DEVICE_SECTORS: u64 = 131_136;
const HEAD: u64 = ROOT_SECTORS;
const CONTROL: u64 = 131_080;
const POSITIVE: u64 = 131_088;
const FOOT: u64 = 131_135;
const HEAD_TAG: &[u8] = b"QAH/WP11.6/NVME-PRP2/1/TAIL-START";
const FOOT_TAG: &[u8] = b"QAH/WP11.6/NVME-PRP2/1/TAIL-END";
const SNAPSHOT: &[u8] = b"Volumes: read-only boot snapshot; selected device only\n\
Device: nvme0 reported-lbas=131136\n\
Root: mounted / FAT32 first-lba=0 bpb-sectors=131072\n\
Layout: whole-disk; secondary=none-in-root-view\n";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reject {
    Snapshot,
    Capacity,
    HeaderRead,
    Header,
    HeadRead,
    Head,
    FootRead,
    Foot,
    ControlRead,
    Control,
    PositiveRead,
    PageA,
    PageB,
}

impl Reject {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Snapshot => "boot snapshot is not the exact whole-disk NVMe FAT32 mount",
            Self::Capacity => "cached capacity or fixture ranges do not match",
            Self::HeaderRead => "LBA 0 READ failed",
            Self::Header => "LBA 0 is not the exact fixture BPB",
            Self::HeadRead => "tail start marker READ failed",
            Self::Head => "tail start marker differs",
            Self::FootRead => "tail end marker READ failed",
            Self::Foot => "tail end marker differs",
            Self::ControlRead => "8-sector READ failed",
            Self::Control => "8-sector control data differs",
            Self::PositiveRead => "16-sector READ failed",
            Self::PageA => "16-sector data differs in first 4 KiB",
            Self::PageB => "16-sector data differs in second 4 KiB",
        }
    }
}

// Its private field prevents bypassing the pre-I/O snapshot and bound check.
pub(super) struct Admitted(());

pub(super) fn admit(snapshot: &[u8], capacity: u64) -> Result<Admitted, Reject> {
    if snapshot != SNAPSHOT {
        return Err(Reject::Snapshot);
    }
    if ROOT_SECTORS.checked_add(TAIL_SECTORS) != Some(capacity)
        || capacity != DEVICE_SECTORS
        || !span(HEAD, 1, CONTROL)
        || !span(CONTROL, 8, POSITIVE)
        || !span(POSITIVE, 16, FOOT)
        || !span(FOOT, 1, capacity)
    {
        return Err(Reject::Capacity);
    }
    Ok(Admitted(()))
}

fn span(lba: u64, sectors: u64, limit: u64) -> bool {
    lba >= ROOT_SECTORS && sectors != 0 && lba.checked_add(sectors).is_some_and(|end| end <= limit)
}

fn header_matches(s: &[u8; SECTOR]) -> bool {
    let le16 = |i| u16::from_le_bytes([s[i], s[i + 1]]);
    let le32 = |i| u32::from_le_bytes([s[i], s[i + 1], s[i + 2], s[i + 3]]);
    s[0..3] == [0xeb, 0x58, 0x90]
        && s[3..11] == *b"mkfs.fat"
        && le16(11) == SECTOR as u16 && s[13] == 1
        && le16(14) == 32 && s[16] == 2 && le16(17) == 0
        && le16(19) == 0 && s[21] == 0xf8 && le16(22) == 0
        && le16(24) == 32 && le16(26) == 8 && le32(28) == 0
        && u64::from(le32(32)) == ROOT_SECTORS && le32(36) == 1009
        && le16(40) == 0 && le16(42) == 0 && le32(44) == ROOT_CLUSTER
        && le16(48) == 1 && le16(50) == 6
        && s[64..67] == [0x80, 0, 0x29] && le32(67) == 0x1186_a2c5
        && &s[71..82] == LABEL.as_bytes() && s[82..90] == *b"FAT32   "
        && s[446..510].iter().all(|&b| b == 0) && s[510..] == [0x55, 0xaa]
}

fn marker_matches(sector: &[u8; SECTOR], tag: &[u8], seed: usize) -> bool {
    sector.iter().copied().enumerate().all(|(i, b)| {
        let expected = tag.get(i).copied().unwrap_or_else(|| (1 + (i * 31 + seed) % 251) as u8);
        b == expected
    })
}

fn page_matches(page: &[u8], base: u8, seed: usize) -> bool {
    page.len() == PAGE && page.iter().copied().enumerate().all(|(i, b)| {
        // Bounded by PAGE; ranges 1..=85, 86..=170 and 171..=255 are disjoint.
        let offset = (i * 19 + (i / SECTOR) * 13 + (i / 64) * 11 + seed) % 85;
        b == base + offset as u8
    })
}

impl Admitted {
    pub(super) fn read_and_compare<E>(self, mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>) -> Result<(), Reject> {
        let mut sector = [0; SECTOR];
        read(0, &mut sector).map_err(|_| Reject::HeaderRead)?;
        if !header_matches(&sector) {
            return Err(Reject::Header);
        }
        sector.fill(0);
        read(HEAD, &mut sector).map_err(|_| Reject::HeadRead)?;
        if !marker_matches(&sector, HEAD_TAG, 47) {
            return Err(Reject::Head);
        }
        sector.fill(0);
        read(FOOT, &mut sector).map_err(|_| Reject::FootRead)?;
        if !marker_matches(&sector, FOOT_TAG, 153) {
            return Err(Reject::Foot);
        }

        // Separately cleared buffers and disjoint expected values. A stale,
        // copied or partially filled DMA page cannot meet the byte oracle.
        let mut control = vec![0; PAGE];
        read(CONTROL, &mut control).map_err(|_| Reject::ControlRead)?;
        if !page_matches(&control, 1, 29) {
            return Err(Reject::Control);
        }
        let mut positive = vec![0; 2 * PAGE];
        read(POSITIVE, &mut positive).map_err(|_| Reject::PositiveRead)?;
        if !page_matches(&positive[..PAGE], 86, 47) {
            return Err(Reject::PageA);
        }
        if !page_matches(&positive[PAGE..], 171, 67) {
            return Err(Reject::PageB);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
