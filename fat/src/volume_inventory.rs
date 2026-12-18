//! Boot-time inventory of the *selected* disk. Data-only view; never a mount
//! table, never opens a secondary partition or checks its filesystem.
use crate::{FatType, SECTOR_SIZE, le32};
use alloc::string::String;
use core::fmt::Write as _;

const MBR_ENTRY_OFFSET: usize = 0x1be;
const ENTRY_SIZE: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Primary {
    pub slot: u8,
    pub kind: u8,
    pub first_lba: u64,
    pub blocks: u64,
    pub mounted_root: bool,
}
impl Primary {
    fn end_exclusive(self) -> u64 {
        self.first_lba + self.blocks
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    WholeDisk,
    Mbr,
    UnverifiedCapacity,
    ProtectiveOrHybrid,
    Extended,
    InvalidEntry,
    Overlapping,
    RootMismatch,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Inventory {
    pub layout: Layout,
    pub root_kind: FatType,
    pub root_start: u64,
    pub root_blocks: u64,
    pub reported_device_blocks: Option<u64>,
    entries: [Option<Primary>; 4],
}

fn primary(
    sector: &[u8; SECTOR_SIZE],
    device_blocks: u64,
    root_start: u64,
    root_blocks: u64,
) -> core::result::Result<[Option<Primary>; 4], Layout> {
    if sector[510..] != [0x55, 0xaa] {
        return Err(Layout::InvalidEntry);
    }

    let mut entries: [Option<Primary>; 4] = [None; 4];
    let mut witnessed_root = false;
    for slot in 0..4 {
        let start = MBR_ENTRY_OFFSET + ENTRY_SIZE * slot;
        let e = &sector[start..start + ENTRY_SIZE];
        let kind = e[4];
        if kind == 0xee {
            return Err(Layout::ProtectiveOrHybrid);
        }
        if matches!(kind, 0x05 | 0x0f | 0x85) {
            return Err(Layout::Extended);
        }
        let first_lba = u64::from(le32(e, 8));
        let blocks = u64::from(le32(e, 12));
        if kind == 0 {
            if e.iter().any(|&v| v != 0) {
                return Err(Layout::InvalidEntry);
            }
            continue;
        }
        let entry = Primary {
            slot: (slot + 1) as u8,
            kind,
            first_lba,
            blocks,
            mounted_root: first_lba == root_start,
        };
        if !matches!(e[0], 0 | 0x80)
            || first_lba == 0
            || blocks == 0
            || entry.end_exclusive() > device_blocks
            || entry.end_exclusive() > (1u64 << 32)
        {
            return Err(Layout::InvalidEntry);
        }
        if entries.iter().flatten().any(|old| {
            old.first_lba < entry.end_exclusive() && entry.first_lba < old.end_exclusive()
        }) {
            return Err(Layout::Overlapping);
        }
        if entry.mounted_root {
            if !matches!(kind, 0x04 | 0x06 | 0x0b | 0x0c | 0x0e | 0xef)
                || root_blocks == 0
                || root_blocks > blocks
            {
                return Err(Layout::RootMismatch);
            }
            witnessed_root = true;
        }
        entries[slot] = Some(entry);
    }
    if !witnessed_root {
        return Err(Layout::RootMismatch);
    }
    Ok(entries)
}

impl Inventory {
    // All boot parameters come from actual successful FAT parsing of the
    // selected root. The optional bound is cached controller metadata.
    pub(crate) fn from_boot_sector(
        sector: &[u8; SECTOR_SIZE],
        root_kind: FatType,
        root_start: u64,
        root_blocks: u64,
        reported_device_blocks: Option<u64>,
    ) -> Self {
        let reported_device_blocks = reported_device_blocks.filter(|&n| n != 0);
        let (layout, entries) = if root_start == 0 {
            if reported_device_blocks.is_some_and(|capacity| root_blocks > capacity) {
                (Layout::RootMismatch, [None; 4])
            } else {
                (Layout::WholeDisk, [None; 4])
            }
        } else if let Some(cap) = reported_device_blocks {
            match primary(sector, cap, root_start, root_blocks) {
                Ok(found) => (Layout::Mbr, found),
                Err(why) => (why, [None; 4]),
            }
        } else {
            (Layout::UnverifiedCapacity, [None; 4])
        };
        Self {
            layout,
            root_kind,
            root_start,
            root_blocks,
            reported_device_blocks,
            entries,
        }
    }

    pub fn entries(&self) -> impl Iterator<Item = &Primary> {
        self.entries.iter().flatten()
    }

    /// The caller supplies the known constant storage-driver label. No
    /// control characters from the disk are exposed or interpreted.
    pub fn report(&self, driver: &str) -> String {
        let mut out = String::from("Volumes: read-only boot snapshot; selected device only\n");
        if let Some(blocks) = self.reported_device_blocks {
            let _ = writeln!(out, "Device: {} reported-lbas={}", driver, blocks);
        } else {
            let _ = writeln!(out, "Device: {} reported-lbas=unavailable", driver);
        }
        let _ = writeln!(
            out,
            "Root: mounted / {} first-lba={} bpb-sectors={}",
            if self.root_kind == FatType::Fat32 {
                "FAT32"
            } else {
                "FAT16"
            },
            self.root_start,
            self.root_blocks
        );
        let label = match self.layout {
            Layout::WholeDisk => "whole-disk; secondary=none-in-root-view",
            Layout::Mbr => "primary-mbr; secondary entries unprobed",
            Layout::UnverifiedCapacity => "not reported: no device capacity",
            Layout::ProtectiveOrHybrid => "not reported: protective or hybrid MBR",
            Layout::Extended => "not reported: extended partitions unsupported",
            Layout::InvalidEntry => "not reported: invalid primary entry",
            Layout::Overlapping => "not reported: overlapping entries",
            Layout::RootMismatch => "not reported: mounted root span not verified",
        };
        let _ = writeln!(out, "Layout: {}", label);
        for entry in self.entries() {
            let _ = writeln!(
                out,
                "MBR{} type={:02x} first-lba={} lbas={} {}",
                entry.slot,
                entry.kind,
                entry.first_lba,
                entry.blocks,
                if entry.mounted_root {
                    "mounted-root"
                } else {
                    "unmounted-unprobed"
                }
            );
        }
        out
    }
}
