//! Host-tested RAM adapter for the exact d32 FAT library. No platform I/O.
#![forbid(unsafe_code)]

use core::ops::Range;
use fat::{BlockDevice, FatError, FatFs, FatTimestamp, Result, SECTOR_SIZE};

pub const MAX_ROOT_BYTES: usize = 128 * 1024 * 1024;

/// Exclusive access to exactly the initialized portion of reserved RAM.
/// There is deliberately no Copy, Clone, pointer constructor, hardware handle,
/// or DurableBlockDevice implementation.
pub struct RamDisk<'a> {
    bytes: &'a mut [u8],
}

impl<'a> RamDisk<'a> {
    pub fn from_payload(bytes: &'a mut [u8]) -> Result<Self> {
        if !(SECTOR_SIZE..=MAX_ROOT_BYTES).contains(&bytes.len()) || bytes.len() % SECTOR_SIZE != 0
        {
            return Err(FatError::Io);
        }
        Ok(Self { bytes })
    }

    pub fn sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR_SIZE) as u64
    }

    fn range(&self, lba: u64, bytes: usize) -> Result<Range<usize>> {
        if bytes == 0 || bytes % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let start = usize::try_from(lba)
            .ok()
            .and_then(|lba| lba.checked_mul(SECTOR_SIZE))
            .ok_or(FatError::Io)?;
        let end = start.checked_add(bytes).ok_or(FatError::Io)?;
        if end > self.bytes.len() {
            return Err(FatError::Io);
        }
        Ok(start..end)
    }

    // Only the package-generated FAT32 superfloppy is a Live root. In d32
    // FatFs::mount alone can accept a readable prefix of a shorter payload:
    // it has no device-size parameter. This small gate bounds the BPB before
    // letting the real d32 filesystem do the normal mount.
    fn validate_layout(&self) -> Result<()> {
        let b = &self.bytes[..SECTOR_SIZE];
        let le16 = |at: usize| u16::from_le_bytes([b[at], b[at + 1]]);
        let le32 = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let cluster_sectors = u64::from(b[13]);
        let reserved = u64::from(le16(14));
        let copies = u64::from(b[16]);
        let total = u64::from(le32(32));
        let fat_len = u64::from(le32(36));
        let root_cluster = u64::from(le32(44));
        let fs_info = u64::from(le16(48));
        if !matches!(b[0], 0xeb | 0xe9) || b[510..] != [0x55, 0xaa] {
            return Err(FatError::NotFat);
        }
        if le16(11) != SECTOR_SIZE as u16
            || !cluster_sectors.is_power_of_two()
            || cluster_sectors > 128
            || reserved == 0
            || !(1..=2).contains(&copies)
            || le16(17) != 0
            || le16(19) != 0
            || le16(22) != 0
            || le32(28) != 0
            || le16(40) != 0
            || le16(42) != 0
            || fat_len == 0
        {
            return Err(FatError::Unsupported);
        }
        // FAT count and size come from u8/u32 and the arithmetic widens.
        let meta = reserved + copies * fat_len;
        if total != self.sectors() || meta >= total {
            return Err(FatError::Corrupted);
        }
        let clusters = (total - meta) / cluster_sectors;
        if clusters < 65_525
            || !(2..clusters + 2).contains(&root_cluster)
            || fat_len * SECTOR_SIZE as u64 / 4 < clusters + 2
            || (fs_info != 0 && fs_info != u64::from(u16::MAX) && fs_info >= reserved)
        {
            return Err(FatError::Corrupted);
        }
        Ok(())
    }
}

impl BlockDevice for RamDisk<'_> {
    fn timestamp(&self) -> FatTimestamp {
        // Do not touch RTC/CMOS in this pre-device qualification stage.
        FatTimestamp::new(2026, 1, 1, 0, 0, 0)
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.read_sectors(lba, buf)
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        let range = self.range(lba, buf.len())?;
        self.bytes[range].copy_from_slice(buf);
        Ok(())
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        let range = self.range(lba, buf.len())?;
        buf.copy_from_slice(&self.bytes[range]);
        Ok(())
    }
}

pub fn mount_live_ram(payload: &mut [u8]) -> Result<FatFs<RamDisk<'_>>> {
    let device = RamDisk::from_payload(payload)?;
    device.validate_layout()?;
    FatFs::mount(device)
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use fat::FatType;
    use std::{env, fs, vec, vec::Vec};

    fn template() -> Vec<u8> {
        fs::read(env::var_os("QAH_RAM_ROOT_FIXTURE").expect("use private check-host.sh fixture"))
            .expect("synthetic FAT32 template")
    }

    #[test]
    fn exact_last_sector_and_multi_sector_window_do_not_touch_neighbours() {
        let mut guarded = [0xa7; 4 * SECTOR_SIZE];
        let range = SECTOR_SIZE..3 * SECTOR_SIZE;
        let mut disk = RamDisk::from_payload(&mut guarded[range]).unwrap();
        assert_eq!(disk.sectors(), 2);
        disk.write_sector(0, &[0x21; SECTOR_SIZE]).unwrap();
        disk.write_sector(1, &[0x42; SECTOR_SIZE]).unwrap();
        assert_eq!(disk.write_sector(2, &[0; SECTOR_SIZE]), Err(FatError::Io));
        let mut output = [0; 2 * SECTOR_SIZE];
        disk.read_sectors(0, &mut output).unwrap();
        assert_eq!(output[..SECTOR_SIZE], [0x21; SECTOR_SIZE]);
        assert_eq!(output[SECTOR_SIZE..], [0x42; SECTOR_SIZE]);
        assert_eq!(guarded[..SECTOR_SIZE], [0xa7; SECTOR_SIZE]);
        assert_eq!(guarded[3 * SECTOR_SIZE..], [0xa7; SECTOR_SIZE]);
    }

    #[test]
    fn malformed_and_overflowed_io_fail_before_touching_any_byte() {
        assert!(RamDisk::from_payload(&mut []).is_err());
        assert!(RamDisk::from_payload(&mut [0; SECTOR_SIZE + 1]).is_err());
        let mut bytes = [0xcc; SECTOR_SIZE];
        let mut disk = RamDisk::from_payload(&mut bytes).unwrap();
        let mut output = [0x71; SECTOR_SIZE * 2];
        assert_eq!(disk.read_sectors(0, &mut output), Err(FatError::Io));
        assert_eq!(disk.read_sectors(1, &mut []), Err(FatError::Io));
        assert_eq!(
            disk.read_sectors(0, &mut output[..SECTOR_SIZE - 1]),
            Err(FatError::Io)
        );
        for lba in [u64::MAX, usize::MAX as u64 / SECTOR_SIZE as u64, 1] {
            assert_eq!(disk.read_sectors(lba, &mut output), Err(FatError::Io));
            assert_eq!(disk.write_sector(lba, &[0; SECTOR_SIZE]), Err(FatError::Io));
        }
        assert_eq!(output, [0x71; SECTOR_SIZE * 2]);
        assert_eq!(bytes, [0xcc; SECTOR_SIZE]);
    }

    #[test]
    fn d32_fat_reads_and_writes_across_clusters_only_in_ram() {
        let original = template();
        let mut ram = original.clone();
        let data: Vec<u8> = (0..4097).map(|i| (i * 13 + 19) as u8).collect();
        let name = "/docs/Live notes.bin";
        {
            let mut volume = mount_live_ram(&mut ram).unwrap();
            assert_eq!(volume.fat_type(), FatType::Fat32);
            assert_eq!(volume.label(), "QAHLIVETST");
            assert_eq!(volume.stats().unwrap().partition_start, 0);
            volume.mkdir_p("/docs").unwrap();
            volume.set_clean(false).unwrap();
            volume.write_all(name, &data).unwrap();
            volume.sync().unwrap();
        }
        assert!(
            ram != original,
            "the RAM backing bytes must actually change"
        );
        {
            let mut again = mount_live_ram(&mut ram).unwrap();
            assert!(again.is_dirty().unwrap());
            let entry = again.lookup(name).unwrap();
            assert_eq!(again.read_all(&entry).unwrap(), data);
            again.set_clean(true).unwrap();
            again.sync().unwrap();
        }
        {
            let mut again = mount_live_ram(&mut ram).unwrap();
            assert!(!again.is_dirty().unwrap());
            again.remove(name).unwrap();
            assert_eq!(again.lookup(name).err(), Some(FatError::NotFound));
        }

        // A fresh start takes RAM bytes from the original, not the old session.
        let mut fresh = template();
        assert!(fresh == original);
        let mut fresh = mount_live_ram(&mut fresh).unwrap();
        assert_eq!(fresh.lookup(name).err(), Some(FatError::NotFound));
    }

    #[test]
    fn d32_fsck_releases_an_orphan_in_both_ram_fat_copies() {
        let original = template();
        let mut ram = original.clone();
        let reserved = u16::from_le_bytes(ram[14..16].try_into().unwrap()) as usize;
        let fat_len = u32::from_le_bytes(ram[36..40].try_into().unwrap()) as usize;
        assert_eq!(ram[16], 2);
        // Select an empty cluster of the synthetic volume and model the effect
        // of a reset between allocating it and publishing a directory entry.
        let orphan_offset = |copy: usize| (reserved + copy * fat_len) * SECTOR_SIZE + 7 * 4;
        for copy in 0..2 {
            let off = orphan_offset(copy);
            assert_eq!(&ram[off..off + 4], &[0; 4]);
            ram[off..off + 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        }
        let mut disk = mount_live_ram(&mut ram).unwrap();
        disk.set_clean(false).unwrap();
        assert!(disk.is_dirty().unwrap());
        assert_eq!(disk.fsck().unwrap(), (1, 0));
        disk.set_clean(true).unwrap();
        disk.sync().unwrap();
        drop(disk);
        for copy in 0..2 {
            let off = orphan_offset(copy);
            assert_eq!(&ram[off..off + 4], &[0; 4]);
        }
        assert!(template() == original);
    }

    #[test]
    fn live_mount_refuses_mismatched_superfloppy_metadata_before_writes() {
        let original = template();
        let mut changed = original.clone();
        changed.truncate(changed.len() - SECTOR_SIZE);
        let before = changed.clone();
        assert!(FatFs::mount(RamDisk::from_payload(&mut changed).unwrap()).is_ok());
        assert_eq!(
            mount_live_ram(&mut changed).err(),
            Some(FatError::Corrupted)
        );
        assert!(before == changed);
        for (off, bytes, outcome) in [
            (28, &1u32.to_le_bytes()[..], FatError::Unsupported), // different physical layout
            (36, &u32::MAX.to_le_bytes()[..], FatError::Corrupted),
            (48, &255u16.to_le_bytes()[..], FatError::Corrupted),
            (510, &[0, 0][..], FatError::NotFat),
        ] {
            let mut changed = original.clone();
            changed[off..off + bytes.len()].copy_from_slice(bytes);
            let before = changed.clone();
            assert_eq!(mount_live_ram(&mut changed).err(), Some(outcome));
            assert!(before == changed);
        }
        assert_eq!(
            mount_live_ram(&mut vec![0; SECTOR_SIZE]).err(),
            Some(FatError::NotFat)
        );
    }
}
