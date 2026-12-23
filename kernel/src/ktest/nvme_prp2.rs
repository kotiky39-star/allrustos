//! Manual qualification of an already-mounted disposable NVMe root. No
//! implicit enumeration, reset, additional device handle or filesystem I/O.

use alloc::string::ToString;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::sys::{errno, open_flags::O_RDONLY};
use fat::{BlockDevice, FatType};

use super::TestResult;
use crate::{nvme, vfs};

mod fixture;

pub(super) const TEST_NAME: &str = "nvme-prp2";
static ATTEMPTED: AtomicBool = AtomicBool::new(false);

pub(super) fn run() -> TestResult {
    // The global VFS volume is set only after mount and ordinary boot checks.
    // Copy the handle under VOLUME, with no reads, writes or cache activity.
    // Do not call FatFs::stats/lookup/read: even cache eviction could write.
    let mut disk = vfs::with_volume(|fs| {
        let vfs::Disk::Nvme(disk) = *fs.device() else { return Err(errno::EINVAL) };
        if fs.fat_type() != FatType::Fat32
            || fs.cluster_size() != fixture::SECTOR as u32
            || fs.label() != fixture::LABEL
            || fs.root().first_cluster != fixture::ROOT_CLUSTER
        {
            return Err(errno::EINVAL);
        }
        Ok(disk)
    }).map_err(|_| "requires the exact already-mounted NVMe FAT32 fixture".to_string())?;

    // VOLUME is released. The fixed /proc pseudo-file reads the immutable
    // boot-time snapshot of the same volume; it has no FAT/disk content.
    let mut snapshot = vfs::open("/", "/proc/volumes", O_RDONLY)
        .map_err(|_| "mounted-root snapshot unavailable".to_string())?;
    if snapshot.pseudo != Some(vfs::Pseudo::Volumes) {
        return Err("mounted-root snapshot is not the kernel pseudo-file".to_string());
    }
    let mut report = [0; 256];
    let read = vfs::read(&mut snapshot, &mut report)
        .map_err(|_| "mounted-root snapshot read failed".to_string())?;
    // reported_lbas is the driver's cached Identify result. It issues no I/O.
    let bound = fixture::admit(&report[..read], nvme::reported_lbas())
        .map_err(|e| e.message().to_string())?;

    // A prepared boot has exactly one attempt. Don't replay an incomplete
    // result against the same image/trace, including after an I/O failure.
    ATTEMPTED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "fixture attempt already made in this boot".to_string())?;

    // The read-only qualification bypasses the mutable FAT cache. The
    // 4096/8192-byte requests use the real driver's single-READ-sized path.
    bound.read_and_compare(|lba, buf| disk.read_sectors(lba, buf))
        .map_err(|e| e.message().to_string())?;
    Ok("WP116_NVME_PRP2_V1_PASS control=131080+8 positive=131088+16 bytes=4096+8192".to_string())
}
