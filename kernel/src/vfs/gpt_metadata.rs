//! Versioned GPT structure observation of the exact NVMe route already selected
//! by VFS. Never changes the original mount result, matches an EFI origin, or
//! selects partitions. This is diagnostic only and never probes another disk.

use abi::gpt_geometry::{self as gpt, ReadSectors512, Reject, Scratch, SECTOR};
use fat::FatError;

use crate::nvme::{GptMetadataRoute, NvmeDisk};
use crate::sync::Mutex;
use crate::vfs::Disk;

// Static opt-in scratch; do not put the table state on the early stack or
// allocate while handling a failed mount. Only boot VFS init calls this
// helper. No VFS lock is held, and the NVMe driver never takes this lock.
static SCRATCH: Mutex<Scratch> = Mutex::new("wp163-gpt-metadata", Scratch::new());

struct ReadOnlyMetadata {
    device: NvmeDisk,
    route: GptMetadataRoute,
}

impl ReadSectors512 for ReadOnlyMetadata {
    fn capacity_blocks(&mut self) -> Result<u64, Reject> {
        (self.device.gpt_metadata_route() == Some(self.route))
            .then_some(self.route.blocks)
            .ok_or(Reject::Io)
    }

    fn read_sector(&mut self, lba: u64, dst: &mut [u8; SECTOR]) -> Result<(), Reject> {
        self.device.read_gpt_metadata(self.route, lba, dst).map_err(|_| Reject::Io)
    }
}

fn label(why: Reject) -> &'static str {
    match why {
        Reject::Io => "read-error",
        Reject::ImageSize => "image-size",
        Reject::ProtectiveMbr => "protective-mbr",
        Reject::Header => "gpt-header",
        Reject::HeaderCrc => "gpt-header-crc",
        Reject::TablesDiffer => "gpt-copy-mismatch",
        Reject::TableCrc => "gpt-table-crc",
        Reject::Entry => "partition-entry",
        Reject::Overlap => "partition-overlap",
        Reject::DuplicateGuid => "partition-guid",
    }
}

pub(super) fn preserve_mount_error(selected: Disk, error: FatError) -> FatError {
    if error != FatError::NotFat {
        return error;
    }
    let Disk::Nvme(device) = selected else {
        return error;
    };
    let Some(route) = device.gpt_metadata_route() else {
        crate::serial_println!(
            "QAHGPTMETA/1 result=refused reason=unknown-nvme-format-or-capacity root=not-mounted efi=unbound active-slot=unknown data=not-mounted"
        );
        return error;
    };
    let observed = {
        let mut scratch = SCRATCH.lock();
        gpt::verify(&mut ReadOnlyMetadata { device, route }, &mut scratch)
    };
    match observed {
        Ok(info) => crate::serial_println!(
            "QAHGPTMETA/1 result=observed transport=nvme bar={:x} nsid={} logical-bytes=512 blocks={} entries={} usable-start={} usable-end={} root=not-mounted efi=unbound active-slot=unknown data=not-mounted",
            route.bar,
            route.namespace,
            info.device_blocks,
            info.occupied_entries,
            info.usable_lbas.first_lba,
            info.usable_lbas.last_lba,
        ),
        Err(e) => crate::serial_println!(
            "QAHGPTMETA/1 result=refused reason={} transport=nvme bar={:x} nsid={} root=not-mounted efi=unbound active-slot=unknown data=not-mounted",
            label(e),
            route.bar,
            route.namespace,
        ),
    }
    error
}
