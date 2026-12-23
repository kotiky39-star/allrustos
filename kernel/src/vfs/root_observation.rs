//! Versioned observation of the existing single FAT root mount.
//! This is an addressed route on the current boot, not a physical/disk GUID,
//! EFI binding, active A/B slot, separate DATA mount, or authorization.
use alloc::string::String;
use core::fmt::Write as _;
use fat::volume_inventory::{Inventory, Layout};

#[derive(Clone, Copy)]
pub(super) enum Endpoint {
    /// Actual HBA base used by this driver, and the selected disk's SATA port.
    Ahci(u32, u8),
    /// The legacy I/O base of the selected PCI function. Queue zero is fixed.
    Virtio(u32),
    /// The controller's BAR and the namespace ID used by data I/O.
    Nvme(u64, u32),
    /// The attached descriptor index: primary/secondary, master/slave.
    Ata(u8),
}

pub(super) fn append(mut text: String, endpoint: Endpoint, inventory: &Inventory) -> String {
    let (transport, address, unit) = match endpoint {
        Endpoint::Ahci(base, port) => ("ahci", u64::from(base), u32::from(port)),
        Endpoint::Virtio(base) => ("virtio", u64::from(base), 0),
        Endpoint::Nvme(bar, namespace) => ("nvme", bar, namespace),
        Endpoint::Ata(drive) => ("ata", 0, u32::from(drive)),
    };
    let layout = match inventory.layout {
        Layout::WholeDisk => "whole",
        Layout::Mbr => "mbr",
        Layout::UnverifiedCapacity => "no-capacity",
        Layout::ProtectiveOrHybrid => "protective-or-hybrid",
        Layout::Extended => "extended",
        Layout::InvalidEntry => "invalid-entry",
        Layout::Overlapping => "overlap",
        Layout::RootMismatch => "root-mismatch",
    };
    let root = inventory.entries().find(|entry| entry.mounted_root);
    let slot = root.map_or(0, |entry| entry.slot);
    let partition_blocks = root.map_or(0, |entry| entry.blocks);
    // Capacity zero means unavailable. BPB sectors are the observed FAT volume
    // length, not an asserted partition length. DATA is not mounted by this VFS.
    let _ = writeln!(
        text,
        "QAHROOT/1 transport={transport} address={address:x} unit={unit} device-blocks={} layout={layout} root-start={} root-bpb={} mbr-slot={slot} mbr-blocks={partition_blocks} data=not-mounted efi=unbound",
        inventory.reported_device_blocks.unwrap_or_default(),
        inventory.root_start,
        inventory.root_blocks,
    );
    text
}
