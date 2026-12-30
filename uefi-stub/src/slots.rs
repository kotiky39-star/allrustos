//! A/B slot selection from the GPT boot disk.
//!
//! The loader is the actor that makes trial boots safe: it reads the
//! unified `QAH-BOOTCTRL` record (abi::stage_control) from the GPT disk
//! that contains its own ESP, consumes one trial try and persists that
//! consumption *before* the candidate kernel runs, rolls back to the
//! confirmed slot when tries are exhausted, and loads `kernel.elf` from
//! the selected `QAH-SYSTEM-A/B` partition. Layout comes from the GPT
//! itself (abi::gpt_geometry verification: protective MBR, mirrored
//! headers/tables, CRCs, no overlaps); nothing about partition positions
//! is compiled in. The ESP is bound to the disk by matching the unique
//! partition GUID in the loader device path's hard-drive node against a
//! GPT entry, so another disk with the same layout cannot be picked by
//! accident, and two matching disks are a refusal, not a guess.
//!
//! No GPT A/B layout (single FAT volume, legacy media): returns `None`
//! and the caller keeps the historical path — `kernel.elf` from the
//! loader's own volume, no slot decision. A GPT disk whose BOOTCTRL is
//! ambiguous is a hard error: guessing a slot is how installs brick.
//!
//! Live/RAM: the record is read and honoured for selection, but never
//! written — a trial try is not consumed and a rollback is not
//! persisted, matching the kernel's zero-write barrier.

use core::ffi::c_void;
use core::ptr::null_mut;

use abi::boot::{BOOT_SLOT_INFO_MAGIC, BootSlotInfo, boot_decision};
use abi::gpt_geometry::{self, EntryView, ReadSectors512, Region, Scratch};
use abi::release::sha256::Sha256;
use abi::stage_control::{
    BOOTCTRL_NAME, BOOTCTRL_TYPE_GUID, BootDecision, Copies, DATA_NAME, DATA_TYPE_GUID,
    ESP_TYPE_GUID, Record, SYSTEM_A_NAME, SYSTEM_A_TYPE_GUID, SYSTEM_B_NAME, SYSTEM_B_TYPE_GUID,
    SlotId, classify,
};

use crate::efi::*;
use crate::println;
use crate::{BootError, fail, open_protocol};

/// Result of a GPT slot decision: what to tell the kernel, and which
/// firmware volume to read `kernel.elf` from.
pub struct SlotBoot {
    pub info: BootSlotInfo,
    /// SimpleFileSystem handle of the selected system partition, if the
    /// firmware exposes one. `None` is a load failure for that slot.
    pub kernel_device: Option<EfiHandle>,
    /// Confirmed-slot volume to fall back to when the selected slot's
    /// kernel cannot be read: `(handle, slot, root region)`. The try stays consumed;
    /// the trial is neither confirmed nor cleared by a fallback boot.
    pub fallback: Option<(EfiHandle, SlotId, Region)>,
}

struct RoleEntry {
    region: Region,
    unique_guid: [u8; 16],
}

struct GptDisk {
    block_io: *mut EfiBlockIoProtocol,
    media_id: u32,
    a: RoleEntry,
    b: RoleEntry,
    data: Option<RoleEntry>,
    bootctrl: RoleEntry,
}

impl GptDisk {
    fn region(&self, slot: SlotId) -> Region {
        match slot {
            SlotId::A => self.a.region,
            SlotId::B => self.b.region,
        }
    }
    fn entry(&self, slot: SlotId) -> &RoleEntry {
        match slot {
            SlotId::A => &self.a,
            SlotId::B => &self.b,
        }
    }
}

/// Block I/O endpoint as a 512-byte-sector reader for GPT verification.
struct BlockReader {
    block_io: *mut EfiBlockIoProtocol,
    media_id: u32,
    blocks: u64,
}

/// Block I/O buffers must satisfy the media io_align; OVMF's AHCI
/// driver rejects unaligned write buffers with EFI_INVALID_PARAMETER.
/// All transfers bounce through this page-aligned buffer.
#[repr(align(4096))]
struct AlignedBuf([u8; 8192]);

impl BlockReader {
    fn read(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), EfiStatus> {
        let mut bounce = AlignedBuf([0; 8192]);
        let mut done = 0usize;
        while done < buf.len() {
            let chunk = (buf.len() - done).min(bounce.0.len());
            // SAFETY: block_io was obtained from firmware for this
            // handle and boot services are still active; the bounce
            // buffer is page-aligned and chunk is a multiple of the
            // 512-byte block size checked by the caller.
            let status = unsafe {
                ((*self.block_io).read_blocks)(
                    self.block_io,
                    self.media_id,
                    lba + (done / 512) as u64,
                    chunk,
                    bounce.0.as_mut_ptr() as *mut c_void,
                )
            };
            if status != EFI_SUCCESS {
                return Err(status);
            }
            buf[done..done + chunk].copy_from_slice(&bounce.0[..chunk]);
            done += chunk;
        }
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), EfiStatus> {
        let mut bounce = AlignedBuf([0; 8192]);
        bounce.0[..512].copy_from_slice(buf);
        // SAFETY: same endpoint as read(); the bounce buffer is
        // page-aligned and exactly one block is written from it.
        let status = unsafe {
            ((*self.block_io).write_blocks)(
                self.block_io,
                self.media_id,
                lba,
                512,
                bounce.0.as_ptr() as *const c_void,
            )
        };
        if status == EFI_SUCCESS { Ok(()) } else { Err(status) }
    }
    fn flush(&mut self) -> Result<(), EfiStatus> {
        // SAFETY: same endpoint; flush takes no buffers.
        let status = unsafe { ((*self.block_io).flush_blocks)(self.block_io) };
        if status == EFI_SUCCESS { Ok(()) } else { Err(status) }
    }
}

impl ReadSectors512 for BlockReader {
    fn capacity_blocks(&mut self) -> Result<u64, gpt_geometry::Reject> {
        Ok(self.blocks)
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> Result<(), gpt_geometry::Reject> {
        self.read(lba, buf).map_err(|_| gpt_geometry::Reject::Io)
    }
}

/// Hard-drive node facts from a device path: partition start LBA and,
/// for GPT media (signature type 2), the unique partition GUID.
struct HardDriveNode {
    start_lba: u64,
    unique_guid: Option<[u8; 16]>,
}

fn hard_drive_node(bs: *mut EfiBootServices, image: EfiHandle, handle: EfiHandle) -> Option<HardDriveNode> {
    let path: *mut EfiDevicePathProtocol = open_protocol(
        bs,
        handle,
        image,
        &EFI_DEVICE_PATH_PROTOCOL_GUID,
        "OpenProtocol(DevicePath)",
    )
    .ok()?;
    let mut found = None;
    let mut node = path as *const u8;
    // Bounded walk: a device path is a short node list ending in
    // type 0x7f/subtype 0xff; anything else is firmware nonsense we
    // refuse to follow forever.
    for _ in 0..64 {
        // SAFETY: node points into the firmware-owned device path; the
        // first four bytes are the node header by the UEFI contract.
        let (ty, subtype, len) = unsafe {
            (
                *node,
                *node.add(1),
                usize::from(u16::from_le_bytes([*node.add(2), *node.add(3)])),
            )
        };
        if len < 4 {
            return None;
        }
        if ty == 0x7f && subtype == 0xff {
            return found;
        }
        if ty == 4 && subtype == 1 {
            if len < 42 {
                return None;
            }
            // SAFETY: len >= 42 covers the hard-drive node fields read
            // below (start LBA at 8, signature at 24, signature type 41).
            let (start_lba, signature, signature_type) = unsafe {
                let mut start = [0u8; 8];
                core::ptr::copy_nonoverlapping(node.add(8), start.as_mut_ptr(), 8);
                let mut signature = [0u8; 16];
                core::ptr::copy_nonoverlapping(node.add(24), signature.as_mut_ptr(), 16);
                (u64::from_le_bytes(start), signature, *node.add(41))
            };
            found = Some(HardDriveNode {
                start_lba,
                unique_guid: (signature_type == 2).then_some(signature),
            });
        }
        // SAFETY: len is the firmware-declared node length (>= 4 checked
        // above); the next node or the end node follows it.
        node = unsafe { node.add(len) };
    }
    None
}

/// All handles supporting `guid`, as a firmware-allocated buffer the
/// caller frees with FreePool. Empty on any error.
fn handles_for(
    bs: *mut EfiBootServices,
    guid: &EfiGuid,
) -> (*mut EfiHandle, usize) {
    let mut count = 0usize;
    let mut buffer: *mut EfiHandle = null_mut();
    // SAFETY: boot services active; firmware allocates the handle array
    // and reports its length in count.
    let status = unsafe {
        ((*bs).locate_handle_buffer)(BY_PROTOCOL, guid, null_mut(), &mut count, &mut buffer)
    };
    if status != EFI_SUCCESS || buffer.is_null() {
        (null_mut(), 0)
    } else {
        (buffer, count)
    }
}

fn utf16_matches(raw: &[u8], ascii: &[u8]) -> bool {
    raw.chunks_exact(2)
        .enumerate()
        .all(|(i, v)| v[0] == ascii.get(i).copied().unwrap_or(0) && v[1] == 0)
}

/// Inspect one whole-disk Block I/O handle as a candidate A/B GPT disk.
/// `esp_guid` is the unique GUID of the loader's own ESP partition: the
/// disk only qualifies when it contains that exact ESP entry plus the
/// SYSTEM-A, SYSTEM-B and BOOTCTRL roles (DATA optional).
fn inspect_disk(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    handle: EfiHandle,
    esp_guid: [u8; 16],
) -> Option<GptDisk> {
    let block_io: *mut EfiBlockIoProtocol =
        open_protocol(bs, handle, image, &EFI_BLOCK_IO_PROTOCOL_GUID, "OpenProtocol(BlockIo)")
            .ok()?;
    // SAFETY: protocol obtained from firmware; media is part of it.
    let media = unsafe { *(*block_io).media };
    if media.logical_partition != 0
        || media.media_present == 0
        || media.block_size != 512
        || media.last_block == u64::MAX
    {
        return None;
    }
    let mut reader = BlockReader {
        block_io,
        media_id: media.media_id,
        blocks: media.last_block + 1,
    };
    let roles: [([u8; 16], &[u8]); 4] = [
        (SYSTEM_A_TYPE_GUID, SYSTEM_A_NAME),
        (SYSTEM_B_TYPE_GUID, SYSTEM_B_NAME),
        (DATA_TYPE_GUID, DATA_NAME),
        (BOOTCTRL_TYPE_GUID, BOOTCTRL_NAME),
    ];
    let mut found: [Option<RoleEntry>; 4] = [None, None, None, None];
    let mut esp_matches = false;
    let mut scratch = Scratch::new();
    let verified = gpt_geometry::verify_preview(&mut reader, &mut scratch, |entry: EntryView<'_>| {
        if entry.type_guid == ESP_TYPE_GUID && entry.unique_guid == esp_guid {
            esp_matches = true;
        }
        for (i, (kind, name)) in roles.iter().enumerate() {
            let label_ok = utf16_matches(entry.name_utf16le, name);
            if entry.type_guid == *kind {
                if !label_ok || entry.attribs != 0 || found[i].is_some() {
                    return Err(());
                }
                found[i] = Some(RoleEntry { region: entry.region, unique_guid: entry.unique_guid });
                return Ok(());
            }
            if label_ok {
                return Err(());
            }
        }
        Ok(())
    });
    if verified.is_err() || !esp_matches {
        return None;
    }
    let [Some(a), Some(b), data, Some(bootctrl)] = found else {
        return None;
    };
    if bootctrl.region.last_lba <= bootctrl.region.first_lba {
        return None;
    }
    Some(GptDisk { block_io, media_id: media.media_id, a, b, data, bootctrl })
}

/// Firmware volume handle for one system partition, matched by the
/// hard-drive node (start LBA + unique GUID), never by enumeration order.
fn volume_handle(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    entry: &RoleEntry,
) -> Option<EfiHandle> {
    let (buffer, count) = handles_for(bs, &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID);
    if buffer.is_null() {
        return None;
    }
    let mut found = None;
    for i in 0..count {
        // SAFETY: i < count, the array firmware allocated in handles_for.
        let handle = unsafe { *buffer.add(i) };
        if let Some(node) = hard_drive_node(bs, image, handle)
            && node.start_lba == entry.region.first_lba
            && node.unique_guid == Some(entry.unique_guid)
        {
            if found.is_some() {
                found = None;
                break;
            }
            found = Some(handle);
        }
    }
    // SAFETY: buffer came from LocateHandleBuffer and is freed once.
    unsafe {
        ((*bs).free_pool)(buffer as *mut c_void);
    }
    found
}

fn copy_lba(bootctrl: Region, copy: usize) -> u64 {
    if copy == 0 { bootctrl.first_lba } else { bootctrl.last_lba }
}

fn read_copies(reader: &mut BlockReader, bootctrl: Region) -> Result<Copies, EfiStatus> {
    let (mut first, mut last) = ([0u8; 512], [0u8; 512]);
    reader.read(copy_lba(bootctrl, 0), &mut first)?;
    reader.read(copy_lba(bootctrl, 1), &mut last)?;
    Ok(classify([&first, &last]))
}

/// Persist `record` into the copy that is not authoritative, flush, and
/// confirm it reads back as the authoritative record. Only then may the
/// transition be acted on (candidate started, rollback reported).
fn persist(
    reader: &mut BlockReader,
    bootctrl: Region,
    authoritative_copy: usize,
    record: &Record,
) -> Result<(), EfiStatus> {
    let raw = record.encode().ok_or(EFI_LOAD_ERROR)?;
    let copy = 1 - authoritative_copy;
    reader.write_sector(copy_lba(bootctrl, copy), &raw)?;
    reader.flush()?;
    match read_copies(reader, bootctrl)? {
        Copies::Current { record: chosen, copy: chosen_copy }
            if chosen == *record && chosen_copy == copy =>
        {
            Ok(())
        }
        _ => Err(EFI_DEVICE_ERROR),
    }
}

/// Re-hash the staged components at the start of the candidate partition
/// (512-aligned stride, as the stage-ab writer laid them out). A bare
/// re-arm records no components and skips this; the kernel file itself
/// is still validated as ELF by the caller before it runs.
fn verify_components(
    reader: &mut BlockReader,
    region: Region,
    record: &Record,
) -> bool {
    let capacity = (region.last_lba - region.first_lba + 1) * 512;
    let mut offset = 0u64;
    for component in &record.components[..record.component_count as usize] {
        if component.size == 0 || offset.checked_add(component.size).is_none_or(|end| end > capacity) {
            return false;
        }
        let mut sha = Sha256::new();
        let mut left = component.size;
        let mut lba = region.first_lba + offset / 512;
        let mut buf = [0u8; 8192];
        while left > 0 {
            let sectors = (left.div_ceil(512) as usize).min(buf.len() / 512);
            if reader.read(lba, &mut buf[..sectors * 512]).is_err() {
                return false;
            }
            let take = left.min((sectors * 512) as u64) as usize;
            if sha.update(&buf[..take]).is_none() {
                return false;
            }
            left -= take as u64;
            lba += sectors as u64;
        }
        if sha.finish() != component.sha256 {
            return false;
        }
        offset += component.size.div_ceil(512) * 512;
    }
    true
}

/// Decide the boot slot on the GPT disk containing the loader's ESP.
/// `Ok(None)` = no A/B layout, keep the historical single-volume path.
pub fn select(
    bs: *mut EfiBootServices,
    image: EfiHandle,
    device: EfiHandle,
    live_ram: bool,
) -> Result<Option<SlotBoot>, BootError> {
    let Some(esp) = hard_drive_node(bs, image, device) else {
        return Ok(None);
    };
    let Some(esp_guid) = esp.unique_guid else {
        return Ok(None);
    };
    let (buffer, count) = handles_for(bs, &EFI_BLOCK_IO_PROTOCOL_GUID);
    if buffer.is_null() {
        return Ok(None);
    }
    let mut disk: Option<GptDisk> = None;
    let mut matches = 0usize;
    for i in 0..count {
        // SAFETY: i < count, the array firmware allocated in handles_for.
        let handle = unsafe { *buffer.add(i) };
        if let Some(candidate) = inspect_disk(bs, image, handle, esp_guid) {
            matches += 1;
            if disk.is_none() {
                disk = Some(candidate);
            }
        }
    }
    // SAFETY: buffer came from LocateHandleBuffer and is freed once.
    unsafe {
        ((*bs).free_pool)(buffer as *mut c_void);
    }
    let Some(disk) = disk else {
        return Ok(None);
    };
    if matches > 1 {
        println!("  boot-slot      : {} GPT A/B disks contain this ESP; refusing to guess", matches);
        return Err(fail("ambiguous A/B boot disk", EFI_LOAD_ERROR));
    }

    let mut reader = BlockReader {
        block_io: disk.block_io,
        media_id: disk.media_id,
        blocks: 0,
    };
    let bootctrl = disk.bootctrl.region;
    let copies = read_copies(&mut reader, bootctrl)
        .map_err(|s| fail("read QAH-BOOTCTRL", s))?;

    let (slot, decision, generation, tries_left, reason, confirmed) = match copies {
        Copies::Ambiguous => {
            println!("  boot-slot      : BOOTCTRL copies ambiguous; refusing to guess a slot");
            return Err(fail("BOOTCTRL ambiguous", EFI_LOAD_ERROR));
        }
        Copies::Uninitialized | Copies::TornFirstCommit { .. } => {
            println!("  boot-slot      : BOOTCTRL uninitialized; booting slot A as initial");
            (
                SlotId::A,
                boot_decision::UNINITIALIZED,
                0,
                0,
                0,
                SlotId::A,
            )
        }
        Copies::Current { record, copy } => {
            println!(
                "  boot-slot      : BOOTCTRL gen {} active={} trial={} tries-left={} previous={} reason={}",
                record.generation,
                record.active.label(),
                record.trial.map_or("none", |s| s.label()),
                record.tries_left,
                record.previous.map_or("none", |s| s.label()),
                record.reason.label()
            );
            let (next, decision) = record
                .begin_boot()
                .ok_or(fail("BOOTCTRL generation overflow", EFI_LOAD_ERROR))?;
            match decision {
                BootDecision::KnownGood(slot) => (
                    slot,
                    boot_decision::KNOWN_GOOD,
                    record.generation,
                    0,
                    record.reason as u64,
                    record.active,
                ),
                BootDecision::Trial { slot, tries_left } => {
                    if !verify_components(&mut reader, disk.region(slot), &record) {
                        println!(
                            "  boot-slot      : trial slot {} payload digest mismatch; rolling back to {}",
                            slot.label(),
                            record.active.label()
                        );
                        let failed = record
                            .fail_trial()
                            .ok_or(fail("BOOTCTRL generation overflow", EFI_LOAD_ERROR))?;
                        let generation = if live_ram {
                            record.generation
                        } else {
                            match persist(&mut reader, bootctrl, copy, &failed) {
                                Ok(()) => failed.generation,
                                Err(s) => {
                                    println!("  boot-slot      : persist rollback failed ({:#x}); booting confirmed anyway", s);
                                    record.generation
                                }
                            }
                        };
                        (
                            record.active,
                            boot_decision::ROLLED_BACK,
                            generation,
                            0,
                            abi::boot_control::Reason::HealthFailed as u64,
                            record.active,
                        )
                    } else if live_ram {
                        println!(
                            "  boot-slot      : live/ram, trial slot {} not consumed (tries-left stays {})",
                            slot.label(),
                            record.tries_left
                        );
                        (
                            slot,
                            boot_decision::TRIAL,
                            record.generation,
                            u64::from(record.tries_left),
                            record.reason as u64,
                            record.active,
                        )
                    } else {
                        match persist(&mut reader, bootctrl, copy, &next) {
                            Ok(()) => {
                                println!(
                                    "  boot-slot      : trial slot {} try consumed before boot, tries-left={}",
                                    slot.label(),
                                    tries_left
                                );
                                (
                                    slot,
                                    boot_decision::TRIAL,
                                    next.generation,
                                    u64::from(tries_left),
                                    record.reason as u64,
                                    record.active,
                                )
                            }
                            Err(s) => {
                                println!(
                                    "  boot-slot      : cannot persist consumed try ({:#x}); candidate not started, booting confirmed {}",
                                    s,
                                    record.active.label()
                                );
                                (
                                    record.active,
                                    boot_decision::FALLBACK,
                                    record.generation,
                                    u64::from(record.tries_left),
                                    record.reason as u64,
                                    record.active,
                                )
                            }
                        }
                    }
                }
                BootDecision::RolledBack { to, from } => {
                    let generation = if live_ram {
                        println!(
                            "  boot-slot      : live/ram, trial {} exhausted; booting {} without persisting rollback",
                            from.label(),
                            to.label()
                        );
                        record.generation
                    } else {
                        match persist(&mut reader, bootctrl, copy, &next) {
                            Ok(()) => {
                                println!(
                                    "  boot-slot      : trial {} exhausted, rolled back to {} (reason trial-exhausted)",
                                    from.label(),
                                    to.label()
                                );
                                next.generation
                            }
                            Err(s) => {
                                println!(
                                    "  boot-slot      : persist rollback failed ({:#x}); booting {} anyway, candidate stays exhausted",
                                    s,
                                    to.label()
                                );
                                record.generation
                            }
                        }
                    };
                    (
                        to,
                        boot_decision::ROLLED_BACK,
                        generation,
                        0,
                        abi::boot_control::Reason::TrialExhausted as u64,
                        record.active,
                    )
                }
            }
        }
    };

    let root = disk.region(slot);
    let (data_first, data_last) = disk
        .data
        .as_ref()
        .map_or((0, 0), |d| (d.region.first_lba, d.region.last_lba));
    let info = BootSlotInfo {
        magic: BOOT_SLOT_INFO_MAGIC,
        slot: u64::from(slot.code()),
        decision,
        generation,
        tries_left,
        reason,
        root_first_lba: root.first_lba,
        root_last_lba: root.last_lba,
        data_first_lba: data_first,
        data_last_lba: data_last,
        bootctrl_first_lba: bootctrl.first_lba,
        bootctrl_last_lba: bootctrl.last_lba,
    };
    let kernel_device = volume_handle(bs, image, disk.entry(slot));
    let fallback = if slot != confirmed {
        volume_handle(bs, image, disk.entry(confirmed))
            .map(|h| (h, confirmed, disk.region(confirmed)))
    } else {
        None
    };
    println!(
        "  boot-slot      : selected slot {} root lba {}..{} data {}..{} bootctrl {}..{}",
        slot.label(),
        root.first_lba,
        root.last_lba,
        data_first,
        data_last,
        bootctrl.first_lba,
        bootctrl.last_lba
    );
    Ok(Some(SlotBoot { info, kernel_device, fallback }))
}
