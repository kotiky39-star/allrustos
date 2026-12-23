//! Ordered publication for a small new 8.3 file in an existing directory.
//!
//! This API is intentionally not wired to live VFS/Notes. Its caller owns the
//! device exclusively (no mounted FAT view), knows the volume is structurally
//! sound and already marked dirty, and supplies a real device flush. All
//! sectors must be atomic on loss of power for the stated namespace property.
//! No journal, no claims about torn sectors, orphan reclamation, or FAT mirror
//! repair after a failed/unacknowledged operation.

use alloc::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use alloc::vec::Vec;

use crate::{
    BlockDevice, DELETED, DIR_ENTRY_SIZE, DirEntry, DurableBlockDevice, FatError, FatFs,
    FatTimestamp, FatType, Result, SECTOR_SIZE, exact_short_name, le16, le32,
    short_name_to_string, split_parent,
};

pub const MAX_ORDERED_BYTES: usize = 4096;

impl<D: DurableBlockDevice> FatFs<D> {
    /// Drains the current mounted view before an exclusive raw-device
    /// handoff. Its owner must block all peer access and replace this view
    /// after writing the raw device. Do not silently drop pending FSInfo.
    pub fn quiesce_for_ordered_handoff(&mut self) -> Result<()> {
        if self.fsinfo_dirty {
            return Err(FatError::Io);
        }
        self.sync_durable()
    }
}
const MAX_STAGED_SECTORS: usize = 64;

/// Distinguishes "not submitted" from a potentially persistent publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderedCreateError {
    /// This operation submitted no physical writes.
    Preflight(FatError),
    /// The new name has not been submitted, but data/FAT may have changed.
    /// Recover or inspect the volume before attempting to reuse it.
    Unpublished(FatError),
    /// The new name may already be visible. Do not retry blindly on a
    /// writable view: recovery must determine whether the file is present.
    PublicationUncertain(FatError),
}

type Bytes = [u8; SECTOR_SIZE];

struct Change {
    before: Bytes,
    after: Bytes,
}

struct Overlay<'a, D> {
    disk: &'a mut D,
    sectors: BTreeMap<u64, Change>,
}

impl<D: BlockDevice> BlockDevice for Overlay<'_, D> {
    fn read_sector(&mut self, lba: u64, buf: &mut Bytes) -> Result<()> {
        if let Some(changed) = self.sectors.get(&lba) {
            *buf = changed.after;
            Ok(())
        } else {
            self.disk.read_sector(lba, buf)
        }
    }

    fn write_sector(&mut self, lba: u64, buf: &Bytes) -> Result<()> {
        let full = self.sectors.len() >= MAX_STAGED_SECTORS;
        match self.sectors.entry(lba) {
            Entry::Occupied(mut found) => found.get_mut().after = *buf,
            Entry::Vacant(slot) => {
                if full {
                    return Err(FatError::Unsupported);
                }
                let mut before = [0; SECTOR_SIZE];
                self.disk.read_sector(lba, &mut before)?;
                slot.insert(Change { before, after: *buf });
            }
        }
        Ok(())
    }

    fn timestamp(&self) -> FatTimestamp {
        self.disk.timestamp()
    }
}

struct Plan {
    data: Vec<(u64, Bytes)>,
    metadata: Vec<(u64, Bytes)>,
    publish: (u64, Bytes),
    entry: DirEntry,
}

fn outside_equal(before: &Bytes, after: &Bytes, offset: usize, len: usize) -> bool {
    before[..offset] == after[..offset] && before[offset + len..] == after[offset + len..]
}

fn verify_fat_delta(kind: FatType, change: &Change, slots: &BTreeSet<usize>) -> Result<()> {
    let n = if kind == FatType::Fat16 { 2 } else { 4 };
    for off in (0..SECTOR_SIZE).step_by(n) {
        if slots.contains(&off) {
            let free = match kind {
                FatType::Fat16 => le16(&change.before, off) == 0,
                FatType::Fat32 => le32(&change.before, off) & 0x0FFF_FFFF == 0,
            };
            if !free {
                return Err(FatError::Corrupted);
            }
        } else if change.before[off..off + n] != change.after[off..off + n] {
            return Err(FatError::Corrupted);
        }
    }
    Ok(())
}

fn plan<D: BlockDevice>(disk: &mut D, path: &str, bytes: &[u8]) -> Result<Plan> {
    if !path.starts_with('/') || path[1..].split('/').any(|p| p.is_empty() || matches!(p, "." | "..")) {
        return Err(FatError::InvalidPath);
    }
    if bytes.len() > MAX_ORDERED_BYTES {
        return Err(FatError::Unsupported);
    }
    let (parent_path, name) = split_parent(path)?;
    let (raw, flags) = exact_short_name(&name).ok_or(FatError::Unsupported)?;
    if short_name_to_string(&raw, flags) != name {
        return Err(FatError::Unsupported);
    }

    let mut fs = FatFs::mount(Overlay { disk, sectors: BTreeMap::new() })?;
    let (dirty_off, clean_mask) = fs.clean_bit();
    for copy in 0..fs.num_fats {
        let lba = fs.part_start + u64::from(fs.reserved_sectors)
            + u64::from(copy) * u64::from(fs.fat_size);
        let sector = fs.read_meta(lba)?;
        let word = match fs.fat_type {
            FatType::Fat16 => u32::from(le16(&sector, dirty_off)),
            FatType::Fat32 => le32(&sector, dirty_off),
        };
        if word & clean_mask != 0 {
            return Err(FatError::Unsupported);
        }
    }
    let parent = fs.lookup(&parent_path)?;
    if !parent.is_dir() {
        return Err(FatError::NotADirectory);
    }
    let loc = fs.dir_loc_of_cluster(if parent.is_root() { 0 } else { parent.first_cluster });
    let directory = fs.dir_sectors(loc)?;
    let mut entry = fs.create(path, false)?;
    let pos = entry.pos.ok_or(FatError::Corrupted)?;
    if !directory.contains(&pos.lba) {
        // The scratch allocator may extend a directory; do not physically
        // change its chain or use a sector that didn't already belong to it.
        return Err(FatError::DirectoryFull);
    }
    if fs.write_file(&mut entry, 0, bytes)? != bytes.len() {
        return Err(FatError::Io);
    }
    fs.sync()?;
    let found = fs.lookup(path)?;
    if found.name != name || found.size != entry.size || found.first_cluster != entry.first_cluster
        || !found.lfn_positions.is_empty() || fs.read_all(&found)? != bytes {
        return Err(FatError::Corrupted);
    }

    let file_data: BTreeSet<_> = fs.file_sectors(&entry)?.into_iter().collect();
    let mut fat_slots = BTreeMap::<u64, BTreeSet<usize>>::new();
    for cluster in fs.chain(entry.first_cluster)? {
        let (sector, off) = fs.fat_location(cluster);
        for copy in 0..fs.num_fats {
            let lba = fs.part_start + u64::from(fs.reserved_sectors)
                + u64::from(copy) * u64::from(fs.fat_size) + sector;
            fat_slots.entry(lba).or_default().insert(off);
        }
    }
    if directory.iter().any(|lba| file_data.contains(lba) || fat_slots.contains_key(lba)
        || Some(*lba) == fs.fsinfo_lba) {
        return Err(FatError::Corrupted);
    }
    if file_data.iter().any(|lba| fat_slots.contains_key(lba) || Some(*lba) == fs.fsinfo_lba)
        || fs.fsinfo_lba.is_some_and(|lba| fat_slots.contains_key(&lba)) {
        return Err(FatError::Corrupted);
    }

    let off = usize::from(pos.offset);
    let prior = &fs.device().sectors.get(&pos.lba).ok_or(FatError::Corrupted)?.before;
    if prior[off] == 0 {
        // Replacing an end marker must not uncover stale names after it.
        // Leave an existing 0x00 terminator immediately after this slot or
        // reject; the last slot of a finite directory needs no successor.
        if off + DIR_ENTRY_SIZE < SECTOR_SIZE {
            if prior[off + DIR_ENTRY_SIZE] != 0 {
                return Err(FatError::Corrupted);
            }
        } else {
            let at = directory.iter().position(|lba| *lba == pos.lba).ok_or(FatError::Corrupted)?;
            if let Some(&next) = directory.get(at + 1)
                && fs.read_meta(next)?[0] != 0 {
                return Err(FatError::Corrupted);
            }
        }
    }
    let mut changes = core::mem::take(&mut fs.device().sectors);
    let publication = changes.remove(&pos.lba).ok_or(FatError::Corrupted)?;
    if !matches!(publication.before[off], 0x00 | DELETED)
        || !outside_equal(&publication.before, &publication.after, off, DIR_ENTRY_SIZE)
        || publication.before == publication.after {
        return Err(FatError::Corrupted);
    }
    let mut data = Vec::new();
    let mut metadata = Vec::new();
    for (lba, change) in changes {
        if let Some(slots) = fat_slots.get(&lba) {
            // Validate allocation was free in every physical FAT mirror,
            // not just the first copy used to find the cluster.
            verify_fat_delta(fs.fat_type, &change, slots)?;
            if change.before != change.after {
                metadata.push((lba, change.after));
            }
        } else if Some(lba) == fs.fsinfo_lba {
            if !outside_equal(&change.before, &change.after, 488, 8) {
                return Err(FatError::Corrupted);
            }
            if change.before != change.after {
                metadata.push((lba, change.after));
            }
        } else if file_data.contains(&lba) {
            if change.before != change.after {
                data.push((lba, change.after));
            }
        } else {
            return Err(FatError::Corrupted);
        }
    }
    Ok(Plan { data, metadata, publish: (pos.lba, publication.after), entry })
}

/// Publishes a new short entry after its data, chain and FSInfo have been
/// flushed, then confirms publication with a second flush. A first fence
/// makes the caller's existing dirty state stable before any new writes.
/// Unsupported/error responses are never converted into success.
pub fn create_ordered<D: DurableBlockDevice>(
    disk: &mut D,
    path: &str,
    bytes: &[u8],
) -> core::result::Result<DirEntry, OrderedCreateError> {
    use OrderedCreateError::*;
    let plan = plan(disk, path, bytes).map_err(Preflight)?;
    disk.flush_persistent().map_err(Preflight)?;
    for (lba, data) in plan.data.iter().chain(&plan.metadata) {
        disk.write_sector(*lba, data).map_err(Unpublished)?;
    }
    disk.flush_persistent().map_err(Unpublished)?;
    disk.write_sector(plan.publish.0, &plan.publish.1).map_err(PublicationUncertain)?;
    disk.flush_persistent().map_err(PublicationUncertain)?;
    Ok(plan.entry)
}

#[cfg(test)]
mod tests;
