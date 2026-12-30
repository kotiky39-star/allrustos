//! Narrow read-only GPT structure verification; not a mount or identity policy.
//!
//! Only the fixed 512-byte-sector, 128 x 128-byte GPT profile is considered.
//! Both headers and mirrored tables must agree. CRC32 is a consistency check,
//! not a trust or authorization decision. No entry data is read or written.
use core::convert::Infallible;

pub const SECTOR: usize = 512;
const ENTRY: usize = 128;
const TABLE_BLOCKS: u64 = 32;
const MAX_IMAGE: u64 = u32::MAX as u64;
const HEADER_SIZE: usize = 92;
const SLOTS: usize = 128;
const EFI_PART: &[u8; 8] = b"EFI PART";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Io,
    ImageSize,
    ProtectiveMbr,
    Header,
    HeaderCrc,
    TablesDiffer,
    TableCrc,
    Entry,
    Overlap,
    DuplicateGuid,
}

/// The caller must bind the physical/virtual logical sector size to exactly
/// 512, and use the same selected endpoint for all capacity and read calls.
/// Unknown, zero, changing or wider capacity is not accepted. No write trait.
pub trait ReadSectors512 {
    fn capacity_blocks(&mut self) -> Result<u64, Reject>;
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Region {
    pub first_lba: u64,
    pub last_lba: u64,
}
impl Region {
    fn overlaps(self, rhs: Self) -> bool {
        self.first_lba <= rhs.last_lba && rhs.first_lba <= self.last_lba
    }
}

// Scalar metadata only. In particular this is not an EFI or root association,
// selected partition, writable target, UUID authentication or active slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedGeometry {
    pub device_blocks: u64,
    pub usable_lbas: Region,
    pub occupied_entries: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckError<E> {
    Structure(Reject),
    PreviewPolicy(E),
}
impl<E> From<Reject> for CheckError<E> {
    fn from(value: Reject) -> Self {
        Self::Structure(value)
    }
}

/// Pure streaming preview policy; an entry is not verified individually until
/// the whole run completes. Do not retain a partial candidate on failure.
/// The kernel diagnostic should call verify(), not supply a slot policy.
pub struct EntryView<'a> {
    pub type_guid: [u8; 16],
    /// Unique partition GUID: lets the loader bind the EFI device path
    /// of its own ESP to exactly one GPT entry on exactly one disk.
    pub unique_guid: [u8; 16],
    pub region: Region,
    pub attribs: u64,
    pub name_utf16le: &'a [u8],
}

#[derive(Clone, Copy)]
struct Seen {
    id: [u8; 16],
    region: Region,
}

pub struct Scratch {
    seen: [Seen; SLOTS],
}
impl Scratch {
    pub const fn new() -> Self {
        Self {
            seen: [Seen {
                id: [0; 16],
                region: Region { first_lba: 0, last_lba: 0 },
            }; SLOTS],
        }
    }
}
impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(PartialEq, Eq)]
struct Header {
    usable: Region,
    id: [u8; 16],
    crc: u32,
}

fn u32_at(src: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(src[at..at + 4].try_into().unwrap())
}
fn u64_at(src: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(src[at..at + 8].try_into().unwrap())
}

fn crc_step(mut crc: u32, chunk: &[u8]) -> u32 {
    for &byte in chunk {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let bit = crc & 1;
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(bit)));
        }
    }
    crc
}

fn header(
    img: &mut impl ReadSectors512,
    at: u64,
    other: u64,
    table: u64,
    last: u64,
    buf: &mut [u8; SECTOR],
) -> Result<Header, Reject> {
    img.read_sector(at, buf)?;
    if &buf[..8] != EFI_PART
        || u32_at(buf, 8) != 0x0001_0000
        || u32_at(buf, 12) != HEADER_SIZE as u32
        || u32_at(buf, 20) != 0
        || buf[HEADER_SIZE..].iter().any(|&v| v != 0)
    {
        return Err(Reject::Header);
    }
    let stored = u32_at(buf, 16);
    buf[16..20].fill(0);
    let actual_crc = !crc_step(u32::MAX, &buf[..HEADER_SIZE]);
    if actual_crc != stored {
        return Err(Reject::HeaderCrc);
    }
    let usable = Region {
        first_lba: u64_at(buf, 40),
        last_lba: u64_at(buf, 48),
    };
    let id: [u8; 16] = buf[56..72].try_into().unwrap();
    if u64_at(buf, 24) != at
        || u64_at(buf, 32) != other
        || id == [0; 16]
        || usable.first_lba < 2 + TABLE_BLOCKS
        || usable.first_lba > usable.last_lba
        || usable.last_lba >= last - TABLE_BLOCKS
        || u64_at(buf, 72) != table
        || u32_at(buf, 80) != SLOTS as u32
        || u32_at(buf, 84) != ENTRY as u32
    {
        return Err(Reject::Header);
    }
    Ok(Header {
        usable,
        id,
        crc: u32_at(buf, 88),
    })
}

fn pmbr(img: &mut impl ReadSectors512, last: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject> {
    img.read_sector(0, buf)?;
    let entry = &buf[446..462];
    if buf[510..] != [0x55, 0xaa]
        || entry[0] != 0
        || entry[4] != 0xee
        || u32_at(entry, 8) != 1
        || u64::from(u32_at(entry, 12)) != last
        || buf[462..510].iter().any(|&v| v != 0)
    {
        return Err(Reject::ProtectiveMbr);
    }
    Ok(())
}

pub fn verify(
    img: &mut impl ReadSectors512,
    scratch: &mut Scratch,
) -> Result<ObservedGeometry, Reject> {
    match verify_preview(img, scratch, |_| Ok::<_, Infallible>(())) {
        Ok(value) => Ok(value),
        Err(CheckError::Structure(reason)) => Err(reason),
        Err(CheckError::PreviewPolicy(never)) => match never {},
    }
}

pub fn verify_preview<E>(
    img: &mut impl ReadSectors512,
    scratch: &mut Scratch,
    mut preview_policy: impl FnMut(EntryView<'_>) -> Result<(), E>,
) -> Result<ObservedGeometry, CheckError<E>> {
    let count = img.capacity_blocks()?;
    if !(70..=MAX_IMAGE / SECTOR as u64).contains(&count) {
        return Err(Reject::ImageSize.into());
    }
    let last = count - 1;
    let backup_table = last - TABLE_BLOCKS;
    let (mut front, mut back) = ([0; SECTOR], [0; SECTOR]);
    pmbr(img, last, &mut front)?;
    let primary = header(img, 1, last, 2, last, &mut front)?;
    let secondary = header(img, last, 1, backup_table, last, &mut back)?;
    if primary != secondary {
        return Err(Reject::TablesDiffer.into());
    }
    let mut occupied = 0usize;
    let mut crc = u32::MAX;
    for i in 0..TABLE_BLOCKS {
        img.read_sector(2 + i, &mut front)?;
        img.read_sector(backup_table + i, &mut back)?;
        if front != back {
            return Err(Reject::TablesDiffer.into());
        }
        crc = crc_step(crc, &front);
        for raw in front.chunks_exact(ENTRY) {
            let ty: [u8; 16] = raw[..16].try_into().unwrap();
            if ty == [0; 16] {
                if raw.iter().any(|&b| b != 0) {
                    return Err(Reject::Entry.into());
                }
                continue;
            }
            let id = raw[16..32].try_into().unwrap();
            let region = Region {
                first_lba: u64_at(raw, 32),
                last_lba: u64_at(raw, 40),
            };
            if id == [0; 16]
                || region.first_lba < primary.usable.first_lba
                || region.last_lba > primary.usable.last_lba
                || region.last_lba < region.first_lba
            {
                return Err(Reject::Entry.into());
            }
            for prior in &scratch.seen[..occupied] {
                if prior.id == id {
                    return Err(Reject::DuplicateGuid.into());
                }
                if prior.region.overlaps(region) {
                    return Err(Reject::Overlap.into());
                }
            }
            // The loop visits exactly 128 positions; no more than 128 can be occupied.
            scratch.seen[occupied] = Seen { id, region };
            occupied += 1;
            preview_policy(EntryView {
                type_guid: ty,
                unique_guid: id,
                region,
                attribs: u64_at(raw, 48),
                name_utf16le: &raw[56..],
            }).map_err(CheckError::PreviewPolicy)?;
        }
    }
    if !crc != primary.crc {
        return Err(Reject::TableCrc.into());
    }
    if img.capacity_blocks()? != count {
        return Err(Reject::ImageSize.into());
    }
    Ok(ObservedGeometry {
        device_blocks: count,
        usable_lbas: primary.usable,
        occupied_entries: occupied as u8,
    })
}
