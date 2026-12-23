//! Read-only preview of a narrow, experimental QAH A/B GPT image profile.
//! CRC32 and mirrored metadata only establish structural consistency.
pub const SECTOR: usize = 512;
const ENTRY: usize = 128;
const TABLE_BLOCKS: u64 = 32;
const MAX_IMAGE: u64 = u32::MAX as u64; // Current FAT regular-file size.
const HEADER_SIZE: usize = 92;
const SLOTS: usize = 128;
const EFI_PART: &[u8; 8] = b"EFI PART";
const SYSTEM_A: [u8; 16] = [
    0x30, 0x8e, 0xd4, 0xa2, 0x98, 0xca, 0x14, 0x41, 0x98, 0xf0, 0x13, 0x20, 0x60, 0x87, 0xc3, 0xef,
];
const SYSTEM_B: [u8; 16] = [
    0x49, 0x72, 0xd1, 0xbf, 0x05, 0xc4, 0xac, 0x45, 0x91, 0x3f, 0x35, 0xab, 0x58, 0xdb, 0xf2, 0x10,
];
const USER_DATA: [u8; 16] = [
    0x95, 0x74, 0x69, 0xc1, 0x5b, 0xcb, 0x7d, 0x4d, 0x98, 0x94, 0xdd, 0xb5, 0x51, 0x7c, 0x25, 0x04,
];
const ROLES: [([u8; 16], &[u8]); 3] = [
    (SYSTEM_A, b"QAH-SYSTEM-A"),
    (SYSTEM_B, b"QAH-SYSTEM-B"),
    (USER_DATA, b"QAH-DATA"),
];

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
    Roles,
    Arguments,
}
impl Reject {
    pub fn label(self) -> &'static str {
        match self {
            Self::Io => "read-error",
            Self::ImageSize => "image-size",
            Self::ProtectiveMbr => "protective-mbr",
            Self::Header => "gpt-header",
            Self::HeaderCrc => "gpt-header-crc",
            Self::TablesDiffer => "gpt-copy-mismatch",
            Self::TableCrc => "gpt-table-crc",
            Self::Entry => "partition-entry",
            Self::Overlap => "partition-overlap",
            Self::DuplicateGuid => "partition-guid",
            Self::Roles => "slot-roles",
            Self::Arguments => "arguments",
        }
    }
}

pub trait Image {
    fn len(&mut self) -> Result<u64, Reject>;
    fn read_at(&mut self, offset: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Slot {
    A,
    B,
}
impl Slot {
    pub fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Request {
    pub assumed_active: Slot,
    pub candidate_sequence: u64,
    pub required_bytes: u64,
}
impl Request {
    pub fn parse(active: &str, seq: &str, bytes: &str) -> Result<Self, Reject> {
        fn decimal(input: &str) -> Option<u64> {
            if input.is_empty() || input.starts_with('0') {
                return None;
            }
            input.bytes().try_fold(0u64, |v, b| {
                if !b.is_ascii_digit() {
                    return None;
                }
                v.checked_mul(10)?.checked_add(u64::from(b - b'0'))
            })
        }
        let assumed_active = match active {
            "A" => Slot::A,
            "B" => Slot::B,
            _ => return Err(Reject::Arguments),
        };
        Ok(Self {
            assumed_active,
            candidate_sequence: decimal(seq).ok_or(Reject::Arguments)?,
            required_bytes: decimal(bytes).ok_or(Reject::Arguments)?,
        })
    }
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

    fn bytes(self) -> u64 {
        // This is private and called only on regions bounded by MAX_IMAGE.
        (self.last_lba - self.first_lba + 1) * SECTOR as u64
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    pub inactive: Slot,
    pub region: Region,
    pub capacity: u64,
    pub remaining: Option<u64>,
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

fn read(img: &mut impl Image, lba: u64, out: &mut [u8; SECTOR]) -> Result<(), Reject> {
    let offset = lba.checked_mul(SECTOR as u64).ok_or(Reject::ImageSize)?;
    img.read_at(offset, out)
}

fn header(
    img: &mut impl Image,
    at: u64,
    other: u64,
    table: u64,
    last: u64,
    buf: &mut [u8; SECTOR],
) -> Result<Header, Reject> {
    read(img, at, buf)?;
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

fn pmbr(img: &mut impl Image, last: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject> {
    read(img, 0, buf)?;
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

#[derive(Clone, Copy, Default)]
struct Entry {
    id: [u8; 16],
    region: Region,
}

fn utf16_matches(raw: &[u8], ascii: &[u8]) -> bool {
    raw.chunks_exact(2)
        .enumerate()
        .all(|(i, v)| v[0] == ascii.get(i).copied().unwrap_or(0) && v[1] == 0)
}

fn entry(
    raw: &[u8],
    usable: Region,
    entries: &mut [Entry],
    roles: &mut [Option<Region>; 3],
) -> Result<(), Reject> {
    let ty: [u8; 16] = raw[..16].try_into().unwrap();
    if ty == [0; 16] {
        // This deliberately strict profile does not accept stale/deleted slots.
        return if raw.iter().all(|&b| b == 0) {
            Ok(())
        } else {
            Err(Reject::Entry)
        };
    }
    let id = raw[16..32].try_into().unwrap();
    let region = Region {
        first_lba: u64_at(raw, 32),
        last_lba: u64_at(raw, 40),
    };
    if id == [0; 16]
        || region.first_lba < usable.first_lba
        || region.last_lba > usable.last_lba
        || region.last_lba < region.first_lba
    {
        return Err(Reject::Entry);
    }
    for old in entries.iter_mut() {
        if old.id == [0; 16] {
            *old = Entry { id, region };
            break;
        }
        if old.id == id {
            return Err(Reject::DuplicateGuid);
        }
        if old.region.overlaps(region) {
            return Err(Reject::Overlap);
        }
    }
    for (i, (kind, name)) in ROLES.iter().enumerate() {
        let label_ok = utf16_matches(&raw[56..], name);
        if ty == *kind {
            if !label_ok || u64_at(raw, 48) != 0 || roles[i].replace(region).is_some() {
                return Err(Reject::Roles);
            }
            break;
        }
        if label_ok {
            return Err(Reject::Roles);
        }
    }
    Ok(())
}

pub fn inspect(img: &mut impl Image, req: &Request) -> Result<Preview, Reject> {
    if req.required_bytes == 0 || req.candidate_sequence == 0 {
        return Err(Reject::Arguments);
    }
    let len = img.len()?;
    if len > MAX_IMAGE || !len.is_multiple_of(SECTOR as u64) || len / (SECTOR as u64) < 70 {
        return Err(Reject::ImageSize);
    }
    let last = len / (SECTOR as u64) - 1;
    let backup_table = last - TABLE_BLOCKS;
    let (mut front, mut back) = ([0; SECTOR], [0; SECTOR]);
    pmbr(img, last, &mut front)?;
    let primary = header(img, 1, last, 2, last, &mut front)?;
    let secondary = header(img, last, 1, backup_table, last, &mut back)?;
    if primary != secondary {
        return Err(Reject::TablesDiffer);
    }
    let mut entries = [Entry::default(); SLOTS];
    let mut roles = [None; 3];
    let mut crc = u32::MAX;
    for i in 0..TABLE_BLOCKS {
        read(img, 2 + i, &mut front)?;
        read(img, backup_table + i, &mut back)?;
        if front != back {
            return Err(Reject::TablesDiffer);
        }
        crc = crc_step(crc, &front);
        for record in front.chunks_exact(ENTRY) {
            entry(record, primary.usable, &mut entries, &mut roles)?;
        }
    }
    let actual_crc = !crc;
    if actual_crc != primary.crc {
        return Err(Reject::TableCrc);
    }
    if img.len()? != len {
        return Err(Reject::ImageSize);
    }
    let [Some(a), Some(b), Some(_data)] = roles else {
        return Err(Reject::Roles);
    };
    let (inactive, region) = match req.assumed_active {
        Slot::A => (Slot::B, b),
        Slot::B => (Slot::A, a),
    };
    let capacity = region.bytes();
    Ok(Preview {
        inactive,
        region,
        capacity,
        remaining: capacity.checked_sub(req.required_bytes),
    })
}
