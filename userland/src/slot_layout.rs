//! Narrow, experimental QAH A/B GPT image profile: read-only preview plus
//! the region map the WP16.3 stage-ab writer is confined to.
//! CRC32 and mirrored metadata only establish structural consistency.
use abi::gpt_geometry::{self as gpt, CheckError, EntryView, ReadSectors512, Scratch};
pub use abi::gpt_geometry::{Region, SECTOR};

const SYSTEM_A: [u8; 16] = [
    0x30, 0x8e, 0xd4, 0xa2, 0x98, 0xca, 0x14, 0x41, 0x98, 0xf0, 0x13, 0x20, 0x60, 0x87, 0xc3, 0xef,
];
const SYSTEM_B: [u8; 16] = [
    0x49, 0x72, 0xd1, 0xbf, 0x05, 0xc4, 0xac, 0x45, 0x91, 0x3f, 0x35, 0xab, 0x58, 0xdb, 0xf2, 0x10,
];
const USER_DATA: [u8; 16] = [
    0x95, 0x74, 0x69, 0xc1, 0x5b, 0xcb, 0x7d, 0x4d, 0x98, 0x94, 0xdd, 0xb5, 0x51, 0x7c, 0x25, 0x04,
];
// QAH-BOOTCTRL type GUID eab8b62f-534b-5bc7-a49f-94811b83375e
// (uuid5 of "qah-os/bootctrl"); holds the two boot-control record copies.
const BOOTCTRL: [u8; 16] = [
    0x2f, 0xb6, 0xb8, 0xea, 0x4b, 0x53, 0xc7, 0x5b, 0xa4, 0x9f, 0x94, 0x81, 0x1b, 0x83, 0x37, 0x5e,
];
const ROLES: [([u8; 16], &[u8]); 4] = [
    (SYSTEM_A, b"QAH-SYSTEM-A"),
    (SYSTEM_B, b"QAH-SYSTEM-B"),
    (USER_DATA, b"QAH-DATA"),
    (BOOTCTRL, b"QAH-BOOTCTRL"),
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
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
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

#[derive(Debug, PartialEq, Eq)]
pub struct Preview {
    pub inactive: Slot,
    pub region: Region,
    pub capacity: u64,
    pub remaining: Option<u64>,
}

fn utf16_matches(raw: &[u8], ascii: &[u8]) -> bool {
    raw.chunks_exact(2)
        .enumerate()
        .all(|(i, v)| v[0] == ascii.get(i).copied().unwrap_or(0) && v[1] == 0)
}

struct FileView<'a, I>(&'a mut I);
impl<I: Image> ReadSectors512 for FileView<'_, I> {
    fn capacity_blocks(&mut self) -> Result<u64, gpt::Reject> {
        let n = self.0.len().map_err(|_| gpt::Reject::Io)?;
        if n.is_multiple_of(SECTOR as u64) {
            Ok(n / SECTOR as u64)
        } else {
            Err(gpt::Reject::ImageSize)
        }
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), gpt::Reject> {
        let offset = lba.checked_mul(SECTOR as u64).ok_or(gpt::Reject::ImageSize)?;
        self.0.read_at(offset, buf).map_err(|_| gpt::Reject::Io)
    }
}

impl From<gpt::Reject> for Reject {
    fn from(value: gpt::Reject) -> Self {
        match value {
            gpt::Reject::Io => Self::Io,
            gpt::Reject::ImageSize => Self::ImageSize,
            gpt::Reject::ProtectiveMbr => Self::ProtectiveMbr,
            gpt::Reject::Header => Self::Header,
            gpt::Reject::HeaderCrc => Self::HeaderCrc,
            gpt::Reject::TablesDiffer => Self::TablesDiffer,
            gpt::Reject::TableCrc => Self::TableCrc,
            gpt::Reject::Entry => Self::Entry,
            gpt::Reject::Overlap => Self::Overlap,
            gpt::Reject::DuplicateGuid => Self::DuplicateGuid,
        }
    }
}

fn preview_entry(record: EntryView<'_>, roles: &mut [Option<Region>; 4]) -> Result<(), Reject> {
    for (i, (kind, name)) in ROLES.iter().enumerate() {
        let label_ok = utf16_matches(record.name_utf16le, name);
        if record.type_guid == *kind {
            if !label_ok || record.attribs != 0 || roles[i].replace(record.region).is_some() {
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

/// Every region of the profile. `bootctrl` is optional for previewing old
/// images but required before anything may be staged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    pub a: Region,
    pub b: Region,
    pub data: Region,
    pub bootctrl: Option<Region>,
}
impl Layout {
    pub fn region(&self, slot: Slot) -> Region {
        match slot {
            Slot::A => self.a,
            Slot::B => self.b,
        }
    }
}

pub fn capacity(region: Region) -> u64 {
    // Structured regions have already been bounded by the fixed GPT profile.
    (region.last_lba - region.first_lba + 1) * SECTOR as u64
}

pub fn inspect_layout(img: &mut impl Image) -> Result<Layout, Reject> {
    let mut roles = [None; 4];
    gpt::verify_preview(&mut FileView(img), &mut Scratch::new(), |entry| {
        preview_entry(entry, &mut roles)
    })
    .map_err(|error| match error {
        CheckError::Structure(why) => Reject::from(why),
        CheckError::PreviewPolicy(why) => why,
    })?;
    let [Some(a), Some(b), Some(data), bootctrl] = roles else {
        return Err(Reject::Roles);
    };
    Ok(Layout { a, b, data, bootctrl })
}

pub fn inspect(img: &mut impl Image, req: &Request) -> Result<Preview, Reject> {
    if req.required_bytes == 0 || req.candidate_sequence == 0 {
        return Err(Reject::Arguments);
    }
    let layout = inspect_layout(img)?;
    let inactive = req.assumed_active.other();
    let region = layout.region(inactive);
    let capacity = capacity(region);
    Ok(Preview {
        inactive,
        region,
        capacity,
        remaining: capacity.checked_sub(req.required_bytes),
    })
}
