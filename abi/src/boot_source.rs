//! Opt-in observation of the GPT volume from which EFI read kernel.elf.
//! No boot policy, physical disk identity, active-slot test, or write right.
use crate::boot::{BOOT_INFO_MAGIC, BootInfo};

pub const ROUTE_MAX: usize = 512;
/// UEFI PartitionInfo revision 0x1000 through the GPT entry's EndingLBA.
/// Neither Attributes nor PartitionName is transferred.
pub const PARTITION_INFO_PREFIX: usize = 64;
pub const PARTITION_INFO_REVISION: u32 = 0x1000;
const HEADER: usize = 16;
const ROUTE: usize = HEADER + PARTITION_INFO_PREFIX;
pub const WIRE_BYTES: usize = ROUTE + ROUTE_MAX;
const SIGNATURE: [u8; 4] = *b"QBOR";
const VERSION: u8 = 2;
pub const BOOT_INFO_WITH_SOURCE_MAGIC: u64 = u64::from_le_bytes(*b"COSBOOT3");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum UnknownSource {
    ProtocolUnavailable = 1,
    PathRejected = 2,
    ChangedDuringRead = 3,
    PartitionInfoRejected = 4,
    PartitionMismatch = 5,
}

/// The two EFI protocols' matching observation of a *partition*, not a disk GUID.
/// No name, path string, pointer, or active-slot state is part of this fact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GptReadVolume {
    pub partition_number: u32,
    pub first_lba: u64,
    pub last_lba: u64,
    pub partition_guid: [u8; 16],
    pub partition_type: [u8; 16],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelVolumeSample {
    len: u16,
    path: [u8; ROUTE_MAX],
    part_info: [u8; PARTITION_INFO_PREFIX],
    identity: GptReadVolume,
}

#[derive(Clone, Copy)]
struct Hdp {
    number: u32,
    first: u64,
    last: u64,
    guid: [u8; 16],
}

/// A single complete device path with a hardware/ACPI prefix and a GPT HD
/// node just before EndEntire. No fallback to a file path, raw disk or MBR.
fn hd_from_path(path: &[u8]) -> Option<Hdp> {
    if !(4..=ROUTE_MAX).contains(&path.len()) {
        return None;
    }
    let mut at = 0;
    let mut saw_bus = false;
    let mut hdp = None;
    while let Some(header) = path.get(at..at + 4) {
        let n = usize::from(u16::from_le_bytes([header[2], header[3]]));
        if n < 4 || n > path.len() - at {
            return None;
        }
        match (header[0], header[1]) {
            (0x7f, 0xff) => {
                return if n == 4 && at + n == path.len() {
                    hdp
                } else {
                    None
                };
            }
            (1 | 2, _) if hdp.is_none() && n > 4 => saw_bus = true,
            (3, _) if hdp.is_none() && n > 4 => {}
            (4, 1) if hdp.is_none() && saw_bus && n == 42 => {
                let part = &path[at..at + n];
                let number = u32::from_le_bytes(part[4..8].try_into().unwrap());
                let first = u64::from_le_bytes(part[8..16].try_into().unwrap());
                let blocks = u64::from_le_bytes(part[16..24].try_into().unwrap());
                let guid = part[24..40].try_into().unwrap();
                if number == 0 || first == 0 || guid == [0; 16] || (part[40], part[41]) != (2, 2) {
                    return None;
                }
                let last = first.checked_add(blocks.checked_sub(1)?)?;
                hdp = Some(Hdp {
                    number,
                    first,
                    last,
                    guid,
                });
            }
            _ => return None,
        }
        at += n;
    }
    None
}

impl KernelVolumeSample {
    pub fn from_reports(
        path: &[u8],
        part_info: [u8; PARTITION_INFO_PREFIX],
    ) -> Result<Self, UnknownSource> {
        let p = hd_from_path(path).ok_or(UnknownSource::PathRejected)?;
        let b = &part_info;
        let revision = u32::from_le_bytes(b[0..4].try_into().unwrap());
        let typ = u32::from_le_bytes(b[4..8].try_into().unwrap());
        let partition_type = b[16..32].try_into().unwrap();
        let partition_guid = b[32..48].try_into().unwrap();
        let first = u64::from_le_bytes(b[48..56].try_into().unwrap());
        let last = u64::from_le_bytes(b[56..64].try_into().unwrap());
        if revision != PARTITION_INFO_REVISION
            || typ != 2
            || b[8] > 1
            || b[9..16].iter().any(|&v| v != 0)
            || partition_type == [0; 16]
            || partition_guid == [0; 16]
            || first == 0
            || last < first
        {
            return Err(UnknownSource::PartitionInfoRejected);
        }
        if (partition_guid, first, last) != (p.guid, p.first, p.last) {
            return Err(UnknownSource::PartitionMismatch);
        }
        let mut bytes = [0; ROUTE_MAX];
        bytes[..path.len()].copy_from_slice(path);
        let identity = GptReadVolume {
            partition_number: p.number,
            first_lba: first,
            last_lba: last,
            partition_guid,
            partition_type,
        };
        Ok(Self {
            len: path.len() as u16,
            path: bytes,
            part_info,
            identity,
        })
    }
    pub fn device_path(&self) -> &[u8] {
        &self.path[..usize::from(self.len)]
    }
    pub const fn identity(&self) -> GptReadVolume {
        self.identity
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootSourceObservation {
    Legacy,
    Unknown(UnknownSource),
    FirmwareGpt(KernelVolumeSample),
    Malformed,
}

/// Canonical copied bytes without native pointers. CRC is only a corruption
/// check; two matching firmware protocols are not independently authenticated.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootSourceWire([u8; WIRE_BYTES]);

fn crc32(bytes: &[u8; WIRE_BYTES]) -> u32 {
    let mut crc = !0u32;
    for (i, &v) in bytes.iter().enumerate() {
        crc ^= u32::from(if (8..12).contains(&i) { 0 } else { v });
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

impl BootSourceWire {
    /// Both samples must be freshly copied around the *successful* read from
    /// exactly the same EFI handle. They must match including their raw bytes.
    pub fn observed_read(
        before: Result<KernelVolumeSample, UnknownSource>,
        after: Result<KernelVolumeSample, UnknownSource>,
    ) -> Self {
        match (before, after) {
            (Ok(first), Ok(last)) if first == last => Self::encode(Some(first), 0),
            (Ok(_), Ok(_)) => Self::encode(None, UnknownSource::ChangedDuringRead as u8),
            (Err(why), _) | (_, Err(why)) => Self::encode(None, why as u8),
        }
    }
    fn encode(sample: Option<KernelVolumeSample>, reason: u8) -> Self {
        let mut out = [0; WIRE_BYTES];
        out[..4].copy_from_slice(&SIGNATURE);
        (out[4], out[5]) = (VERSION, reason);
        if let Some(s) = sample {
            out[6..8].copy_from_slice(&s.len.to_le_bytes());
            out[HEADER..ROUTE].copy_from_slice(&s.part_info);
            out[ROUTE..].copy_from_slice(&s.path);
        }
        let sum = crc32(&out);
        out[8..12].copy_from_slice(&sum.to_le_bytes());
        Self(out)
    }
    pub const fn from_bytes(bytes: [u8; WIRE_BYTES]) -> Self {
        Self(bytes)
    }
    pub const fn bytes(&self) -> &[u8; WIRE_BYTES] {
        &self.0
    }
    fn decode(self) -> BootSourceObservation {
        let b = &self.0;
        let len = usize::from(u16::from_le_bytes([b[6], b[7]]));
        if b[..4] != SIGNATURE
            || b[4] != VERSION
            || b[12..HEADER].iter().any(|&v| v != 0)
            || len > ROUTE_MAX
            || b[ROUTE + len..].iter().any(|&v| v != 0)
            || u32::from_le_bytes(b[8..12].try_into().unwrap()) != crc32(b)
        {
            return BootSourceObservation::Malformed;
        }
        if b[5] == 0 && len != 0 {
            return KernelVolumeSample::from_reports(
                &b[ROUTE..ROUTE + len],
                b[HEADER..ROUTE].try_into().unwrap(),
            )
            .map_or(
                BootSourceObservation::Malformed,
                BootSourceObservation::FirmwareGpt,
            );
        }
        if len != 0 || b[HEADER..ROUTE].iter().any(|&v| v != 0) {
            return BootSourceObservation::Malformed;
        }
        let reason = match b[5] {
            1 => UnknownSource::ProtocolUnavailable,
            2 => UnknownSource::PathRejected,
            3 => UnknownSource::ChangedDuringRead,
            4 => UnknownSource::PartitionInfoRejected,
            5 => UnknownSource::PartitionMismatch,
            _ => return BootSourceObservation::Malformed,
        };
        BootSourceObservation::Unknown(reason)
    }
}

/// The old and unrecognized magic values cannot touch the optional tail.
pub fn decode_handoff(
    magic: u64,
    read_tail: impl FnOnce() -> BootSourceWire,
) -> BootSourceObservation {
    match magic {
        BOOT_INFO_MAGIC => BootSourceObservation::Legacy,
        BOOT_INFO_WITH_SOURCE_MAGIC => read_tail().decode(),
        _ => BootSourceObservation::Malformed,
    }
}

#[repr(C)]
pub struct BootInfoWithSource {
    pub base: BootInfo,
    pub source: BootSourceWire,
}
impl BootInfoWithSource {
    pub const fn new(mut base: BootInfo, source: BootSourceWire) -> Self {
        base.magic = BOOT_INFO_WITH_SOURCE_MAGIC;
        Self { base, source }
    }
}
pub const BOOT_SOURCE_OFFSET: usize = core::mem::offset_of!(BootInfoWithSource, source);
const _: () = {
    assert!(core::mem::size_of::<BootInfo>() == 136);
    assert!(BOOT_SOURCE_OFFSET == 136);
    assert!(core::mem::size_of::<BootInfoWithSource>() == 728);
};
