//! Необязательное наблюдение источника чтения ядра. Не идентификатор
//! диска, не подтверждение A/B/DATA и не разрешение записи.
use crate::boot::{BOOT_INFO_MAGIC, BootInfo};

pub const ROUTE_MAX: usize = 512;
const HEADER: usize = 16;
pub const WIRE_BYTES: usize = HEADER + ROUTE_MAX;
const SIGNATURE: [u8; 4] = *b"QBOR";
const VERSION: u8 = 1;
pub const BOOT_INFO_WITH_SOURCE_MAGIC: u64 = u64::from_le_bytes(*b"COSBOOT2");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnknownSource {
    ProtocolUnavailable,
    PathRejected,
    ChangedDuringRead,
}

/// Собственная ограниченная копия одного наблюдения Device Path.
/// Строки, адреса протоколов и синтетические идентификаторы не входят в контракт.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteSample {
    len: u16,
    bytes: [u8; ROUTE_MAX],
}

impl RouteSample {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, UnknownSource> {
        if raw.len() > ROUTE_MAX || !whole_route(raw) {
            return Err(UnknownSource::PathRejected);
        }
        let mut bytes = [0; ROUTE_MAX];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            len: raw.len() as u16,
            bytes,
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Узкий профиль полного позиционного маршрута. Тело узлов остаётся
/// непрозрачным: проверка формы не удостоверяет оборудование.
fn whole_route(route: &[u8]) -> bool {
    let mut at = 0;
    let mut has_bus_prefix = false;
    let mut saw_partition = false;
    while let Some(h) = route.get(at..at + 4) {
        let n = usize::from(u16::from_le_bytes([h[2], h[3]]));
        if n < 4 || n > route.len() - at {
            return false;
        }
        match (h[0], h[1]) {
            (0x7f, 0xff) => return n == 4 && has_bus_prefix && at + n == route.len(),
            (1 | 2, _) if !saw_partition && n > 4 => has_bus_prefix = true,
            (3, _) if !saw_partition && n > 4 => {}
            (4, 1) if has_bus_prefix && !saw_partition && n == 42 => {
                let part = &route[at..at + n];
                let number = u32::from_le_bytes(part[4..8].try_into().unwrap());
                let start = u64::from_le_bytes(part[8..16].try_into().unwrap());
                let blocks = u64::from_le_bytes(part[16..24].try_into().unwrap());
                if number == 0
                    || blocks == 0
                    || start.checked_add(blocks).is_none()
                    || !matches!((part[40], part[41]), (1, 1) | (2, 2))
                {
                    return false;
                }
                // Подпись раздела — часть фактически прочитанного маршрута,
                // не самостоятельная физическая идентичность.
                saw_partition = true;
            }
            _ => return false,
        }
        at += n;
    }
    false
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootSourceObservation {
    Legacy,
    Unknown(UnknownSource),
    FirmwarePath(RouteSample),
    Malformed,
}

/// Канонический байтовый формат, пригодный для копии из EfiLoaderData.
/// Прочитанный путь — только свидетельство одного успешного чтения файла.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootSourceWire([u8; WIRE_BYTES]);

impl BootSourceWire {
    /// Тот же реальный handle должен быть использован вокруг успешного чтения.
    /// На хосте проверяется только кодировка и решение сравнения.
    pub fn observed_read(
        before: Result<RouteSample, UnknownSource>,
        after: Result<RouteSample, UnknownSource>,
    ) -> Self {
        match (before, after) {
            (Ok(first), Ok(second)) if first == second => Self::encode(Some(first), 0),
            (Ok(_), Ok(_)) => Self::unknown(UnknownSource::ChangedDuringRead),
            (Err(why), _) | (_, Err(why)) => Self::unknown(why),
        }
    }

    fn unknown(why: UnknownSource) -> Self {
        Self::encode(
            None,
            match why {
                UnknownSource::ProtocolUnavailable => 1,
                UnknownSource::PathRejected => 2,
                UnknownSource::ChangedDuringRead => 3,
            },
        )
    }

    fn encode(route: Option<RouteSample>, reason: u8) -> Self {
        let mut out = [0; WIRE_BYTES];
        out[..4].copy_from_slice(&SIGNATURE);
        out[4] = VERSION;
        out[5] = reason;
        if let Some(route) = route {
            out[6..8].copy_from_slice(&route.len.to_le_bytes());
            out[HEADER..].copy_from_slice(&route.bytes);
        }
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
        if b[..4] != SIGNATURE || b[4] != VERSION || b[8..HEADER].iter().any(|&v| v != 0) {
            return BootSourceObservation::Malformed;
        }
        let len = usize::from(u16::from_le_bytes([b[6], b[7]]));
        if len > ROUTE_MAX || b[HEADER + len..].iter().any(|&v| v != 0) {
            return BootSourceObservation::Malformed;
        }
        match (b[5], len) {
            (0, n) if n != 0 => RouteSample::from_bytes(&b[HEADER..HEADER + n]).map_or(
                BootSourceObservation::Malformed,
                BootSourceObservation::FirmwarePath,
            ),
            (1, 0) => BootSourceObservation::Unknown(UnknownSource::ProtocolUnavailable),
            (2, 0) => BootSourceObservation::Unknown(UnknownSource::PathRejected),
            (3, 0) => BootSourceObservation::Unknown(UnknownSource::ChangedDuringRead),
            _ => BootSourceObservation::Malformed,
        }
    }
}

/// В старом/выключенном BootInfo расширение вообще не читается.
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
    assert!(core::mem::offset_of!(BootInfoWithSource, base) == 0);
    assert!(BOOT_SOURCE_OFFSET == core::mem::size_of::<BootInfo>());
    assert!(core::mem::size_of::<BootInfoWithSource>() <= 4096);
};
