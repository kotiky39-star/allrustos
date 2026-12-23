//! Строгое описание первого HPET на ПК. Инициализация ACPI уже проверила
//! границы и контрольную сумму SDT. Сам дескриптор не разрешает доступ к MMIO.
pub(crate) const TABLE_LEN: usize = 56;
pub(crate) const PC_BASE: u64 = 0xfed0_0000;
pub(crate) const BLOCK_BYTES: u64 = 0x400;
const COUNTER_64: u32 = 1 << 13;
const ID_RESERVED: u32 = 1 << 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    Duplicate,
    Length,
    WrongTable,
    WrongAddressSpace,
    NotPcBlock,
    InvalidBlockId,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Descriptor {
    id: u32,
}

impl Descriptor {
    pub(crate) fn matches_id(self, actual: u32) -> bool {
        actual & !ID_RESERVED == self.id && actual & ID_RESERVED == 0
    }
}

pub(crate) fn descriptor(bytes: &[u8]) -> Result<Descriptor, Reject> {
    if bytes.len() != TABLE_LEN
        || u32::from_le_bytes(bytes[4..8].try_into().unwrap()) != TABLE_LEN as u32
    {
        return Err(Reject::Length);
    }
    if &bytes[..4] != b"HPET" || bytes[8] != 1 {
        return Err(Reject::WrongTable);
    }
    // Допустимы только выровненные 32-битные обращения к SystemMemory; ширина 0
    // штатна для исходного GAS HPET, в том числе в QEMU. Битовые смещения не игнорируем.
    if bytes[40] != 0
        || !matches!(bytes[41], 0 | 32 | 64)
        || bytes[42] != 0
        || !matches!(bytes[43], 0 | 3)
    {
        return Err(Reject::WrongAddressSpace);
    }
    let base = u64::from_le_bytes(bytes[44..52].try_into().unwrap());
    // Не обращаемся к произвольному MMIO из прошивки и не используем второй
    // блок. Сам диапазон регистров HPET занимает ровно 1 КиБ.
    if base != PC_BASE || bytes[52] != 0 {
        return Err(Reject::NotPcBlock);
    }
    let id = u32::from_le_bytes(bytes[36..40].try_into().unwrap());
    if id & COUNTER_64 == 0
        || id & ID_RESERVED != 0
        || id & 0xff == 0
        || matches!(id >> 16, 0 | 0xffff)
    {
        return Err(Reject::InvalidBlockId);
    }
    Ok(Descriptor { id })
}
