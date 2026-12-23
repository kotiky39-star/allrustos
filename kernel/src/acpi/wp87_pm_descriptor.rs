//! Проверка метаданных PM Timer в опциональном режиме; регистры не читаются.
//! Начальные поля проверяются по правилам ранее проверенного диагностического разбора.

pub const PREFIX_LEN: usize = 244;

/// Описание прошивки само по себе не доказывает работу счётчика.
#[derive(Clone, Copy, Debug, Default)]
pub struct Catalog {
    result: Option<Result<Descriptor, Reject>>,
}

impl Catalog {
    pub fn observe(&mut self, checked: Result<Descriptor, Reject>) {
        self.result = Some(if self.result.is_none() {
            checked
        } else {
            Err(Reject::DuplicateFadt)
        });
    }
    pub fn timer(&self) -> Option<Descriptor> {
        self.result.and_then(Result::ok)
    }
    #[cfg(test)]
    pub fn described(&self) -> Result<(u16, u8, u64), Reject> {
        self.result
            .unwrap_or(Err(Reject::NoFadt))
            .map(Descriptor::fields)
    }
}

const MIN_FADT: usize = 116;
const MIN_SYSIO: u64 = 0x100;
const MAX_SYSIO: u64 = 0xfffc;
const TMR_VAL_EXT: u32 = 1 << 8;
const HW_REDUCED_ACPI: u32 = 1 << 20;
const PM_TIMER_GAS: usize = 208;
const GAS_LEN: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    #[cfg(test)]
    NoFadt,
    DuplicateFadt,
    Header,
    HardwareReduced,
    MissingRegister,
    RegisterLength,
    TruncatedGas,
    UnsupportedGas,
    Address,
    AmbiguousAddress,
    OverlappingIo,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Descriptor {
    port: u16,
    bit_width: u8,
}

impl Descriptor {
    pub fn fields(self) -> (u16, u8, u64) {
        (self.port, self.bit_width, 3_579_545)
    }
}

fn u32_at(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(buf.get(at..at + 4)?.try_into().ok()?))
}
fn u64_at(buf: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(buf.get(at..at + 8)?.try_into().ok()?))
}
fn collides(port: u64, base: u64, len: u8) -> bool {
    base != 0 && len != 0 && base < port + 4 && port < base.saturating_add(u64::from(len))
}

/// При инициализации ACPI уже проверены адрес и контрольная сумма FADT.
/// Входной буфер ограничен и должен содержать все поддерживаемые поля
/// до объявленной длины (или PREFIX_LEN, если будущая версия расширит таблицу).
pub fn from_fadt(buf: &[u8]) -> Result<Descriptor, Reject> {
    let len = u32_at(buf, 4).ok_or(Reject::Header)? as usize;
    if buf.get(..4) != Some(b"FACP") || len < MIN_FADT || buf.len() < len.min(PREFIX_LEN) {
        return Err(Reject::Header);
    }
    let f = &buf[..len.min(PREFIX_LEN)];
    // Формат будущих версий нельзя определять по неизвестным байтам.
    if !(1..=6).contains(&f[8]) {
        return Err(Reject::Header);
    }
    let flags = u32_at(f, 112).ok_or(Reject::Header)?;
    if flags & HW_REDUCED_ACPI != 0 {
        return Err(Reject::HardwareReduced);
    }
    let p = u64::from(u32_at(f, 76).ok_or(Reject::Header)?);
    let extended = if f.len() <= PM_TIMER_GAS {
        0
    } else {
        let gas = f
            .get(PM_TIMER_GAS..PM_TIMER_GAS + GAS_LEN)
            .ok_or(Reject::TruncatedGas)?;
        let addr = u64_at(gas, 4).ok_or(Reject::TruncatedGas)?;
        if addr != 0 && (gas[0] != 1 || gas[1] != 32 || gas[2] != 0 || !matches!(gas[3], 0 | 3)) {
            return Err(Reject::UnsupportedGas);
        }
        addr
    };
    if p == 0 && extended == 0 {
        return Err(Reject::MissingRegister);
    }
    if f[91] != 4 {
        return Err(Reject::RegisterLength);
    }
    if p != 0 && extended != 0 && p != extended {
        return Err(Reject::AmbiguousAddress);
    }
    let port = if extended != 0 { extended } else { p };
    if !(MIN_SYSIO..=MAX_SYSIO).contains(&port) || port & 3 != 0 {
        return Err(Reject::Address);
    }
    // Таймер — единственный регистр в своём блоке. Не допускаем пересечения
    // с другими диапазонами SystemIO из FADT и не выводим порт из соседних полей.
    for (legacy, legacy_len, gas) in [
        (56, 88, 148),
        (60, 88, 160),
        (64, 89, 172),
        (68, 89, 184),
        (72, 90, 196),
        (80, 92, 220),
        (84, 93, 232),
    ] {
        if collides(
            port,
            u64::from(u32_at(f, legacy).ok_or(Reject::Header)?),
            f[legacy_len],
        ) {
            return Err(Reject::OverlappingIo);
        }
        if let Some(ext) = f.get(gas..gas + GAS_LEN)
            && ext[0] == 1
            && collides(
                port,
                u64_at(ext, 4).ok_or(Reject::TruncatedGas)?,
                f[legacy_len].max(ext[1].div_ceil(8)),
            )
        {
            return Err(Reject::OverlappingIo);
        }
    }
    if collides(port, u64::from(u32_at(f, 48).ok_or(Reject::Header)?), 1) {
        return Err(Reject::OverlappingIo); // SMI_CMD
    }
    if flags & (1 << 10) != 0
        && let Some(reset) = f.get(116..128)
        && reset[0] == 1
        && collides(port, u64_at(reset, 4).ok_or(Reject::TruncatedGas)?, 1)
    {
        return Err(Reject::OverlappingIo);
    }
    Ok(Descriptor {
        port: port as u16,
        bit_width: if flags & TMR_VAL_EXT != 0 { 32 } else { 24 },
    })
}
