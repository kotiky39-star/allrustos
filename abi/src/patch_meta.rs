//! WP9.2: метаданные live-патча (`.cos_patch`) и их безопасный разбор.
//!
//! Модуль-патч несёт в секции `.cos_patch` массив записей фиксированного
//! размера; экспортированный символ `cos_patch_meta` указывает на её начало
//! (размер символа = размер массива). Ядро копирует байты из образа модуля
//! (проверка границ — в `lkm::patch_meta_bytes`) и разбирает их здесь:
//! данные модуля недоверенные, поэтому парсер проверяет всё, что можно.
//!
//! Запись v1, 160 байт, little-endian:
//! ```text
//!   0  magic        [u8; 8]   "COSPATCH"
//!   8  version      u32       = 1
//!  12  record_len   u32       = 160
//!  16  target       [u8; 56]  каноническое имя цели в kallsyms, NUL + нули
//!  72  replacement  [u8; 56]  имя экспорта модуля, NUL + нули
//! 128  sig_hash     u64       FNV-1a 64 канонической строки сигнатуры
//! 136  build_id     [u8; 8]   build-id ядра (штамп tools/stamp_patch.py;
//!                             до штампа — заполнитель BUILD_ID_PLACEHOLDER)
//! 144  reserved     [u8; 16]  нули
//! ```
//!
//! Сам по себе хэш сигнатуры ничего не доказывает: ядро сверяет его с
//! реестром ожидаемых сигнатур (`kernel/src/livepatch.rs`), а build-id —
//! с build-id текущей сборки (`kallsyms::build_id_bytes`). Цель вне
//! реестра, чужая сигнатура и чужой build-id — отказ `ABI mismatch`
//! до изменения кода.

/// Магия записи `.cos_patch`.
pub const MAGIC: &[u8; 8] = b"COSPATCH";
/// Версия формата.
pub const VERSION: u32 = 1;
/// Размер одной записи.
pub const RECORD_LEN: usize = 160;
/// Предел записей в одном модуле (и предел копии в ядре).
pub const MAX_RECORDS: usize = 8;
/// Ширина полей имён (включая NUL).
pub const NAME_LEN: usize = 56;
/// Заполнитель build-id до штампа при сборке образа: такой модуль ядро
/// отвергнет (не совпадает ни с одной реальной сборкой, кроме вырожденной).
pub const BUILD_ID_PLACEHOLDER: [u8; 8] = *b"COSBUILD";

const TARGET_OFF: usize = 16;
const REPLACEMENT_OFF: usize = 72;
const SIG_HASH_OFF: usize = 128;
const BUILD_ID_OFF: usize = 136;
const RESERVED_OFF: usize = 144;

/// FNV-1a 64 канонической строки сигнатуры, напр. `extern "C" fn(u64) -> u64`.
/// Каноническая форма: `extern "C" fn(<типы через ", ">) -> <тип>`, типы —
/// как в исходнике Rust (`u64`, `u32`, …). Хэш — идентификатор сигнатуры
/// для реестра ядра, а не криптографическое доказательство.
pub const fn sig_hash(sig: &str) -> u64 {
    let bytes = sig.as_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

/// Одна разобранная запись (заимствует байты копии метаданных).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchMeta<'a> {
    /// Каноническое имя цели в kallsyms.
    pub target: &'a str,
    /// Имя экспорта модуля с заменой.
    pub replacement: &'a str,
    /// Хэш заявленной сигнатуры замены.
    pub sig_hash: u64,
    /// Build-id ядра, под которое собран патч.
    pub build_id: [u8; 8],
}

/// Почему метаданные отвергнуты. Все варианты ядро показывает как
/// `livepatch: ABI mismatch` с этим пояснением.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetaError {
    /// Пусто, не кратно записи или больше MAX_RECORDS.
    BadLength,
    /// Не та магия.
    BadMagic,
    /// Не та версия/размер записи.
    BadVersion,
    /// Имя пустое, без NUL, не UTF-8, с мусором после NUL или чужими символами.
    BadName,
    /// Ненулевой reserved.
    BadReserved,
    /// Две записи на одну цель.
    DuplicateTarget,
}

impl MetaError {
    pub fn describe(self) -> &'static str {
        match self {
            MetaError::BadLength => "patch metadata length is invalid",
            MetaError::BadMagic => "patch metadata magic is invalid",
            MetaError::BadVersion => "patch metadata version is unsupported",
            MetaError::BadName => "patch metadata name is invalid",
            MetaError::BadReserved => "patch metadata reserved field is nonzero",
            MetaError::DuplicateTarget => "patch metadata has a duplicate target",
        }
    }
}

fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn u64_at(data: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[off..off + 8]);
    u64::from_le_bytes(b)
}

/// Имя из поля фиксированной ширины: непустое, NUL-терминированное, после
/// NUL только нули, символы — `[A-Za-z0-9_:.]` (путь Rust и идентификатор).
fn name_at<'a>(data: &'a [u8], off: usize) -> Result<&'a str, MetaError> {
    let field = &data[off..off + NAME_LEN];
    let nul = field.iter().position(|&b| b == 0).ok_or(MetaError::BadName)?;
    if nul == 0 || field[nul..].iter().any(|&b| b != 0) {
        return Err(MetaError::BadName);
    }
    let name = core::str::from_utf8(&field[..nul]).map_err(|_| MetaError::BadName)?;
    if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.')) {
        return Err(MetaError::BadName);
    }
    Ok(name)
}

/// Разбирает копию `.cos_patch`. Возвращает записи в порядке файла;
/// число записей ограничено [`MAX_RECORDS`] — вызывающий выделяет буфер.
pub fn parse<'a>(
    data: &'a [u8],
    out: &mut [Option<PatchMeta<'a>>; MAX_RECORDS],
) -> Result<usize, MetaError> {
    if data.is_empty() || data.len() % RECORD_LEN != 0 || data.len() / RECORD_LEN > MAX_RECORDS {
        return Err(MetaError::BadLength);
    }
    let count = data.len() / RECORD_LEN;
    for i in 0..count {
        let rec = &data[i * RECORD_LEN..(i + 1) * RECORD_LEN];
        if &rec[..8] != MAGIC {
            return Err(MetaError::BadMagic);
        }
        if u32_at(rec, 8) != VERSION || u32_at(rec, 12) as usize != RECORD_LEN {
            return Err(MetaError::BadVersion);
        }
        if rec[RESERVED_OFF..RECORD_LEN].iter().any(|&b| b != 0) {
            return Err(MetaError::BadReserved);
        }
        let mut build_id = [0u8; 8];
        build_id.copy_from_slice(&rec[BUILD_ID_OFF..BUILD_ID_OFF + 8]);
        let meta = PatchMeta {
            target: name_at(rec, TARGET_OFF)?,
            replacement: name_at(rec, REPLACEMENT_OFF)?,
            sig_hash: u64_at(rec, SIG_HASH_OFF),
            build_id,
        };
        if out[..i].iter().flatten().any(|prev| prev.target == meta.target) {
            return Err(MetaError::DuplicateTarget);
        }
        out[i] = Some(meta);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(target: &str, replacement: &str, sig: &str, build_id: [u8; 8]) -> [u8; RECORD_LEN] {
        let mut rec = [0u8; RECORD_LEN];
        rec[..8].copy_from_slice(MAGIC);
        rec[8..12].copy_from_slice(&VERSION.to_le_bytes());
        rec[12..16].copy_from_slice(&(RECORD_LEN as u32).to_le_bytes());
        rec[TARGET_OFF..TARGET_OFF + target.len()].copy_from_slice(target.as_bytes());
        rec[REPLACEMENT_OFF..REPLACEMENT_OFF + replacement.len()]
            .copy_from_slice(replacement.as_bytes());
        rec[SIG_HASH_OFF..SIG_HASH_OFF + 8].copy_from_slice(&sig_hash(sig).to_le_bytes());
        rec[BUILD_ID_OFF..BUILD_ID_OFF + 8].copy_from_slice(&build_id);
        rec
    }

    fn parse_all(data: &[u8]) -> Result<Vec<PatchMeta<'_>>, MetaError> {
        let mut out = [None; MAX_RECORDS];
        let n = parse(data, &mut out)?;
        Ok(out[..n].iter().map(|m| m.unwrap()).collect())
    }

    #[test]
    fn sig_hash_known_values() {
        // Значения, зашитые в модули kernel/modules/lp*.rs.
        assert_eq!(sig_hash("extern \"C\" fn(u64) -> u64"), 0x85bd_66d0_e242_2f46);
        assert_eq!(sig_hash("extern \"C\" fn() -> u32"), 0x1f2e_1576_7fad_b244);
        assert_ne!(
            sig_hash("extern \"C\" fn(u64) -> u64"),
            sig_hash("extern \"C\" fn(u32) -> u32")
        );
    }

    #[test]
    fn parses_two_records() {
        let mut data = Vec::new();
        data.extend_from_slice(&record(
            "kernel::livepatch::lp_demo_answer",
            "lp_demo_answer_v2",
            "extern \"C\" fn(u64) -> u64",
            [1; 8],
        ));
        data.extend_from_slice(&record(
            "kernel::mouse::sensitivity",
            "lp_mouse_sensitivity_v2",
            "extern \"C\" fn() -> u32",
            [1; 8],
        ));
        let metas = parse_all(&data).unwrap();
        assert_eq!(metas.len(), 2);
        assert_eq!(metas[0].target, "kernel::livepatch::lp_demo_answer");
        assert_eq!(metas[1].replacement, "lp_mouse_sensitivity_v2");
        assert_eq!(metas[0].build_id, [1; 8]);
    }

    #[test]
    fn rejects_bad_shapes() {
        assert_eq!(parse_all(&[]), Err(MetaError::BadLength));
        assert_eq!(parse_all(&[0u8; 159]), Err(MetaError::BadLength));
        assert_eq!(parse_all(&vec![0u8; RECORD_LEN * (MAX_RECORDS + 1)]), Err(MetaError::BadLength));

        let good = record("kernel::mouse::sensitivity", "v2", "extern \"C\" fn() -> u32", [0; 8]);
        let mut bad = good;
        bad[0] = b'X';
        assert_eq!(parse_all(&bad), Err(MetaError::BadMagic));
        let mut bad = good;
        bad[8] = 2;
        assert_eq!(parse_all(&bad), Err(MetaError::BadVersion));
        let mut bad = good;
        bad[12] = 0;
        assert_eq!(parse_all(&bad), Err(MetaError::BadVersion));
        let mut bad = good;
        bad[RESERVED_OFF] = 1;
        assert_eq!(parse_all(&bad), Err(MetaError::BadReserved));
        // Мусор после NUL в имени.
        let mut bad = good;
        bad[TARGET_OFF + 30] = b'x';
        assert_eq!(parse_all(&bad), Err(MetaError::BadName));
        // Имя без NUL (все 56 байт заняты).
        let mut bad = good;
        bad[TARGET_OFF..TARGET_OFF + NAME_LEN].fill(b'a');
        assert_eq!(parse_all(&bad), Err(MetaError::BadName));
        // Пустое имя и чужой символ.
        let mut bad = good;
        bad[TARGET_OFF..TARGET_OFF + NAME_LEN].fill(0);
        assert_eq!(parse_all(&bad), Err(MetaError::BadName));
        let mut bad = good;
        bad[TARGET_OFF] = b'-';
        assert_eq!(parse_all(&bad), Err(MetaError::BadName));
    }

    #[test]
    fn rejects_duplicate_target() {
        let mut data = Vec::new();
        data.extend_from_slice(&record("kernel::mouse::sensitivity", "a", "s", [0; 8]));
        data.extend_from_slice(&record("kernel::mouse::sensitivity", "b", "s", [0; 8]));
        assert_eq!(parse_all(&data), Err(MetaError::DuplicateTarget));
    }
}
