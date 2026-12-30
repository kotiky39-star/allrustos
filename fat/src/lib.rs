//! Собственный драйвер файловых систем FAT16 и FAT32.
//!
//! * `no_std` + `alloc`: один и тот же код работает в ядре (поверх ATA PIO)
//!   и в host-утилите `mkimage` (поверх файла образа).
//! * Поддерживается: разделы MBR и «суперфлоппи» без таблицы разделов,
//!   чтение каталогов с длинными именами (VFAT LFN), чтение/запись/усечение
//!   файлов, создание файлов и каталогов (с генерацией LFN и имён `~N`),
//!   удаление файлов и пустых каталогов, FSInfo (FAT32), все копии FAT.
//! * Кэш секторов метаданных (FAT и каталоги) со сквозной записью.
//! * Защита от циклов в цепочках кластеров.
// WP4.3: хост-тесты (`make unit`) собираются со std.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

mod durable_close;
pub use durable_close::{DurableCloseError, DurableCloseFailure};

/// Размер сектора (поддерживаются только 512-байтовые секторы).
pub const SECTOR_SIZE: usize = 512;
/// WP6.2: предел одного запроса чтения подряд идущих секторов (128 КиБ).
const MAX_RUN_SECTORS: usize = 256;

const ATTR_READ_ONLY: u8 = 0x01;
const ATTR_HIDDEN: u8 = 0x02;
const ATTR_SYSTEM: u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
/// Атрибут каталога.
pub const ATTR_DIRECTORY: u8 = 0x10;
/// Атрибут «архивный» (ставится на изменённые файлы).
pub const ATTR_ARCHIVE: u8 = 0x20;
const ATTR_LONG_NAME: u8 = ATTR_READ_ONLY | ATTR_HIDDEN | ATTR_SYSTEM | ATTR_VOLUME_ID;
const ATTR_LONG_NAME_MASK: u8 = 0x3F;

/// Флаги регистра 8.3 (байт 12 записи, расширение Windows NT).
const NT_LOWER_BASE: u8 = 0x08;
const NT_LOWER_EXT: u8 = 0x10;

const DIR_ENTRY_SIZE: usize = 32;
const ENTRIES_PER_SECTOR: usize = SECTOR_SIZE / DIR_ENTRY_SIZE;
const DELETED: u8 = 0xE5;
// WP11.7.4: 512 записей (256 КиБ) вместо 64 — цепочка кластеров
// большого файла (ядро ~10 МиБ, образ-кандидат 16 МиБ) проходит FAT
// на каждую операцию чтения/записи; при 64 записях FAT вытеснялась
// между проходами и каждый проход перечитывал её с диска.
const CACHE_ENTRIES: usize = 512;
/// Предел LFN — 255 единиц UTF-16, а не байт UTF-8: кириллическое имя
/// из 200 букв (400 байт) помещается в 16 LFN-записей и допустимо.
const MAX_NAME_UTF16: usize = 255;

/// Ошибки драйвера.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatError {
    /// Ошибка блочного устройства.
    Io,
    /// На устройстве нет FAT16/FAT32.
    NotFat,
    /// Неподдерживаемый вариант (FAT12, сектор != 512 байт).
    Unsupported,
    /// Файл или каталог не найден.
    NotFound,
    /// Компонент пути не является каталогом.
    NotADirectory,
    /// Операция над файлом применена к каталогу.
    IsADirectory,
    /// Имя уже существует.
    AlreadyExists,
    /// Нет свободных кластеров.
    NoSpace,
    /// Корневой каталог FAT16 переполнен.
    DirectoryFull,
    /// Недопустимое имя.
    InvalidName,
    /// Каталог не пуст.
    NotEmpty,
    /// Повреждённая структура (цикл в цепочке, кластер вне диапазона).
    Corrupted,
    /// Недопустимый путь (например, удаление корня).
    InvalidPath,
    /// WP13.1: устройство открыто read-only (Live/RAM), запись запрещена.
    ReadOnly,
}

impl FatError {
    /// Текстовое описание.
    pub fn as_str(self) -> &'static str {
        match self {
            FatError::Io => "I/O error",
            FatError::NotFat => "not a FAT16/FAT32 volume",
            FatError::Unsupported => "unsupported FAT variant",
            FatError::NotFound => "not found",
            FatError::NotADirectory => "not a directory",
            FatError::IsADirectory => "is a directory",
            FatError::AlreadyExists => "already exists",
            FatError::NoSpace => "no space left on volume",
            FatError::DirectoryFull => "root directory is full",
            FatError::InvalidName => "invalid file name",
            FatError::NotEmpty => "directory not empty",
            FatError::Corrupted => "file system is corrupted",
            FatError::InvalidPath => "invalid path",
            FatError::ReadOnly => "read-only device (live/ram)",
        }
    }
}

/// Результат операций драйвера.
pub type Result<T> = core::result::Result<T, FatError>;

mod create_new;
pub use create_new::{CREATE_NEW_FILE_MAX_BYTES, CREATE_NEW_FILE_MAX_PATH_BYTES, CreateNewFileError};
use create_new::EntryPublication;

pub mod volume_inventory;

/// Блочное устройство с 512-байтовыми секторами.
pub trait BlockDevice {
    /// Читает один сектор.
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()>;
    /// Пишет один сектор.
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()>;
    /// WP6.2: читает подряд `buf.len() / SECTOR_SIZE` секторов с `lba`
    /// (длина кратна сектору). По умолчанию — по одному сектору; драйвер с
    /// многосекторными командами (AHCI) переопределяет.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        for (i, chunk) in buf.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            let sector: &mut [u8; SECTOR_SIZE] = chunk.try_into().map_err(|_| FatError::Io)?;
            self.read_sector(lba + i as u64, sector)?;
        }
        Ok(())
    }
    /// WP9.8a: пишет подряд `buf.len() / SECTOR_SIZE` секторов с `lba`
    /// (длина кратна сектору). По умолчанию — по одному сектору; AHCI
    /// переопределяет многосекторной командой (потоковый дамп RAM).
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        for (i, chunk) in buf.chunks_exact(SECTOR_SIZE).enumerate() {
            let sector: &[u8; SECTOR_SIZE] = chunk.try_into().map_err(|_| FatError::Io)?;
            self.write_sector(lba + i as u64, sector)?;
        }
        Ok(())
    }
    /// Текущее время для меток файлов.
    fn timestamp(&self) -> FatTimestamp {
        FatTimestamp::new(2026, 1, 1, 0, 0, 0)
    }
}

/// Опциональная способность подтвердить запись за пределами кэша устройства.
/// Не даём единой реализации по умолчанию: видимость при чтении с контроллера
/// или отсутствие поддержки команды не равнозначны устойчивой записи.
pub trait DurableBlockDevice: BlockDevice {
    /// Успех только после завершения барьера для предыдущих записей.
    fn flush_persistent(&mut self) -> Result<()>;
}

impl<D: DurableBlockDevice> FatFs<D> {
    /// Сбросить кэш FAT, затем дождаться барьера устройства, даже если на
    /// уровне FAT больше нет грязных секторов: метаданные пишутся сквозным
    /// образом, а после ошибки FLUSH возможен повтор без новых записей.
    pub fn sync_durable(&mut self) -> Result<()> {
        self.sync()?;
        self.dev.flush_persistent()
    }
}

/// Дата и время в упакованном формате FAT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FatTimestamp {
    /// Биты 15-9: год-1980, 8-5: месяц, 4-0: день.
    pub date: u16,
    /// Биты 15-11: часы, 10-5: минуты, 4-0: секунды/2.
    pub time: u16,
}

impl FatTimestamp {
    /// Упаковывает дату и время (год 1980..=2107).
    pub fn new(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Self {
        let year = year.clamp(1980, 2107) - 1980;
        FatTimestamp {
            date: (year << 9) | (u16::from(month.clamp(1, 12)) << 5) | u16::from(day.clamp(1, 31)),
            time: (u16::from(hour.min(23)) << 11) | (u16::from(minute.min(59)) << 5) | u16::from(second.min(59) / 2),
        }
    }
    /// Год.
    pub fn year(&self) -> u16 {
        1980 + (self.date >> 9)
    }
    /// Месяц 1..=12.
    pub fn month(&self) -> u8 {
        ((self.date >> 5) & 0x0F) as u8
    }
    /// День месяца.
    pub fn day(&self) -> u8 {
        (self.date & 0x1F) as u8
    }
    /// Часы.
    pub fn hour(&self) -> u8 {
        (self.time >> 11) as u8
    }
    /// Минуты.
    pub fn minute(&self) -> u8 {
        ((self.time >> 5) & 0x3F) as u8
    }
    /// Секунды (с точностью 2 с).
    pub fn second(&self) -> u8 {
        ((self.time & 0x1F) * 2) as u8
    }
}

/// Тип файловой системы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatType {
    Fat16,
    Fat32,
}

/// Положение 32-байтной записи каталога на диске.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryPos {
    /// Абсолютный LBA сектора.
    pub lba: u64,
    /// Смещение записи внутри сектора (кратно 32).
    pub offset: u16,
}

/// Запись каталога (файл или подкаталог).
#[derive(Clone, Debug)]
pub struct DirEntry {
    /// Длинное имя, если есть, иначе 8.3 с учётом флагов регистра.
    pub name: String,
    /// Короткое имя в формате диска (11 байт, дополнено пробелами).
    pub short_name: [u8; 11],
    /// Атрибуты.
    pub attr: u8,
    /// Первый кластер (0 — файл пуст или корень FAT16).
    pub first_cluster: u32,
    /// Размер в байтах.
    pub size: u32,
    /// Время последнего изменения.
    pub modified: FatTimestamp,
    /// Где лежит короткая запись (None — корневой каталог).
    pub pos: Option<EntryPos>,
    /// Где лежат LFN-записи этого имени.
    pub lfn_positions: Vec<EntryPos>,
}

impl DirEntry {
    /// Является ли запись каталогом.
    pub fn is_dir(&self) -> bool {
        self.attr & ATTR_DIRECTORY != 0
    }
    /// Является ли запись корневым каталогом.
    pub fn is_root(&self) -> bool {
        self.pos.is_none()
    }
    /// Короткое имя в виде "NAME.EXT".
    pub fn short_name_string(&self) -> String {
        short_name_to_string(&self.short_name, 0)
    }

    fn matches_name(&self, name: &str) -> bool {
        // LFN регистронезависим не только для ASCII: «ТЕСТ.txt» и
        // «тест.txt» — одно имя (lookup, дубликат при создании, удаление).
        eq_case_fold(&self.name, name) || self.short_name_string().eq_ignore_ascii_case(name)
    }
}

/// Уже проверенное имя для записи в конкретный каталог.
struct PlannedEntryName {
    name: String,
    short: [u8; 11],
    nt_flags: u8,
    lfn_entries: Vec<[u8; DIR_ENTRY_SIZE]>,
}

/// Где хранится содержимое каталога.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirLoc {
    /// Фиксированная корневая область FAT16.
    FixedRoot,
    /// Цепочка кластеров, начиная с указанного.
    Chain(u32),
}

/// Итог проверки/ремонта тома (реестр 15.5, строка 13): все три счётчика —
/// уже выполненные ремонты, а не только диагностика. Повторный `fsck` по
/// отремонтированному тому обязан дать нули (идемпотентность).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsckReport {
    /// Потерянные кластеры, освобождённые в FAT.
    pub lost_freed: u32,
    /// Перекрёстные ссылки/циклы цепочек, обрезанные перед чужим кластером.
    pub cross_links: u32,
    /// Повреждённые записи каталогов, исправленные на месте: размер больше
    /// цепочки, недопустимый первый кластер, битая ссылка внутри цепочки,
    /// каталог без кластера или с ненулевым размером, цикл каталогов.
    pub dir_repairs: u32,
}

/// Сведения о томе.
#[derive(Clone, Copy, Debug)]
pub struct VolumeStats {
    pub fat_type: FatType,
    pub cluster_size: u32,
    pub total_clusters: u32,
    pub free_clusters: u32,
    pub partition_start: u64,
}

struct CacheEntry {
    lba: u64,
    valid: bool,
    stamp: u64,
    /// WP6.1: запись изменена в кэше и ещё не сброшена на диск (write-back).
    dirty: bool,
    data: [u8; SECTOR_SIZE],
}

/// Смонтированный том FAT.
pub struct FatFs<D: BlockDevice> {
    dev: D,
    fat_type: FatType,
    part_start: u64,
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    num_fats: u32,
    fat_size: u32,
    root_dir_sectors: u32,
    first_root_sector: u64,
    first_data_sector: u64,
    cluster_count: u32,
    root_cluster: u32,
    fsinfo_lba: Option<u64>,
    free_count: Option<u32>,
    next_free: u32,
    fsinfo_dirty: bool,
    label: [u8; 11],
    cache: Vec<CacheEntry>,
    /// WP11.7.4: индекс последнего попадания кэша; последовательный
    /// проход по FAT бьёт в тот же сектор 128 кластеров подряд, и
    /// линейный скан 512 записей на каждый кластер квадратичен.
    cache_hint: usize,
    clock: u64,
    cache_hits: u64,
    cache_misses: u64,
    /// WP6.1: отдельные счётчики секторов данных.
    data_hits: u64,
    data_misses: u64,
}

impl<D: BlockDevice> Drop for FatFs<D> {
    /// WP6.1: не терять отложенные записи при закрытии тома.
    fn drop(&mut self) {
        for entry in self.cache.iter_mut() {
            if entry.valid && entry.dirty && self.dev.write_sector(entry.lba, &entry.data).is_ok() {
                entry.dirty = false;
            }
        }
    }
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Похож ли сектор на загрузочный сектор FAT (BPB).
fn looks_like_vbr(s: &[u8; SECTOR_SIZE]) -> bool {
    let jump = s[0] == 0xEB || s[0] == 0xE9;
    let bps = le16(s, 11);
    let spc = s[13];
    jump && bps == 512 && spc != 0 && spc.is_power_of_two() && le16(s, 14) != 0 && s[16] != 0
}

/// Контрольная сумма короткого имени для LFN.
fn lfn_checksum(short: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short.iter() {
        sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b);
    }
    sum
}

/// Преобразует короткое имя диска в строку, учитывая NT-флаги регистра.
fn short_name_to_string(raw: &[u8; 11], nt_flags: u8) -> String {
    let mut out = String::new();
    let base_lower = nt_flags & NT_LOWER_BASE != 0;
    let ext_lower = nt_flags & NT_LOWER_EXT != 0;
    for (i, &b) in raw[0..8].iter().enumerate() {
        if b == b' ' {
            break;
        }
        let b = if i == 0 && b == 0x05 { 0xE5 } else { b };
        let c = if base_lower { b.to_ascii_lowercase() } else { b };
        out.push(if c.is_ascii() { c as char } else { '?' });
    }
    if raw[8] != b' ' {
        out.push('.');
        for &b in raw[8..11].iter() {
            if b == b' ' {
                break;
            }
            let c = if ext_lower { b.to_ascii_lowercase() } else { b };
            out.push(if c.is_ascii() { c as char } else { '?' });
        }
    }
    out
}

/// Равенство имён без учёта регистра, включая кириллицу (Ё/ё тоже).
/// Сравнение по полному Unicode case folding через `char::to_lowercase`
/// без аллокаций; ASCII-путь даёт прежнюю семантику `eq_ignore_ascii_case`.
fn eq_case_fold(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// Допустим ли символ в коротком имени (после перевода в верхний регистр).
fn is_short_char(c: u8) -> bool {
    c.is_ascii_uppercase()
        || c.is_ascii_digit()
        || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'(' | b')' | b'-' | b'@' | b'^' | b'_' | b'`' | b'{' | b'}' | b'~')
        || c >= 0x80
}

/// Допустимо ли имя файла вообще (для LFN).
fn validate_long_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.encode_utf16().count() > MAX_NAME_UTF16
    {
        return Err(FatError::InvalidName);
    }
    for c in name.chars() {
        if (c as u32) < 0x20 || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            return Err(FatError::InvalidName);
        }
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(FatError::InvalidName);
    }
    Ok(())
}

/// Регистр части имени: Some(true) — все буквы строчные, Some(false) — все прописные,
/// None — смешанный.
fn uniform_case(part: &str) -> Option<bool> {
    let has_lower = part.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = part.bytes().any(|b| b.is_ascii_uppercase());
    match (has_lower, has_upper) {
        (true, true) => None,
        (true, false) => Some(true),
        _ => Some(false),
    }
}

/// Пытается представить имя точно в формате 8.3 (с NT-флагами регистра).
fn exact_short_name(name: &str) -> Option<([u8; 11], u8)> {
    if !name.is_ascii() || name.starts_with('.') {
        return None;
    }
    let (base, ext) = match name.rfind('.') {
        Some(dot) => (&name[..dot], &name[dot + 1..]),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 || base.contains('.') {
        return None;
    }
    let base_lower = uniform_case(base)?;
    let ext_lower = uniform_case(ext)?;
    let mut raw = [b' '; 11];
    for (i, b) in base.bytes().enumerate() {
        let u = b.to_ascii_uppercase();
        if !is_short_char(u) {
            return None;
        }
        raw[i] = u;
    }
    for (i, b) in ext.bytes().enumerate() {
        let u = b.to_ascii_uppercase();
        if !is_short_char(u) {
            return None;
        }
        raw[8 + i] = u;
    }
    if raw[0] == DELETED {
        raw[0] = 0x05;
    }
    let mut flags = 0;
    if base_lower {
        flags |= NT_LOWER_BASE;
    }
    if ext_lower {
        flags |= NT_LOWER_EXT;
    }
    Some((raw, flags))
}

/// Основа для генерации имени `BASIS~N.EXT` из длинного имени.
fn short_basis(name: &str) -> ([u8; 8], usize, [u8; 3]) {
    let (base, ext) = match name.rfind('.') {
        Some(dot) if dot > 0 => (&name[..dot], &name[dot + 1..]),
        _ => (name, ""),
    };
    let mut b = [b' '; 8];
    let mut blen = 0;
    for c in base.bytes() {
        if blen == 8 {
            break;
        }
        if c == b' ' || c == b'.' {
            continue;
        }
        let u = c.to_ascii_uppercase();
        b[blen] = if is_short_char(u) && u < 0x80 { u } else { b'_' };
        blen += 1;
    }
    if blen == 0 {
        b[0] = b'_';
        blen = 1;
    }
    let mut e = [b' '; 3];
    let mut elen = 0;
    for c in ext.bytes() {
        if elen == 3 {
            break;
        }
        if c == b' ' {
            continue;
        }
        let u = c.to_ascii_uppercase();
        e[elen] = if is_short_char(u) && u < 0x80 { u } else { b'_' };
        elen += 1;
    }
    (b, blen, e)
}

/// Подбирает классическое короткое имя `BASIS~N.EXT` по политике вызывающего.
fn choose_short_name(name: &str, mut available: impl FnMut(&[u8; 11]) -> bool) -> Option<[u8; 11]> {
    let (base, blen, ext) = short_basis(name);
    for n in 1u32..1_000_000 {
        let mut digits = [0u8; 7];
        let mut len = 0;
        let mut v = n;
        while v > 0 {
            digits[len] = b'0' + (v % 10) as u8;
            v /= 10;
            len += 1;
        }
        let tail = len + 1;
        let keep = blen.min(8 - tail);
        let mut raw = [b' '; 11];
        raw[..keep].copy_from_slice(&base[..keep]);
        raw[keep] = b'~';
        for i in 0..len {
            raw[keep + 1 + i] = digits[len - 1 - i];
        }
        raw[8..11].copy_from_slice(&ext);
        if available(&raw) {
            return Some(raw);
        }
    }
    None
}

/// Строит LFN-записи (в порядке расположения на диске: последняя часть первой).
fn build_lfn_entries(name: &str, checksum: u8) -> Vec<[u8; DIR_ENTRY_SIZE]> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(13);
    let mut entries = Vec::with_capacity(count);
    for index in (0..count).rev() {
        let mut e = [0u8; DIR_ENTRY_SIZE];
        let mut ord = (index + 1) as u8;
        if index == count - 1 {
            ord |= 0x40;
        }
        e[0] = ord;
        e[11] = ATTR_LONG_NAME;
        e[12] = 0;
        e[13] = checksum;
        let mut chars = [0xFFFFu16; 13];
        for (i, slot) in chars.iter_mut().enumerate() {
            let src = index * 13 + i;
            if src < units.len() {
                *slot = units[src];
            } else if src == units.len() {
                *slot = 0;
            }
        }
        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (i, &off) in OFFSETS.iter().enumerate() {
            put16(&mut e, off, chars[i]);
        }
        entries.push(e);
    }
    entries
}

/// Разбивает путь на компоненты, отбрасывая пустые и ".".
fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// Делит путь на (родитель, последний компонент).
fn split_parent(path: &str) -> Result<(String, String)> {
    let parts: Vec<&str> = components(path).collect();
    let (last, parent) = parts.split_last().ok_or(FatError::InvalidPath)?;
    if *last == ".." {
        return Err(FatError::InvalidPath);
    }
    let mut parent_path = String::from("/");
    for (i, p) in parent.iter().enumerate() {
        if i > 0 {
            parent_path.push('/');
        }
        parent_path.push_str(p);
    }
    Ok((parent_path, String::from(*last)))
}

/// Минимальный размер одной FAT в секторах для тома из `total_sectors`
/// секторов при кластере в один сектор: `fixed_sectors` — резерв и корень
/// (всё до копий FAT и области данных, кроме самих копий), `num_fats` —
/// число копий, `entry_bytes` — 2 для FAT16, 4 для FAT32.
///
/// Размер FAT зависит от числа кластеров, а оно — от размера FAT.
/// Итерация «fat_size = needed(fat_size)» до неподвижной точки не всегда
/// сходится: needed убывает по fat_size, и при некоторых размерах тома
/// неподвижной точки нет — итерация ходит по 2-циклу соседних значений
/// (аудит 2026-12-29: FAT32 64/129/194 МиБ зависали навсегда). Здесь
/// замкнутая форма неравенства «FAT вмещает все кластеры»:
/// `fat_size * 512 >= (clusters + 2) * entry_bytes` при
/// `clusters = total - fixed - num_fats * fat_size` даёт
/// `fat_size >= entry_bytes * (total - fixed + 2) / (512 + num_fats * entry_bytes)`.
/// Результат минимален и совпадает с неподвижной точкой везде, где она
/// существует, поэтому геометрия ранее работавших размеров не меняется.
pub fn fat_size_sectors(
    total_sectors: u32,
    fixed_sectors: u32,
    num_fats: u32,
    entry_bytes: u32,
) -> u32 {
    let total = u64::from(total_sectors);
    let fixed = u64::from(fixed_sectors);
    let entry = u64::from(entry_bytes);
    // total <= fixed: кластеров нет; вызывающий отвергнет том по числу
    // кластеров, здесь достаточно не уйти в подтекание.
    let span = total.saturating_sub(fixed) + 2;
    let denom = SECTOR_SIZE as u64 + u64::from(num_fats) * entry;
    ((entry * span).div_ceil(denom)).max(1) as u32
}

/// Форматирует пустой том FAT16 «суперфлоппи» (без MBR) на устройстве:
/// сектор 512 Б, кластер 1 сектор, 2 копии FAT, корень на 512 записей.
/// Используется RAM-томами таблицы монтирования и одноразовыми копиями
/// для fsck (реестр 15.5, строка 13); область данных не затирается —
/// после форматирования она недостижима, метаданные пишутся заново.
/// `total_sectors` обязан давать 4085..65525 кластеров, иначе `Unsupported`.
pub fn format_fat16<D: BlockDevice>(dev: &mut D, total_sectors: u32, label: &[u8; 11]) -> Result<()> {
    const RESERVED: u32 = 1;
    const NUM_FATS: u32 = 2;
    const ROOT_ENTRIES: u32 = 512;
    let root_sectors = ROOT_ENTRIES * DIR_ENTRY_SIZE as u32 / SECTOR_SIZE as u32;
    // Замкнутая форма, не итерация: у неподвижной точки бывают 2-циклы
    // (см. fat_size_sectors).
    let fat_size = fat_size_sectors(total_sectors, RESERVED + root_sectors, NUM_FATS, 2);
    if total_sectors <= RESERVED + NUM_FATS * fat_size + root_sectors {
        return Err(FatError::Unsupported);
    }
    let clusters = total_sectors - (RESERVED + NUM_FATS * fat_size + root_sectors);
    if !(4085..65525).contains(&clusters) || total_sectors >= 65536 {
        return Err(FatError::Unsupported);
    }
    let zero = [0u8; SECTOR_SIZE];
    let meta_sectors = RESERVED + NUM_FATS * fat_size + root_sectors;
    for lba in 0..u64::from(meta_sectors) {
        dev.write_sector(lba, &zero)?;
    }
    let mut boot = [0u8; SECTOR_SIZE];
    boot[0] = 0xEB;
    boot[1] = 0x3C;
    boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"QAH     ");
    put16(&mut boot, 11, SECTOR_SIZE as u16);
    boot[13] = 1; // секторов на кластер
    put16(&mut boot, 14, RESERVED as u16);
    boot[16] = NUM_FATS as u8;
    put16(&mut boot, 17, ROOT_ENTRIES as u16);
    put16(&mut boot, 19, total_sectors as u16);
    boot[21] = 0xF8; // носитель: жёсткий диск
    put16(&mut boot, 22, fat_size as u16);
    put16(&mut boot, 24, 63);
    put16(&mut boot, 26, 255);
    boot[36] = 0x80;
    boot[38] = 0x29;
    put32(&mut boot, 39, 0x5141_4831); // серийный номер "QAH1"
    boot[43..54].copy_from_slice(label);
    boot[54..62].copy_from_slice(b"FAT16   ");
    boot[510] = 0x55;
    boot[511] = 0xAA;
    dev.write_sector(0, &boot)?;
    // FAT[0] — носитель + EOC, FAT[1] — EOC и бит ClnShut (том чистый).
    let mut fat = [0u8; SECTOR_SIZE];
    put16(&mut fat, 0, 0xFFF8);
    put16(&mut fat, 2, 0xFFFF);
    for copy in 0..NUM_FATS {
        dev.write_sector(u64::from(RESERVED + copy * fat_size), &fat)?;
    }
    // Метка тома записью корневого каталога (чтение каталога её пропускает).
    let mut root = [0u8; SECTOR_SIZE];
    root[0..11].copy_from_slice(label);
    root[11] = ATTR_VOLUME_ID;
    dev.write_sector(u64::from(RESERVED + NUM_FATS * fat_size), &root)?;
    Ok(())
}

impl<D: BlockDevice> FatFs<D> {
    /// Монтирует том: ищет BPB в секторе 0 или в первом FAT-разделе MBR.
    pub fn mount(mut dev: D) -> Result<Self> {
        let mut first = [0u8; SECTOR_SIZE];
        dev.read_sector(0, &mut first)?;
        Self::mount_after_first(dev, first).map(|(fs, _)| fs)
    }

    /// Capture layout only from the same LBA0 that the ordinary mount reads.
    /// No secondary-sector reads, recovery, or write policy are added here.
    pub fn mount_with_inventory(
        mut dev: D, device_blocks: Option<u64>,
    ) -> Result<(Self, volume_inventory::Inventory)> {
        let mut first = [0u8; SECTOR_SIZE];
        dev.read_sector(0, &mut first)?;
        let (fs, root_blocks) = Self::mount_after_first(dev, first)?;
        let inventory = volume_inventory::Inventory::from_boot_sector(
            &first, fs.fat_type, fs.part_start, u64::from(root_blocks), device_blocks,
        );
        Ok((fs, inventory))
    }

    fn mount_after_first(mut dev: D, mut sector: [u8; SECTOR_SIZE]) -> Result<(Self, u32)> {
        let mut part_start = 0u64;
        if !looks_like_vbr(&sector) {
            if sector[510] != 0x55 || sector[511] != 0xAA {
                return Err(FatError::NotFat);
            }
            let mut found = None;
            for i in 0..4 {
                let e = 0x1BE + i * 16;
                let ptype = sector[e + 4];
                let start = le32(&sector, e + 8);
                if matches!(ptype, 0x04 | 0x06 | 0x0B | 0x0C | 0x0E | 0xEF) && start != 0 {
                    found = Some(u64::from(start));
                    break;
                }
            }
            part_start = found.ok_or(FatError::NotFat)?;
            dev.read_sector(part_start, &mut sector)?;
            if !looks_like_vbr(&sector) {
                return Err(FatError::NotFat);
            }
        }

        let sectors_per_cluster = u32::from(sector[13]);
        let reserved_sectors = u32::from(le16(&sector, 14));
        let num_fats = u32::from(sector[16]);
        let root_entries = u32::from(le16(&sector, 17));
        let total16 = u32::from(le16(&sector, 19));
        let fat16_size = u32::from(le16(&sector, 22));
        let total32 = le32(&sector, 32);
        let fat32_size = le32(&sector, 36);
        let fat_size = if fat16_size != 0 { fat16_size } else { fat32_size };
        let total = if total16 != 0 { total16 } else { total32 };
        let root_dir_sectors = (root_entries * DIR_ENTRY_SIZE as u32).div_ceil(SECTOR_SIZE as u32);
        let meta = reserved_sectors + num_fats * fat_size + root_dir_sectors;
        if fat_size == 0 || total <= meta {
            return Err(FatError::NotFat);
        }
        let cluster_count = (total - meta) / sectors_per_cluster;
        let fat_type = if cluster_count < 4085 {
            return Err(FatError::Unsupported);
        } else if cluster_count < 65525 {
            FatType::Fat16
        } else {
            FatType::Fat32
        };

        let first_root_sector = part_start + u64::from(reserved_sectors) + u64::from(num_fats * fat_size);
        let first_data_sector = first_root_sector + u64::from(root_dir_sectors);
        let mut label = [b' '; 11];
        let (root_cluster, fsinfo_sector) = match fat_type {
            FatType::Fat16 => {
                label.copy_from_slice(&sector[43..54]);
                (0, 0)
            }
            FatType::Fat32 => {
                label.copy_from_slice(&sector[71..82]);
                (le32(&sector, 44), u32::from(le16(&sector, 48)))
            }
        };

        let mut fs = FatFs {
            dev,
            fat_type,
            part_start,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            fat_size,
            root_dir_sectors,
            first_root_sector,
            first_data_sector,
            cluster_count,
            root_cluster,
            fsinfo_lba: None,
            free_count: None,
            next_free: 2,
            fsinfo_dirty: false,
            label,
            cache: Vec::new(),
            cache_hint: 0,
            clock: 0,
            cache_hits: 0,
            cache_misses: 0,
            data_hits: 0,
            data_misses: 0,
        };
        for _ in 0..CACHE_ENTRIES {
            fs.cache.push(CacheEntry { lba: 0, valid: false, stamp: 0, dirty: false, data: [0; SECTOR_SIZE] });
        }

        if fat_type == FatType::Fat32 {
            if !fs.is_valid_cluster(root_cluster) {
                return Err(FatError::Corrupted);
            }
            if fsinfo_sector != 0 && fsinfo_sector != 0xFFFF {
                let lba = part_start + u64::from(fsinfo_sector);
                let info = fs.read_meta(lba)?;
                if le32(&info, 0) == 0x4161_5252 && le32(&info, 484) == 0x6141_7272 && le32(&info, 508) == 0xAA55_0000
                {
                    fs.fsinfo_lba = Some(lba);
                    let free = le32(&info, 488);
                    if free <= cluster_count {
                        fs.free_count = Some(free);
                    }
                    let hint = le32(&info, 492);
                    if fs.is_valid_cluster(hint) {
                        fs.next_free = hint;
                    }
                }
            }
        }
        Ok((fs, total))
    }

    /// Тип файловой системы.
    pub fn fat_type(&self) -> FatType {
        self.fat_type
    }

    /// Метка тома.
    pub fn label(&self) -> String {
        let mut s = String::new();
        for &b in self.label.iter() {
            s.push(if b.is_ascii_graphic() || b == b' ' { b as char } else { '?' });
        }
        String::from(s.trim_end())
    }

    /// Размер кластера в байтах.
    pub fn cluster_size(&self) -> u32 {
        self.sectors_per_cluster * SECTOR_SIZE as u32
    }

    /// Статистика кэша (попадания, промахи).
    pub fn cache_stats(&self) -> (u64, u64) {
        (self.cache_hits, self.cache_misses)
    }

    /// WP6.1: статистика кэша секторов данных (попадания, промахи).
    pub fn data_cache_stats(&self) -> (u64, u64) {
        (self.data_hits, self.data_misses)
    }

    /// WP6.1: сбрасывает отложенные записи секторов данных на диск.
    /// 15.5 row12: подряд идущие грязные секторы склеиваются в один
    /// многосекторный запрос (до MAX_RUN_SECTORS), а не пишутся по одному.
    pub fn sync(&mut self) -> Result<()> {
        let mut dirty: Vec<(u64, usize)> = self
            .cache
            .iter()
            .enumerate()
            .filter(|(_, e)| e.valid && e.dirty)
            .map(|(i, e)| (e.lba, i))
            .collect();
        dirty.sort_unstable();
        let mut at = 0;
        while at < dirty.len() {
            let start_lba = dirty[at].0;
            let mut end = at + 1;
            while end < dirty.len()
                && dirty[end].0 == start_lba + (end - at) as u64
                && end - at < MAX_RUN_SECTORS
            {
                end += 1;
            }
            let mut buf = vec![0u8; (end - at) * SECTOR_SIZE];
            for (k, &(_, i)) in dirty[at..end].iter().enumerate() {
                buf[k * SECTOR_SIZE..(k + 1) * SECTOR_SIZE].copy_from_slice(&self.cache[i].data);
            }
            self.dev.write_sectors(start_lba, &buf)?;
            for &(_, i) in &dirty[at..end] {
                self.cache[i].dirty = false;
            }
            at = end;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // WP6.7: бит «том закрыт чисто» и проверка тома.
    // ------------------------------------------------------------------

    /// Смещение и маска бита ClnShut в FAT[1].
    fn clean_bit(&self) -> (usize, u32) {
        match self.fat_type {
            FatType::Fat16 => (2, 0x8000),
            FatType::Fat32 => (4, 0x0800_0000),
        }
    }

    /// Том не был закрыт чисто (бит ClnShut в FAT[1] сброшен).
    pub fn is_dirty(&mut self) -> Result<bool> {
        let (off, mask) = self.clean_bit();
        let lba = self.part_start + u64::from(self.reserved_sectors);
        let data = self.read_meta(lba)?;
        let value = match self.fat_type {
            FatType::Fat16 => u32::from(le16(&data, off)),
            FatType::Fat32 => le32(&data, off),
        };
        Ok(value & mask == 0)
    }

    /// Ставит или снимает бит ClnShut во всех копиях FAT.
    pub fn set_clean(&mut self, clean: bool) -> Result<()> {
        let (off, mask) = self.clean_bit();
        for copy in 0..self.num_fats {
            let lba =
                self.part_start + u64::from(self.reserved_sectors) + u64::from(copy) * u64::from(self.fat_size);
            let mut data = self.read_meta(lba)?;
            match self.fat_type {
                FatType::Fat16 => {
                    let old = le16(&data, off);
                    let bits = mask as u16;
                    put16(&mut data, off, if clean { old | bits } else { old & !bits });
                }
                FatType::Fat32 => {
                    let old = le32(&data, off);
                    put32(&mut data, off, if clean { old | mask } else { old & !mask });
                }
            }
            self.write_meta(lba, &data)?;
        }
        Ok(())
    }

    /// Итог обхода одной цепочки при ремонте.
    /// `clusters` — кластеры, оставшиеся у владельца после обрезки;
    /// `entry_bad` — сама запись каталога указывает не туда (первый кластер
    /// недопустим или уже принадлежит другой цепочке), чинить надо запись;
    /// `truncated` — цепочка обрезана ремонтом, урезание размера файла до
    /// новой ёмкости отдельным ремонтом каталога не считается.
    fn walk_chain_repair(
        &mut self,
        start: u32,
        reachable: &mut [bool],
        report: &mut FsckReport,
    ) -> Result<(u32, bool, bool)> {
        if start == 0 {
            return Ok((0, false, false));
        }
        if !self.is_valid_cluster(start) {
            report.dir_repairs += 1;
            return Ok((0, true, false));
        }
        let mut clusters = 0u32;
        let mut prev: Option<u32> = None;
        let mut cluster = start;
        loop {
            if reachable[cluster as usize] {
                // Перекрёстная ссылка или цикл: цепочка обрезается перед
                // чужим кластером, владелец кластера не трогается.
                report.cross_links += 1;
                match prev {
                    Some(p) => {
                        let eoc = self.eoc();
                        self.write_fat(p, eoc)?;
                        return Ok((clusters, false, true));
                    }
                    None => return Ok((0, true, false)),
                }
            }
            reachable[cluster as usize] = true;
            clusters += 1;
            let value = self.read_fat(cluster)?;
            if self.is_eoc(value) {
                return Ok((clusters, false, false));
            }
            if !self.is_valid_cluster(value) {
                // Ссылка на свободный/битый кластер (0, 1, bad-cluster,
                // за пределами тома): цепочка честно заканчивается здесь.
                report.dir_repairs += 1;
                let eoc = self.eoc();
                self.write_fat(cluster, eoc)?;
                return Ok((clusters, false, true));
            }
            prev = Some(cluster);
            cluster = value;
        }
    }

    /// Помечает запись каталога (и её LFN) удалённой, не трогая кластеры:
    /// ремонт каталога, чья цепочка не принадлежит ему.
    fn delete_entry(&mut self, entry: &DirEntry) -> Result<()> {
        let mut positions = entry.lfn_positions.clone();
        if let Some(pos) = entry.pos {
            positions.push(pos);
        }
        for pos in positions {
            let mut data = self.read_meta(pos.lba)?;
            data[pos.offset as usize] = DELETED;
            self.write_meta(pos.lba, &data)?;
        }
        Ok(())
    }

    /// WP6.7 + реестр 15.5 строка 13: проверка и ремонт тома. Обходит дерево
    /// каталогов, обрезает перекрёстные ссылки перед чужим кластером,
    /// чинит записи каталогов (размер больше цепочки урезается до ёмкости,
    /// недопустимый первый кластер обнуляется, каталог без своей цепочки
    /// удаляется, цикл каталогов разрывается) и освобождает потерянные
    /// кластеры. Данные владельца кластера при перекрёстной ссылке не
    /// трогаются; пострадавший файл сохраняет свой префикс до обрезки.
    pub fn fsck_report(&mut self) -> Result<FsckReport> {
        // Отложенные записи данных — на диск до ремонта: иначе грязный
        // сектор обрезанной цепочки всплыл бы поверх переиспользованного
        // кластера после освобождения потерянных.
        self.sync()?;
        let mut report = FsckReport::default();
        let mut reachable = vec![false; self.cluster_count as usize + 2];
        let mut visited_dirs: Vec<u32> = Vec::new();
        let mut stack = vec![self.root()];
        while let Some(dir) = stack.pop() {
            let start = if dir.is_root() && self.fat_type == FatType::Fat16 { 0 } else { dir.first_cluster };
            if start != 0 && !visited_dirs.contains(&start) {
                visited_dirs.push(start);
            }
            // Цепочка подкаталога уже пройдена при обработке родителя:
            // повторный обход принял бы её за перекрёстную ссылку.
            let root_bad = if dir.is_root() {
                self.walk_chain_repair(start, &mut reachable, &mut report)?.1
            } else {
                false
            };
            if root_bad {
                // Корень FAT32 указывает в чужую/битую цепочку: каталог
                // читать нельзя, но потерянные кластеры всё равно освободим.
                continue;
            }
            let entries = match self.read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => {
                    report.dir_repairs += 1;
                    continue;
                }
            };
            for mut e in entries {
                if e.is_dir() {
                    let mut repaired = false;
                    if e.size != 0 {
                        e.size = 0;
                        repaired = true;
                    }
                    if e.first_cluster == 0 || visited_dirs.contains(&e.first_cluster) {
                        // Каталог без кластера или цикл на уже пройденный
                        // каталог: запись удаляется, чужие данные целы.
                        report.dir_repairs += 1;
                        self.delete_entry(&e)?;
                        continue;
                    }
                    let (_, bad, _) = self.walk_chain_repair(e.first_cluster, &mut reachable, &mut report)?;
                    if bad {
                        report.dir_repairs += 1;
                        self.delete_entry(&e)?;
                        continue;
                    }
                    if repaired {
                        report.dir_repairs += 1;
                        self.update_entry(&e)?;
                    }
                    visited_dirs.push(e.first_cluster);
                    stack.push(e);
                } else {
                    let (clusters, bad, truncated) =
                        self.walk_chain_repair(e.first_cluster, &mut reachable, &mut report)?;
                    let capacity = u64::from(clusters) * u64::from(self.cluster_size());
                    if bad {
                        e.first_cluster = 0;
                        e.size = 0;
                        self.update_entry(&e)?;
                    } else if u64::from(e.size) > capacity {
                        e.size = capacity.min(u64::from(u32::MAX)) as u32;
                        // Урезание размера после обрезки цепочки — часть того
                        // же ремонта, а не отдельная поломка каталога.
                        if !truncated {
                            report.dir_repairs += 1;
                        }
                        self.update_entry(&e)?;
                    }
                }
            }
        }
        // Скан таблицы FAT блоками по 64 КиБ: по кластеру на дисковый запрос
        // было бы ~130 тысяч обращений.
        let mut lost = Vec::new();
        let entries_per_sector: u32 = match self.fat_type {
            FatType::Fat16 => SECTOR_SIZE as u32 / 2,
            FatType::Fat32 => SECTOR_SIZE as u32 / 4,
        };
        let fat_lba = self.part_start + u64::from(self.reserved_sectors);
        let mut chunk = vec![0u8; SECTOR_SIZE * 128];
        let mut done_sectors = 0u32;
        while done_sectors < self.fat_size {
            let sectors = (self.fat_size - done_sectors).min(128) as usize;
            let buf = &mut chunk[..sectors * SECTOR_SIZE];
            self.dev.read_sectors(fat_lba + u64::from(done_sectors), buf)?;
            let entry_size = SECTOR_SIZE / entries_per_sector as usize;
            for (i, raw) in buf.chunks(entry_size).enumerate() {
                let index = done_sectors * entries_per_sector + i as u32;
                if index < 2 || index >= self.cluster_count + 2 {
                    continue;
                }
                let value = match self.fat_type {
                    FatType::Fat16 => u32::from(u16::from_le_bytes([raw[0], raw[1]])),
                    FatType::Fat32 => le32(raw, 0) & 0x0FFF_FFFF,
                };
                if value != 0 && !reachable[index as usize] {
                    lost.push(index);
                }
            }
            done_sectors += sectors as u32;
        }
        let lost_count = lost.len() as u32;
        for cluster in lost {
            self.write_fat(cluster, 0)?;
        }
        if lost_count > 0 {
            if let Some(free) = self.free_count.as_mut() {
                *free = (*free + lost_count).min(self.cluster_count);
            }
            self.fsinfo_dirty = true;
            self.sync_fsinfo()?;
        }
        report.lost_freed = lost_count;
        self.sync()?;
        Ok(report)
    }

    /// Совместимая обёртка WP6.7: (освобождено кластеров, перекрёстных ссылок).
    pub fn fsck(&mut self) -> Result<(u32, u32)> {
        let report = self.fsck_report()?;
        Ok((report.lost_freed, report.cross_links))
    }


    /// Доступ к устройству.
    pub fn device(&mut self) -> &mut D {
        &mut self.dev
    }

    // ------------------------------------------------------------------
    // Секторы и кэш.
    // ------------------------------------------------------------------

    /// Читает сектор метаданных через кэш.

    /// Индекс записи кэша для сектора: сначала подсказка последнего
    /// попадания, затем линейный скан; подсказка обновляется.
    fn find_cache(&mut self, lba: u64) -> Option<usize> {
        if let Some(entry) = self.cache.get(self.cache_hint) {
            if entry.valid && entry.lba == lba {
                return Some(self.cache_hint);
            }
        }
        let found = self
            .cache
            .iter()
            .position(|e| e.valid && e.lba == lba)?;
        self.cache_hint = found;
        Some(found)
    }

    fn read_meta(&mut self, lba: u64) -> Result<[u8; SECTOR_SIZE]> {
        self.clock += 1;
        let clock = self.clock;
        if let Some(at) = self.find_cache(lba) {
            let entry = &mut self.cache[at];
            entry.stamp = clock;
            self.cache_hits += 1;
            return Ok(entry.data);
        }
        self.cache_misses += 1;
        let mut data = [0u8; SECTOR_SIZE];
        self.dev.read_sector(lba, &mut data)?;
        self.cache_insert(lba, &data, false)?;
        Ok(data)
    }

    /// Пишет сектор метаданных (сквозная запись + обновление кэша).
    fn write_meta(&mut self, lba: u64, data: &[u8; SECTOR_SIZE]) -> Result<()> {
        self.dev.write_sector(lba, data)?;
        self.cache_insert(lba, data, false)
    }

    /// Кладёт сектор в кэш. Вытесняемая запись с отложенной записью
    /// сбрасывается на диск. `dirty` — запись ждёт `sync`.
    fn cache_insert(&mut self, lba: u64, data: &[u8; SECTOR_SIZE], dirty: bool) -> Result<()> {
        self.clock += 1;
        let clock = self.clock;
        if let Some(at) = self.find_cache(lba) {
            let entry = &mut self.cache[at];
            entry.data = *data;
            entry.stamp = clock;
            entry.dirty = dirty;
            return Ok(());
        }
        let at = self
            .cache
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| if e.valid { e.stamp } else { 0 })
            .map(|(at, _)| at)
            .expect("cache is never empty");
        if self.cache[at].dirty {
            let (lba, data) = (self.cache[at].lba, self.cache[at].data);
            self.dev.write_sector(lba, &data)?;
        }
        let victim = &mut self.cache[at];
        victim.lba = lba;
        victim.valid = true;
        victim.stamp = clock;
        victim.dirty = dirty;
        victim.data = *data;
        self.cache_hint = at;
        Ok(())
    }

    /// WP6.1: пишет сектор данных в кэш (write-back, на диск попадёт при
    /// вытеснении или `sync`).
    fn write_data(&mut self, lba: u64, data: &[u8; SECTOR_SIZE]) -> Result<()> {
        self.cache_insert(lba, data, true)
    }

    fn read_data(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.clock += 1;
        let clock = self.clock;
        if let Some(entry) = self.cache.iter_mut().find(|e| e.valid && e.lba == lba) {
            entry.stamp = clock;
            self.data_hits += 1;
            *buf = entry.data;
            return Ok(());
        }
        self.data_misses += 1;
        self.dev.read_sector(lba, buf)?;
        self.cache_insert(lba, buf, false)
    }

    /// Сбрасывает отложенные записи секторов из диапазона [lba, lba+sectors):
    /// прямая многосекторная запись/чтение мимо кэша должна видеть свежие данные.
    /// WP9.8a: выбрасывает кэш данных диапазона без сброса: секторы были
    /// переписаны напрямую мимо ФС (резерв дампа), кэшированные копии —
    /// от прежних владельцев кластеров и не должны всплыть поверх.
    pub fn invalidate_data_range(&mut self, lba: u64, sectors: usize) {
        let end = lba + sectors as u64;
        for entry in self.cache.iter_mut() {
            if entry.valid && entry.lba >= lba && entry.lba < end {
                entry.valid = false;
                entry.dirty = false;
            }
        }
    }

    fn flush_range(&mut self, lba: u64, sectors: usize) -> Result<()> {
        let end = lba + sectors as u64;
        for entry in self.cache.iter_mut() {
            if entry.valid && entry.dirty && entry.lba >= lba && entry.lba < end {
                self.dev.write_sector(entry.lba, &entry.data)?;
                entry.dirty = false;
            }
        }
        Ok(())
    }

    /// Копирует диапазон из кэша, если там все его секторы (счётчик попаданий).
    fn copy_cached(&mut self, lba: u64, buf: &mut [u8]) -> bool {
        let mut hits = 0u64;
        for (i, chunk) in buf.chunks_mut(SECTOR_SIZE).enumerate() {
            self.clock += 1;
            let clock = self.clock;
            let Some(at) = self.find_cache(lba + i as u64) else {
                return false;
            };
            let entry = &mut self.cache[at];
            entry.stamp = clock;
            chunk.copy_from_slice(&entry.data);
            hits += 1;
        }
        self.data_hits += hits;
        true
    }

    /// Кладёт прочитанный с диска диапазон в кэш чистыми записями.
    fn cache_range(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        let mut sector = [0u8; SECTOR_SIZE];
        for (i, chunk) in buf.chunks(SECTOR_SIZE).enumerate() {
            sector.copy_from_slice(chunk);
            self.cache_insert(lba + i as u64, &sector, false)?;
            self.data_misses += 1;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Таблица FAT.
    // ------------------------------------------------------------------

    fn is_valid_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster < self.cluster_count + 2
    }

    fn eoc(&self) -> u32 {
        match self.fat_type {
            FatType::Fat16 => 0xFFFF,
            FatType::Fat32 => 0x0FFF_FFFF,
        }
    }

    fn is_eoc(&self, value: u32) -> bool {
        match self.fat_type {
            FatType::Fat16 => value >= 0xFFF8,
            FatType::Fat32 => value >= 0x0FFF_FFF8,
        }
    }

    fn fat_location(&self, cluster: u32) -> (u64, usize) {
        let offset = match self.fat_type {
            FatType::Fat16 => u64::from(cluster) * 2,
            FatType::Fat32 => u64::from(cluster) * 4,
        };
        (offset / SECTOR_SIZE as u64, (offset % SECTOR_SIZE as u64) as usize)
    }

    fn read_fat(&mut self, cluster: u32) -> Result<u32> {
        let (sector, offset) = self.fat_location(cluster);
        let lba = self.part_start + u64::from(self.reserved_sectors) + sector;
        let data = self.read_meta(lba)?;
        Ok(match self.fat_type {
            FatType::Fat16 => u32::from(le16(&data, offset)),
            FatType::Fat32 => le32(&data, offset) & 0x0FFF_FFFF,
        })
    }

    /// Пишет элемент FAT во все копии таблицы.
    fn write_fat(&mut self, cluster: u32, value: u32) -> Result<()> {
        let (sector, offset) = self.fat_location(cluster);
        for copy in 0..self.num_fats {
            let lba = self.part_start
                + u64::from(self.reserved_sectors)
                + u64::from(copy) * u64::from(self.fat_size)
                + sector;
            let mut data = self.read_meta(lba)?;
            match self.fat_type {
                FatType::Fat16 => put16(&mut data, offset, value as u16),
                FatType::Fat32 => {
                    let old = le32(&data, offset);
                    put32(&mut data, offset, (old & 0xF000_0000) | (value & 0x0FFF_FFFF));
                }
            }
            self.write_meta(lba, &data)?;
        }
        Ok(())
    }

    /// WP9.8a: пишет много элементов FAT, группируя по секторам таблицы:
    /// сектор читается и пишется один раз на копию, а не на элемент
    /// (цепочка резерва дампа — 65536 кластеров).
    fn write_fat_batch(&mut self, entries: &[(u32, u32)]) -> Result<()> {
        let mut sorted: Vec<(u32, u32)> = entries.to_vec();
        sorted.sort_by_key(|(cluster, _)| *cluster);
        let mut at = 0;
        while at < sorted.len() {
            let (sector, _) = self.fat_location(sorted[at].0);
            let mut end = at;
            while end < sorted.len() && self.fat_location(sorted[end].0).0 == sector {
                end += 1;
            }
            for copy in 0..self.num_fats {
                let lba = self.part_start
                    + u64::from(self.reserved_sectors)
                    + u64::from(copy) * u64::from(self.fat_size)
                    + sector;
                let mut data = self.read_meta(lba)?;
                for (cluster, value) in &sorted[at..end] {
                    let (_, offset) = self.fat_location(*cluster);
                    match self.fat_type {
                        FatType::Fat16 => put16(&mut data, offset, *value as u16),
                        FatType::Fat32 => {
                            let old = le32(&data, offset);
                            put32(&mut data, offset, (old & 0xF000_0000) | (value & 0x0FFF_FFFF));
                        }
                    }
                }
                self.write_meta(lba, &data)?;
            }
            at = end;
        }
        Ok(())
    }

    /// Следующий кластер цепочки или None в конце.
    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>> {
        let value = self.read_fat(cluster)?;
        if self.is_eoc(value) {
            Ok(None)
        } else if self.is_valid_cluster(value) {
            Ok(Some(value))
        } else {
            Err(FatError::Corrupted)
        }
    }

    /// Все кластеры цепочки (с защитой от циклов).
    fn chain(&mut self, start: u32) -> Result<Vec<u32>> {
        let mut clusters = Vec::new();
        if start == 0 {
            return Ok(clusters);
        }
        if !self.is_valid_cluster(start) {
            return Err(FatError::Corrupted);
        }
        let mut current = start;
        loop {
            clusters.push(current);
            if clusters.len() as u64 > u64::from(self.cluster_count) {
                return Err(FatError::Corrupted);
            }
            match self.next_cluster(current)? {
                Some(next) => current = next,
                None => break,
            }
        }
        Ok(clusters)
    }

    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.first_data_sector + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster)
    }

    fn zero_cluster(&mut self, cluster: u32) -> Result<()> {
        let zero = [0u8; SECTOR_SIZE];
        let lba = self.cluster_lba(cluster);
        for i in 0..u64::from(self.sectors_per_cluster) {
            self.write_meta(lba + i, &zero)?;
        }
        Ok(())
    }

    /// Выделяет свободный кластер, помечает его концом цепочки и (опционально)
    /// привязывает к `prev`. Кластер помечается занятым до записи данных.
    fn alloc_cluster(&mut self, prev: Option<u32>, zero: bool) -> Result<u32> {
        let total = self.cluster_count;
        let start = if self.is_valid_cluster(self.next_free) { self.next_free } else { 2 };
        for i in 0..total {
            let cluster = 2 + (start - 2 + i) % total;
            if self.read_fat(cluster)? == 0 {
                let eoc = self.eoc();
                self.write_fat(cluster, eoc)?;
                if let Some(p) = prev {
                    self.write_fat(p, cluster)?;
                }
                if zero {
                    self.zero_cluster(cluster)?;
                }
                self.next_free = if cluster + 1 < total + 2 { cluster + 1 } else { 2 };
                if let Some(free) = self.free_count.as_mut() {
                    *free = free.saturating_sub(1);
                }
                self.fsinfo_dirty = true;
                return Ok(cluster);
            }
        }
        Err(FatError::NoSpace)
    }

    /// Освобождает цепочку, начиная с `start`.
    fn free_chain(&mut self, start: u32) -> Result<()> {
        // WP6.1: отложенные записи в эти кластеры сбрасываем до переиспользования.
        self.sync()?;
        let clusters = self.chain(start)?;
        for &c in clusters.iter() {
            self.write_fat(c, 0)?;
        }
        if let Some(free) = self.free_count.as_mut() {
            *free = (*free + clusters.len() as u32).min(self.cluster_count);
        }
        if let Some(&first) = clusters.first()
            && first < self.next_free
        {
            self.next_free = first;
        }
        self.fsinfo_dirty = true;
        Ok(())
    }

    /// Сохраняет FSInfo (FAT32), если он изменился.
    fn sync_fsinfo(&mut self) -> Result<()> {
        if !self.fsinfo_dirty {
            return Ok(());
        }
        if let Some(lba) = self.fsinfo_lba {
            let mut info = self.read_meta(lba)?;
            put32(&mut info, 488, self.free_count.unwrap_or(0xFFFF_FFFF));
            put32(&mut info, 492, self.next_free);
            self.write_meta(lba, &info)?;
        }
        // Keep a pending FSInfo update available for a later explicit sync.
        self.fsinfo_dirty = false;
        Ok(())
    }

    /// Количество свободных кластеров (при необходимости — полным сканированием FAT).
    pub fn free_clusters(&mut self) -> Result<u32> {
        if let Some(free) = self.free_count {
            return Ok(free);
        }
        let mut free = 0;
        for cluster in 2..self.cluster_count + 2 {
            if self.read_fat(cluster)? == 0 {
                free += 1;
            }
        }
        self.free_count = Some(free);
        self.fsinfo_dirty = true;
        self.sync_fsinfo()?;
        Ok(free)
    }

    /// Сведения о томе.
    pub fn stats(&mut self) -> Result<VolumeStats> {
        Ok(VolumeStats {
            fat_type: self.fat_type,
            cluster_size: self.cluster_size(),
            total_clusters: self.cluster_count,
            free_clusters: self.free_clusters()?,
            partition_start: self.part_start,
        })
    }

    // ------------------------------------------------------------------
    // Каталоги.
    // ------------------------------------------------------------------

    /// Запись для корневого каталога.
    pub fn root(&self) -> DirEntry {
        DirEntry {
            name: String::from("/"),
            short_name: *b"           ",
            attr: ATTR_DIRECTORY,
            first_cluster: match self.fat_type {
                FatType::Fat16 => 0,
                FatType::Fat32 => self.root_cluster,
            },
            size: 0,
            modified: FatTimestamp::default(),
            pos: None,
            lfn_positions: Vec::new(),
        }
    }

    fn root_loc(&self) -> DirLoc {
        match self.fat_type {
            FatType::Fat16 => DirLoc::FixedRoot,
            FatType::Fat32 => DirLoc::Chain(self.root_cluster),
        }
    }

    fn dir_loc_of_cluster(&self, cluster: u32) -> DirLoc {
        if cluster == 0 { self.root_loc() } else { DirLoc::Chain(cluster) }
    }

    /// Все секторы каталога по порядку.
    fn dir_sectors(&mut self, loc: DirLoc) -> Result<Vec<u64>> {
        let mut sectors = Vec::new();
        match loc {
            DirLoc::FixedRoot => {
                for i in 0..u64::from(self.root_dir_sectors) {
                    sectors.push(self.first_root_sector + i);
                }
            }
            DirLoc::Chain(start) => {
                for cluster in self.chain(start)? {
                    let lba = self.cluster_lba(cluster);
                    for i in 0..u64::from(self.sectors_per_cluster) {
                        sectors.push(lba + i);
                    }
                }
            }
        }
        Ok(sectors)
    }

    /// Читает содержимое каталога (без "." и "..").
    fn read_dir_loc(&mut self, loc: DirLoc) -> Result<Vec<DirEntry>> {
        let mut entries = Vec::new();
        let mut lfn = [0u16; 20 * 13];
        let mut lfn_count = 0usize;
        let mut lfn_checksum_value = 0u8;
        let mut lfn_positions: Vec<EntryPos> = Vec::new();
        let mut lfn_valid = false;
        'outer: for lba in self.dir_sectors(loc)? {
            let data = self.read_meta(lba)?;
            for slot in 0..ENTRIES_PER_SECTOR {
                let off = slot * DIR_ENTRY_SIZE;
                let e = &data[off..off + DIR_ENTRY_SIZE];
                let pos = EntryPos { lba, offset: off as u16 };
                if e[0] == 0x00 {
                    break 'outer;
                }
                if e[0] == DELETED {
                    lfn_valid = false;
                    lfn_positions.clear();
                    continue;
                }
                let attr = e[11];
                if attr & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME {
                    let ord = e[0] & 0x1F;
                    if e[0] & 0x40 != 0 {
                        lfn = [0xFFFF; 20 * 13];
                        lfn_count = ord as usize;
                        lfn_checksum_value = e[13];
                        lfn_positions.clear();
                        lfn_valid = ord >= 1 && ord <= 20;
                    } else if !lfn_valid || e[13] != lfn_checksum_value {
                        lfn_valid = false;
                    }
                    if lfn_valid && ord >= 1 && (ord as usize) <= lfn_count {
                        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
                        let base = (ord as usize - 1) * 13;
                        for (i, &o) in OFFSETS.iter().enumerate() {
                            lfn[base + i] = le16(e, o);
                        }
                        lfn_positions.push(pos);
                    } else {
                        lfn_valid = false;
                    }
                    continue;
                }
                if attr & ATTR_VOLUME_ID != 0 {
                    lfn_valid = false;
                    lfn_positions.clear();
                    continue;
                }
                let mut short = [0u8; 11];
                short.copy_from_slice(&e[0..11]);
                if &short == b".          " || &short == b"..         " {
                    lfn_valid = false;
                    lfn_positions.clear();
                    continue;
                }
                let name = if lfn_valid && lfn_checksum(&short) == lfn_checksum_value {
                    let units: Vec<u16> =
                        lfn[..lfn_count * 13].iter().copied().take_while(|&u| u != 0 && u != 0xFFFF).collect();
                    char::decode_utf16(units).map(|r| r.unwrap_or('?')).collect::<String>()
                } else {
                    short_name_to_string(&short, e[12])
                };
                let hi = if self.fat_type == FatType::Fat32 { u32::from(le16(e, 20)) } else { 0 };
                let positions = if lfn_valid { core::mem::take(&mut lfn_positions) } else { Vec::new() };
                entries.push(DirEntry {
                    name,
                    short_name: short,
                    attr,
                    first_cluster: (hi << 16) | u32::from(le16(e, 26)),
                    size: le32(e, 28),
                    modified: FatTimestamp { date: le16(e, 24), time: le16(e, 22) },
                    pos: Some(pos),
                    lfn_positions: positions,
                });
                lfn_valid = false;
                lfn_positions.clear();
            }
        }
        Ok(entries)
    }

    /// Содержимое каталога `dir`.
    pub fn read_dir(&mut self, dir: &DirEntry) -> Result<Vec<DirEntry>> {
        if !dir.is_dir() {
            return Err(FatError::NotADirectory);
        }
        let loc = self.dir_loc_of_cluster(if dir.is_root() { 0 } else { dir.first_cluster });
        self.read_dir_loc(loc)
    }

    /// Находит запись по абсолютному пути (разделитель '/', регистр не важен).
    pub fn lookup(&mut self, path: &str) -> Result<DirEntry> {
        let mut stack: Vec<DirEntry> = vec![self.root()];
        for comp in components(path) {
            if comp == ".." {
                if stack.len() > 1 {
                    stack.pop();
                }
                continue;
            }
            let current = stack.last().cloned().ok_or(FatError::InvalidPath)?;
            if !current.is_dir() {
                return Err(FatError::NotADirectory);
            }
            let entries = self.read_dir(&current)?;
            let found = entries
                .into_iter()
                .find(|e| e.matches_name(comp))
                .ok_or(FatError::NotFound)?;
            stack.push(found);
        }
        stack.pop().ok_or(FatError::InvalidPath)
    }

    /// Перечитывает короткую запись каталога с диска (актуальные размер,
    /// первый кластер, атрибуты). NotFound — запись удалена или слот занят другим файлом.
    pub fn refresh(&mut self, entry: &DirEntry) -> Result<DirEntry> {
        let Some(pos) = entry.pos else { return Ok(entry.clone()) };
        let data = self.read_meta(pos.lba)?;
        let off = pos.offset as usize;
        let e = &data[off..off + DIR_ENTRY_SIZE];
        if e[0] == 0x00 || e[0] == DELETED || e[0..11] != entry.short_name {
            return Err(FatError::NotFound);
        }
        let hi = if self.fat_type == FatType::Fat32 { u32::from(le16(e, 20)) } else { 0 };
        let mut fresh = entry.clone();
        fresh.attr = e[11];
        fresh.first_cluster = (hi << 16) | u32::from(le16(e, 26));
        fresh.size = le32(e, 28);
        fresh.modified = FatTimestamp { date: le16(e, 24), time: le16(e, 22) };
        Ok(fresh)
    }

    /// Записывает изменённые поля короткой записи на диск.
    fn update_entry(&mut self, entry: &DirEntry) -> Result<()> {
        let Some(pos) = entry.pos else { return Ok(()) };
        let mut data = self.read_meta(pos.lba)?;
        let off = pos.offset as usize;
        let e = &mut data[off..off + DIR_ENTRY_SIZE];
        e[11] = entry.attr;
        if self.fat_type == FatType::Fat32 {
            put16(e, 20, (entry.first_cluster >> 16) as u16);
        }
        put16(e, 26, entry.first_cluster as u16);
        put32(e, 28, entry.size);
        put16(e, 22, entry.modified.time);
        put16(e, 24, entry.modified.date);
        put16(e, 18, entry.modified.date);
        self.write_meta(pos.lba, &data)
    }

    /// Ищет `count` подряд идущих свободных слотов, при необходимости расширяя каталог.
    fn find_free_slots(&mut self, loc: DirLoc, count: usize, reject_orphan_lfn: bool) -> Result<Vec<EntryPos>> {
        let mut run: Vec<EntryPos> = Vec::new();
        let mut previous_is_lfn = false;
        for lba in self.dir_sectors(loc)? {
            let data = self.read_meta(lba)?;
            for slot in 0..ENTRIES_PER_SECTOR {
                let off = slot * DIR_ENTRY_SIZE;
                if data[off] == 0x00 || data[off] == DELETED {
                    // Незавершённый LFN после ошибки прежней записи может
                    // привязаться к новой короткой записи по совпадению checksum.
                    if reject_orphan_lfn && run.is_empty() && previous_is_lfn {
                        return Err(FatError::Corrupted);
                    }
                    previous_is_lfn = false;
                    run.push(EntryPos { lba, offset: off as u16 });
                    if run.len() == count {
                        return Ok(run);
                    }
                } else {
                    previous_is_lfn = reject_orphan_lfn && data[off + 11] & ATTR_LONG_NAME_MASK == ATTR_LONG_NAME;
                    run.clear();
                }
            }
        }
        if reject_orphan_lfn && run.is_empty() && previous_is_lfn {
            return Err(FatError::Corrupted);
        }
        let DirLoc::Chain(start) = loc else { return Err(FatError::DirectoryFull) };
        let mut last = *self.chain(start)?.last().ok_or(FatError::Corrupted)?;
        while run.len() < count {
            let cluster = self.alloc_cluster(Some(last), true)?;
            last = cluster;
            let lba = self.cluster_lba(cluster);
            'fill: for s in 0..u64::from(self.sectors_per_cluster) {
                for slot in 0..ENTRIES_PER_SECTOR {
                    run.push(EntryPos { lba: lba + s, offset: (slot * DIR_ENTRY_SIZE) as u16 });
                    if run.len() == count {
                        break 'fill;
                    }
                }
            }
        }
        Ok(run)
    }

    fn write_raw_entry(&mut self, pos: EntryPos, raw: &[u8; DIR_ENTRY_SIZE]) -> Result<()> {
        self.write_raw_entry_with_submit(pos, raw, || {})
    }

    fn write_raw_entry_with_submit(
        &mut self, pos: EntryPos, raw: &[u8; DIR_ENTRY_SIZE], before_submit: impl FnOnce(),
    ) -> Result<()> {
        let mut data = self.read_meta(pos.lba)?;
        let off = pos.offset as usize;
        data[off..off + DIR_ENTRY_SIZE].copy_from_slice(raw);
        before_submit();
        self.write_meta(pos.lba, &data)
    }

    /// Генерирует уникальное короткое имя `BASIS~N.EXT` для длинного имени.
    fn generate_short_name(&mut self, loc: DirLoc, name: &str) -> Result<[u8; 11]> {
        let existing: Vec<[u8; 11]> = self.read_dir_loc(loc)?.iter().map(|e| e.short_name).collect();
        choose_short_name(name, |raw| !existing.contains(raw)).ok_or(FatError::AlreadyExists)
    }

    /// Создаёт пустой файл или каталог по абсолютному пути.
    pub fn create(&mut self, path: &str, directory: bool) -> Result<DirEntry> {
        let (parent_path, name) = split_parent(path)?;
        validate_long_name(&name)?;
        let parent = self.lookup(&parent_path)?;
        if !parent.is_dir() {
            return Err(FatError::NotADirectory);
        }
        let loc = self.dir_loc_of_cluster(if parent.is_root() { 0 } else { parent.first_cluster });
        let siblings = self.read_dir_loc(loc)?;
        if siblings.iter().any(|e| e.matches_name(&name)) {
            return Err(FatError::AlreadyExists);
        }

        let (short, nt_flags, lfn_entries) = match exact_short_name(&name) {
            Some((raw, flags)) => (raw, flags, Vec::new()),
            None => {
                let raw = self.generate_short_name(loc, &name)?;
                let entries = build_lfn_entries(&name, lfn_checksum(&raw));
                (raw, 0, entries)
            }
        };

        let planned = PlannedEntryName { name, short, nt_flags, lfn_entries };
        self.insert_new_entry(
            &parent, loc, planned, directory, false, &mut EntryPublication::NotSubmitted,
        )
    }

    fn insert_new_entry(
        &mut self,
        parent: &DirEntry,
        loc: DirLoc,
        planned: PlannedEntryName,
        directory: bool,
        reject_orphan_lfn: bool,
        publication: &mut EntryPublication,
    ) -> Result<DirEntry> {
        let PlannedEntryName { name, short, nt_flags, lfn_entries } = planned;
        let now = self.dev.timestamp();
        let first_cluster = if directory { self.alloc_cluster(None, true)? } else { 0 };
        let slots = self.find_free_slots(loc, lfn_entries.len() + 1, reject_orphan_lfn && lfn_entries.is_empty())?;
        for (pos, raw) in slots.iter().zip(lfn_entries.iter()) {
            self.write_raw_entry(*pos, raw)?;
        }
        let attr = if directory { ATTR_DIRECTORY } else { ATTR_ARCHIVE };
        let mut raw = [0u8; DIR_ENTRY_SIZE];
        raw[0..11].copy_from_slice(&short);
        raw[11] = attr;
        raw[12] = nt_flags;
        put16(&mut raw, 14, now.time);
        put16(&mut raw, 16, now.date);
        put16(&mut raw, 18, now.date);
        if self.fat_type == FatType::Fat32 {
            put16(&mut raw, 20, (first_cluster >> 16) as u16);
        }
        put16(&mut raw, 22, now.time);
        put16(&mut raw, 24, now.date);
        put16(&mut raw, 26, first_cluster as u16);
        put32(&mut raw, 28, 0);
        let short_pos = *slots.last().ok_or(FatError::Corrupted)?;
        self.write_raw_entry_with_submit(short_pos, &raw, || *publication = EntryPublication::Submitted)?;
        *publication = EntryPublication::Acknowledged;

        if directory {
            let parent_cluster = if parent.is_root() { 0 } else { parent.first_cluster };
            let mut dot = [0u8; DIR_ENTRY_SIZE];
            dot[0..11].copy_from_slice(b".          ");
            dot[11] = ATTR_DIRECTORY;
            put16(&mut dot, 22, now.time);
            put16(&mut dot, 24, now.date);
            let mut dotdot = dot;
            dotdot[0..11].copy_from_slice(b"..         ");
            if self.fat_type == FatType::Fat32 {
                put16(&mut dot, 20, (first_cluster >> 16) as u16);
                put16(&mut dotdot, 20, (parent_cluster >> 16) as u16);
            }
            put16(&mut dot, 26, first_cluster as u16);
            put16(&mut dotdot, 26, parent_cluster as u16);
            let lba = self.cluster_lba(first_cluster);
            self.write_raw_entry(EntryPos { lba, offset: 0 }, &dot)?;
            self.write_raw_entry(EntryPos { lba, offset: DIR_ENTRY_SIZE as u16 }, &dotdot)?;
        }
        self.sync_fsinfo()?;
        Ok(DirEntry {
            name: if lfn_entries.is_empty() { short_name_to_string(&short, nt_flags) } else { name },
            short_name: short,
            attr,
            first_cluster,
            size: 0,
            modified: now,
            pos: Some(short_pos),
            lfn_positions: slots[..slots.len() - 1].to_vec(),
        })
    }

    /// Удаляет файл или пустой каталог.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.remove_inner(path, false).map(|_| ())
    }

    /// 15.5 строка 3: удаляет имя, но НЕ освобождает цепочку кластеров —
    /// открытый объект ядра удерживает её до последнего дескриптора/
    /// отображения и потом зовёт [`FatFs::free_orphan_chain`]. Возвращает
    /// первый кластер удержанной цепочки (0 — файл был пуст).
    pub fn remove_keep_chain(&mut self, path: &str) -> Result<u32> {
        self.remove_inner(path, true)
    }

    /// Освобождает цепочку, удержанную [`FatFs::remove_keep_chain`].
    pub fn free_orphan_chain(&mut self, first_cluster: u32) -> Result<()> {
        if first_cluster != 0 {
            self.free_chain(first_cluster)?;
            self.sync_fsinfo()?;
        }
        Ok(())
    }

    fn remove_inner(&mut self, path: &str, keep_chain: bool) -> Result<u32> {
        let entry = self.lookup(path)?;
        if entry.is_root() {
            return Err(FatError::InvalidPath);
        }
        if entry.is_dir() && !self.read_dir(&entry)?.is_empty() {
            return Err(FatError::NotEmpty);
        }
        if entry.first_cluster != 0 && !keep_chain {
            self.free_chain(entry.first_cluster)?;
        }
        let mut positions = entry.lfn_positions.clone();
        if let Some(pos) = entry.pos {
            positions.push(pos);
        }
        for pos in positions {
            let mut data = self.read_meta(pos.lba)?;
            data[pos.offset as usize] = DELETED;
            self.write_meta(pos.lba, &data)?;
        }
        self.sync_fsinfo()?;
        Ok(if keep_chain { entry.first_cluster } else { 0 })
    }

    // ------------------------------------------------------------------
    // Файлы.
    // ------------------------------------------------------------------

    /// Читает до `buf.len()` байт с позиции `offset`. Возвращает число прочитанных байт.
    pub fn read_file(&mut self, entry: &DirEntry, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if entry.is_dir() {
            return Err(FatError::IsADirectory);
        }
        let size = u64::from(entry.size);
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let len = (buf.len() as u64).min(size - offset) as usize;
        let csize = u64::from(self.cluster_size());
        let mut cluster = entry.first_cluster;
        if !self.is_valid_cluster(cluster) {
            return Err(FatError::Corrupted);
        }
        for _ in 0..offset / csize {
            cluster = self.next_cluster(cluster)?.ok_or(FatError::Corrupted)?;
        }
        let mut done = 0usize;
        let mut pos = offset;
        let mut sector = [0u8; SECTOR_SIZE];
        while done < len {
            let in_cluster = pos % csize;
            let lba = self.cluster_lba(cluster) + in_cluster / SECTOR_SIZE as u64;
            let in_sector = (in_cluster % SECTOR_SIZE as u64) as usize;
            let whole = (len - done) / SECTOR_SIZE;
            let n = if in_sector == 0 && whole > 0 {
                // WP6.2: целые секторы — одним запросом, склеивая подряд идущие
                // кластеры. WP6.1: если диапазон уже в кэше, берём оттуда;
                // иначе читаем с диска и кладём в кэш для повторного чтения.
                let mut sectors = (((csize - in_cluster) as usize) / SECTOR_SIZE).min(whole);
                let per_cluster = csize as usize / SECTOR_SIZE;
                while sectors < whole && sectors < MAX_RUN_SECTORS {
                    match self.next_cluster(cluster)? {
                        Some(next) if next == cluster + 1 => {
                            cluster = next;
                            sectors += per_cluster.min(whole - sectors);
                        }
                        _ => break,
                    }
                }
                let bytes = sectors * SECTOR_SIZE;
                let out = &mut buf[done..done + bytes];
                if !self.copy_cached(lba, out) {
                    // В диапазоне могут ждать отложенные записи — сначала сброс.
                    self.flush_range(lba, sectors)?;
                    self.dev.read_sectors(lba, out)?;
                    self.cache_range(lba, out)?;
                }
                bytes
            } else {
                let n = (SECTOR_SIZE - in_sector).min(len - done);
                self.read_data(lba, &mut sector)?;
                buf[done..done + n].copy_from_slice(&sector[in_sector..in_sector + n]);
                n
            };
            done += n;
            pos += n as u64;
            if pos % csize == 0 && done < len {
                cluster = self.next_cluster(cluster)?.ok_or(FatError::Corrupted)?;
            }
        }
        Ok(done)
    }

    /// WP3.3: абсолютные LBA секторов данных файла (по цепочке кластеров, в
    /// пределах размера файла, округлённого до сектора). Нужны дампу при
    /// панике: он пишет сырые секторы в заранее выделенный файл, минуя ФС.
    pub fn file_sectors(&mut self, entry: &DirEntry) -> Result<Vec<u64>> {
        if entry.is_dir() {
            return Err(FatError::IsADirectory);
        }
        let needed = u64::from(entry.size).div_ceil(SECTOR_SIZE as u64) as usize;
        let mut out = Vec::with_capacity(needed);
        for cluster in self.chain(entry.first_cluster)? {
            let lba = self.cluster_lba(cluster);
            for i in 0..u64::from(self.sectors_per_cluster) {
                if out.len() == needed {
                    return Ok(out);
                }
                out.push(lba + i);
            }
        }
        if out.len() < needed {
            return Err(FatError::Corrupted);
        }
        Ok(out)
    }

    /// Читает файл целиком.
    pub fn read_all(&mut self, entry: &DirEntry) -> Result<Vec<u8>> {
        let mut data = vec![0u8; entry.size as usize];
        let n = self.read_file(entry, 0, &mut data)?;
        data.truncate(n);
        Ok(data)
    }

    /// Гарантирует, что у файла есть цепочка из `needed` кластеров.
    fn ensure_clusters(&mut self, entry: &mut DirEntry, needed: usize) -> Result<Vec<u32>> {
        let mut clusters = self.chain(entry.first_cluster)?;
        while clusters.len() < needed {
            let prev = clusters.last().copied();
            let cluster = self.alloc_cluster(prev, false)?;
            if prev.is_none() {
                entry.first_cluster = cluster;
            }
            clusters.push(cluster);
        }
        Ok(clusters)
    }

    /// Пишет `data` с позиции `offset`, расширяя файл при необходимости.
    pub fn write_file(&mut self, entry: &mut DirEntry, offset: u64, data: &[u8]) -> Result<usize> {
        self.write_file_inner(entry, offset, data, true)
    }

    /// 15.5 строка 3: запись в удалённый, но открытый файл. Цепочка кластеров
    /// удерживается ядром; запись каталога не трогается (слот уже может быть
    /// чужим), размер/первый кластер возвращаются в `entry`.
    pub fn write_file_detached(&mut self, entry: &mut DirEntry, offset: u64, data: &[u8]) -> Result<usize> {
        self.write_file_inner(entry, offset, data, false)
    }

    fn write_file_inner(&mut self, entry: &mut DirEntry, offset: u64, data: &[u8], update_dir: bool) -> Result<usize> {
        if entry.is_dir() {
            return Err(FatError::IsADirectory);
        }
        let start = offset.min(u64::from(entry.size));
        let end = offset.checked_add(data.len() as u64).ok_or(FatError::NoSpace)?;
        if end > u64::from(u32::MAX) {
            return Err(FatError::NoSpace);
        }
        if end == start && offset <= u64::from(entry.size) {
            return Ok(0);
        }
        let csize = u64::from(self.cluster_size());
        let needed = end.div_ceil(csize) as usize;
        let clusters = match self.ensure_clusters(entry, needed) {
            Ok(c) => c,
            Err(e) => {
                if update_dir {
                    self.update_entry(entry)?;
                }
                self.sync_fsinfo()?;
                return Err(e);
            }
        };
        // Пишем [start, end): разрыв [size, offset) заполняется нулями.
        let mut pos = start;
        let mut sector = [0u8; SECTOR_SIZE];
        while pos < end {
            let cluster_idx = (pos / csize) as usize;
            let cluster = clusters[cluster_idx];
            let in_cluster = pos % csize;
            let lba = self.cluster_lba(cluster) + in_cluster / SECTOR_SIZE as u64;
            let in_sector = (in_cluster % SECTOR_SIZE as u64) as usize;
            // 15.5 row12: целые секторы подряд идущих кластеров пишем одним
            // многосекторным запросом мимо write-back кэша (как чтение WP6.2),
            // а не посекторно через вытеснение кэша. Разрыв [size, offset) и
            // частичные секторы остаются на прежнем посекторном пути.
            let whole = ((end - pos) / SECTOR_SIZE as u64) as usize;
            if in_sector == 0 && pos >= offset && whole > 0 {
                let per_cluster = csize as usize / SECTOR_SIZE;
                let mut sectors = (((csize - in_cluster) as usize) / SECTOR_SIZE).min(whole);
                let mut idx = cluster_idx;
                while sectors < whole && sectors < MAX_RUN_SECTORS {
                    match clusters.get(idx + 1) {
                        Some(&next) if next == clusters[idx] + 1 => {
                            idx += 1;
                            sectors += per_cluster.min(whole - sectors);
                        }
                        _ => break,
                    }
                }
                let bytes = sectors * SECTOR_SIZE;
                let src = &data[(pos - offset) as usize..(pos - offset) as usize + bytes];
                // Отложенные записи диапазона сбрасываем до прямой записи,
                // затем выбрасываем кэш диапазона: прямая запись свежее.
                self.flush_range(lba, sectors)?;
                self.dev.write_sectors(lba, src)?;
                self.invalidate_data_range(lba, sectors);
                pos += bytes as u64;
                continue;
            }
            let n = ((SECTOR_SIZE - in_sector) as u64).min(end - pos) as usize;
            if n != SECTOR_SIZE {
                if pos < u64::from(entry.size) || in_sector != 0 {
                    self.read_data(lba, &mut sector)?;
                } else {
                    sector = [0u8; SECTOR_SIZE];
                }
            }
            for i in 0..n {
                let abs = pos + i as u64;
                sector[in_sector + i] = if abs >= offset { data[(abs - offset) as usize] } else { 0 };
            }
            self.write_data(lba, &sector)?;
            pos += n as u64;
        }
        if end > u64::from(entry.size) {
            entry.size = end as u32;
        }
        entry.modified = self.dev.timestamp();
        entry.attr |= ATTR_ARCHIVE;
        if update_dir {
            self.update_entry(entry)?;
        }
        self.sync_fsinfo()?;
        Ok(data.len())
    }

    /// Устанавливает размер файла (только уменьшение; 0 освобождает все кластеры).
    pub fn truncate(&mut self, entry: &mut DirEntry, new_size: u32) -> Result<()> {
        if entry.is_dir() {
            return Err(FatError::IsADirectory);
        }
        if new_size >= entry.size {
            return Ok(());
        }
        let csize = self.cluster_size();
        let keep = new_size.div_ceil(csize) as usize;
        let clusters = self.chain(entry.first_cluster)?;
        if keep == 0 {
            if entry.first_cluster != 0 {
                self.free_chain(entry.first_cluster)?;
            }
            entry.first_cluster = 0;
        } else if keep < clusters.len() {
            let eoc = self.eoc();
            self.free_chain(clusters[keep])?;
            self.write_fat(clusters[keep - 1], eoc)?;
        }
        entry.size = new_size;
        entry.modified = self.dev.timestamp();
        self.update_entry(entry)?;
        self.sync_fsinfo()
    }

    /// WP9.8a: выделяет кластеры под `size` байт и ставит размер файла, НЕ
    /// записывая данные (содержимое кластеров не определено; вызывающий сам
    /// затирает нужное напрямую по LBA — резерв crash dump).
    pub fn preallocate(&mut self, entry: &mut DirEntry, size: u32) -> Result<()> {
        if entry.is_dir() {
            return Err(FatError::IsADirectory);
        }
        let needed = u64::from(size).div_ceil(u64::from(self.cluster_size())) as usize;
        if entry.first_cluster == 0 && needed > 0 {
            // Свежий резерв: ищем свободные кластеры одним сканом FAT и пишем
            // цепочку пачками по секторам таблицы (иначе 65536 кластеров —
            // сотни тысяч посекторных записей FAT на первой загрузке).
            let total = self.cluster_count;
            let start = if self.is_valid_cluster(self.next_free) { self.next_free } else { 2 };
            let mut free: Vec<u32> = Vec::with_capacity(needed);
            for i in 0..total {
                if free.len() == needed {
                    break;
                }
                let cluster = 2 + (start - 2 + i) % total;
                if self.read_fat(cluster)? == 0 {
                    free.push(cluster);
                }
            }
            if free.len() < needed {
                return Err(FatError::NoSpace);
            }
            let eoc = self.eoc();
            let chain: Vec<(u32, u32)> = free
                .iter()
                .enumerate()
                .map(|(i, cluster)| (*cluster, free.get(i + 1).copied().unwrap_or(eoc)))
                .collect();
            self.write_fat_batch(&chain)?;
            entry.first_cluster = free[0];
            if let Some(free_count) = self.free_count.as_mut() {
                *free_count = free_count.saturating_sub(needed as u32);
            }
            let last = *free.last().expect("needed > 0");
            self.next_free = if last + 1 < total + 2 { last + 1 } else { 2 };
            self.fsinfo_dirty = true;
            entry.size = size;
            entry.modified = self.dev.timestamp();
            entry.attr |= ATTR_ARCHIVE;
            self.update_entry(entry)?;
            return self.sync_fsinfo();
        }
        match self.ensure_clusters(entry, needed) {
            Ok(_) => {}
            Err(e) => {
                self.update_entry(entry)?;
                self.sync_fsinfo()?;
                return Err(e);
            }
        }
        entry.size = size;
        entry.modified = self.dev.timestamp();
        entry.attr |= ATTR_ARCHIVE;
        self.update_entry(entry)?;
        self.sync_fsinfo()
    }

    /// Открывает существующий файл или создаёт новый; при `truncate` обнуляет его.
    pub fn open_or_create(&mut self, path: &str, truncate: bool) -> Result<DirEntry> {
        match self.lookup(path) {
            Ok(mut entry) => {
                if entry.is_dir() {
                    return Err(FatError::IsADirectory);
                }
                if truncate {
                    self.truncate(&mut entry, 0)?;
                }
                Ok(entry)
            }
            Err(FatError::NotFound) => self.create(path, false),
            Err(e) => Err(e),
        }
    }

    /// Записывает файл целиком (создаёт или перезаписывает).
    pub fn write_all(&mut self, path: &str, data: &[u8]) -> Result<DirEntry> {
        let mut entry = self.open_or_create(path, true)?;
        self.write_file(&mut entry, 0, data)?;
        Ok(entry)
    }

    /// Создаёт каталог (если его ещё нет) и возвращает запись.
    pub fn mkdir_p(&mut self, path: &str) -> Result<DirEntry> {
        let mut current = String::new();
        let mut entry = self.root();
        for comp in components(path) {
            current.push('/');
            current.push_str(comp);
            entry = match self.lookup(&current) {
                Ok(e) if e.is_dir() => e,
                Ok(_) => return Err(FatError::NotADirectory),
                Err(FatError::NotFound) => self.create(&current, true)?,
                Err(e) => return Err(e),
            };
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests;
