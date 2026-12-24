//! Создание нового небольшого файла; существующая запись никогда не цель записи.

use alloc::{string::String, vec::Vec};
use core::result::Result;

use super::{
    BlockDevice, DirEntry, FatError, FatFs, PlannedEntryName, build_lfn_entries, choose_short_name,
    exact_short_name, lfn_checksum, validate_long_name,
};

/// Максимум байт данных в одном вызове создания небольшого файла.
pub const CREATE_NEW_FILE_MAX_BYTES: usize = 2048;
/// Максимум байт нормализованного абсолютного пути в UTF-8.
pub const CREATE_NEW_FILE_MAX_PATH_BYTES: usize = 1024;

/// Результат отказа при создании нового файла, без обещания отката или FLUSH.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateNewFileError {
    /// В каталоге уже есть запись с запрошенным длинным именем или псевдонимом 8.3.
    NameExists,
    /// Тело длиннее допустимого; том не затронут.
    DataTooLong,
    /// Путь длиннее допустимого; том не затронут.
    PathTooLong,
    /// Не удалось зарезервировать память для подготовки нового имени.
    NoMemory,
    /// Короткую запись нового файла не передавали устройству. Расширение
    /// каталога, записи LFN или сброс старого кэша уже могли произойти.
    BeforePublish(FatError),
    /// Короткую запись передали устройству, но успешное завершение не
    /// подтверждено. Новый файл может как отсутствовать, так и быть видимым.
    PublicationUncertain(FatError),
    /// Короткая запись подтверждена, но последующая операция не удалась.
    /// Новый файл может быть пустым, неполным или содержать весь текст.
    AfterPublish(FatError),
}

pub(super) enum EntryPublication {
    NotSubmitted,
    Submitted,
    Acknowledged,
}

impl EntryPublication {
    fn error(self, cause: FatError) -> CreateNewFileError {
        // WP13.1: read-only устройство отказало до записи сектора —
        // публикация точно не произошла, неопределённости нет.
        if cause == FatError::ReadOnly {
            return CreateNewFileError::BeforePublish(cause);
        }
        match self {
            Self::NotSubmitted => CreateNewFileError::BeforePublish(cause),
            Self::Submitted => CreateNewFileError::PublicationUncertain(cause),
            Self::Acknowledged => CreateNewFileError::AfterPublish(cause),
        }
    }
}

/// Имена 8.3 генерируются только из ASCII; смешанный регистр длинного имени
/// не мешает ему занимать такое же имя при сравнении в `lookup`.
fn long_name_short_key(name: &str) -> Option<[u8; 11]> {
    let mut upper = [0; 12]; // 8 + '.' + 3.
    if !name.is_ascii() || name.len() > upper.len() {
        return None;
    }
    let upper = &mut upper[..name.len()];
    upper.copy_from_slice(name.as_bytes());
    upper.make_ascii_uppercase();
    exact_short_name(core::str::from_utf8(upper).ok()?).map(|(key, _)| key)
}

/// Тот же регистр и конец поля, что при декодировании псевдонима 8.3.
fn short_name_key(mut key: [u8; 11]) -> [u8; 11] {
    let (base, ext) = key.split_at_mut(8);
    for field in [base, ext] {
        let end = field.iter().position(|&b| b == b' ').unwrap_or(field.len());
        field[..end].make_ascii_uppercase();
        field[end..].fill(b' ');
    }
    key
}

fn choose_unshadowed_alias(name: &str, siblings: &[DirEntry]) -> Result<[u8; 11], CreateNewFileError> {
    let mut occupied = Vec::new();
    let slots = siblings.len().checked_mul(2).ok_or(CreateNewFileError::NoMemory)?;
    occupied.try_reserve_exact(slots).map_err(|_| CreateNewFileError::NoMemory)?;
    for sibling in siblings {
        occupied.push(short_name_key(sibling.short_name));
        if let Some(key) = long_name_short_key(&sibling.name) {
            occupied.push(key);
        }
    }
    occupied.sort_unstable();
    choose_short_name(name, |key| occupied.binary_search(key).is_err())
        .ok_or(CreateNewFileError::BeforePublish(FatError::NoSpace))
}

fn checked_path(path: &str) -> Result<(&str, &str), CreateNewFileError> {
    if path.len() > CREATE_NEW_FILE_MAX_PATH_BYTES {
        return Err(CreateNewFileError::PathTooLong);
    }
    let invalid = CreateNewFileError::BeforePublish(FatError::InvalidPath);
    let path = path.strip_prefix('/').ok_or(invalid)?;
    for part in path.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(invalid);
        }
        validate_long_name(part).map_err(CreateNewFileError::BeforePublish)?;
    }
    Ok(path.rsplit_once('/').unwrap_or(("", path)))
}

impl<D: BlockDevice> FatFs<D> {
    /// Создаёт один новый обычный файл и принимает все его байты с позиции 0.
    /// Путь обязан быть абсолютным и нормализованным, без завершающего `/`.
    /// Родитель уже должен существовать; поиск имени использует правила FAT
    /// этого драйвера (ASCII-регистр и псевдоним 8.3). В неоднозначного
    /// родителя не пишет. Псевдокаталоги VFS должны фильтроваться вызывающим.
    ///
    /// Всё выполняется через одно исключительное `&mut self`, без выдачи
    /// дескриптора, повторного открытия по имени, перезаписи или удаления.
    /// Предполагается согласованный том без другого писателя в обход `FatFs`.
    /// Успех возвращает точное число принятых байтов, включая 0 для пустого
    /// файла. Это не FLUSH, не атомарная замена и не откат при ошибке.
    pub fn create_and_write_new_file(&mut self, path: &str, data: &[u8]) -> Result<usize, CreateNewFileError> {
        if data.len() > CREATE_NEW_FILE_MAX_BYTES {
            return Err(CreateNewFileError::DataTooLong);
        }
        let (parent_path, leaf) = checked_path(path)?;
        let before = CreateNewFileError::BeforePublish;
        let mut parent = self.root();
        for part in parent_path.split('/').filter(|part| !part.is_empty()) {
            let mut matching = self.read_dir(&parent).map_err(before)?.into_iter().filter(|e| e.matches_name(part));
            let found = matching.next().ok_or_else(|| before(FatError::NotFound))?;
            if matching.next().is_some() {
                return Err(before(FatError::Corrupted));
            }
            if !found.is_dir() {
                return Err(before(FatError::NotADirectory));
            }
            if !self.is_valid_cluster(found.first_cluster)
                || found.first_cluster == self.root_cluster
                || (!parent.is_root() && found.first_cluster == parent.first_cluster)
            {
                return Err(before(FatError::Corrupted));
            }
            parent = found;
        }
        let loc = self.dir_loc_of_cluster(if parent.is_root() { 0 } else { parent.first_cluster });
        let siblings = self.read_dir_loc(loc).map_err(before)?;
        if siblings.iter().any(|e| e.matches_name(leaf)) {
            return Err(CreateNewFileError::NameExists);
        }
        let (short, nt_flags, lfn_entries) = if let Some((short, flags)) = exact_short_name(leaf) {
            (short, flags, Vec::new())
        } else {
            let short = choose_unshadowed_alias(leaf, &siblings)?;
            (short, 0, build_lfn_entries(leaf, lfn_checksum(&short)))
        };
        drop(siblings);
        let mut name = String::new();
        name.try_reserve_exact(leaf.len()).map_err(|_| CreateNewFileError::NoMemory)?;
        name.push_str(leaf);
        let planned = PlannedEntryName { name, short, nt_flags, lfn_entries };
        let mut publication = EntryPublication::NotSubmitted;
        let mut entry = self.insert_new_entry(&parent, loc, planned, false, true, &mut publication)
            .map_err(|cause| publication.error(cause))?;
        match self.write_file(&mut entry, 0, data) {
            Ok(written) if written == data.len() => Ok(written),
            Ok(_) => Err(CreateNewFileError::AfterPublish(FatError::Io)),
            Err(cause) => Err(CreateNewFileError::AfterPublish(cause)),
        }
    }
}
