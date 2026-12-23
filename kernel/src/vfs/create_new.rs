//! Создание нового небольшого файла из уже подготовленной памяти ядра.

use abi::sys::errno;
use fat::{CREATE_NEW_FILE_MAX_BYTES, CREATE_NEW_FILE_MAX_PATH_BYTES, CreateNewFileError};

use super::{errno_of, with_volume};

/// Ошибка помощника VFS. Снимок состояния FAT сохраняется отдельно от errno.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KernelCreateNewError {
    /// Вход отклонён до обращения к мьютексу тома.
    Rejected(i64),
    /// Нет рабочего тома; операция FAT не началась.
    VolumeUnavailable(i64),
    /// Причина и фаза исходного FAT API. Не превращать в один errno до
    /// обработки состояния новой записи; ошибка не обещает откат.
    Storage { cause: CreateNewFileError, errno: i64 },
}

/// Лексическая проверка повторяет ограничения текущего FAT для компонента.
/// В отличие от `resolve`, ничего не переписывает и не схлопывает.
fn is_component(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part.len() <= 255
        && !part.ends_with(['.', ' '])
        && !part.bytes().any(|b| b < 0x20 || matches!(b, b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'))
}

fn check_request(path: &str, data: &[u8]) -> Result<(), i64> {
    if data.len() > CREATE_NEW_FILE_MAX_BYTES {
        return Err(errno::EFBIG);
    }
    if path.len() > CREATE_NEW_FILE_MAX_PATH_BYTES {
        return Err(errno::ENAMETOOLONG);
    }
    let mut parts = path.strip_prefix('/').ok_or(errno::EINVAL)?.split('/');
    let top = parts.next().filter(|part| is_component(part)).ok_or(errno::EINVAL)?;
    if !parts.all(is_component) {
        return Err(errno::EINVAL);
    }
    // Весь корневой псевдокаталог зарезервирован, даже при других регистрах
    // FAT и если конкретный псевдофайл не собран в этом профиле.
    if top.eq_ignore_ascii_case("dev") || top.eq_ignore_ascii_case("proc") {
        return Err(errno::EPERM);
    }
    Ok(())
}

pub(super) fn project_fat_error(cause: CreateNewFileError) -> KernelCreateNewError {
    use CreateNewFileError::*;
    let errno = match cause {
        NameExists => errno::EEXIST,
        DataTooLong => errno::EFBIG,
        PathTooLong => errno::ENAMETOOLONG,
        NoMemory => errno::ENOMEM,
        BeforePublish(fat) | PublicationUncertain(fat) | AfterPublish(fat) => errno_of(fat),
    };
    KernelCreateNewError::Storage { cause, errno }
}

/// Путь и данные должны принадлежать ядру; не передавать ссылки на сырую
/// память ring 3 и не вызывать с удерживаемым SCHED или spinlock. Здесь нет
/// копирования из пользователя, ABI или проверки прав будущего вызывающего.
/// Путь канонический, абсолютный, вне `/dev` и `/proc`. Неоднозначные записи
/// на самом FAT можно обнаружить только под тем же заимствованием тома.
/// Успех означает логически принятые байты, не барьер и не транзакцию.
pub(crate) fn create_new_kernel_file(path: &str, data: &[u8]) -> Result<usize, KernelCreateNewError> {
    check_request(path, data).map_err(KernelCreateNewError::Rejected)?;
    let result = with_volume(|fs| Ok(fs.create_and_write_new_file(path, data)))
        .map_err(KernelCreateNewError::VolumeUnavailable)?;
    result.map_err(project_fat_error)
}

// Явно проверяем сигнатуру при opt-in компиляции; вызывающего в ОС пока нет.
const _: fn(&str, &[u8]) -> Result<usize, KernelCreateNewError> = create_new_kernel_file;
