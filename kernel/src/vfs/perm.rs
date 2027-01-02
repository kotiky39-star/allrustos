//! WP10.6.3: хранение владельца/mode поверх FAT; WP10.6.4: проверки
//! доступа в VFS по этим записям (сценарий — карточка WP10.6 в
//! ROADMAP, зафиксирован до кода).
//!
//! Решение объёма (Максим 2026-12-31: «Карточки должны быть все DONE
//! без ограничений», вариант выбирает исполнитель): не своя ФС, а
//! sidecar-база [`DB_PATH`] на корневом томе, формат — `abi::permdb`
//! (строгий разбор + CRC32). Своя ФС ради двух чисел сломала бы
//! совместимость образа с хостом и весь существующий стек; sidecar
//! переживает перезагрузку, читается хостом и честно отсутствует у
//! файлов, созданных вне ядра (образ сборки): для них записи нет, и
//! владелец не выдумывается.
//!
//! Семантика хранения (chmod/chown/stat — WP10.6.5):
//! * создание файла/каталога на корневом томе пишет запись владельца
//!   создающего процесса (uid/gid; ранняя загрузка без задачи — root)
//!   и mode по умолчанию 0644/0755; существующая запись того же пути
//!   перезаписывается, поэтому пересозданный файл не наследует права
//!   удалённого предшественника;
//! * удаление сначала снимает запись, потом удаляет файл: сбой или
//!   крах между шагами оставляет файл без записи (безопасно), а не
//!   висячую запись, дающую права будущему файлу с тем же именем;
//! * если запись создать не удалось (база битая, диск полон, Live/RAM),
//!   создание файла откатывается и вызывающий получает ошибку —
//!   файл без записи при живой старой записи того же пути не появится;
//! * битая база (CRC/формат) не применяется частично и не
//!   перезаписывается молча: чтения честно говорят «db corrupt»,
//!   мутации отказывают `EIO`, пока root явно не удалит файл базы
//!   (тогда все записи честно пропадают, а не превращаются в чужие);
//! * сам файл базы не-root недоступен (open/unlink — `EPERM`, как
//!   `/crash.dmp`); root может его читать/писать/удалять, любое такое
//!   касание сбрасывает кэш, чтобы следующая операция перечитала базу
//!   с диска, а не верила памяти;
//! * дополнительные тома таблицы монтирования записей не имеют
//!   (RAM-том эфемерен; `/data` — остаток среза, честно «no record»).
//!
//! Все функции вызываются под мьютексом корневого тома (`with_volume`),
//! поэтому пара «файл + запись» атомарна относительно других задач.
//! Порядок замков: том → кэш базы; обратного пути нет.

use alloc::string::String;
use alloc::vec::Vec;

use abi::permdb::{self, PermRecord};
use abi::sys::errno;
use fat::{BlockDevice, FatError, FatFs};

use super::errno_of;
use crate::sync::Mutex;

/// Файл базы на корневом томе. Имя с точкой — LFN, в `ls /` виден
/// честно; скрывать его от root незачем, не-root закрыт гейтом VFS.
pub const DB_PATH: &str = "/.qah-perm";

/// Системный каталог временных файлов (WP10.6.4): root 01777.
pub const TMP_PATH: &str = "/tmp";

enum State {
    Ready(Vec<(String, PermRecord)>),
    Corrupt,
}

static STATE: Mutex<Option<State>> = Mutex::new("vfs perm db", None);

/// Это путь самой базы (FAT регистронезависима — сверка тоже)?
pub fn is_db_path(abs: &str) -> bool {
    permdb::path_eq_fold(abs, DB_PATH)
}

/// Загружает базу в кэш, если ещё не загружена. Отсутствие файла —
/// пустая база (не ошибка); битый файл — `Corrupt`; ошибка чтения —
/// errno вызывающему, кэш остаётся незагруженным.
fn ensure_loaded<D: BlockDevice>(fs: &mut FatFs<D>) -> Result<(), i64> {
    let mut guard = STATE.lock();
    if guard.is_some() {
        return Ok(());
    }
    let entry = match fs.lookup(DB_PATH) {
        Ok(e) => e,
        Err(FatError::NotFound) => {
            *guard = Some(State::Ready(Vec::new()));
            return Ok(());
        }
        Err(e) => return Err(errno_of(e)),
    };
    if entry.is_dir() || entry.size as usize > permdb::MAX_DB_BYTES {
        *guard = Some(State::Corrupt);
        return Ok(());
    }
    let data = fs.read_all(&entry).map_err(errno_of)?;
    *guard = Some(match permdb::validate(&data) {
        Ok((records, _)) => {
            let mut entries = Vec::new();
            for raw in records {
                let mut buf = [0u8; permdb::MAX_PATH];
                let Some(len) = permdb::unescape_path(raw.path_escaped, &mut buf) else {
                    *guard = Some(State::Corrupt);
                    return Ok(());
                };
                let Ok(path) = core::str::from_utf8(&buf[..len]) else {
                    *guard = Some(State::Corrupt);
                    return Ok(());
                };
                entries.push((String::from(path), raw.record));
            }
            State::Ready(entries)
        }
        Err(_) => State::Corrupt,
    });
    Ok(())
}

/// Пишет базу целиком и сбрасывает кэш секторов на устройство
/// (барьер устройства — как у прочих метаданных: `sync`/shutdown).
fn persist<D: BlockDevice>(fs: &mut FatFs<D>, entries: &[(String, PermRecord)]) -> Result<(), i64> {
    let mut data = Vec::from(permdb::header());
    let mut line = [0u8; permdb::MAX_PATH * 2 + 64];
    for (path, record) in entries {
        let n = permdb::encode_record(&mut line, path, *record).ok_or(errno::EINVAL)?;
        data.extend_from_slice(&line[..n]);
    }
    if data.len() > permdb::MAX_DB_BYTES {
        return Err(errno::ENOSPC);
    }
    let mut footer = [0u8; 64];
    let n = permdb::encode_footer(&mut footer, &data, entries.len()).ok_or(errno::EINVAL)?;
    data.extend_from_slice(&footer[..n]);
    fs.write_all(DB_PATH, &data).map_err(errno_of)?;
    fs.sync().map_err(errno_of)
}

/// Запись владельца для только что созданного файла/каталога.
/// Вызывается после `fs.create` под тем же мьютексом тома; ошибка —
/// вызывающий обязан откатить создание файла.
pub fn record_create<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str, is_dir: bool) -> Result<(), i64> {
    if is_db_path(abs) {
        return Ok(());
    }
    ensure_loaded(fs)?;
    let (uid, gid) = crate::scheduler::current_creds().unwrap_or((0, 0));
    // WP10.6.4: системный /tmp всегда root 01777, кто бы его ни создал
    // (создать в корне может только root: родитель 0755).
    let record = if is_dir && permdb::path_eq_fold(abs, TMP_PATH) {
        PermRecord { uid: 0, gid: 0, mode: permdb::TMP_DIR_MODE }
    } else {
        PermRecord {
            uid,
            gid,
            mode: if is_dir { permdb::DEFAULT_DIR_MODE } else { permdb::DEFAULT_FILE_MODE },
        }
    };
    let mut guard = STATE.lock();
    let Some(State::Ready(entries)) = guard.as_mut() else {
        // Битая база: новую запись не пишем и старую не трогаем.
        return Err(errno::EIO);
    };
    let mut next = entries.clone();
    match next.iter_mut().find(|(p, _)| permdb::path_eq_fold(p, abs)) {
        Some(slot) => {
            slot.0 = String::from(abs);
            slot.1 = record;
        }
        None => {
            if next.len() >= permdb::MAX_RECORDS {
                return Err(errno::ENOSPC);
            }
            next.push((String::from(abs), record));
        }
    }
    persist(fs, &next)?;
    *entries = next;
    Ok(())
}

/// Снимает запись пути (и, для каталога, записи под ним) перед
/// удалением файла. Нет записи — не ошибка; битая база — `EIO`:
/// удалять файл, не сняв возможную запись, нельзя (висячая запись
/// дала бы права будущему файлу с тем же именем).
pub fn record_remove<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str) -> Result<(), i64> {
    if is_db_path(abs) {
        return Ok(());
    }
    ensure_loaded(fs)?;
    let mut guard = STATE.lock();
    let Some(State::Ready(entries)) = guard.as_mut() else {
        return Err(errno::EIO);
    };
    let prefix = alloc::format!("{}/", abs);
    let next: Vec<_> = entries
        .iter()
        .filter(|(p, _)| {
            !permdb::path_eq_fold(p, abs)
                && !p.get(..prefix.len()).is_some_and(|head| permdb::path_eq_fold(head, &prefix))
        })
        .cloned()
        .collect();
    if next.len() == entries.len() {
        return Ok(());
    }
    persist(fs, &next)?;
    *entries = next;
    Ok(())
}

/// Что известно о владельце пути: запись, честное отсутствие или
/// битая база. Файл при этом может не существовать — существование
/// проверяет вызывающий (`stat`), здесь только база.
pub enum Lookup {
    Record(PermRecord),
    NoRecord,
    Corrupt,
}

pub fn lookup<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str) -> Result<Lookup, i64> {
    ensure_loaded(fs)?;
    let guard = STATE.lock();
    Ok(match guard.as_ref() {
        Some(State::Ready(entries)) => entries
            .iter()
            .find(|(p, _)| permdb::path_eq_fold(p, abs))
            .map_or(Lookup::NoRecord, |(_, r)| Lookup::Record(*r)),
        _ => Lookup::Corrupt,
    })
}

/// Число записей и состояние базы для shell-диагностики.
pub fn status<D: BlockDevice>(fs: &mut FatFs<D>) -> Result<Result<usize, ()>, i64> {
    ensure_loaded(fs)?;
    let guard = STATE.lock();
    Ok(match guard.as_ref() {
        Some(State::Ready(entries)) => Ok(entries.len()),
        _ => Err(()),
    })
}

/// Root коснулся файла базы напрямую (open на запись/unlink): кэш
/// больше не истина, следующая операция перечитает базу с диска.
pub fn invalidate() {
    *STATE.lock() = None;
}

// ─── WP10.6.4: проверки доступа ─────────────────────────────────────
//
// Сценарий зафиксирован в карточке WP10.6 ROADMAP до кода. Root и
// ранняя загрузка без задачи (`current_creds() == None`, доверенный
// контекст ядра) проверки обходят — системные пути (shell, GUI,
// загрузчик) не платят за них и не ломаются. Не-root: класс
// владельца/группы/прочих по записи базы; файла без записи касается
// политика по умолчанию (root 0644/0755, `/tmp` — root 01777),
// владелец при этом в хранении не выдумывается (`permstat` —
// `no record`). Битая база — fail-closed `EIO`: записи не
// применяются, доступ не выдаётся по выдуманной политике.

/// Креды вызывающего; `None` (ранняя загрузка) — root.
fn creds() -> (u32, u32) {
    crate::scheduler::current_creds().unwrap_or((0, 0))
}

/// Политика файла без записи базы (образ сборки, доп. тома).
pub fn default_record(abs: &str, is_dir: bool) -> PermRecord {
    if is_dir && permdb::path_eq_fold(abs, TMP_PATH) {
        PermRecord { uid: 0, gid: 0, mode: permdb::TMP_DIR_MODE }
    } else {
        PermRecord {
            uid: 0,
            gid: 0,
            mode: if is_dir { permdb::DEFAULT_DIR_MODE } else { permdb::DEFAULT_FILE_MODE },
        }
    }
}

/// Эффективная запись пути корневого тома: запись базы или политика
/// по умолчанию. Битая база — `EIO` (вызывающий не-root; root сюда
/// не доходит, он отсекается раньше).
fn effective<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str, is_dir: bool) -> Result<PermRecord, i64> {
    match lookup(fs, abs)? {
        Lookup::Record(r) => Ok(r),
        Lookup::NoRecord => Ok(default_record(abs, is_dir)),
        Lookup::Corrupt => Err(errno::EIO),
    }
}

/// Проверка `want` (биты `abi::permdb::ACCESS_*`) на объекте
/// корневого тома. Отказ — `EACCES`, битая база — `EIO`.
pub fn check<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str, is_dir: bool, want: u16) -> Result<(), i64> {
    let (uid, gid) = creds();
    if uid == 0 {
        return Ok(());
    }
    let record = effective(fs, abs, is_dir)?;
    if permdb::permits(record, uid, gid, want) {
        Ok(())
    } else {
        Err(errno::EACCES)
    }
}

/// Проверка по политике без записи на дополнительном томе: записей
/// у него нет, владелец не выдумывается, системный `/tmp` корня
/// сюда не относится — обычный root 0644/0755.
pub fn check_mount_default(is_dir: bool, want: u16) -> Result<(), i64> {
    let (uid, gid) = creds();
    let record = PermRecord {
        uid: 0,
        gid: 0,
        mode: if is_dir { permdb::DEFAULT_DIR_MODE } else { permdb::DEFAULT_FILE_MODE },
    };
    if uid == 0 || permdb::permits(record, uid, gid, want) {
        Ok(())
    } else {
        Err(errno::EACCES)
    }
}

/// Родительский каталог абсолютного пути (`/a/b` → `/a`, `/a` → `/`).
pub fn parent_of(abs: &str) -> &str {
    match abs.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &abs[..i],
    }
}

/// Проход предков: исполнение на каждом существующем каталоге выше
/// объекта (сам объект проверяет вызывающий по своей операции).
/// Отсутствующий предок не маскирует ошибку: основная операция
/// честно вернёт ENOENT/ENOTDIR от FAT.
pub fn check_ancestors<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str) -> Result<(), i64> {
    let (uid, _) = creds();
    if uid == 0 || abs == "/" {
        return Ok(());
    }
    let mut end = abs.len();
    while let Some(i) = abs[..end].rfind('/') {
        let dir = if i == 0 { "/" } else { &abs[..i] };
        if let Ok(entry) = fs.lookup(dir) {
            if entry.is_dir() {
                check(fs, dir, true, permdb::ACCESS_EXEC)?;
            }
        }
        if i == 0 {
            break;
        }
        end = i;
    }
    Ok(())
}

/// Создание/удаление записи каталога: запись+исполнение на
/// родительском каталоге корневого тома.
pub fn check_parent_write<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str) -> Result<(), i64> {
    check(fs, parent_of(abs), true, permdb::ACCESS_WRITE | permdb::ACCESS_EXEC)
}

/// Удаление объекта корневого тома: родительский каталог (запись+
/// исполнение) и, при sticky на нём, владелец файла/каталога/root.
/// `is_dir` — тип удаляемого объекта (для политики без записи).
pub fn check_unlink<D: BlockDevice>(fs: &mut FatFs<D>, abs: &str, is_dir: bool) -> Result<(), i64> {
    let (uid, _) = creds();
    if uid == 0 {
        return Ok(());
    }
    check_parent_write(fs, abs)?;
    let dir = effective(fs, parent_of(abs), true)?;
    if dir.mode & 0o1000 != 0 {
        let file = effective(fs, abs, is_dir)?;
        if !permdb::sticky_delete_allowed(dir, file, uid) {
            return Err(errno::EACCES);
        }
    }
    Ok(())
}
