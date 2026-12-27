//! WP11.7.4: инструменты образа внутри QAH (ring 3).
//!
//! `mkimage` собирает загрузочный FAT-образ диска из компонентов на
//! диске (ядро, `EFI/BOOT/BOOTX64.EFI`, `/bin`, `/lib`) тем же
//! драйвером `fat`, что использует ядро, и проверяет образ чтением
//! обратно: список файлов и sha256-манифест. Воспроизводимость
//! WP16.1: фиксированные метки времени FAT (1980-01-01, эпоха FAT,
//! как `SOURCE_DATE_EPOCH=315532800` в хостовой сборке), фиксированный
//! серийный номер тома `0x51414831` ("QAH1", как `-i 51414831` у
//! mkfs.fat), метка `COSDISK`, записи в образе сортируются по пути,
//! всё устройство перед форматированием зануляется — одинаковые
//! входы дают байт-в-байт одинаковый образ на хосте и в госте.
//!
//! Геометрия: 4..=31 МиБ — FAT16 (`fat::format_fat16`, кластер один
//! сектор), 34..=256 МиБ — FAT32 (форматтер ниже, кластер один
//! сектор, 2 копии FAT, FSInfo и резервный boot-сектор). Разрыв
//! 32..=33 МиБ честно отклоняется: при кластере в сектор FAT16 уже
//! не помещается в 65524 кластера, а FAT32 ещё не набирает 65525.
//! Образ — «суперфлоппи» без MBR/GPT, как штатный `build/disk.img`.
//!
//! Упаковка в пакет WP16.2: здесь строится только неподписанный
//! кандидат (манифест формата `QAHMF002` + нулевой слот подписи +
//! компоненты ролей 1=загрузчик, 2=ядро, 3=корневой образ).
//! Подписание остаётся внешним: ключ выпуска в госте не хранится и
//! не запрашивается. Проверка подписи внутри QAH — существующий
//! `abi::release::verify_package` (команда `mkimage verify`, как
//! `release-verify`); кандидат с нулевой подписью она отклоняет.
//!
//! Ядро модуля не знает про файлы гостя: источник компонентов —
//! трейт [`Source`] (потоковое чтение чанками), устройство образа —
//! `fat::BlockDevice`. Гостевой бинарь подставляет файлы QAH,
//! хост-тест — память; код сборки и проверки один и тот же.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use abi::crypto::{Digest, Sha256};
use fat::{BlockDevice, FatError, FatFs, FatTimestamp, FatType, SECTOR_SIZE};

/// Метка тома, как у штатного образа (`mkfs.fat -n COSDISK`).
pub const VOLUME_LABEL: &[u8; 11] = b"COSDISK    ";
/// Серийный номер тома WP16.1 ("QAH1"; mkfs.fat `-i 51414831` — hex).
pub const VOLUME_SERIAL: u32 = 0x5141_4831;
/// Фиксированная метка времени всех записей: 1980-01-01 00:00:00,
/// эпоха FAT (WP16.1, `SOURCE_DATE_EPOCH=315532800`).
pub const FIXED_TIMESTAMP: FatTimestamp = FatTimestamp {
    date: (1 << 5) | 1,
    time: 0,
};
/// Пределы размера образа в МиБ (см. геометрию в шапке модуля).
pub const MIN_IMAGE_MIB: u32 = 4;
pub const MAX_FAT16_MIB: u32 = 31;
pub const MIN_FAT32_MIB: u32 = 34;
pub const MAX_IMAGE_MIB: u32 = 256;
/// Пределы числа записей и длины пути в образе: больше — ошибка.
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_PATH: usize = 255;
/// Пределы размеров компонентов пакета WP16.2 по ролям 1/2/3 —
/// те же, что проверяет `abi::release` (4/32/96 МиБ).
pub const PACKAGE_LIMITS: [u32; 3] = [4 << 20, 32 << 20, 96 << 20];

/// Ошибка сборки/проверки образа или упаковки с путём, где уместно.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageError {
    pub message: String,
}

impl fmt::Display for ImageError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.message)
    }
}

fn err(message: String) -> ImageError {
    ImageError { message }
}

fn fat_err(context: &str, e: FatError) -> ImageError {
    err(format!("{context}: {}", e.as_str()))
}

/// Одна запись исходного дерева: абсолютный путь внутри образа.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceEntry {
    pub path: String,
    pub is_dir: bool,
    /// Размер файла из каталога источника; поток обязан дать столько же.
    pub size: u64,
}

/// Файл в манифесте образа: путь, размер и sha256 содержимого.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestEntry {
    pub path: String,
    pub size: u64,
    pub digest: Digest,
}

/// Итог сборки или проверки образа чтением обратно.
#[derive(Clone, Debug)]
pub struct ImageReport {
    pub fat_type: FatType,
    /// Каталоги образа (без корня), отсортированы по пути.
    pub dirs: Vec<String>,
    /// Файлы образа с хэшами, отсортированы по пути.
    pub files: Vec<ManifestEntry>,
}

/// Потоковый источник содержимого файлов: гость читает файлы QAH,
/// хост-тест — память. `read_chunks` отдаёт содержимое чанками в
/// `sink` и возвращает общее число байт.
pub trait Source {
    fn read_chunks(
        &mut self,
        path: &str,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), ImageError>,
    ) -> Result<u64, ImageError>;
}

/// Устройство образа с фиксированной меткой времени WP16.1 вокруг
/// ссылки: ни гость, ни хост не могут подсунуть текущее время, а
/// проверка чтением (`writable == false`) физически не пишет в образ.
struct RefDevice<'a, D: BlockDevice> {
    dev: &'a mut D,
    writable: bool,
}

impl<D: BlockDevice> BlockDevice for RefDevice<'_, D> {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> fat::Result<()> {
        self.dev.read_sector(lba, buf)
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> fat::Result<()> {
        if self.writable {
            self.dev.write_sector(lba, buf)
        } else {
            Err(FatError::ReadOnly)
        }
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fat::Result<()> {
        self.dev.read_sectors(lba, buf)
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fat::Result<()> {
        if self.writable {
            self.dev.write_sectors(lba, buf)
        } else {
            Err(FatError::ReadOnly)
        }
    }
    fn timestamp(&self) -> FatTimestamp {
        FIXED_TIMESTAMP
    }
}

/// Образ целиком в памяти: устройство для сборки/проверки без
/// посекторных обращений к файлу гостя. Внутри QAH запись образа
/// посекторно в файл на том же диске квадратична (ядро на каждую
/// запись проходит цепочку кластеров файла образа), поэтому гость
/// собирает образ в RAM и пишет готовый файл крупными кусками;
/// хост-тест использует то же устройство.
pub struct RamDevice {
    data: Vec<u8>,
}

impl RamDevice {
    pub fn new(size_mib: u32) -> Self {
        Self {
            data: alloc::vec![0u8; size_mib as usize * 1024 * 1024],
        }
    }
    pub fn from_bytes(data: Vec<u8>) -> Self {
        Self { data }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

impl BlockDevice for RamDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> fat::Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        buf.copy_from_slice(self.data.get(at..at + SECTOR_SIZE).ok_or(FatError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> fat::Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        self.data
            .get_mut(at..at + SECTOR_SIZE)
            .ok_or(FatError::Io)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fat::Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        buf.copy_from_slice(self.data.get(at..at + buf.len()).ok_or(FatError::Io)?);
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fat::Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        self.data
            .get_mut(at..at + buf.len())
            .ok_or(FatError::Io)?
            .copy_from_slice(buf);
        Ok(())
    }
}

fn validate_path(path: &str) -> Result<(), ImageError> {
    if !path.starts_with('/') || path.len() > MAX_PATH || path == "/" {
        return Err(err(format!("bad image path {path:?}")));
    }
    for comp in path[1..].split('/') {
        if comp.is_empty() || comp == "." || comp == ".." || comp.chars().any(|c| c < ' ') {
            return Err(err(format!("bad image path {path:?}")));
        }
    }
    Ok(())
}

/// Сортирует записи по пути и отклоняет дубли (FAT-имена
/// регистронезависимы) и файл, являющийся родителем другой записи.
fn plan_entries(entries: &[SourceEntry]) -> Result<Vec<SourceEntry>, ImageError> {
    if entries.len() > MAX_ENTRIES {
        return Err(err(format!("too many entries: {} > {MAX_ENTRIES}", entries.len())));
    }
    let mut planned: Vec<SourceEntry> = entries.to_vec();
    for entry in &planned {
        validate_path(&entry.path)?;
    }
    planned.sort_by(|a, b| a.path.cmp(&b.path));
    // FAT-имена регистронезависимы, а сортировка по байтам ставит
    // "/KERNEL.ELF" и "/kernel.elf" не рядом: дубли ищем по
    // приведённому к нижнему регистру пути отдельно.
    let mut folded: Vec<String> = planned
        .iter()
        .map(|e| e.path.to_ascii_lowercase())
        .collect();
    folded.sort();
    for pair in folded.windows(2) {
        if pair[0] == pair[1] {
            return Err(err(format!("duplicate image path {}", pair[1])));
        }
    }
    for entry in &planned {
        if !entry.is_dir {
            let prefix = format!("{}/", entry.path);
            if planned.iter().any(|other| other.path.starts_with(&prefix)) {
                return Err(err(format!("{} is a file but has children", entry.path)));
            }
        }
    }
    Ok(planned)
}

/// Все родительские каталоги записей плюс явные каталоги, по пути.
fn planned_dirs(planned: &[SourceEntry]) -> Vec<String> {
    let mut dirs: Vec<String> = Vec::new();
    for entry in planned {
        let mut at = 1;
        while let Some(pos) = entry.path[at..].find('/') {
            let dir = &entry.path[..at + pos];
            if !dirs.iter().any(|d| d.eq_ignore_ascii_case(dir)) {
                dirs.push(String::from(dir));
            }
            at += pos + 1;
        }
        if entry.is_dir && !dirs.iter().any(|d| d.eq_ignore_ascii_case(&entry.path)) {
            dirs.push(entry.path.clone());
        }
    }
    dirs.sort();
    dirs
}

fn put16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Форматирует пустой том FAT32 «суперфлоппи» детерминированно:
/// сектор 512 Б, кластер 1 сектор, резерв 32 сектора, 2 копии FAT,
/// корневой кластер 2, FSInfo в секторе 1, резервный boot в 6.
/// Область данных не затирается — вызывающий зануляет устройство.
fn format_fat32<D: BlockDevice>(dev: &mut D, total_sectors: u32) -> Result<(), ImageError> {
    const RESERVED: u32 = 32;
    const NUM_FATS: u32 = 2;
    let mut fat_size = 1u32;
    loop {
        let meta = RESERVED + NUM_FATS * fat_size;
        if total_sectors <= meta {
            return Err(err("image too small for FAT32".into()));
        }
        let clusters = total_sectors - meta;
        let needed = ((clusters + 2) * 4).div_ceil(SECTOR_SIZE as u32);
        if needed == fat_size {
            break;
        }
        fat_size = needed;
    }
    let clusters = total_sectors - (RESERVED + NUM_FATS * fat_size);
    if clusters < 65525 {
        return Err(err(format!(
            "FAT32 needs at least 65525 clusters, {clusters} here; use {MIN_FAT32_MIB} MiB or more"
        )));
    }
    let zero = [0u8; SECTOR_SIZE];
    let meta_sectors = RESERVED + NUM_FATS * fat_size;
    for lba in 0..u64::from(meta_sectors) + 1 {
        dev.write_sector(lba, &zero).map_err(|e| fat_err("format", e))?;
    }
    let mut boot = [0u8; SECTOR_SIZE];
    boot[0] = 0xEB;
    boot[1] = 0x58;
    boot[2] = 0x90;
    boot[3..11].copy_from_slice(b"QAH     ");
    put16(&mut boot, 11, SECTOR_SIZE as u16);
    boot[13] = 1; // секторов на кластер
    put16(&mut boot, 14, RESERVED as u16);
    boot[16] = NUM_FATS as u8;
    boot[21] = 0xF8; // носитель: жёсткий диск
    put16(&mut boot, 24, 63);
    put16(&mut boot, 26, 255);
    put32(&mut boot, 32, total_sectors);
    put32(&mut boot, 36, fat_size);
    put32(&mut boot, 44, 2); // корневой кластер
    put16(&mut boot, 48, 1); // сектор FSInfo
    put16(&mut boot, 50, 6); // резервный boot-сектор
    boot[64] = 0x80;
    boot[66] = 0x29;
    put32(&mut boot, 67, VOLUME_SERIAL);
    boot[71..82].copy_from_slice(VOLUME_LABEL);
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[510] = 0x55;
    boot[511] = 0xAA;
    dev.write_sector(0, &boot).map_err(|e| fat_err("format", e))?;
    dev.write_sector(6, &boot).map_err(|e| fat_err("format", e))?;
    // FSInfo: свободны все кластеры, кроме корневого; подсказка — 3.
    let mut info = [0u8; SECTOR_SIZE];
    put32(&mut info, 0, 0x4161_5252);
    put32(&mut info, 484, 0x6141_7272);
    put32(&mut info, 488, clusters - 1);
    put32(&mut info, 492, 3);
    put32(&mut info, 508, 0xAA55_0000);
    dev.write_sector(1, &info).map_err(|e| fat_err("format", e))?;
    dev.write_sector(7, &info).map_err(|e| fat_err("format", e))?;
    // FAT[0] — носитель + EOC, FAT[1] — EOC и бит ClnShut (том чистый),
    // FAT[2] — EOC корневого каталога.
    let mut fat = [0u8; SECTOR_SIZE];
    put32(&mut fat, 0, 0x0FFF_FFF8);
    put32(&mut fat, 4, 0xFFFF_FFFF);
    put32(&mut fat, 8, 0x0FFF_FFFF);
    for copy in 0..NUM_FATS {
        dev.write_sector(u64::from(RESERVED + copy * fat_size), &fat)
            .map_err(|e| fat_err("format", e))?;
    }
    // Метка тома записью корневого каталога (чтение каталога её пропускает).
    let mut root = [0u8; SECTOR_SIZE];
    root[0..11].copy_from_slice(VOLUME_LABEL);
    root[11] = 0x08; // ATTR_VOLUME_ID
    dev.write_sector(u64::from(meta_sectors), &root)
        .map_err(|e| fat_err("format", e))?;
    Ok(())
}

/// Тип ФС и число секторов для размера образа; разрыв 32..=33 МиБ —
/// честная ошибка с объяснением, а не тихий выбор другой геометрии.
pub fn geometry(size_mib: u32) -> Result<(FatType, u32), ImageError> {
    let sectors = size_mib * 2048;
    match size_mib {
        MIN_IMAGE_MIB..=MAX_FAT16_MIB => Ok((FatType::Fat16, sectors)),
        MIN_FAT32_MIB..=MAX_IMAGE_MIB => Ok((FatType::Fat32, sectors)),
        _ => Err(err(format!(
            "image size {size_mib} MiB unsupported: {MIN_IMAGE_MIB}..={MAX_FAT16_MIB} MiB is FAT16, \
             {MIN_FAT32_MIB}..={MAX_IMAGE_MIB} MiB is FAT32 (32..=33 MiB fits neither \
             at one sector per cluster)"
        ))),
    }
}

/// Собирает образ на устройстве: зануление, форматирование, записи
/// в порядке сортировки по пути, потоковая запись файлов с sha256,
/// затем проверка чтением обратно свежим монтированием и сверка
/// манифеста. Устройство обязано вмещать `size_mib` МиБ; лишнее за
/// пределами образа не трогается.
pub fn build_image<D: BlockDevice>(
    dev: &mut D,
    size_mib: u32,
    entries: &[SourceEntry],
    source: &mut dyn Source,
) -> Result<ImageReport, ImageError> {
    let (fat_type, total_sectors) = geometry(size_mib)?;
    let planned = plan_entries(entries)?;
    let dirs = planned_dirs(&planned);
    // Зануление целиком: хвосты кластеров и свободное место обязаны
    // быть нулями, иначе образ зависит от прежнего содержимого файла.
    let zeros = [0u8; 64 * 1024];
    let mut lba = 0u64;
    while lba < u64::from(total_sectors) {
        let chunk = ((u64::from(total_sectors) - lba) as usize).min(zeros.len() / SECTOR_SIZE);
        dev.write_sectors(lba, &zeros[..chunk * SECTOR_SIZE])
            .map_err(|e| fat_err("zero image", e))?;
        lba += chunk as u64;
    }
    match fat_type {
        FatType::Fat16 => fat::format_fat16(dev, total_sectors, VOLUME_LABEL)
            .map_err(|e| fat_err("format FAT16", e))?,
        FatType::Fat32 => format_fat32(dev, total_sectors)?,
    }
    let mut expected: Vec<ManifestEntry> = Vec::new();
    {
        let mut fs = FatFs::mount(RefDevice { dev, writable: true }).map_err(|e| fat_err("mount new image", e))?;
        for dir in &dirs {
            fs.mkdir_p(dir).map_err(|e| fat_err(&format!("mkdir {dir}"), e))?;
        }
        for entry in planned.iter().filter(|e| !e.is_dir) {
            let mut file = fs
                .create(&entry.path, false)
                .map_err(|e| fat_err(&format!("create {}", entry.path), e))?;
            let mut sha = Sha256::new();
            let mut offset = 0u64;
            let path = entry.path.clone();
            // Чанки источника склеиваются в мегабайтные записи:
            // write_file на каждый вызов проходит цепочку кластеров
            // от начала, мелкие записи дают квадратичную цену на
            // больших файлах (ядро ~10 МиБ) внутри гостя.
            let mut pending: Vec<u8> = Vec::new();
            let total = source.read_chunks(&path, &mut |chunk| {
                sha.update(chunk)
                    .ok_or_else(|| err(format!("{path}: file too large to hash")))?;
                pending.extend_from_slice(chunk);
                if pending.len() >= 1024 * 1024 {
                    fs.write_file(&mut file, offset, &pending)
                        .map_err(|e| fat_err(&format!("write {path}"), e))?;
                    offset += pending.len() as u64;
                    pending.clear();
                }
                Ok(())
            })?;
            if !pending.is_empty() {
                fs.write_file(&mut file, offset, &pending)
                    .map_err(|e| fat_err(&format!("write {path}"), e))?;
                offset += pending.len() as u64;
            }
            if total != entry.size || offset != entry.size {
                return Err(err(format!(
                    "{}: source gave {total} bytes, directory said {}",
                    entry.path, entry.size
                )));
            }
            expected.push(ManifestEntry {
                path: entry.path.clone(),
                size: entry.size,
                digest: sha.finish(),
            });
        }
        fs.sync().map_err(|e| fat_err("sync image", e))?;
        fs.set_clean(true).map_err(|e| fat_err("mark image clean", e))?;
        fs.sync().map_err(|e| fat_err("sync image", e))?;
    }
    // Проверка чтением обратно: свежее монтирование, обход дерева,
    // sha256 каждого файла; манифест обязан совпасть с записанным.
    let report = verify_image(dev)?;
    if report.files != expected || report.dirs != dirs {
        return Err(err(
            "read-back verification mismatch: image manifest differs from written files".into(),
        ));
    }
    Ok(report)
}

/// Проверяет образ чтением: монтирует, обходит дерево каталогов,
/// считает sha256 каждого файла. Ничего не пишет в образ.
pub fn verify_image<D: BlockDevice>(dev: &mut D) -> Result<ImageReport, ImageError> {
    let mut fs = FatFs::mount(RefDevice { dev, writable: false }).map_err(|e| fat_err("mount image", e))?;
    let stats = fs.stats().map_err(|e| fat_err("image stats", e))?;
    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<ManifestEntry> = Vec::new();
    let mut stack: Vec<String> = alloc::vec![String::from("/")];
    while let Some(dir_path) = stack.pop() {
        let dir = fs
            .lookup(&dir_path)
            .map_err(|e| fat_err(&format!("lookup {dir_path}"), e))?;
        let children = fs
            .read_dir(&dir)
            .map_err(|e| fat_err(&format!("read dir {dir_path}"), e))?;
        for child in children {
            let path = if dir_path == "/" {
                format!("/{}", child.name)
            } else {
                format!("{dir_path}/{}", child.name)
            };
            validate_path(&path)?;
            if child.is_dir() {
                dirs.push(path.clone());
                stack.push(path);
            } else {
                let mut sha = Sha256::new();
                let mut offset = 0u64;
                // read_file на каждый вызов проходит цепочку от
                // начала: буфер крупный, иначе проверка квадратична.
                let mut buf = alloc::vec![0u8; 256 * 1024];
                loop {
                    let n = fs
                        .read_file(&child, offset, &mut buf)
                        .map_err(|e| fat_err(&format!("read {path}"), e))?;
                    if n == 0 {
                        break;
                    }
                    sha.update(&buf[..n])
                        .ok_or_else(|| err(format!("{path}: file too large to hash")))?;
                    offset += n as u64;
                }
                if offset != u64::from(child.size) {
                    return Err(err(format!(
                        "{path}: read {offset} bytes, directory says {}",
                        child.size
                    )));
                }
                files.push(ManifestEntry {
                    path,
                    size: offset,
                    digest: sha.finish(),
                });
            }
            if dirs.len() + files.len() > MAX_ENTRIES {
                return Err(err(format!("image has more than {MAX_ENTRIES} entries")));
            }
        }
    }
    dirs.sort();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ImageReport {
        fat_type: stats.fat_type,
        dirs,
        files,
    })
}

/// Hex-строка дайджеста (нижний регистр, как sha256sum).
pub fn hex(digest: &Digest) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Разбирает hex-дайджест ровно из 64 символов.
pub fn parse_digest(text: &str) -> Result<Digest, ImageError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(err(format!("digest {text:?} is not 64 hex chars")));
    }
    let nibble = |b: u8| -> Result<u8, ImageError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(err(format!("digest {text:?} is not hex"))),
        }
    };
    let mut digest = [0u8; 32];
    for (i, slot) in digest.iter_mut().enumerate() {
        *slot = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Ok(digest)
}

/// Текстовый манифест образа: заголовок и строки
/// `<sha256> <size> <path>` в порядке сортировки по пути.
pub fn manifest_text(files: &[ManifestEntry]) -> String {
    let mut out = String::from("# qah-image-manifest v1\n");
    for file in files {
        out.push_str(&format!("{} {} {}\n", hex(&file.digest), file.size, file.path));
    }
    out
}

/// Разбирает манифест [`manifest_text`]; чужие строки — ошибка.
pub fn parse_manifest(text: &str) -> Result<Vec<ManifestEntry>, ImageError> {
    let mut files = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if index == 0 {
            if line != "# qah-image-manifest v1" {
                return Err(err("manifest header is not '# qah-image-manifest v1'".into()));
            }
            continue;
        }
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let digest = parse_digest(parts.next().unwrap_or(""))?;
        let size: u64 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| err(format!("manifest line {}: bad size", index + 1)))?;
        let path = parts
            .next()
            .ok_or_else(|| err(format!("manifest line {}: no path", index + 1)))?;
        validate_path(path)?;
        files.push(ManifestEntry {
            path: String::from(path),
            size,
            digest,
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Метаданные пакета WP16.2 для неподписанного кандидата.
/// Значения обязан задать вызывающий: гость их не выдумывает.
#[derive(Clone, Debug)]
pub struct PackMeta {
    pub key_id: u32,
    pub sequence: u64,
    pub version: [u16; 3],
    pub source_revision: [u8; 20],
    pub abi_digest: Digest,
    pub base_digest: Digest,
    /// Зависимости (id, min_sequence), id строго возрастают.
    pub deps: Vec<(u32, u64)>,
}

/// Строит заголовок неподписанного пакета WP16.2: контейнер
/// `QAHREL02`, манифест `QAHMF002` и нулевой слот подписи (64 байта).
/// Полезная нагрузка (компоненты ролей 1/2/3 подряд) дописывается
/// вызывающим потоково; подпись ставит внешний подписант поверх
/// `b"QAH-RELEASE-MANIFEST-V2\0" || manifest` — ключа выпуска в
/// госте нет. Возвращает (заголовок, sha256 манифеста для отчёта).
pub fn unsigned_package_header(
    meta: &PackMeta,
    components: &[(u64, Digest); 3],
) -> Result<(Vec<u8>, Digest), ImageError> {
    if meta.key_id == 0 {
        return Err(err("key_id must be nonzero".into()));
    }
    if meta.sequence == 0 {
        return Err(err("sequence must be nonzero".into()));
    }
    if meta.source_revision.iter().all(|&b| b == 0) {
        return Err(err("source revision must be nonzero".into()));
    }
    if meta.abi_digest.iter().all(|&b| b == 0) || meta.base_digest.iter().all(|&b| b == 0) {
        return Err(err("abi/base digest must be nonzero".into()));
    }
    if meta.deps.len() > 8 {
        return Err(err("at most 8 dependencies".into()));
    }
    let mut previous = 0u32;
    for &(id, sequence) in &meta.deps {
        if id <= previous || sequence == 0 {
            return Err(err(
                "dependency ids must strictly increase with nonzero sequences".into(),
            ));
        }
        previous = id;
    }
    for (index, &(size, _)) in components.iter().enumerate() {
        if size == 0 || size > u64::from(PACKAGE_LIMITS[index]) {
            return Err(err(format!(
                "component role {} size {size} outside 1..={}",
                index + 1,
                PACKAGE_LIMITS[index]
            )));
        }
    }
    let mut manifest = Vec::new();
    manifest.extend_from_slice(b"QAHMF002");
    manifest.extend_from_slice(&meta.key_id.to_le_bytes());
    manifest.extend_from_slice(&abi::release::PLATFORM_X64_UEFI.to_le_bytes());
    manifest.extend_from_slice(&meta.sequence.to_le_bytes());
    for part in meta.version {
        manifest.extend_from_slice(&part.to_le_bytes());
    }
    manifest.extend_from_slice(&0u16.to_le_bytes());
    manifest.extend_from_slice(&meta.source_revision);
    manifest.extend_from_slice(&meta.abi_digest);
    manifest.extend_from_slice(&meta.base_digest);
    manifest.push(meta.deps.len() as u8);
    manifest.push(3);
    for &(id, sequence) in &meta.deps {
        manifest.extend_from_slice(&id.to_le_bytes());
        manifest.extend_from_slice(&sequence.to_le_bytes());
    }
    for (index, &(size, digest)) in components.iter().enumerate() {
        manifest.push(index as u8 + 1);
        manifest.extend_from_slice(&(size as u32).to_le_bytes());
        manifest.extend_from_slice(&digest);
    }
    let mut sha = Sha256::new();
    sha.update(&manifest)
        .ok_or_else(|| err("manifest too large to hash".into()))?;
    let manifest_digest = sha.finish();
    let mut header = Vec::new();
    header.extend_from_slice(b"QAHREL02");
    header.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
    header.extend_from_slice(&manifest);
    header.extend_from_slice(&[0u8; 64]); // слот подписи: ставит внешний подписант
    Ok((header, manifest_digest))
}
