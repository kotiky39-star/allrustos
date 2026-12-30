//! Таблица монтирования VFS (реестр 15.5, строка 13; WP6.5–6.7).
//!
//! Корень — дисковой том выбранного слота (`super::VOLUME`), поверх него
//! таблица дополнительных томов: `ram` (свежий FAT16-том в памяти на
//! 4 МиБ, `fat::format_fat16`) и раздел `QAH-DATA` GPT-диска, который
//! ядро монтирует в `/data` при A/B-загрузке, чтобы пользовательские
//! данные переживали переключение слотов. Пути разрешаются по самому
//! длинному префиксу точки монтирования; точка обязана существовать
//! каталогом корневого тома, вложенные монтирования в этом срезе запрещены.
//! Размонтирование безопасное: при открытых файлах — `EBUSY`, иначе sync,
//! метка чистого закрытия и только затем удаление из таблицы (данные RAM
//! после этого пропадают — это семантика источника, а не потеря записи).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::sys::errno;
use fat::{BlockDevice, DurableBlockDevice, FatError, FatFs, Result as FatResult};

use crate::sync::Mutex;

/// Размер RAM-тома: 8192 сектора по 512 Б = 4 МиБ, ~8095 кластеров FAT16.
pub(super) const RAM_SECTORS: u32 = 8192;
/// Предел одновременных дополнительных томов.
const MAX_MOUNTS: usize = 8;

/// Блочное устройство в памяти с жёсткой границей: выход за размер — `EIO`,
/// а не паника и не чтение чужой памяти.
pub(super) struct RamDisk {
    pub(super) data: Vec<u8>,
}

impl RamDisk {
    fn formatted(label: &[u8; 11]) -> Result<Self, i64> {
        let mut disk = RamDisk { data: alloc::vec![0u8; RAM_SECTORS as usize * 512] };
        fat::format_fat16(&mut disk, RAM_SECTORS, label).map_err(super::errno_of)?;
        Ok(disk)
    }
}

impl BlockDevice for RamDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> FatResult<()> {
        let at = usize::try_from(lba).map_err(|_| FatError::Io)? * 512;
        buf.copy_from_slice(self.data.get(at..at + 512).ok_or(FatError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> FatResult<()> {
        let at = usize::try_from(lba).map_err(|_| FatError::Io)? * 512;
        self.data.get_mut(at..at + 512).ok_or(FatError::Io)?.copy_from_slice(buf);
        Ok(())
    }
}

impl DurableBlockDevice for RamDisk {
    fn flush_persistent(&mut self) -> FatResult<()> {
        // RAM: барьер — честный no-op, устойчивости через перезагрузку нет.
        Ok(())
    }
}

/// Устройство дополнительного тома: RAM или GPT-раздел загрузочного
/// диска с жёсткой границей (`super::PartitionDisk`).
pub(super) enum MountDisk {
    Ram(RamDisk),
    Part(super::PartitionDisk),
}

impl BlockDevice for MountDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> FatResult<()> {
        match self {
            Self::Ram(d) => d.read_sector(lba, buf),
            Self::Part(d) => d.read_sector(lba, buf),
        }
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> FatResult<()> {
        match self {
            Self::Ram(d) => d.write_sector(lba, buf),
            Self::Part(d) => d.write_sector(lba, buf),
        }
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> FatResult<()> {
        match self {
            Self::Ram(d) => d.read_sectors(lba, buf),
            Self::Part(d) => d.read_sectors(lba, buf),
        }
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> FatResult<()> {
        match self {
            Self::Ram(d) => d.write_sectors(lba, buf),
            Self::Part(d) => d.write_sectors(lba, buf),
        }
    }
    fn timestamp(&self) -> fat::FatTimestamp {
        match self {
            Self::Ram(d) => d.timestamp(),
            Self::Part(d) => d.timestamp(),
        }
    }
}

impl DurableBlockDevice for MountDisk {
    fn flush_persistent(&mut self) -> FatResult<()> {
        match self {
            Self::Ram(d) => d.flush_persistent(),
            Self::Part(d) => d.flush_persistent(),
        }
    }
}

struct Mount {
    id: u32,
    point: String,
    source: String,
    fs: FatFs<MountDisk>,
    open_refs: u32,
}

static MOUNTS: Mutex<Vec<Mount>> = Mutex::new("vfs mounts", Vec::new());
static NEXT_ID: AtomicU32 = AtomicU32::new(1);

/// Самый длинный префикс точки монтирования для абсолютного пути:
/// `(id тома, путь внутри тома)`.
pub(super) fn route(abs: &str) -> Option<(u32, String)> {
    let mounts = MOUNTS.lock();
    let mut best: Option<&Mount> = None;
    for m in mounts.iter() {
        let hit = abs == m.point
            || (abs.starts_with(m.point.as_str()) && abs.as_bytes().get(m.point.len()) == Some(&b'/'));
        if hit && best.is_none_or(|b| m.point.len() > b.point.len()) {
            best = Some(m);
        }
    }
    best.map(|m| {
        let inner = if abs == m.point { String::from("/") } else { String::from(&abs[m.point.len()..]) };
        (m.id, inner)
    })
}

pub(super) fn is_mount_point(abs: &str) -> bool {
    MOUNTS.lock().iter().any(|m| m.point == abs)
}

/// Выполняет `f` над томом `id`; том уже размонтирован — `ENOENT`.
pub(super) fn with_mount<R>(
    id: u32,
    f: impl FnOnce(&mut FatFs<MountDisk>) -> Result<R, i64>,
) -> Result<R, i64> {
    let mut mounts = MOUNTS.lock();
    let mount = mounts.iter_mut().find(|m| m.id == id).ok_or(errno::ENOENT)?;
    f(&mut mount.fs)
}

/// Как `with_mount`, но ссылка открытого файла берётся под тем же замком
/// таблицы до операции: размонтирование не может проскочить между поиском
/// тома и учётом открытого файла. Ошибка операции ссылку снимает.
pub(super) fn with_mount_ref<R>(
    id: u32,
    f: impl FnOnce(&mut FatFs<MountDisk>) -> Result<R, i64>,
) -> Result<R, i64> {
    let mut mounts = MOUNTS.lock();
    let mount = mounts.iter_mut().find(|m| m.id == id).ok_or(errno::ENOENT)?;
    mount.open_refs += 1;
    match f(&mut mount.fs) {
        Ok(r) => Ok(r),
        Err(e) => {
            mount.open_refs -= 1;
            Err(e)
        }
    }
}

pub(super) fn add_ref(id: u32) {
    if let Some(m) = MOUNTS.lock().iter_mut().find(|m| m.id == id) {
        m.open_refs += 1;
    }
}

pub(super) fn drop_ref(id: u32) {
    if let Some(m) = MOUNTS.lock().iter_mut().find(|m| m.id == id) {
        m.open_refs = m.open_refs.saturating_sub(1);
    }
}

/// Монтирует свежий RAM-том в существующий каталог корня (проверку точки
/// делает вызывающий). Возвращает строку для shell.
pub(super) fn mount_ram(point: &str) -> Result<String, i64> {
    let mut mounts = MOUNTS.lock();
    if mounts.iter().any(|m| m.point == point) {
        return Err(errno::EBUSY);
    }
    if mounts.len() >= MAX_MOUNTS {
        return Err(errno::ENOSPC);
    }
    let disk = RamDisk::formatted(b"QAH RAM    ")?;
    let mut fs = FatFs::mount(MountDisk::Ram(disk)).map_err(super::errno_of)?;
    // Том «в работе» до чистого размонтирования, как корень (WP6.7).
    fs.set_clean(false).map_err(super::errno_of)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    mounts.push(Mount { id, point: String::from(point), source: String::from("ram"), fs, open_refs: 0 });
    Ok(format!("mount: ram on {point} (fat16, {} MiB)", RAM_SECTORS / 2048))
}

/// Монтирует уже подготовленный том (раздел QAH-DATA в `/data` при
/// A/B-загрузке; грязная метка и fsck — забота вызывающего, как у корня).
pub(super) fn mount_prepared(
    point: &str,
    source: &str,
    fs: FatFs<MountDisk>,
) -> Result<String, i64> {
    let mut mounts = MOUNTS.lock();
    if mounts.iter().any(|m| m.point == point) {
        return Err(errno::EBUSY);
    }
    if mounts.len() >= MAX_MOUNTS {
        return Err(errno::ENOSPC);
    }
    let label = fs.label();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    mounts.push(Mount {
        id,
        point: String::from(point),
        source: String::from(source),
        fs,
        open_refs: 0,
    });
    Ok(format!("mount: {source} on {point} (fat, '{label}')"))
}

/// Безопасное размонтирование: открытые файлы — `EBUSY`; sync и чистая
/// метка до удаления из таблицы; ошибка sync оставляет том смонтированным.
pub(super) fn unmount(point: &str) -> Result<(), i64> {
    let mut mounts = MOUNTS.lock();
    let at = mounts.iter().position(|m| m.point == point).ok_or(errno::ENOENT)?;
    if mounts[at].open_refs > 0 {
        return Err(errno::EBUSY);
    }
    mounts[at].fs.sync().map_err(super::errno_of)?;
    mounts[at].fs.set_clean(true).map_err(super::errno_of)?;
    mounts.remove(at);
    Ok(())
}

/// `(точка, источник, метка)` каждого дополнительного тома.
pub(super) fn list() -> Vec<(String, String, String)> {
    MOUNTS.lock().iter().map(|m| (m.point.clone(), m.source.clone(), m.fs.label())).collect()
}

/// Сбрасывает кэш всех дополнительных томов (часть общего `sync`).
pub(super) fn sync_all() -> Result<(), i64> {
    for m in MOUNTS.lock().iter_mut() {
        m.fs.sync().map_err(super::errno_of)?;
    }
    Ok(())
}

/// Выключение: RAM-тома закрываются чисто и снимаются до закрытия корня.
/// Открытые ссылки здесь не блокируют: данные всё равно не переживут
/// выключение, а корень обязан закрыться штатно.
pub(super) fn shutdown_all() {
    let mut mounts = MOUNTS.lock();
    for m in mounts.iter_mut() {
        let _ = m.fs.sync();
        let _ = m.fs.set_clean(true);
    }
    if !mounts.is_empty() {
        crate::log_ok!("mounts: {} additional volume(s) unmounted clean", mounts.len());
    }
    mounts.clear();
}

// ---------------------------------------------------------------------------
// Самотест строки 13 (ktest mounts): два тома, безопасное размонтирование,
// граничные чтения устройств, права /proc и fsck только на копии.
// ---------------------------------------------------------------------------

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn check(cond: bool, what: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(format!("mounts: {what}")) }
}

pub(super) fn self_test() -> Result<String, String> {
    let result = self_test_inner();
    // Уборка после любого исхода: повторный ktest в той же загрузке чист.
    let _ = super::unmount("/", "/ktmnt");
    let _ = super::unlink("/", "/ktmnt");
    result
}

fn self_test_inner() -> Result<String, String> {
    use abi::sys::open_flags::{O_RDONLY, O_WRONLY};
    // Два тома одновременно: корень и RAM в /ktmnt; одно имя — разные данные.
    let _ = super::mkdir("/", "/ktmnt");
    super::mount("/", "ram", "/ktmnt").map_err(|e| format!("mount ram: errno {e}"))?;
    check(super::mount("/", "ram", "/ktmnt") == Err(errno::EBUSY), "double mount not EBUSY")?;
    super::write_file("/", "/ktmnt/hello.txt", b"ram-hello\n", false)
        .map_err(|e| format!("write mounted: errno {e}"))?;
    let ram = super::read_all("/", "/ktmnt/hello.txt").map_err(|e| format!("read mounted: {e}"))?;
    check(ram == b"ram-hello\n", "mounted data mismatch")?;
    let root = super::read_all("/", "/hello.txt").map_err(|e| format!("read root: {e}"))?;
    check(root != ram && !root.is_empty(), "root shadowed by mount")?;
    let listed = super::list("/", "/ktmnt").map_err(|e| format!("list mounted: {e}"))?;
    check(listed.iter().any(|e| e.name.eq_ignore_ascii_case("hello.txt")), "mounted ls misses file")?;
    // Открытый файл держит том: размонтирование обязано отказать EBUSY.
    let held = super::open("/", "/ktmnt/hello.txt", O_RDONLY).map_err(|e| format!("open held: {e}"))?;
    check(super::unmount("/", "/ktmnt") == Err(errno::EBUSY), "umount with open file not EBUSY")?;
    drop(held);
    super::unmount("/", "/ktmnt").map_err(|e| format!("umount: errno {e}"))?;
    check(
        super::read_all("/", "/ktmnt/hello.txt") == Err(errno::ENOENT),
        "data visible after umount",
    )?;
    check(super::stat("/", "/ktmnt").is_ok_and(|e| e.is_dir()), "mount point dir lost")?;

    // Граничные чтения устройств и бесконечных источников.
    let mut zero = super::open("/", "/dev/zero", O_RDONLY).map_err(|e| format!("open zero: {e}"))?;
    let mut buf = [0xAAu8; 4096];
    check(super::read(&mut zero, &mut buf[..0]) == Ok(0), "zero 0-byte read")?;
    check(super::read(&mut zero, &mut buf) == Ok(4096) && buf.iter().all(|&b| b == 0), "zero read")?;
    super::seek(&mut zero, 1 << 40, abi::sys::seek::SEEK_SET).map_err(|e| format!("zero seek: {e}"))?;
    check(super::read(&mut zero, &mut buf[..1]) == Ok(1), "zero read after huge seek")?;
    check(super::seek(&mut zero, -1, abi::sys::seek::SEEK_SET) == Err(errno::EINVAL), "negative seek")?;
    let mut null = super::open("/", "/dev/null", O_RDONLY).map_err(|e| format!("open null: {e}"))?;
    check(super::read(&mut null, &mut buf) == Ok(0), "null not EOF")?;
    let mut full = super::open("/", "/dev/full", O_WRONLY).map_err(|e| format!("open full: {e}"))?;
    check(super::write(&mut full, b"x") == Err(errno::ENOSPC), "full write not ENOSPC")?;
    let mut urandom = super::open("/", "/dev/urandom", O_RDONLY).map_err(|e| format!("open urandom: {e}"))?;
    let mut rnd = [0u8; 32];
    check(super::read(&mut urandom, &mut rnd) == Ok(32) && rnd.iter().any(|&b| b != 0), "urandom read")?;
    for infinite in ["/dev/zero", "/dev/full", "/dev/urandom"] {
        check(super::read_all("/", infinite) == Err(errno::EINVAL), "read_all infinite not EINVAL")?;
    }
    // Права /proc и /dev: запись и создание в псевдофайловых системах запрещены.
    check(super::open("/", "/proc/meminfo", O_WRONLY).err() == Some(errno::EPERM), "proc write open")?;
    check(super::unlink("/", "/proc/meminfo") == Err(errno::EPERM), "proc unlink")?;
    check(super::mkdir("/", "/dev/ktx") == Err(errno::EPERM), "dev mkdir")?;
    check(super::stat("/", "/proc/no-such").err() == Some(errno::ENOENT), "proc unknown not ENOENT")?;
    let mut meminfo = super::open("/", "/proc/meminfo", O_RDONLY).map_err(|e| format!("open meminfo: {e}"))?;
    super::seek(&mut meminfo, 1 << 30, abi::sys::seek::SEEK_SET).map_err(|e| format!("meminfo seek: {e}"))?;
    check(super::read(&mut meminfo, &mut buf) == Ok(0), "proc read past EOF not 0")?;
    let mounts_text = super::read_all("/", "/proc/mounts").map_err(|e| format!("proc mounts: {e}"))?;
    check(
        String::from_utf8_lossy(&mounts_text).contains("/ root fat rw"),
        "proc mounts misses root",
    )?;

    fsck_on_copy()?;
    Ok(String::from(
        "root+ram volumes, EBUSY umount, dev/proc bounds, fsck copy lost=3 cross=1 dir=2 reread ok",
    ))
}

/// Повреждённый одноразовый том проверяется и ремонтируется только на
/// копии: оригинал байт-в-байт цел и перечитывается полностью, на копии
/// после ремонта перечитываются ожидаемые данные, повторный fsck чист.
fn fsck_on_copy() -> Result<(), String> {
    // Оригинал: b создан первым (владелец при перекрёстной ссылке).
    let disk = RamDisk::formatted(b"QAH COPY   ").map_err(|e| format!("format copy: {e}"))?;
    let mut fs = FatFs::mount(disk).map_err(|e| format!("mount copy: {}", e.as_str()))?;
    let data_b = pattern(1024, 2);
    let data_a = pattern(1500, 1);
    let data_c = pattern(400, 3);
    fs.write_all("/b.bin", &data_b).map_err(|e| e.as_str().to_string())?;
    fs.write_all("/a.bin", &data_a).map_err(|e| e.as_str().to_string())?;
    fs.write_all("/c.bin", &data_c).map_err(|e| e.as_str().to_string())?;
    fs.write_all("/d.bin", b"doomed").map_err(|e| e.as_str().to_string())?;
    fs.sync().map_err(|e| e.as_str().to_string())?;
    let original = fs.device().data.clone();
    drop(fs);

    // Повреждения вносятся только в копию, сырыми байтами образа.
    let mut copy = original.clone();
    let le16 = |b: &[u8], at: usize| u16::from_le_bytes([b[at], b[at + 1]]) as usize;
    let reserved = le16(&copy, 14);
    let fat_size = le16(&copy, 22);
    let root_at = (reserved + 2 * fat_size) * 512;
    let entry_at = |img: &[u8], short: &[u8; 11]| -> Option<usize> {
        (0..512).map(|i| root_at + i * 32).find(|&at| &img[at..at + 11] == short)
    };
    let first_cluster = |img: &[u8], short: &[u8; 11]| -> Result<u16, String> {
        let at = entry_at(img, short).ok_or("copy: dir entry missing")?;
        Ok(le16(img, at + 26) as u16)
    };
    let fat_at = |cluster: u16, copy_no: usize| (reserved + copy_no * fat_size) * 512 + cluster as usize * 2;
    let fat_get = |img: &[u8], cluster: u16| le16(img, fat_at(cluster, 0)) as u16;
    let a_first = first_cluster(&copy, b"A       BIN")?;
    let b_first = first_cluster(&copy, b"B       BIN")?;
    let a_second = fat_get(&copy, a_first);
    check(a_second >= 2 && fat_get(&copy, a_second) >= 2, "copy: a chain shape")?;
    for copy_no in 0..2 {
        let at = fat_at(a_second, copy_no);
        copy[at..at + 2].copy_from_slice(&b_first.to_le_bytes());
    }
    let c_at = entry_at(&copy, b"C       BIN").ok_or("copy: c entry missing")?;
    copy[c_at + 28..c_at + 32].copy_from_slice(&999_999u32.to_le_bytes());
    let d_at = entry_at(&copy, b"D       BIN").ok_or("copy: d entry missing")?;
    copy[d_at + 26..d_at + 28].copy_from_slice(&1u16.to_le_bytes());
    let lost = (2..4096u16).find(|&c| fat_get(&copy, c) == 0).ok_or("copy: no free cluster")?;
    for copy_no in 0..2 {
        let at = fat_at(lost, copy_no);
        copy[at..at + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    }
    check(copy != original, "copy: corruption did not change image")?;

    // Ремонт — только копия.
    let mut repaired = FatFs::mount(RamDisk { data: copy }).map_err(|e| e.as_str().to_string())?;
    let report = repaired.fsck_report().map_err(|e| e.as_str().to_string())?;
    check(
        (report.lost_freed, report.cross_links, report.dir_repairs) == (3, 1, 2),
        &format!("copy: fsck report {report:?}"),
    )?;
    let b = repaired.lookup("/b.bin").map_err(|e| e.as_str().to_string())?;
    check(repaired.read_all(&b).map_err(|e| e.as_str().to_string())? == data_b, "copy: b reread")?;
    let a = repaired.lookup("/a.bin").map_err(|e| e.as_str().to_string())?;
    check(a.size == 1024, "copy: a size after cross-link truncation")?;
    check(
        repaired.read_all(&a).map_err(|e| e.as_str().to_string())? == data_a[..1024],
        "copy: a prefix reread",
    )?;
    let c = repaired.lookup("/c.bin").map_err(|e| e.as_str().to_string())?;
    check(c.size == 512, "copy: c size after dir repair")?;
    check(
        repaired.read_all(&c).map_err(|e| e.as_str().to_string())?[..400] == data_c[..],
        "copy: c reread",
    )?;
    let d = repaired.lookup("/d.bin").map_err(|e| e.as_str().to_string())?;
    check((d.first_cluster, d.size) == (0, 0), "copy: d entry repaired")?;
    check(
        repaired.fsck_report().map_err(|e| e.as_str().to_string())? == fat::FsckReport::default(),
        "copy: second fsck not clean",
    )?;
    drop(repaired);

    // Оригинал не тронут ремонтом: a читается целиком.
    let mut untouched =
        FatFs::mount(RamDisk { data: original }).map_err(|e| e.as_str().to_string())?;
    let a = untouched.lookup("/a.bin").map_err(|e| e.as_str().to_string())?;
    check(untouched.read_all(&a).map_err(|e| e.as_str().to_string())? == data_a, "original changed")?;
    Ok(())
}
