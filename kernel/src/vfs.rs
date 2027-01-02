//! Виртуальная файловая система COS.
//!
//! * Корневой том — FAT16/FAT32 поверх первого найденного диска; при
//!   A/B-загрузке с GPT (решение загрузчика в `BootSlotInfo`) корень
//!   ограничен разделом выбранного слота `QAH-SYSTEM-A/B`, а `QAH-DATA`
//!   монтируется в `/data`. Поверх корня таблица монтирования
//!   дополнительных томов ([`mounts`], строка 13 реестра 15.5): пути
//!   разрешаются по самому длинному префиксу точки.
//! * Том защищён [`Mutex`]: дисковые операции не запрещают прерывания,
//!   конкурирующие задачи уступают процессор.
//! * [`FileTable`] — таблица дескрипторов задачи; клонируется при `fork`.
//! * Пути разрешаются относительно `cwd`, `.` и `..` схлопываются.
//! * Ошибки драйвера переводятся в errno ABI в одном месте — [`errno_of`].

pub mod mapped;
mod mounts;
mod perm;
pub(crate) mod create_new;
#[cfg(feature = "wp163-gpt-metadata")]
mod gpt_metadata;
mod root_volume;
#[cfg(feature = "wp163-root-observation")]
mod root_observation;

pub use root_volume::CloseError as ShutdownError;
use root_volume::{AccessError, Registry, RootVolume};

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::format;
use alloc::sync::Arc;
use alloc::string::String;
use alloc::vec::Vec;

use abi::sys::errno;
use abi::sys::open_flags::{O_ACCMODE, O_APPEND, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use abi::sys::seek::{SEEK_CUR, SEEK_END, SEEK_SET};
use fat::{BlockDevice, DurableBlockDevice, DirEntry, FatError, FatFs, FatTimestamp, Result as FatResult, VolumeStats};

use crate::ata::{self, AtaDisk};
use crate::ahci::{self, AhciDisk};
use crate::nvme::{self, NvmeDisk};
use crate::sync::{Mutex, Once};
use crate::virtio::{self, VirtioDisk};

/// WP13.1 Live/RAM: барьер нуля записей. Ставится в `init` из BootInfo
/// до выбора диска и никогда не снимается в этой загрузке (kexec флаг
/// сохраняет). Единственная точка записи на носитель в ядре — impl
/// BlockDevice для Disk ниже: FAT, Notes/shell, dump-резерв и паник-дамп
/// (raw_disk — та же копия Disk) ходят только через неё. Установщика в
/// ядре нет (WP16.2 не сделан); будущий обязан идти через тот же гейт.
static LIVE_RAM: AtomicBool = AtomicBool::new(false);
/// Сколько попыток записи барьер отклонил за загрузку.
static LIVE_DENIED_WRITES: AtomicU64 = AtomicU64::new(0);

pub fn live_ram() -> bool {
    LIVE_RAM.load(Ordering::Acquire)
}

pub fn live_denied_writes() -> u64 {
    LIVE_DENIED_WRITES.load(Ordering::Relaxed)
}

/// Отказ записи в Live/RAM: счётчик + журнал первых попыток (дальше —
/// только счётчик, чтобы fsck/дамп не залили serial).
fn deny_write(lba: u64, sectors: usize) -> FatError {
    let n = LIVE_DENIED_WRITES.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 8 {
        crate::log_warn!(
            "live-ram: write denied lba={} sectors={} attempt={} (EROFS, no disk writes in live mode)",
            lba, sectors, n
        );
    }
    FatError::ReadOnly
}

/// Блочное устройство под томом: ATA PIO, AHCI SATA, virtio-blk или NVMe.
#[derive(Clone, Copy)]
pub enum Disk {
    Ata(AtaDisk),
    Ahci(AhciDisk),
    Virtio(VirtioDisk),
    Nvme(NvmeDisk),
}

impl BlockDevice for Disk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> FatResult<()> {
        match self {
            Disk::Ata(d) => d.read_sector(lba, buf),
            Disk::Ahci(d) => d.read_sector(lba, buf),
            Disk::Virtio(d) => d.read_sector(lba, buf),
            Disk::Nvme(d) => d.read_sector(lba, buf),
        }
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> FatResult<()> {
        if live_ram() {
            return Err(deny_write(lba, 1));
        }
        match self {
            Disk::Ata(d) => d.write_sector(lba, buf),
            Disk::Ahci(d) => d.write_sector(lba, buf),
            Disk::Virtio(d) => d.write_sector(lba, buf),
            Disk::Nvme(d) => d.write_sector(lba, buf),
        }
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> FatResult<()> {
        match self {
            Disk::Ata(d) => d.read_sectors(lba, buf),
            Disk::Ahci(d) => d.read_sectors(lba, buf),
            Disk::Virtio(d) => d.read_sectors(lba, buf),
            Disk::Nvme(d) => d.read_sectors(lba, buf),
        }
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> FatResult<()> {
        if live_ram() {
            return Err(deny_write(lba, buf.len() / 512));
        }
        match self {
            Disk::Ata(d) => d.write_sectors(lba, buf),
            Disk::Ahci(d) => d.write_sectors(lba, buf),
            Disk::Virtio(d) => d.write_sectors(lba, buf),
            Disk::Nvme(d) => d.write_sectors(lba, buf),
        }
    }
    fn timestamp(&self) -> FatTimestamp {
        match self {
            Disk::Ata(d) => d.timestamp(),
            Disk::Ahci(d) => d.timestamp(),
            Disk::Virtio(d) => d.timestamp(),
            Disk::Nvme(d) => d.timestamp(),
        }
    }
}

impl DurableBlockDevice for Disk {
    fn flush_persistent(&mut self) -> FatResult<()> {
        if live_ram() {
            // Грязных данных быть не может: все записи отклонены выше.
            return Ok(());
        }
        match self {
            Disk::Ata(d) => d.flush_persistent(),
            Disk::Ahci(d) => d.flush_persistent(),
            Disk::Virtio(d) => d.flush_persistent(),
            Disk::Nvme(d) => d.flush_persistent(),
        }
    }
}

/// Диск, ограниченный одним GPT-разделом: все LBA относительны начала
/// раздела, выход за его границу — `EIO`, а не чтение соседнего слота,
/// DATA или BOOTCTRL. Без A/B-решения загрузчика корень — весь диск
/// (`whole`), прежнее поведение одного FAT-тома.
#[derive(Clone, Copy)]
pub struct PartitionDisk {
    disk: Disk,
    first_lba: u64,
    sectors: u64,
}

impl PartitionDisk {
    pub fn whole(disk: Disk) -> Self {
        Self { disk, first_lba: 0, sectors: u64::MAX }
    }
    pub fn partition(disk: Disk, first_lba: u64, last_lba: u64) -> Self {
        Self {
            disk,
            first_lba,
            sectors: last_lba.saturating_sub(first_lba).saturating_add(1),
        }
    }
    /// Внутренний диск для диагностики транспорта (не для сырых LBA).
    pub(crate) fn inner(self) -> Disk {
        self.disk
    }
    fn translate(&self, lba: u64, count: u64) -> FatResult<u64> {
        let end = lba.checked_add(count).ok_or(FatError::Io)?;
        if end > self.sectors {
            return Err(FatError::Io);
        }
        self.first_lba.checked_add(lba).ok_or(FatError::Io)
    }
}

impl BlockDevice for PartitionDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> FatResult<()> {
        let at = self.translate(lba, 1)?;
        self.disk.read_sector(at, buf)
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> FatResult<()> {
        let at = self.translate(lba, 1)?;
        self.disk.write_sector(at, buf)
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> FatResult<()> {
        let at = self.translate(lba, (buf.len() / 512) as u64)?;
        self.disk.read_sectors(at, buf)
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> FatResult<()> {
        let at = self.translate(lba, (buf.len() / 512) as u64)?;
        self.disk.write_sectors(at, buf)
    }
    fn timestamp(&self) -> FatTimestamp {
        self.disk.timestamp()
    }
}

impl DurableBlockDevice for PartitionDisk {
    fn flush_persistent(&mut self) -> FatResult<()> {
        self.disk.flush_persistent()
    }
}

#[cfg(feature = "volume-inventory")]
impl Disk {
    fn reported_lbas(self) -> Option<u64> {
        let n = match self {
            Disk::Ata(d) => d.reported_lbas(),
            Disk::Ahci(_) => ahci::reported_lbas(),
            Disk::Virtio(_) => virtio::reported_lbas(),
            Disk::Nvme(_) => nvme::reported_lbas(),
        };
        (n != 0).then_some(n)
    }
}

#[cfg(feature = "wp163-root-observation")]
impl Disk {
    fn root_endpoint(self) -> root_observation::Endpoint {
        use root_observation::Endpoint;
        match self {
            Disk::Ata(d) => Endpoint::Ata(d.legacy_target()),
            Disk::Ahci(d) => {
                let (abar, port) = d.selected_endpoint();
                Endpoint::Ahci(abar, port)
            }
            Disk::Virtio(d) => Endpoint::Virtio(d.selected_io_base()),
            Disk::Nvme(d) => {
                let (bar, nsid) = d.selected_endpoint();
                Endpoint::Nvme(bar, nsid)
            }
        }
    }
}

/// Смонтированный том.
pub type Volume = FatFs<PartitionDisk>;

static VOLUME: Mutex<RootVolume<PartitionDisk>> = Mutex::new("vfs", RootVolume::NotMounted);

impl Registry<PartitionDisk> for Mutex<RootVolume<PartitionDisk>> {
    fn locked<R>(&self, f: impl FnOnce(&mut RootVolume<PartitionDisk>) -> R) -> R {
        let mut guard = self.lock();
        f(&mut guard)
    }
}
/// WP3.3: копия дескриптора корневого раздела для записи дампа при
/// панике — без замка тома. LBA файла дампа относительны разделу, как и
/// этот дескриптор, поэтому на GPT-диске дамп не уезжает в чужой слот.
static RAW_DISK: Once<PartitionDisk> = Once::new();
/// Весь загрузочный диск: только для секторов BOOTCTRL (первый/последний
/// сектор раздела из BootSlotInfo), доступ ограничен функциями ниже.
static WHOLE_DISK: Once<Disk> = Once::new();
// Published once after the ordinary root mount succeeds. Reading it never
// acquires VOLUME, scans another device, or issues a read/write/flush command.
#[cfg(feature = "volume-inventory")]
static VOLUMES_TEXT: Once<String> = Once::new();

/// Предел открытых дескрипторов на задачу.
pub const MAX_FDS: usize = 24;

/// Перевод ошибки драйвера в номер errno из ABI.
pub fn errno_of(e: FatError) -> i64 {
    match e {
        FatError::Io | FatError::NotFat | FatError::Unsupported | FatError::Corrupted => errno::EIO,
        FatError::NotFound => errno::ENOENT,
        FatError::NotADirectory => errno::ENOTDIR,
        FatError::IsADirectory => errno::EISDIR,
        FatError::AlreadyExists => errno::EEXIST,
        FatError::NoSpace | FatError::DirectoryFull => errno::ENOSPC,
        FatError::InvalidName | FatError::InvalidPath => errno::EINVAL,
        FatError::NotEmpty => errno::ENOTEMPTY,
        FatError::ReadOnly => errno::EROFS,
    }
}

/// Находит диск (AHCI, затем virtio-blk, NVMe, иначе ATA PIO) и монтирует том.
/// Возвращает (описание диска, текст тома).
pub fn init() -> Result<(String, String), &'static str> {
    // WP13.1: барьер ставится до любого обращения к дискам. Выбор корня
    // прежний (AHCI > virtio > NVMe > ATA, НЕ загрузочное устройство):
    // в Live/RAM это безопасно именно потому, что записи запрещены все.
    if crate::boot_info().flags & abi::boot::BOOT_FLAG_LIVE_RAM != 0 {
        LIVE_RAM.store(true, Ordering::Release);
        crate::log_warn!(
            "live-ram: ON — root mounts read-only, all disk writes denied (EROFS)"
        );
    }
    // WP1.3: если есть AHCI-контроллер — используем его; WP6.3: затем virtio-blk;
    // WP6.4: затем NVMe; иначе ATA PIO.
    let disk: Disk = if ahci::init() > 0 {
        let d = ahci::disk().ok_or("no AHCI disk")?;
        // WP8.1: первое устройство на MSI.
        match ahci::enable_msi() {
            Ok((vendor, device)) => crate::log_ok!(
                "msi: AHCI {:04x}:{:04x} -> vector {:#x} on APIC {}",
                vendor,
                device,
                crate::interrupts::VECTOR_AHCI,
                crate::interrupts::apic::id()
            ),
            Err(e) => crate::log_warn!("msi: AHCI: {}", e),
        }
        Disk::Ahci(d)
    } else if virtio::init() > 0 {
        Disk::Virtio(virtio::disk().ok_or("no virtio-blk disk")?)
    } else if nvme::init() > 0 {
        Disk::Nvme(nvme::disk().ok_or("no NVMe disk")?)
    } else if ata::init() > 0 {
        let index = (0..4).find(|&i| ata::disk(i).is_some()).ok_or("no ATA disks found")?;
        let d = ata::disk(index).ok_or("no ATA disks found")?;
        Disk::Ata(d)
    } else {
        return Err("no storage device found");
    };
    let label = match disk {
        Disk::Ahci(_) => String::from("ahci0"),
        Disk::Virtio(_) => String::from("virtio0"),
        Disk::Nvme(_) => String::from("nvme0"),
        Disk::Ata(_) => String::from("ata0"),
    };
    WHOLE_DISK.call_once(|| disk);
    // A/B: корень — раздел слота, выбранного загрузчиком по BOOTCTRL;
    // без решения загрузчика — весь диск, как раньше.
    let slot = crate::boot_slot_info();
    let root_dev = match slot {
        Some(info) => PartitionDisk::partition(disk, info.root_first_lba, info.root_last_lba),
        None => PartitionDisk::whole(disk),
    };
    RAW_DISK.call_once(|| root_dev);
    #[cfg(not(feature = "volume-inventory"))]
    let mut fs = FatFs::mount(root_dev).map_err(|e| {
        #[cfg(feature = "wp163-gpt-metadata")]
        let e = gpt_metadata::preserve_mount_error(disk, e);
        e.as_str()
    })?;
    #[cfg(feature = "volume-inventory")]
    let (mut fs, inventory) =
        FatFs::mount_with_inventory(root_dev, disk.reported_lbas()).map_err(|e| {
            #[cfg(feature = "wp163-gpt-metadata")]
            let e = gpt_metadata::preserve_mount_error(disk, e);
            e.as_str()
        })?;
    if live_ram() {
        // WP13.1: ни fsck-ремонта, ни dirty-метки — только чтение состояния.
        if fs.is_dirty().map_err(|e| e.as_str())? {
            crate::log_warn!("live-ram: volume dirty; NOT checking/repairing (read-only)");
        }
    } else {
        // WP6.7: том, закрытый не чисто (паника, сброс питания), проверяем до работы.
        if fs.is_dirty().map_err(|e| e.as_str())? {
            crate::log_warn!("volume dirty: checking FAT");
            let report = fs.fsck_report().map_err(|e| e.as_str())?;
            fs.set_clean(true).map_err(|e| e.as_str())?;
            crate::log_ok!(
                "fsck: {} lost cluster(s) freed, {} cross-link(s) repaired, {} directory repair(s)",
                report.lost_freed, report.cross_links, report.dir_repairs
            );
        }
        // Том снова «в работе»: чистой метка станет только при выключении.
        fs.set_clean(false).map_err(|e| e.as_str())?;
    }
    let stats = fs.stats().map_err(|e| e.as_str())?;
    let slot_suffix = match slot {
        Some(info) => alloc::format!(
            " slot {} root lba {}..{}",
            if info.slot == 1 { "A" } else { "B" },
            info.root_first_lba,
            info.root_last_lba
        ),
        None => String::new(),
    };
    let text = alloc::format!(
        "{} volume '{}', {} B clusters, {} MiB free of {} MiB{}",
        if stats.fat_type == fat::FatType::Fat32 { "FAT32" } else { "FAT16" },
        fs.label(),
        stats.cluster_size,
        u64::from(stats.free_clusters) * u64::from(stats.cluster_size) / (1024 * 1024),
        u64::from(stats.total_clusters) * u64::from(stats.cluster_size) / (1024 * 1024),
        slot_suffix,
    );
    let installed = VOLUME.lock().install(fs);
    installed.map_err(|_uninstalled| "root volume already set")?;
    if let Some(info) = slot {
        mount_data_volume(disk, &info);
    }
    #[cfg(feature = "wp163-root-observation")]
    let root_endpoint = disk.root_endpoint();
    #[cfg(feature = "volume-inventory")]
    VOLUMES_TEXT.call_once(|| {
        let text = inventory.report(&label);
        // Same copied Disk that mounted the VOLUME, not the pre-mount
        // RAW_DISK witness. No other disk/partition is opened or read.
        #[cfg(feature = "wp163-root-observation")]
        let text = root_observation::append(text, root_endpoint, &inventory);
        text
    });
    Ok((label, text))
}

/// Монтирует `QAH-DATA` в `/data` при A/B-загрузке. Данные переживают
/// переключение слотов именно потому, что раздел не принадлежит ни
/// одному слоту. Ошибка не фатальна для корня, но называется честно:
/// `/data` тогда остаётся каталогом корневого слота.
fn mount_data_volume(disk: Disk, info: &abi::boot::BootSlotInfo) {
    if info.data_first_lba == 0 {
        crate::log_warn!("boot-slot: no QAH-DATA partition; /data is on the root slot");
        return;
    }
    let _ = mkdir("/", "/data");
    match stat("/", "/data") {
        Ok(entry) if entry.is_dir() => {}
        _ => {
            crate::log_warn!("boot-slot: /data is not a directory on the root slot; QAH-DATA not mounted");
            return;
        }
    }
    let dev = mounts::MountDisk::Part(PartitionDisk::partition(
        disk,
        info.data_first_lba,
        info.data_last_lba,
    ));
    let mut fs = match FatFs::mount(dev) {
        Ok(fs) => fs,
        Err(e) => {
            crate::log_warn!("boot-slot: QAH-DATA mount failed: {}", e.as_str());
            return;
        }
    };
    if live_ram() {
        if fs.is_dirty().unwrap_or(false) {
            crate::log_warn!("live-ram: QAH-DATA dirty; NOT checking/repairing (read-only)");
        }
    } else {
        if fs.is_dirty().unwrap_or(false) {
            crate::log_warn!("QAH-DATA dirty: checking FAT");
            match fs.fsck_report() {
                Ok(report) => crate::log_ok!(
                    "fsck /data: {} lost cluster(s) freed, {} cross-link(s) repaired, {} directory repair(s)",
                    report.lost_freed, report.cross_links, report.dir_repairs
                ),
                Err(e) => crate::log_warn!("fsck /data failed: {}", e.as_str()),
            }
        }
        let _ = fs.set_clean(false);
    }
    match mounts::mount_prepared("/data", "QAH-DATA", fs) {
        Ok(line) => crate::log_ok!(
            "{} lba {}..{}",
            line,
            info.data_first_lba,
            info.data_last_lba
        ),
        Err(e) => crate::log_warn!("boot-slot: /data mount refused: errno {e}"),
    }
}

/// Сектор BOOTCTRL по абсолютному LBA. Доступ ограничен первым и
/// последним сектором раздела из BootSlotInfo: ядро не получает сырого
/// доступа ко всему диску ради записи состояния загрузки.
fn bootctrl_lba_ok(lba: u64) -> bool {
    crate::boot_slot_info().is_some_and(|info| {
        lba == info.bootctrl_first_lba || lba == info.bootctrl_last_lba
    })
}

pub fn bootctrl_read_sector(lba: u64, buf: &mut [u8; 512]) -> Result<(), i64> {
    if !bootctrl_lba_ok(lba) {
        return Err(errno::EINVAL);
    }
    let mut disk = WHOLE_DISK.get().copied().ok_or(errno::ENODEV)?;
    disk.read_sector(lba, buf).map_err(errno_of)
}

pub fn bootctrl_write_sector(lba: u64, buf: &[u8; 512]) -> Result<(), i64> {
    if !bootctrl_lba_ok(lba) {
        return Err(errno::EINVAL);
    }
    let mut disk = WHOLE_DISK.get().copied().ok_or(errno::ENODEV)?;
    // Live/RAM барьер — внутри Disk::write_sector (EROFS).
    disk.write_sector(lba, buf).map_err(errno_of)
}

pub fn bootctrl_flush() -> Result<(), i64> {
    let mut disk = WHOLE_DISK.get().copied().ok_or(errno::ENODEV)?;
    disk.flush_persistent().map_err(errno_of)
}

/// WP3.3: блочное устройство тома для сырой записи (путь паники; без замков).
pub fn raw_disk() -> Option<PartitionDisk> {
    RAW_DISK.get().copied()
}

/// WP3.3: LBA секторов данных файла (см. `FatFs::file_sectors`).
pub fn file_sectors(cwd: &str, path: &str) -> Result<Vec<u64>, i64> {
    let abs = resolve(cwd, path);
    with_volume(|fs| {
        let entry = fs.lookup(&abs).map_err(errno_of)?;
        fs.file_sectors(&entry).map_err(errno_of)
    })
}

/// WP6.2: замер чтения диска: `total` байт многосекторными запросами по
/// 64 КиБ и 64 КиБ по одному сектору. Возвращает (мс много-, мс односекторного).
pub fn disk_bench(total: usize) -> Result<(u64, u64), i64> {
    with_volume(|fs| {
        let dev = fs.device();
        let mut buf = alloc::vec![0u8; 64 * 1024];
        let t0 = crate::time::uptime_ms();
        for i in 0..total / buf.len() {
            dev.read_sectors((i * buf.len() / 512) as u64, &mut buf).map_err(errno_of)?;
        }
        let multi = crate::time::uptime_ms() - t0;
        let mut sector = [0u8; 512];
        let t1 = crate::time::uptime_ms();
        for lba in 0..(64 * 1024 / 512) as u64 {
            dev.read_sector(lba, &mut sector).map_err(errno_of)?;
        }
        Ok((multi, crate::time::uptime_ms() - t1))
    })
}

/// 15.5 row12: диагностика и счётчики активного накопителя для `storage`.
pub fn storage_report() -> String {
    let Some(disk) = raw_disk().map(|d| d.inner()) else { return String::from("storage: no disk"); };
    match disk {
        Disk::Ahci(_) => { let st = ahci::stats(); format!(
            "storage: ahci0 port {} sectors {} cmds {} read-sectors {} write-sectors {} max-sectors-per-cmd {} flushes {} errors {} irq-waits {} irqs {}",
            st.port, st.sectors, st.cmds, st.read_sectors, st.write_sectors,
            st.max_sectors, st.flushes, st.errors, st.irq_waits, st.irqs) }
        Disk::Virtio(_) => { let st = virtio::stats(); format!(
            "storage: virtio0 legacy queue {} sectors {} reqs {} read-sectors {} write-sectors {} max-sectors-per-req {} flushes {} errors {} irq-waits {} irqs {} flush-feature {} irq {} host-features {:#x}",
            st.queue, st.sectors, st.reqs, st.read_sectors, st.write_sectors,
            st.max_sectors, st.flushes, st.errors, st.irq_waits, st.irqs,
            st.flush, if st.irq_on { "msi-x" } else { "polling" }, st.host_features) }
        Disk::Nvme(_) => { let st = nvme::stats();
            let diag = nvme::diag().map(|d| {
                let trim = |b: &[u8]| String::from(core::str::from_utf8(b).unwrap_or("?").trim());
                format!(" model '{}' serial '{}' fw '{}' vid {:#06x} mdts {} oacs {:#x} sqes {:#x} cqes {:#x} namespaces {} ns1-capacity {} ns1-used {} nlbaf {} flbas {}",
                    trim(&d.model), trim(&d.serial), trim(&d.firmware), d.vid, d.mdts,
                    d.oacs, d.sqes, d.cqes, d.namespaces, d.ns_capacity, d.ns_used,
                    d.nlbaf, d.flbas)
            }).unwrap_or_default();
            format!(
            "storage: nvme0 ns1 sectors {} cmds {} read-sectors {} write-sectors {} max-sectors-per-cmd {} flushes {} errors {} irq-waits {} irqs {} irq {}{}",
            st.sectors, st.cmds, st.read_sectors, st.write_sectors, st.max_sectors,
            st.flushes, st.errors, st.irq_waits, st.irqs,
            if st.irq_on { "msi-x" } else { "polling" }, diag) }
        Disk::Ata(_) => String::from("storage: ata0 (PIO fallback, no counters)"),
    }
}

fn storage_capacity(disk: Disk) -> u64 {
    match disk {
        Disk::Ahci(_) => ahci::stats().sectors,
        Disk::Virtio(_) => virtio::capacity_sectors(),
        Disk::Nvme(_) => nvme::capacity_sectors(),
        Disk::Ata(_) => 0,
    }
}
fn storage_transport(disk: Disk) -> &'static str {
    match disk { Disk::Ahci(_) => "ahci", Disk::Virtio(_) => "virtio",
        Disk::Nvme(_) => "nvme", Disk::Ata(_) => "ata" }
}
/// (max-sectors, irq-waits, flushes, errors) активного драйвера.
fn storage_counters(disk: Disk) -> (u64, u64, u64, u64) {
    match disk {
        Disk::Ahci(_) => { let s = ahci::stats(); (s.max_sectors, s.irq_waits, s.flushes, s.errors) }
        Disk::Virtio(_) => { let s = virtio::stats(); (s.max_sectors, s.irq_waits, s.flushes, s.errors) }
        Disk::Nvme(_) => { let s = nvme::stats(); (s.max_sectors, s.irq_waits, s.flushes, s.errors) }
        Disk::Ata(_) => (0, 0, 0, 0),
    }
}

/// 15.5 row12: матрица накопителя в госте на одноразовом образе смоука:
/// большой файл (1 МиБ) запись -> sync/FLUSH -> чтение через ФС -> холодное
/// сырое чтение секторов файла мимо кэша FAT -> ошибки чтения/записи за
/// концом диска. Файл удаляется, том снова sync-ится.
pub fn storage_test() -> Result<String, i64> {
    if live_ram() { return Err(errno::EROFS); }
    let disk = raw_disk().map(|d| d.inner()).ok_or(errno::EIO)?;
    let transport = storage_transport(disk);
    let (_, irq0, flush0, err0) = storage_counters(disk);
    const SIZE: usize = 1024 * 1024;
    let mut data = alloc::vec![0u8; SIZE];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i as u32).wrapping_mul(31) ^ (i as u32 >> 8) ^ 0x5A) as u8;
    }
    let fnv = |bytes: &[u8]| bytes.iter().fold(0xcbf29ce484222325u64,
        |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3));
    let want = fnv(&data);
    write_file("/", "/big155.bin", &data, false)?;
    sync()?;
    let back = read_all("/", "/big155.bin")?;
    if back.len() != SIZE || fnv(&back) != want { return Err(errno::EIO); }
    // Холодное чтение: сырые секторы файла напрямую с устройства, мимо
    // кэша FAT (кэш мог отдать копию из RAM и ничего не доказать о диске).
    let sectors = file_sectors("/", "/big155.bin")?;
    if sectors.len() * 512 < SIZE { return Err(errno::EIO); }
    let mut raw = raw_disk().ok_or(errno::EIO)?;
    let mut cold = alloc::vec![0u8; sectors.len() * 512];
    let mut at = 0usize;
    while at < sectors.len() {
        let mut run = 1usize;
        while at + run < sectors.len() && run < 128
            && sectors[at + run] == sectors[at] + run as u64 { run += 1; }
        raw.read_sectors(sectors[at], &mut cold[at * 512..(at + run) * 512])
            .map_err(errno_of)?;
        at += run;
    }
    if fnv(&cold[..SIZE]) != want { return Err(errno::EIO); }
    // Ошибки: чтение и запись за концом диска обязаны отказать, а не
    // молча succeed/завернуть LBA. Образ смоука одноразовый.
    let capacity = storage_capacity(disk);
    // LBA на границе LBA48: запись сразу за концом raw-образа QEMU может
    // «расширить» файл на хосте вместо ошибки (AHCI), поэтому проверяем
    // заведомо недостижимый LBA, который обязан отклонить любой транспорт.
    let far = (1u64 << 48) - 1;
    let mut sector = [0u8; 512];
    let read_err = capacity > 0 && capacity < far && raw.read_sector(far, &mut sector).is_err();
    let write_err = capacity > 0 && capacity < far && raw.write_sector(far, &[0xA5; 512]).is_err();
    // Файл остаётся: `storage check` после холодной перезагрузки доказывает
    // сохранность после FLUSH и удаляет его.
    let (max_sectors, irq1, flush1, err1) = storage_counters(disk);
    if !read_err || !write_err { return Err(errno::EIO); }
    Ok(format!(
        "storage test: {} {} bytes write+flush+read+cold-raw ok fnv {:#018x} max-sectors-per-req {} irq-waits-delta {} flushes-delta {} errors-delta {} out-of-range read/write rejected",
        transport, SIZE, want, max_sectors, irq1 - irq0, flush1 - flush0, err1 - err0))
}

/// 15.5 row12: проверка файла `storage test` после холодной перезагрузки:
/// чтение через ФС и сырое чтение секторов, затем удаление и sync.
pub fn storage_check() -> Result<String, i64> {
    if live_ram() { return Err(errno::EROFS); }
    let disk = raw_disk().map(|d| d.inner()).ok_or(errno::EIO)?;
    const SIZE: usize = 1024 * 1024;
    let mut data = alloc::vec![0u8; SIZE];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i as u32).wrapping_mul(31) ^ (i as u32 >> 8) ^ 0x5A) as u8;
    }
    let fnv = |bytes: &[u8]| bytes.iter().fold(0xcbf29ce484222325u64,
        |h, &b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3));
    let want = fnv(&data);
    let back = read_all("/", "/big155.bin")?;
    if back.len() != SIZE || fnv(&back) != want { return Err(errno::EIO); }
    let sectors = file_sectors("/", "/big155.bin")?;
    let mut raw = raw_disk().ok_or(errno::EIO)?;
    let mut cold = alloc::vec![0u8; sectors.len() * 512];
    let mut at = 0usize;
    while at < sectors.len() {
        let mut run = 1usize;
        while at + run < sectors.len() && run < 128
            && sectors[at + run] == sectors[at] + run as u64 { run += 1; }
        raw.read_sectors(sectors[at], &mut cold[at * 512..(at + run) * 512])
            .map_err(errno_of)?;
        at += run;
    }
    if cold.len() < SIZE || fnv(&cold[..SIZE]) != want { return Err(errno::EIO); }
    unlink("/", "/big155.bin")?;
    sync()?;
    Ok(format!("storage check: {} cold-boot file ok fnv {:#018x}",
        storage_transport(disk), want))
}

/// WP9.8a: создаёт/пересоздаёт файл резерва заданного размера без записи
/// данных (кластеры выделены, содержимое не определено — см. fat preallocate).
pub fn reserve_file(cwd: &str, path: &str, size: u32) -> Result<(), i64> {
    let abs = resolve(cwd, path);
    with_volume(|fs| {
        mapped::reap_orphans(fs);
        let mut entry = fs.open_or_create(&abs, true).map_err(errno_of)?;
        fs.preallocate(&mut entry, size).map_err(errno_of)?;
        if let Some(obj) = mapped::live_object(&entry) {
            obj.note(&entry);
        }
        Ok(())
    })
}

/// WP9.8a: выбрасывает кэш данных тома для диапазона секторов, переписанных
/// напрямую мимо ФС (резерв дампа при init).
pub fn invalidate_disk_range(lba: u64, sectors: usize) -> Result<(), i64> {
    with_volume(|fs| {
        fs.invalidate_data_range(lba, sectors);
        Ok(())
    })
}

/// Выполняет `f` над томом.
pub fn with_volume<R>(f: impl FnOnce(&mut Volume) -> Result<R, i64>) -> Result<R, i64> {
    let mut guard = VOLUME.lock();
    let fs = guard.ordinary().map_err(|e| match e {
        AccessError::NotMounted => errno::EIO,
        AccessError::Unavailable => errno::EBUSY,
    })?;
    f(fs)
}

/// Абсолютный нормализованный путь из `cwd` и относительного `path`.
pub fn resolve(cwd: &str, path: &str) -> String {
    let joined = if path.starts_with('/') {
        String::from(path)
    } else {
        let mut s = String::from(cwd);
        if !s.ends_with('/') {
            s.push('/');
        }
        s.push_str(path);
        s
    };
    let mut parts: Vec<&str> = Vec::new();
    for comp in joined.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = String::from("/");
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(p);
    }
    out
}

/// WP6.5: псевдофайлы `/dev` и `/proc` живут не на FAT, а обслуживаются самим VFS.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pseudo {
    Null,
    Zero,
    Full,
    Urandom,
    Meminfo,
    Tasks,
    Kaslr,
    Interrupts,
    #[cfg(feature = "volume-inventory")]
    Volumes,
    Mounts,
}

impl Pseudo {
    /// Имя псевдофайла в каталоге.
    fn name(self) -> &'static str {
        match self {
            Pseudo::Null => "null",
            Pseudo::Zero => "zero",
            Pseudo::Full => "full",
            Pseudo::Urandom => "urandom",
            Pseudo::Meminfo => "meminfo",
            Pseudo::Tasks => "tasks",
            Pseudo::Kaslr => "kaslr",
            Pseudo::Interrupts => "interrupts",
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => "volumes",
            Pseudo::Mounts => "mounts",
        }
    }

    /// Содержимое псевдофайла; `None` — бесконечный поток (`/dev/zero`) или пустота
    /// (`/dev/null`).
    fn content(self) -> Option<String> {
        match self {
            Pseudo::Meminfo => Some(proc_meminfo()),
            Pseudo::Tasks => Some(proc_tasks()),
            Pseudo::Kaslr => Some(crate::kaslr::proc_text()),
            Pseudo::Interrupts => Some(crate::interrupts::proc_interrupts()),
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Some(String::from(proc_volumes())),
            Pseudo::Mounts => Some(proc_mounts()),
            Pseudo::Null | Pseudo::Zero | Pseudo::Full | Pseudo::Urandom => None,
        }
    }

    /// Размер для `stat`/`open`: у `/proc` он равен длине снимка, у `/dev` — ноль.
    fn size(self) -> u32 {
        #[cfg(feature = "volume-inventory")]
        if self == Pseudo::Volumes {
            return proc_volumes().len() as u32;
        }
        if self == Pseudo::Mounts {
            return proc_mounts().len() as u32;
        }
        self.content().map_or(0, |c| c.len()) as u32
    }
}

/// Псевдофайл по абсолютному пути.
fn pseudo_of(abs: &str) -> Option<Pseudo> {
    #[cfg(feature = "volume-inventory")]
    if is_volumes_path(abs) {
        return Some(Pseudo::Volumes);
    }
    Some(match abs {
        "/dev/null" => Pseudo::Null,
        "/dev/zero" => Pseudo::Zero,
        "/dev/full" => Pseudo::Full,
        "/dev/urandom" => Pseudo::Urandom,
        "/proc/meminfo" => Pseudo::Meminfo,
        "/proc/tasks" => Pseudo::Tasks,
        "/proc/kaslr" => Pseudo::Kaslr,
        "/proc/mounts" => Pseudo::Mounts,
        "/proc/interrupts" => Pseudo::Interrupts,
        _ => return None,
    })
}

#[cfg(feature = "volume-inventory")]
fn is_volumes_path(abs: &str) -> bool {
    // Match FAT case folding too, so no alternate spelling can fall through
    // and mutate a shadow regular file at this reserved pseudo-path.
    abs.eq_ignore_ascii_case("/proc/volumes")
}

#[cfg(feature = "volume-inventory")]
fn proc_volumes() -> &'static str {
    VOLUMES_TEXT.get().map_or("Volumes: root mount unavailable; no devices scanned\n", String::as_str)
}

/// Путь внутри зарезервированных псевдокаталогов `/dev` и `/proc` (регистр
/// не важен, как у FAT): неизвестные имена там не падают на корневой том и
/// не создают теневых файлов.
fn pseudo_namespace(abs: &str) -> bool {
    let lower = abs.to_ascii_lowercase();
    lower == "/dev" || lower.starts_with("/dev/") || lower == "/proc" || lower.starts_with("/proc/")
}

/// Таблица монтирования текстом (`/proc/mounts`, shell `mount`): корень,
/// псевдофайловые системы и дополнительные тома. Права: `/proc` только
/// чтение, `/dev` — устройства с собственной семантикой каждого файла.
pub fn proc_mounts() -> String {
    let mut text = String::from("/ root fat rw\n/dev devfs rw\n/proc procfs ro\n");
    for (point, source, label) in mounts::list() {
        let kind = if source == "ram" { "fat16" } else { "fat" };
        text.push_str(&format!("{point} {source} {kind} rw ({label})\n"));
    }
    text
}

/// Запись каталога для псевдофайла или псевдокаталога.
fn pseudo_entry(name: &str, dir: bool, size: u32) -> DirEntry {
    let mut short_name = [b' '; 11];
    for (slot, b) in short_name.iter_mut().zip(name.bytes()) {
        *slot = b.to_ascii_uppercase();
    }
    DirEntry {
        name: String::from(name),
        short_name,
        attr: if dir { fat::ATTR_DIRECTORY } else { fat::ATTR_ARCHIVE },
        first_cluster: 0,
        size,
        modified: FatTimestamp::new(2026, 1, 1, 0, 0, 0),
        pos: None,
        lfn_positions: Vec::new(),
    }
}

/// Запись каталога для существующего псевдопути (`/dev`, `/proc` и их файлы).
fn pseudo_stat(abs: &str) -> Option<DirEntry> {
    if abs == "/dev" {
        return Some(pseudo_entry("dev", true, 0));
    }
    if abs == "/proc" {
        return Some(pseudo_entry("proc", true, 0));
    }
    pseudo_of(abs).map(|p| pseudo_entry(p.name(), false, p.size()))
}

/// Содержимое `/proc/meminfo` из счётчиков аллокатора фреймов.
fn proc_meminfo() -> String {
    let f = crate::memory::frame::stats();
    let kib = |frames: u64| frames * (crate::memory::PAGE_SIZE / 1024);
    format!(
        "MemTotal: {} kB\nMemFree: {} kB\nMemUsed: {} kB\n",
        kib(f.usable),
        kib(f.free),
        kib(f.usable.saturating_sub(f.free))
    )
}

/// Содержимое `/proc/tasks` из снимка планировщика.
fn proc_tasks() -> String {
    let tasks = crate::scheduler::snapshot();
    let mut s = String::from("pid ppid cpu state ticks name\n");
    for t in tasks.iter() {
        s.push_str(&format!(
            "{} {} {} {} {} {}\n",
            t.pid,
            t.parent,
            t.home_cpu,
            t.state.label(),
            t.cpu_ticks,
            t.name
        ));
    }
    s
}

/// Открытый файл: запись каталога, позиция и флаги. Для файла
/// дополнительного тома `mount` — id тома таблицы монтирования; клон
/// берёт ещё одну ссылку тома, уничтожение — снимает, поэтому
/// размонтирование с открытым файлом честно получает `EBUSY`.
pub struct OpenFile {
    pub entry: DirEntry,
    pub pos: u64,
    pub flags: u64,
    /// WP6.5: псевдофайл `/dev`/`/proc`, обслуживаемый VFS без диска.
    pub pseudo: Option<Pseudo>,
    /// 15.5 строка 3: идентичность открытого файла; переживает unlink.
    /// `None` у псевдофайлов и файлов дополнительных томов (объекты и
    /// общие страницы живут только на корне).
    pub object: Option<Arc<mapped::FileObject>>,
    /// Том таблицы монтирования; `None` — корень или псевдофайл.
    pub mount: Option<u32>,
    /// 15.5 строка 11: это `/crash.dmp` корня (сырая RAM). Гейт не только
    /// на open: fd, открытый root и унаследованный через fork+setuid,
    /// не должен читаться/писаться/ммапиться не-root владельцем.
    pub crash_dump: bool,
}

impl Clone for OpenFile {
    fn clone(&self) -> Self {
        if let Some(id) = self.mount {
            mounts::add_ref(id);
        }
        OpenFile {
            entry: self.entry.clone(),
            pos: self.pos,
            flags: self.flags,
            pseudo: self.pseudo,
            object: self.object.clone(),
            mount: self.mount,
            crash_dump: self.crash_dump,
        }
    }
}

impl Drop for OpenFile {
    fn drop(&mut self) {
        if let Some(id) = self.mount {
            mounts::drop_ref(id);
        }
    }
}

/// Дескриптор: стандартный поток, файл, UDP-сокет или конец канала.
/// Внимание (WP6.6, 15.5 строка 6): уничтожение `Pipe`/сокета будит
/// ждущих и берёт замок планировщика — не уничтожать дескрипторы под
/// `scheduler::with_current`.
#[derive(Clone)]
pub enum Handle {
    Stdin,
    Stdout,
    Stderr,
    File(OpenFile),
    /// WP1.4 + 15.5 строка 6: UDP-сокет со счётчиком ссылок дескрипторов.
    Socket(crate::net::socket::SocketEnd),
    /// WP7.1 + 15.5 строка 6: TCP-соединение со счётчиком ссылок.
    Stream(crate::net::tcp::StreamEnd),
    /// WP6.6: конец канала.
    Pipe(crate::pipe::PipeEnd),
}

/// Таблица дескрипторов задачи.
#[derive(Clone)]
pub struct FileTable {
    slots: Vec<Option<Handle>>,
}

impl FileTable {
    /// Пустая таблица (у завершившейся задачи).
    pub fn empty() -> Self {
        FileTable { slots: Vec::new() }
    }

    /// Таблица с stdin/stdout/stderr под номерами 0/1/2.
    pub fn new_std() -> Self {
        FileTable { slots: alloc::vec![Some(Handle::Stdin), Some(Handle::Stdout), Some(Handle::Stderr)] }
    }

    /// Дескриптор по номеру.
    pub fn get(&self, fd: u64) -> Option<&Handle> {
        self.slots.get(fd as usize)?.as_ref()
    }

    /// Изымает дескриптор (для операций без удержания замка планировщика).
    pub fn take(&mut self, fd: u64) -> Result<Handle, i64> {
        self.slots.get_mut(fd as usize).and_then(Option::take).ok_or(errno::EBADF)
    }

    /// Возвращает изъятый дескриптор на место.
    pub fn put_back(&mut self, fd: u64, handle: Handle) {
        if let Some(slot) = self.slots.get_mut(fd as usize) {
            *slot = Some(handle);
        }
    }

    /// WP6.6: число свободных номеров (до предела `MAX_FDS`).
    pub fn free_slots(&self) -> usize {
        self.slots.iter().filter(|s| s.is_none()).count() + MAX_FDS.saturating_sub(self.slots.len())
    }

    /// WP6.6: ставит дескриптор под номер `fd` (dup2). Возвращает прежний —
    /// уничтожать его вызывающий обязан вне замка планировщика.
    pub fn set(&mut self, fd: u64, handle: Handle) -> Result<Option<Handle>, i64> {
        let fd = fd as usize;
        if fd >= MAX_FDS {
            return Err(errno::EBADF);
        }
        if self.slots.len() <= fd {
            self.slots.resize_with(fd + 1, || None);
        }
        Ok(self.slots[fd].replace(handle))
    }

    /// Занимает наименьший свободный дескриптор.
    pub fn insert(&mut self, h: Handle) -> Result<u64, i64> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(h);
                return Ok(i as u64);
            }
        }
        if self.slots.len() >= MAX_FDS {
            return Err(errno::EMFILE);
        }
        self.slots.push(Some(h));
        Ok((self.slots.len() - 1) as u64)
    }
}

/// Снимает PTE за EOF после усечения (вне мьютекса тома: zap берёт SCHED).
fn scheduler_zap(obj: &mapped::FileObject) {
    crate::scheduler::zap_mapped(obj.id, mapped::first_page_past_eof(obj.size()));
}

/// Открытие на конкретном томе (корень или таблица монтирования).
/// Объект открытого файла (строка 3) создаётся только на корне: ключ
/// реестра — позиция записи каталога, у дополнительного тома она могла
/// бы совпасть с корневой, а общие страницы читаются через корневой том.
/// Возвращает файл и объект усечённого отображённого файла: вызывающий
/// снимает PTE за EOF после освобождения мьютекса тома.
fn open_on<D: BlockDevice>(
    fs: &mut FatFs<D>,
    abs: &str,
    flags: u64,
    mount: Option<u32>,
    crash_dump: bool,
) -> Result<(OpenFile, Option<Arc<mapped::FileObject>>), i64> {
    let mut entry = match fs.lookup(abs) {
        Ok(e) => {
            // WP10.6.4: доступ по accmode (O_TRUNC при записи покрыт
            // битом записи; O_RDONLY|O_TRUNC усечения не делает).
            // Каталог отсекается ниже EISDIR, как раньше.
            if !e.is_dir() {
                let want = match flags & O_ACCMODE {
                    O_RDONLY => abi::permdb::ACCESS_READ,
                    O_WRONLY => abi::permdb::ACCESS_WRITE,
                    _ => abi::permdb::ACCESS_READ | abi::permdb::ACCESS_WRITE,
                };
                if mount.is_none() {
                    perm::check(fs, abs, false, want)?;
                } else {
                    perm::check_mount_default(false, want)?;
                }
            }
            e
        }
        Err(FatError::NotFound) if flags & O_CREAT != 0 => {
            // WP10.6.4: создание — запись+исполнение на родителе.
            if mount.is_none() {
                perm::check_parent_write(fs, abs)?;
            } else {
                perm::check_mount_default(
                    true,
                    abi::permdb::ACCESS_WRITE | abi::permdb::ACCESS_EXEC,
                )?;
            }
            let created = fs.create(abs, false).map_err(errno_of)?;
            // WP10.6.3: запись владельца создателя; не удалось записать
            // (битая база/нет места) — создание откатывается целиком,
            // чтобы файл не жил под чужой старой записью того же пути.
            if mount.is_none() {
                if let Err(e) = perm::record_create(fs, abs, false) {
                    let _ = fs.remove(abs);
                    return Err(e);
                }
            }
            created
        }
        Err(e) => return Err(errno_of(e)),
    };
    if entry.is_dir() {
        return Err(errno::EISDIR);
    }
    let object = if mount.is_none() { mapped::object_for(&entry) } else { None };
    let mut truncated = None;
    if flags & O_TRUNC != 0 && flags & O_ACCMODE != O_RDONLY {
        // Строка 3: усечение отображённого файла разрешено (не EBUSY).
        fs.truncate(&mut entry, 0).map_err(errno_of)?;
        if let Some(obj) = &object {
            mapped::note_truncate(obj, &entry);
            truncated = Some(obj.clone());
        }
    }
    let pos = if flags & O_APPEND != 0 { u64::from(entry.size) } else { 0 };
    Ok((OpenFile { entry, pos, flags, pseudo: None, object, mount, crash_dump }, truncated))
}

/// 15.5 строка 11: `/crash.dmp` содержит сырую RAM с возможными
/// секретами процессов. dumpcat уже root-only (WP10.6.2), но сам файл
/// нельзя читать/писать/удалять в обход него: не-root вызывающий
/// получает EPERM на open/unlink (FAT регистронезависима — сверка тоже).
/// Ранняя загрузка без планировщика (`current_uid() == None`) — доверенный
/// контекст ядра, ring-3 всегда имеет задачу и обойти гейт не может.
/// Общие права на файлы — WP10.6.4, здесь только чувствительный дамп.
fn crash_dump_denied(abs: &str) -> bool {
    abs.eq_ignore_ascii_case("/crash.dmp")
        && crate::scheduler::current_uid().is_some_and(|uid| uid != 0)
}

/// WP10.6.3: файл базы владельцев не-root недоступен вовсе (иначе
/// запись владельца подделывалась бы прямой правкой базы). Root
/// касаться может (чтение/ремонт/сброс битой базы), но касание на
/// запись сбрасывает кэш базы — см. `perm::invalidate`.
fn perm_db_denied(abs: &str) -> bool {
    perm::is_db_path(abs)
        && crate::scheduler::current_uid().is_some_and(|uid| uid != 0)
}

/// Открывает файл по пути относительно `cwd`.
pub fn open(cwd: &str, path: &str, flags: u64) -> Result<OpenFile, i64> {
    let abs = resolve(cwd, path);
    if crash_dump_denied(&abs) || perm_db_denied(&abs) {
        return Err(errno::EPERM);
    }
    if perm::is_db_path(&abs) && flags & O_ACCMODE != O_RDONLY {
        perm::invalidate();
    }
    if let Some(p) = pseudo_of(&abs) {
        // Права /proc: только чтение, без O_CREAT/O_TRUNC и записи.
        // Устройства /dev открываются по своей семантике файла.
        let proc_file = abs.starts_with("/proc/");
        if proc_file && flags != O_RDONLY {
            return Err(errno::EPERM);
        }
        #[cfg(feature = "volume-inventory")]
        if p == Pseudo::Volumes && flags != O_RDONLY {
            return Err(errno::EPERM);
        }
        let entry = pseudo_entry(p.name(), false, p.size());
        return Ok(OpenFile { entry, pos: 0, flags, pseudo: Some(p), object: None, mount: None, crash_dump: false });
    }
    if pseudo_namespace(&abs) {
        return Err(errno::ENOENT);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount_ref(id, |fs| {
            open_on(fs, &inner, flags, Some(id), false).map(|(of, _)| of)
        });
    }
    // Строка 3: усечение отображённого файла разрешено; после
    // освобождения тома снимаем PTE за новым EOF во всех задачах.
    let crash_dump = abs.eq_ignore_ascii_case("/crash.dmp");
    let result = with_volume(|fs| {
        mapped::reap_orphans(fs);
        perm::check_ancestors(fs, &abs)?;
        open_on(fs, &abs, flags, None, crash_dump)
    });
    match result {
        Ok((of, truncated)) => {
            if let Some(obj) = &truncated {
                scheduler_zap(obj);
            }
            Ok(of)
        }
        Err(e) => Err(e),
    }
}

/// Читает из файла с текущей позиции.
pub fn read(of: &mut OpenFile, buf: &mut [u8]) -> Result<usize, i64> {
    if of.flags & O_ACCMODE == O_WRONLY {
        return Err(errno::EBADF);
    }
    if of.crash_dump && crate::scheduler::current_uid().is_some_and(|uid| uid != 0) {
        return Err(errno::EPERM);
    }
    if let Some(p) = of.pseudo {
        let n = match p {
            Pseudo::Null => 0,
            Pseudo::Zero | Pseudo::Full => {
                buf.fill(0);
                buf.len()
            }
            Pseudo::Urandom => {
                for chunk in buf.chunks_mut(8) {
                    let bytes = crate::aslr::random_u64().to_le_bytes();
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
                buf.len()
            }
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => {
                let content = proc_volumes().as_bytes();
                let start = usize::try_from(of.pos).unwrap_or(usize::MAX).min(content.len());
                let n = buf.len().min(content.len() - start);
                buf[..n].copy_from_slice(&content[start..start + n]);
                n
            }
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr | Pseudo::Mounts | Pseudo::Interrupts => {
                let content = p.content().unwrap_or_default();
                let start = usize::try_from(of.pos).unwrap_or(usize::MAX).min(content.len());
                let data = &content.as_bytes()[start..];
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                n
            }
        };
        of.pos = of.pos.saturating_add(n as u64);
        return Ok(n);
    }
    if let Some(id) = of.mount {
        let n = mounts::with_mount(id, |fs| {
            if let Ok(fresh) = fs.refresh(&of.entry) {
                of.entry = fresh;
            }
            fs.read_file(&of.entry, of.pos, buf).map_err(errno_of)
        })?;
        of.pos = of.pos.saturating_add(n as u64);
        return Ok(n);
    }
    let n = with_volume(|fs| {
        mapped::reap_orphans(fs);
        if let Some(obj) = &of.object {
            of.entry = mapped::fresh_entry(fs, obj)?;
        } else if let Ok(fresh) = fs.refresh(&of.entry) {
            of.entry = fresh;
        }
        let n = fs.read_file(&of.entry, of.pos, buf).map_err(errno_of)?;
        if let Some(obj) = &of.object {
            mapped::overlay(obj, of.pos, &mut buf[..n]);
        }
        Ok(n)
    })?;
    of.pos += n as u64;
    Ok(n)
}

/// Пишет в файл с текущей позиции (или в конец при O_APPEND).
pub fn write(of: &mut OpenFile, data: &[u8]) -> Result<usize, i64> {
    if of.flags & O_ACCMODE == O_RDONLY {
        return Err(errno::EBADF);
    }
    if of.crash_dump && crate::scheduler::current_uid().is_some_and(|uid| uid != 0) {
        return Err(errno::EPERM);
    }
    if let Some(p) = of.pseudo {
        // WP6.5: /dev/null и /dev/zero поглощают запись, /dev/full честно
        // отвечает ENOSPC, /dev/urandom запись игнорирует; /proc — EPERM.
        return match p {
            Pseudo::Null | Pseudo::Zero | Pseudo::Urandom => Ok(data.len()),
            Pseudo::Full => Err(errno::ENOSPC),
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr | Pseudo::Mounts | Pseudo::Interrupts => Err(errno::EPERM),
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Err(errno::EPERM),
        };
    }
    if let Some(id) = of.mount {
        let n = mounts::with_mount(id, |fs| {
            if let Ok(fresh) = fs.refresh(&of.entry) {
                of.entry = fresh;
            }
            if of.flags & O_APPEND != 0 {
                of.pos = u64::from(of.entry.size);
            }
            fs.write_file(&mut of.entry, of.pos, data).map_err(errno_of)
        })?;
        of.pos = of.pos.saturating_add(n as u64);
        return Ok(n);
    }
    let n = with_volume(|fs| {
        mapped::reap_orphans(fs);
        // Размер мог измениться через другой дескриптор — перечитываем запись;
        // detached-объект пишется в удержанную цепочку без записи каталога.
        if let Some(obj) = &of.object {
            of.entry = mapped::fresh_entry(fs, obj)?;
        } else if let Ok(fresh) = fs.refresh(&of.entry) {
            of.entry = fresh;
        }
        if of.flags & O_APPEND != 0 {
            of.pos = u64::from(of.entry.size);
        }
        let detached = of.object.as_ref().is_some_and(|o| o.is_detached());
        let n = if detached {
            fs.write_file_detached(&mut of.entry, of.pos, data)
        } else {
            fs.write_file(&mut of.entry, of.pos, data)
        }.map_err(errno_of)?;
        if let Some(obj) = &of.object {
            obj.note(&of.entry);
            mapped::update(obj, of.pos, &data[..n]);
        }
        Ok(n)
    })?;
    of.pos += n as u64;
    Ok(n)
}

/// Перемещает позицию; возвращает новое абсолютное смещение.
pub fn seek(of: &mut OpenFile, offset: i64, whence: u64) -> Result<u64, i64> {
    let base: i64 = match whence {
        SEEK_SET => 0,
        SEEK_CUR => i64::try_from(of.pos).unwrap_or(i64::MAX),
        SEEK_END => of.object.as_ref().map_or(i64::from(of.entry.size), |o| o.size() as i64),
        _ => return Err(errno::EINVAL),
    };
    let target = base.checked_add(offset).ok_or(errno::EINVAL)?;
    if target < 0 {
        return Err(errno::EINVAL);
    }
    of.pos = target as u64;
    Ok(of.pos)
}

/// Запись каталога по пути.
pub fn stat(cwd: &str, path: &str) -> Result<DirEntry, i64> {
    let abs = resolve(cwd, path);
    if let Some(e) = pseudo_stat(&abs) {
        return Ok(e);
    }
    if pseudo_namespace(&abs) {
        return Err(errno::ENOENT);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount(id, |fs| {
            let mut entry = fs.lookup(&inner).map_err(errno_of)?;
            if inner == "/" {
                entry.name = String::from(abs.rsplit('/').next().unwrap_or("/"));
            }
            Ok(entry)
        });
    }
    with_volume(|fs| {
        perm::check_ancestors(fs, &abs)?;
        fs.lookup(&abs).map_err(errno_of)
    })
}

/// Содержимое каталога.
pub fn list(cwd: &str, path: &str) -> Result<Vec<DirEntry>, i64> {
    let abs = resolve(cwd, path);
    // WP6.5: псевдокаталоги обслуживаются без диска.
    if abs == "/dev" {
        return Ok(alloc::vec![
            pseudo_entry("null", false, Pseudo::Null.size()),
            pseudo_entry("zero", false, Pseudo::Zero.size()),
            pseudo_entry("full", false, Pseudo::Full.size()),
            pseudo_entry("urandom", false, Pseudo::Urandom.size()),
        ]);
    }
    if abs == "/proc" {
        return Ok(alloc::vec![
            pseudo_entry("meminfo", false, Pseudo::Meminfo.size()),
            pseudo_entry("tasks", false, Pseudo::Tasks.size()),
            pseudo_entry("kaslr", false, Pseudo::Kaslr.size()),
            pseudo_entry("interrupts", false, Pseudo::Interrupts.size()),
            #[cfg(feature = "volume-inventory")]
            pseudo_entry("volumes", false, Pseudo::Volumes.size()),
            pseudo_entry("mounts", false, Pseudo::Mounts.size()),
        ]);
    }
    if pseudo_namespace(&abs) {
        return Err(errno::ENOENT);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount(id, |fs| {
            let dir = fs.lookup(&inner).map_err(errno_of)?;
            if !dir.is_dir() {
                return Err(errno::ENOTDIR);
            }
            perm::check_mount_default(true, abi::permdb::ACCESS_READ)?;
            fs.read_dir(&dir).map_err(errno_of)
        });
    }
    with_volume(|fs| {
        perm::check_ancestors(fs, &abs)?;
        let dir = fs.lookup(&abs).map_err(errno_of)?;
        if !dir.is_dir() {
            return Err(errno::ENOTDIR);
        }
        perm::check(fs, &abs, true, abi::permdb::ACCESS_READ)?;
        let mut entries = fs.read_dir(&dir).map_err(errno_of)?;
        if abs == "/" {
            entries.push(pseudo_entry("dev", true, 0));
            entries.push(pseudo_entry("proc", true, 0));
        }
        Ok(entries)
    })
}

/// Удаляет файл или пустой каталог.
pub fn unlink(cwd: &str, path: &str) -> Result<(), i64> {
    let abs = resolve(cwd, path);
    if crash_dump_denied(&abs) || perm_db_denied(&abs) {
        return Err(errno::EPERM);
    }
    #[cfg(feature = "volume-inventory")]
    if is_volumes_path(&abs) { return Err(errno::EPERM); }
    if pseudo_namespace(&abs) {
        return Err(errno::EPERM);
    }
    if mounts::is_mount_point(&abs) {
        return Err(errno::EBUSY);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount(id, |fs| {
            perm::check_mount_default(
                true,
                abi::permdb::ACCESS_WRITE | abi::permdb::ACCESS_EXEC,
            )?;
            fs.remove(&inner).map_err(errno_of)
        });
    }
    if perm::is_db_path(&abs) {
        // Root сбрасывает базу (в т.ч. битую): файл удаляется, кэш
        // сброшен, все записи честно пропадают.
        let result = with_volume(|fs| fs.remove(&abs).map_err(errno_of));
        perm::invalidate();
        return result;
    }
    with_volume(|fs| {
        mapped::reap_orphans(fs);
        perm::check_ancestors(fs, &abs)?;
        let entry = fs.lookup(&abs).map_err(errno_of)?;
        // WP10.6.4: родительский каталог и sticky — до снятия записи:
        // отказавший unlink ничего не меняет.
        perm::check_unlink(fs, &abs, entry.is_dir())?;
        // WP10.6.3: запись снимается до удаления файла; битая база —
        // EIO и файл на месте (висячую запись не оставляем).
        perm::record_remove(fs, &abs)?;
        // 15.5 строка 3: живой открытый объект переживает unlink — имя и
        // слот освобождаются сразу, цепочка удерживается до последнего
        // дескриптора/отображения. Без живого объекта — обычное удаление.
        match mapped::live_object(&entry) {
            Some(obj) if !entry.is_dir() => {
                obj.note(&entry);
                fs.remove_keep_chain(&abs).map_err(errno_of)?;
                mapped::detach(&obj);
                Ok(())
            }
            _ => fs.remove(&abs).map_err(errno_of),
        }
    })
}

/// Создаёт каталог.
pub fn mkdir(cwd: &str, path: &str) -> Result<(), i64> {
    let abs = resolve(cwd, path);
    if pseudo_namespace(&abs) {
        return Err(errno::EPERM);
    }
    if mounts::is_mount_point(&abs) {
        return Err(errno::EEXIST);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount(id, |fs| {
            perm::check_mount_default(
                true,
                abi::permdb::ACCESS_WRITE | abi::permdb::ACCESS_EXEC,
            )?;
            fs.create(&inner, true).map(|_| ()).map_err(errno_of)
        });
    }
    with_volume(|fs| {
        perm::check_ancestors(fs, &abs)?;
        perm::check_parent_write(fs, &abs)?;
        fs.create(&abs, true).map_err(errno_of)?;
        if let Err(e) = perm::record_create(fs, &abs, true) {
            let _ = fs.remove(&abs);
            return Err(e);
        }
        Ok(())
    })
}

/// WP10.6.3: строка владельца пути для shell `permstat` (хранение;
/// stat/chmod — WP10.6.5). `None` — состояние самой базы.
pub fn perm_stat(cwd: &str, path: Option<&str>) -> Result<String, i64> {
    let Some(path) = path else {
        return with_volume(|fs| {
            Ok(match perm::status(fs)? {
                Ok(n) => format!("perm: db {} records={}", perm::DB_PATH, n),
                Err(()) => format!("perm: db {} corrupt (no record honored)", perm::DB_PATH),
            })
        });
    };
    let abs = resolve(cwd, path);
    if pseudo_namespace(&abs) || mounts::route(&abs).is_some() {
        return Ok(format!("perm: {} no record (not root volume)", abs));
    }
    with_volume(|fs| {
        fs.lookup(&abs).map_err(errno_of)?;
        Ok(match perm::lookup(fs, &abs)? {
            perm::Lookup::Record(r) => {
                format!("perm: {} uid={} gid={} mode={:04o}", abs, r.uid, r.gid, r.mode)
            }
            perm::Lookup::NoRecord => format!("perm: {} no record", abs),
            perm::Lookup::Corrupt => {
                format!("perm: {} db corrupt (no record honored)", abs)
            }
        })
    })
}

/// Читает файл целиком (загрузчик ELF, `cat`).
pub fn read_all(cwd: &str, path: &str) -> Result<Vec<u8>, i64> {
    let abs = resolve(cwd, path);
    // WP10.6.4: cat/загрузчик не обходят гейты базы и дампа.
    if crash_dump_denied(&abs) || perm_db_denied(&abs) {
        return Err(errno::EPERM);
    }
    if let Some(p) = pseudo_of(&abs) {
        return match p {
            // /dev/null пуст; бесконечные источники (/dev/zero, /dev/full,
            // /dev/urandom) целиком не читаются — только порциями через
            // read с явной границей буфера вызывающего.
            Pseudo::Null => Ok(Vec::new()),
            Pseudo::Zero | Pseudo::Full | Pseudo::Urandom => Err(errno::EINVAL),
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr | Pseudo::Mounts | Pseudo::Interrupts => {
                Ok(p.content().unwrap_or_default().into_bytes())
            }
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Ok(proc_volumes().as_bytes().to_vec()),
        };
    }
    if pseudo_namespace(&abs) {
        return Err(errno::ENOENT);
    }
    if let Some((id, inner)) = mounts::route(&abs) {
        return mounts::with_mount(id, |fs| {
            let entry = fs.lookup(&inner).map_err(errno_of)?;
            if entry.is_dir() {
                return Err(errno::EISDIR);
            }
            perm::check_mount_default(false, abi::permdb::ACCESS_READ)?;
            fs.read_all(&entry).map_err(errno_of)
        });
    }
    with_volume(|fs| {
        mapped::reap_orphans(fs);
        perm::check_ancestors(fs, &abs)?;
        perm::check(fs, &abs, false, abi::permdb::ACCESS_READ)?;
        let entry = fs.lookup(&abs).map_err(errno_of)?;
        if entry.is_dir() {
            return Err(errno::EISDIR);
        }
        let mut data = fs.read_all(&entry).map_err(errno_of)?;
        if let Some(obj) = mapped::live_object(&entry) {
            mapped::overlay(&obj, 0, &mut data);
        }
        Ok(data)
    })
}

/// Создаёт или перезаписывает файл (`append` — дописывает в конец).
pub fn write_file(cwd: &str, path: &str, data: &[u8], append: bool) -> Result<(), i64> {
    let flags = O_WRONLY | O_CREAT | if append { O_APPEND } else { O_TRUNC };
    let mut of = open(cwd, path, flags)?;
    let mut done = 0;
    while done < data.len() {
        done += write(&mut of, &data[done..])?;
    }
    Ok(())
}

/// Сведения о томе: (статистика, метка, кэш метаданных, кэш данных).
pub fn volume_info() -> Result<(VolumeStats, String, (u64, u64), (u64, u64)), i64> {
    with_volume(|fs| {
        let stats = fs.stats().map_err(errno_of)?;
        Ok((stats, fs.label(), fs.cache_stats(), fs.data_cache_stats()))
    })
}

/// Монтирует дополнительный том таблицы монтирования. Источник среза
/// строки 13 — `ram` (свежий FAT16 в памяти); точка обязана существующим
/// каталогом корневого тома, вложенные монтирования запрещены (`EINVAL`),
/// занятая точка — `EBUSY`. RAM-том не пишет на диск, поэтому в Live/RAM
/// разрешён и не нарушает барьер нуля записей корня.
pub fn mount(cwd: &str, source: &str, point: &str) -> Result<String, i64> {
    if source != "ram" {
        return Err(errno::EINVAL);
    }
    let abs = resolve(cwd, point);
    if abs == "/" {
        return Err(errno::EINVAL);
    }
    if pseudo_namespace(&abs) {
        return Err(errno::EPERM);
    }
    if mounts::is_mount_point(&abs) {
        return Err(errno::EBUSY);
    }
    if mounts::route(&abs).is_some() {
        return Err(errno::EINVAL);
    }
    let entry = stat("/", &abs)?;
    if !entry.is_dir() {
        return Err(errno::ENOTDIR);
    }
    mounts::mount_ram(&abs)
}

/// Безопасное размонтирование дополнительного тома (`EBUSY` при открытых
/// файлах; sync и чистая метка до снятия из таблицы).
pub fn unmount(cwd: &str, point: &str) -> Result<(), i64> {
    let abs = resolve(cwd, point);
    mounts::unmount(&abs)
}

/// Дополнительные тома таблицы: `(точка, источник, метка)`.
pub fn mount_list() -> Vec<(String, String, String)> {
    mounts::list()
}

/// Самотест строки 13 для `ktest mounts`.
pub fn mounts_self_test() -> Result<String, String> {
    mounts::self_test()
}

/// Явная команда sync: кэш FAT корня и дополнительных томов и ожидающий
/// завершения барьер носителя корня. Это не commit протокола файла.
pub fn sync() -> Result<(), i64> {
    mounts::sync_all()?;
    if live_ram() {
        // Корень не сбрасываем: записи отклонялись, кэш чист по построению.
        return Err(errno::EROFS);
    }
    with_volume(|fs| fs.sync_durable().map_err(|e| match e {
        FatError::Unsupported => errno::ENOSYS,
        other => errno_of(other),
    }))
}

/// WP6.7 + строка 13: проверка и ремонт тома с полным отчётом
/// (потерянные, перекрёстные ссылки, ремонты каталогов).
pub fn fsck() -> Result<fat::FsckReport, i64> {
    if live_ram() {
        // fsck ремонтирует записью; в Live/RAM честный отказ для корня.
        return Err(errno::EROFS);
    }
    // Цепочка живого detached-объекта недостижима из каталога: fsck принял
    // бы её за потерянную и освободил из-под открытого файла (строка 3).
    if mapped::has_live_detached() {
        return Err(errno::EBUSY);
    }
    with_volume(|fs| {
        mapped::reap_orphans(fs);
        fs.fsck_report().map_err(errno_of)
    })
}

/// `fsck <точка>`: ремонт дополнительного тома таблицы монтирования.
/// RAM-том диска не трогает, поэтому в Live/RAM разрешён.
pub fn fsck_at(cwd: &str, point: &str) -> Result<fat::FsckReport, i64> {
    let abs = resolve(cwd, point);
    if !mounts::is_mount_point(&abs) {
        return Err(errno::EINVAL);
    }
    let (id, _) = mounts::route(&abs).ok_or(errno::ENOENT)?;
    mounts::with_mount(id, |fs| fs.fsck_report().map_err(errno_of))
}

/// Отсоединяет смонтированный FAT от обычного ввода-вывода и
/// подтверждает оба барьера. Неуспех оставляет том в карантине;
/// повтор этой же команды запускает сохранённый close, но не открывает том.
pub fn shutdown() -> Result<(), ShutdownError> {
    mounts::shutdown_all();
    if live_ram() {
        // Clean-метку не пишем: том не трогали, закрывать нечего.
        crate::log_warn!(
            "live-ram: shutdown without touching disk ({} write(s) denied this boot)",
            live_denied_writes()
        );
        return Ok(());
    }
    // Умершие detached-цепочки освобождаем до закрытия тома; живые
    // отображения по-прежнему блокируют close (has_live_file_pages).
    let _ = with_volume(|fs| {
        mapped::reap_orphans(fs);
        Ok(())
    });
    root_volume::close_root(&VOLUME, mapped::has_live_file_pages)
}
