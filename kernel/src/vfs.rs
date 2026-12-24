//! Виртуальная файловая система COS.
//!
//! * Единственный том — FAT16/FAT32 поверх ATA PIO ([`crate::ata`]).
//! * Том защищён [`Mutex`]: дисковые операции не запрещают прерывания,
//!   конкурирующие задачи уступают процессор.
//! * [`FileTable`] — таблица дескрипторов задачи; клонируется при `fork`.
//! * Пути разрешаются относительно `cwd`, `.` и `..` схлопываются.
//! * Ошибки драйвера переводятся в errno ABI в одном месте — [`errno_of`].

pub mod mapped;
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
pub type Volume = FatFs<Disk>;

static VOLUME: Mutex<RootVolume<Disk>> = Mutex::new("vfs", RootVolume::NotMounted);

impl Registry<Disk> for Mutex<RootVolume<Disk>> {
    fn locked<R>(&self, f: impl FnOnce(&mut RootVolume<Disk>) -> R) -> R {
        let mut guard = self.lock();
        f(&mut guard)
    }
}
/// WP3.3: копия дескриптора диска для записи дампа при панике — без замка тома.
static RAW_DISK: Once<Disk> = Once::new();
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
    RAW_DISK.call_once(|| disk);
    #[cfg(not(feature = "volume-inventory"))]
    let mut fs = FatFs::mount(disk).map_err(|e| {
        #[cfg(feature = "wp163-gpt-metadata")]
        let e = gpt_metadata::preserve_mount_error(disk, e);
        e.as_str()
    })?;
    #[cfg(feature = "volume-inventory")]
    let (mut fs, inventory) =
        FatFs::mount_with_inventory(disk, disk.reported_lbas()).map_err(|e| {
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
            let (lost, cross) = fs.fsck().map_err(|e| e.as_str())?;
            fs.set_clean(true).map_err(|e| e.as_str())?;
            crate::log_ok!("fsck: {} lost cluster(s) freed, {} cross-link(s) found", lost, cross);
        }
        // Том снова «в работе»: чистой метка станет только при выключении.
        fs.set_clean(false).map_err(|e| e.as_str())?;
    }
    let stats = fs.stats().map_err(|e| e.as_str())?;
    let text = alloc::format!(
        "{} volume '{}', {} B clusters, {} MiB free of {} MiB",
        if stats.fat_type == fat::FatType::Fat32 { "FAT32" } else { "FAT16" },
        fs.label(),
        stats.cluster_size,
        u64::from(stats.free_clusters) * u64::from(stats.cluster_size) / (1024 * 1024),
        u64::from(stats.total_clusters) * u64::from(stats.cluster_size) / (1024 * 1024),
    );
    let installed = VOLUME.lock().install(fs);
    installed.map_err(|_uninstalled| "root volume already set")?;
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

/// WP3.3: блочное устройство тома для сырой записи (путь паники; без замков).
pub fn raw_disk() -> Option<Disk> {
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

/// WP9.8a: создаёт/пересоздаёт файл резерва заданного размера без записи
/// данных (кластеры выделены, содержимое не определено — см. fat preallocate).
pub fn reserve_file(cwd: &str, path: &str, size: u32) -> Result<(), i64> {
    let abs = resolve(cwd, path);
    with_volume(|fs| {
        let mut entry = fs.open_or_create(&abs, true).map_err(errno_of)?;
        fs.preallocate(&mut entry, size).map_err(errno_of)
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
    Meminfo,
    Tasks,
    Kaslr,
    #[cfg(feature = "volume-inventory")]
    Volumes,
}

impl Pseudo {
    /// Имя псевдофайла в каталоге.
    fn name(self) -> &'static str {
        match self {
            Pseudo::Null => "null",
            Pseudo::Zero => "zero",
            Pseudo::Meminfo => "meminfo",
            Pseudo::Tasks => "tasks",
            Pseudo::Kaslr => "kaslr",
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => "volumes",
        }
    }

    /// Содержимое псевдофайла; `None` — бесконечный поток (`/dev/zero`) или пустота
    /// (`/dev/null`).
    fn content(self) -> Option<String> {
        match self {
            Pseudo::Meminfo => Some(proc_meminfo()),
            Pseudo::Tasks => Some(proc_tasks()),
            Pseudo::Kaslr => Some(crate::kaslr::proc_text()),
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Some(String::from(proc_volumes())),
            Pseudo::Null | Pseudo::Zero => None,
        }
    }

    /// Размер для `stat`/`open`: у `/proc` он равен длине снимка, у `/dev` — ноль.
    fn size(self) -> u32 {
        #[cfg(feature = "volume-inventory")]
        if self == Pseudo::Volumes {
            return proc_volumes().len() as u32;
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
        "/proc/meminfo" => Pseudo::Meminfo,
        "/proc/tasks" => Pseudo::Tasks,
        "/proc/kaslr" => Pseudo::Kaslr,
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

/// Открытый файл: запись каталога, позиция и флаги.
#[derive(Clone)]
pub struct OpenFile {
    pub entry: DirEntry,
    pub pos: u64,
    pub flags: u64,
    /// WP6.5: псевдофайл `/dev`/`/proc`, обслуживаемый VFS без диска.
    pub pseudo: Option<Pseudo>,
}

/// Дескриптор: стандартный поток, файл, UDP-сокет или конец канала.
/// Внимание (WP6.6): уничтожение `Pipe` будит ждущих и берёт замок
/// планировщика — не уничтожать дескрипторы под `scheduler::with_current`.
#[derive(Clone)]
pub enum Handle {
    Stdin,
    Stdout,
    Stderr,
    File(OpenFile),
    /// WP1.4: идентификатор UDP-сокета в `net::socket`.
    Socket(u32),
    /// WP7.1: идентификатор TCP-соединения в `net::tcp`.
    Stream(u32),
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

/// Открывает файл по пути относительно `cwd`.
pub fn open(cwd: &str, path: &str, flags: u64) -> Result<OpenFile, i64> {
    let abs = resolve(cwd, path);
    if let Some(p) = pseudo_of(&abs) {
        #[cfg(feature = "volume-inventory")]
        if p == Pseudo::Volumes && flags != O_RDONLY {
            return Err(errno::EPERM);
        }
        let entry = pseudo_entry(p.name(), false, p.size());
        return Ok(OpenFile { entry, pos: 0, flags, pseudo: Some(p) });
    }
    with_volume(|fs| {
        let mut entry = match fs.lookup(&abs) {
            Ok(e) => e,
            Err(FatError::NotFound) if flags & O_CREAT != 0 => fs.create(&abs, false).map_err(errno_of)?,
            Err(e) => return Err(errno_of(e)),
        };
        if entry.is_dir() {
            return Err(errno::EISDIR);
        }
        if flags & O_TRUNC != 0 && flags & O_ACCMODE != O_RDONLY {
            if mapped::busy(&entry) {
                return Err(errno::EBUSY);
            }
            fs.truncate(&mut entry, 0).map_err(errno_of)?;
        }
        let pos = if flags & O_APPEND != 0 { u64::from(entry.size) } else { 0 };
        Ok(OpenFile { entry, pos, flags, pseudo: None })
    })
}

/// Читает из файла с текущей позиции.
pub fn read(of: &mut OpenFile, buf: &mut [u8]) -> Result<usize, i64> {
    if of.flags & O_ACCMODE == O_WRONLY {
        return Err(errno::EBADF);
    }
    if let Some(p) = of.pseudo {
        let n = match p {
            Pseudo::Null => 0,
            Pseudo::Zero => {
                buf.fill(0);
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
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr => {
                let content = p.content().unwrap_or_default();
                let start = (of.pos as usize).min(content.len());
                let data = &content.as_bytes()[start..];
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                n
            }
        };
        of.pos += n as u64;
        return Ok(n);
    }
    let n = with_volume(|fs| {
        if let Ok(fresh) = fs.refresh(&of.entry) {
            of.entry = fresh;
        }
        let n = fs.read_file(&of.entry, of.pos, buf).map_err(errno_of)?;
        mapped::overlay(&of.entry, of.pos, &mut buf[..n]);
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
    if let Some(p) = of.pseudo {
        // WP6.5: /dev/null и /dev/zero поглощают запись; /proc только читается.
        return match p {
            Pseudo::Null | Pseudo::Zero => Ok(data.len()),
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr => Err(errno::EPERM),
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Err(errno::EPERM),
        };
    }
    let n = with_volume(|fs| {
        // Размер мог измениться через другой дескриптор — перечитываем запись.
        if let Ok(fresh) = fs.refresh(&of.entry) {
            of.entry = fresh;
        }
        if of.flags & O_APPEND != 0 {
            of.pos = u64::from(of.entry.size);
        }
        let n = fs.write_file(&mut of.entry, of.pos, data).map_err(errno_of)?;
        mapped::update(&of.entry, of.pos, &data[..n]);
        Ok(n)
    })?;
    of.pos += n as u64;
    Ok(n)
}

/// Перемещает позицию; возвращает новое абсолютное смещение.
pub fn seek(of: &mut OpenFile, offset: i64, whence: u64) -> Result<u64, i64> {
    let base: i64 = match whence {
        SEEK_SET => 0,
        SEEK_CUR => of.pos as i64,
        SEEK_END => i64::from(of.entry.size),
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
    with_volume(|fs| fs.lookup(&abs).map_err(errno_of))
}

/// Содержимое каталога.
pub fn list(cwd: &str, path: &str) -> Result<Vec<DirEntry>, i64> {
    let abs = resolve(cwd, path);
    // WP6.5: псевдокаталоги обслуживаются без диска.
    if abs == "/dev" {
        return Ok(alloc::vec![
            pseudo_entry("null", false, Pseudo::Null.size()),
            pseudo_entry("zero", false, Pseudo::Zero.size()),
        ]);
    }
    if abs == "/proc" {
        return Ok(alloc::vec![
            pseudo_entry("meminfo", false, Pseudo::Meminfo.size()),
            pseudo_entry("tasks", false, Pseudo::Tasks.size()),
            pseudo_entry("kaslr", false, Pseudo::Kaslr.size()),
            #[cfg(feature = "volume-inventory")]
            pseudo_entry("volumes", false, Pseudo::Volumes.size()),
        ]);
    }
    with_volume(|fs| {
        let dir = fs.lookup(&abs).map_err(errno_of)?;
        if !dir.is_dir() {
            return Err(errno::ENOTDIR);
        }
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
    #[cfg(feature = "volume-inventory")]
    if is_volumes_path(&abs) { return Err(errno::EPERM); }
    with_volume(|fs| {
        let entry = fs.lookup(&abs).map_err(errno_of)?;
        if mapped::busy(&entry) {
            return Err(errno::EBUSY);
        }
        fs.remove(&abs).map_err(errno_of)
    })
}

/// Создаёт каталог.
pub fn mkdir(cwd: &str, path: &str) -> Result<(), i64> {
    let abs = resolve(cwd, path);
    #[cfg(feature = "volume-inventory")]
    if is_volumes_path(&abs) { return Err(errno::EPERM); }
    with_volume(|fs| fs.create(&abs, true).map(|_| ()).map_err(errno_of))
}

/// Читает файл целиком (загрузчик ELF, `cat`).
pub fn read_all(cwd: &str, path: &str) -> Result<Vec<u8>, i64> {
    let abs = resolve(cwd, path);
    if let Some(p) = pseudo_of(&abs) {
        return match p {
            // /dev/null пуст, а /dev/zero бесконечен: его читают порциями через read.
            Pseudo::Null => Ok(Vec::new()),
            Pseudo::Zero => Err(errno::EINVAL),
            Pseudo::Meminfo | Pseudo::Tasks | Pseudo::Kaslr => Ok(p.content().unwrap_or_default().into_bytes()),
            #[cfg(feature = "volume-inventory")]
            Pseudo::Volumes => Ok(proc_volumes().as_bytes().to_vec()),
        };
    }
    with_volume(|fs| {
        let entry = fs.lookup(&abs).map_err(errno_of)?;
        if entry.is_dir() {
            return Err(errno::EISDIR);
        }
        let mut data = fs.read_all(&entry).map_err(errno_of)?;
        mapped::overlay(&entry, 0, &mut data);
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

/// Явная команда sync: кэш FAT и ожидающий завершения барьер носителя,
/// под одним замком тома. Это не commit протокола сохранения файла.
pub fn sync() -> Result<(), i64> {
    if live_ram() {
        // Нечего сбрасывать: записи отклонялись, кэш чист по построению.
        return Err(errno::EROFS);
    }
    with_volume(|fs| fs.sync_durable().map_err(|e| match e {
        FatError::Unsupported => errno::ENOSYS,
        other => errno_of(other),
    }))
}

/// WP6.7: проверка тома; возвращает (освобождено кластеров, перекрёстных ссылок).
pub fn fsck() -> Result<(u32, u32), i64> {
    if live_ram() {
        // fsck ремонтирует записью; в Live/RAM честный отказ.
        return Err(errno::EROFS);
    }
    with_volume(|fs| fs.fsck().map_err(errno_of))
}

/// Отсоединяет смонтированный FAT от обычного ввода-вывода и
/// подтверждает оба барьера. Неуспех оставляет том в карантине;
/// повтор этой же команды запускает сохранённый close, но не открывает том.
pub fn shutdown() -> Result<(), ShutdownError> {
    if live_ram() {
        // Clean-метку не пишем: том не трогали, закрывать нечего.
        crate::log_warn!(
            "live-ram: shutdown without touching disk ({} write(s) denied this boot)",
            live_denied_writes()
        );
        return Ok(());
    }
    root_volume::close_root(&VOLUME, mapped::has_live_file_pages)
}
