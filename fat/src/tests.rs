//! WP4.3: хост-тесты драйвера FAT (`make unit`).
//!
//! Том — образ, созданный `mkfs.fat` (dosfstools, уже требуется для сборки),
//! поверх диска в памяти. Каждый тест работает со своим образом.

use super::*;
use std::process::Command;
use std::string::ToString;

/// Диск в памяти.
struct MemDisk(Vec<u8>);

impl BlockDevice for MemDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        buf.copy_from_slice(self.0.get(at..at + SECTOR_SIZE).ok_or(FatError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        let at = lba as usize * SECTOR_SIZE;
        self.0.get_mut(at..at + SECTOR_SIZE).ok_or(FatError::Io)?.copy_from_slice(buf);
        Ok(())
    }
}

/// Свежий том FAT`bits` размером `mib` МиБ.
fn volume(bits: u32, mib: u32, tag: &str) -> FatFs<MemDisk> {
    let path = std::env::temp_dir().join(std::format!("cos-fat-{}-{}-{}.img", std::process::id(), bits, tag));
    let _ = std::fs::remove_file(&path);
    let status = Command::new("mkfs.fat")
        .args(["-F", &bits.to_string(), "-n", "COSTEST", "-C"])
        .arg(&path)
        .arg((mib * 1024).to_string())
        .stdout(std::process::Stdio::null())
        .status()
        .expect("mkfs.fat (dosfstools) is required for fat tests");
    assert!(status.success(), "mkfs.fat failed");
    let bytes = std::fs::read(&path).expect("image");
    let _ = std::fs::remove_file(&path);
    FatFs::mount(MemDisk(bytes)).expect("mount")
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

#[test]
fn mounts_fat16_and_fat32() {
    for (bits, kind) in [(16, FatType::Fat16), (32, FatType::Fat32)] {
        let mut fs = volume(bits, if bits == 32 { 64 } else { 16 }, "mount");
        assert_eq!(fs.fat_type(), kind);
        assert_eq!(fs.label(), "COSTEST");
        let st = fs.stats().expect("stats");
        assert!(st.free_clusters > 0 && st.free_clusters <= st.total_clusters);
    }
}

#[test]
fn write_read_across_clusters_and_remove() {
    let mut fs = volume(32, 64, "rw");
    let cluster = fs.cluster_size() as usize;
    let data = pattern(3 * cluster + 123, 7);
    fs.write_all("/data.bin", &data).expect("write");
    let entry = fs.lookup("/data.bin").expect("lookup");
    assert_eq!(entry.size as usize, data.len());
    assert_eq!(fs.read_all(&entry).expect("read"), data);
    // Перезапись короче — размер уменьшается.
    fs.write_all("/data.bin", b"short").expect("rewrite");
    let entry = fs.lookup("/data.bin").expect("lookup");
    assert_eq!(fs.read_all(&entry).expect("read"), b"short");
    fs.remove("/data.bin").expect("remove");
    assert_eq!(fs.lookup("/data.bin").err(), Some(FatError::NotFound));
}

#[test]
fn long_file_names() {
    let mut fs = volume(16, 16, "lfn");
    let name = "A long file name example.txt";
    fs.write_all(&std::format!("/{}", name), b"VFAT LFN").expect("write");
    let root = fs.root();
    let entries = fs.read_dir(&root).expect("readdir");
    let entry = entries.iter().find(|e| e.name == name).expect("long name listed");
    assert!(entry.short_name_string().contains('~'), "short alias {}", entry.short_name_string());
    let found = fs.lookup(&std::format!("/{}", name)).expect("lookup by long name");
    assert_eq!(fs.read_all(&found).expect("read"), b"VFAT LFN");
}

#[test]
fn directories_and_errors() {
    let mut fs = volume(32, 64, "dirs");
    fs.mkdir_p("/a/b/c").expect("mkdir -p");
    fs.write_all("/a/b/c/f.txt", b"nested").expect("write");
    assert_eq!(fs.create("/a/b/c/f.txt", false).err(), Some(FatError::AlreadyExists));
    assert_eq!(fs.remove("/a/b/c").err(), Some(FatError::NotEmpty));
    let file = fs.lookup("/a/b/c/f.txt").expect("lookup");
    assert_eq!(fs.read_dir(&file).err(), Some(FatError::NotADirectory));
    assert_eq!(fs.lookup("/a/missing").err(), Some(FatError::NotFound));
    fs.remove("/a/b/c/f.txt").expect("rm file");
    for dir in ["/a/b/c", "/a/b", "/a"] {
        fs.remove(dir).expect("rmdir");
    }
    assert_eq!(fs.lookup("/a").err(), Some(FatError::NotFound));
}

#[test]
fn file_sectors_match_contents() {
    let mut fs = volume(32, 64, "sectors");
    let data = pattern(5000, 42);
    fs.write_all("/crash.dmp", &data).expect("write");
    let entry = fs.lookup("/crash.dmp").expect("lookup");
    let lbas = fs.file_sectors(&entry).expect("sectors");
    assert_eq!(lbas.len(), 5000usize.div_ceil(SECTOR_SIZE));
    // WP6.1: данные кэшируются с отложенной записью — перед сырым чтением sync.
    fs.sync().expect("sync");
    // Сырые секторы по этим LBA — ровно содержимое файла (на этом стоит crash dump).
    let mut raw = Vec::new();
    for lba in lbas {
        let mut sector = [0u8; SECTOR_SIZE];
        fs.device().read_sector(lba, &mut sector).expect("raw read");
        raw.extend_from_slice(&sector);
    }
    assert_eq!(&raw[..data.len()], &data[..]);
}

#[test]
fn preallocate_reserves_clusters_without_writing_data() {
    // WP9.8a: резерв crash dump — размер и кластеры есть, данные пишет ядро само по LBA.
    let mut fs = volume(32, 64, "prealloc");
    let mut entry = fs.open_or_create("/crash.dmp", true).expect("create");
    fs.preallocate(&mut entry, 1024 * 1024).expect("preallocate");
    let entry = fs.lookup("/crash.dmp").expect("lookup");
    assert_eq!(entry.size, 1024 * 1024);
    let lbas = fs.file_sectors(&entry).expect("sectors");
    assert_eq!(lbas.len(), 1024 * 1024 / SECTOR_SIZE);
    // Прямая запись по LBA + инвалидация кэша видна через обычное чтение.
    let mut sector = [0u8; SECTOR_SIZE];
    sector[..4].copy_from_slice(b"QAH!");
    fs.device().write_sector(lbas[0], &sector).expect("raw write");
    fs.invalidate_data_range(lbas[0], 1);
    let mut head = [0u8; 4];
    assert_eq!(fs.read_file(&entry, 0, &mut head).expect("read"), 4);
    assert_eq!(&head, b"QAH!");
}

#[test]
fn data_cache_hits_on_reread() {
    let mut fs = volume(32, 64, "cache");
    let data = pattern(2000, 7);
    fs.write_all("/hit.bin", &data).expect("write");
    fs.sync().expect("sync");
    let entry = fs.lookup("/hit.bin").expect("lookup");
    assert_eq!(fs.read_all(&entry).expect("read 1"), data);
    let (before, _) = fs.data_cache_stats();
    assert_eq!(fs.read_all(&entry).expect("read 2"), data);
    let (after, _) = fs.data_cache_stats();
    assert!(after > before, "повторное чтение должно попадать в кэш данных: {before} -> {after}");
}

#[test]
fn dirty_bit_and_fsck() {
    let mut fs = volume(32, 64, "fsck");
    assert!(!fs.is_dirty().expect("clean image"), "свежий том должен быть чистым");
    fs.write_all("/a.bin", &pattern(3000, 9)).expect("write");
    fs.set_clean(false).expect("mark dirty");
    assert!(fs.is_dirty().expect("dirty"));
    // Потерянная цепочка: кластер занят в FAT, но ни одному файлу не принадлежит.
    let free_before = fs.free_clusters().expect("free");
    let lost = fs.alloc_cluster(None, false).expect("alloc");
    assert!(lost >= 2);
    let (freed, cross) = fs.fsck().expect("fsck");
    assert_eq!((freed, cross), (1, 0));
    assert_eq!(fs.free_clusters().expect("free"), free_before);
    fs.set_clean(true).expect("mark clean");
    assert!(!fs.is_dirty().expect("clean again"));
    // Данные файла проверкой не тронуты.
    let entry = fs.lookup("/a.bin").expect("lookup");
    assert_eq!(fs.read_all(&entry).expect("read"), pattern(3000, 9));
}

#[test]
fn data_survives_remount() {
    let mut fs = volume(32, 64, "remount");
    let data = pattern(10_000, 3);
    fs.write_all("/keep.bin", &data).expect("write");
    // WP6.1: метаданные пишутся сквозь кэш, данные — с отложенной записью;
    // перед «перемонтированием» копии диска нужен sync.
    fs.sync().expect("sync");
    let bytes = fs.device().0.clone();
    let mut again = FatFs::mount(MemDisk(bytes)).expect("remount");
    let entry = again.lookup("/keep.bin").expect("lookup after remount");
    assert_eq!(again.read_all(&entry).expect("read"), data);
}

#[test]
fn fragmented_file_reads() {
    // A и B чередуют кластеры: цепочка A не подряд — чтение склеивает только
    // подряд идущие кластеры (WP6.2) и обязано вернуть точное содержимое.
    let mut fs = volume(32, 64, "frag");
    let cluster = fs.cluster_size() as usize;
    let mut a = fs.open_or_create("/a.bin", true).expect("a");
    let mut b = fs.open_or_create("/b.bin", true).expect("b");
    let data_a = pattern(8 * cluster + 77, 1);
    let data_b = pattern(8 * cluster, 2);
    for i in 0..8 {
        fs.write_file(&mut a, (i * cluster) as u64, &data_a[i * cluster..(i + 1) * cluster]).expect("a part");
        fs.write_file(&mut b, (i * cluster) as u64, &data_b[i * cluster..(i + 1) * cluster]).expect("b part");
    }
    fs.write_file(&mut a, (8 * cluster) as u64, &data_a[8 * cluster..]).expect("a tail");
    let a = fs.lookup("/a.bin").expect("lookup a");
    assert_eq!(fs.read_all(&a).expect("read a"), data_a);
    let b = fs.lookup("/b.bin").expect("lookup b");
    assert_eq!(fs.read_all(&b).expect("read b"), data_b);
    // Чтение с невыровненного смещения через границы кластеров.
    let mut part = std::vec![0u8; 3 * cluster];
    let n = fs.read_file(&a, (cluster / 2) as u64, &mut part).expect("partial");
    assert_eq!(&part[..n], &data_a[cluster / 2..cluster / 2 + n]);
}

// Separate controller-visible and persistent images. This fixture models
// volatile write-back without claiming that it models all real crash outcomes.
#[derive(Debug, PartialEq, Eq)]
enum DeviceEvent {
    Write(u64),
    WriteFailed(u64),
    FlushOk,
    FlushFailed,
    FlushUnsupported,
}

#[derive(Default)]
enum FlushBehavior {
    #[default]
    Supported,
    FailOnce,
    Unsupported,
}

struct VolatileDisk {
    media: MemDisk,
    queued: std::collections::BTreeMap<u64, [u8; SECTOR_SIZE]>,
    log: Vec<DeviceEvent>,
    reject_write: Option<u64>,
    behavior: FlushBehavior,
}

impl VolatileDisk {
    fn new(media: Vec<u8>) -> Self {
        Self {
            media: MemDisk(media),
            queued: std::collections::BTreeMap::new(),
            log: Vec::new(),
            reject_write: None,
            behavior: FlushBehavior::Supported,
        }
    }

    fn commit_pending(&mut self) -> Result<()> {
        for (lba, bytes) in core::mem::take(&mut self.queued) {
            self.media.write_sector(lba, &bytes)?;
        }
        Ok(())
    }

    fn cold_mount(&self) -> FatFs<MemDisk> {
        FatFs::mount(MemDisk(self.media.0.clone())).expect("mount independent persistent bytes")
    }
}

impl BlockDevice for VolatileDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        if let Some(bytes) = self.queued.get(&lba) {
            *buf = *bytes;
            Ok(())
        } else {
            self.media.read_sector(lba, buf)
        }
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        if self.reject_write == Some(lba) {
            self.log.push(DeviceEvent::WriteFailed(lba));
            return Err(FatError::Io);
        }
        self.queued.insert(lba, *buf);
        self.log.push(DeviceEvent::Write(lba));
        Ok(())
    }
}

impl DurableBlockDevice for VolatileDisk {
    fn flush_persistent(&mut self) -> Result<()> {
        match self.behavior {
            FlushBehavior::FailOnce => {
                self.behavior = FlushBehavior::Supported;
                self.log.push(DeviceEvent::FlushFailed);
                Err(FatError::Io)
            }
            FlushBehavior::Unsupported => {
                self.log.push(DeviceEvent::FlushUnsupported);
                Err(FatError::Unsupported)
            }
            FlushBehavior::Supported => {
                self.commit_pending()?;
                self.log.push(DeviceEvent::FlushOk);
                Ok(())
            }
        }
    }
}

fn volatile_volume(bits: u32, tag: &str) -> FatFs<VolatileDisk> {
    let mib = if bits == 32 { 64 } else { 16 };
    let mut formatted = volume(bits, mib, tag);
    let bytes = core::mem::take(&mut formatted.device().0);
    FatFs::mount(VolatileDisk::new(bytes)).unwrap()
}

fn stable_bytes(fs: &mut FatFs<VolatileDisk>, filename: &str) -> Result<Vec<u8>> {
    let mut cold = fs.device().cold_mount();
    let entry = cold.lookup(filename)?;
    cold.read_all(&entry)
}

#[test]
fn durable_sync_orders_fat_cache_before_device_and_persists_exact_bytes() {
    for bits in [16, 32] {
        let mut fs = volatile_volume(bits, "barrier");
        let p = "/notes.txt";
        let expected = pattern(1093, 73);
        let entry = fs.write_all(p, &expected).unwrap();
        let data_sectors = fs.file_sectors(&entry).unwrap();
        fs.sync().unwrap();
        assert_eq!(fs.read_all(&entry).unwrap(), expected);
        assert!(data_sectors.iter().all(|lba| fs.device().queued.contains_key(lba)));
        assert_eq!(stable_bytes(&mut fs, p).unwrap_err(), FatError::NotFound,
                   "software cache drain is not a power-loss barrier");
        fs.sync_durable().unwrap();
        let log = &fs.device().log;
        assert!(data_sectors.iter().all(|lba| log.contains(&DeviceEvent::Write(*lba))));
        assert_eq!(log.last(), Some(&DeviceEvent::FlushOk));
        assert_eq!(stable_bytes(&mut fs, p).unwrap(), expected);
    }
}

#[test]
fn failed_write_prevents_barrier_and_can_be_retried() {
    let mut fs = volatile_volume(16, "barrier-write-error");
    let p = "/notes.txt";
    let expected = pattern(1730, 49);
    let entry = fs.write_all(p, &expected).unwrap();
    let lbas = fs.file_sectors(&entry).unwrap();
    let rejected = *lbas.last().unwrap();
    fs.device().log.clear();
    fs.device().reject_write = Some(rejected);
    assert_eq!(fs.sync_durable().unwrap_err(), FatError::Io);
    assert_eq!(fs.device().log.last(), Some(&DeviceEvent::WriteFailed(rejected)));
    assert!(!fs.device().log.contains(&DeviceEvent::FlushOk));
    assert_eq!(stable_bytes(&mut fs, p).unwrap_err(), FatError::NotFound);
    fs.device().reject_write = None;
    fs.sync_durable().unwrap();
    assert_eq!(stable_bytes(&mut fs, p).unwrap(), expected);
}

#[test]
fn failed_controller_barrier_is_retried_even_with_no_new_cached_writes() {
    let mut fs = volatile_volume(16, "barrier-device-error");
    let p = "/notes.txt";
    fs.write_all(p, b"one new complete file").unwrap();
    fs.device().behavior = FlushBehavior::FailOnce;
    assert_eq!(fs.sync_durable().unwrap_err(), FatError::Io);
    assert_eq!(stable_bytes(&mut fs, p).unwrap_err(), FatError::NotFound);
    assert_eq!(fs.device().log.last(), Some(&DeviceEvent::FlushFailed));
    fs.device().log.clear();
    fs.sync_durable().unwrap();
    assert_eq!(fs.device().log, [DeviceEvent::FlushOk]);
    assert_eq!(stable_bytes(&mut fs, p).unwrap(), b"one new complete file");
}

#[test]
fn unsupported_barrier_is_not_acknowledged() {
    let mut fs = volatile_volume(16, "barrier-unsupported");
    let p = "/notes.txt";
    fs.write_all(p, b"visible before power loss").unwrap();
    fs.device().behavior = FlushBehavior::Unsupported;
    assert_eq!(fs.sync_durable().unwrap_err(), FatError::Unsupported);
    assert_eq!(fs.device().log.last(), Some(&DeviceEvent::FlushUnsupported));
    assert_eq!(stable_bytes(&mut fs, p).unwrap_err(), FatError::NotFound);
}

#[test]
fn save_new_still_can_publish_metadata_before_durable_data() {
    let mut fs = volatile_volume(16, "barrier-save-new-gap");
    let p = "/notes.txt";
    let expected = pattern(793, 151);
    let entry = fs.write_all(p, &expected).unwrap();
    assert_eq!(fs.read_all(&entry).unwrap(), expected);
    // A controller could independently persist some/all already submitted
    // writes. File bytes still in the FAT cache have not even reached it.
    fs.device().commit_pending().unwrap();
    assert_ne!(stable_bytes(&mut fs, p).unwrap(), expected,
               "the normal write path is not a crash-atomic Save As transaction");
    fs.sync_durable().unwrap();
    assert_eq!(stable_bytes(&mut fs, p).unwrap(), expected);
}

mod volume_inventory_host {
    use super::*;
    use crate::volume_inventory::Layout;
    use std::{cell::RefCell, rc::Rc, sync::OnceLock};

    const ROOT_START: u64 = 2048;
    const SECOND_START: u64 = 38_912;
    const BLOCKS: u64 = 32_768;
    const DISK: u64 = SECOND_START + BLOCKS + 128;
    type Trace = Rc<RefCell<Vec<(bool, u64)>>>;

    fn raw_fat(name: &str) -> Vec<u8> {
        let path = std::env::temp_dir().join(std::format!("qah-inventory-{}-{}.img", std::process::id(), name));
        let result = Command::new("mkfs.fat").args(["-F", "16", "-n", name, "-C"])
            .arg(&path).arg("16384").output().expect("mkfs.fat (dosfstools required)");
        assert!(result.status.success());
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(bytes.len() as u64, BLOCKS * SECTOR_SIZE as u64);
        bytes
    }

    fn media() -> &'static (Vec<u8>, Vec<u8>) {
        static MEDIA: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        MEDIA.get_or_init(|| (raw_fat("INVROOT"), raw_fat("INVSECOND")))
    }

    #[derive(Clone)]
    struct Observed {
        first: Option<[u8; SECTOR_SIZE]>,
        root: &'static [u8],
        extra: Option<&'static [u8]>,
        trace: Trace,
    }

    impl BlockDevice for Observed {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
            self.trace.borrow_mut().push((false, lba));
            let (src, offset) = if let Some(first) = self.first.as_ref() {
                if lba == 0 {
                    buf.copy_from_slice(first);
                    return Ok(());
                }
                if lba >= SECOND_START && lba < SECOND_START + BLOCKS {
                    // Available for direct independent checks, but no inventory
                    // call may touch it while looking at the selected root.
                    (self.extra.ok_or(FatError::Io)?, lba - SECOND_START)
                } else {
                    (self.root, lba.checked_sub(ROOT_START).ok_or(FatError::Io)?)
                }
            } else {
                (self.root, lba)
            };
            let at = usize::try_from(offset * SECTOR_SIZE as u64).map_err(|_| FatError::Io)?;
            buf.copy_from_slice(src.get(at..at + SECTOR_SIZE).ok_or(FatError::Io)?);
            Ok(())
        }

        fn write_sector(&mut self, lba: u64, _buf: &[u8; SECTOR_SIZE]) -> Result<()> {
            self.trace.borrow_mut().push((true, lba));
            Err(FatError::Io)
        }
    }

    fn entry(mbr: &mut [u8; SECTOR_SIZE], i: usize, code: u8, first: u32, length: u32) {
        let at = 446 + i * 16;
        mbr[at..at + 16].fill(0);
        mbr[at + 4] = code;
        put32(mbr, at + 8, first);
        put32(mbr, at + 12, length);
    }

    fn mbr() -> [u8; SECTOR_SIZE] {
        let mut mbr = [0; SECTOR_SIZE];
        mbr[510..].copy_from_slice(&[0x55, 0xaa]);
        entry(&mut mbr, 0, 0x0e, ROOT_START as u32, BLOCKS as u32);
        entry(&mut mbr, 2, 0x0e, SECOND_START as u32, BLOCKS as u32);
        mbr
    }

    fn mount_on(mbr: Option<[u8; SECTOR_SIZE]>) -> Observed {
        let (root, extra) = media();
        Observed { first: mbr, root, extra: Some(extra), trace: Rc::new(RefCell::new(Vec::new())) }
    }

    fn assert_refused(mbr: [u8; SECTOR_SIZE], physical: Option<u64>, reason: Layout) {
        let source = mount_on(Some(mbr));
        let trace = Rc::clone(&source.trace);
        let (root, inv) = FatFs::mount_with_inventory(source, physical).unwrap();
        assert_eq!(root.label(), "INVROOT", "stock mount policy deliberately unchanged");
        assert_eq!(inv.layout, reason);
        assert!(inv.entries().next().is_none());
        assert!(!inv.report("test").contains("\nMBR"));
        drop(root);
        assert_eq!(trace.borrow().as_slice(), &[(false, 0), (false, ROOT_START)]);
    }

    #[test]
    fn actual_two_fat_volumes_inventory_matches_old_mount_read_trace() {
        let (root, second) = media();
        let other = Observed { first: None, root: second, extra: None, trace: Rc::new(RefCell::new(Vec::new())) };
        assert_eq!(FatFs::mount(other).unwrap().label(), "INVSECOND");

        let old = mount_on(Some(mbr()));
        let reads_before = Rc::clone(&old.trace);
        let old = FatFs::mount(old).unwrap();
        assert_eq!(old.label(), "INVROOT");
        drop(old);

        let new = mount_on(Some(mbr()));
        let reads_after = Rc::clone(&new.trace);
        let (fs, view) = FatFs::mount_with_inventory(new, Some(DISK)).unwrap();
        assert_eq!(fs.label(), "INVROOT");
        assert_eq!(view.layout, Layout::Mbr);
        assert_eq!(view.root_start, ROOT_START);
        assert_eq!(view.root_blocks, BLOCKS);
        let entries: Vec<_> = view.entries().copied().collect();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].mounted_root);
        assert_eq!(entries[0].slot, 1);
        assert_eq!(entries[1].slot, 3);
        assert_eq!(entries[1].first_lba, SECOND_START);
        assert!(!entries[1].mounted_root);
        for _ in 0..10 {
            let text = view.report("test");
            assert!(text.contains("MBR1 type=0e first-lba=2048 lbas=32768 mounted-root\n"));
            assert!(text.contains("MBR3 type=0e first-lba=38912 lbas=32768 unmounted-unprobed\n"));
            assert!(!text.contains("INVSECOND"));
        }
        drop(fs);
        assert_eq!(reads_before.borrow().as_slice(), &[(false, 0), (false, ROOT_START)]);
        assert_eq!(*reads_after.borrow(), *reads_before.borrow());
        assert_eq!(root.len(), second.len());
    }

    #[test]
    fn stock_superfloppy_lists_only_its_observed_root() {
        let source = mount_on(None);
        let trace = Rc::clone(&source.trace);
        let (fs, view) = FatFs::mount_with_inventory(source, Some(BLOCKS)).unwrap();
        assert_eq!(view.layout, Layout::WholeDisk);
        assert_eq!(view.root_kind, FatType::Fat16);
        assert!(view.entries().next().is_none());
        assert!(view.report("test").contains("Root: mounted / FAT16 first-lba=0 bpb-sectors=32768\n"));
        assert!(view.report("test").contains("Layout: whole-disk; secondary=none-in-root-view"));
        drop(fs);
        assert_eq!(trace.borrow().as_slice(), &[(false, 0)]);
    }

    #[test]
    fn no_capacity_no_secondary_records() {
        for capacity in [None, Some(0)] {
            assert_refused(mbr(), capacity, Layout::UnverifiedCapacity);
        }
    }

    #[test]
    fn overlap_off_disk_and_zero_extent_do_not_expose_secondary() {
        let mut bad = mbr();
        entry(&mut bad, 2, 0x0e, (ROOT_START + BLOCKS - 1) as u32, 32);
        assert_refused(bad, Some(DISK), Layout::Overlapping);
        let mut bad = mbr();
        entry(&mut bad, 2, 0x0e, (DISK - 1) as u32, 2);
        assert_refused(bad, Some(DISK), Layout::InvalidEntry);
        let mut bad = mbr();
        entry(&mut bad, 2, 0x0e, SECOND_START as u32, 0);
        assert_refused(bad, Some(DISK), Layout::InvalidEntry);
        let mut bad = mbr();
        entry(&mut bad, 2, 0x0e, u32::MAX - 2, 8);
        assert_refused(bad, Some(1u64 << 38), Layout::InvalidEntry);
    }

    #[test]
    fn protective_hybrid_or_extended_tables_are_not_scanned() {
        let mut bad = mbr();
        entry(&mut bad, 2, 0xee, SECOND_START as u32, BLOCKS as u32);
        assert_refused(bad, Some(DISK), Layout::ProtectiveOrHybrid);
        for code in [0x05, 0x0f, 0x85] {
            entry(&mut bad, 2, code, SECOND_START as u32, BLOCKS as u32);
            assert_refused(bad, Some(DISK), Layout::Extended);
        }
    }

    #[test]
    fn valid_root_bpb_outside_its_mbr_claim_is_explicitly_unverified() {
        let mut bad = mbr();
        entry(&mut bad, 0, 0x0e, ROOT_START as u32, (BLOCKS - 1) as u32);
        assert_refused(bad, Some(DISK), Layout::RootMismatch);
    }
}

mod durable_close;

#[path = "tests/create_only.rs"]
mod create_only;
