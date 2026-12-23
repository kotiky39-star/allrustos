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
