//! WP4.4: фаззинг драйвера FAT на хосте (`make fuzz ITER=N`).
//! Мутирует реальный образ FAT и случайные байты; требует, чтобы
//! `FatFs::mount`, `lookup` и `read_dir` не паниковали.

use std::process::Command;

use fat::{BlockDevice, FatError, FatFs, SECTOR_SIZE};

struct MemDisk(Vec<u8>);
impl BlockDevice for MemDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), FatError> {
        let at = lba as usize * SECTOR_SIZE;
        buf.copy_from_slice(self.0.get(at..at + SECTOR_SIZE).ok_or(FatError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, _lba: u64, _buf: &[u8; SECTOR_SIZE]) -> Result<(), FatError> {
        Ok(())
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn valid_fat_image() -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("cos-fuzz-fat-{}.img", std::process::id()));
    let _ = std::fs::remove_file(&path);
    // `-s 1`: один сектор на кластер, иначе mkfs.fat отвергает FAT16 на 1 МиБ.
    let ok = Command::new("mkfs.fat")
        .args(["-F", "16", "-s", "1", "-n", "FUZZ", "-C"])
        .arg(&path)
        .arg("4096")
        .stdout(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let bytes = if ok { std::fs::read(&path).unwrap_or_default() } else { Vec::new() };
    let _ = std::fs::remove_file(&path);
    assert!(!bytes.is_empty(), "fuzz_fat: mkfs.fat не создал образ (нужен mkfs.fat на хосте)");
    // Пишем один файл в образ, чтобы fuzz lookup/read_dir имел реальные данные.
    struct RwDisk(Vec<u8>);
    impl BlockDevice for RwDisk {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), FatError> {
            let at = lba as usize * SECTOR_SIZE;
            buf.copy_from_slice(self.0.get(at..at + SECTOR_SIZE).ok_or(FatError::Io)?);
            Ok(())
        }
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), FatError> {
            let at = lba as usize * SECTOR_SIZE;
            self.0.get_mut(at..at + SECTOR_SIZE).ok_or(FatError::Io)?.copy_from_slice(buf);
            Ok(())
        }
    }
    let mut fs = FatFs::mount(RwDisk(bytes)).expect("образ mkfs.fat монтируется");
    fs.write_all("/seed.txt", b"fuzz").expect("запись seed.txt");
    fs.sync().expect("sync seed.txt");
    fs.device().0.clone()
}

#[test]
fn fuzz_fat_no_panic() {
    let iters = std::env::var("ITER")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10_000);
    let seed = valid_fat_image();
    let mut rng = Rng(0xDEAD_BEEF_CAFE);
    let mut panics = 0u64;
    // Доказательство, что мутации реально доходят до разбора: счётчики
    // успешных монтирований и найденного `seed.txt` (печатаются с `--nocapture`).
    let mut mounted = 0u64;
    let mut seed_hits = 0u64;
    for i in 0..iters {
        let data = if i % 2 == 0 {
            let mut d = seed.clone();
            // Мутируем первые 64 КиБ (загрузочный сектор, FAT и корневой каталог).
            let span = d.len().min(65536);
            for _ in 0..1 + rng.below(8) {
                let idx = rng.below(span);
                d[idx] = rng.next() as u8;
            }
            d
        } else {
            let len = 512 + rng.below(512 * 64);
            let mut d = vec![0u8; len];
            for b in d.iter_mut() {
                *b = rng.next() as u8;
            }
            if rng.below(10) == 0 && len >= 512 {
                d[0] = 0xEB;
                d[510] = 0x55;
                d[511] = 0xAA;
                d[11] = 0x00;
                d[12] = 0x02;
                d[13] = 1;
                d[16] = 1;
            }
            d
        };
        let result = std::panic::catch_unwind(|| {
            let mut hit = (false, false);
            if let Ok(mut fs) = FatFs::mount(MemDisk(data)) {
                hit.0 = true;
                let root = fs.root();
                let _ = fs.read_dir(&root);
                hit.1 = fs.lookup("/seed.txt").is_ok();
                let _ = fs.lookup("/no/such/path");
            }
            hit
        });
        match result {
            Ok((mounted_ok, seed_found)) => {
                mounted += u64::from(mounted_ok);
                seed_hits += u64::from(seed_found);
            }
            Err(_) => panics += 1,
        }
    }
    eprintln!("fuzz_fat: {} iterations, {} mounted, {} seed.txt hits", iters, mounted, seed_hits);
    assert_eq!(panics, 0, "fuzz_fat: {} panics over {} iterations", panics, iters);
    assert!(mounted > 0, "fuzz_fat: ни один образ не смонтировался — мутации не доходят до разбора");
}
