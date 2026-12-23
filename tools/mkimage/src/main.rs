//! mkimage — host-утилита для работы с FAT-образом диска COS.
//!
//! Использует тот же драйвер `fat`, что и ядро, поэтому каждая сборка образа
//! заодно проверяет драйвер на реальной ФС, созданной `mkfs.fat`.
//!
//! Команды:
//!   mkimage put  <image> <host_dir> [--epoch <unix-seconds>] — скопировать дерево каталога в корень образа
//!   mkimage ls   <image> [path]       — показать каталог
//!   mkimage cat  <image> <path>       — вывести файл
//!   mkimage info <image>              — сведения о томе

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use fat::{BlockDevice, FatError, FatFs, FatTimestamp, FatType, SECTOR_SIZE};

/// Образ диска как блочное устройство.
struct ImageFile {
    file: File,
    put_timestamp: Option<FatTimestamp>,
}

impl BlockDevice for ImageFile {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> fat::Result<()> {
        self.file.seek(SeekFrom::Start(lba * SECTOR_SIZE as u64)).map_err(|_| FatError::Io)?;
        self.file.read_exact(buf).map_err(|_| FatError::Io)
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> fat::Result<()> {
        self.file.seek(SeekFrom::Start(lba * SECTOR_SIZE as u64)).map_err(|_| FatError::Io)?;
        self.file.write_all(buf).map_err(|_| FatError::Io)
    }

    fn timestamp(&self) -> FatTimestamp {
        self.put_timestamp.unwrap_or_else(|| {
            timestamp_at(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
        })
    }
}

fn timestamp_at(secs: u64) -> FatTimestamp {
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    FatTimestamp::new(y as u16, m as u8, d as u8, (rem / 3600) as u8, (rem % 3600 / 60) as u8, (rem % 60) as u8)
}

fn parse_put_epoch(raw: &str) -> Result<FatTimestamp, String> {
    const FAT_MIN: u64 = 315_532_800; // 1980-01-01 00:00:00 UTC
    const FAT_MAX: u64 = 4_354_819_199; // 2107-12-31 23:59:59 UTC
    let invalid = || "put --epoch needs decimal Unix seconds in FAT range 1980–2107".to_string();
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let secs: u64 = raw.parse().map_err(|_| invalid())?;
    if !(FAT_MIN..=FAT_MAX).contains(&secs) {
        return Err(invalid());
    }
    Ok(timestamp_at(secs))
}

/// Дни с 1970-01-01 -> (год, месяц, день) по алгоритму Говарда Хиннанта.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn open_fs_with_clock(image: &str, put_timestamp: Option<FatTimestamp>) -> Result<FatFs<ImageFile>, String> {
    let file = OpenOptions::new().read(true).write(true).open(image).map_err(|e| format!("{image}: {e}"))?;
    FatFs::mount(ImageFile { file, put_timestamp }).map_err(|e| format!("{image}: {}", e.as_str()))
}

fn open_fs(image: &str) -> Result<FatFs<ImageFile>, String> {
    open_fs_with_clock(image, None)
}

/// Рекурсивно копирует `host` в `dest` внутри образа.
fn put_tree(fs: &mut FatFs<ImageFile>, host: &Path, dest: &str) -> Result<(), String> {
    let mut entries: Vec<_> = std::fs::read_dir(host)
        .map_err(|e| format!("{}: {e}", host.display()))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let target = if dest == "/" { format!("/{name}") } else { format!("{dest}/{name}") };
        let path = entry.path();
        if path.is_dir() {
            fs.mkdir_p(&target).map_err(|e| format!("mkdir {target}: {}", e.as_str()))?;
            println!("  [dir ] {target}");
            put_tree(fs, &path, &target)?;
        } else {
            let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            fs.write_all(&target, &data).map_err(|e| format!("write {target}: {}", e.as_str()))?;
            // Проверка чтением: драйвер должен вернуть ровно то, что записал.
            let entry = fs.lookup(&target).map_err(|e| format!("verify {target}: {}", e.as_str()))?;
            let back = fs.read_all(&entry).map_err(|e| format!("verify {target}: {}", e.as_str()))?;
            if back != data {
                return Err(format!("verify {target}: read-back mismatch"));
            }
            println!("  [file] {target} ({} bytes)", data.len());
        }
    }
    Ok(())
}

fn cmd_ls(fs: &mut FatFs<ImageFile>, path: &str) -> Result<(), String> {
    let dir = fs.lookup(path).map_err(|e| format!("{path}: {}", e.as_str()))?;
    for e in fs.read_dir(&dir).map_err(|e| format!("{path}: {}", e.as_str()))? {
        let m = e.modified;
        println!(
            "{} {:>9}  {:04}-{:02}-{:02} {:02}:{:02}  {:<12} {}",
            if e.is_dir() { 'd' } else { '-' },
            e.size,
            m.year(),
            m.month(),
            m.day(),
            m.hour(),
            m.minute(),
            e.short_name_string(),
            e.name
        );
    }
    Ok(())
}

fn cmd_put(image: &str, dir: &str, timestamp: Option<FatTimestamp>) -> Result<(), String> {
    let mut fs = open_fs_with_clock(image, timestamp)?;
    put_tree(&mut fs, Path::new(dir), "/")?;
    // WP6.1: данные пишутся через кэш с отложенной записью — сброс на диск.
    fs.sync().map_err(|e| e.as_str().to_string())?;
    let stats = fs.stats().map_err(|e| e.as_str().to_string())?;
    println!(
        "mkimage: done, {} of {} clusters free",
        stats.free_clusters, stats.total_clusters
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let usage = "usage: mkimage put <image> <dir> [--epoch <unix-seconds>] | ls <image> [path] | cat <image> <path> | info <image>";
    match args {
        [cmd, image, dir] if cmd == "put" => cmd_put(image, dir, None),
        [cmd, image, dir, flag, value] if cmd == "put" && flag == "--epoch" => {
            // Validate before opening the destination. The fixed clock is scoped to this put.
            cmd_put(image, dir, Some(parse_put_epoch(value)?))
        }
        [cmd, image] if cmd == "ls" => cmd_ls(&mut open_fs(image)?, "/"),
        [cmd, image, path] if cmd == "ls" => cmd_ls(&mut open_fs(image)?, path),
        [cmd, image, path] if cmd == "cat" => {
            let mut fs = open_fs(image)?;
            let entry = fs.lookup(path).map_err(|e| format!("{path}: {}", e.as_str()))?;
            let data = fs.read_all(&entry).map_err(|e| format!("{path}: {}", e.as_str()))?;
            std::io::stdout().write_all(&data).map_err(|e| e.to_string())
        }
        [cmd, image] if cmd == "info" => {
            let mut fs = open_fs(image)?;
            let stats = fs.stats().map_err(|e| e.as_str().to_string())?;
            println!("type       : {}", if stats.fat_type == FatType::Fat32 { "FAT32" } else { "FAT16" });
            println!("label      : {}", fs.label());
            println!("partition  : LBA {}", stats.partition_start);
            println!("cluster    : {} bytes", stats.cluster_size);
            println!("clusters   : {} total, {} free", stats.total_clusters, stats.free_clusters);
            Ok(())
        }
        _ => Err(usage.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mkimage: {message}");
            ExitCode::FAILURE
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epoch_is_decimal_in_fat_range_and_rounds_down_odd_seconds() {
        let start = parse_put_epoch("315532800").unwrap();
        let same_tick = parse_put_epoch("315532801").unwrap();
        let end = parse_put_epoch("4354819199").unwrap();
        assert_eq!((start.year(), start.month(), start.day(), start.second()), (1980, 1, 1, 0));
        assert_eq!((start.date, start.time), (same_tick.date, same_tick.time));
        assert_eq!((end.year(), end.month(), end.day(), end.hour(), end.minute(), end.second()), (2107, 12, 31, 23, 59, 58));
        for bad in ["", "+315532800", "315532799", "4354819200", "99999999999", "3155 32800"] {
            assert!(parse_put_epoch(bad).is_err(), "{bad}");
        }
    }
}
