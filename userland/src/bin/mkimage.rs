//! mkimage — WP11.7.4: инструменты образа внутри QAH (ring 3).
//!
//! `mkimage build <src> -o <out.img> [--size-mib N] [--manifest <f>] [path...]`
//! собирает загрузочный FAT-образ из компонентов на диске (по
//! умолчанию `kernel.elf`, `EFI/BOOT/BOOTX64.EFI`, `bin`, `lib`
//! относительно `<src>`) с воспроизводимостью WP16.1 и проверяет его
//! чтением обратно (sha256-манифест). `mkimage check <image>
//! [--manifest <f>]` — та же проверка готового образа.
//! `mkimage pack <loader> <kernel> <root> -o <pkg> ...` собирает
//! неподписанный кандидат пакета WP16.2: ключ выпуска в госте не
//! хранится, подписание внешнее. `mkimage verify <pkg> <policy>` —
//! проверка подписи внутри QAH (`abi::release`, как release-verify).
//! Ядро — `userland::imgtool`; здесь только аргументы и файлы гостя.
//! При ошибке выходной файл удаляется: кандидат-артефакт либо целый,
//! либо отсутствует.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::crypto::Sha256;
use abi::release::{Input, Reject};
use abi::sys::open_flags::{O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY};
use fat::{BlockDevice, FatError, FatType, SECTOR_SIZE};
use userland::imgtool::{
    self, ImageError, PackMeta, Source, SourceEntry,
};
use userland::io::File;
use userland::{Args, entry, eprintln, println};

entry!(main);

const DEFAULT_PATHS: [&str; 4] = ["kernel.elf", "EFI/BOOT/BOOTX64.EFI", "bin", "lib"];
const MAX_DEPTH: usize = 16;
/// Образы до этого размера собираются/проверяются целиком в RAM:
/// посекторная запись в файл на том же диске квадратична (ядро на
/// каждую запись проходит цепочку кластеров файла образа). Лимит
/// процесса — 64 МиБ, образ в RAM плюс буферы обязаны помещаться.
const RAM_IMAGE_MAX_MIB: u32 = 24;

fn usage() -> i32 {
    eprintln!("usage: mkimage build <src> -o <out.img> [--size-mib N] [--manifest <file>] [path...]");
    eprintln!("       mkimage check <image> [--manifest <file>]");
    eprintln!("       mkimage pack <loader> <kernel> <root> -o <pkg> --key-id N --sequence N");
    eprintln!("                    --version A.B.C --source-rev <40hex> --abi-digest <64hex>");
    eprintln!("                    --base-digest <64hex> [--dep <id>:<seq>]... | --meta <file>");
    eprintln!("       mkimage verify <package.qrp> <policy.rtp>");
    2
}

/// Файл гостя как блочное устройство образа: seek + чтение/запись.
/// Позиция кэшируется: последовательные сектора не платят seek.
struct FileDevice {
    file: File,
    pos: Option<u64>,
}

impl FileDevice {
    fn new(file: File) -> Self {
        Self { file, pos: None }
    }
    fn at(&mut self, lba: u64) -> fat::Result<()> {
        let byte = lba * SECTOR_SIZE as u64;
        if self.pos != Some(byte) {
            self.file
                .seek(byte as i64, userland::seek::SEEK_SET)
                .map_err(|_| FatError::Io)?;
            self.pos = Some(byte);
        }
        Ok(())
    }
    fn advance(&mut self, bytes: usize) {
        if let Some(pos) = self.pos.as_mut() {
            *pos += bytes as u64;
        }
    }
}

impl BlockDevice for FileDevice {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> fat::Result<()> {
        self.at(lba)?;
        self.file.read_exact(buf).map_err(|_| FatError::Io)?;
        self.advance(SECTOR_SIZE);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> fat::Result<()> {
        self.at(lba)?;
        self.file.write_all(buf).map_err(|_| FatError::Io)?;
        self.advance(SECTOR_SIZE);
        Ok(())
    }
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fat::Result<()> {
        self.at(lba)?;
        self.file.read_exact(buf).map_err(|_| FatError::Io)?;
        self.advance(buf.len());
        Ok(())
    }
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> fat::Result<()> {
        self.at(lba)?;
        self.file.write_all(buf).map_err(|_| FatError::Io)?;
        self.advance(buf.len());
        Ok(())
    }
}

/// Источник компонентов: файлы гостя под корнем `<src>`.
struct GuestSource {
    root: String,
}

impl GuestSource {
    fn guest_path(&self, image_path: &str) -> String {
        if self.root == "/" {
            String::from(image_path)
        } else {
            format!("{}{}", self.root.trim_end_matches('/'), image_path)
        }
    }
}

impl Source for GuestSource {
    fn read_chunks(
        &mut self,
        path: &str,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), ImageError>,
    ) -> Result<u64, ImageError> {
        let guest = self.guest_path(path);
        let mut file = File::open(&guest, O_RDONLY)
            .map_err(|e| ImageError { message: format!("{guest}: {e}") })?;
        let mut total = 0u64;
        let mut buf = alloc::vec![0u8; 64 * 1024];
        let result = loop {
            match file.read(&mut buf) {
                Ok(0) => break Ok(total),
                Ok(n) => {
                    if let Err(e) = sink(&buf[..n]) {
                        break Err(e);
                    }
                    total += n as u64;
                }
                Err(e) => {
                    break Err(ImageError {
                        message: format!("{guest}: {e}"),
                    });
                }
            }
        };
        let closed = file.close();
        match (result, closed) {
            (Ok(n), Ok(())) => Ok(n),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(ImageError {
                message: format!("{guest}: close: {e}"),
            }),
        }
    }
}

/// Рекурсивно собирает записи дерева `<src>/<rel>`; путь в образе —
/// `/<rel>/...`. Дети каталога сортируются по имени для детерминизма
/// (ядро imgtool дополнительно сортирует по полному пути).
fn collect(
    root: &str,
    rel: &str,
    known: Option<(bool, u64)>,
    depth: usize,
    entries: &mut Vec<SourceEntry>,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{rel}: directory tree deeper than {MAX_DEPTH}"));
    }
    let guest = if root == "/" {
        format!("/{rel}")
    } else {
        format!("{}/{rel}", root.trim_end_matches('/'))
    };
    let is_dir = match known {
        Some((is_dir, size)) => {
            if !is_dir {
                entries.push(SourceEntry {
                    path: format!("/{rel}"),
                    is_dir: false,
                    size,
                });
                return Ok(());
            }
            true
        }
        None => userland::directory::read_dir(&guest).is_ok(),
    };
    if !is_dir {
        let size = file_size(root, rel)?;
        entries.push(SourceEntry {
            path: format!("/{rel}"),
            is_dir: false,
            size,
        });
        return Ok(());
    }
    entries.push(SourceEntry {
        path: format!("/{rel}"),
        is_dir: true,
        size: 0,
    });
    let mut children = userland::directory::read_dir(&guest)
        .map_err(|e| format!("{guest}: {e}"))?;
    children.sort_by(|a, b| a.name.cmp(&b.name));
    for child in children {
        collect(
            root,
            &format!("{rel}/{}", child.name),
            Some((child.is_dir, u64::from(child.size))),
            depth + 1,
            entries,
        )?;
    }
    Ok(())
}

fn file_size(root: &str, rel: &str) -> Result<u64, String> {
    let (parent_rel, name) = match rel.rfind('/') {
        Some(at) => (&rel[..at], &rel[at + 1..]),
        None => ("", rel),
    };
    let parent_guest = if parent_rel.is_empty() {
        String::from(root)
    } else if root == "/" {
        format!("/{parent_rel}")
    } else {
        format!("{}/{parent_rel}", root.trim_end_matches('/'))
    };
    let children = userland::directory::read_dir(&parent_guest)
        .map_err(|e| format!("{parent_guest}: {e}"))?;
    for child in children {
        if child.name == name && !child.is_dir {
            return Ok(u64::from(child.size));
        }
    }
    Err(format!("{rel}: not found under {root}"))
}

fn fat_name(t: FatType) -> &'static str {
    match t {
        FatType::Fat16 => "FAT16",
        FatType::Fat32 => "FAT32",
    }
}

/// Пишет готовый образ из RAM в файл кусками по 256 КиБ.
fn write_image_file(out: &str, bytes: &[u8]) -> Result<(), String> {
    let mut file = File::open(out, O_WRONLY | O_CREAT | O_TRUNC)
        .map_err(|e| format!("{out}: {e}"))?;
    let written = bytes
        .chunks(256 * 1024)
        .try_for_each(|chunk| file.write_all(chunk))
        .map_err(|e| format!("{out}: {e}"));
    let closed = file.close().map_err(|e| format!("{out}: close: {e}"));
    written.and(closed)
}

fn cmd_build(args: &Args) -> i32 {
    let mut src: Option<&str> = None;
    let mut out: Option<&str> = None;
    let mut manifest_path: Option<&str> = None;
    let mut size_mib: u32 = 64;
    let mut paths: Vec<&str> = Vec::new();
    let mut i = 2;
    while i < args.count() {
        match args.get(i) {
            Some("-o") => {
                out = args.get(i + 1);
                i += 2;
            }
            Some("--manifest") => {
                manifest_path = args.get(i + 1);
                i += 2;
            }
            Some("--size-mib") => {
                match args.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                    Some(n) => size_mib = n,
                    None => return usage(),
                }
                i += 2;
            }
            Some(path) if !path.starts_with('-') && src.is_none() => {
                src = Some(path);
                i += 1;
            }
            Some(path) if !path.starts_with('-') => {
                paths.push(path.trim_matches('/'));
                i += 1;
            }
            _ => return usage(),
        }
    }
    let (Some(src), Some(out)) = (src, out) else {
        return usage();
    };
    if paths.is_empty() {
        paths = DEFAULT_PATHS.to_vec();
    }
    // Образ не должен включать сам себя или затирать компонент.
    for rel in &paths {
        let guest = if src == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", src.trim_end_matches('/'))
        };
        if out == guest || out.starts_with(&format!("{guest}/")) {
            eprintln!("mkimage: output {out} is inside source {guest}");
            return 1;
        }
    }
    let mut entries = Vec::new();
    for rel in &paths {
        if let Err(e) = collect(src, rel, None, 0, &mut entries) {
            eprintln!("mkimage: {e}");
            return 1;
        }
    }
    let mut source = GuestSource { root: String::from(src) };
    // Сборка в RAM (проверка чтением обратно — там же), затем один
    // последовательный проход записи файла крупными кусками.
    // Большие образы пишутся посекторно в файл: медленнее, но без
    // лимита памяти процесса.
    let built = if size_mib <= RAM_IMAGE_MAX_MIB {
        let mut dev = imgtool::RamDevice::new(size_mib);
        match imgtool::build_image(&mut dev, size_mib, &entries, &mut source) {
            Ok(report) => write_image_file(out, dev.as_bytes()).map(|()| report),
            Err(e) => Err(e.message),
        }
    } else {
        match File::open(out, O_RDWR | O_CREAT | O_TRUNC) {
            Ok(file) => {
                let mut dev = FileDevice::new(file);
                let report = imgtool::build_image(&mut dev, size_mib, &entries, &mut source);
                let closed = dev.file.close();
                match (report, closed) {
                    (Ok(r), Ok(())) => Ok(r),
                    (Err(e), _) => Err(e.message),
                    (Ok(_), Err(e)) => Err(format!("{out}: close: {e}")),
                }
            }
            Err(e) => Err(format!("{out}: {e}")),
        }
    };
    let report = match built {
        Ok(r) => r,
        Err(e) => {
            let _ = userland::fs::remove_file(out);
            eprintln!("mkimage: build failed: {e} (output removed)");
            return 1;
        }
    };
    let manifest = imgtool::manifest_text(&report.files);
    let mut sha = Sha256::new();
    let _ = sha.update(manifest.as_bytes());
    println!(
        "mkimage: built {out} ({}, {size_mib} MiB, {} files, {} dirs)",
        fat_name(report.fat_type),
        report.files.len(),
        report.dirs.len()
    );
    println!("mkimage: manifest sha256 {}", imgtool::hex(&sha.finish()));
    if let Some(path) = manifest_path {
        if let Err(e) = userland::fs::write(path, manifest.as_bytes()) {
            eprintln!("mkimage: {path}: {e}");
            return 1;
        }
        println!("mkimage: manifest written to {path}");
    }
    0
}

fn cmd_check(args: &Args) -> i32 {
    let mut image: Option<&str> = None;
    let mut manifest_path: Option<&str> = None;
    let mut i = 2;
    while i < args.count() {
        match args.get(i) {
            Some("--manifest") => {
                manifest_path = args.get(i + 1);
                i += 2;
            }
            Some(path) if !path.starts_with('-') && image.is_none() => {
                image = Some(path);
                i += 1;
            }
            _ => return usage(),
        }
    }
    let Some(image) = image else {
        return usage();
    };
    let mut file = match File::open(image, O_RDONLY) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("mkimage: {image}: {e}");
            return 1;
        }
    };
    let size = file.seek(0, userland::seek::SEEK_END).unwrap_or(0);
    let _ = file.seek(0, userland::seek::SEEK_SET);
    // Небольшой образ читается целиком в RAM крупными кусками и
    // проверяется там; большой — посекторно из файла.
    let checked = if size <= u64::from(RAM_IMAGE_MAX_MIB) * 1024 * 1024 {
        let mut bytes = alloc::vec![0u8; size as usize];
        let read = bytes
            .chunks_mut(256 * 1024)
            .try_for_each(|chunk| file.read_exact(chunk))
            .map_err(|e| format!("{image}: {e}"));
        let closed = file.close().map_err(|e| format!("{image}: close: {e}"));
        match read.and(closed) {
            Ok(()) => {
                let mut dev = imgtool::RamDevice::from_bytes(bytes);
                imgtool::verify_image(&mut dev).map_err(|e| e.message)
            }
            Err(e) => Err(e),
        }
    } else {
        let mut dev = FileDevice::new(file);
        let report = imgtool::verify_image(&mut dev);
        let closed = dev.file.close();
        match (report, closed) {
            (Ok(r), Ok(())) => Ok(r),
            (Err(e), _) => Err(e.message),
            (Ok(_), Err(e)) => Err(format!("{image}: close: {e}")),
        }
    };
    let report = match checked {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mkimage: check failed: {e}");
            return 1;
        }
    };
    for file in &report.files {
        println!("{} {} {}", imgtool::hex(&file.digest), file.size, file.path);
    }
    if let Some(path) = manifest_path {
        let mut buf = alloc::vec![0u8; 256 * 1024];
        let len = match userland::fs::read_bounded(path, &mut buf) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("mkimage: {path}: {e}");
                return 1;
            }
        };
        let text = match core::str::from_utf8(&buf[..len]) {
            Ok(t) => t,
            Err(_) => {
                eprintln!("mkimage: {path}: not valid UTF-8");
                return 1;
            }
        };
        match imgtool::parse_manifest(text) {
            Ok(expected) if expected == report.files => {}
            Ok(_) => {
                eprintln!("mkimage: check failed: manifest mismatch for {image}");
                return 1;
            }
            Err(e) => {
                eprintln!("mkimage: {path}: {e}");
                return 1;
            }
        }
    }
    println!(
        "mkimage: check ok {image} ({}, {} files, {} dirs)",
        fat_name(report.fat_type),
        report.files.len(),
        report.dirs.len()
    );
    0
}

/// Копирует компонент в открытый пакет, считая sha256 на лету;
/// возвращает (размер, дайджест) для манифеста. Один проход чтения:
/// заголовок пакета пишется после payload seek-ом в начало файла.
fn append_component(out: &mut File, path: &str) -> Result<(u64, [u8; 32]), String> {
    let mut file = File::open(path, O_RDONLY).map_err(|e| format!("{path}: {e}"))?;
    let mut sha = Sha256::new();
    let mut total = 0u64;
    let mut buf = alloc::vec![0u8; 256 * 1024];
    let result = loop {
        match file.read(&mut buf) {
            Ok(0) => break Ok((total, sha.finish())),
            Ok(n) => {
                if sha.update(&buf[..n]).is_none() {
                    break Err(format!("{path}: file too large to hash"));
                }
                if let Err(e) = out.write_all(&buf[..n]) {
                    break Err(format!("package write: {e}"));
                }
                total += n as u64;
            }
            Err(e) => break Err(format!("{path}: {e}")),
        }
    };
    let closed = file.close();
    match (result, closed) {
        (Ok(v), Ok(())) => Ok(v),
        (Err(e), _) => Err(e),
        (Ok(_), Err(e)) => Err(format!("{path}: close: {e}")),
    }
}

fn parse_version(s: &str) -> Option<[u16; 3]> {
    let mut parts = s.split('.');
    let v = [
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    ];
    if parts.next().is_some() { None } else { Some(v) }
}

fn parse_source_rev(s: &str) -> Option<[u8; 20]> {
    // 40 hex = 20 байт ревизии; дополняем до дайджеста.
    if s.len() != 40 {
        return None;
    }
    let padded = format!("{s}{}", "0".repeat(24));
    let digest = imgtool::parse_digest(&padded).ok()?;
    digest[..20].try_into().ok()
}

fn parse_dep(s: &str) -> Option<(u32, u64)> {
    let (id, seq) = s.split_once(':')?;
    Some((id.parse().ok()?, seq.parse().ok()?))
}

fn cmd_pack(args: &Args) -> i32 {
    let mut components: Vec<&str> = Vec::new();
    let mut out: Option<&str> = None;
    let mut key_id: Option<u32> = None;
    let mut sequence: Option<u64> = None;
    let mut version: Option<[u16; 3]> = None;
    let mut source_rev: Option<[u8; 20]> = None;
    let mut abi_digest = None;
    let mut base_digest = None;
    let mut deps: Vec<(u32, u64)> = Vec::new();
    // --meta <file>: метаданные строками key=value (dep повторяется).
    // Длинные дайджесты не влезают в строку shell, файл — основной
    // способ задать их в госте; флаги командной строки перекрывают.
    let mut scan = 2;
    while scan < args.count() {
        if args.get(scan) == Some("--meta") {
            let Some(path) = args.get(scan + 1) else {
                return usage();
            };
            let mut buf = alloc::vec![0u8; 16 * 1024];
            let len = match userland::fs::read_bounded(path, &mut buf) {
                Ok(n) => n,
                Err(e) => {
                    eprintln!("mkimage: {path}: {e}");
                    return 1;
                }
            };
            let Ok(text) = core::str::from_utf8(&buf[..len]) else {
                eprintln!("mkimage: {path}: not valid UTF-8");
                return 1;
            };
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let Some((key, value)) = line.split_once('=') else {
                    eprintln!("mkimage: {path}: bad meta line {line:?}");
                    return 1;
                };
                let ok = match key.trim() {
                    "key-id" => {
                        key_id = value.trim().parse().ok();
                        key_id.is_some()
                    }
                    "sequence" => {
                        sequence = value.trim().parse().ok();
                        sequence.is_some()
                    }
                    "version" => {
                        version = parse_version(value.trim());
                        version.is_some()
                    }
                    "source-rev" => {
                        source_rev = parse_source_rev(value.trim());
                        source_rev.is_some()
                    }
                    "abi-digest" => {
                        abi_digest = imgtool::parse_digest(value.trim()).ok();
                        abi_digest.is_some()
                    }
                    "base-digest" => {
                        base_digest = imgtool::parse_digest(value.trim()).ok();
                        base_digest.is_some()
                    }
                    "dep" => match parse_dep(value.trim()) {
                        Some(dep) => {
                            deps.push(dep);
                            true
                        }
                        None => false,
                    },
                    _ => false,
                };
                if !ok {
                    eprintln!("mkimage: {path}: bad meta line {line:?}");
                    return 1;
                }
            }
        }
        scan += 1;
    }
    let mut i = 2;
    while i < args.count() {
        let value = args.get(i + 1);
        match args.get(i) {
            Some("--meta") => {}
            Some("-o") => out = value,
            Some("--key-id") => key_id = value.and_then(|s| s.parse().ok()),
            Some("--sequence") => sequence = value.and_then(|s| s.parse().ok()),
            Some("--version") => version = value.and_then(parse_version),
            Some("--source-rev") => source_rev = value.and_then(parse_source_rev),
            Some("--abi-digest") => {
                abi_digest = value.and_then(|s| imgtool::parse_digest(s).ok());
            }
            Some("--base-digest") => {
                base_digest = value.and_then(|s| imgtool::parse_digest(s).ok());
            }
            Some("--dep") => {
                let parsed = value.and_then(parse_dep);
                match parsed {
                    Some(dep) => deps.push(dep),
                    None => return usage(),
                }
            }
            Some(path) if !path.starts_with('-') => {
                components.push(path);
                i += 1;
                continue;
            }
            _ => return usage(),
        }
        i += 2;
    }
    let (Some(out), Some(key_id), Some(sequence), Some(version), Some(source_revision),
        Some(abi_digest), Some(base_digest)) =
        (out, key_id, sequence, version, source_rev, abi_digest, base_digest)
    else {
        return usage();
    };
    if components.len() != 3 {
        return usage();
    }
    if components.contains(&out) {
        eprintln!("mkimage: output {out} is also a component");
        return 1;
    }
    let meta = PackMeta {
        key_id,
        sequence,
        version,
        source_revision,
        abi_digest,
        base_digest,
        deps,
    };
    // Длина заголовка зависит только от числа зависимостей: сначала
    // placeholder той же длины, payload одним проходом с хэшами,
    // затем настоящий заголовок seek-ом в начало.
    let dummy = [(1u64, [1u8; 32]); 3];
    let (placeholder, _) = match imgtool::unsigned_package_header(&meta, &dummy) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mkimage: pack failed: {e}");
            return 1;
        }
    };
    let mut file = match File::open(out, O_RDWR | O_CREAT | O_TRUNC) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("mkimage: {out}: {e}");
            return 1;
        }
    };
    let mut hashed = [(0u64, [0u8; 32]); 3];
    let written = file
        .write_all(&placeholder)
        .map_err(|e| format!("package write: {e}"))
        .and_then(|()| {
            for (slot, path) in hashed.iter_mut().zip(&components) {
                *slot = append_component(&mut file, path)?;
            }
            let (header, manifest_digest) =
                imgtool::unsigned_package_header(&meta, &hashed).map_err(|e| e.message)?;
            if header.len() != placeholder.len() {
                return Err("internal: header length changed".into());
            }
            file.seek(0, userland::seek::SEEK_SET)
                .map_err(|e| format!("{out}: seek: {e}"))?;
            file.write_all(&header)
                .map_err(|e| format!("package write: {e}"))?;
            Ok(manifest_digest)
        });
    let closed = file.close();
    let manifest_digest = match written.and_then(|d| closed.map(|()| d).map_err(|e| format!("{out}: close: {e}"))) {
        Ok(d) => d,
        Err(e) => {
            let _ = userland::fs::remove_file(out);
            eprintln!("mkimage: pack failed: {e} (output removed)");
            return 1;
        }
    };
    println!(
        "mkimage: packed unsigned candidate {out} (sequence {sequence}, version {}.{}.{})",
        version[0], version[1], version[2]
    );
    println!("mkimage: manifest sha256 {}", imgtool::hex(&manifest_digest));
    println!("mkimage: signature slot is zero; sign externally, no release key in guest");
    0
}

struct Reader(File);

impl Input for Reader {
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, Reject> {
        self.0.read(bytes).map_err(|_| Reject::Io)
    }
}

fn cmd_verify(args: &Args) -> i32 {
    if args.count() != 4 {
        return usage();
    }
    let (Some(pkg), Some(policy_path)) = (args.get(2), args.get(3)) else {
        return usage();
    };
    let policy_file = match File::open(policy_path, O_RDONLY) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("mkimage: cannot open policy: {e}");
            return 2;
        }
    };
    let policy = match abi::release::read_policy(&mut Reader(policy_file)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mkimage: policy rejected: {e:?}");
            return 1;
        }
    };
    let package = match File::open(pkg, O_RDONLY) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("mkimage: cannot open package: {e}");
            return 2;
        }
    };
    match abi::release::verify_package(&mut Reader(package), &policy) {
        Ok(v) => {
            println!(
                "mkimage: package accepted sequence {} version {}.{}.{} key {}; not installed",
                v.sequence, v.version[0], v.version[1], v.version[2], v.key_id
            );
            0
        }
        Err(e) => {
            eprintln!("mkimage: package rejected: {e:?}");
            1
        }
    }
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        Some("build") => cmd_build(&args),
        Some("check") => cmd_check(&args),
        Some("pack") => cmd_pack(&args),
        Some("verify") => cmd_verify(&args),
        Some("--help" | "-h") => {
            println!("mkimage - image tools inside QAH (WP11.7.4)");
            println!("build <src> -o <out.img> [--size-mib N] [--manifest <f>] [path...]");
            println!("check <image> [--manifest <f>]   read-back list + sha256 manifest");
            println!("pack <loader> <kernel> <root> -o <pkg> ...   unsigned WP16.2 candidate");
            println!("verify <pkg> <policy>            signature check only, no release key");
            0
        }
        _ => usage(),
    }
}
