//! qar — WP11.7.2: статический архив QARC из объектных файлов QOBJ.
//!
//! `qar -c lib.qa a.qo b.qo` собирает архив (имена членов — basename
//! путей, повторы запрещены), `qar -t lib.qa` печатает имена членов.
//! Линкер `qasld` подтягивает из архива только члены, определяющие
//! нужные символы. При ошибке выходной файл не создаётся: архив
//! собирается целиком в памяти. Ядро — `userland::qobj`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use userland::{Args, entry, eprintln, println};

entry!(main);

/// Предел одного объектного файла/архива; больше — честная ошибка.
const MAX_INPUT: usize = 8 * 1024 * 1024;

fn usage() -> i32 {
    eprintln!("usage: qar -c <lib.qa> <file.qo>... | qar -t <lib.qa>");
    2
}

fn read(path: &str) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0u8; MAX_INPUT];
    match userland::fs::read_bounded(path, &mut buf) {
        Ok(len) => {
            buf.truncate(len);
            buf.shrink_to_fit();
        buf.shrink_to_fit();
            Ok(buf)
        }
        Err(error) => {
            eprintln!("qar: {path}: {error}");
            Err(1)
        }
    }
}

/// Basename пути: имя члена архива.
fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

fn main(args: Args) -> i32 {
    match args.get(1) {
        Some("-c") => {
            let Some(archive) = args.get(2) else {
                return usage();
            };
            if args.count() < 4 {
                return usage();
            }
            let mut members: Vec<(String, Vec<u8>)> = Vec::new();
            for i in 3..args.count() {
                let Some(path) = args.get(i) else {
                    return usage();
                };
                if path.starts_with('-') {
                    return usage();
                }
                let bytes = match read(path) {
                    Ok(bytes) => bytes,
                    Err(code) => return code,
                };
                members.push((String::from(basename(path)), bytes));
            }
            let bytes = match userland::qobj::create_archive(&members) {
                Ok(bytes) => bytes,
                Err(error) => {
                    eprintln!("qar: {error}");
                    return 1;
                }
            };
            if let Err(error) = userland::fs::write(archive, &bytes) {
                eprintln!("qar: {archive}: {error}");
                return 1;
            }
            println!(
                "qar: created {archive} ({} member(s), {} bytes)",
                members.len(),
                bytes.len()
            );
            0
        }
        Some("-t") => {
            let Some(archive) = args.get(2) else {
                return usage();
            };
            if args.count() != 3 {
                return usage();
            }
            let bytes = match read(archive) {
                Ok(bytes) => bytes,
                Err(code) => return code,
            };
            match userland::qobj::parse_archive(&bytes) {
                Ok(members) => {
                    for (name, _) in &members {
                        println!("{name}");
                    }
                    0
                }
                Err(error) => {
                    eprintln!("qar: {archive}: {error}");
                    1
                }
            }
        }
        Some("--help" | "-h") => {
            println!("qar - QARC static archive tool (WP11.7.2)");
            println!("usage: qar -c <lib.qa> <file.qo>... | qar -t <lib.qa>");
            0
        }
        _ => usage(),
    }
}
