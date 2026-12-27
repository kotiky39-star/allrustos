//! qasld — WP11.7.2: линкер объектных файлов QOBJ и архивов QARC.
//!
//! `qasld main.qo lib.qa [-o hello.elf]` разрешает символы, раскладывает
//! секции по схеме ELF 11.7.1 (ET_EXEC, база 0x400000) и пишет ELF,
//! который запускается обычным shell/exec. Из архивов подтягиваются
//! только нужные члены. Дубли/неразрешённые символы — ошибка с именами,
//! выходной файл при ошибке не создаётся и не трогается: линковка
//! целиком в памяти, запись только после успеха. Ядро —
//! `userland::qobj`; здесь только аргументы и файлы.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use userland::{Args, entry, eprintln, println};

entry!(main);

/// Предел одного входного файла (объект или архив); больше — честная
/// ошибка, не усечение.
const MAX_INPUT: usize = 8 * 1024 * 1024;
/// Предел числа входов командной строки.
const MAX_INPUTS: usize = 64;

fn usage() -> i32 {
    eprintln!("usage: qasld <file.qo|lib.qa>... [-o <file.elf>]");
    2
}

fn main(args: Args) -> i32 {
    let mut inputs: Vec<&str> = Vec::new();
    let mut output: Option<&str> = None;
    let mut i = 1;
    while i < args.count() {
        match args.get(i) {
            Some("-o") => {
                let Some(path) = args.get(i + 1) else {
                    return usage();
                };
                if output.is_some() {
                    return usage();
                }
                output = Some(path);
                i += 2;
            }
            Some("--help" | "-h") => {
                println!("qasld - QOBJ/QARC linker (WP11.7.2)");
                println!("usage: qasld <file.qo|lib.qa>... [-o <file.elf>]");
                println!("entry: global _start or start of .text; default output a.elf");
                return 0;
            }
            Some(path) if !path.starts_with('-') => {
                if inputs.len() >= MAX_INPUTS {
                    eprintln!("qasld: too many inputs (limit {MAX_INPUTS})");
                    return 1;
                }
                inputs.push(path);
                i += 1;
            }
            _ => return usage(),
        }
    }
    if inputs.is_empty() {
        return usage();
    }
    let output = output.unwrap_or("a.elf");

    let mut named: Vec<(String, Vec<u8>)> = Vec::new();
    for path in &inputs {
        let mut buf = vec![0u8; MAX_INPUT];
        let len = match userland::fs::read_bounded(path, &mut buf) {
            Ok(len) => len,
            Err(error) => {
                eprintln!("qasld: {path}: {error}");
                return 1;
            }
        };
        buf.truncate(len);
        buf.shrink_to_fit();
        named.push((String::from(*path), buf));
    }
    let elf = match userland::qobj::link(&named) {
        Ok(elf) => elf,
        Err(error) => {
            eprintln!("qasld: {error}");
            return 1;
        }
    };
    if let Err(error) = userland::fs::write(output, &elf) {
        eprintln!("qasld: {output}: {error}");
        return 1;
    }
    println!(
        "qasld: {} input(s) -> {output} ({} bytes)",
        inputs.len(),
        elf.len()
    );
    0
}
