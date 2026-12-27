//! qasm — WP11.7.1/11.7.2: ассемблер подмножества x86-64 внутри QAH.
//!
//! `qasm file.s [-o file.elf]` собирает исходник в ELF64 ET_EXEC
//! (база 0x400000), который запускается обычным shell/exec.
//! `qasm -c file.s [-o file.qo]` пишет объектный файл QOBJ (секции,
//! символы, релокации) для линкера `qasld`. Ядро и раскладка — в
//! `userland::qasm`/`userland::qobj`; здесь только аргументы и файлы.
//! При ошибке сборки выходной файл не создаётся и не трогается:
//! запись происходит только после успешной сборки целиком в памяти.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use userland::{Args, entry, eprintln, println};

entry!(main);

/// Предел исходника; больше — честная ошибка, не усечение.
const MAX_SOURCE: usize = 512 * 1024;

fn usage() -> i32 {
    eprintln!("usage: qasm [-c] <file.s> [-o <file.elf|file.qo>]");
    2
}

fn main(args: Args) -> i32 {
    let mut input: Option<&str> = None;
    let mut output: Option<&str> = None;
    let mut object = false;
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
            Some("-c") => {
                if object {
                    return usage();
                }
                object = true;
                i += 1;
            }
            Some("--help" | "-h") => {
                println!("qasm - x86-64 subset assembler (WP11.7.1/11.7.2)");
                println!("usage: qasm [-c] <file.s> [-o <file.elf|file.qo>]");
                println!("entry: _start label or start of .text; syscalls via int 0x80");
                println!("-c: write QOBJ object for qasld (.globl exports a symbol)");
                return 0;
            }
            Some(path) if !path.starts_with('-') && input.is_none() => {
                input = Some(path);
                i += 1;
            }
            _ => return usage(),
        }
    }
    let Some(input) = input else {
        return usage();
    };
    let output_owned: String;
    let output = match output {
        Some(path) => path,
        None => {
            output_owned = default_output(input, object);
            &output_owned
        }
    };

    let mut buf = vec![0u8; MAX_SOURCE];
    let len = match userland::fs::read_bounded(input, &mut buf) {
        Ok(len) => len,
        Err(error) => {
            eprintln!("qasm: {input}: {error}");
            return 1;
        }
    };
    let source = match core::str::from_utf8(&buf[..len]) {
        Ok(source) => source,
        Err(_) => {
            eprintln!("qasm: {input}: not valid UTF-8");
            return 1;
        }
    };
    let bytes = if object {
        match userland::qasm::assemble_object_parts(source)
            .map_err(|error| alloc::format!("{error}"))
            .and_then(|parts| {
                userland::qobj::write_object(&parts)
                    .map_err(|error| alloc::format!("{error}"))
            }) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("qasm: {input}: {error}");
                return 1;
            }
        }
    } else {
        match userland::qasm::assemble(source) {
            Ok(elf) => elf,
            Err(error) => {
                eprintln!("qasm: {input}: {error}");
                return 1;
            }
        }
    };
    if let Err(error) = userland::fs::write(output, &bytes) {
        eprintln!("qasm: {output}: {error}");
        return 1;
    }
    println!("qasm: {input} -> {output} ({} bytes)", bytes.len());
    0
}

/// `file.s` → `file.elf` (с `-c` — `file.qo`); без известного
/// расширения расширение добавляется рядом.
fn default_output(input: &str, object: bool) -> String {
    let suffix = if object { "qo" } else { "elf" };
    for ext in [".s", ".S", ".asm"] {
        if let Some(stem) = input.strip_suffix(ext) {
            return alloc::format!("{stem}.{suffix}");
        }
    }
    alloc::format!("{input}.{suffix}")
}
