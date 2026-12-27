//! qcc — WP11.7.3: мини-компилятор маленького C-подобного языка
//! внутри QAH. `qcc file.qc [-o file.s]` пишет ассемблер для `qasm`
//! (проверяемый промежуточный текст цепочки qcc → qasm → ELF);
//! дальше `qasm file.s -o file.elf`. Язык — не C и не Rust, без
//! препроцессора; спецификация — `docs/qcc-language.md`, пример в
//! образе — `/docs/qcc-wc.qc`. Ядро — `userland::qcc`; здесь только
//! аргументы и файлы. При ошибке компиляции выходной файл не
//! создаётся и не трогается: запись только после успеха целиком.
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
    eprintln!("usage: qcc <file.qc> [-o <file.s>]");
    2
}

fn main(args: Args) -> i32 {
    let mut input: Option<&str> = None;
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
                println!("qcc - mini compiler for a small C-like language (WP11.7.3)");
                println!("usage: qcc <file.qc> [-o <file.s>]");
                println!("then:  qasm <file.s> -o <file.elf>");
                println!("types i64/u64/u8/void, pointers, arrays, if/while/for,");
                println!("no preprocessor; runtime: print_str/print_i64/read_file/exit");
                println!("example: /docs/qcc-wc.qc");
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
            output_owned = default_output(input);
            &output_owned
        }
    };

    let mut buf = vec![0u8; MAX_SOURCE];
    let len = match userland::fs::read_bounded(input, &mut buf) {
        Ok(len) => len,
        Err(error) => {
            eprintln!("qcc: {input}: {error}");
            return 1;
        }
    };
    let source = match core::str::from_utf8(&buf[..len]) {
        Ok(source) => source,
        Err(_) => {
            eprintln!("qcc: {input}: not valid UTF-8");
            return 1;
        }
    };
    let asm = match userland::qcc::compile(source) {
        Ok(asm) => asm,
        Err(error) => {
            eprintln!("qcc: {input}: {error}");
            return 1;
        }
    };
    if let Err(error) = userland::fs::write(output, asm.as_bytes()) {
        eprintln!("qcc: {output}: {error}");
        return 1;
    }
    println!("qcc: {input} -> {output} ({} bytes)", asm.len());
    0
}

/// `file.qc` → `file.s`; без известного расширения `.s` добавляется.
fn default_output(input: &str) -> String {
    for ext in [".qc", ".q"] {
        if let Some(stem) = input.strip_suffix(ext) {
            return alloc::format!("{stem}.s");
        }
    }
    alloc::format!("{input}.s")
}
