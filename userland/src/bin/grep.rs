//! Ring-3 literal substring filter. Reads stdin and writes complete matching lines.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use userland::{Args, entry, eprintln};

entry!(main);

fn emit_if_matching(line: &[u8], pattern: &[u8]) -> Result<bool, ()> {
    let text = line.strip_suffix(b"\n").unwrap_or(line);
    if !pattern.is_empty() && !text.windows(pattern.len()).any(|s| s == pattern) {
        return Ok(false);
    }
    let mut bytes = line;
    while !bytes.is_empty() {
        let n = userland::write(1, bytes);
        if n <= 0 {
            eprintln!("grep: error writing stdout");
            return Err(());
        }
        bytes = &bytes[n as usize..];
    }
    Ok(true)
}

fn main(args: Args) -> i32 {
    let Some(pattern) = args.get(1).filter(|_| args.count() == 2) else {
        eprintln!("usage: grep <literal>");
        return 2;
    };
    let mut line = Vec::new();
    let mut buffer = [0; 1024];
    let mut found = false;
    loop {
        let n = userland::read(0, &mut buffer);
        if n < 0 {
            eprintln!("grep: {}", userland::error_text(n));
            return 2;
        }
        if n == 0 {
            if !line.is_empty() {
                match emit_if_matching(&line, pattern.as_bytes()) {
                    Ok(matched) => found |= matched,
                    Err(()) => return 2,
                }
            }
            return i32::from(!found);
        }
        for chunk in buffer[..n as usize].split_inclusive(|&b| b == b'\n') {
            if line.try_reserve(chunk.len()).is_err() {
                eprintln!("grep: out of memory");
                return 2;
            }
            line.extend_from_slice(chunk);
            if line.ends_with(b"\n") {
                match emit_if_matching(&line, pattern.as_bytes()) {
                    Ok(matched) => found |= matched,
                    Err(()) => return 2,
                }
                line.clear();
            }
        }
    }
}
