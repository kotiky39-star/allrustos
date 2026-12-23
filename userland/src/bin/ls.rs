//! Ring-3 directory listing, one name per line on stdout.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use userland::{Args, entry, eprintln};

entry!(main);

fn main(args: Args) -> i32 {
    if args.count() > 2 {
        eprintln!("usage: ls [directory]");
        return 2;
    }
    let path = args.get(1).unwrap_or(".");
    let mut buffer = vec![0; 64 * 1024];
    let count = userland::readdir(path, &mut buffer);
    if count < 0 {
        eprintln!("ls: {}: {}", path, userland::error_text(count));
        return 2;
    }
    // READDIR can omit a trailing row on overflow. A FAT LFN holds at most 255
    // UTF-16 units (<= 765 UTF-8 bytes); a row including size and separators fits
    // in 1 KiB. Refuse possible incomplete snapshots instead of hiding entries.
    if buffer.len() - (count as usize) < 1024 {
        eprintln!("ls: {}: directory exceeds listing buffer", path);
        return 2;
    }
    for row in buffer[..count as usize].split_inclusive(|&b| b == b'\n') {
        let Some(name) = row.splitn(3, |&b| b == b'\t').nth(2) else {
            eprintln!("ls: malformed directory entry");
            return 2;
        };
        if !write_all(name) {
            return 2;
        }
    }
    0
}

fn write_all(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let n = userland::write(1, bytes);
        if n <= 0 {
            eprintln!("ls: error writing stdout");
            return false;
        }
        bytes = &bytes[n as usize..];
    }
    true
}
