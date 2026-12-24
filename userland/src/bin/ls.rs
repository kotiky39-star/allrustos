//! Ring-3 directory listing, one name per line on stdout.
//! WP11.4: снимок каталога — библиотечный directory::read_dir (полный,
//! с отказом вместо усечения), вывод — io::write_all_fd.
#![no_std]
#![no_main]

extern crate alloc;

use userland::{Args, entry, eprintln};

entry!(main);

fn main(args: Args) -> i32 {
    if args.count() > 2 {
        eprintln!("usage: ls [directory]");
        return 2;
    }
    let path = args.get(1).unwrap_or(".");
    let entries = match userland::directory::read_dir(path) {
        Ok(entries) => entries,
        Err(userland::io::Error::Os(code)) if code == userland::errno::EFBIG => {
            eprintln!("ls: {}: directory exceeds listing buffer", path);
            return 2;
        }
        Err(error) => {
            eprintln!("ls: {}: {}", path, error);
            return 2;
        }
    };
    for entry in &entries {
        if userland::io::write_all_fd(abi::sys::STDOUT, entry.name.as_bytes()).is_err()
            || userland::io::write_all_fd(abi::sys::STDOUT, b"\n").is_err()
        {
            eprintln!("ls: error writing stdout");
            return 2;
        }
    }
    0
}
