//! Список каталога для конвейеров. По одному имени в строке.
#![no_std]
#![no_main]

use userland::{Args, entry, eprintln};
use userland::{directory::read_dir, io::write_all_fd};

entry!(main);

fn main(args: Args) -> i32 {
    let Ok(operand) = args.operand() else {
        eprintln!("usage: ls [directory]");
        return 2;
    };
    let path = operand.unwrap_or(".");
    let entries = match read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("ls: {}: {}", path, error);
            return 2;
        }
    };
    for entry in entries {
        let mut line = entry.name;
        line.push('\n');
        if let Err(error) = write_all_fd(abi::sys::STDOUT, line.as_bytes()) {
            eprintln!("ls: error writing stdout: {}", error);
            return 2;
        }
    }
    0
}
