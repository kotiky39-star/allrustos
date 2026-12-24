//! Ring-3 reader for the experimental release preflight. It has no write or
//! install operation, and its policy is caller input, not an authority.
#![no_std]
#![no_main]

#[path = "../release_preflight.rs"]
mod preflight;

use abi::sys::open_flags::O_RDONLY;
use preflight::{Input, Reject};
use userland::{Args, entry, eprintln, println};

entry!(main);

// WP11.4.2: библиотечный io::File вместо локальной обёртки дескриптора.
impl Input for userland::io::File {
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, Reject> {
        userland::io::File::read(self, bytes).map_err(|_| Reject::Io)
    }
}

fn open_read_only(path: &str) -> Result<userland::io::File, userland::io::Error> {
    userland::io::File::open(path, O_RDONLY)
}

fn main(args: Args) -> i32 {
    if args.count() != 3 {
        eprintln!("usage: release-preflight <package.qrf> <separate-policy.chk>");
        return 2;
    }
    let (Some(pkg), Some(policy)) = (args.get(1), args.get(2)) else { return 2; };
    let mut policy_file = match open_read_only(policy) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("release preflight: cannot open policy: {}", e);
            return 2;
        }
    };
    let policy = match preflight::read_policy(&mut policy_file) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("release preflight: policy rejected: {:?}", e);
            return 1;
        }
    };
    let mut package = match open_read_only(pkg) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("release preflight: cannot open package: {}", e);
            return 2;
        }
    };
    match preflight::verify(&mut package, &policy) {
        Ok(sequence) => {
            println!("release preflight: integrity matched (sequence {}); not authorized for install", sequence);
            0
        }
        Err(e) => {
            eprintln!("release preflight: rejected: {:?}", e);
            1
        }
    }
}
