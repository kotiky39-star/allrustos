//! Optional ring-3 status formatting service. Boot does not start it yet.
#![no_std]
#![no_main]

mod status_protocol;

use abi::sys::errno;
use status_protocol::{Pair, Transfer};
use userland::{Args, entry};

entry!(main);

struct InheritedPair;

fn transfer(raw: i64) -> Transfer {
    if raw == -errno::EINTR {
        Transfer::Interrupted
    } else {
        match usize::try_from(raw) {
            Ok(n) => Transfer::Count(n),
            Err(_) => Transfer::Error(raw),
        }
    }
}

impl Pair for InheritedPair {
    fn has_pair(&mut self, snapshot_fd: u64, response_fd: u64) -> bool {
        // The current COS pipe ABI looks up the handle and direction even for
        // empty I/O; no payload is sent or consumed, and empty reads do not wait.
        // This is ONLY validation of the inherited fd contract, not authority.
        userland::write(response_fd, &[]) == 0 && userland::read(snapshot_fd, &mut []) == 0
    }

    fn read(&mut self, fd: u64, dst: &mut [u8]) -> Transfer {
        transfer(userland::read(fd, dst))
    }

    fn write(&mut self, fd: u64, src: &[u8]) -> Transfer {
        transfer(userland::write(fd, src))
    }
}

fn main(_args: Args) -> i32 {
    match status_protocol::serve(&mut InheritedPair) {
        Ok(()) => 0,
        Err(fault) => fault.exit_code(),
    }
}
