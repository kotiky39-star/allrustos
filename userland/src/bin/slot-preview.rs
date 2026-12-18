//! Preview only. A supplied active slot is a hypothesis, never observed boot state.
#![no_std]
#![no_main]

#[path = "../slot_layout.rs"]
mod layout;

use abi::sys::{
    open_flags::O_RDONLY,
    seek::{SEEK_END, SEEK_SET},
};
use layout::{Image, Reject, Request, SECTOR};
use userland::{Args, entry, println};

entry!(main);

struct ReadOnly(u64);
impl Drop for ReadOnly {
    fn drop(&mut self) {
        userland::close(self.0);
    }
}

impl Image for ReadOnly {
    fn len(&mut self) -> Result<u64, Reject> {
        u64::try_from(userland::seek(self.0, 0, SEEK_END)).map_err(|_| Reject::Io)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject> {
        let at = i64::try_from(offset).map_err(|_| Reject::Io)?;
        if userland::seek(self.0, at, SEEK_SET) != at {
            return Err(Reject::Io);
        }
        let mut bytes: &mut [u8] = &mut buf[..];
        while !bytes.is_empty() {
            let n = usize::try_from(userland::read(self.0, bytes)).map_err(|_| Reject::Io)?;
            if n == 0 || n > bytes.len() {
                return Err(Reject::Io);
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }
}

fn rejected(reason: Reject) -> i32 {
    println!(
        "slot-preview: refused {}; read-only; no install",
        reason.label()
    );
    2
}

fn main(args: Args) -> i32 {
    if args.count() != 5 {
        println!("usage: slot-preview IMAGE A|B CANDIDATE_SEQUENCE REQUIRED_BYTES");
        return rejected(Reject::Arguments);
    }
    let (Some(path), Some(active), Some(seq), Some(bytes)) =
        (args.get(1), args.get(2), args.get(3), args.get(4))
    else {
        return rejected(Reject::Arguments);
    };
    let req = match Request::parse(active, seq, bytes) {
        Ok(req) => req,
        Err(e) => return rejected(e),
    };
    let fd = userland::open(path, O_RDONLY);
    if fd < 0 {
        return rejected(Reject::Io);
    }
    let preview = match layout::inspect(&mut ReadOnly(fd as u64), &req) {
        Ok(preview) => preview,
        Err(e) => return rejected(e),
    };
    println!(
        "slot-preview: assumed-active={} candidate-sequence={} target={} LBA={}..{} raw-bytes={} requested={}",
        req.assumed_active.label(),
        req.candidate_sequence,
        preview.inactive.label(),
        preview.region.first_lba,
        preview.region.last_lba,
        preview.capacity,
        req.required_bytes
    );
    if let Some(remaining) = preview.remaining {
        println!(
            "slot-preview: raw-fit surplus={}; not filesystem free space; read-only; no install",
            remaining
        );
        0
    } else {
        println!(
            "slot-preview: insufficient raw capacity; not filesystem free space; read-only; no install"
        );
        3
    }
}
