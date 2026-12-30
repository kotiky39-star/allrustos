//! WP16.3 stage-ab shell command: stage components into the inactive slot
//! of a GPT image file and arm it as the trial boot (see stage_ab.rs for
//! the commit boundaries). The component hashes come from the command
//! line until WP16.2 signed manifests supply them; that proves the writer
//! mechanics, not package authenticity. The image is a regular file, as
//! with slot-preview: no real boot disk is written from ring 3.
//!
//! In Live/RAM mode the kernel write gate answers EROFS and staging
//! refuses read-only before any trial is committed.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../stage_ab.rs"]
mod stage;

use abi::stage_control::Copies;
use abi::sys::{
    errno,
    open_flags::{O_RDONLY, O_RDWR},
    seek::{SEEK_END, SEEK_SET},
};
use alloc::vec::Vec;
use stage::layout::Slot;
use stage::{Component, DevError, Device, Source, StageError};
use userland::io::File;
use userland::{Args, entry, println};

entry!(main);

const SECTOR: usize = 512;

fn dev_error(error: userland::io::Error) -> DevError {
    if error.raw_code() == Some(errno::EROFS) {
        DevError::ReadOnly
    } else {
        DevError::Io
    }
}

/// Guest binding: a regular GPT image file. There is no fsync syscall yet,
/// so flush closes and reopens the file; that drops the descriptor but the
/// kernel FAT cache may still serve the reread. A block-device binding
/// must issue a real device flush at the same boundaries.
struct ImageFile {
    path: &'static str,
    file: Option<File>,
}
impl ImageFile {
    fn open(path: &'static str) -> Result<Self, DevError> {
        Ok(Self {
            path,
            file: Some(File::open(path, O_RDWR).map_err(dev_error)?),
        })
    }
    fn file(&mut self) -> Result<&mut File, DevError> {
        self.file.as_mut().ok_or(DevError::Io)
    }
    fn seek_sector(&mut self, lba: u64) -> Result<(), DevError> {
        let offset = i64::try_from(lba.checked_mul(SECTOR as u64).ok_or(DevError::Io)?)
            .map_err(|_| DevError::Io)?;
        if self.file()?.seek(offset, SEEK_SET).map_err(dev_error)? != offset as u64 {
            return Err(DevError::Io);
        }
        Ok(())
    }
}
impl Device for ImageFile {
    fn len(&mut self) -> Result<u64, DevError> {
        self.file()?.seek(0, SEEK_END).map_err(dev_error)
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), DevError> {
        self.seek_sector(lba)?;
        self.file()?.read_exact(buf).map_err(dev_error)
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR]) -> Result<(), DevError> {
        self.seek_sector(lba)?;
        self.file()?.write_all(buf).map_err(dev_error)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        if let Some(file) = self.file.take() {
            file.close().map_err(dev_error)?;
        }
        self.file = Some(File::open(self.path, O_RDWR).map_err(dev_error)?);
        Ok(())
    }
}

impl Source for File {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, DevError> {
        File::read(self, buf).map_err(dev_error)
    }
}

fn parse_hex_digest(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        out[i] = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

fn refused(error: StageError) -> i32 {
    match error {
        StageError::CommitUncertain => {
            println!("stage-ab: commit uncertain; trial state unknown, check boot control");
            4
        }
        StageError::SourceDigest(index) | StageError::VerifyDigest(index) => {
            println!(
                "stage-ab: refused {} component={}; no trial committed",
                error.label(),
                index + 1
            );
            2
        }
        StageError::InsufficientSpace => {
            println!("stage-ab: refused insufficient-space; no trial committed");
            3
        }
        _ => {
            println!("stage-ab: refused {}; no trial committed", error.label());
            2
        }
    }
}

fn check(path: &'static str) -> i32 {
    let mut image = match ImageFile::open(path) {
        Ok(image) => image,
        Err(DevError::ReadOnly) => return refused(StageError::ReadOnly),
        Err(_) => return refused(StageError::Io),
    };
    match stage::inspect_boot_control(&mut image) {
        Ok((_, Copies::Current { record, .. })) => {
            let trial = record.trial.map_or("none", |slot| slot.label());
            // selected= is the loader's next-boot choice from this same
            // record; tries/previous/reason follow so --check can be
            // compared field-by-field with boot-status after a confirm
            // or rollback rewrote the record.
            println!(
                "stage-ab: boot-control generation={} active={} active-sequence={} trial={} trial-sequence={} selected={} tries-left={} previous={} reason={}",
                record.generation,
                record.active.label(),
                record.active_sequence,
                trial,
                record.trial_sequence,
                record.selected().label(),
                record.tries_left,
                record.previous.map_or("none", |slot| slot.label()),
                record.reason.label()
            );
            0
        }
        Ok((_, Copies::Uninitialized)) => {
            println!("stage-ab: boot-control uninitialized; no slot selected by record");
            0
        }
        Ok((_, Copies::TornFirstCommit { .. })) => {
            println!("stage-ab: boot-control torn first commit; no slot selected by record");
            0
        }
        Ok((_, Copies::Ambiguous)) => refused(StageError::BootControlAmbiguous),
        Err(error) => refused(error),
    }
}

fn main(args: Args) -> i32 {
    if args.count() == 3 && args.get(1) == Some("--check") {
        return match args.get(2) {
            Some(path) => check(path),
            None => refused(StageError::Arguments),
        };
    }
    if !matches!(args.count(), 6 | 8 | 10) {
        println!("usage: stage-ab IMAGE A|B SEQUENCE PAYLOAD SHA256 [PAYLOAD SHA256 ...]");
        println!("       stage-ab --check IMAGE");
        return refused(StageError::Arguments);
    }
    let (Some(path), Some(active), Some(sequence)) = (args.get(1), args.get(2), args.get(3))
    else {
        return refused(StageError::Arguments);
    };
    let assumed_active = match active {
        "A" => Slot::A,
        "B" => Slot::B,
        _ => return refused(StageError::Arguments),
    };
    let Ok(sequence) = sequence.parse::<u64>() else {
        return refused(StageError::Arguments);
    };
    if sequence == 0 {
        return refused(StageError::Arguments);
    }

    let mut image = match ImageFile::open(path) {
        Ok(image) => image,
        Err(DevError::ReadOnly) => return refused(StageError::ReadOnly),
        Err(_) => return refused(StageError::Io),
    };
    let count = (args.count() - 4) / 2;
    let mut files: Vec<File> = Vec::new();
    let mut specs: Vec<(u64, [u8; 32])> = Vec::new();
    for i in 0..count {
        let (Some(payload), Some(digest)) = (args.get(4 + 2 * i), args.get(5 + 2 * i)) else {
            return refused(StageError::Arguments);
        };
        let Some(digest) = parse_hex_digest(digest) else {
            return refused(StageError::Arguments);
        };
        let mut file = match File::open(payload, O_RDONLY) {
            Ok(file) => file,
            Err(_) => return refused(StageError::Io),
        };
        let size = match file.seek(0, SEEK_END).and_then(|end| {
            file.seek(0, SEEK_SET).map(|_| end)
        }) {
            Ok(size) => size,
            Err(_) => return refused(StageError::Io),
        };
        files.push(file);
        specs.push((size, digest));
    }
    let mut components: Vec<Component<'_>> = files
        .iter_mut()
        .zip(specs.iter())
        .map(|(file, &(size, sha256))| Component { size, sha256, source: file })
        .collect();
    match stage::stage(&mut image, assumed_active, sequence, &mut components) {
        Ok(staged) => {
            println!(
                "stage-ab: staged target={} sequence={} generation={} components={} bytes={} trial armed; not confirmed",
                staged.target.label(),
                sequence,
                staged.generation,
                count,
                staged.bytes
            );
            println!("stage: active slot intact");
            0
        }
        Err(error) => refused(error),
    }
}
