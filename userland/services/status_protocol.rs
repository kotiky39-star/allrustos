//! Fixed service transport. No pathname, argv, stdio fallback, heap, or polling.
use qah_status_v1::{DecodeError, LEFT_CAP, RIGHT_CAP, SnapshotV1, V1_LEN};

pub const SNAPSHOT_FD: u64 = 22;
pub const RESPONSE_FD: u64 = 23;
pub const INTERRUPT_LIMIT: usize = 4;
pub const RESPONSE_LEN: usize = 16 + LEFT_CAP + RIGHT_CAP;

const RESPONSE_MAGIC: &[u8; 4] = b"QAHL";
const RESPONSE_VERSION: u16 = 1;
const LEFT_OFFSET: usize = 16;
const RIGHT_OFFSET: usize = LEFT_OFFSET + LEFT_CAP;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transfer {
    Count(usize),
    Interrupted,
    Error(i64),
}

pub trait Pair {
    /// One empty-I/O check, not a proof of authority or a readiness check.
    fn has_pair(&mut self, snapshot_fd: u64, response_fd: u64) -> bool;
    fn read(&mut self, fd: u64, dst: &mut [u8]) -> Transfer;
    fn write(&mut self, fd: u64, src: &[u8]) -> Transfer;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    MissingPair,
    TruncatedSnapshot,
    InvalidSnapshot(DecodeError),
    Formatting,
    Read(i64),
    Write(i64),
    ReadInterrupted,
    WriteInterrupted,
    InvalidReadCount,
    InvalidWriteCount,
    WriteZero,
}

impl Failure {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::MissingPair => 69,
            Self::TruncatedSnapshot | Self::InvalidSnapshot(_) => 65,
            Self::Formatting => 70,
            Self::Read(_)
            | Self::Write(_)
            | Self::ReadInterrupted
            | Self::WriteInterrupted
            | Self::InvalidReadCount
            | Self::InvalidWriteCount
            | Self::WriteZero => 74,
        }
    }
}

fn read_exact_snapshot(pair: &mut impl Pair, frame: &mut [u8; V1_LEN]) -> Result<bool, Failure> {
    let mut filled = 0;
    let mut interrupts = 0;
    while filled < frame.len() {
        let dst = &mut frame[filled..];
        match pair.read(SNAPSHOT_FD, dst) {
            Transfer::Count(0) if filled == 0 => return Ok(false),
            Transfer::Count(0) => return Err(Failure::TruncatedSnapshot),
            Transfer::Count(n) if n <= dst.len() => filled += n,
            Transfer::Count(_) => return Err(Failure::InvalidReadCount),
            Transfer::Interrupted if interrupts < INTERRUPT_LIMIT => interrupts += 1,
            Transfer::Interrupted => return Err(Failure::ReadInterrupted),
            Transfer::Error(err) => return Err(Failure::Read(err)),
        }
    }
    Ok(true)
}

fn response_for(snapshot: &[u8; V1_LEN]) -> Result<[u8; RESPONSE_LEN], Failure> {
    let typed = SnapshotV1::decode(snapshot).map_err(Failure::InvalidSnapshot)?;
    let lines = typed.format().map_err(|_| Failure::Formatting)?;
    let left = lines.left().as_bytes();
    let right = lines.right().as_bytes();
    let mut frame = [0; RESPONSE_LEN];
    if left.is_empty() || right.is_empty() || left.len() > LEFT_CAP || right.len() > RIGHT_CAP {
        return Err(Failure::Formatting);
    }
    frame[..4].copy_from_slice(RESPONSE_MAGIC);
    frame[4..6].copy_from_slice(&RESPONSE_VERSION.to_le_bytes());
    frame[6..8].copy_from_slice(&(RESPONSE_LEN as u16).to_le_bytes());
    frame[8..10].copy_from_slice(&(left.len() as u16).to_le_bytes());
    frame[10..12].copy_from_slice(&(right.len() as u16).to_le_bytes());
    frame[LEFT_OFFSET..LEFT_OFFSET + left.len()].copy_from_slice(left);
    frame[RIGHT_OFFSET..RIGHT_OFFSET + right.len()].copy_from_slice(right);
    Ok(frame)
}

fn write_exact_response(pair: &mut impl Pair, frame: &[u8; RESPONSE_LEN]) -> Result<(), Failure> {
    // All subsequent operations are on the remaining slice of this one frame.
    let mut left: &[u8] = &frame[..];
    let mut interrupts = 0;
    while !left.is_empty() {
        match pair.write(RESPONSE_FD, left) {
            Transfer::Count(0) => return Err(Failure::WriteZero),
            Transfer::Count(n) if n <= left.len() => left = &left[n..],
            Transfer::Count(_) => return Err(Failure::InvalidWriteCount),
            Transfer::Interrupted if interrupts < INTERRUPT_LIMIT => interrupts += 1,
            Transfer::Interrupted => return Err(Failure::WriteInterrupted),
            Transfer::Error(err) => return Err(Failure::Write(err)),
        }
    }
    Ok(())
}

pub fn serve(pair: &mut impl Pair) -> Result<(), Failure> {
    if !pair.has_pair(SNAPSHOT_FD, RESPONSE_FD) {
        return Err(Failure::MissingPair);
    }
    loop {
        let mut input = [0; V1_LEN];
        if !read_exact_snapshot(pair, &mut input)? {
            return Ok(());
        }
        let output = response_for(&input)?;
        write_exact_response(pair, &output)?;
    }
}
