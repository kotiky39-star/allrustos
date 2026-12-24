//! Exact buffers for the reviewed QAHS/QAHL V1 worker.
use qah_status_v1::{LEFT_CAP, RIGHT_CAP, SnapshotV1, V1_LEN};

pub const SNAPSHOT_FD: u64 = 22;
pub const RESPONSE_FD: u64 = 23;
pub const SNAPSHOT_LEN: usize = V1_LEN;
pub const RESPONSE_LEN: usize = 16 + LEFT_CAP + RIGHT_CAP;

pub struct Sample {
    pub layout_ru: bool,
    pub scrolled: bool,
    pub year: u16,
    pub clock: [u8; 5],
    pub tasks: u32,
    pub foreground: u32,
    pub uptime_ms: u64,
    pub usable: u64,
    pub free: u64,
}

pub struct Packet {
    pub snapshot: [u8; SNAPSHOT_LEN],
    pub expected: [u8; RESPONSE_LEN],
}

pub fn packet(sample: Sample) -> Option<Packet> {
    let mut snapshot = [0; SNAPSHOT_LEN];
    snapshot[..8].copy_from_slice(b"QAHS\x01\0\x38\0");
    snapshot[8] = u8::from(sample.layout_ru);
    snapshot[9] = u8::from(sample.scrolled);
    snapshot[10..12].copy_from_slice(&sample.year.to_le_bytes());
    snapshot[12..17].copy_from_slice(&sample.clock);
    snapshot[20..24].copy_from_slice(&sample.tasks.to_le_bytes());
    snapshot[24..28].copy_from_slice(&sample.foreground.to_le_bytes());
    snapshot[32..40].copy_from_slice(&sample.uptime_ms.to_le_bytes());
    snapshot[40..48].copy_from_slice(&sample.usable.to_le_bytes());
    snapshot[48..56].copy_from_slice(&sample.free.to_le_bytes());
    let lines = SnapshotV1::decode(&snapshot).ok()?.format().ok()?;
    let (left, right) = (lines.left().as_bytes(), lines.right().as_bytes());
    if left.is_empty() || right.is_empty() || left.len() > LEFT_CAP || right.len() > RIGHT_CAP {
        return None;
    }
    let mut expected = [0; RESPONSE_LEN];
    expected[..8].copy_from_slice(b"QAHL\x01\0\xd0\0");
    expected[8..10].copy_from_slice(&(left.len() as u16).to_le_bytes());
    expected[10..12].copy_from_slice(&(right.len() as u16).to_le_bytes());
    expected[16..16 + left.len()].copy_from_slice(left);
    let at = 16 + LEFT_CAP;
    expected[at..at + right.len()].copy_from_slice(right);
    Some(Packet { snapshot, expected })
}

pub struct Flow {
    expected: Option<[u8; RESPONSE_LEN]>,
    silent_refreshes: u8,
}

impl Flow {
    pub fn new() -> Self {
        Self {
            expected: None,
            silent_refreshes: 0,
        }
    }
    pub fn pending(&self) -> bool {
        self.expected.is_some()
    }
    pub fn submit(&mut self, expected: [u8; RESPONSE_LEN]) -> bool {
        if self.pending() {
            return false;
        }
        self.expected = Some(expected);
        self.silent_refreshes = 0;
        true
    }
    pub fn reply(&mut self, reply: &[u8; RESPONSE_LEN], trailing: bool) -> bool {
        if trailing || self.expected.as_ref() != Some(reply) {
            return false;
        }
        self.expected = None;
        self.silent_refreshes = 0;
        true
    }
    pub fn missing_reply_limit(&mut self) -> bool {
        if !self.pending() {
            return false;
        }
        self.silent_refreshes = self.silent_refreshes.saturating_add(1);
        self.silent_refreshes >= 4
    }
}
