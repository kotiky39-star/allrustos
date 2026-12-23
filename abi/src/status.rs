//! WP11.6: read-only system status sample, independent of its future transport.
//!
//! V1 is an exact 64-byte little-endian record: the eight-byte QSTS/version/length
//! header, five u64s (sequence, uptime ms, usable/free 4 KiB frames, optional
//! packed RTC), task count and foreground PID (u32), then flags and reserved
//! (u32). No pointers, strings, device handles or capabilities cross this boundary.

/// Calendar fields as read from the system RTC, not a Unix timestamp or UTC claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl RtcDateTime {
    /// Format also used in existing crash dumps: year at bit 40, then one byte per field.
    pub fn pack(self) -> u64 {
        (u64::from(self.year) << 40) | (u64::from(self.month) << 32)
            | (u64::from(self.day) << 24) | (u64::from(self.hour) << 16)
            | (u64::from(self.minute) << 8) | u64::from(self.second)
    }

    pub fn unpack(value: u64) -> Option<Self> {
        let date = Self {
            year: (value >> 40) as u16, month: (value >> 32) as u8,
            day: (value >> 24) as u8, hour: (value >> 16) as u8,
            minute: (value >> 8) as u8, second: value as u8,
        };
        let year = date.year;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match date.month {
            2 => 28 + u8::from(leap),
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return None,
        };
        (value >> 56 == 0 && (1..=9999).contains(&year) && (1..=days).contains(&date.day)
            && date.hour < 24 && date.minute < 60 && date.second < 60).then_some(date)
    }
}

pub const STATUS_V1_LEN: usize = 64;
const HEADER: [u8; 8] = *b"QSTS\x01\x00\x40\x00";
const FLAG_SCROLLED: u32 = 1;

/// A sample from one refresh of the console status producer. The raw counters
/// are read serially; this is not an atomic snapshot of all kernel state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusSnapshotV1 {
    /// Starts at 1 for the producer lifetime (not a persistent identity).
    pub sequence: u64,
    pub uptime_ms: u64,
    pub usable_frames_4k: u64,
    pub free_frames_4k: u64,
    pub rtc: Option<RtcDateTime>,
    pub task_count: u32,
    /// 0 means no foreground task.
    pub foreground_pid: u32,
    pub console_scrolled: bool,
}

impl StatusSnapshotV1 {
    pub fn encode(self) -> Option<[u8; STATUS_V1_LEN]> {
        if self.sequence == 0 || self.free_frames_4k > self.usable_frames_4k {
            return None;
        }
        let rtc = match self.rtc {
            None => 0,
            Some(date) => {
                let packed = date.pack();
                RtcDateTime::unpack(packed)?;
                packed
            }
        };
        let mut bytes = [0; STATUS_V1_LEN];
        bytes[..8].copy_from_slice(&HEADER);
        for (index, word) in [
            self.sequence, self.uptime_ms, self.usable_frames_4k, self.free_frames_4k, rtc,
        ].into_iter().enumerate() {
            let start = 8 + index * 8;
            bytes[start..start + 8].copy_from_slice(&word.to_le_bytes());
        }
        bytes[48..52].copy_from_slice(&self.task_count.to_le_bytes());
        bytes[52..56].copy_from_slice(&self.foreground_pid.to_le_bytes());
        let flags = if self.console_scrolled { FLAG_SCROLLED } else { 0 };
        bytes[56..60].copy_from_slice(&flags.to_le_bytes());
        Some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != STATUS_V1_LEN || bytes[..8] != HEADER || bytes[60..64] != [0; 4] {
            return None;
        }
        let word = |start: usize| Some(u64::from_le_bytes(bytes[start..start + 8].try_into().ok()?));
        let short = |start: usize| Some(u32::from_le_bytes(bytes[start..start + 4].try_into().ok()?));
        let sequence = word(8)?;
        let usable_frames_4k = word(24)?;
        let free_frames_4k = word(32)?;
        let flags = short(56)?;
        if sequence == 0 || free_frames_4k > usable_frames_4k || flags & !FLAG_SCROLLED != 0 {
            return None;
        }
        let rtc = match word(40)? {
            0 => None,
            packed => Some(RtcDateTime::unpack(packed)?),
        };
        Some(Self {
            sequence,
            uptime_ms: word(16)?,
            usable_frames_4k,
            free_frames_4k,
            rtc,
            task_count: short(48)?,
            foreground_pid: short(52)?,
            console_scrolled: flags != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StatusSnapshotV1 {
        StatusSnapshotV1 {
            sequence: 0x0102_0304_0506_0708,
            uptime_ms: 0x0a0b_0c0d,
            usable_frames_4k: 0x1000,
            free_frames_4k: 0x201,
            rtc: Some(RtcDateTime { year: 2028, month: 2, day: 29, hour: 21, minute: 5, second: 6 }),
            task_count: 7,
            foreground_pid: 0x203,
            console_scrolled: true,
        }
    }

    #[test]
    fn exact_v1_bytes_and_rtc_dump_compatibility() {
        let expected = [
            b'Q', b'S', b'T', b'S', 1, 0, 64, 0,
            8, 7, 6, 5, 4, 3, 2, 1,
            13, 12, 11, 10, 0, 0, 0, 0,
            0, 16, 0, 0, 0, 0, 0, 0,
            1, 2, 0, 0, 0, 0, 0, 0,
            6, 5, 21, 29, 2, 236, 7, 0,
            7, 0, 0, 0, 3, 2, 0, 0,
            1, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(sample().rtc.unwrap().pack(), 0x07ec_021d_1505_06);
        assert_eq!(sample().encode(), Some(expected));
        assert_eq!(StatusSnapshotV1::decode(&expected), Some(sample()));
    }

    #[test]
    fn unavailable_rtc_is_distinct_from_invalid_rtc() {
        let state = StatusSnapshotV1 { rtc: None, console_scrolled: false, ..sample() };
        let mut encoded = state.encode().unwrap();
        assert_eq!(encoded[40..48], [0; 8]);
        assert_eq!(StatusSnapshotV1::decode(&encoded), Some(state));
        encoded[40] = 60;
        assert_eq!(StatusSnapshotV1::decode(&encoded), None);
        let invalid = RtcDateTime { year: 2100, month: 2, day: 29, ..sample().rtc.unwrap() };
        assert_eq!(StatusSnapshotV1 { rtc: Some(invalid), ..sample() }.encode(), None);
    }

    #[test]
    fn fail_closed_on_truncated_wrong_version_or_nonzero_reserved() {
        let good = sample().encode().unwrap();
        assert_eq!(StatusSnapshotV1::decode(&good[..63]), None);
        let mut extra = good.to_vec();
        extra.push(0);
        assert_eq!(StatusSnapshotV1::decode(&extra), None);
        for (offset, bad_value) in [(0, 0), (4, 2), (6, 63), (56, 3), (60, 1)] {
            let mut mutated = good;
            mutated[offset] = bad_value;
            assert_eq!(StatusSnapshotV1::decode(&mutated), None);
        }
    }

    #[test]
    fn impossible_sequence_and_counter_values_refused_both_directions() {
        assert_eq!(StatusSnapshotV1 { sequence: 0, ..sample() }.encode(), None);
        assert_eq!(StatusSnapshotV1 { free_frames_4k: 0x1001, ..sample() }.encode(), None);
        let mut bytes = sample().encode().unwrap();
        bytes[8..16].fill(0);
        assert_eq!(StatusSnapshotV1::decode(&bytes), None);
        let mut bytes = sample().encode().unwrap();
        bytes[32..40].copy_from_slice(&0x1001u64.to_le_bytes());
        assert_eq!(StatusSnapshotV1::decode(&bytes), None);
    }
}
