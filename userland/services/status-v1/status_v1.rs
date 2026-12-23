//! Host-reviewed wire and formatting slice for WP11.6; no hardware or kernel hooks.
#![no_std]

use core::fmt::{self, Write};

pub const V1_LEN: usize = 56;
pub const LEFT_CAP: usize = 128;
pub const RIGHT_CAP: usize = 64;

/// Largest count for which d32's intermediate KiB multiplication is defined.
pub const MAX_FRAMES: u64 = u64::MAX / 4;

const MAGIC: [u8; 4] = *b"QAHS";
const VERSION: u16 = 1;
const SCROLLED: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    WireLength,
    Magic,
    Version,
    DeclaredLength,
    Layout,
    Flags,
    Reserved,
    FrameRange,
    FrameOrder,
    Calendar,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layout {
    En,
    Ru,
}

impl Layout {
    fn label(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Ru => "RU",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Clock {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
}

impl Clock {
    fn valid(self) -> bool {
        // d32 rtc::now returns DateTime::default when no reading is available.
        if self.year == 0 {
            return [self.month, self.day, self.hour, self.minute, self.second] == [0; 5];
        }
        let leap = self.year.is_multiple_of(4)
            && (!self.year.is_multiple_of(100) || self.year.is_multiple_of(400));
        let days = match self.month {
            2 => 28 + u8::from(leap),
            4 | 6 | 9 | 11 => 30,
            1..=12 => 31,
            _ => return false,
        };
        self.year <= 9999
            && (1..=days).contains(&self.day)
            && self.hour < 24
            && self.minute < 60
            && self.second < 60
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotV1 {
    layout: Layout,
    scrolled: bool,
    clock: Clock,
    tasks: u32,
    foreground: u32,
    uptime_ms: u64,
    usable_frames: u64,
    free_frames: u64,
}

// All offsets are constants in the frozen-sized record, never input fields.
fn field<const N: usize>(wire: &[u8; V1_LEN], offset: usize) -> [u8; N] {
    core::array::from_fn(|i| wire[offset + i])
}

impl SnapshotV1 {
    /// Decode exactly one little-endian V1 record. No allocation, I/O or native
    /// struct overlay. Validation order is stable, including compound faults.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let wire: &[u8; V1_LEN] = bytes.try_into().map_err(|_| DecodeError::WireLength)?;
        if field(wire, 0) != MAGIC {
            return Err(DecodeError::Magic);
        }
        if u16::from_le_bytes(field(wire, 4)) != VERSION {
            return Err(DecodeError::Version);
        }
        if usize::from(u16::from_le_bytes(field(wire, 6))) != V1_LEN {
            return Err(DecodeError::DeclaredLength);
        }
        let layout = match wire[8] {
            0 => Layout::En,
            1 => Layout::Ru,
            _ => return Err(DecodeError::Layout),
        };
        if wire[9] & !SCROLLED != 0 {
            return Err(DecodeError::Flags);
        }
        if field(wire, 17) != [0; 3] || field(wire, 28) != [0; 4] {
            return Err(DecodeError::Reserved);
        }
        let usable_frames = u64::from_le_bytes(field(wire, 40));
        let free_frames = u64::from_le_bytes(field(wire, 48));
        if usable_frames > MAX_FRAMES || free_frames > MAX_FRAMES {
            return Err(DecodeError::FrameRange);
        }
        if free_frames > usable_frames {
            return Err(DecodeError::FrameOrder);
        }
        let clock = Clock {
            year: u16::from_le_bytes(field(wire, 10)),
            month: wire[12],
            day: wire[13],
            hour: wire[14],
            minute: wire[15],
            second: wire[16],
        };
        if !clock.valid() {
            return Err(DecodeError::Calendar);
        }
        Ok(Self {
            layout,
            scrolled: wire[9] == SCROLLED,
            clock,
            tasks: u32::from_le_bytes(field(wire, 20)),
            foreground: u32::from_le_bytes(field(wire, 24)),
            uptime_ms: u64::from_le_bytes(field(wire, 32)),
            usable_frames,
            free_frames,
        })
    }

    /// Format the two strings before the existing kernel glyph/layout pass.
    /// No locale/time lookup and no partially formatted result on error.
    pub fn format(&self) -> Result<StatusLines, fmt::Error> {
        let mut lines = StatusLines {
            left: Line::new(),
            right: Line::new(),
        };
        // One 4-KiB frame is 1/256 MiB. Subtract frames before rounding.
        let used = (self.usable_frames - self.free_frames) / 256;
        let total = self.usable_frames / 256;
        let up = self.uptime_ms / 1000;
        let c = self.clock;
        let scroll = if self.scrolled { " [SCROLL]" } else { "" };
        write!(
            lines.left,
            "COS [{}]  |  {} tasks  |  mem {} / {} MiB  |  fg pid {}{}",
            self.layout.label(),
            self.tasks,
            used,
            total,
            self.foreground,
            scroll,
        )?;
        write!(
            lines.right,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}  up {}:{:02}:{:02}",
            c.year,
            c.month,
            c.day,
            c.hour,
            c.minute,
            c.second,
            up / 3600,
            up / 60 % 60,
            up % 60,
        )?;
        Ok(lines)
    }
}

struct Line<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Line<N> {
    fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // fmt::Write receives UTF-8 fragments and stores only complete fragments.
        core::str::from_utf8(&self.bytes[..self.len]).expect("fmt fragments are UTF-8")
    }
}

impl<const N: usize> Write for Line<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len.checked_add(text.len()).ok_or(fmt::Error)?;
        let region = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        region.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub struct StatusLines {
    left: Line<LEFT_CAP>,
    right: Line<RIGHT_CAP>,
}

impl StatusLines {
    pub fn left(&self) -> &str {
        self.left.as_str()
    }

    pub fn right(&self) -> &str {
        self.right.as_str()
    }
}
