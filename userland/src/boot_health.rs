//! Volatile input and root-content observations. Not boot authorization.
use abi::sys::{EV_BUTTON, EV_CLOSED, EV_KEY, EV_RESIZED};

const ROOT_BYTES: &[u8] = include_bytes!("../../disk/readme.txt");
pub const DEFAULT_TIMEOUT: u64 = 30_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    RootOpen,
    RootIo,
    RootSize,
    RootContent,
    Window,
    Surface,
    Queue,
    EventIo,
    Closed,
    Resized,
    Cancelled,
    Timeout,
    Clock,
    Cleanup,
}
impl Failure {
    pub fn label(self) -> &'static str {
        match self {
            Self::RootOpen => "root-file-open",
            Self::RootIo => "root-file-io",
            Self::RootSize => "root-file-size",
            Self::RootContent => "root-file-content",
            Self::Window => "window-create",
            Self::Surface => "surface-draw",
            Self::Queue => "event-queue-not-empty",
            Self::EventIo => "event-io",
            Self::Closed => "window-closed",
            Self::Resized => "window-resized-retry",
            Self::Cancelled => "cancelled",
            Self::Timeout => "timeout",
            Self::Clock => "clock",
            Self::Cleanup => "window-cleanup",
        }
    }
}

pub fn timeout(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.starts_with('0') {
        return None;
    }
    let n = raw.bytes().try_fold(0u64, |n, b| {
        if !b.is_ascii_digit() {
            return None;
        }
        n.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })?;
    (1000..=60_000).contains(&n).then_some(n)
}

/// Bounded direct comparison against regular image content, with EOF
/// required immediately after it. This is not a trusted signature or hash.
pub fn verify_root(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Failure>,
) -> Result<(), Failure> {
    let mut buffer = [0; 128];
    let mut expected = ROOT_BYTES;
    while !expected.is_empty() {
        let nmax = expected.len().min(buffer.len());
        let n = read(&mut buffer[..nmax])?;
        if n == 0 {
            return Err(Failure::RootSize);
        }
        if n > nmax {
            return Err(Failure::RootIo);
        }
        if buffer[..n] != expected[..n] {
            return Err(Failure::RootContent);
        }
        expected = &expected[n..];
    }
    match read(&mut buffer[..1])? {
        0 => Ok(()),
        1 => Err(Failure::RootSize),
        _ => Err(Failure::RootIo),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    MousePress,
    MouseRelease,
    KeyPress,
    KeyRelease,
    Observed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    Wait,
    MouseObserved,
    Observed,
}

pub struct Probe {
    start: u64,
    last: u64,
    limit: u64,
    stage: Stage,
    error: Option<Failure>,
}

impl Probe {
    pub fn new(now: u64, limit: u64) -> Self {
        Self {
            start: now,
            last: now,
            limit,
            stage: Stage::MousePress,
            error: None,
        }
    }

    /// The caller provides one event from this freshly created window's
    /// queue. Taps require both edges, not merely a held button/key.
    pub fn observe(&mut self, now: u64, event: u64) -> Result<Update, Failure> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if self.stage == Stage::Observed {
            return Ok(Update::Observed);
        }
        let result = self.advance(now, event);
        if let Err(error) = result {
            self.error = Some(error);
        }
        result
    }

    fn advance(&mut self, now: u64, event: u64) -> Result<Update, Failure> {
        if now < self.last {
            return Err(Failure::Clock);
        }
        self.last = now;
        if now - self.start >= self.limit {
            return Err(Failure::Timeout);
        }
        if (event as i64) < 0 {
            return Err(Failure::EventIo);
        }
        match event >> 56 {
            EV_CLOSED => return Err(Failure::Closed),
            EV_RESIZED => return Err(Failure::Resized),
            EV_BUTTON => {
                let pressed = event & 1 != 0;
                let buttons = (event >> 8) as u8;
                if self.stage == Stage::MousePress && pressed && buttons == 1 {
                    self.stage = Stage::MouseRelease;
                } else if self.stage == Stage::MouseRelease {
                    if !pressed && buttons == 0 {
                        self.stage = Stage::KeyPress;
                        return Ok(Update::MouseObserved);
                    }
                    if !(pressed && buttons == 1) {
                        self.stage = Stage::MousePress;
                    }
                }
            }
            EV_KEY => {
                let ch = event as u8;
                let pressed = event & (1 << 8) != 0;
                let modified = event & (7 << 9) != 0;
                if pressed && ch == 27 && !modified {
                    return Err(Failure::Cancelled);
                }
                if ch.eq_ignore_ascii_case(&b'k') && !modified {
                    if pressed && self.stage == Stage::KeyPress {
                        self.stage = Stage::KeyRelease;
                    } else if !pressed && self.stage == Stage::KeyRelease {
                        self.stage = Stage::Observed;
                        return Ok(Update::Observed);
                    }
                } else if self.stage == Stage::KeyRelease {
                    self.stage = Stage::KeyPress;
                }
            }
            _ => {}
        }
        Ok(Update::Wait)
    }
}
