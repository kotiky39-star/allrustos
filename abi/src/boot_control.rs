//! WP16.4: boot-confirmation / rollback state machine (pure, no I/O).
//!
//! This is the *policy* half of A/B update recovery. It does not select a
//! slot in the bootloader and it does not write anything: callers persist
//! the encoded record (two copies, see [`decode_pair`]) through whatever
//! storage they own, and the bootloader/stage-ab writer (WP16.3) is
//! expected to honour [`BootDecision`] once it can choose a slot. Until
//! then the kernel records the decision the bootloader *would* make.
//!
//! Model: `confirmed` is the last known-good slot. `stage` arms a
//! `pending` candidate with a bounded number of trial boots. Every trial
//! boot must call [`State::begin_trial`] *before* the candidate runs, so
//! a crash/hang/power loss during the trial consumes one try. When the
//! tries are exhausted the next `begin_trial` rolls back to `confirmed`
//! automatically and records [`Reason::TrialExhausted`] — it can never
//! loop, because the pending candidate is cleared in the same transition.
//! `confirm` promotes the candidate only when every health check passed
//! (volumes, input, shell, application). The previous known-good slot is
//! retained so a manual rollback after confirmation swaps back.
//!
//! Slot identity matches the WP16.3 observation profile
//! (`userland::slot_layout`: GPT roles QAH-SYSTEM-A / QAH-SYSTEM-B /
//! QAH-DATA); this module deliberately carries no partition GUIDs, LBAs
//! or boot-source facts — binding a slot letter to a physical partition
//! stays with the stage-ab writer.

/// Maximum trial boots a staged candidate may be granted.
pub const MAX_TRIES: u8 = 3;
/// Default trial boots when the stager does not choose.
pub const DEFAULT_TRIES: u8 = 2;
/// Encoded record size; one record per copy.
pub const WIRE_BYTES: usize = 64;

const SIGNATURE: [u8; 4] = *b"QBC1";
const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Slot {
    A = 1,
    B = 2,
}
impl Slot {
    pub fn label(self) -> &'static str {
        match self {
            Slot::A => "A",
            Slot::B => "B",
        }
    }
    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }
    fn from_wire(v: u8) -> Option<Option<Slot>> {
        match v {
            0 => Some(None),
            1 => Some(Some(Slot::A)),
            2 => Some(Some(Slot::B)),
            _ => None,
        }
    }
    fn wire(slot: Option<Slot>) -> u8 {
        slot.map_or(0, |s| s as u8)
    }
}

/// Why the last rollback happened. Persisted so the reason survives the
/// reboot that performs the rollback and can be shown locally, offline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Reason {
    None = 0,
    /// Trial boots exhausted without confirmation (crash/hang/power loss).
    TrialExhausted = 1,
    /// Explicit user/operator rollback.
    Manual = 2,
    /// Health checks failed during the trial.
    HealthFailed = 3,
}
impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Reason::None => "none",
            Reason::TrialExhausted => "trial-exhausted",
            Reason::Manual => "manual",
            Reason::HealthFailed => "health-failed",
        }
    }
    pub(crate) fn from_wire(v: u8) -> Option<Reason> {
        match v {
            0 => Some(Reason::None),
            1 => Some(Reason::TrialExhausted),
            2 => Some(Reason::Manual),
            3 => Some(Reason::HealthFailed),
            _ => None,
        }
    }
}

/// Health evidence required before a candidate may be confirmed.
/// All four must be observed in the trial boot itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HealthChecks {
    pub volumes: bool,
    pub input: bool,
    pub shell: bool,
    pub application: bool,
}
impl HealthChecks {
    pub const ALL: HealthChecks = HealthChecks {
        volumes: true,
        input: true,
        shell: true,
        application: true,
    };
    /// First missing check, in card order, or `None` when complete.
    pub fn missing(self) -> Option<&'static str> {
        if !self.volumes {
            Some("volumes")
        } else if !self.input {
            Some("input")
        } else if !self.shell {
            Some("shell")
        } else if !self.application {
            Some("application")
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Candidate equals the confirmed slot.
    SameSlot,
    /// A candidate is already pending; confirm or roll back first.
    AlreadyPending,
    /// No candidate is pending (confirm/fail with nothing staged).
    NoPending,
    /// Tries outside `1..=MAX_TRIES`.
    BadTries,
    /// A health check is missing; carries its label.
    HealthIncomplete(&'static str),
    /// Manual rollback with neither pending nor previous slot.
    NothingToRollBack,
    /// Generation counter would wrap; refuse rather than reuse.
    GenerationOverflow,
    /// Encoded record failed signature/version/CRC/consistency checks.
    Malformed,
    /// Both copies valid, same generation, different contents.
    AmbiguousCopies,
}

/// What the bootloader should boot, decided by [`State::begin_trial`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootDecision {
    /// Boot the confirmed known-good slot.
    KnownGood(Slot),
    /// Boot the pending candidate; `tries_left` remain after this boot.
    Trial { slot: Slot, tries_left: u8 },
    /// Tries exhausted: candidate dropped, boot the known-good slot.
    RolledBack { to: Slot, from: Slot, reason: Reason },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct State {
    confirmed: Slot,
    previous: Option<Slot>,
    pending: Option<Slot>,
    tries_left: u8,
    last_reason: Reason,
    generation: u64,
}

impl State {
    /// Fresh state for a first install: `confirmed` is known-good,
    /// nothing pending, generation 1.
    pub fn initial(confirmed: Slot) -> State {
        State {
            confirmed,
            previous: None,
            pending: None,
            tries_left: 0,
            last_reason: Reason::None,
            generation: 1,
        }
    }

    pub fn confirmed(&self) -> Slot {
        self.confirmed
    }
    pub fn previous(&self) -> Option<Slot> {
        self.previous
    }
    pub fn pending(&self) -> Option<Slot> {
        self.pending
    }
    pub fn tries_left(&self) -> u8 {
        self.tries_left
    }
    pub fn last_reason(&self) -> Reason {
        self.last_reason
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn bump(&mut self) -> Result<(), Error> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::GenerationOverflow)?;
        Ok(())
    }

    /// Arm `candidate` for trial boots. Called by the stage-ab writer
    /// (WP16.3) after the inactive slot is written and re-read; the
    /// confirmed slot is untouched.
    pub fn stage(&mut self, candidate: Slot, tries: u8) -> Result<(), Error> {
        if candidate == self.confirmed {
            return Err(Error::SameSlot);
        }
        if self.pending.is_some() {
            return Err(Error::AlreadyPending);
        }
        if tries == 0 || tries > MAX_TRIES {
            return Err(Error::BadTries);
        }
        self.bump()?;
        self.pending = Some(candidate);
        self.tries_left = tries;
        Ok(())
    }

    /// Decide this boot and consume a try if the candidate is booted.
    /// The caller MUST persist the mutated state before starting the
    /// candidate, otherwise a crash would not consume the try.
    /// Idempotent in effect once rolled back: further calls keep
    /// returning `KnownGood`, so recovery cannot loop.
    pub fn begin_trial(&mut self) -> Result<BootDecision, Error> {
        let Some(candidate) = self.pending else {
            return Ok(BootDecision::KnownGood(self.confirmed));
        };
        if self.tries_left == 0 {
            self.bump()?;
            self.pending = None;
            self.last_reason = Reason::TrialExhausted;
            return Ok(BootDecision::RolledBack {
                to: self.confirmed,
                from: candidate,
                reason: Reason::TrialExhausted,
            });
        }
        self.bump()?;
        self.tries_left -= 1;
        Ok(BootDecision::Trial {
            slot: candidate,
            tries_left: self.tries_left,
        })
    }

    /// Promote the pending candidate to known-good. Refused unless every
    /// health check passed in this trial boot. The old confirmed slot
    /// becomes `previous` for a later manual rollback.
    pub fn confirm(&mut self, health: HealthChecks) -> Result<Slot, Error> {
        let candidate = self.pending.ok_or(Error::NoPending)?;
        if let Some(missing) = health.missing() {
            return Err(Error::HealthIncomplete(missing));
        }
        self.bump()?;
        self.previous = Some(self.confirmed);
        self.confirmed = candidate;
        self.pending = None;
        self.tries_left = 0;
        self.last_reason = Reason::None;
        Ok(candidate)
    }

    /// Drop the pending candidate because health checks failed.
    pub fn fail_trial(&mut self) -> Result<Slot, Error> {
        if self.pending.is_none() {
            return Err(Error::NoPending);
        }
        self.bump()?;
        self.pending = None;
        self.tries_left = 0;
        self.last_reason = Reason::HealthFailed;
        Ok(self.confirmed)
    }

    /// Manual rollback, offline, no network: with a pending candidate it
    /// is dropped; after confirmation it swaps back to `previous`.
    /// User data lives on the separate DATA volume and is not touched.
    pub fn manual_rollback(&mut self) -> Result<Slot, Error> {
        if self.pending.is_some() {
            self.bump()?;
            self.pending = None;
            self.tries_left = 0;
            self.last_reason = Reason::Manual;
            return Ok(self.confirmed);
        }
        let previous = self.previous.ok_or(Error::NothingToRollBack)?;
        self.bump()?;
        self.previous = Some(self.confirmed);
        self.confirmed = previous;
        self.last_reason = Reason::Manual;
        Ok(self.confirmed)
    }

    fn consistent(&self) -> bool {
        self.pending != Some(self.confirmed)
            && self.previous != Some(self.confirmed)
            && self.tries_left <= MAX_TRIES
            && (self.pending.is_some() || self.tries_left == 0)
            && self.generation != 0
    }

    pub fn encode(&self) -> [u8; WIRE_BYTES] {
        let mut out = [0u8; WIRE_BYTES];
        out[..4].copy_from_slice(&SIGNATURE);
        out[4] = VERSION;
        out[5] = self.confirmed as u8;
        out[6] = Slot::wire(self.pending);
        out[7] = Slot::wire(self.previous);
        out[8] = self.tries_left;
        out[9] = self.last_reason as u8;
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        let sum = crc32(&out);
        out[12..16].copy_from_slice(&sum.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8; WIRE_BYTES]) -> Result<State, Error> {
        let b = bytes;
        if b[..4] != SIGNATURE
            || b[4] != VERSION
            || b[10..12].iter().any(|&v| v != 0)
            || b[24..].iter().any(|&v| v != 0)
            || u32::from_le_bytes(b[12..16].try_into().unwrap()) != crc32(b)
        {
            return Err(Error::Malformed);
        }
        let state = State {
            confirmed: Slot::from_wire(b[5]).and_then(|s| s).ok_or(Error::Malformed)?,
            pending: Slot::from_wire(b[6]).ok_or(Error::Malformed)?,
            previous: Slot::from_wire(b[7]).ok_or(Error::Malformed)?,
            tries_left: b[8],
            last_reason: Reason::from_wire(b[9]).ok_or(Error::Malformed)?,
            generation: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        };
        if state.consistent() {
            Ok(state)
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Pick the surviving copy: the valid record with the higher generation.
/// One torn/corrupt copy is tolerated; both corrupt is `Malformed`, and
/// equal-generation disagreement is `AmbiguousCopies` (never guess).
/// Returns the state and which copy (0 or 1) it came from, so the writer
/// can overwrite the *other* copy next and keep this one as fallback.
pub fn decode_pair(
    copies: [&[u8; WIRE_BYTES]; 2],
) -> Result<(State, usize), Error> {
    let a = State::decode(copies[0]);
    let b = State::decode(copies[1]);
    match (a, b) {
        (Ok(x), Ok(y)) => {
            if x.generation > y.generation {
                Ok((x, 0))
            } else if y.generation > x.generation {
                Ok((y, 1))
            } else if x == y {
                Ok((x, 0))
            } else {
                Err(Error::AmbiguousCopies)
            }
        }
        (Ok(x), Err(_)) => Ok((x, 0)),
        (Err(_), Ok(y)) => Ok((y, 1)),
        (Err(e), Err(_)) => Err(e),
    }
}

fn crc32(bytes: &[u8; WIRE_BYTES]) -> u32 {
    let mut crc = !0u32;
    for (i, &v) in bytes.iter().enumerate() {
        crc ^= u32::from(if (12..16).contains(&i) { 0 } else { v });
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}
