//! WP16.4: kernel side of boot confirmation / rollback.
//!
//! On a GPT A/B disk (loader decision in `BootSlotInfo`) the unified
//! `QAH-BOOTCTRL` record (abi::stage_control) is authoritative: the
//! loader already consumed the trial try or rolled back before this
//! kernel started, and confirm / manual rollback / re-arm here rewrite
//! that same record (non-authoritative copy, flush, reread), so
//! `boot-status`, `stage-ab --check` and the next loader decision agree.
//! Confirmation additionally requires that the booted slot really is
//! the trial candidate — a fallback boot of the confirmed slot can
//! never confirm a candidate that did not run.
//!
//! On the legacy single-volume layout (no slot decision) policy lives
//! in `abi::boot_control` and persists as two record copies on the root
//! volume (`/etc/bootctl0.bin`, `/etc/bootctl1.bin`): an update writes
//! only the stale copy and syncs, so a torn write leaves the previous
//! generation readable. All writes go through the WP13.1 Live/RAM
//! zero-write barrier — in live mode nothing is persisted and a trial
//! is not consumed.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::boot::{BootSlotInfo, boot_decision};
use abi::boot_control::{
    decode_pair, BootDecision, Error, HealthChecks, Slot, State, WIRE_BYTES,
};
use abi::stage_control::{ComponentInfo, Copies, Record, SlotId, MAX_COMPONENTS};
use abi::sys::errno;

use crate::sync::SpinLock;
use crate::{keyboard, process, scheduler, vfs};

const COPY_PATHS: [&str; 2] = ["/etc/bootctl0.bin", "/etc/bootctl1.bin"];

/// Cached state plus which copy holds the newest generation.
static CACHE: SpinLock<Option<(State, usize)>> = SpinLock::new("boot-control", None);

fn slot_label(slot: Option<Slot>) -> &'static str {
    slot.map_or("none", |s| s.label())
}

fn error_label(e: Error) -> String {
    match e {
        Error::SameSlot => String::from("candidate is already the confirmed slot"),
        Error::AlreadyPending => String::from("a candidate is already pending"),
        Error::NoPending => String::from("no candidate is pending"),
        Error::BadTries => String::from("tries must be 1..=3"),
        Error::HealthIncomplete(missing) => format!("health check missing: {missing}"),
        Error::NothingToRollBack => String::from("nothing to roll back to"),
        Error::GenerationOverflow => String::from("generation overflow"),
        Error::Malformed => String::from("boot control records are corrupt"),
        Error::AmbiguousCopies => String::from("boot control copies disagree"),
    }
}

// ---------------------------------------------------------------------------
// GPT A/B mode: the QAH-BOOTCTRL record is the single source of truth.
// ---------------------------------------------------------------------------

fn booted_slot(info: &BootSlotInfo) -> SlotId {
    if info.slot == 1 { SlotId::A } else { SlotId::B }
}

fn slot_id(slot: Slot) -> SlotId {
    match slot {
        Slot::A => SlotId::A,
        Slot::B => SlotId::B,
    }
}

fn copy_lba(info: &BootSlotInfo, copy: usize) -> u64 {
    if copy == 0 { info.bootctrl_first_lba } else { info.bootctrl_last_lba }
}

/// Read the authoritative BOOTCTRL record fresh from disk (no cache:
/// the record on disk is what the loader will read next boot).
/// `Ok(None)` = uninitialized or torn first commit.
fn gpt_load(info: &BootSlotInfo) -> Result<Option<(Record, usize)>, String> {
    let (mut first, mut last) = ([0u8; 512], [0u8; 512]);
    vfs::bootctrl_read_sector(copy_lba(info, 0), &mut first)
        .map_err(|e| format!("read BOOTCTRL copy 0: {}", errno::describe(e)))?;
    vfs::bootctrl_read_sector(copy_lba(info, 1), &mut last)
        .map_err(|e| format!("read BOOTCTRL copy 1: {}", errno::describe(e)))?;
    match abi::stage_control::classify([&first, &last]) {
        Copies::Current { record, copy } => Ok(Some((record, copy))),
        Copies::Uninitialized | Copies::TornFirstCommit { .. } => Ok(None),
        Copies::Ambiguous => Err(String::from("BOOTCTRL copies disagree")),
    }
}

/// Persist a transition into the non-authoritative copy, flush, and
/// confirm it reads back as authoritative before reporting success.
fn gpt_persist(info: &BootSlotInfo, authoritative_copy: usize, record: &Record) -> Result<(), String> {
    if vfs::live_ram() {
        return Err(String::from("live/ram: boot control is read-only"));
    }
    let raw = record
        .encode()
        .ok_or_else(|| String::from("boot control record is inconsistent"))?;
    let copy = 1 - authoritative_copy;
    vfs::bootctrl_write_sector(copy_lba(info, copy), &raw)
        .map_err(|e| format!("write BOOTCTRL copy {copy}: {}", errno::describe(e)))?;
    vfs::bootctrl_flush().map_err(|e| format!("flush BOOTCTRL: {}", errno::describe(e)))?;
    match gpt_load(info)? {
        Some((chosen, chosen_copy)) if chosen == *record && chosen_copy == copy => Ok(()),
        _ => Err(String::from("BOOTCTRL commit could not be confirmed on reread")),
    }
}

/// First record on an uninitialized BOOTCTRL: the booted slot is the
/// initial known-good. Written to copy 1 so copy 0 stays the fallback
/// slot for the next generation (torn first commit is retried by the
/// loader/kernel paths, never guessed).
fn gpt_initialize(info: &BootSlotInfo) -> Result<Record, String> {
    let record = Record::initial(booted_slot(info), 1);
    gpt_persist(info, 0, &record)?;
    Ok(record)
}

fn gpt_on_boot(info: &BootSlotInfo) {
    let loaded = match gpt_load(info) {
        Ok(loaded) => loaded,
        Err(e) => {
            crate::log_warn!("boot-control: {e}; no slot decision taken");
            return;
        }
    };
    let record = match loaded {
        Some((record, _)) => record,
        None => {
            if vfs::live_ram() {
                crate::log_warn!(
                    "boot-control: live/ram, BOOTCTRL uninitialized and not written"
                );
                return;
            }
            match gpt_initialize(info) {
                Ok(record) => {
                    crate::log_info!(
                        "boot-control: BOOTCTRL initialized, known-good slot {}",
                        record.active.label()
                    );
                    record
                }
                Err(e) => {
                    crate::log_warn!("boot-control: initialize BOOTCTRL failed: {e}");
                    return;
                }
            }
        }
    };
    let booted = booted_slot(info);
    match info.decision {
        boot_decision::TRIAL => {
            if record.trial != Some(booted) {
                crate::log_warn!(
                    "boot-control: loader trial slot {} but BOOTCTRL trial is {}; not confirming anything",
                    booted.label(),
                    record.trial.map_or("none", |s| s.label())
                );
            }
            crate::log_info!(
                "boot-control: trial boot slot {} tries-left={} confirmed={}",
                booted.label(),
                record.tries_left,
                record.active.label()
            );
        }
        boot_decision::ROLLED_BACK => {
            crate::log_warn!(
                "boot-control: rolled back {} -> {} reason={}",
                booted.other().label(),
                booted.label(),
                record.reason.label()
            );
            crate::log_ok!("recovery: known good restored");
        }
        boot_decision::FALLBACK => {
            crate::log_warn!(
                "boot-control: candidate {} not started; confirmed slot {} booted, trial still armed tries-left={}",
                booted.other().label(),
                booted.label(),
                record.tries_left
            );
        }
        _ => {
            crate::log_info!(
                "boot-control: known-good slot {} reason={}",
                booted.label(),
                record.reason.label()
            );
        }
    }
}

fn gpt_status_line(info: &BootSlotInfo) -> String {
    match gpt_load(info) {
        Ok(None) => String::from("boot-status: uninitialized (no boot control state)"),
        Ok(Some((record, _))) => format!(
            "boot-status: confirmed={} pending={} tries-left={} previous={} reason={} generation={} selected={} booted={} source=bootctrl",
            record.active.label(),
            record.trial.map_or("none", |s| s.label()),
            record.tries_left,
            record.previous.map_or("none", |s| s.label()),
            record.reason.label(),
            record.generation,
            record.selected().label(),
            booted_slot(info).label()
        ),
        Err(e) => format!("boot-status: error: {e}"),
    }
}

fn gpt_stage(info: &BootSlotInfo, candidate: Slot, tries: u8) -> Result<String, String> {
    let (record, copy) = gpt_load(info)?.ok_or("no boot control state")?;
    let candidate = slot_id(candidate);
    if candidate == record.active {
        return Err(error_label(Error::SameSlot));
    }
    if record.trial.is_some() {
        return Err(error_label(Error::AlreadyPending));
    }
    if tries == 0 || tries > abi::boot_control::MAX_TRIES {
        return Err(error_label(Error::BadTries));
    }
    let sequence = record.active_sequence.checked_add(1).ok_or_else(|| error_label(Error::GenerationOverflow))?;
    let next = record
        .arm_trial(
            candidate,
            sequence,
            tries,
            [ComponentInfo::default(); MAX_COMPONENTS],
            0,
        )
        .ok_or_else(|| String::from("cannot arm trial slot"))?;
    gpt_persist(info, copy, &next)?;
    Ok(format!(
        "boot-stage: pending={} tries={} confirmed={} (trial on next boot)",
        candidate.label(),
        tries,
        record.active.label()
    ))
}

fn gpt_confirm(info: &BootSlotInfo) -> Result<String, String> {
    let (record, copy) = gpt_load(info)?.ok_or("no boot control state")?;
    let candidate = record.trial.ok_or_else(|| error_label(Error::NoPending))?;
    let booted = booted_slot(info);
    if booted != candidate {
        return Err(format!(
            "booted slot {} is not the trial candidate {}; refusing to confirm",
            booted.label(),
            candidate.label()
        ));
    }
    let health = health_checks();
    let checks = format!(
        "volumes={} input={} shell={} application={}",
        if health.volumes { "ok" } else { "FAIL" },
        if health.input { "ok" } else { "FAIL" },
        if health.shell { "ok" } else { "FAIL" },
        if health.application { "ok" } else { "FAIL" },
    );
    if let Some(missing) = health.missing() {
        return Err(format!("{checks}; {}", error_label(Error::HealthIncomplete(missing))));
    }
    let next = record
        .confirm()
        .ok_or_else(|| error_label(Error::GenerationOverflow))?;
    gpt_persist(info, copy, &next)?;
    Ok(format!(
        "boot-confirm: checks {checks}\nboot-confirm: slot {} confirmed known-good previous={}",
        candidate.label(),
        next.previous.map_or("none", |s| s.label())
    ))
}

fn gpt_rollback(info: &BootSlotInfo) -> Result<String, String> {
    let (record, copy) = gpt_load(info)?.ok_or("no boot control state")?;
    let next = record
        .manual_rollback()
        .ok_or_else(|| error_label(Error::NothingToRollBack))?;
    gpt_persist(info, copy, &next)?;
    Ok(format!(
        "boot-rollback: known-good slot {} restored reason={}\nrecovery: known good restored",
        next.active.label(),
        next.reason.label()
    ))
}

/// Read both copies from the root volume. `Ok(None)` = never initialized
/// (both files absent); a present-but-unreadable pair is an error, never
/// silently reset — guessing a slot is how installs brick.
fn load() -> Result<Option<(State, usize)>, String> {
    if let Some(cached) = *CACHE.lock() {
        return Ok(Some(cached));
    }
    let mut records = [[0u8; WIRE_BYTES]; 2];
    let mut present = [false; 2];
    for (i, path) in COPY_PATHS.iter().enumerate() {
        match vfs::read_all("/", path) {
            Ok(data) => {
                present[i] = true;
                if data.len() == WIRE_BYTES {
                    records[i].copy_from_slice(&data);
                }
                // Wrong length stays zero-filled: decode rejects it and
                // the other copy can still win.
            }
            Err(e) if e == errno::ENOENT => {}
            Err(e) => return Err(format!("read {path}: {}", errno::describe(e))),
        }
    }
    if !present[0] && !present[1] {
        return Ok(None);
    }
    let (state, newest) =
        decode_pair([&records[0], &records[1]]).map_err(error_label)?;
    *CACHE.lock() = Some((state, newest));
    Ok(Some((state, newest)))
}

/// Persist `state` into the copy that does not hold the newest
/// generation, then sync. The previous generation stays readable if
/// this write is torn. First-ever state is written to both copies.
fn persist(state: State, newest: Option<usize>) -> Result<(), String> {
    if vfs::live_ram() {
        return Err(String::from("live/ram: boot control is read-only"));
    }
    let _ = vfs::mkdir("/", "/etc");
    let bytes = state.encode();
    let targets: &[usize] = match newest {
        Some(0) => &[1],
        Some(_) => &[0],
        None => &[0, 1],
    };
    for &i in targets {
        vfs::write_file("/", COPY_PATHS[i], &bytes, false)
            .map_err(|e| format!("write {}: {}", COPY_PATHS[i], errno::describe(e)))?;
        vfs::sync().map_err(|e| format!("sync: {}", errno::describe(e)))?;
    }
    *CACHE.lock() = Some((state, *targets.last().unwrap()));
    Ok(())
}

/// Boot-time decision, called once after the root volume is mounted.
/// GPT mode: the loader already consumed the try / rolled back before
/// this kernel ran; this only reports that decision (and initializes
/// an empty BOOTCTRL). Legacy mode: consumes a trial try (persisted
/// before the shell starts, so a crash during the trial counts) or
/// performs the automatic rollback when tries are exhausted. Silent
/// when never initialized, so ordinary boots are unchanged.
pub fn on_boot() {
    if let Some(info) = crate::boot_slot_info() {
        gpt_on_boot(&info);
        return;
    }
    let loaded = match load() {
        Ok(loaded) => loaded,
        Err(e) => {
            crate::log_warn!("boot-control: {e}; no slot decision taken");
            return;
        }
    };
    let Some((mut state, newest)) = loaded else {
        return;
    };
    let before = state.generation();
    let decision = match state.begin_trial() {
        Ok(decision) => decision,
        Err(e) => {
            crate::log_warn!("boot-control: {}", error_label(e));
            return;
        }
    };
    if state.generation() != before {
        if vfs::live_ram() {
            crate::log_warn!(
                "boot-control: live/ram, trial decision not persisted (try not consumed)"
            );
            *CACHE.lock() = Some((state, newest));
        } else if let Err(e) = persist(state, Some(newest)) {
            crate::log_warn!("boot-control: persist failed: {e}");
        }
    }
    match decision {
        BootDecision::KnownGood(slot) => {
            crate::log_info!(
                "boot-control: known-good slot {} reason={}",
                slot.label(),
                state.last_reason().label()
            );
        }
        BootDecision::Trial { slot, tries_left } => {
            crate::log_info!(
                "boot-control: trial boot slot {} tries-left={} confirmed={}",
                slot.label(),
                tries_left,
                state.confirmed().label()
            );
        }
        BootDecision::RolledBack { to, from, reason } => {
            crate::log_warn!(
                "boot-control: rolled back {} -> {} reason={}",
                from.label(),
                to.label(),
                reason.label()
            );
            crate::log_ok!("recovery: known good restored");
        }
    }
}

pub fn status_line() -> String {
    if let Some(info) = crate::boot_slot_info() {
        return gpt_status_line(&info);
    }
    match load() {
        Ok(None) => String::from("boot-status: uninitialized (no boot control state)"),
        Ok(Some((state, _))) => format!(
            "boot-status: confirmed={} pending={} tries-left={} previous={} reason={} generation={}",
            state.confirmed().label(),
            slot_label(state.pending()),
            state.tries_left(),
            slot_label(state.previous()),
            state.last_reason().label(),
            state.generation()
        ),
        Err(e) => format!("boot-status: error: {e}"),
    }
}

/// Arm a candidate. On a never-initialized volume the other slot is
/// taken as the confirmed known-good (the running system); binding that
/// assumption to the observed boot partition is WP16.3 writer work.
pub fn stage(candidate: Slot, tries: u8) -> Result<String, String> {
    if let Some(info) = crate::boot_slot_info() {
        return gpt_stage(&info, candidate, tries);
    }
    let (mut state, newest) = match load()? {
        Some((state, newest)) => (state, Some(newest)),
        None => (State::initial(candidate.other()), None),
    };
    state.stage(candidate, tries).map_err(error_label)?;
    persist(state, newest)?;
    Ok(format!(
        "boot-stage: pending={} tries={} confirmed={} (trial on next boot)",
        candidate.label(),
        tries,
        state.confirmed().label()
    ))
}

/// Health evidence gathered in this boot, in card order. `shell` is
/// observed by construction (the command runs in the shell task);
/// `input` requires real scancodes delivered this boot; `application`
/// actually launches /bin/hello.elf in ring 3 and waits for exit 0.
fn health_checks() -> HealthChecks {
    let volumes = vfs::volume_info().is_ok()
        && vfs::read_all("/", "/readme.txt").is_ok_and(|d: Vec<u8>| !d.is_empty());
    let (scancodes, _, _) = keyboard::stats();
    let application = process::spawn(
        "/bin/hello.elf",
        &[String::from("hello")],
        "/",
    )
    .map(|pid| {
        matches!(
            process::waitpid(scheduler::WaitFilter::Pid(pid), 0),
            Ok(Some((_, status))) if abi::sys::wait::wexitstatus(status) == 0
        )
    })
    .unwrap_or(false);
    HealthChecks {
        volumes,
        input: scancodes > 0,
        shell: true,
        application,
    }
}

pub fn confirm() -> Result<String, String> {
    if let Some(info) = crate::boot_slot_info() {
        return gpt_confirm(&info);
    }
    let (mut state, newest) = load()?.ok_or("no boot control state")?;
    if state.pending().is_none() {
        return Err(error_label(Error::NoPending));
    }
    let health = health_checks();
    let checks = format!(
        "volumes={} input={} shell={} application={}",
        if health.volumes { "ok" } else { "FAIL" },
        if health.input { "ok" } else { "FAIL" },
        if health.shell { "ok" } else { "FAIL" },
        if health.application { "ok" } else { "FAIL" },
    );
    let slot = state
        .confirm(health)
        .map_err(|e| format!("{checks}; {}", error_label(e)))?;
    persist(state, Some(newest))?;
    Ok(format!(
        "boot-confirm: checks {checks}\nboot-confirm: slot {} confirmed known-good previous={}",
        slot.label(),
        slot_label(state.previous())
    ))
}

pub fn rollback() -> Result<String, String> {
    if let Some(info) = crate::boot_slot_info() {
        return gpt_rollback(&info);
    }
    let (mut state, newest) = load()?.ok_or("no boot control state")?;
    let slot = state.manual_rollback().map_err(error_label)?;
    persist(state, Some(newest))?;
    Ok(format!(
        "boot-rollback: known-good slot {} restored reason={}\nrecovery: known good restored",
        slot.label(),
        state.last_reason().label()
    ))
}
