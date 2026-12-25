//! WP16.4: kernel side of boot confirmation / rollback.
//!
//! Policy lives in `abi::boot_control` (pure state machine). This module
//! persists it as two record copies on the root volume
//! (`/etc/bootctl0.bin`, `/etc/bootctl1.bin`): an update writes only the
//! stale copy and syncs, so a torn write leaves the previous generation
//! readable. All writes go through VFS, i.e. through the WP13.1 Live/RAM
//! zero-write barrier — in live mode nothing is persisted and a trial is
//! not consumed.
//!
//! Honest boundary: the bootloader does not yet choose a slot (that is
//! the WP16.3 stage-ab writer / loader work), and the confirmed/pending
//! letters are not yet bound to GPT partitions — WP16.3 observation
//! still reports the active slot as unknown. What this slice proves in
//! the guest is the state machine across real reboots on a persistent
//! volume: trial consumption, confirmation gated on health checks,
//! automatic rollback without a loop, manual rollback, and the locally
//! persisted rollback reason. The decision printed at boot is the one
//! the loader must honour once it can select a slot.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::boot_control::{
    decode_pair, BootDecision, Error, HealthChecks, Slot, State, WIRE_BYTES,
};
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
/// Consumes a trial try (persisted before the shell starts, so a crash
/// during the trial counts) or performs the automatic rollback when
/// tries are exhausted. Silent when never initialized, so ordinary
/// boots are unchanged.
pub fn on_boot() {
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
    let (mut state, newest) = load()?.ok_or("no boot control state")?;
    let slot = state.manual_rollback().map_err(error_label)?;
    persist(state, Some(newest))?;
    Ok(format!(
        "boot-rollback: known-good slot {} restored reason={}\nrecovery: known good restored",
        slot.label(),
        state.last_reason().label()
    ))
}
