#![deny(warnings)]
#[path = "../userland/src/boot_health.rs"]
mod health;

use abi::sys::{EV_BUTTON, EV_CLOSED, EV_KEY, EV_MOTION, EV_RESIZED};
use health::{Failure, Probe, Update, verify_root};
const ROOT: &[u8] = include_bytes!("../disk/readme.txt");

fn mouse(pressed: bool, buttons: u8) -> u64 {
    EV_BUTTON << 56 | u64::from(buttons) << 8 | u64::from(pressed)
}

fn key(ch: u8, pressed: bool, modifiers: u8) -> u64 {
    EV_KEY << 56 | u64::from(modifiers) << 9 | u64::from(pressed) << 8 | u64::from(ch)
}

fn feed(fixture: &[u8], fragment: usize) -> Result<(), Failure> {
    let mut at = 0;
    verify_root(|buf| {
        let n = fixture
            .len()
            .saturating_sub(at)
            .min(buf.len())
            .min(fragment);
        buf[..n].copy_from_slice(&fixture[at..at + n]);
        at += n;
        Ok(n)
    })
}

#[test]
fn actual_packaged_root_asset_requires_all_bytes_and_eof() {
    for chunk in [1, 13, 128, 4096] {
        assert_eq!(feed(ROOT, chunk), Ok(()));
    }
    assert_eq!(feed(&ROOT[..ROOT.len() - 1], 3), Err(Failure::RootSize));
    let mut extra = ROOT.to_vec();
    extra.push(0);
    assert_eq!(feed(&extra, 128), Err(Failure::RootSize));
    let mut corrupt = ROOT.to_vec();
    corrupt[257] ^= 1;
    assert_eq!(feed(&corrupt, 128), Err(Failure::RootContent));
    assert_eq!(verify_root(|buf| Ok(buf.len() + 1)), Err(Failure::RootIo));
    assert_eq!(verify_root(|_| Err(Failure::RootIo)), Err(Failure::RootIo));
}

#[test]
fn mouse_then_keyboard_requires_real_pairs_in_order() {
    let mut gate = Probe::new(700, health::DEFAULT_TIMEOUT);
    let transitions = [
        (703, key(b'k', true, 0), Update::Wait),
        (704, key(b'k', false, 0), Update::Wait),
        (705, EV_MOTION << 56, Update::Wait),
        (706, mouse(false, 0), Update::Wait),
        (707, mouse(true, 1), Update::Wait),
        (708, mouse(false, 0), Update::MouseObserved),
        (709, key(b'k', false, 0), Update::Wait),
        (710, key(b'x', true, 0), Update::Wait),
        (711, key(b'k', true, 0), Update::Wait),
        (712, key(b'k', false, 0), Update::Observed),
    ];
    for (time, input, want) in transitions {
        assert_eq!(gate.observe(time, input), Ok(want));
    }
}

#[test]
fn unrelated_button_or_modifier_cannot_complete_partial_input() {
    let mut gate = Probe::new(1, 1500);
    for (i, event) in [
        mouse(true, 3),
        mouse(false, 0),
        mouse(true, 1),
        mouse(false, 2),
        mouse(false, 0),
        key(b'k', true, 0),
        key(b'k', false, 0),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(gate.observe(2 + i as u64, event), Ok(Update::Wait));
    }
    assert_eq!(gate.observe(100, mouse(true, 1)), Ok(Update::Wait));
    assert_eq!(
        gate.observe(101, mouse(false, 0)),
        Ok(Update::MouseObserved)
    );
    for (i, event) in [
        key(b'k', true, 1),
        key(b'k', false, 0),
        key(b'k', true, 0),
        key(b'k', false, 2),
        key(b'k', false, 0),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(gate.observe(102 + i as u64, event), Ok(Update::Wait));
    }
    assert_eq!(gate.observe(201, key(b'K', true, 0)), Ok(Update::Wait));
    assert_eq!(gate.observe(202, key(b'K', false, 0)), Ok(Update::Observed));
}

#[test]
fn deadline_or_backward_clock_never_accepts_final_edge() {
    let mut gate = Probe::new(99, 1000);
    assert_eq!(gate.observe(101, mouse(true, 1)), Ok(Update::Wait));
    assert_eq!(
        gate.observe(102, mouse(false, 0)),
        Ok(Update::MouseObserved)
    );
    assert_eq!(gate.observe(1098, key(b'k', true, 0)), Ok(Update::Wait));
    assert_eq!(
        gate.observe(1099, key(b'k', false, 0)),
        Err(Failure::Timeout)
    );
    assert_eq!(
        gate.observe(1098, key(b'k', false, 0)),
        Err(Failure::Timeout)
    );
    let mut gate = Probe::new(800, 1000);
    assert_eq!(gate.observe(820, 0), Ok(Update::Wait));
    assert_eq!(gate.observe(819, 0), Err(Failure::Clock));
}

#[test]
fn cancel_close_resize_or_event_error_latch_failure() {
    for (raw, fail) in [
        (key(27, true, 0), Failure::Cancelled),
        (EV_CLOSED << 56, Failure::Closed),
        (EV_RESIZED << 56, Failure::Resized),
        ((-5i64) as u64, Failure::EventIo),
    ] {
        let mut gate = Probe::new(1000, 1000);
        assert_eq!(gate.observe(1001, raw), Err(fail));
        assert_eq!(gate.observe(1002, mouse(true, 1)), Err(fail));
        assert_eq!(gate.observe(1003, mouse(false, 0)), Err(fail));
    }
}

#[test]
fn timeout_config_is_decimal_bounded_and_only_for_observation() {
    for raw in [
        "0",
        "999",
        "60001",
        "01000",
        "1_000",
        "+1000",
        "1000 ",
        "",
        "18446744073709551616",
    ] {
        assert_eq!(health::timeout(raw), None);
    }
    assert_eq!(health::timeout("1000"), Some(1000));
    assert_eq!(health::timeout("60000"), Some(60_000));
    // Keep host exhaustive output labels in sync with all app edges.
    for (reason, label) in [
        (Failure::RootOpen, "root-file-open"),
        (Failure::RootIo, "root-file-io"),
        (Failure::RootSize, "root-file-size"),
        (Failure::RootContent, "root-file-content"),
        (Failure::Window, "window-create"),
        (Failure::Surface, "surface-draw"),
        (Failure::Queue, "event-queue-not-empty"),
        (Failure::EventIo, "event-io"),
        (Failure::Closed, "window-closed"),
        (Failure::Resized, "window-resized-retry"),
        (Failure::Cancelled, "cancelled"),
        (Failure::Timeout, "timeout"),
        (Failure::Clock, "clock"),
        (Failure::Cleanup, "window-cleanup"),
    ] {
        assert_eq!(reason.label(), label);
    }
}
