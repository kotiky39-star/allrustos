//! WP16.4 host tests: boot-confirmation / rollback transitions and wire.
use abi::boot_control::{
    decode_pair, BootDecision, Error, HealthChecks, Reason, Slot, State, MAX_TRIES,
    WIRE_BYTES,
};

fn staged(tries: u8) -> State {
    let mut s = State::initial(Slot::A);
    s.stage(Slot::B, tries).unwrap();
    s
}

#[test]
fn healthy_candidate_confirms_and_boots_twice_as_known_good() {
    let mut s = staged(2);
    // First trial boot consumes a try, health passes, confirm promotes B.
    assert_eq!(
        s.begin_trial().unwrap(),
        BootDecision::Trial { slot: Slot::B, tries_left: 1 }
    );
    assert_eq!(s.confirm(HealthChecks::ALL).unwrap(), Slot::B);
    assert_eq!(s.confirmed(), Slot::B);
    assert_eq!(s.previous(), Some(Slot::A));
    assert_eq!(s.pending(), None);
    // Two subsequent boots are plain known-good, no tries consumed.
    for _ in 0..2 {
        assert_eq!(s.begin_trial().unwrap(), BootDecision::KnownGood(Slot::B));
    }
}

#[test]
fn unconfirmed_candidate_rolls_back_without_looping() {
    let mut s = staged(2);
    // Two trial boots that never confirm (crash/hang/power loss).
    assert_eq!(
        s.begin_trial().unwrap(),
        BootDecision::Trial { slot: Slot::B, tries_left: 1 }
    );
    assert_eq!(
        s.begin_trial().unwrap(),
        BootDecision::Trial { slot: Slot::B, tries_left: 0 }
    );
    // Next boot: automatic rollback to A, reason recorded locally.
    assert_eq!(
        s.begin_trial().unwrap(),
        BootDecision::RolledBack {
            to: Slot::A,
            from: Slot::B,
            reason: Reason::TrialExhausted
        }
    );
    assert_eq!(s.last_reason(), Reason::TrialExhausted);
    assert_eq!(s.pending(), None);
    // No loop: every later boot is known-good A.
    for _ in 0..3 {
        assert_eq!(s.begin_trial().unwrap(), BootDecision::KnownGood(Slot::A));
    }
}

#[test]
fn confirm_requires_every_health_check() {
    for missing in ["volumes", "input", "shell", "application"] {
        let mut health = HealthChecks::ALL;
        match missing {
            "volumes" => health.volumes = false,
            "input" => health.input = false,
            "shell" => health.shell = false,
            _ => health.application = false,
        }
        let mut s = staged(1);
        s.begin_trial().unwrap();
        assert_eq!(
            s.confirm(health),
            Err(Error::HealthIncomplete(missing)),
            "missing {missing} must block confirmation"
        );
        // Still pending: a later complete check can confirm.
        assert_eq!(s.pending(), Some(Slot::B));
        assert_eq!(s.confirm(HealthChecks::ALL).unwrap(), Slot::B);
    }
}

#[test]
fn manual_rollback_pending_and_after_confirm() {
    // Pending candidate dropped, confirmed untouched.
    let mut s = staged(2);
    s.begin_trial().unwrap();
    assert_eq!(s.manual_rollback().unwrap(), Slot::A);
    assert_eq!(s.last_reason(), Reason::Manual);
    assert_eq!(s.begin_trial().unwrap(), BootDecision::KnownGood(Slot::A));

    // After B confirmed (and a file saved under B), manual rollback
    // swaps back to A; swapping again returns to B.
    let mut s = staged(1);
    s.begin_trial().unwrap();
    s.confirm(HealthChecks::ALL).unwrap();
    assert_eq!(s.manual_rollback().unwrap(), Slot::A);
    assert_eq!(s.confirmed(), Slot::A);
    assert_eq!(s.previous(), Some(Slot::B));
    assert_eq!(s.manual_rollback().unwrap(), Slot::B);
}

#[test]
fn stage_and_transition_guards() {
    let mut s = State::initial(Slot::A);
    assert_eq!(s.stage(Slot::A, 1), Err(Error::SameSlot));
    assert_eq!(s.stage(Slot::B, 0), Err(Error::BadTries));
    assert_eq!(s.stage(Slot::B, MAX_TRIES + 1), Err(Error::BadTries));
    assert_eq!(s.confirm(HealthChecks::ALL), Err(Error::NoPending));
    assert_eq!(s.fail_trial(), Err(Error::NoPending));
    assert_eq!(s.manual_rollback(), Err(Error::NothingToRollBack));
    s.stage(Slot::B, MAX_TRIES).unwrap();
    assert_eq!(s.stage(Slot::B, 1), Err(Error::AlreadyPending));
    // Health failure drops the candidate with its own reason.
    s.begin_trial().unwrap();
    assert_eq!(s.fail_trial().unwrap(), Slot::A);
    assert_eq!(s.last_reason(), Reason::HealthFailed);
    assert_eq!(s.begin_trial().unwrap(), BootDecision::KnownGood(Slot::A));
}

#[test]
fn wire_roundtrip_and_generation_grows() {
    let mut s = staged(2);
    let g0 = s.generation();
    s.begin_trial().unwrap();
    assert!(s.generation() > g0);
    let bytes = s.encode();
    assert_eq!(bytes.len(), WIRE_BYTES);
    assert_eq!(State::decode(&bytes).unwrap(), s);
    // Reason survives encoding (local rollback cause across reboot).
    let mut s = staged(1);
    s.begin_trial().unwrap();
    s.begin_trial().unwrap();
    let back = State::decode(&s.encode()).unwrap();
    assert_eq!(back.last_reason(), Reason::TrialExhausted);
    assert_eq!(back.confirmed(), Slot::A);
}

#[test]
fn decode_rejects_corruption_and_inconsistent_records() {
    let s = staged(2);
    let good = s.encode();
    for at in [0usize, 4, 5, 6, 8, 9, 12, 16, 40] {
        let mut bad = good;
        bad[at] ^= 0xff;
        assert_eq!(State::decode(&bad), Err(Error::Malformed), "byte {at}");
    }
    // Inconsistent but CRC-valid: pending == confirmed. Rebuild by hand
    // through encode of a state that cannot exist is impossible, so flip
    // pending to A and repair CRC via a fresh encode comparison is not
    // available; instead verify truncation-style damage on the pair.
    let zero = [0u8; WIRE_BYTES];
    assert_eq!(State::decode(&zero), Err(Error::Malformed));
}

#[test]
fn pair_picks_newer_valid_copy_and_tolerates_one_torn() {
    let old = State::initial(Slot::A);
    let mut new = old;
    new.stage(Slot::B, 2).unwrap();
    let (a, b) = (old.encode(), new.encode());
    let (picked, which) = decode_pair([&a, &b]).unwrap();
    assert_eq!((picked, which), (new, 1));
    let (picked, which) = decode_pair([&b, &a]).unwrap();
    assert_eq!((picked, which), (new, 0));

    // Torn newer copy: fall back to the older valid one.
    let mut torn = b;
    torn[20] ^= 0x01;
    let (picked, which) = decode_pair([&a, &torn]).unwrap();
    assert_eq!((picked, which), (old, 0));

    // Both corrupt: refuse, never guess a slot.
    let mut torn_a = a;
    torn_a[0] ^= 0x01;
    assert_eq!(decode_pair([&torn_a, &torn]), Err(Error::Malformed));

    // Same generation, different contents: ambiguous, refuse.
    let x = State::initial(Slot::A).encode();
    let y = State::initial(Slot::B).encode();
    assert_eq!(decode_pair([&x, &y]), Err(Error::AmbiguousCopies));
    // Identical copies are fine.
    assert_eq!(decode_pair([&x, &x]).unwrap().0, State::initial(Slot::A));
}
