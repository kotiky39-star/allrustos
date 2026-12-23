use abi::{cpuset::CpuSet, ordinary_stop::OrdinaryStop};

fn peers(slots: &[u32]) -> CpuSet {
    let mut set = CpuSet::EMPTY;
    for &slot in slots { set.insert(slot).unwrap(); }
    set
}

#[test]
fn timeout_never_rearms_even_after_late_delivery() {
    let s = OrdinaryStop::new();
    let targets = peers(&[31, 32]);
    let e = s.begin(&targets).unwrap();
    let handler = s.claim(31).unwrap();
    assert!(s.park(31, handler));
    assert!(!s.all_parked(e, &targets));
    assert!(!s.release(e, &targets));
    assert!(!s.may_leave(handler));
    assert!(!s.departed(31, handler));
    s.poison(e);
    assert!(s.may_leave(handler));
    assert!(!s.committed(handler));
    assert!(s.claim(32).is_none());
    assert!(s.departed(31, handler));
    assert!(!s.finish(e, &targets));
    assert!(s.begin(&targets).is_none());
}

#[test]
fn accepted_claim_racing_abort_cannot_reopen() {
    let s = OrdinaryStop::new();
    let targets = peers(&[32, 64]);
    let e = s.begin(&targets).unwrap();
    let in_flight = s.claim(64).unwrap();
    s.poison(e);
    assert!(s.park(64, in_flight));
    assert!(s.may_leave(in_flight));
    assert!(!s.committed(in_flight));
    assert!(s.departed(64, in_flight));
    assert!(s.claim(32).is_none());
    assert!(s.begin(&targets).is_none());
}

#[test]
fn explicit_release_unique_claim_and_full_drain() {
    let s = OrdinaryStop::new();
    let targets = peers(&[32, 64]);
    let e = s.begin(&targets).unwrap();
    assert!(s.begin(&targets).is_none());
    assert!(s.claim(33).is_none());
    let a = s.claim(32).unwrap();
    assert!(s.claim(32).is_none());
    let b = s.claim(64).unwrap();
    assert!(s.park(32, a));
    assert!(!s.park(32, a));
    assert!(!s.release(e, &targets));
    assert!(s.park(64, b));
    assert!(s.release(e, &targets));
    assert!(s.committed(a));
    assert!(s.departed(64, b));
    assert!(!s.finish(e, &targets));
    assert!(s.begin(&targets).is_none());
    assert!(s.departed(32, a));
    assert!(!s.departed(32, a));
    assert!(s.finish(e, &targets));
    assert!(s.begin(&targets).is_some());
    assert!(!s.park(32, a));
    assert!(!s.departed(64, b));
}

#[test]
fn departure_timeout_is_sticky() {
    let s = OrdinaryStop::new();
    let targets = peers(&[32]);
    let e = s.begin(&targets).unwrap();
    let cpu = s.claim(32).unwrap();
    assert!(s.park(32, cpu));
    assert!(s.release(e, &targets));
    assert!(!s.all_departed(e, &targets));
    s.poison(e);
    assert!(s.departed(32, cpu));
    assert!(s.begin(&targets).is_none());
}
