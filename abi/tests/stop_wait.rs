use abi::{cpuset::CpuSet, ordinary_stop::OrdinaryStop, stop_wait::wait_monotonic,
          terminal_stop::{Evidence, TerminalStop}};

fn peers(slots: impl IntoIterator<Item = u32>) -> CpuSet {
    let mut set = CpuSet::EMPTY;
    for slot in slots { set.insert(slot).unwrap(); }
    set
}

#[test]
fn exact_budget_and_only_missing_slot_is_polled_repeatedly() {
    let targets = peers(0..=32);
    let mut calls = [0; 33];
    assert!(!wait_monotonic(&targets, 100, |id| {
        calls[id as usize] += 1;
        id != 32
    }));
    assert_eq!(&calls[..32], &[1; 32]);
    assert_eq!(calls[32], 68);
    assert!(!wait_monotonic(&targets, 32, |_| true));
    assert!(wait_monotonic(&targets, 33, |_| true));
    assert!(wait_monotonic(&CpuSet::EMPTY, 0, |_| panic!("empty target set")));
}

#[test]
fn missing_ordinary_32_denies_release_and_late_does_not_reopen() {
    let targets = peers([31,32]);
    let stop = OrdinaryStop::new();
    let owner = stop.begin(&targets).unwrap();
    let peer = stop.claim(31).unwrap();
    assert!(stop.park(31, peer));
    assert!(!stop.wait_parked(owner, &targets, 100));
    assert!(!stop.release(owner, &targets));
    assert!(!stop.may_leave(peer));
    stop.poison(owner);
    assert!(stop.may_leave(peer));
    assert!(stop.claim(32).is_none());
    assert!(stop.begin(&targets).is_none());
}

#[test]
fn missing_terminal_32_never_equates_temporary_sample_with_final_evidence() {
    let targets = peers([31,32]);
    let stop = TerminalStop::new();
    assert!(stop.publish(&targets, Some(32)));
    assert_eq!(stop.cooperative(31), abi::terminal_stop::Cooperative::Halt);
    assert!(!stop.wait_reached(&targets, 100));
    assert!(!stop.wait_terminal(&targets, 100));
    assert_eq!(stop.evidence(&targets), Evidence::Pending);
    assert_eq!(stop.cooperative(32), abi::terminal_stop::Cooperative::ParkForSample);
    assert!(stop.wait_reached(&targets, 100));
    assert!(!stop.wait_terminal(&targets, 100));
    assert_eq!(stop.evidence(&targets), Evidence::Pending);
    assert!(stop.arm_nmi(32));
    assert!(!stop.wait_terminal(&targets, 100));
    assert!(stop.acknowledge_nmi(32, true));
    assert!(stop.wait_terminal(&targets, 100));
    assert_eq!(stop.evidence(&targets), Evidence::Safe { acknowledged: 2, sampled: true });
}

#[test]
fn unavailable_source_keeps_finite_iteration_fallback() {
    use abi::stop_wait::{ClockDeadline, wait_monotonic_until};
    let targets = peers([32]);
    let mut clock = ClockDeadline::new(None, None);
    let mut reads = 0;
    assert!(!wait_monotonic_until(&targets, 25, |_| { reads += 1; false },
        || clock.ongoing(|| panic!("no clock access without a source"))));
    assert_eq!(reads, 25);
}

#[test]
fn ack_at_deadline_is_rejected_but_one_tick_earlier_is_accepted() {
    use abi::stop_wait::{ClockDeadline, wait_monotonic_until};
    let targets = peers([32]);
    for (tick, expected) in [(109, true), (110, false), (111, false)] {
        let mut clock = ClockDeadline::new(Some(10), Some(100));
        assert_eq!(wait_monotonic_until(&targets, 15, |_| true, || clock.ongoing(|| Some(tick))), expected);
    }
}

#[test]
fn expiration_while_missing_and_clock_loss_are_fail_closed() {
    use abi::stop_wait::{ClockDeadline, wait_monotonic_until};
    let targets = peers([32]);
    let mut clock = ClockDeadline::new(Some(10), Some(100));
    assert!(!wait_monotonic_until(&targets, 2048, |_| false, || clock.ongoing(|| Some(110))));
    let mut clock = ClockDeadline::new(Some(10), Some(100));
    assert!(clock.ongoing(|| Some(102)));
    assert!(!clock.ongoing(|| Some(101)));
    assert!(!clock.ongoing(|| None));
    let mut unavailable_after_adoption = ClockDeadline::new(Some(10), None);
    assert!(!unavailable_after_adoption.ongoing(|| Some(101)));
    assert!(!ClockDeadline::new(Some(3), Some(u64::MAX - 1)).ongoing(|| Some(u64::MAX)));
}
