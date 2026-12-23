use abi::{cpuset::CpuSet, terminal_stop::{Cooperative, Evidence, TerminalStop}};

fn peers(slots: &[u32]) -> CpuSet {
    let mut mask = CpuSet::EMPTY;
    for &slot in slots { mask.insert(slot).unwrap(); }
    mask
}

#[test]
fn full_target_coverage_missing_or_omitted_slot_denies_proof() {
    let stop = TerminalStop::new();
    let targets = peers(&[0, 31, 32, 63, 64, 255]);
    assert!(stop.publish(&targets, None));
    for slot in [0, 31, 63, 64, 255] { assert_eq!(stop.cooperative(slot), Cooperative::Halt); }
    assert_eq!(stop.cooperative(33), Cooperative::Unrelated);
    assert_eq!(stop.cooperative(256), Cooperative::Unrelated);
    assert_eq!(stop.evidence(&targets), Evidence::Pending);
    assert_eq!(stop.evidence(&peers(&[0,31,63,64,255])), Evidence::Pending);
    assert_eq!(stop.cooperative(32), Cooperative::Halt);
    assert_eq!(stop.evidence(&targets), Evidence::Safe { acknowledged: 6, sampled: false });
}

#[test]
fn outside_epoch_unarmed_unknown_and_duplicate_nmi_do_not_ack() {
    let stop = TerminalStop::new();
    let targets = peers(&[32, 64]);
    assert!(!stop.acknowledge_nmi(32, true));
    assert!(!stop.has_targets());
    assert!(stop.publish(&targets, None));
    assert!(stop.has_targets());
    assert!(!stop.publish(&targets, None));
    assert!(!stop.acknowledge_nmi(32, true));
    assert!(!stop.arm_nmi(33));
    assert!(!stop.acknowledge_nmi(33, true));
    assert!(stop.arm_nmi(32));
    assert!(!stop.arm_nmi(32));
    assert!(stop.acknowledge_nmi(32, true));
    assert!(!stop.acknowledge_nmi(32, true));
    assert_eq!(stop.evidence(&targets), Evidence::Pending);
    assert_eq!(stop.cooperative(64), Cooperative::Halt);
    assert_eq!(stop.evidence(&targets), Evidence::Unsafe);
}

#[test]
fn sample_park_is_not_terminal_and_requires_if_clear_after_fallback_arms() {
    let targets = peers(&[32]);
    for masked in [true, false] {
        let stop = TerminalStop::new();
        assert!(stop.publish(&targets, Some(32)));
        assert_eq!(stop.cooperative(32), Cooperative::ParkForSample);
        assert!(stop.all_reached(&targets));
        assert_eq!(stop.evidence(&targets), Evidence::Pending);
        assert!(!stop.acknowledge_nmi(32, masked));
        assert!(stop.arm_nmi(32));
        assert_eq!(stop.evidence(&targets), Evidence::Pending);
        assert!(stop.acknowledge_nmi(32, masked));
        assert_eq!(stop.evidence(&targets), if masked { Evidence::Safe { acknowledged: 1, sampled: true } }
            else { Evidence::Unsafe });
    }
}

#[test]
fn sampled_slot_without_cooperative_entry_is_unsafe() {
    let stop = TerminalStop::new();
    let targets = peers(&[255]);
    assert!(stop.publish(&targets, Some(255)));
    assert!(stop.arm_nmi(255));
    assert!(stop.acknowledge_nmi(255, true));
    assert_eq!(stop.evidence(&targets), Evidence::Unsafe);
}

#[test]
fn normal_rendezvous_receipts_do_not_certify_terminal_stop() {
    let stop = TerminalStop::new();
    let ordinary = abi::ordinary_stop::OrdinaryStop::new();
    let targets = peers(&[32]);
    assert!(stop.publish(&targets, None));
    let ticket = ordinary.begin(&targets).unwrap();
    let ack = ordinary.claim(32).unwrap();
    assert!(ordinary.park(32, ack));
    assert!(ordinary.all_parked(ticket, &targets));
    assert_eq!(stop.evidence(&targets), Evidence::Pending);
}

#[test]
fn cooperative_and_nmi_race_has_exactly_one_terminal_result() {
    let targets = peers(&[32]);
    for _ in 0..32 {
        let stop = TerminalStop::new();
        assert!(stop.publish(&targets, None));
        assert!(stop.arm_nmi(32));
        std::thread::scope(|s| {
            let nmi = s.spawn(|| stop.acknowledge_nmi(32, true));
            assert_eq!(stop.cooperative(32), Cooperative::Halt);
            let accepted = nmi.join().unwrap();
            assert_eq!(stop.evidence(&targets), if accepted { Evidence::Unsafe } else {
                Evidence::Safe { acknowledged: 1, sampled: false }
            });
        });
    }
}
