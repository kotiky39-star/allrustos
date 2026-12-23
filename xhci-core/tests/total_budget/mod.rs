//! Shared-clock cases use the separate operation-cap API; the same protocol
//! fixture minus this module also compiles against the frozen predecessor.
use super::*;

#[test]
fn startup_total_wall_bound_spans_several_fully_good_stages() {
    let mut m = Model::new();
    let mut c = probe(&mut m).unwrap();
    let limit = budget().with_total(7, 32).unwrap();
    assert_eq!(
        c.reset_and_run(&mut m, limit),
        Err(Error::Timeout(Stage::ReadyAfterReset))
    );
    assert_eq!(m.hw_ticks, 7);
    assert_eq!(m.reg_trace(), [Bus::W32(0x40, 0), Bus::W32(0x40, 2)]);
    assert!(!c.has_programmed_dma());
}

#[test]
fn startup_total_poll_bound_survives_frozen_clock_and_stage_transition() {
    let mut m = Model::new();
    m.frozen_time = true;
    let mut c = probe(&mut m).unwrap();
    assert_eq!(
        c.reset_and_run(&mut m, budget().with_total(100, 4).unwrap()),
        Err(Error::Timeout(Stage::Halt)),
    );
    assert_eq!(m.hw_ticks, 3);
    assert_eq!(m.reg_trace(), [Bus::W32(0x40, 0)]);
    assert!(!c.has_programmed_dma());
}

#[test]
fn operation_time_includes_the_gap_after_reset_before_exposing_dma() {
    let mut m = Model::new();
    let mut c = probe(&mut m).unwrap();
    m.in_callback = Some((Access::RegWrite(0x78, 1), 30));
    assert_eq!(
        c.reset_and_run(&mut m, budget().with_total(30, 32).unwrap()),
        Err(Error::Timeout(Stage::Run)),
    );
    assert_eq!(m.in_callback, None);
    assert_eq!(
        m.reg_trace(),
        [Bus::W32(0x40, 0), Bus::W32(0x40, 2), Bus::W32(0x78, 1)]
    );
    assert!(
        !c.has_programmed_dma(),
        "no pointer planned before budget is rechecked"
    );
}

#[test]
fn last_in_time_poll_can_succeed_but_port_event_does_not_reset_the_window() {
    for port_event in [false, true] {
        let (mut m, mut c) = running();
        if port_event {
            m.reply = Reply::PortThenGood;
        }
        let limit = budget().with_total(20, 1).unwrap();
        if port_event {
            assert_eq!(c.noop(&mut m, limit), Err(Error::Timeout(Stage::NoOp)));
            assert_eq!(m.event_count, 2);
            assert!(
                !m.bus.contains(&Bus::EventWord(16)),
                "did not consume second payload"
            );
            assert_eq!(m.bus.iter().filter(|e| **e == Bus::Acquire).count(), 1);
        } else {
            assert_eq!(c.noop(&mut m, limit).unwrap().command_trb, BASE);
        }
        assert_eq!(m.command_count, 1);
    }
}

#[test]
fn adding_a_total_cap_cannot_widen_existing_limits_or_use_zero() {
    assert_eq!(budget().with_total(0, 1), Err(Error::Budget));
    assert_eq!(budget().with_total(1, 0), Err(Error::Budget));
    assert_eq!(budget().with_total(1, 5_000_001), Err(Error::Budget));
    for limit in [
        Budget::new(4, 4).unwrap().with_total(99, 99).unwrap(),
        budget()
            .with_total(4, 4)
            .unwrap()
            .with_total(99, 99)
            .unwrap(),
    ] {
        let (mut m, mut c) = running();
        m.in_callback = Some((Access::EventRead(8), 4));
        assert_eq!(c.noop(&mut m, limit), Err(Error::Timeout(Stage::NoOp)));
    }
}
