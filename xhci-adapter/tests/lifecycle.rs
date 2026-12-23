#![forbid(unsafe_code)]

use qah_xhci_adapter::{Adapter, Fault, Limits, State, Step};
use qah_xhci_core::{Capability, Error as CoreError, Stage};
mod mock;
use mock::{DmaBad, Event, Kind, MapBad, MemoryPlatform, Witness};

fn cap() -> Limits {
    Limits::new(48, 8).unwrap()
}
type LabAdapter = Adapter<MemoryPlatform>;

fn running() -> (LabAdapter, Witness) {
    let (mut driver, w) = Witness::setup();
    driver.prepare(cap()).unwrap();
    driver.start(cap()).unwrap();
    assert_eq!(driver.state(), State::Running);
    (driver, w)
}

fn find(log: &[Event], item: Event) -> usize {
    log.iter()
        .position(|v| *v == item)
        .unwrap_or_else(|| panic!("missing {item:?}: {log:?}"))
}

fn no_cleanup(log: &[Event]) {
    assert!(!log.iter().any(|e| matches!(
        e,
        Event::Unpin | Event::Unmap | Event::Unclaim | Event::TicketDrop(_)
    )));
}

fn no_mutating_mmio(log: &[Event]) {
    assert!(
        !log.iter()
            .any(|e| matches!(e, Event::W32(..) | Event::W64(..) | Event::Open))
    );
}

fn assert_retained(w: &Witness) {
    let s = w.r();
    assert!(s.owned && s.mapped && s.pinned);
    no_cleanup(&s.log);
}

fn assert_released(w: &Witness) {
    let s = w.r();
    assert!(!s.owned && !s.mapped && !s.pinned && !s.gate && !s.inflight);
}

#[test]
fn golden_lease_ring_publication_and_explicit_reclamation() {
    let (mut d, w) = running();
    assert_eq!(d.noop(cap()).unwrap().pending_port_events, 0);
    d.teardown(cap()).unwrap();
    assert_eq!(d.state(), State::Released);
    d.teardown(cap()).unwrap();
    assert_released(&w);
    let s = w.r();
    let log = &s.log;
    for pair in [
        (Event::Claim, Event::Bar),
        (Event::Bar, Event::Map),
        (Event::Map, Event::Pin),
        (Event::Pin, Event::Rd(0, 0x0100_0040)),
        (Event::W32(0x40, 2), Event::Open),
        (Event::Publish, Event::Open),
        (Event::Open, Event::W64(0x70, 0x1_2345_3000)),
        (
            Event::W64(0x70, 0x1_2345_3000),
            Event::W64(0x58, 0x1_2345_0001),
        ),
        (Event::W64(0x1030, 0x1_2345_2000), Event::FetchErst),
        (Event::FetchErst, Event::W32(0x40, 1)),
        (Event::W32(0x40, 1), Event::W32(0x2000, 0)),
        (
            Event::Read(qah_xhci_adapter::Dma::Events, 12),
            Event::Acquire,
        ),
        (
            Event::Acquire,
            Event::Read(qah_xhci_adapter::Dma::Events, 0),
        ),
        (Event::Acquire, Event::Drain),
        (Event::Drain, Event::Drained),
        (Event::Drained, Event::Unpin),
        (Event::Unpin, Event::Unmap),
        (Event::Unmap, Event::Unclaim),
    ] {
        assert!(find(log, pair.0) < find(log, pair.1), "{pair:?}");
    }
    let run_at = find(log, Event::W32(0x40, 1));
    let stop_after = log[run_at + 1..]
        .iter()
        .position(|e| *e == Event::W32(0x40, 0))
        .unwrap()
        + run_at
        + 1;
    let drain_at = find(log, Event::Drain);
    let drained_at = find(log, Event::Drained);
    let free_at = find(log, Event::Unpin);
    assert!(log[stop_after + 1..drain_at].contains(&Event::Rd(0x44, 1)));
    assert!(log[drained_at + 1..free_at].contains(&Event::Rd(0x44, 1)));
    assert_eq!(log.iter().filter(|e| **e == Event::Unclaim).count(), 1);
    drop(s);
    match d.into_released_platform() {
        Ok(platform) => drop(platform),
        Err(_) => panic!("released backend did not move"),
    }
    assert!(w.r().log.contains(&Event::BackendDrop));
}

#[test]
fn claim_refusal_has_no_late_cleanup_or_io() {
    let (mut d, w) = Witness::setup();
    w.w().opts.denied = Some(Step::Claim);
    assert_eq!(
        d.prepare(cap()),
        Err(Fault::Platform(Step::Claim, "claim refused"))
    );
    d.teardown(cap()).unwrap();
    drop(d);
    assert_released(&w);
    assert_eq!(w.r().log, [Event::Claim, Event::BackendDrop]);
}

#[test]
fn partial_firmware_claim_is_not_a_usable_lease_or_implicit_drop() {
    let (mut d, w) = Witness::setup();
    w.w().opts.partial = Some(Step::Claim);
    assert_eq!(
        d.prepare(cap()),
        Err(Fault::Platform(Step::Claim, "claim partial"))
    );
    assert_eq!(d.start(cap()), Err(Fault::WrongState));
    assert_eq!(d.teardown(cap()), Err(Fault::OwnershipUncertain));
    assert_eq!(d.state(), State::Retained);
    drop(d);
    assert!(w.r().owned);
    assert_eq!(w.r().log, [Event::Claim]);
}

#[test]
fn after_claim_bar_query_failure_keeps_owner_for_explicit_release() {
    let (mut d, w) = Witness::setup();
    w.w().opts.denied = Some(Step::DescribeBar);
    assert_eq!(
        d.prepare(cap()),
        Err(Fault::Platform(Step::DescribeBar, "BAR unavailable"))
    );
    assert!(w.r().owned && !w.r().mapped && !w.r().pinned);
    d.teardown(cap()).unwrap();
    assert_eq!(
        w.r().log,
        [
            Event::Claim,
            Event::Bar,
            Event::Unclaim,
            Event::TicketDrop(Kind::Owner)
        ]
    );
}

#[test]
fn bad_bar_geometries_never_reach_the_mapper() {
    for geom in [
        (0, 0x4000),
        (0x8100_0000, 0x800),
        (0x8100_0000, 0x5000),
        (0x8100_0001, 0x4000),
        (0xffff_ffff_ffff_c000, 0x4000),
        (0x10_0000_0000, 0x1_0000_0000),
    ] {
        let (mut d, w) = Witness::setup();
        w.w().opts.bar = geom;
        assert_eq!(d.prepare(cap()), Err(Fault::Bar), "{geom:?}");
        assert_eq!(w.r().log, [Event::Claim, Event::Bar]);
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn mismatched_cache_or_alias_evidence_never_allows_dma_or_reads() {
    for bad in [
        MapBad::WrongBase,
        MapBad::Short,
        MapBad::Cacheable,
        MapBad::Alias,
    ] {
        let (mut d, w) = Witness::setup();
        w.w().opts.bad_map = Some(bad);
        assert_eq!(d.prepare(cap()), Err(Fault::Mapping));
        assert_eq!(w.r().log, [Event::Claim, Event::Bar, Event::Map]);
        d.teardown(cap()).unwrap();
        assert!(w.r().log.contains(&Event::Unmap));
        assert!(!w.r().log.contains(&Event::Unpin));
        assert_released(&w);
    }
}

#[test]
fn mapper_failure_with_cleanup_ticket_differs_from_plain_refusal() {
    for partial in [false, true] {
        let (mut d, w) = Witness::setup();
        if partial {
            w.w().opts.partial = Some(Step::MapUc);
        } else {
            w.w().opts.denied = Some(Step::MapUc);
        }
        let message = if partial {
            "map partial"
        } else {
            "map refused"
        };
        assert_eq!(d.prepare(cap()), Err(Fault::Platform(Step::MapUc, message)));
        no_mutating_mmio(&w.r().log);
        assert_eq!(w.r().mapped, partial);
        d.teardown(cap()).unwrap();
        assert_eq!(w.r().log.contains(&Event::Unmap), partial);
        assert_released(&w);
    }
}

#[test]
fn pin_failure_ticket_released_only_while_unexposed() {
    for partial in [false, true] {
        let (mut d, w) = Witness::setup();
        if partial {
            w.w().opts.partial = Some(Step::Pin);
        } else {
            w.w().opts.denied = Some(Step::Pin);
        }
        let message = if partial {
            "pin partial"
        } else {
            "pin refused"
        };
        assert_eq!(d.prepare(cap()), Err(Fault::Platform(Step::Pin, message)));
        assert_eq!(
            w.r().log,
            [Event::Claim, Event::Bar, Event::Map, Event::Pin]
        );
        assert_eq!(w.r().pinned, partial);
        d.teardown(cap()).unwrap();
        assert_eq!(w.r().log.contains(&Event::Unpin), partial);
        assert!(!w.r().log.contains(&Event::Drain));
        assert_released(&w);
    }
}

#[test]
fn invalid_pinned_geometry_or_coherency_stops_before_first_register() {
    for (bad, expected) in [
        (DmaBad::Misaligned, Fault::Core(CoreError::DmaAperture)),
        (DmaBad::Overflow, Fault::Core(CoreError::DmaAperture)),
        (DmaBad::Size, Fault::Dma),
        (DmaBad::Incoherent, Fault::Dma),
        (DmaBad::NotPinned, Fault::Dma),
    ] {
        let (mut d, w) = Witness::setup();
        w.w().opts.bad_dma = Some(bad);
        assert_eq!(d.prepare(cap()), Err(expected));
        assert_eq!(
            w.r().log,
            [Event::Claim, Event::Bar, Event::Map, Event::Pin]
        );
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn capability_alignment_dma32_and_bar_bounds_stop_before_writes() {
    for (bar, header, ac64, fault) in [
        (
            (0x8100_0000, 0x4000),
            0x0100_0044,
            true,
            Fault::RegisterAccess,
        ),
        (
            (0x8100_0000, 0x1000),
            0x0100_0040,
            true,
            Fault::Core(CoreError::Unsupported(Capability::RegisterWindow)),
        ),
        (
            (0x8100_0000, 0x4000),
            0x0100_0040,
            false,
            Fault::Core(CoreError::Unsupported(Capability::Dma32Range)),
        ),
        (
            (0x8100_0000, 0x4000),
            0x0200_0040,
            true,
            Fault::Core(CoreError::Unsupported(Capability::Version)),
        ),
    ] {
        let (mut d, w) = Witness::setup();
        {
            let mut s = w.w();
            s.opts.bar = bar;
            s.opts.header = header;
            s.opts.cap_dma64 = ac64;
        }
        assert_eq!(d.prepare(cap()), Err(fault));
        no_mutating_mmio(&w.r().log);
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn failed_open_after_possible_gate_effect_never_programs_pointer() {
    let (mut d, w) = Witness::setup();
    w.w().opts.open_writes_then_fails = true;
    d.prepare(cap()).unwrap();
    assert_eq!(
        d.start(cap()),
        Err(Fault::Platform(Step::Open, "gate state uncertain"))
    );
    assert!(w.r().gate);
    assert_retained(&w);
    assert!(
        !w.r()
            .log
            .iter()
            .any(|e| matches!(e, Event::W64(..) | Event::W32(0x40, 1)))
    );
    d.teardown(cap()).unwrap();
    assert!(w.r().log.contains(&Event::Drained));
    assert_released(&w);
}

#[test]
fn posted_pointer_error_suppresses_later_ring_writes_and_still_requires_drain() {
    let (mut d, w) = Witness::setup();
    w.w().opts.dcbaa_writes_then_fails = true;
    d.prepare(cap()).unwrap();
    assert_eq!(
        d.start(cap()),
        Err(Fault::Platform(Step::MmioWrite, "pointer write uncertain"))
    );
    assert!(w.r().has_dcbaa && w.r().gate);
    assert!(
        !w.r()
            .log
            .iter()
            .any(|e| matches!(e, Event::FetchErst | Event::W32(0x40, 1)))
    );
    assert_retained(&w);
    d.teardown(cap()).unwrap();
    assert!(w.r().log.contains(&Event::Drained));
    assert_released(&w);
}

#[test]
fn uncertain_run_write_and_unconfirmed_halt_must_retain_all_owner_objects() {
    let (mut d, w) = Witness::setup();
    {
        let mut s = w.w();
        s.opts.run_writes_then_fails = true;
        s.opts.stuck_halt = true;
    }
    d.prepare(cap()).unwrap();
    assert_eq!(
        d.start(cap()),
        Err(Fault::Platform(Step::MmioWrite, "run write uncertain"))
    );
    assert!(w.r().gate && w.r().cmd == 1);
    assert_eq!(
        d.teardown(cap()),
        Err(Fault::Core(CoreError::Timeout(Stage::StopHalt)))
    );
    assert_eq!(d.state(), State::Retained);
    assert_retained(&w);
    assert!(!w.r().log.contains(&Event::Drain));
    assert_eq!(d.noop(cap()), Err(Fault::WrongState));
    w.w().opts.stuck_halt = false;
    d.teardown(cap()).unwrap();
    assert_released(&w);
}

#[test]
fn stuck_reset_blocks_activation_and_even_closed_gate_requires_verified_halt() {
    let (mut d, w) = Witness::setup();
    w.w().opts.stuck_reset = true;
    d.prepare(cap()).unwrap();
    assert_eq!(
        d.start(cap()),
        Err(Fault::Core(CoreError::Timeout(Stage::Reset)))
    );
    assert!(!w.r().gate);
    assert!(!w.r().log.contains(&Event::Open));
    assert_eq!(
        d.teardown(cap()),
        Err(Fault::Core(CoreError::Timeout(Stage::StopReady)))
    );
    assert_retained(&w);
    w.w().opts.stuck_reset = false;
    d.teardown(cap()).unwrap();
    assert_released(&w);
}

#[test]
fn halt_alone_is_not_drain_or_release_and_close_retry_is_idempotent() {
    let (mut d, w) = running();
    d.noop(cap()).unwrap();
    w.w().opts.drain_fails = true;
    assert_eq!(
        d.teardown(cap()),
        Err(Fault::Platform(Step::Drain, "still in flight"))
    );
    assert_eq!(w.r().sts, 1);
    assert!(!w.r().gate && w.r().inflight);
    assert_retained(&w);
    w.w().opts.drain_fails = false;
    d.teardown(cap()).unwrap();
    assert_released(&w);
    assert_eq!(w.r().log.iter().filter(|e| **e == Event::Drain).count(), 2);
}

#[test]
fn lost_or_stale_halt_after_drain_never_authorizes_release() {
    for lost in [false, true] {
        let (mut d, w) = running();
        {
            let mut s = w.w();
            s.opts.lost_after_drain = lost;
            s.opts.stale_after_drain = !lost;
        }
        let err = if lost {
            Fault::Core(CoreError::UnavailableRegisters)
        } else {
            Fault::HaltNotProven
        };
        assert_eq!(d.teardown(cap()), Err(err));
        assert_retained(&w);
        assert!(w.r().detached && !w.r().gate);
        {
            let mut s = w.w();
            s.opts.lost_after_drain = false;
            s.opts.stale_after_drain = false;
            s.sts = 1;
        }
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn retry_explicit_resource_release_only_advances_unfinished_stages() {
    for step in [Step::Unpin, Step::Unmap, Step::Unclaim] {
        let (mut d, w) = running();
        w.w().opts.release_fails = Some(step);
        let stage = match step {
            Step::Unpin => (Event::Unpin, "unpin incomplete"),
            Step::Unmap => (Event::Unmap, "unmap incomplete"),
            Step::Unclaim => (Event::Unclaim, "claim release incomplete"),
            _ => unreachable!(),
        };
        assert_eq!(d.teardown(cap()), Err(Fault::Platform(step, stage.1)));
        assert_eq!(d.state(), State::Retained);
        w.w().opts.release_fails = None;
        d.teardown(cap()).unwrap();
        assert_released(&w);
        let s = w.r();
        assert_eq!(s.log.iter().filter(|e| **e == Event::Drain).count(), 1);
        for release in [Event::Unpin, Event::Unmap, Event::Unclaim] {
            assert_eq!(
                s.log.iter().filter(|e| **e == release).count(),
                if release == stage.0 { 2 } else { 1 }
            );
        }
    }
}

#[test]
fn stalled_or_mismatched_event_never_grants_new_submission() {
    for mismatch in [false, true] {
        let (mut d, w) = running();
        {
            let mut s = w.w();
            s.opts.omit_completion = !mismatch;
            s.opts.wrong_completion = mismatch;
            s.opts.frozen_clock = true;
        }
        let start = w.r().log.len();
        let err = if mismatch {
            CoreError::CompletionMismatch
        } else {
            CoreError::Timeout(Stage::NoOp)
        };
        assert_eq!(d.noop(cap()), Err(Fault::Core(err)));
        if !mismatch {
            assert_eq!(
                w.r().log[start..]
                    .iter()
                    .filter(|e| **e == Event::Relax)
                    .count(),
                8
            );
        }
        assert_eq!(d.noop(cap()), Err(Fault::WrongState));
        assert_retained(&w);
        w.w().opts.frozen_clock = false;
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn clock_regression_across_calls_or_clock_loss_prevents_new_doorbell() {
    for backward in [false, true] {
        let (mut d, w) = running();
        {
            let mut s = w.w();
            s.opts.kill_clock = !backward;
            s.opts.clock_backwards = backward;
        }
        let err = if backward {
            Fault::ClockRegressed
        } else {
            Fault::Platform(Step::Clock, "clock unavailable")
        };
        assert_eq!(d.noop(cap()), Err(err));
        assert!(!w.r().log.contains(&Event::W32(0x2000, 0)));
        assert_retained(&w);
        {
            let mut s = w.w();
            s.opts.kill_clock = false;
            s.opts.clock_backwards = false;
        }
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn fence_failures_latch_and_do_not_publish_or_retire_ambiguous_ring_entries() {
    for acquire in [false, true] {
        let (mut d, w) = running();
        {
            let mut s = w.w();
            s.opts.fail_publish = !acquire;
            s.opts.fail_consume = acquire;
        }
        let expected = if acquire {
            Fault::Platform(Step::DmaAcquire, "acquire blocked")
        } else {
            Fault::Platform(Step::DmaRelease, "publish blocked")
        };
        assert_eq!(d.noop(cap()), Err(expected));
        let s = w.r();
        assert_eq!(s.log.contains(&Event::W32(0x2000, 0)), acquire);
        assert!(
            !s.log
                .contains(&Event::Read(qah_xhci_adapter::Dma::Events, 0))
        );
        assert!(!s.log.contains(&Event::W64(0x1038, 0x1_2345_1018)));
        drop(s);
        d.teardown(cap()).unwrap();
        assert_released(&w);
    }
}

#[test]
fn failed_live_extraction_returns_lease_and_drop_runs_no_i_o_or_destructors() {
    let (d, w) = running();
    let d = match d.into_released_platform() {
        Err(d) => d,
        Ok(_) => panic!("live backend escaped"),
    };
    let end = w.r().log.len();
    drop(d);
    assert_eq!(w.r().log.len(), end);
    assert_retained(&w);
    assert!(w.r().gate);
    assert!(!w.r().log.contains(&Event::BackendDrop));
}

#[test]
fn unwinding_while_run_is_posted_retains_backend_and_tickets() {
    let (mut d, w) = Witness::setup();
    w.w().opts.panic_on_run = true;
    d.prepare(cap()).unwrap();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || d.start(cap())));
    assert!(unwound.is_err());
    assert_retained(&w);
    assert!(w.r().gate && w.r().cmd == 1);
    assert!(!w.r().log.contains(&Event::BackendDrop));
}

#[test]
fn stop_reset_window_is_not_a_halt_proof() {
    let (mut d, w) = running();
    w.w().opts.after_stop_cnr = true;
    assert_eq!(
        d.teardown(cap()),
        Err(Fault::Core(CoreError::Timeout(Stage::StopHalt)))
    );
    assert_retained(&w);
    {
        let mut s = w.w();
        s.opts.after_stop_cnr = false;
        s.sts = 0;
    }
    d.teardown(cap()).unwrap();
    assert_released(&w);
}
