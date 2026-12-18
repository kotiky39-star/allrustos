use abi::ap_admission::{admit, advance, FirmwareCpus, ADMITTED, ARMED, EXPIRED, FAILED, STARTING};
use std::sync::atomic::{AtomicU32,Ordering::Acquire};

#[test]
fn firmware_inventory_retains_256_distinct_exact_apic_ids_and_detects_overflow() {
    let mut ids=FirmwareCpus::default();
    for i in (0..256).rev() { ids.record(i); ids.record(i); }
    ids.record(u32::MAX);
    assert_eq!(ids.as_slice().len(),256);
    assert!(!ids.truncated);
    ids.record(0x1_ff);
    assert!(ids.truncated);
    assert!(!ids.as_slice().contains(&0x1_ff));
    assert_eq!(ids.plan(0,256,|d|d!=u32::MAX).as_slice(),(0..256).collect::<Vec<_>>().as_slice());
}
#[test]
fn plan_preserves_sparse_hardware_destinations_and_explicit_transport_limits() {
    let mut ids=FirmwareCpus::default();
    for d in [0x100,0x2111,33,255,1,7,0x1_0007,33] { ids.record(d); }
    assert_eq!(ids.plan(7,256,|i|i<255).as_slice(),&[7,1,33]);
    assert_eq!(ids.plan(7,256,|i|i!=u32::MAX).as_slice(),&[7,1,33,255,256,0x2111,0x1_0007]);
    assert!(ids.plan(0x100,33,|i|i<255).as_slice().is_empty());
    assert_eq!(ids.plan(9,256,|i|i!=u32::MAX).as_slice()[0],9);
}
#[test]
fn count_targets_33_and_256_are_distinct_from_profile_limit() {
    let mut ids=FirmwareCpus::default();
    for d in 0..33 { ids.record(d); }
    assert_eq!(ids.plan(0,256,|i|i!=u32::MAX).as_slice().len(),33);
    assert_eq!(ids.plan(0,32,|i|i<255).as_slice().len(),32);
    assert!(ids.plan(0,32,|i|i<255).truncated);
    for d in 33..256 { ids.record(d); }
    assert_eq!(ids.plan(0,256,|i|i!=u32::MAX).as_slice().len(),256);
    assert_eq!(ids.plan(0,256,|i|i<255).as_slice().len(),255);
}
#[test]
fn late_ap_or_delivery_without_both_exact_receipts_never_admits() {
    let state=AtomicU32::new(STARTING);
    assert!(!admit(&state,true,(0,0),(1,1)));
    assert!(advance(&state,STARTING,ARMED));
    for (sent,last) in [(false,(4,4)),(true,(3,4)),(true,(4,3)),(true,(3,3))] {
        assert!(!admit(&state,sent,(3,3),last));
        assert_eq!(state.load(Acquire),ARMED);
    }
    assert!(advance(&state,ARMED,EXPIRED));
    assert!(!admit(&state,true,(0,0),(1,1)));
    assert!(!advance(&state,STARTING,ARMED));
    assert_eq!(state.load(Acquire),EXPIRED);
    let failed=AtomicU32::new(STARTING);assert!(advance(&failed,STARTING,FAILED));
    assert!(!admit(&failed,true,(0,0),(1,1)));
    let good=AtomicU32::new(ARMED);assert!(admit(&good,true,(0,0),(1,1)));
    assert_eq!(good.load(Acquire),ADMITTED);
    assert!(!admit(&good,true,(0,0),(1,1)));
}
