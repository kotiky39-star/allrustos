#[path = "../kernel/src/scheduler/sleep_wake.rs"]
mod cause;
#[path = "../kernel/src/scheduler/deadline/policy.rs"]
mod policy;
#[path = "../kernel/src/time/protocol.rs"]
mod protocol;
#[path = "../kernel/src/time/reference.rs"]
mod reference;

#[test]
fn wake_cause_is_stable() {
    use cause::{Outcome, Wake};
    let mut x = Wake::Off;
    assert_eq!(x.begin(true, false), Some(Outcome::Interrupted));
    assert_eq!(x.begin(false, true), Some(Outcome::Elapsed));
    assert_eq!(x.begin(false, false), None);
    assert!(!x.signal(false));
    x.expired();
    assert!(!x.signal(true));
    assert_eq!(x.finish(), Outcome::Elapsed);
    assert_eq!(x.begin(false, false), None);
    assert!(x.signal(true));
    x.expired();
    assert_eq!(x.finish(), Outcome::Interrupted);
}
#[test]
fn metadata() {
    let d = reference::Reference {
        bits: 24,
        port: 0x608,
    };
    assert_eq!(d.source(), 24 << 16 | 0x608);
    assert_eq!(protocol::Command::decode(7), Some(protocol::Command::Drain));
}
