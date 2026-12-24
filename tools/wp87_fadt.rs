#[path = "../kernel/src/acpi/wp87_pm_descriptor.rs"]
mod pm;
use pm::{Catalog, Reject, from_fadt};
fn word(x: &mut [u8], at: usize, v: u32) {
    x[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn long(x: &mut [u8], at: usize, v: u64) {
    x[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn table(n: usize) -> Vec<u8> {
    let mut x = vec![0; n];
    x[..4].copy_from_slice(b"FACP");
    word(&mut x, 4, n as u32);
    x[8] = 6;
    word(&mut x, 76, 0x608);
    x[91] = 4;
    x
}
fn gas(x: &mut [u8], at: usize, v: u64) {
    x[at..at + 4].copy_from_slice(&[1, 32, 0, 3]);
    long(x, at + 4, v);
}
#[test]
fn legacy_widths() {
    let mut x = table(116);
    assert_eq!(from_fadt(&x).unwrap().fields(), (0x608, 24, 3_579_545));
    word(&mut x, 112, 1 << 8);
    assert_eq!(from_fadt(&x).unwrap().fields(), (0x608, 32, 3_579_545));
}
#[test]
fn gas_and_legacy() {
    let mut x = table(244);
    gas(&mut x, 208, 0x608);
    assert!(from_fadt(&x).is_ok());
    word(&mut x, 76, 0);
    assert!(from_fadt(&x).is_ok());
    word(&mut x, 76, 0x60c);
    assert_eq!(from_fadt(&x), Err(Reject::AmbiguousAddress));
}
#[test]
fn descriptors_refuse() {
    let x = table(244);
    for (offset, value, outcome) in [
        (0, 0, Reject::Header),
        (8, 7, Reject::Header),
        (91, 3, Reject::RegisterLength),
    ] {
        let mut bad = x.clone();
        bad[offset] = value;
        assert_eq!(from_fadt(&bad), Err(outcome));
    }
    let mut bad = x.clone();
    word(&mut bad, 112, 1 << 20);
    assert_eq!(from_fadt(&bad), Err(Reject::HardwareReduced));
    let mut bad = x.clone();
    word(&mut bad, 76, 0);
    assert_eq!(from_fadt(&bad), Err(Reject::MissingRegister));
    for v in [0x80, 0x609, 0x10000] {
        let mut bad = x.clone();
        word(&mut bad, 76, v);
        assert_eq!(from_fadt(&bad), Err(Reject::Address));
    }
    for (offset, v) in [(208, 0), (209, 24), (210, 1), (211, 2)] {
        let mut bad = x.clone();
        gas(&mut bad, 208, 0x608);
        bad[offset] = v;
        assert_eq!(from_fadt(&bad), Err(Reject::UnsupportedGas));
    }
}
#[test]
fn explicit_prefix_truncation() {
    let x = table(244);
    for end in 0..244 {
        assert!(from_fadt(&x[..end]).is_err());
    }
    for n in 209..220 {
        assert_eq!(from_fadt(&table(n)), Err(Reject::TruncatedGas));
    }
}
#[test]
fn conflicting_register_owner() {
    let mut x = table(244);
    word(&mut x, 64, 0x606);
    x[89] = 4;
    assert_eq!(from_fadt(&x), Err(Reject::OverlappingIo));
    let mut x = table(244);
    gas(&mut x, 220, 0x608);
    assert_eq!(from_fadt(&x), Err(Reject::OverlappingIo));
    let mut x = table(244);
    word(&mut x, 48, 0x609);
    assert_eq!(from_fadt(&x), Err(Reject::OverlappingIo));
}
#[test]
fn only_one_fadt_even_when_other_invalid() {
    let descriptor = from_fadt(&table(116));
    let mut p = Catalog::default();
    assert_eq!(p.described(), Err(Reject::NoFadt));
    p.observe(descriptor);
    assert_eq!(p.described(), Ok((0x608, 24, 3_579_545)));
    p.observe(Err(Reject::Header));
    assert_eq!(p.described(), Err(Reject::DuplicateFadt));
    p.observe(descriptor);
    assert_eq!(p.described(), Err(Reject::DuplicateFadt));
    let mut p = Catalog::default();
    p.observe(Err(Reject::Header));
    p.observe(descriptor);
    assert_eq!(p.described(), Err(Reject::DuplicateFadt));
}
#[test]
fn runtime_accessor_rejects_duplicate_and_unavailable_ports() {
    let mut c = Catalog::default();
    assert!(c.timer().is_none());
    c.observe(from_fadt(&table(116)));
    assert_eq!(c.timer().unwrap().fields(), (0x608, 24, 3_579_545));
    c.observe(from_fadt(&table(116)));
    assert!(c.timer().is_none());
}
