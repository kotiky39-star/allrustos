//! Только локальные ABI-фикстуры. Это не вызов прошивки.
use abi::boot::{BOOT_INFO_MAGIC, BootInfo, FramebufferInfo, MemoryMapInfo};
use abi::boot_source::{
    BOOT_INFO_WITH_SOURCE_MAGIC, BOOT_SOURCE_OFFSET, BootInfoWithSource, BootSourceObservation,
    BootSourceWire, ROUTE_MAX, RouteSample, UnknownSource, WIRE_BYTES, decode_handoff,
};
use std::cell::Cell;

const END: [u8; 4] = [0x7f, 0xff, 4, 0];
const PCI_ROUTE: [u8; 10] = [1, 1, 6, 0, 0, 31, 0x7f, 0xff, 4, 0];

fn same(route: &[u8]) -> BootSourceWire {
    let v = RouteSample::from_bytes(route);
    BootSourceWire::observed_read(v, v)
}

fn decoded(wire: BootSourceWire) -> BootSourceObservation {
    decode_handoff(BOOT_INFO_WITH_SOURCE_MAGIC, || wire)
}

fn base() -> BootInfo {
    BootInfo {
        magic: BOOT_INFO_MAGIC,
        framebuffer: FramebufferInfo {
            base: 0,
            size: 0,
            width: 0,
            height: 0,
            stride: 0,
            pixel_format: 0,
        },
        memory_map: MemoryMapInfo {
            buffer: 0,
            size: 0,
            descriptor_size: 0,
            descriptor_version: 0,
            reserved: 0,
        },
        kernel_phys_base: 0,
        kernel_virt_base: 0,
        kernel_size: 0,
        hhdm_base: 0,
        hhdm_size: 0,
        rsdp_addr: 0,
        efi_system_table: 0,
        loader_pml4: 0,
    }
}

fn child(lo: u64, blocks: u64, code: (u8, u8)) -> Vec<u8> {
    let mut node = [0; 42];
    node[..4].copy_from_slice(&[4, 1, 42, 0]);
    node[4..8].copy_from_slice(&1u32.to_le_bytes());
    node[8..16].copy_from_slice(&lo.to_le_bytes());
    node[16..24].copy_from_slice(&blocks.to_le_bytes());
    node[24..40].copy_from_slice(&[42; 16]);
    (node[40], node[41]) = code;
    [PCI_ROUTE[..6].to_vec(), node.to_vec(), END.to_vec()].concat()
}

#[test]
fn legacy_and_unknown_bootinfo_magic_never_access_the_allocated_tail() {
    assert_eq!(
        decode_handoff(BOOT_INFO_MAGIC, || panic!("legacy must not inspect tail")),
        BootSourceObservation::Legacy
    );
    assert_eq!(
        decode_handoff(99, || panic!("unknown ABI must not inspect tail")),
        BootSourceObservation::Malformed
    );
    assert_eq!(core::mem::size_of::<BootInfo>(), 136);
}

#[test]
fn explicit_v2_layout_preserves_prefix_and_reads_exactly_once() {
    let v1 = base();
    let v2 = BootInfoWithSource::new(v1, same(&PCI_ROUTE));
    assert_eq!(v1.magic, BOOT_INFO_MAGIC);
    assert_eq!(v2.base.magic, BOOT_INFO_WITH_SOURCE_MAGIC);
    assert_eq!(BOOT_SOURCE_OFFSET, core::mem::size_of::<BootInfo>());
    assert_eq!(
        core::mem::size_of::<BootInfoWithSource>(),
        BOOT_SOURCE_OFFSET + WIRE_BYTES
    );
    let n = Cell::new(0);
    let p = decode_handoff(v2.base.magic, || {
        n.set(n.get() + 1);
        v2.source
    });
    assert_eq!(n.get(), 1);
    let BootSourceObservation::FirmwarePath(route) = p else {
        panic!("missing diagnostic path");
    };
    assert_eq!(route.as_bytes(), &PCI_ROUTE);
}

#[test]
fn absence_or_changed_route_never_mints_an_observation() {
    let before = RouteSample::from_bytes(&PCI_ROUTE);
    let mut another = PCI_ROUTE;
    another[5] = 12;
    let after = RouteSample::from_bytes(&another);
    assert_eq!(
        decoded(BootSourceWire::observed_read(before, after)),
        BootSourceObservation::Unknown(UnknownSource::ChangedDuringRead)
    );
    for pair in [
        (Err(UnknownSource::ProtocolUnavailable), before),
        (before, Err(UnknownSource::ProtocolUnavailable)),
    ] {
        assert_eq!(
            decoded(BootSourceWire::observed_read(pair.0, pair.1)),
            BootSourceObservation::Unknown(UnknownSource::ProtocolUnavailable)
        );
    }
    assert_eq!(
        decoded(BootSourceWire::observed_read(
            before,
            Err(UnknownSource::PathRejected)
        )),
        BootSourceObservation::Unknown(UnknownSource::PathRejected)
    );
}

#[test]
fn abbreviated_multi_instance_truncated_and_unbounded_paths_are_rejected() {
    let valid = child(40, 120, (2, 2));
    assert_eq!(RouteSample::from_bytes(&valid).unwrap().as_bytes(), &valid);
    let mut multi = PCI_ROUTE.to_vec();
    multi[7] = 1;
    multi.extend_from_slice(&PCI_ROUTE);
    let mut oversized = vec![0; ROUTE_MAX + 1];
    oversized[..6].copy_from_slice(&PCI_ROUTE[..6]);
    for invalid in [
        &[][..],
        &END[..],
        &PCI_ROUTE[..8],
        &valid[6..],
        &multi,
        &oversized,
    ] {
        assert_eq!(
            RouteSample::from_bytes(invalid),
            Err(UnknownSource::PathRejected)
        );
    }
}

#[test]
fn wrapped_or_zero_hd_geometry_and_unknown_forms_are_refused() {
    for invalid in [
        child(u64::MAX, 2, (2, 2)),
        child(5, 0, (2, 2)),
        child(5, 2, (2, 1)),
        child(5, 2, (3, 3)),
    ] {
        assert_eq!(
            RouteSample::from_bytes(&invalid),
            Err(UnknownSource::PathRejected)
        );
    }
}

#[test]
fn unknown_version_reserved_bytes_and_false_length_are_not_route_evidence() {
    let clean = *same(&PCI_ROUTE).bytes();
    for at in [0, 4, 5, 8, 15, 16 + PCI_ROUTE.len()] {
        let mut b = clean;
        b[at] ^= 0x40;
        assert_eq!(
            decoded(BootSourceWire::from_bytes(b)),
            BootSourceObservation::Malformed
        );
    }
    let mut b = clean;
    b[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        decoded(BootSourceWire::from_bytes(b)),
        BootSourceObservation::Malformed
    );
    b = clean;
    b[6..8].copy_from_slice(&9u16.to_le_bytes());
    assert_eq!(
        decoded(BootSourceWire::from_bytes(b)),
        BootSourceObservation::Malformed
    );
}

#[test]
fn wire_owns_reported_bytes_without_synthetic_pointer_or_textual_id() {
    let mut v = PCI_ROUTE;
    let sample = RouteSample::from_bytes(&v).unwrap();
    v.fill(0x33);
    assert_eq!(sample.as_bytes(), &PCI_ROUTE);
    let w = BootSourceWire::observed_read(Ok(sample), Ok(sample));
    assert_eq!(&w.bytes()[16..16 + PCI_ROUTE.len()], &PCI_ROUTE);
    assert!(w.bytes()[16 + PCI_ROUTE.len()..].iter().all(|&b| b == 0));
}

#[test]
fn exactly_512_bytes_are_representable_without_lookahead() {
    let mut bs = Vec::new();
    for _ in 0..84 {
        bs.extend_from_slice(&PCI_ROUTE[..6]);
    }
    // 84*6 + another 4-byte node is not in the strict profile; use a larger
    // initial bus node while keeping one complete terminator: 508+4.
    bs.splice(0..6, [1, 1, 10, 0, 0, 31, 0, 0, 0, 0]);
    bs.extend_from_slice(&END);
    assert_eq!(bs.len(), ROUTE_MAX);
    let BootSourceObservation::FirmwarePath(observed) = decoded(same(&bs)) else {
        panic!("exactly max-sized route dropped");
    };
    assert_eq!(observed.as_bytes(), &bs);
    bs.push(0);
    assert_eq!(
        RouteSample::from_bytes(&bs),
        Err(UnknownSource::PathRejected)
    );
}
