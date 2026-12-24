//! Host-only bounded parser tests; no UEFI calls or partition writes.
use abi::boot::{BOOT_INFO_MAGIC, BootInfo, FramebufferInfo, MemoryMapInfo};
use abi::boot_source::{
    BOOT_INFO_WITH_SOURCE_MAGIC, BOOT_SOURCE_OFFSET, BootInfoWithSource, BootSourceObservation,
    BootSourceWire, GptReadVolume, KernelVolumeSample, PARTITION_INFO_PREFIX,
    PARTITION_INFO_REVISION, ROUTE_MAX, UnknownSource, WIRE_BYTES, decode_handoff,
};
use std::cell::Cell;

const END: [u8; 4] = [0x7f, 0xff, 4, 0];
const PREFIX: [u8; 6] = [1, 1, 6, 0, 0, 31];
const GUID: [u8; 16] = [0xab; 16];
const TYP: [u8; 16] = [0x9a; 16];

fn path(first: u64, blocks: u64, num: u32, guid: [u8; 16]) -> Vec<u8> {
    let mut node = [0; 42];
    node[..4].copy_from_slice(&[4, 1, 42, 0]);
    node[4..8].copy_from_slice(&num.to_le_bytes());
    node[8..16].copy_from_slice(&first.to_le_bytes());
    node[16..24].copy_from_slice(&blocks.to_le_bytes());
    node[24..40].copy_from_slice(&guid);
    node[40..42].copy_from_slice(&[2, 2]);
    [PREFIX.as_slice(), &node, &END].concat()
}
fn info(first: u64, last: u64, guid: [u8; 16], ty: [u8; 16]) -> [u8; PARTITION_INFO_PREFIX] {
    let mut b = [0; PARTITION_INFO_PREFIX];
    b[..4].copy_from_slice(&PARTITION_INFO_REVISION.to_le_bytes());
    b[4] = 2;
    b[16..32].copy_from_slice(&ty);
    b[32..48].copy_from_slice(&guid);
    b[48..56].copy_from_slice(&first.to_le_bytes());
    b[56..64].copy_from_slice(&last.to_le_bytes());
    b
}
fn good() -> KernelVolumeSample {
    KernelVolumeSample::from_reports(&path(4096, 1024, 17, GUID), info(4096, 5119, GUID, TYP))
        .unwrap()
}
fn decode(w: BootSourceWire) -> BootSourceObservation {
    decode_handoff(BOOT_INFO_WITH_SOURCE_MAGIC, || w)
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
        flags: 0,
    }
}

#[test]
fn legacy_and_unsupported_magic_never_access_tail() {
    assert_eq!(
        decode_handoff(BOOT_INFO_MAGIC, || panic!("legacy tail")),
        BootSourceObservation::Legacy
    );
    for tag in [0, u64::from_le_bytes(*b"COSBOOT2"), 99] {
        assert_eq!(
            decode_handoff(tag, || panic!("unknown tail")),
            BootSourceObservation::Malformed
        );
    }
    assert_eq!(core::mem::size_of::<BootInfo>(), 144);
}
#[test]
fn v3_prefix_and_two_matching_gpt_reports_round_trip() {
    let p = good();
    let original = base();
    let packet = BootInfoWithSource::new(original, BootSourceWire::observed_read(Ok(p), Ok(p)));
    assert_eq!(original.magic, BOOT_INFO_MAGIC);
    assert_eq!(packet.base.magic, BOOT_INFO_WITH_SOURCE_MAGIC);
    assert_eq!(BOOT_SOURCE_OFFSET, 144);
    assert_eq!(core::mem::size_of::<BootInfoWithSource>(), 736);
    let access = Cell::new(0);
    let BootSourceObservation::FirmwareGpt(v) = decode_handoff(packet.base.magic, || {
        access.set(access.get() + 1);
        packet.source
    }) else {
        panic!("missing observation")
    };
    assert_eq!(access.get(), 1);
    assert_eq!(v.device_path(), path(4096, 1024, 17, GUID));
    assert_eq!(
        v.identity(),
        GptReadVolume {
            partition_number: 17,
            first_lba: 4096,
            last_lba: 5119,
            partition_guid: GUID,
            partition_type: TYP
        }
    );
}
#[test]
fn exact_512_byte_bound_and_complete_gpt_hd_required() {
    let part = info(4096, 5119, GUID, TYP);
    let good = path(4096, 1024, 17, GUID);
    let mut bound = vec![0; ROUTE_MAX - 46];
    bound[..4].copy_from_slice(&[1, 1, 0xd2, 1]);
    bound.extend_from_slice(&good[6..]);
    assert_eq!(bound.len(), ROUTE_MAX);
    assert_eq!(
        KernelVolumeSample::from_reports(&bound, part)
            .unwrap()
            .device_path(),
        bound
    );
    let mut large = bound.clone();
    large.push(0);
    let mut multi = good.clone();
    multi[49] = 1;
    let mut mbr = good.clone();
    mbr[46..48].copy_from_slice(&[1, 1]);
    let mut no_hd = PREFIX.to_vec();
    no_hd.extend(END);
    let mut wrong_len = good.clone();
    wrong_len[8] = 3;
    let mut repeated = good[..48].to_vec();
    repeated.extend_from_slice(&good[6..]);
    for b in [
        large,
        multi,
        mbr,
        no_hd,
        wrong_len,
        repeated,
        good[..51].to_vec(),
        path(0, 1024, 17, GUID),
        path(4096, 0, 17, GUID),
        path(4096, 1024, 0, GUID),
        path(4096, 1024, 17, [0; 16]),
        path(u64::MAX, 2, 17, GUID),
    ] {
        assert_eq!(
            KernelVolumeSample::from_reports(&b, part),
            Err(UnknownSource::PathRejected)
        );
    }
}
#[test]
fn partition_header_type_extent_and_signature_must_match() {
    let p = path(4096, 1024, 17, GUID);
    let valid = info(4096, 5119, GUID, TYP);
    for (offset, value) in [(0, 1), (4, 1), (8, 2), (9, 1)] {
        let mut b = valid;
        b[offset] = value;
        assert_eq!(
            KernelVolumeSample::from_reports(&p, b),
            Err(UnknownSource::PartitionInfoRejected)
        );
    }
    for b in [
        info(4096, 5119, [0; 16], TYP),
        info(4096, 5119, GUID, [0; 16]),
        info(4096, 4095, GUID, TYP),
    ] {
        assert_eq!(
            KernelVolumeSample::from_reports(&p, b),
            Err(UnknownSource::PartitionInfoRejected)
        );
    }
    for b in [
        info(4096, 5119, [5; 16], TYP),
        info(4095, 5119, GUID, TYP),
        info(4096, 5118, GUID, TYP),
    ] {
        assert_eq!(
            KernelVolumeSample::from_reports(&p, b),
            Err(UnknownSource::PartitionMismatch)
        );
    }
}
#[test]
fn missing_or_changed_observation_never_mints_an_identity() {
    let p = good();
    let mut other_path = path(4096, 1024, 17, GUID);
    other_path[5] = 12;
    let q = KernelVolumeSample::from_reports(&other_path, info(4096, 5119, GUID, TYP)).unwrap();
    let changed_info = KernelVolumeSample::from_reports(
        &path(4096, 1024, 17, GUID),
        info(4096, 5119, GUID, [7; 16]),
    )
    .unwrap();
    for after in [q, changed_info] {
        assert_eq!(
            decode(BootSourceWire::observed_read(Ok(p), Ok(after))),
            BootSourceObservation::Unknown(UnknownSource::ChangedDuringRead)
        );
    }
    for why in [
        UnknownSource::ProtocolUnavailable,
        UnknownSource::PathRejected,
        UnknownSource::PartitionInfoRejected,
        UnknownSource::PartitionMismatch,
    ] {
        assert_eq!(
            decode(BootSourceWire::observed_read(Ok(p), Err(why))),
            BootSourceObservation::Unknown(why)
        );
        assert_eq!(
            decode(BootSourceWire::observed_read(Err(why), Ok(p))),
            BootSourceObservation::Unknown(why)
        );
    }
}
#[test]
fn copied_wire_corruption_is_detected_and_reserved_bytes_canonical() {
    let p = good();
    let w = BootSourceWire::observed_read(Ok(p), Ok(p));
    for i in [0, 4, 5, 6, 8, 12, 16, 30, 55, 80, 100, WIRE_BYTES - 1] {
        let mut b = *w.bytes();
        b[i] ^= 1;
        assert_eq!(
            decode(BootSourceWire::from_bytes(b)),
            BootSourceObservation::Malformed
        );
    }
}
