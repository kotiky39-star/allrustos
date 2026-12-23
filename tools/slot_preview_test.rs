#![deny(warnings)]
#[path = "../userland/src/slot_layout.rs"]
mod layout;

use layout::{Image, Region, Reject, Request, SECTOR, Slot, inspect};
const GOOD: &[u8] = include_bytes!("fixtures/slotimg/layout.img");
const MISSING: &[u8] = include_bytes!("fixtures/slotimg/missing.img");
const OVERLAP: &[u8] = include_bytes!("fixtures/slotimg/overlap.img");
const MISMATCH: &[u8] = include_bytes!("fixtures/slotimg/copybad.img");
const LAST: usize = GOOD.len() / SECTOR - 1;
const BACK: usize = LAST - 32;

struct Fixture<'a> {
    bytes: &'a [u8],
    calls: Vec<usize>,
    len_calls: u8,
    length_change: bool,
    fail_at: Option<usize>,
}

impl<'a> Fixture<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            calls: Vec::new(),
            len_calls: 0,
            length_change: false,
            fail_at: None,
        }
    }
}

impl Image for Fixture<'_> {
    fn len(&mut self) -> Result<u64, Reject> {
        self.len_calls += 1;
        Ok(self.bytes.len() as u64
            + if self.length_change && self.len_calls > 1 {
                SECTOR as u64
            } else {
                0
            })
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8; SECTOR]) -> Result<(), Reject> {
        let start = usize::try_from(offset).map_err(|_| Reject::Io)?;
        assert_eq!(start % SECTOR, 0);
        let lba = start / SECTOR;
        assert!(lba <= 33 || lba >= BACK, "must not read any partition data");
        self.calls.push(lba);
        if self.fail_at == Some(lba) {
            return Err(Reject::Io);
        }
        buf.copy_from_slice(self.bytes.get(start..start + SECTOR).ok_or(Reject::Io)?);
        Ok(())
    }
}

fn req(active: Slot, bytes: u64) -> Request {
    Request {
        assumed_active: active,
        candidate_sequence: 42,
        required_bytes: bytes,
    }
}

fn test(input: &[u8], r: &Request) -> Result<layout::Preview, Reject> {
    inspect(&mut Fixture::new(input), r)
}

#[test]
fn actual_gpt_roles_capacity_exact_boundary_and_metadata_only() {
    let mut image = Fixture::new(GOOD);
    let b = inspect(&mut image, &req(Slot::A, 30_720)).unwrap();
    assert_eq!(b.inactive, Slot::B);
    assert_eq!(
        b.region,
        Region {
            first_lba: 96,
            last_lba: 155
        }
    );
    assert_eq!((b.capacity, b.remaining), (30_720, Some(0)));
    assert_eq!([0, 1, LAST], image.calls[..3]);
    assert_eq!(67, image.calls.len());
    assert_eq!(2, image.len_calls);
    let a = test(GOOD, &req(Slot::B, 27_000)).unwrap();
    assert_eq!(a.inactive.label(), "A");
    assert_eq!(
        a.region,
        Region {
            first_lba: 40,
            last_lba: 95
        }
    );
    assert_eq!((a.capacity, a.remaining), (28_672, Some(1_672)));
}

#[test]
fn shortage_is_distinct_from_layout_failure_or_any_authority() {
    for size in [30_721, u64::MAX] {
        let p = test(GOOD, &req(Slot::A, size)).unwrap();
        assert_eq!(p.remaining, None);
        assert_eq!(p.capacity, 30_720);
    }
}

#[test]
fn independently_crc_valid_overlap_and_missed_role_fail_closed() {
    assert_eq!(test(OVERLAP, &req(Slot::A, 1)), Err(Reject::Overlap));
    assert_eq!(test(MISSING, &req(Slot::A, 1)), Err(Reject::Roles));
    assert_eq!(Reject::Roles.label(), "slot-roles");
}

#[test]
fn every_mismatch_or_checksum_error_refuses_repair() {
    assert_eq!(test(MISMATCH, &req(Slot::A, 1)), Err(Reject::TablesDiffer));
    for at in [1, LAST] {
        let mut bad = GOOD.to_vec();
        bad[at * SECTOR + 60] ^= 1;
        assert_eq!(test(&bad, &req(Slot::A, 1)), Err(Reject::HeaderCrc));
    }
    let mut bad = GOOD.to_vec();
    // Attributes on the unrelated ESP are not used; both copies now agree
    // but no longer match their independently sealed table CRC.
    for at in [2, BACK] {
        bad[at * SECTOR + 127 * 128 + 50] ^= 1;
    }
    assert_eq!(test(&bad, &req(Slot::A, 1)), Err(Reject::TableCrc));
}

#[test]
fn hybrid_pmbr_is_not_a_supported_image() {
    let mut image = GOOD.to_vec();
    image[462 + 4] = 0x0c;
    assert_eq!(test(&image, &req(Slot::A, 1)), Err(Reject::ProtectiveMbr));
}

#[test]
fn short_partial_resized_and_failed_reads_do_not_yield_preview() {
    assert_eq!(
        test(&GOOD[..GOOD.len() - 1], &req(Slot::A, 1)),
        Err(Reject::ImageSize)
    );
    assert_eq!(
        test(&GOOD[..65 * SECTOR], &req(Slot::A, 1)),
        Err(Reject::ImageSize)
    );
    let mut resized = Fixture::new(GOOD);
    resized.length_change = true;
    assert_eq!(
        inspect(&mut resized, &req(Slot::B, 1)),
        Err(Reject::ImageSize)
    );
    let mut read_error = Fixture::new(GOOD);
    read_error.fail_at = Some(BACK + 9);
    assert_eq!(inspect(&mut read_error, &req(Slot::B, 1)), Err(Reject::Io));
}

#[test]
fn options_require_positive_canonical_numbers_and_explicit_active_assumption() {
    assert_eq!(Request::parse("A", "42", "30720"), Ok(req(Slot::A, 30_720)));
    assert_eq!(Request::parse("B", "42", "1"), Ok(req(Slot::B, 1)));
    assert_eq!(
        Request::parse("A", "42", "18446744073709551615"),
        Ok(req(Slot::A, u64::MAX))
    );
    for s in [
        "0",
        "",
        " 5",
        "+5",
        "-1",
        "5\n",
        "01",
        "５",
        "18446744073709551616",
    ] {
        assert_eq!(Request::parse("A", s, "1"), Err(Reject::Arguments));
        assert_eq!(Request::parse("A", "42", s), Err(Reject::Arguments));
    }
    assert_eq!(Request::parse("auto", "42", "1"), Err(Reject::Arguments));
}

#[test]
fn duplicate_ids_and_missing_role_identity_are_refused() {
    let mut image = GOOD.to_vec();
    let guid = image[2 * SECTOR + 16..2 * SECTOR + 32].to_vec();
    for at in [2, BACK] {
        let end = at * SECTOR + 7 * 128 + 16;
        image[end..end + 16].copy_from_slice(&guid);
    }
    assert_eq!(test(&image, &req(Slot::B, 1)), Err(Reject::DuplicateGuid));
    let mut counterfeit_label = GOOD.to_vec();
    for at in [2, BACK] {
        counterfeit_label[at * SECTOR] ^= 1;
    }
    assert_eq!(
        test(&counterfeit_label, &req(Slot::B, 1)),
        Err(Reject::Roles)
    );
}
