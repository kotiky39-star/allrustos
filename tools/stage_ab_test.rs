//! WP16.3 host interruption matrix for the stage-ab writer.
//!
//! A fault-injecting sector device models power loss at every write
//! boundary: the crashing write is not applied, half applied, or fully
//! applied before the error, and every later operation fails. After each
//! simulated crash the persisted image must still select the confirmed
//! slot A — or, only if the commit sector landed whole, the complete
//! trial B whose bytes hash to the record's component digests. The active
//! slot, DATA and GPT metadata must be byte-identical in every case.
//! Guest-side interruption of a real disk write is not reachable in TCG
//! (no GPT root mount yet), so this simulation is the honest substitute;
//! the guest smoke covers the same state machine end to end on a file.
#![deny(warnings)]

#[path = "../userland/src/stage_ab.rs"]
mod stage;
use abi::release::sha256 as sha;

use abi::stage_control::{Copies, Record, SlotId};
use stage::layout::Slot;
use stage::{Component, DevError, Device, Source, StageError};

const DISK: &[u8] = include_bytes!("fixtures/stageimg/disk.img");
const PAYLOAD: &[u8] = include_bytes!("fixtures/stageimg/payload.bin");
const BIG: &[u8] = include_bytes!("fixtures/stageimg/big.bin");
const LAYOUT_ONLY: &[u8] = include_bytes!("fixtures/slotimg/layout.img");
const OVERLAP: &[u8] = include_bytes!("fixtures/slotimg/overlap.img");
const SECTOR: usize = 512;
// Fixture region map (tools/stage_ab_fixtures.py).
const A: (usize, usize) = (40, 95);
const B: (usize, usize) = (96, 155);
const DATA: (usize, usize) = (156, 220);
const BOOTCTRL: (usize, usize) = (221, 222);

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut state = sha::Sha256::new();
    state.update(bytes).unwrap();
    state.finish()
}

#[derive(Clone, Copy, PartialEq)]
enum Torn {
    NotApplied,
    /// Only the first N bytes of the sector landed. The boot-control
    /// record is 256 bytes with its CRC last, so any prefix below 256
    /// leaves a CRC mismatch; 256 is already the complete record.
    Prefix(usize),
    Applied,
}

struct Mem {
    bytes: Vec<u8>,
    writes: Vec<u64>,
    crash_at_write: Option<usize>,
    torn: Torn,
    crashed: bool,
    read_only: bool,
    corrupt_read_lba: Option<u64>,
    fail_flush_at: Option<usize>,
    flushes: usize,
}
impl Mem {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            writes: Vec::new(),
            crash_at_write: None,
            torn: Torn::NotApplied,
            crashed: false,
            read_only: false,
            corrupt_read_lba: None,
            fail_flush_at: None,
            flushes: 0,
        }
    }
    fn sector(&self, lba: u64) -> &[u8] {
        &self.bytes[lba as usize * SECTOR..(lba as usize + 1) * SECTOR]
    }
}
impl Device for Mem {
    fn len(&mut self) -> Result<u64, DevError> {
        if self.crashed { Err(DevError::Io) } else { Ok(self.bytes.len() as u64) }
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR]) -> Result<(), DevError> {
        if self.crashed {
            return Err(DevError::Io);
        }
        buf.copy_from_slice(self.sector(lba));
        if self.corrupt_read_lba == Some(lba) {
            buf[0] ^= 1;
        }
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR]) -> Result<(), DevError> {
        if self.crashed {
            return Err(DevError::Io);
        }
        if self.read_only {
            return Err(DevError::ReadOnly);
        }
        let index = self.writes.len();
        self.writes.push(lba);
        if self.crash_at_write == Some(index) {
            self.crashed = true;
            match self.torn {
                Torn::NotApplied => {}
                Torn::Prefix(n) => {
                    let at = lba as usize * SECTOR;
                    self.bytes[at..at + n].copy_from_slice(&buf[..n]);
                }
                Torn::Applied => {
                    let at = lba as usize * SECTOR;
                    self.bytes[at..at + SECTOR].copy_from_slice(buf);
                }
            }
            return Err(DevError::Io);
        }
        let at = lba as usize * SECTOR;
        self.bytes[at..at + SECTOR].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DevError> {
        if self.crashed {
            return Err(DevError::Io);
        }
        let index = self.flushes;
        self.flushes += 1;
        if self.fail_flush_at == Some(index) {
            return Err(DevError::Io);
        }
        Ok(())
    }
}

struct Bytes<'a> {
    data: &'a [u8],
    pos: usize,
    chunk: usize,
}
impl<'a> Bytes<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, chunk: usize::MAX }
    }
}
impl Source for Bytes<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, DevError> {
        let n = buf.len().min(self.chunk).min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Stage one payload component with its true digest.
fn stage_one(
    mem: &mut Mem,
    active: Slot,
    sequence: u64,
    payload: &[u8],
) -> Result<stage::Staged, StageError> {
    let mut source = Bytes::new(payload);
    let mut components = [Component {
        size: payload.len() as u64,
        sha256: digest(payload),
        source: &mut source,
    }];
    stage::stage(mem, active, sequence, &mut components)
}

fn region(bytes: &[u8], (first, last): (usize, usize)) -> &[u8] {
    &bytes[first * SECTOR..(last + 1) * SECTOR]
}

/// Active slot, DATA and both GPT metadata copies never change.
fn assert_untouched(before: &[u8], after: &[u8]) {
    assert_eq!(region(before, A), region(after, A), "active slot A changed");
    assert_eq!(region(before, DATA), region(after, DATA), "DATA changed");
    assert_eq!(&before[..34 * SECTOR], &after[..34 * SECTOR], "GPT head changed");
    let backup = before.len() - 33 * SECTOR;
    assert_eq!(&before[backup..], &after[backup..], "GPT backup changed");
}

/// The selection a boot would make from the persisted bytes, asserting
/// that a selected trial slot is complete: every component in the record
/// hashes to the bytes actually in the slot.
fn assert_selection_consistent(bytes: &[u8]) -> Option<Slot> {
    let mut mem = Mem::new(bytes);
    let (_, copies) = stage::inspect_boot_control(&mut mem).unwrap();
    if let Copies::Current { record, .. } = copies {
        if let Some(trial) = record.trial {
            let base = match trial {
                SlotId::A => A.0,
                SlotId::B => B.0,
            };
            let mut offset = 0usize;
            for info in &record.components[..record.component_count as usize] {
                let start = base * SECTOR + offset;
                let slice = &bytes[start..start + info.size as usize];
                assert_eq!(digest(slice), info.sha256, "selected trial is incomplete");
                offset += (info.size as usize).div_ceil(SECTOR) * SECTOR;
            }
        }
    }
    stage::selected_slot(&copies)
}

#[test]
fn fixture_payload_digest_matches_the_smoke_expectation() {
    let hex: String = digest(PAYLOAD).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "1c64f512d33dc329d5630f2166ea02cec7f25db05837b87f662a31be13aa99a5");
    assert_eq!(PAYLOAD.len(), 20_000);
    let hex: String = digest(BIG).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "ab7d1eb85e7bff477d9f4230ea692d4f14d680eedf01ccbd547e8199c1e4108a");
    assert_eq!(BIG.len(), 40_000);
}

#[test]
fn happy_path_stages_trial_and_writes_only_b_and_bootctrl_copy1() {
    let mut mem = Mem::new(DISK);
    let staged = stage_one(&mut mem, Slot::A, 42, PAYLOAD).unwrap();
    assert_eq!(staged.target, Slot::B);
    assert_eq!(staged.generation, 2);
    assert!(!staged.disarmed_first);
    assert_eq!(staged.bytes, 20_000);
    // 40 payload sectors + 1 commit sector, all inside B or bootctrl copy 1.
    assert_eq!(mem.writes.len(), 41);
    assert!(mem.writes[..40].iter().all(|&lba| (96..=155).contains(&lba)));
    assert_eq!(mem.writes[40], BOOTCTRL.1 as u64);
    assert_eq!(&region(&mem.bytes, B)[..PAYLOAD.len()], PAYLOAD);
    assert_untouched(DISK, &mem.bytes);
    assert_eq!(region(DISK, BOOTCTRL).len(), 2 * SECTOR);
    assert_eq!(
        &mem.bytes[BOOTCTRL.0 * SECTOR..(BOOTCTRL.0 + 1) * SECTOR],
        &DISK[BOOTCTRL.0 * SECTOR..(BOOTCTRL.0 + 1) * SECTOR],
        "authoritative copy 0 must not be overwritten"
    );
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));
}

#[test]
fn crash_at_every_write_boundary_of_first_stage_keeps_a_selected() {
    let mut clean = Mem::new(DISK);
    stage_one(&mut clean, Slot::A, 42, PAYLOAD).unwrap();
    let total_writes = clean.writes.len();
    for crash_at in 0..total_writes {
        for torn in [Torn::NotApplied, Torn::Prefix(1), Torn::Prefix(128), Torn::Prefix(255), Torn::Applied] {
            let mut mem = Mem::new(DISK);
            mem.crash_at_write = Some(crash_at);
            mem.torn = torn;
            let result = stage_one(&mut mem, Slot::A, 42, PAYLOAD);
            assert!(result.is_err(), "crash at write {crash_at} reported success");
            assert_untouched(DISK, &mem.bytes);
            let selected = assert_selection_consistent(&mem.bytes);
            let commit_landed = crash_at == total_writes - 1 && torn == Torn::Applied;
            if commit_landed {
                // The commit sector landed whole before power loss: the
                // complete trial B is legitimately selected.
                assert_eq!(selected, Some(Slot::B), "crash {crash_at} torn applied");
            } else {
                assert_eq!(selected, Some(Slot::A), "crash {crash_at}");
            }
        }
    }
}

#[test]
fn crash_at_every_write_boundary_of_restage_never_selects_partial_b() {
    // Start from an armed trial B (sequence 42), then restage sequence 43
    // with different bytes: disarm, payload, commit = 42 writes.
    let mut staged = Mem::new(DISK);
    stage_one(&mut staged, Slot::A, 42, PAYLOAD).unwrap();
    let before = staged.bytes.clone();
    let payload2: Vec<u8> = PAYLOAD.iter().map(|b| b ^ 0x5a).collect();
    let mut clean = Mem::new(&before);
    let outcome = stage_one(&mut clean, Slot::A, 43, &payload2).unwrap();
    assert!(outcome.disarmed_first);
    assert_eq!(outcome.generation, 4);
    let total_writes = clean.writes.len();
    assert_eq!(total_writes, 42);
    for crash_at in 0..total_writes {
        for torn in [Torn::NotApplied, Torn::Prefix(1), Torn::Prefix(128), Torn::Prefix(255), Torn::Applied] {
            let mut mem = Mem::new(&before);
            mem.crash_at_write = Some(crash_at);
            mem.torn = torn;
            assert!(stage_one(&mut mem, Slot::A, 43, &payload2).is_err());
            assert_untouched(&before, &mem.bytes);
            // Either A, the complete old trial, or the complete new trial;
            // assert_selection_consistent hashes whichever B is selected.
            let selected = assert_selection_consistent(&mem.bytes);
            assert!(matches!(selected, Some(Slot::A) | Some(Slot::B)));
            if crash_at > 0 {
                // Past the disarm write, the old trial can no longer be
                // selected over a partially overwritten B: B may only be
                // selected once the new commit has landed whole.
                let commit_landed = crash_at == total_writes - 1 && torn == Torn::Applied;
                if !commit_landed {
                    assert_eq!(selected, Some(Slot::A), "crash {crash_at}");
                }
            }
        }
    }
}

#[test]
fn torn_commit_prefix_boundary_is_the_record_crc() {
    // Commit is write 40. A 255-byte prefix leaves the old (zero) CRC byte
    // and the copy is invalid; a 256-byte prefix is the whole record.
    for (prefix, want) in [(255, Slot::A), (256, Slot::B)] {
        let mut mem = Mem::new(DISK);
        mem.crash_at_write = Some(40);
        mem.torn = Torn::Prefix(prefix);
        assert!(stage_one(&mut mem, Slot::A, 42, PAYLOAD).is_err());
        assert_eq!(assert_selection_consistent(&mem.bytes), Some(want), "prefix {prefix}");
        assert_untouched(DISK, &mem.bytes);
    }
}

#[test]
fn insufficient_space_refuses_before_any_write_and_exact_fit_stages() {
    let mut mem = Mem::new(DISK);
    let (mut s1, mut s2) = (Bytes::new(PAYLOAD), Bytes::new(PAYLOAD));
    let mut components = [
        Component { size: 20_000, sha256: digest(PAYLOAD), source: &mut s1 },
        Component { size: 20_000, sha256: digest(PAYLOAD), source: &mut s2 },
    ];
    // Aligned total 40960 > B capacity 30720.
    assert_eq!(
        stage::stage(&mut mem, Slot::A, 42, &mut components),
        Err(StageError::InsufficientSpace)
    );
    assert!(mem.writes.is_empty());
    assert_eq!(mem.bytes, DISK);

    let exact = vec![0xa5u8; 30_720];
    let mut mem = Mem::new(DISK);
    assert!(stage_one(&mut mem, Slot::A, 42, &exact).is_ok());
    let over = vec![0xa5u8; 30_721];
    let mut mem = Mem::new(DISK);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, &over),
        Err(StageError::InsufficientSpace)
    );
    // The guest shortage fixture refuses the same way.
    let mut mem = Mem::new(DISK);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, BIG),
        Err(StageError::InsufficientSpace)
    );
    assert!(mem.writes.is_empty() && mem.bytes == DISK);
    assert_eq!(mem.bytes, DISK);
}

#[test]
fn source_digest_and_size_mismatches_never_commit() {
    // Wrong expected digest.
    let mut mem = Mem::new(DISK);
    let mut source = Bytes::new(PAYLOAD);
    let mut components = [Component {
        size: PAYLOAD.len() as u64,
        sha256: digest(b"not the payload"),
        source: &mut source,
    }];
    assert_eq!(
        stage::stage(&mut mem, Slot::A, 42, &mut components),
        Err(StageError::SourceDigest(0))
    );
    assert_untouched(DISK, &mem.bytes);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));

    // Source shorter than declared.
    let mut mem = Mem::new(DISK);
    let mut source = Bytes::new(&PAYLOAD[..100]);
    let mut components = [Component {
        size: PAYLOAD.len() as u64,
        sha256: digest(PAYLOAD),
        source: &mut source,
    }];
    assert_eq!(
        stage::stage(&mut mem, Slot::A, 42, &mut components),
        Err(StageError::SourceSize(0))
    );
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));

    // Source longer than declared.
    let mut mem = Mem::new(DISK);
    let mut source = Bytes::new(PAYLOAD);
    let mut components = [Component {
        size: 100,
        sha256: digest(&PAYLOAD[..100]),
        source: &mut source,
    }];
    assert_eq!(
        stage::stage(&mut mem, Slot::A, 42, &mut components),
        Err(StageError::SourceSize(0))
    );
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));
    assert_untouched(DISK, &mem.bytes);
}

#[test]
fn corruption_on_reread_aborts_before_commit() {
    let mut mem = Mem::new(DISK);
    mem.corrupt_read_lba = Some(100); // inside B; only the verify pass reads it
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::VerifyDigest(0))
    );
    assert_untouched(DISK, &mem.bytes);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));

    // Corruption while confirming the commit is reported as uncertain,
    // never as success; the persisted record in fact armed the trial.
    let mut mem = Mem::new(DISK);
    mem.corrupt_read_lba = Some(BOOTCTRL.1 as u64);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::CommitUncertain)
    );
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));
}

#[test]
fn active_mismatch_and_rollback_refuse_without_writes() {
    let mut mem = Mem::new(DISK);
    assert_eq!(
        stage_one(&mut mem, Slot::B, 42, PAYLOAD),
        Err(StageError::ActiveMismatch)
    );
    assert!(mem.writes.is_empty() && mem.bytes == DISK);

    let mut mem = Mem::new(DISK);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 41, PAYLOAD),
        Err(StageError::SequenceRollback)
    );
    assert!(mem.writes.is_empty() && mem.bytes == DISK);

    // Trial sequence 50 armed; 49 is newer than active but older than the
    // armed trial and must refuse without disarming it.
    let mut mem = Mem::new(DISK);
    stage_one(&mut mem, Slot::A, 50, PAYLOAD).unwrap();
    let before = mem.bytes.clone();
    mem.writes.clear();
    assert_eq!(
        stage_one(&mut mem, Slot::A, 49, PAYLOAD),
        Err(StageError::SequenceRollback)
    );
    assert!(mem.writes.is_empty() && mem.bytes == before);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));
}

#[test]
fn missing_bootctrl_and_bad_layout_refuse_unchanged() {
    let mut mem = Mem::new(LAYOUT_ONLY);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::NoBootControl)
    );
    assert!(mem.writes.is_empty() && mem.bytes == LAYOUT_ONLY);

    let mut mem = Mem::new(OVERLAP);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::Layout(stage::layout::Reject::Overlap))
    );
    assert!(mem.writes.is_empty() && mem.bytes == OVERLAP);
}

#[test]
fn fresh_torn_and_ambiguous_boot_control() {
    // Fresh: both copies zero -> generation 1 lands in copy 0.
    let mut image = DISK.to_vec();
    image[BOOTCTRL.0 * SECTOR..(BOOTCTRL.1 + 1) * SECTOR].fill(0);
    let mut mem = Mem::new(&image);
    let staged = stage_one(&mut mem, Slot::A, 42, PAYLOAD).unwrap();
    assert_eq!(staged.generation, 1);
    assert_eq!(*mem.writes.last().unwrap(), BOOTCTRL.0 as u64);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));

    // Torn first commit: garbage in copy 0, zero copy 1 -> retry overwrites
    // the torn copy and still selects nothing until the commit lands.
    let mut image = DISK.to_vec();
    image[BOOTCTRL.0 * SECTOR] ^= 1;
    let mut mem = Mem::new(&image);
    assert_eq!(assert_selection_consistent(&mem.bytes), None);
    let staged = stage_one(&mut mem, Slot::A, 42, PAYLOAD).unwrap();
    assert_eq!(staged.generation, 1);
    assert_eq!(*mem.writes.last().unwrap(), BOOTCTRL.0 as u64);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));

    // Both copies garbage: refuse, change nothing.
    let mut image = DISK.to_vec();
    image[BOOTCTRL.0 * SECTOR] ^= 1;
    image[BOOTCTRL.1 * SECTOR] = 0x77;
    let mut mem = Mem::new(&image);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::BootControlAmbiguous)
    );
    assert!(mem.writes.is_empty() && mem.bytes == image);

    // Same generation, different contents: refuse to guess.
    let mut image = DISK.to_vec();
    let other = Record {
        generation: 1,
        active: SlotId::A,
        active_sequence: 40,
        trial: None,
        trial_sequence: 0,
        components: Default::default(),
        component_count: 0,
    };
    image[BOOTCTRL.1 * SECTOR..(BOOTCTRL.1 + 1) * SECTOR]
        .copy_from_slice(&other.encode().unwrap());
    let mut mem = Mem::new(&image);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::BootControlAmbiguous)
    );
    assert!(mem.writes.is_empty() && mem.bytes == image);
}

#[test]
fn read_only_device_refuses_and_changes_nothing() {
    // The Live/RAM barrier at the device boundary: every write is EROFS.
    let mut mem = Mem::new(DISK);
    mem.read_only = true;
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::ReadOnly)
    );
    assert_eq!(mem.bytes, DISK);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));
}

#[test]
fn three_components_land_at_aligned_offsets() {
    let parts: [Vec<u8>; 3] = [vec![1u8; 1000], vec![2u8; 512], vec![3u8; 2000]];
    let mut mem = Mem::new(DISK);
    let mut sources: Vec<Bytes<'_>> = parts.iter().map(|p| Bytes::new(p)).collect();
    let mut components: Vec<Component<'_>> = sources
        .iter_mut()
        .zip(parts.iter())
        .map(|(source, part)| Component {
            size: part.len() as u64,
            sha256: digest(part),
            source,
        })
        .collect();
    let staged = stage::stage(&mut mem, Slot::A, 42, &mut components).unwrap();
    assert_eq!(staged.bytes, 3512);
    let b = region(&mem.bytes, B);
    assert_eq!(&b[..1000], &parts[0][..]);
    assert_eq!(&b[1024..1536], &parts[1][..]);
    assert_eq!(&b[1536..3536], &parts[2][..]);
    assert_untouched(DISK, &mem.bytes);
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::B));

    // Four components, a zero size and a zero digest are argument errors
    // before any write.
    let mut mem = Mem::new(DISK);
    let mut sources: Vec<Bytes<'_>> = (0..4).map(|_| Bytes::new(PAYLOAD)).collect();
    let mut components: Vec<Component<'_>> = sources
        .iter_mut()
        .map(|source| Component { size: 10, sha256: digest(&PAYLOAD[..10]), source })
        .collect();
    assert_eq!(
        stage::stage(&mut mem, Slot::A, 42, &mut components),
        Err(StageError::Arguments)
    );
    assert!(mem.writes.is_empty() && mem.bytes == DISK);
}

#[test]
fn flush_failures_stop_at_their_boundary() {
    // Flush after payload (flush 0) fails: no commit is attempted.
    let mut mem = Mem::new(DISK);
    mem.fail_flush_at = Some(0);
    assert_eq!(stage_one(&mut mem, Slot::A, 42, PAYLOAD), Err(StageError::Io));
    assert_eq!(assert_selection_consistent(&mem.bytes), Some(Slot::A));
    assert_untouched(DISK, &mem.bytes);

    // Flush after the commit write fails: uncertain, not success.
    let mut mem = Mem::new(DISK);
    mem.fail_flush_at = Some(1);
    assert_eq!(
        stage_one(&mut mem, Slot::A, 42, PAYLOAD),
        Err(StageError::CommitUncertain)
    );
    assert_untouched(DISK, &mem.bytes);
}

#[test]
fn generations_ping_pong_between_copies() {
    let mut mem = Mem::new(DISK);
    stage_one(&mut mem, Slot::A, 42, PAYLOAD).unwrap();
    let second = stage_one(&mut mem, Slot::A, 43, PAYLOAD).unwrap();
    assert_eq!(second.generation, 4); // disarm 3 in copy 0, commit 4 in copy 1
    let third = stage_one(&mut mem, Slot::A, 44, PAYLOAD).unwrap();
    assert_eq!(third.generation, 6);
    let (_, copies) = stage::inspect_boot_control(&mut mem).unwrap();
    match copies {
        Copies::Current { record, copy } => {
            assert_eq!(record.generation, 6);
            assert_eq!(record.active, SlotId::A);
            assert_eq!(record.trial, Some(SlotId::B));
            assert_eq!(record.trial_sequence, 44);
            assert_eq!(copy, 1);
        }
        other => panic!("unexpected copies {other:?}"),
    }
    assert_untouched(DISK, &mem.bytes);
}

#[test]
fn chunked_source_reads_stage_the_same_bytes() {
    let mut mem = Mem::new(DISK);
    let mut source = Bytes { data: PAYLOAD, pos: 0, chunk: 7 };
    let mut components = [Component {
        size: PAYLOAD.len() as u64,
        sha256: digest(PAYLOAD),
        source: &mut source,
    }];
    assert!(stage::stage(&mut mem, Slot::A, 42, &mut components).is_ok());
    assert_eq!(&region(&mem.bytes, B)[..PAYLOAD.len()], PAYLOAD);
}
