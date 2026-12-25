use super::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

const GUARD: &str = "/docs/old.txt";
const NOTES: &str = "/docs/cold.txt";
const OLD: &[u8] = b"previous document: keep all bytes\n";

/// Raw BPB-derived positions, independent of FatFs's clean-bit traversal.
#[derive(Clone, Copy)]
struct Heads { first: u64, step: u64, copies: usize, bits: u32 }

impl Heads {
    fn from_bpb(image: &[u8], bits: u32) -> Self {
        let first = u16::from_le_bytes(image[14..16].try_into().unwrap()).into();
        let short = u16::from_le_bytes(image[22..24].try_into().unwrap());
        let step = if bits == 32 {
            assert_eq!(short, 0);
            u32::from_le_bytes(image[36..40].try_into().unwrap()).into()
        } else {
            assert_ne!(short, 0);
            short.into()
        };
        let copies = image[16].into();
        assert_eq!(copies, 2, "fixture explicitly verifies both FAT copies");
        Self { first, step, copies, bits }
    }

    fn lbas(self) -> impl Iterator<Item = u64> {
        (0..self.copies).map(move |copy| self.first + self.step * copy as u64)
    }

    fn clean(self, sector: &[u8]) -> bool {
        if self.bits == 16 {
            u16::from_le_bytes(sector[2..4].try_into().unwrap()) & 0x8000 != 0
        } else {
            u32::from_le_bytes(sector[4..8].try_into().unwrap()) & 0x0800_0000 != 0
        }
    }

    fn cold_bits(self, image: &[u8]) -> Vec<bool> {
        self.lbas().map(|lba| self.clean(&image[lba as usize * SECTOR_SIZE..][..SECTOR_SIZE])).collect()
    }
}

#[derive(Clone, Copy)]
enum Fault {
    Write { lba: u64, persisted: bool },
    Flush { number: usize, persisted: bool, error: FatError },
}

#[derive(Debug, Eq, PartialEq)]
enum Event {
    Write { lba: u64, clean: bool, result: Result<()> },
    Flush { number: usize, cold_markers: Vec<bool>, result: Result<()> },
}

/// Controlled write-back test device. A cold read obtains only media bytes;
/// failures can be injected either before persistence or after it.
struct State {
    media: MemDisk,
    queued: BTreeMap<u64, [u8; SECTOR_SIZE]>,
    heads: Heads,
    log: Vec<Event>,
    fault: Option<Fault>,
    flush_number: usize,
}

impl State {
    fn persist(&mut self) -> Result<()> {
        for (lba, bytes) in core::mem::take(&mut self.queued) {
            self.media.write_sector(lba, &bytes)?;
        }
        Ok(())
    }

    fn markers(&self) -> Vec<bool> { self.heads.cold_bits(&self.media.0) }

    fn cold_file(&self, path: &str) -> Result<Vec<u8>> {
        let mut fresh = FatFs::mount(MemDisk(self.media.0.clone())).unwrap();
        let entry = fresh.lookup(path)?;
        fresh.read_all(&entry)
    }
}

#[derive(Clone)]
struct Device(Rc<RefCell<State>>);

impl BlockDevice for Device {
    fn read_sector(&mut self, lba: u64, data: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        let mut s = self.0.borrow_mut();
        if let Some(queued) = s.queued.get(&lba) {
            *data = *queued;
            Ok(())
        } else {
            s.media.read_sector(lba, data)
        }
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_SIZE]) -> Result<()> {
        let mut s = self.0.borrow_mut();
        let clean = s.heads.lbas().any(|head| head == lba) && s.heads.clean(data);
        let result = if let Some(Fault::Write { lba: target, persisted }) = s.fault
            && lba == target
        {
            s.fault = None;
            if persisted { s.media.write_sector(lba, data)?; }
            Err(FatError::Io)
        } else {
            s.queued.insert(lba, *data);
            Ok(())
        };
        s.log.push(Event::Write { lba, clean, result });
        result
    }
}

impl DurableBlockDevice for Device {
    fn flush_persistent(&mut self) -> Result<()> {
        let mut s = self.0.borrow_mut();
        s.flush_number += 1;
        let number = s.flush_number;
        let result = if let Some(Fault::Flush { number: target, persisted, error }) = s.fault
            && number == target
        {
            s.fault = None;
            if persisted { s.persist()?; }
            Err(error)
        } else {
            s.persist()
        };
        let cold_markers = s.markers();
        s.log.push(Event::Flush { number, cold_markers, result });
        result
    }
}

fn base(bits: u32, tag: &str) -> (FatFs<Device>, Device) {
    let mut formatted = volume(bits, if bits == 32 { 64 } else { 16 }, tag);
    let bytes = core::mem::take(&mut formatted.device().0);
    let heads = Heads::from_bpb(&bytes, bits);
    let dev = Device(Rc::new(RefCell::new(State {
        media: MemDisk(bytes), queued: BTreeMap::new(), heads,
        log: Vec::new(), fault: None, flush_number: 0,
    })));
    let mut fs = FatFs::mount(dev.clone()).unwrap();
    // Model a pre-existing, durably dirty writable session.
    fs.set_clean(false).unwrap();
    fs.mkdir_p("/docs").unwrap();
    fs.write_all(GUARD, OLD).unwrap();
    fs.sync_durable().unwrap();
    {
        let mut s = dev.0.borrow_mut();
        assert_eq!(s.markers(), [false, false]);
        s.log.clear();
        s.flush_number = 0;
    }
    (fs, dev)
}

fn write_new(fs: &mut FatFs<Device>, bytes: &[u8]) -> Vec<u64> {
    let mut entry = fs.create(NOTES, false).unwrap();
    assert_eq!(fs.write_file(&mut entry, 0, bytes).unwrap(), bytes.len());
    fs.file_sectors(&entry).unwrap()
}

fn retry_ok(failure: DurableCloseFailure<Device>) {
    failure.retry().map_err(|other| other.reason()).unwrap();
}

#[test]
fn old_cache_and_clean_marker_write_are_not_a_device_barrier() {
    let (mut fs, dev) = base(16, "close-old");
    let bytes = pattern(1093, 83);
    write_new(&mut fs, &bytes);
    fs.sync().unwrap();
    fs.set_clean(true).unwrap();
    drop(fs);
    let s = dev.0.borrow();
    assert!(s.log.iter().any(|e| matches!(e, Event::Write { clean: true, .. })));
    assert!(!s.log.iter().any(|e| matches!(e, Event::Flush { .. })));
    assert_eq!(s.markers(), [false, false]);
    assert_eq!(s.cold_file(GUARD).unwrap(), OLD);
    assert_eq!(s.cold_file(NOTES), Err(FatError::NotFound));
}

#[test]
fn clean_close_drains_note_before_marker_and_cold_reads_both_fats() {
    for bits in [16, 32] {
        let (mut fs, dev) = base(bits, "close-order");
        let bytes = pattern(2048, bits as u8);
        let data = write_new(&mut fs, &bytes);
        fs.close_durable().map_err(|e| e.reason()).unwrap();

        let s = dev.0.borrow();
        let first = s.log.iter().position(|e| matches!(e, Event::Flush { number: 1, .. })).unwrap();
        assert_eq!(s.log[first], Event::Flush { number: 1, cold_markers: vec![false; 2], result: Ok(()) });
        assert!(data.iter().all(|lba| s.log[..first].contains(&Event::Write { lba: *lba, clean: false, result: Ok(()) })));
        let expected = s.heads.lbas().map(|lba| Event::Write { lba, clean: true, result: Ok(()) })
            .chain(core::iter::once(Event::Flush { number: 2, cold_markers: vec![true; 2], result: Ok(()) }))
            .collect::<Vec<_>>();
        assert_eq!(&s.log[first + 1..], expected.as_slice(), "no extra write after the marker barrier/drop");
        assert!(s.queued.is_empty());
        assert_eq!(s.cold_file(GUARD).unwrap(), OLD);
        assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
    }
}

#[test]
fn failed_drain_neither_flushes_nor_marks_clean_before_explicit_retry() {
    let (mut fs, dev) = base(16, "close-drain");
    // 15.5 row12: целые секторы пишутся напрямую многосекторным запросом,
    // поэтому отказ дренажа инжектится на частичный хвост, который до
    // закрытия остаётся грязным в кэше.
    let bytes = pattern(2000, 41);
    let data = write_new(&mut fs, &bytes);
    dev.0.borrow_mut().fault = Some(Fault::Write { lba: data[3], persisted: false });
    let failure = fs.close_durable().err().unwrap();
    assert_eq!(failure.reason(), DurableCloseError::Drain(FatError::Io));
    {
        let s = dev.0.borrow();
        assert!(!s.log.iter().any(|e| matches!(e, Event::Flush { .. } | Event::Write { clean: true, .. })));
        assert_eq!(s.cold_file(NOTES), Err(FatError::NotFound));
    }
    retry_ok(failure);
    let s = dev.0.borrow();
    assert_eq!(s.flush_number, 2);
    assert_eq!(s.markers(), [true, true]);
    assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
}

#[test]
fn absent_or_ambiguous_initial_barrier_never_sends_markers() {
    for (error, persisted, tag) in [(FatError::Io, true, "close-first-ambiguous"),
                                    (FatError::Unsupported, false, "close-no-barrier")] {
        let (mut fs, dev) = base(32, tag);
        let bytes = pattern(1093, 29);
        write_new(&mut fs, &bytes);
        dev.0.borrow_mut().fault = Some(Fault::Flush { number: 1, persisted, error });
        let failure = fs.close_durable().err().unwrap();
        assert_eq!(failure.reason(), DurableCloseError::BeforeCleanBarrier(error));
        let s = dev.0.borrow();
        assert_eq!(s.flush_number, 1);
        assert_eq!(s.markers(), [false, false]);
        assert!(!s.log.iter().any(|e| matches!(e, Event::Write { clean: true, .. })));
        assert_eq!(s.cold_file(GUARD).unwrap(), OLD);
        if persisted { assert_eq!(s.cold_file(NOTES).unwrap(), bytes); }
        else { assert_eq!(s.cold_file(NOTES), Err(FatError::NotFound)); }
    }
}

#[test]
fn partial_clean_marker_is_uncertain_but_pre_barrier_payload_is_exact() {
    let (mut fs, dev) = base(32, "close-partial-marker");
    let bytes = pattern(2048, 19);
    write_new(&mut fs, &bytes);
    {
        let mut s = dev.0.borrow_mut();
        let lba = s.heads.lbas().last().unwrap();
        s.fault = Some(Fault::Write { lba, persisted: true });
    }
    let failure = fs.close_durable().err().unwrap();
    assert_eq!(failure.reason(), DurableCloseError::CleanMarkerUncertain(FatError::Io));
    {
        let s = dev.0.borrow();
        assert_eq!(s.flush_number, 1);
        assert_eq!(s.markers(), [false, true], "a failed response does not imply untouched media");
        assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
    }
    retry_ok(failure);
    let s = dev.0.borrow();
    assert_eq!(s.flush_number, 3);
    assert_eq!(s.markers(), [true, true]);
    assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
}

#[test]
fn final_barrier_failure_is_not_proof_of_dirty_or_clean_markers() {
    for (persisted, tag) in [(false, "close-second-fail"), (true, "close-second-ambiguous")] {
        let (mut fs, dev) = base(16, tag);
        let bytes = pattern(527, 239);
        write_new(&mut fs, &bytes);
        dev.0.borrow_mut().fault = Some(Fault::Flush { number: 2, persisted, error: FatError::Io });
        let failure = fs.close_durable().err().unwrap();
        assert_eq!(failure.reason(), DurableCloseError::CleanBarrierUncertain(FatError::Io));
        let s = dev.0.borrow();
        assert_eq!(s.flush_number, 2);
        assert_eq!(s.markers(), [persisted; 2]);
        assert_eq!(s.cold_file(GUARD).unwrap(), OLD);
        assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
    }
}

#[test]
fn failed_fsinfo_write_remains_pending_and_prevents_clean_close() {
    let (mut fs, dev) = base(32, "close-fsinfo-retry");
    let info = fs.fsinfo_lba.expect("FAT32 fixture has FSInfo");
    let bytes = pattern(1093, 17);
    let mut entry = fs.create(NOTES, false).unwrap();
    dev.0.borrow_mut().fault = Some(Fault::Write { lba: info, persisted: false });
    assert_eq!(fs.write_file(&mut entry, 0, &bytes), Err(FatError::Io));
    assert!(fs.fsinfo_dirty, "the failed metadata write must not discard the dirty flag");
    dev.0.borrow_mut().fault = Some(Fault::Write { lba: info, persisted: false });
    let failure = fs.close_durable().err().unwrap();
    assert_eq!(failure.reason(), DurableCloseError::Drain(FatError::Io));
    {
        let s = dev.0.borrow();
        assert_eq!(s.flush_number, 0);
        assert_eq!(s.markers(), [false; 2]);
    }
    retry_ok(failure);
    let s = dev.0.borrow();
    assert_eq!(s.flush_number, 2);
    assert_eq!(s.markers(), [true; 2]);
    assert_eq!(s.cold_file(NOTES).unwrap(), bytes);
}
