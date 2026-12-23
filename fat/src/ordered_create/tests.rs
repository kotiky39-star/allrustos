//! Real FAT parser/writer plus a whole-sector volatile controller model.
use super::*;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const OLD: &str = "/docs/old.txt";
const NEW: &str = "/docs/new.txt";
const OLD_BYTES: &[u8] = b"existing independent file";
type Sectors = BTreeMap<u64, Bytes>;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Mem(Vec<u8>);
fn read_base(base: &[u8], lba: u64, buf: &mut Bytes) -> Result<()> {
    let at = usize::try_from(lba).ok().and_then(|i| i.checked_mul(SECTOR_SIZE)).ok_or(FatError::Io)?;
    let end = at.checked_add(SECTOR_SIZE).ok_or(FatError::Io)?;
    buf.copy_from_slice(base.get(at..end).ok_or(FatError::Io)?);
    Ok(())
}
impl BlockDevice for Mem {
    fn read_sector(&mut self, lba: u64, buf: &mut Bytes) -> Result<()> {
        read_base(&self.0, lba, buf)
    }
    fn write_sector(&mut self, lba: u64, buf: &Bytes) -> Result<()> {
        let at = usize::try_from(lba).ok().and_then(|i| i.checked_mul(SECTOR_SIZE)).ok_or(FatError::Io)?;
        let end = at.checked_add(SECTOR_SIZE).ok_or(FatError::Io)?;
        self.0.get_mut(at..end).ok_or(FatError::Io)?.copy_from_slice(buf);
        Ok(())
    }
}

fn base_image(bits: u8, tag: &str, dirty: bool) -> Mem {
    let path = std::env::temp_dir().join(std::format!("qah-fat-publish-{}-{bits}-{tag}.img", std::process::id()));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => panic!("stale fixture: {e}"),
    }
    let file = Fixture(path);
    let status = Command::new("mkfs.fat")
        .args(["-F", if bits == 32 { "32" } else { "16" }, "-n", "QAHORDERED", "-C"])
        .arg(&file.0)
        .arg(if bits == 32 { "65536" } else { "16384" })
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let mut fs = FatFs::mount(Mem(std::fs::read(&file.0).unwrap())).unwrap();
    fs.mkdir_p("/docs").unwrap();
    fs.write_all(OLD, OLD_BYTES).unwrap();
    fs.set_clean(!dirty).unwrap();
    fs.sync().unwrap();
    Mem(core::mem::take(&mut fs.device().0))
}

fn payload() -> Vec<u8> {
    (0..1199u32).map(|i| i.wrapping_mul(47).wrapping_add(i / 17) as u8).collect()
}

#[derive(Clone, Debug)]
enum Event {
    Write(u64),
    Flush,
}

struct Model<'a> {
    base: &'a [u8],
    stable: Sectors,
    queued: Sectors,
    trace: Vec<Event>,
    after: Vec<Option<Bytes>>,
    // Before versus after acceptance of a request; failures can report
    // uncertainty even when the device has performed the operation.
    fail: Option<(usize, bool)>,
    attempts: usize,
}

impl<'a> Model<'a> {
    fn new(base: &'a [u8]) -> Self {
        Self {
            base, stable: Sectors::new(), queued: Sectors::new(),
            trace: Vec::new(), after: Vec::new(), fail: None, attempts: 0,
        }
    }

    fn fire(&mut self, event: Event, bytes: Option<Bytes>) -> Result<()> {
        let at = self.attempts;
        self.attempts += 1;
        if self.fail == Some((at, false)) {
            return Err(FatError::Io);
        }
        match event {
            Event::Write(lba) => {
                self.queued.insert(lba, bytes.expect("sector supplied"));
            }
            Event::Flush => self.stable.append(&mut self.queued),
        }
        self.trace.push(event);
        self.after.push(bytes);
        if self.fail == Some((at, true)) { Err(FatError::Io) } else { Ok(()) }
    }
}

impl BlockDevice for Model<'_> {
    fn read_sector(&mut self, lba: u64, out: &mut Bytes) -> Result<()> {
        if let Some(s) = self.queued.get(&lba).or_else(|| self.stable.get(&lba)) {
            *out = *s;
            Ok(())
        } else {
            read_base(self.base, lba, out)
        }
    }
    fn write_sector(&mut self, lba: u64, data: &Bytes) -> Result<()> {
        self.fire(Event::Write(lba), Some(*data))
    }
}
impl DurableBlockDevice for Model<'_> {
    fn flush_persistent(&mut self) -> Result<()> {
        self.fire(Event::Flush, None)
    }
}

struct Cold<'a> { base: &'a [u8], persisted: &'a Sectors }
impl BlockDevice for Cold<'_> {
    fn read_sector(&mut self, lba: u64, out: &mut Bytes) -> Result<()> {
        if let Some(s) = self.persisted.get(&lba) {
            *out = *s;
            Ok(())
        } else {
            read_base(self.base, lba, out)
        }
    }
    fn write_sector(&mut self, _: u64, _: &Bytes) -> Result<()> {
        panic!("cold inspection must not repair or modify the snapshot")
    }
}

// Read actual FAT structures from a new mount each time. The old file must
// never change; the new file is either absent or complete and byte-identical.
fn cold_present(base: &[u8], persisted: &Sectors, expect: &[u8]) -> bool {
    let mut cold = FatFs::mount(Cold { base, persisted }).unwrap();
    assert!(cold.is_dirty().unwrap());
    let old = cold.lookup(OLD).unwrap();
    assert_eq!(cold.read_all(&old).unwrap(), OLD_BYTES);
    match cold.lookup(NEW) {
        Err(FatError::NotFound) => false,
        Err(e) => panic!("invalid new directory entry: {e:?}"),
        Ok(entry) => {
            assert_eq!(cold.read_all(&entry).unwrap(), expect);
            true
        }
    }
}

fn examine_all_cuts(model: &Model<'_>, out: &[u8], publication: u64) -> usize {
    let mut stable = Sectors::new();
    let mut pending = Sectors::new();
    let mut cases = 0;
    for cut in 0..=model.trace.len() {
        let volatile: Vec<_> = pending.iter().collect();
        assert!(volatile.len() <= 14, "fixture should remain exhaustive");
        for choice in 0..(1usize << volatile.len()) {
            let mut persisted = stable.clone();
            for (index, &(&lba, &bytes)) in volatile.iter().enumerate() {
                if choice & (1 << index) != 0 {
                    persisted.insert(lba, bytes);
                }
            }
            assert_eq!(cold_present(model.base, &persisted, out), persisted.contains_key(&publication),
                       "cut {cut}, pending mask {choice:#x}");
            cases += 1;
        }
        if let Some(event) = model.trace.get(cut) {
            match event {
                Event::Write(lba) => {
                    pending.insert(*lba, model.after[cut].unwrap());
                }
                Event::Flush => stable.append(&mut pending),
            }
        }
    }
    cases
}

#[test]
fn actual_fat16_and_fat32_keep_namespace_order_for_every_cut_and_reorder() {
    for bits in [16, 32] {
        let base = base_image(bits, "all-cuts", true);
        let data = payload();
        let mut disk = Model::new(&base.0);
        let entry = create_ordered(&mut disk, NEW, &data).unwrap();
        let pub_lba = entry.pos.unwrap().lba;
        let flushes: Vec<_> = disk.trace.iter().enumerate().filter_map(|(i, event)|
            matches!(event, Event::Flush).then_some(i)).collect();
        assert_eq!(flushes, [0, disk.trace.len() - 3, disk.trace.len() - 1]);
        assert!(matches!(disk.trace[disk.trace.len() - 2], Event::Write(lba) if lba == pub_lba));
        assert!(cold_present(&base.0, &disk.stable, &data));
        let cases = examine_all_cuts(&disk, &data, pub_lba);
        assert!(cases > 20);
        std::println!("FAT{bits}: {cases} independent cold-mount power-cut/reorder cases");
    }
}

#[test]
fn before_and_after_effect_failures_preserve_error_boundary() {
    let base = base_image(32, "failures", true);
    let output = payload();
    let mut reference = Model::new(&base.0);
    let entry = create_ordered(&mut reference, NEW, &output).unwrap();
    let pub_lba = entry.pos.unwrap().lba;
    let publication_index = reference.trace.len() - 2;
    for at in 0..reference.trace.len() {
        for after in [false, true] {
            let mut failed = Model::new(&base.0);
            failed.fail = Some((at, after));
            let got = create_ordered(&mut failed, NEW, &output).unwrap_err();
            let expected = if at == 0 {
                OrderedCreateError::Preflight(FatError::Io)
            } else if at < publication_index {
                OrderedCreateError::Unpublished(FatError::Io)
            } else {
                OrderedCreateError::PublicationUncertain(FatError::Io)
            };
            assert_eq!(got, expected, "event {at}, after={after}");
            assert_eq!(failed.attempts, at + 1, "failed operation must not attempt rollback or retry");
            assert!(examine_all_cuts(&failed, &output, pub_lba) > 0);
        }
    }
    std::println!("FAT32: {} injected schedule/error points", 2 * reference.trace.len());
}

#[test]
fn preflight_refuses_nonexclusive_contract_shapes_without_device_writes() {
    let valid = base_image(16, "preflight-dirty", true);
    let mut disk = Model::new(&valid.0);
    assert_eq!(create_ordered(&mut disk, OLD, b"overwrite").unwrap_err(),
               OrderedCreateError::Preflight(FatError::AlreadyExists));
    assert_eq!(create_ordered(&mut disk, "/docs/complex mixed case.txt", b"no").unwrap_err(),
               OrderedCreateError::Preflight(FatError::Unsupported));
    assert_eq!(create_ordered(&mut disk, "/docs/../new.txt", b"no").unwrap_err(),
               OrderedCreateError::Preflight(FatError::InvalidPath));
    assert_eq!(create_ordered(&mut disk, NEW, &std::vec![0; MAX_ORDERED_BYTES + 1]).unwrap_err(),
               OrderedCreateError::Preflight(FatError::Unsupported));
    assert_eq!(disk.attempts, 0);
    let clean = base_image(16, "preflight-clean", false);
    let mut disk = Model::new(&clean.0);
    assert_eq!(create_ordered(&mut disk, NEW, b"data").unwrap_err(),
               OrderedCreateError::Preflight(FatError::Unsupported));
    assert_eq!(disk.attempts, 0);
}

#[test]
fn mirror_disagreement_and_stale_directory_tail_fail_closed() {
    let clean = base_image(32, "unrelated-writes", true);
    let mut fixture = Model::new(&clean.0);
    let candidate = plan(&mut fixture, NEW, b"xyz").unwrap();
    let pos = candidate.entry.pos.unwrap();
    let cluster = candidate.entry.first_cluster;
    drop(fixture);
    let mut fs = FatFs::mount(clean).unwrap();
    assert_eq!(fs.num_fats, 2);
    let (sector, off) = fs.fat_location(cluster);
    let second = fs.part_start + u64::from(fs.reserved_sectors) + u64::from(fs.fat_size) + sector;
    let mut raw = [0; SECTOR_SIZE];
    fs.device().read_sector(second, &mut raw).unwrap();
    raw[off] = 0xff;
    fs.device().write_sector(second, &raw).unwrap();
    let mut raw = [0; SECTOR_SIZE];
    fs.device().read_sector(pos.lba, &mut raw).unwrap();
    let bytes = core::mem::take(&mut fs.device().0);
    let mut model = Model::new(&bytes);
    assert_eq!(create_ordered(&mut model, NEW, b"xyz").unwrap_err(),
               OrderedCreateError::Preflight(FatError::Corrupted));
    assert_eq!(model.attempts, 0);

    let mut valid = base_image(32, "stale-directory", true);
    let off = usize::from(pos.offset);
    assert_eq!(raw[off], 0);
    assert_eq!(raw[off + DIR_ENTRY_SIZE], 0);
    raw[off + DIR_ENTRY_SIZE] = b'Z';
    valid.write_sector(pos.lba, &raw).unwrap();
    let mut stale = Model::new(&valid.0);
    assert_eq!(create_ordered(&mut stale, NEW, b"xyz").unwrap_err(),
               OrderedCreateError::Preflight(FatError::Corrupted));
    assert_eq!(stale.attempts, 0);
}

#[test]
fn torn_sector_is_a_documented_counterexample_not_an_atomicity_claim() {
    let pristine = base_image(32, "torn-sector", true);
    let data = payload();
    let mut model = Model::new(&pristine.0);
    let plan = plan(&mut model, NEW, &data).unwrap();
    let pos = plan.entry.pos.unwrap();
    let mut committed: Sectors = plan.data.into_iter().chain(plan.metadata).collect();
    let mut torn = [0; SECTOR_SIZE];
    read_base(&pristine.0, pos.lba, &mut torn).unwrap();
    let off = usize::from(pos.offset);
    torn[off..off+13].copy_from_slice(&plan.publish.1[off..off+13]);
    committed.insert(pos.lba, torn);
    let mut cold = FatFs::mount(Cold { base: &pristine.0, persisted: &committed }).unwrap();
    let found = cold.lookup(NEW).unwrap();
    assert_ne!(cold.read_all(&found).unwrap(), data);
}

#[test]
fn existing_directory_is_never_extended_during_publication() {
    let baseline = base_image(32, "full-directory", true);
    let mut fs = FatFs::mount(baseline).unwrap();
    let dir = fs.lookup("/docs").unwrap();
    let loc = fs.dir_loc_of_cluster(dir.first_cluster);
    let slots = fs.dir_sectors(loc).unwrap().len() * crate::ENTRIES_PER_SECTOR;
    assert!(slots >= 4);
    // '.' + '..' + OLD already occupy exactly three slots in this fixture.
    for i in 0..(slots - 3) {
        fs.write_all(&std::format!("/docs/x{i:04}.txt"), b"").unwrap();
    }
    fs.sync().unwrap();
    assert_eq!(fs.dir_sectors(loc).unwrap().len() * crate::ENTRIES_PER_SECTOR, slots);
    let base = core::mem::take(&mut fs.device().0);
    let mut model = Model::new(&base);
    assert_eq!(create_ordered(&mut model, NEW, b"data").unwrap_err(),
               OrderedCreateError::Preflight(FatError::DirectoryFull));
    assert_eq!(model.attempts, 0);
}

#[test]
fn live_view_handoff_refuses_pending_fsinfo_instead_of_discarding_it() {
    let base = base_image(32, "dirty-fsinfo-handoff", true);
    let device = Model::new(&base.0);
    let mut fs = FatFs::mount(device).unwrap();
    fs.fsinfo_dirty = true;
    assert_eq!(fs.quiesce_for_ordered_handoff(), Err(FatError::Io));
    assert_eq!(fs.device().attempts, 0);
    assert!(fs.fsinfo_dirty);
}
