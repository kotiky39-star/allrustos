//! Exercise the real kernel VFS adapter on actual FAT volumes and a same-device
//! clone. Host tests supply the surrounding lock/mmap condition, not kernel MMIO.
#[path = "../../kernel/src/vfs/ordered_new.rs"]
mod ordered_new;

use fat::{BlockDevice, DurableBlockDevice, FatError, FatFs, Result, SECTOR_SIZE};
use fat::ordered_create::OrderedCreateError;
use ordered_new::{Error, LeaseCounter, Quarantine, create_locked};
use std::cell::RefCell;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;

const FILE: &str = "/docs/new.txt";
const EXISTING: &str = "/docs/base.txt";
const EXISTING_BYTES: &[u8] = b"existing bytes";

#[derive(Clone, Copy, Default)]
enum Fault {
    #[default]
    None,
    FailFlush(usize),
    FailReadsAfterFlush(usize),
    CorruptAtFlush { at: usize, lba: u64 },
}

struct State {
    media: Vec<u8>,
    flushes: usize,
    writes: Vec<u64>,
    fault: Fault,
}

#[derive(Clone)]
struct Device(Rc<RefCell<State>>);
impl Device {
    fn new(media: Vec<u8>) -> Self {
        Self(Rc::new(RefCell::new(State { media, flushes: 0, writes: Vec::new(), fault: Fault::None })))
    }
    fn reset(&self) {
        let mut st = self.0.borrow_mut();
        st.flushes = 0;
        st.writes.clear();
        st.fault = Fault::None;
    }
    fn no_storage_change(&self) -> bool {
        let st = self.0.borrow();
        st.flushes == 0 && st.writes.is_empty()
    }
    fn read_fresh(&self, path: &str) -> Result<Vec<u8>> {
        let mut fs = FatFs::mount(self.clone())?;
        let e = fs.lookup(path)?;
        fs.read_all(&e)
    }
}

fn range(lba: u64) -> Result<core::ops::Range<usize>> {
    let at = usize::try_from(lba).ok().and_then(|i| i.checked_mul(SECTOR_SIZE)).ok_or(FatError::Io)?;
    let end = at.checked_add(SECTOR_SIZE).ok_or(FatError::Io)?;
    Ok(at..end)
}

impl BlockDevice for Device {
    fn read_sector(&mut self, lba: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        let st = self.0.borrow();
        if matches!(st.fault, Fault::FailReadsAfterFlush(at) if st.flushes >= at) {
            return Err(FatError::Io);
        }
        out.copy_from_slice(st.media.get(range(lba)?).ok_or(FatError::Io)?);
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_SIZE]) -> Result<()> {
        let mut st = self.0.borrow_mut();
        st.media.get_mut(range(lba)?).ok_or(FatError::Io)?.copy_from_slice(data);
        st.writes.push(lba);
        Ok(())
    }
}

impl DurableBlockDevice for Device {
    fn flush_persistent(&mut self) -> Result<()> {
        let mut st = self.0.borrow_mut();
        st.flushes += 1;
        match st.fault {
            Fault::FailFlush(at) if at == st.flushes => Err(FatError::Io),
            Fault::CorruptAtFlush { at, lba } if at == st.flushes => {
                let first = range(lba)?.start;
                st.media[first] ^= 0x80;
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn fixture(tag: &str) -> (Device, Option<FatFs<Device>>) {
    let temp = Temp(std::env::temp_dir().join(format!("qah-vfs-ordered-{}-{tag}.img", std::process::id())));
    if let Err(e) = std::fs::remove_file(&temp.0) {
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
    }
    let status = Command::new("mkfs.fat")
        .args(["-F", "16", "-n", "QAHVFS", "-C"])
        .arg(&temp.0).arg("16384").stdout(Stdio::null()).status().unwrap();
    assert!(status.success());
    let disk = Device::new(std::fs::read(&temp.0).unwrap());
    let mut fs = FatFs::mount(disk.clone()).unwrap();
    fs.mkdir_p("/docs").unwrap();
    fs.write_all(EXISTING, EXISTING_BYTES).unwrap();
    fs.set_clean(false).unwrap();
    fs.sync_durable().unwrap();
    disk.reset();
    (disk, Some(fs))
}

#[test]
fn rejects_path_policy_sizes_and_unmounted_before_storage_mutation() {
    let (disk, mut volume) = fixture("policy");
    let leases = LeaseCounter::new();
    for invalid in ["/docs", "/docs/", "/dev/null", "/proc/tasks", "/crash.dmp",
                    "/docs/../other", "/docs//alt", "/docs/./file", "/docs/a/file",
                    "/docs/a file", "/docs/文件.txt", "/DOCS/new.txt", "docs/new.txt", "/docs/a\\b"] {
        assert_eq!(create_locked(&mut volume, &leases, false, invalid, b"x"), Err(Error::OutsideScope), "{invalid}");
    }
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, &[0; 4097]), Err(Error::TooLarge));
    assert_eq!(create_locked(&mut volume, &leases, false, EXISTING, b"overwrite"),
               Err(Error::BeforeWrites(FatError::AlreadyExists)));
    assert!(disk.no_storage_change());
    assert_eq!(create_locked::<Device>(&mut None, &leases, false, FILE, b"x"), Err(Error::NotMounted));
}

#[test]
fn cloned_and_inflight_file_leases_and_live_mappings_fail_before_any_write() {
    let (disk, mut volume) = fixture("leases");
    let leases = LeaseCounter::new();
    let fd = leases.acquire_locked();
    let in_flight = fd.clone();
    drop(fd);
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"z"), Err(Error::Busy));
    assert!(disk.no_storage_change());
    drop(in_flight);
    assert_eq!(create_locked(&mut volume, &leases, true, FILE, b"z"), Err(Error::Busy));
    assert!(disk.no_storage_change());
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"z"), Ok(()));
    assert_eq!(disk.read_fresh(FILE).unwrap(), b"z");
}

#[test]
fn materializes_already_closed_writes_and_replaces_the_mounted_cache_and_free_count() {
    let (disk, mut volume) = fixture("replace-cache");
    let leases = LeaseCounter::new();
    let old_data = b"queued data from an already closed writer";
    let fs = volume.as_mut().unwrap();
    fs.write_all("/docs/queued.txt", old_data).unwrap();
    assert_ne!(disk.read_fresh("/docs/queued.txt").unwrap(), old_data);
    let count_before = fs.free_clusters().unwrap();
    assert!(matches!(fs.lookup(FILE), Err(FatError::NotFound)));
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"published in same disk"), Ok(()));
    let fs = volume.as_mut().unwrap();
    assert!(fs.is_dirty().unwrap());
    assert_eq!(fs.free_clusters().unwrap(), count_before - 1);
    let new = fs.lookup(FILE).unwrap();
    assert_eq!(fs.read_all(&new).unwrap(), b"published in same disk");
    let old = fs.lookup(EXISTING).unwrap();
    assert_eq!(fs.read_all(&old).unwrap(), EXISTING_BYTES);
    assert_eq!(disk.read_fresh("/docs/queued.txt").unwrap(), old_data);
    // Subsequent normal allocation must not choose the just-published chain.
    let other = fs.write_all("/docs/other.txt", b"after remount").unwrap();
    assert_ne!(new.first_cluster, other.first_cluster);
}

#[test]
fn preflight_failure_preserves_the_original_mounted_view() {
    let (disk, mut volume) = fixture("preflight");
    let leases = LeaseCounter::new();
    disk.0.borrow_mut().fault = Fault::FailFlush(1);
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"z"), Err(Error::Prepare(FatError::Io)));
    assert!(volume.is_some());
    assert!(disk.0.borrow().writes.is_empty());
    disk.0.borrow_mut().fault = Fault::FailFlush(3); // increments since failed preparation
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"z"),
               Err(Error::BeforeWrites(FatError::Io)));
    assert!(volume.is_some());
    assert!(disk.0.borrow().writes.is_empty());
    assert_eq!(disk.read_fresh(EXISTING).unwrap(), EXISTING_BYTES);
}

#[test]
fn post_submit_failures_quarantine_and_dont_rollback() {
    let leases = LeaseCounter::new();
    for (tag, flush, expected, exists) in [
        ("unpublished", 3, OrderedCreateError::Unpublished(FatError::Io), false),
        ("uncertain", 4, OrderedCreateError::PublicationUncertain(FatError::Io), true),
    ] {
        let (disk, mut volume) = fixture(tag);
        disk.0.borrow_mut().fault = Fault::FailFlush(flush);
        assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"stable object"),
                   Err(Error::Quarantined(Quarantine::Publication(expected))));
        assert!(volume.is_none());
        let writes = disk.0.borrow().writes.len();
        assert!(writes >= 2 && disk.0.borrow().flushes == flush);
        assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"no retry"), Err(Error::NotMounted));
        assert_eq!(disk.0.borrow().writes.len(), writes);
        if exists {
            // The acknowledgement error does not imply publication failed.
            assert_eq!(disk.read_fresh(FILE).unwrap(), b"stable object");
        } else {
            assert_eq!(disk.read_fresh(FILE).unwrap_err(), FatError::NotFound);
        }
        assert_eq!(disk.read_fresh(EXISTING).unwrap(), EXISTING_BYTES);
    }
}

#[test]
fn success_requires_fresh_mount_and_exact_readback_before_reactivation() {
    let leases = LeaseCounter::new();
    let (disk, mut volume) = fixture("mount-read");
    disk.0.borrow_mut().fault = Fault::FailReadsAfterFlush(4);
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"published"),
               Err(Error::Quarantined(Quarantine::Remount(FatError::Io))));
    assert!(volume.is_none());

    let (reference, mut volume) = fixture("reference-data-lba");
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"published"), Ok(()));
    let lba = reference.0.borrow().writes[0]; // ordered data writes precede all metadata
    let (adversarial, mut volume) = fixture("read-mismatch");
    adversarial.0.borrow_mut().fault = Fault::CorruptAtFlush { at: 4, lba };
    assert_eq!(create_locked(&mut volume, &leases, false, FILE, b"published"),
               Err(Error::Quarantined(Quarantine::WrongFile)));
    assert!(volume.is_none());
}
