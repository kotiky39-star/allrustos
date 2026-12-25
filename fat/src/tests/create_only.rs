//! Проверки настоящего FAT API на одноразовых образах в памяти.

use super::*;

const OLD: &str = "/Prior notebook.txt";
const NEW: &str = "/Long save.txt"; // Ровно одна LFN-запись.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriteEvent {
    Written(u64),
    Rejected(u64, bool),
}

impl WriteEvent {
    fn lba(self) -> u64 {
        match self { Self::Written(lba) | Self::Rejected(lba, _) => lba }
    }
}

#[derive(Clone, Copy)]
enum FailureAt {
    Write(usize),
    Lba(u64),
}

struct FaultDisk {
    media: MemDisk,
    log: Vec<WriteEvent>,
    fail_once: Option<(FailureAt, bool)>,
}

impl FaultDisk {
    fn new(raw: Vec<u8>) -> Self {
        Self { media: MemDisk(raw), log: Vec::new(), fail_once: None }
    }

    fn fresh_mount(&self) -> FatFs<MemDisk> {
        FatFs::mount(MemDisk(self.media.0.clone())).expect("ремонтирование независимой копии секторов")
    }
}

impl BlockDevice for FaultDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.media.read_sector(lba, buf)
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        if self.fail_once.is_some_and(|(at, _)| match at {
            FailureAt::Write(n) => self.log.len() + 1 == n,
            FailureAt::Lba(expected) => expected == lba,
        }) {
            let (_, applied) = self.fail_once.take().unwrap();
            if applied {
                self.media.write_sector(lba, buf)?;
            }
            self.log.push(WriteEvent::Rejected(lba, applied));
            return Err(FatError::Io);
        }
        self.media.write_sector(lba, buf)?;
        self.log.push(WriteEvent::Written(lba));
        Ok(())
    }
}

fn fixture(bits: u32, name: &str) -> FatFs<FaultDisk> {
    let mut formatted = volume(bits, if bits == 32 { 64 } else { 16 }, name);
    formatted.write_all(OLD, &pattern(1093, 73)).unwrap();
    formatted.sync().unwrap();
    FatFs::mount(FaultDisk::new(core::mem::take(&mut formatted.device().0))).unwrap()
}

#[derive(Debug, Eq, PartialEq)]
struct FileWitness {
    records: Vec<(EntryPos, [u8; DIR_ENTRY_SIZE])>,
    data: Vec<(u64, [u8; SECTOR_SIZE])>,
    contents: Vec<u8>,
}

fn witness<D: BlockDevice>(fs: &mut FatFs<D>, name: &str) -> FileWitness {
    let entry = fs.lookup(name).unwrap();
    let mut records = Vec::new();
    let mut sector = [0; SECTOR_SIZE];
    for pos in entry.lfn_positions.iter().copied().chain(entry.pos) {
        fs.device().read_sector(pos.lba, &mut sector).unwrap();
        let at = usize::from(pos.offset);
        records.push((pos, sector[at..at + DIR_ENTRY_SIZE].try_into().unwrap()));
    }
    let mut data = Vec::new();
    for lba in fs.file_sectors(&entry).unwrap() {
        fs.device().read_sector(lba, &mut sector).unwrap();
        data.push((lba, sector));
    }
    FileWitness { records, data, contents: fs.read_all(&entry).unwrap() }
}

fn bytes<D: BlockDevice>(fs: &mut FatFs<D>, path: &str) -> Result<Vec<u8>> {
    let entry = fs.lookup(path)?;
    fs.read_all(&entry)
}

#[test]
fn new_file_limits_and_exact_readback_both_formats() {
    let max = pattern(CREATE_NEW_FILE_MAX_BYTES, 19);
    for bits in [16, 32] {
        let mut fs = fixture(bits, "create-only-exact");
        let old = witness(&mut fs, OLD);
        fs.create("/docs", true).unwrap();
        assert_eq!(fs.create_and_write_new_file("/empty.txt", &[]), Ok(0));
        assert_eq!(fs.create_and_write_new_file("/docs/Текст на русском.txt", &max), Ok(2048));
        assert_eq!(bytes(&mut fs, "/docs/Текст на русском.txt").unwrap(), max);
        let long = format!("/{}", "a".repeat(255));
        assert_eq!(fs.create_and_write_new_file(&long, b"N"), Ok(1));
        fs.sync().unwrap(); // Сброс здесь выполняет тест, а не новый API.
        let mut separate = fs.device().fresh_mount();
        assert_eq!(bytes(&mut separate, "/empty.txt"), Ok(Vec::new()));
        assert_eq!(bytes(&mut separate, "/docs/Текст на русском.txt").unwrap(), max);
        assert_eq!(bytes(&mut separate, &long).unwrap(), b"N");
        assert_eq!(witness(&mut separate, OLD), old);
    }
}

#[test]
fn existing_long_case_short_and_directory_names_never_submit_writes() {
    for bits in [16, 32] {
        let mut fs = fixture(bits, "create-only-collisions");
        let old = witness(&mut fs, OLD);
        let alias = fs.lookup(OLD).unwrap().short_name_string();
        fs.create("/Folder", true).unwrap();
        fs.sync().unwrap();
        let prior = fs.device().media.0.clone();
        fs.device().log.clear();
        for path in [OLD.to_owned(), OLD.to_ascii_uppercase(), format!("/{}", alias.to_ascii_lowercase()), "/FOLDER".to_owned()] {
            assert_eq!(fs.create_and_write_new_file(&path, b"NEVER"), Err(CreateNewFileError::NameExists), "{path}");
        }
        assert!(fs.device().log.is_empty());
        assert_eq!(fs.device().media.0, prior);
        let mut separate = fs.device().fresh_mount();
        assert_eq!(witness(&mut separate, OLD), old);
        assert_eq!(witness(&mut separate, &format!("/{alias}")), old);
        assert!(separate.lookup("/Folder").unwrap().is_dir());
    }
}

#[test]
fn path_validation_and_missing_parent_never_implicitly_create() {
    use CreateNewFileError::*;
    let mut fs = fixture(16, "create-only-paths");
    fs.create("/docs", true).unwrap();
    fs.sync().unwrap();
    let raw = fs.device().media.0.clone();
    fs.device().log.clear();
    for path in ["", "/", "relative.txt", "//foo", "/docs/", "/docs//name", "/docs/./name", "/docs/../name"] {
        assert_eq!(fs.create_and_write_new_file(path, b"x"), Err(BeforePublish(FatError::InvalidPath)), "{path}");
    }
    for path in ["/has\0nul", "/has:colon", "/docs/last.", "/docs/last ", "/bad\nparent/leaf"] {
        assert_eq!(fs.create_and_write_new_file(path, b"x"), Err(BeforePublish(FatError::InvalidName)), "{path:?}");
    }
    // Предел LFN — 255 единиц UTF-16 (15.5/5), не байт UTF-8: 128 букв
    // é допустимы, 256 — нет.
    let long_component = format!("/docs/{}", "é".repeat(256));
    assert_eq!(fs.create_and_write_new_file(&long_component, b"x"), Err(BeforePublish(FatError::InvalidName)));
    assert_eq!(fs.create_and_write_new_file("/absent/name", b"x"), Err(BeforePublish(FatError::NotFound)));
    assert_eq!(fs.create_and_write_new_file("/docs/absent/name", b"x"), Err(BeforePublish(FatError::NotFound)));
    assert_eq!(fs.create_and_write_new_file(&format!("{OLD}/name"), b"x"), Err(BeforePublish(FatError::NotADirectory)));
    assert_eq!(fs.create_and_write_new_file("/too-big", &[0; 2049]), Err(DataTooLong));
    assert_eq!(fs.create_and_write_new_file(&format!("/{}", "a".repeat(1024)), b"x"), Err(PathTooLong));
    assert!(fs.device().log.is_empty());
    assert_eq!(fs.device().media.0, raw);
    assert_eq!(fs.lookup("/absent").unwrap_err(), FatError::NotFound);
}

#[test]
fn exact_max_path_and_aliased_parent_are_supported() {
    let mut fs = fixture(16, "create-only-full-path");
    let parent = format!("/{}/{}/{}/{}", "a".repeat(250), "b".repeat(250), "c".repeat(250), "d".repeat(250));
    fs.mkdir_p(&parent).unwrap();
    let exact = format!("{parent}/123456789012345.txt");
    assert_eq!(exact.len(), CREATE_NEW_FILE_MAX_PATH_BYTES);
    assert_eq!(fs.create_and_write_new_file(&exact, b"full-path"), Ok(9));
    assert_eq!(bytes(&mut fs, &exact).unwrap(), b"full-path");

    let parent = fs.create("/A long directory name", true).unwrap();
    let alias = parent.short_name_string().to_ascii_lowercase();
    assert_eq!(fs.create_and_write_new_file(&format!("/{alias}/child.txt"), b"inside"), Ok(6));
    assert_eq!(bytes(&mut fs, "/A long directory name/child.txt").unwrap(), b"inside");
    assert_eq!(fs.lookup("/child.txt").unwrap_err(), FatError::NotFound);
}

#[test]
fn generated_short_alias_does_not_shadow_long_name_even_in_earlier_slot() {
    let mut fs = fixture(16, "create-only-unshadowed");
    // Удаляется только временная запись самого стенда, чтобы новая заняла более ранний слот.
    let vacancy = "/Temporary reserve slots.bin";
    fs.write_all(vacancy, b"private fixture only").unwrap();
    let older = "/DoC~1.txt";
    let existing = fs.write_all(older, b"prior file must remain addressable").unwrap();
    fs.remove(vacancy).unwrap();
    fs.sync().unwrap();
    let exact = witness(&mut fs, older);
    assert_eq!(existing.short_name_string(), "DOC~1~1.TXT");
    let legacy_key = fs.generate_short_name(fs.root_loc(), " doc.txt").unwrap();
    assert_eq!(short_name_to_string(&legacy_key, 0), "DOC~1.TXT");

    assert_eq!(fs.create_and_write_new_file("/ doc.txt", b"new file only"), Ok(13));
    let newer = fs.lookup("/ doc.txt").unwrap();
    assert_eq!(newer.short_name_string(), "DOC~2.TXT");
    let old_pos = existing.pos.unwrap();
    let new_pos = newer.pos.unwrap();
    assert!((new_pos.lba, new_pos.offset) < (old_pos.lba, old_pos.offset));
    fs.sync().unwrap();
    let mut separate = fs.device().fresh_mount();
    assert_eq!(witness(&mut separate, older), exact);
    assert_eq!(witness(&mut separate, "/DOC~1.TXT"), exact);
    assert_eq!(witness(&mut separate, "/DOC~1~1.TXT"), exact);
    assert_eq!(bytes(&mut separate, "/DOC~2.TXT").unwrap(), b"new file only");
}

#[test]
fn ambiguous_parent_and_corrupt_root_redirect_fail_before_writes() {
    let mut fs = fixture(16, "create-only-ambiguous-parent");
    // Старое API не меняется. Стенд с неоднозначным старым именем намеренный.
    let first = fs.create("/DoC~1.txt", true).unwrap();
    let second = fs.create("/ doc.txt", true).unwrap();
    assert_ne!(first.first_cluster, second.first_cluster);
    assert_eq!(second.short_name_string(), "DOC~1.TXT");
    let root_redirect = fs.create("/redirect", true).unwrap().pos.unwrap();
    let mut raw = [0u8; SECTOR_SIZE];
    fs.device().media.read_sector(root_redirect.lba, &mut raw).unwrap();
    put16(&mut raw, usize::from(root_redirect.offset) + 26, 0);
    fs.device().media.write_sector(root_redirect.lba, &raw).unwrap();
    let mut fs = FatFs::mount(FaultDisk::new(core::mem::take(&mut fs.device().media.0))).unwrap();
    for path in ["/DOC~1.TXT/bad.txt", "/redirect/bad.txt"] {
        assert_eq!(fs.create_and_write_new_file(path, b"not here"),
            Err(CreateNewFileError::BeforePublish(FatError::Corrupted)));
    }
    assert!(fs.device().log.is_empty());
    assert!(fs.read_dir(&first).unwrap().is_empty());
    assert!(fs.read_dir(&second).unwrap().is_empty());
    assert_eq!(fs.lookup("/bad.txt").unwrap_err(), FatError::NotFound);
}

#[test]
fn real_write_errors_distinguish_submission_and_preserve_old_bytes() {
    use CreateNewFileError::*;
    use FatError::Io;
    let data = pattern(777, 59);
    let mut control = fixture(16, "create-only-fault-control");
    let old = witness(&mut control, OLD);
    let pristine = control.device().media.0.clone();
    assert_eq!(control.create_and_write_new_file(NEW, &data), Ok(777));
    let entry = control.lookup(NEW).unwrap();
    let short = entry.pos.unwrap().lba;
    assert_eq!(entry.lfn_positions.len(), 1);
    let log = &control.device().log;
    assert_eq!(log[0].lba(), entry.lfn_positions[0].lba);
    assert_eq!(log[1].lba(), short);
    assert_ne!(log[2].lba(), short, "первый write после публикации относится к FAT");
    let update = log.iter().rposition(|event| event.lba() == short).unwrap() + 1;
    assert!(update > 3, "должно быть отдельное обновление размера");

    for (at, applied, expected, size) in [
        (1, false, BeforePublish(Io), None),
        (1, true, BeforePublish(Io), None),
        (2, false, PublicationUncertain(Io), None),
        (2, true, PublicationUncertain(Io), Some(0)),
        (3, false, AfterPublish(Io), Some(0)),
        (update, false, AfterPublish(Io), Some(0)),
        (update, true, AfterPublish(Io), Some(777)),
    ] {
        let mut fs = FatFs::mount(FaultDisk::new(pristine.clone())).unwrap();
        fs.device().fail_once = Some((FailureAt::Write(at), applied));
        assert_eq!(fs.create_and_write_new_file(NEW, &data), Err(expected), "{at}/{applied}");
        assert!(fs.device().fail_once.is_none(), "сбой обязан сработать");
        assert_eq!(fs.device().log[at - 1], WriteEvent::Rejected(log[at - 1].lba(), applied));
        let mut separate = fs.device().fresh_mount();
        match size {
            Some(expected) => assert_eq!(separate.lookup(NEW).unwrap().size, expected, "{at}/{applied}"),
            None => assert_eq!(separate.lookup(NEW).unwrap_err(), FatError::NotFound, "{at}/{applied}"),
        }
        assert_eq!(witness(&mut separate, OLD), old, "{at}/{applied}");
        if size.is_some() {
            fs.device().log.clear();
            // Состояние из независимого считывания, без ремонта или стирания неполного файла.
            let mut reread = FatFs::mount(FaultDisk::new(core::mem::take(&mut fs.device().media.0))).unwrap();
            assert_eq!(reread.create_and_write_new_file(NEW, b"not a retry"), Err(NameExists));
            assert!(reread.device().log.is_empty());
        }
    }
}

#[test]
fn dangling_lfn_cannot_attach_to_new_short_file() {
    let mut fs = fixture(16, "create-only-dangling-lfn");
    let old = witness(&mut fs, OLD);
    fs.device().fail_once = Some((FailureAt::Write(1), true));
    assert_eq!(fs.create_and_write_new_file(NEW, b"not submitted"),
        Err(CreateNewFileError::BeforePublish(FatError::Io)));
    let pending = fs.device().media.0.clone();
    let mut fs = FatFs::mount(FaultDisk::new(pending.clone())).unwrap();
    assert_eq!(fs.create_and_write_new_file("/NEW.TXT", b"short cannot follow pending LFN"),
        Err(CreateNewFileError::BeforePublish(FatError::Corrupted)));
    assert!(fs.device().log.is_empty());
    assert_eq!(fs.device().media.0, pending);
    // Собственный LFN начинает новую цепочку; старый не очищается этой операцией.
    let other = "/A different long file.txt";
    assert_eq!(fs.create_and_write_new_file(other, b"independent"), Ok(11));
    fs.sync().unwrap();
    let mut separate = fs.device().fresh_mount();
    assert_eq!(bytes(&mut separate, other).unwrap(), b"independent");
    assert_eq!(separate.lookup(NEW).unwrap_err(), FatError::NotFound);
    assert_eq!(witness(&mut separate, OLD), old);
}

#[test]
fn create_metadata_ack_then_fsinfo_failure_is_after_publication() {
    let mut fs = fixture(32, "create-only-fsinfo");
    let old = witness(&mut fs, OLD);
    let root = fs.dir_sectors(fs.root_loc()).unwrap();
    let mut available = 0;
    for lba in root.iter().copied() {
        let mut raw = [0u8; SECTOR_SIZE];
        fs.device().read_sector(lba, &mut raw).unwrap();
        available += raw.chunks_exact(DIR_ENTRY_SIZE).filter(|e| e[0] == 0 || e[0] == DELETED).count();
    }
    assert!(available > 0);
    for i in 0..available {
        fs.create(&format!("/F{i}.TXT"), false).unwrap();
    }
    assert_eq!(fs.dir_sectors(fs.root_loc()).unwrap(), root, "до запроса каталог ещё не расширен");
    let fsinfo = fs.fsinfo_lba.unwrap();
    fs.device().log.clear();
    fs.device().fail_once = Some((FailureAt::Lba(fsinfo), false));
    assert_eq!(fs.create_and_write_new_file("/EMPTY.TXT", &[]),
        Err(CreateNewFileError::AfterPublish(FatError::Io)));
    assert_eq!(fs.device().log.last(), Some(&WriteEvent::Rejected(fsinfo, false)));
    let mut separate = fs.device().fresh_mount();
    let pos = separate.lookup("/EMPTY.TXT").unwrap().pos.unwrap();
    assert_eq!(bytes(&mut separate, "/EMPTY.TXT"), Ok(Vec::new()));
    assert!(!root.contains(&pos.lba));
    assert!(fs.device().log.contains(&WriteEvent::Written(pos.lba)));
    assert_eq!(witness(&mut separate, OLD), old);
}

#[test]
fn exhausted_data_space_does_not_remove_acknowledged_new_file() {
    let mut fs = fixture(16, "create-only-out-of-space");
    let old = witness(&mut fs, OLD);
    let mut filler = fs.create("/FILLER.BIN", false).unwrap();
    let capacity = u64::from(fs.free_clusters().unwrap()) * u64::from(fs.cluster_size());
    fs.write_file(&mut filler, capacity - 1, b"X").unwrap();
    fs.sync().unwrap();
    assert_eq!(fs.free_clusters().unwrap(), 0);
    assert_eq!(fs.create_and_write_new_file("/NEW.TXT", b"Y"), Err(CreateNewFileError::AfterPublish(FatError::NoSpace)));
    let mut separate = fs.device().fresh_mount();
    assert_eq!(bytes(&mut separate, "/NEW.TXT"), Ok(Vec::new()));
    assert_eq!(witness(&mut separate, OLD), old);
}

#[test]
fn two_serialized_owners_cannot_replace_the_first_file() {
    let mut fs = fixture(16, "create-only-two-owners");
    let old = witness(&mut fs, OLD);
    let fs = std::sync::Mutex::new(fs);
    let ready = std::sync::Barrier::new(2);
    let result = std::thread::scope(|s| {
        let a = s.spawn(|| {
            ready.wait();
            fs.lock().unwrap().create_and_write_new_file("/race.txt", b"first input")
        });
        let b = s.spawn(|| {
            ready.wait();
            fs.lock().unwrap().create_and_write_new_file("/RACE.TXT", b"other input")
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let winner: &[u8] = match result {
        (Ok(11), Err(CreateNewFileError::NameExists)) => b"first input",
        (Err(CreateNewFileError::NameExists), Ok(11)) => b"other input",
        _ => panic!("ожидалось ровно одно создание и один конфликт: {result:?}"),
    };
    let mut fs = fs.into_inner().unwrap();
    fs.sync().unwrap();
    let mut separate = fs.device().fresh_mount();
    assert_eq!(bytes(&mut separate, "/race.txt").unwrap(), winner);
    assert_eq!(witness(&mut separate, OLD), old);
}

#[test]
fn successful_new_file_acceptance_does_not_flush() {
    let mut fs = volatile_volume(16, "create-only-not-a-flush");
    let file = "/NEW.TXT";
    let expected = pattern(793, 151);
    assert_eq!(fs.create_and_write_new_file(file, &expected), Ok(793));
    assert_eq!(bytes(&mut fs, file).unwrap(), expected);
    assert_eq!(stable_bytes(&mut fs, file).unwrap_err(), FatError::NotFound);
    assert!(!fs.device().log.contains(&DeviceEvent::FlushOk));
    fs.device().commit_pending().unwrap();
    assert_ne!(stable_bytes(&mut fs, file).unwrap(), expected);
    fs.sync_durable().unwrap(); // Отдельное действие только для сравнения в стенде.
    assert_eq!(stable_bytes(&mut fs, file).unwrap(), expected);
}
