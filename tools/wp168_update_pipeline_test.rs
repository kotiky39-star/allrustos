//! WP16.8 host tests: конвейер «просьба -> проверенное обновление»
//! интерфейсами, без живого CI и без подписи помощником.
//!
//! Стенд (`LocalStandBuilder`) честно помечен не-CI: он не компилирует и
//! не подписывает. Ядро — уже подписанный TEST ONLY пакет WP16.2
//! (tools/release_sign.py), подпись только проверяется; стейдж — WP16.3
//! stage-ab по копии GPT-образа, подтверждение/откат — автомат WP16.4.
//! Живой CI, боевой ключ и реальный загрузочный диск этим не доказываются.
#![deny(warnings)]
#![allow(dead_code)]

extern crate alloc;

#[path = "../userland/src/assistant_scope.rs"]
mod assistant_scope;
#[path = "../userland/src/stage_ab.rs"]
mod stage_ab;
#[path = "../userland/src/update_pipeline.rs"]
mod update_pipeline;

use abi::boot_control::{BootDecision, HealthChecks, Slot as BootSlot, State as BootState};
use abi::release::read_policy;
use abi::update_pipeline::{
    BlockReason, BuildRequest, Error as PipeError, FileChange, Kind, Phase, Pipeline,
};
use assistant_scope::{FsError, ScopeFs};
use stage_ab::layout::Slot;
use stage_ab::{DevError, Device};
use std::collections::BTreeMap;
use update_pipeline::{
    BuildTransport, FsAppInstaller, LocalStandBuilder, SubmitError, TransportError,
    UnavailableTransport, sha256, stage_kernel, submit_and_accept,
};

const PACKAGE: &[u8] = include_bytes!("../disk/relcheck/signed-good.qrp");
const POLICY_BYTES: &[u8] = include_bytes!("../disk/relcheck/signed-good.rtp");
const DISK: &[u8] = include_bytes!("fixtures/stageimg/disk.img");
// Ревизия подписанной фикстуры WP16.2 (tools/release_sign.py REV).
const RESULT_REV: [u8; 20] = [
    0xc1, 0x9d, 0x7c, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const BASE_REV: [u8; 20] = [0x28, 0x45, 0xc4, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn app_request() -> BuildRequest {
    let files = [
        FileChange::new("main.txt", sha256(b"line 2 changed\n"), 15).unwrap(),
        FileChange::deleted("old.txt").unwrap(),
    ];
    BuildRequest::new(
        Kind::Application,
        BASE_REV,
        0x1234,
        sha256(b"diff v1->v2"),
        "notes",
        &files,
    )
    .unwrap()
}

fn kernel_request() -> BuildRequest {
    let files = [FileChange::new("kernel/src/main.rs", sha256(b"new kernel"), 10).unwrap()];
    BuildRequest::new(
        Kind::Kernel,
        BASE_REV,
        0x5678,
        sha256(b"diff kernel"),
        "",
        &files,
    )
    .unwrap()
}

#[derive(Default)]
struct MemFs {
    files: BTreeMap<String, Vec<u8>>,
}
impl ScopeFs for MemFs {
    fn read_dir(&mut self, _path: &str) -> Result<Vec<(String, bool, u32)>, FsError> {
        Err(FsError::NotFound)
    }
    fn read_file(&mut self, path: &str, cap: usize) -> Result<Vec<u8>, FsError> {
        let data = self.files.get(path).ok_or(FsError::NotFound)?;
        if data.len() > cap {
            return Err(FsError::Io);
        }
        Ok(data.clone())
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        self.files.insert(path.to_string(), data.to_vec());
        Ok(())
    }
    fn mkdir(&mut self, _path: &str) -> Result<(), FsError> {
        Ok(())
    }
    fn remove(&mut self, path: &str) -> Result<(), FsError> {
        self.files.remove(path).map(|_| ()).ok_or(FsError::NotFound)
    }
    fn exists(&mut self, path: &str) -> bool {
        self.files.contains_key(path)
    }
}

struct MemDev(Vec<u8>);
impl Device for MemDev {
    fn len(&mut self) -> Result<u64, DevError> {
        Ok(self.0.len() as u64)
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> Result<(), DevError> {
        let at = lba as usize * 512;
        buf.copy_from_slice(self.0.get(at..at + 512).ok_or(DevError::Io)?);
        Ok(())
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), DevError> {
        let at = lba as usize * 512;
        self.0
            .get_mut(at..at + 512)
            .ok_or(DevError::Io)?
            .copy_from_slice(buf);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), DevError> {
        Ok(())
    }
}

#[test]
fn manifest_roundtrip_and_validation() {
    let req = app_request();
    let mut buf = [0u8; abi::update_pipeline::MAX_MANIFEST_BYTES];
    let n = req.encode(&mut buf).unwrap();
    assert_eq!(BuildRequest::decode(&buf[..n]).unwrap(), req);
    // Лишний байт и порча манифеста — отказ.
    assert!(BuildRequest::decode(&buf[..n + 1]).is_err());
    let mut bad = buf;
    bad[10] ^= 1;
    assert_ne!(
        BuildRequest::decode(&bad[..n]).unwrap().digest(),
        req.digest()
    );
    // Грязные пути, дубли/непорядок, пустой список — отказ до отправки.
    assert!(FileChange::new("../evil", sha256(b"x"), 1).is_err());
    assert!(FileChange::new("/abs", sha256(b"x"), 1).is_err());
    let unsorted = [
        FileChange::new("b.txt", sha256(b"b"), 1).unwrap(),
        FileChange::new("a.txt", sha256(b"a"), 1).unwrap(),
    ];
    assert!(
        BuildRequest::new(Kind::Application, BASE_REV, 1, sha256(b"d"), "notes", &unsorted)
            .is_err()
    );
    assert!(BuildRequest::new(Kind::Application, [0; 20], 1, sha256(b"d"), "notes", &unsorted[..1]).is_err());
    assert!(BuildRequest::new(Kind::Kernel, BASE_REV, 1, sha256(b"d"), "notes", &unsorted[..1]).is_err());
}

struct CountingUnavailable {
    submit_calls: usize,
}
impl BuildTransport for CountingUnavailable {
    fn is_available(&self) -> bool {
        false
    }
    fn name(&self) -> &'static str {
        "none"
    }
    fn submit(
        &mut self,
        _manifest: &[u8],
    ) -> Result<update_pipeline::BuildOutcome, TransportError> {
        self.submit_calls += 1;
        Err(TransportError::Unavailable)
    }
}

#[test]
fn no_transport_refuses_before_sending() {
    let mut pipe = Pipeline::new(app_request());
    let mut transport = CountingUnavailable { submit_calls: 0 };
    let err = submit_and_accept(&mut pipe, &mut transport, None).err().unwrap();
    assert_eq!(err, SubmitError::Transport(TransportError::Unavailable));
    assert_eq!(transport.submit_calls, 0, "nothing may be sent");
    assert_eq!(pipe.phase(), Phase::Draft);
    let none = UnavailableTransport;
    assert!(!none.is_available());
}

#[test]
fn application_scenario_install_restart_rollback_keeps_data() {
    let mut fs = MemFs::default();
    fs.files.insert("/apps/notes/current".into(), b"notes v1\n".to_vec());
    fs.files.insert("/apps/notes/data".into(), b"user data".to_vec());

    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    assert!(stand.name().contains("not CI"));
    let outcome = submit_and_accept(&mut pipe, &mut stand, None).unwrap();
    assert_eq!(pipe.phase(), Phase::Verified);
    // Установка до показа и подтверждения невозможна.
    assert_eq!(pipe.begin_install().err(), Some(PipeError::WrongPhase));
    let shown = pipe.present().unwrap();
    assert_eq!(shown.signature_sequence, None, "unsigned app shown honestly");
    assert_eq!(shown.artifact_digest, sha256(b"notes v2\n"));
    // Подтверждение не того артефакта — отказ, фаза не двигается.
    assert_eq!(pipe.confirm([0; 32]), Err(PipeError::ConfirmMismatch));
    assert_eq!(pipe.phase(), Phase::Presented);
    pipe.confirm(shown.artifact_digest).unwrap();
    let permit = pipe.begin_install().unwrap();

    let mut installer = FsAppInstaller {
        fs: &mut fs,
        root: "/apps/notes".into(),
    };
    // TOCTOU: подменённые после подтверждения байты не ставятся.
    assert!(installer.install(&permit, b"notes evil\n").is_err());
    assert_eq!(installer.fs.files["/apps/notes/current"], b"notes v1\n");
    let receipt = installer.install(&permit, &outcome.artifact).unwrap();
    assert_eq!(receipt.observed_version, "notes v2");
    assert_eq!(pipe.finish_install(true).unwrap(), Phase::Installed);
    assert_eq!(installer.fs.files["/apps/notes/data"], b"user data");
    // После установки отмена невозможна, только откат.
    assert!(pipe.cancel().is_err());
    let back = installer.rollback().unwrap();
    assert_eq!(back.observed_version, "notes v1");
    assert_eq!(installer.fs.files["/apps/notes/data"], b"user data");
    pipe.mark_rolled_back().unwrap();
    assert_eq!(pipe.phase(), Phase::RolledBack);
}

#[test]
fn red_skipped_and_empty_reports_block_install() {
    for (passed, failed, skipped) in [(10, 1, 0), (10, 0, 1), (0, 0, 0)] {
        let mut pipe = Pipeline::new(app_request());
        let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
        stand.passed = passed;
        stand.failed = failed;
        stand.skipped = skipped;
        let err = submit_and_accept(&mut pipe, &mut stand, None).err().unwrap();
        assert_eq!(
            err,
            SubmitError::Pipeline(PipeError::Blocked(BlockReason::RedTests))
        );
        assert_eq!(pipe.phase(), Phase::Blocked(BlockReason::RedTests));
        assert!(pipe.present().is_err());
        assert!(pipe.begin_install().is_err());
    }
}

#[test]
fn hash_and_binding_mismatch_block_install() {
    // Повреждённый артефакт при честном claim.
    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    stand.tamper_artifact_byte = true;
    let err = submit_and_accept(&mut pipe, &mut stand, None).err().unwrap();
    assert_eq!(
        err,
        SubmitError::Pipeline(PipeError::Blocked(BlockReason::ArtifactHashMismatch))
    );
    assert!(pipe.begin_install().is_err());
    // Claim привязан к чужому diff.
    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    stand.wrong_diff_binding = true;
    let err = submit_and_accept(&mut pipe, &mut stand, None).err().unwrap();
    assert_eq!(
        err,
        SubmitError::Pipeline(PipeError::Blocked(BlockReason::BindingMismatch))
    );
    assert!(pipe.begin_install().is_err());
}

#[test]
fn cancel_before_confirm_blocks_install() {
    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    submit_and_accept(&mut pipe, &mut stand, None).unwrap();
    let shown = pipe.present().unwrap();
    pipe.cancel().unwrap();
    assert_eq!(pipe.confirm(shown.artifact_digest), Err(PipeError::Cancelled));
    assert_eq!(pipe.begin_install().err(), Some(PipeError::Cancelled));
}

#[test]
fn kernel_scenario_stage_trial_confirm_rollback_keeps_data() {
    let policy = read_policy(&mut &POLICY_BYTES[..]).unwrap();
    let mut pipe = Pipeline::new(kernel_request());
    let mut stand = LocalStandBuilder::new(PACKAGE.to_vec(), RESULT_REV);
    let outcome = submit_and_accept(&mut pipe, &mut stand, Some(&policy)).unwrap();
    let shown = pipe.present().unwrap();
    assert_eq!(shown.signature_sequence, Some(42));
    assert_eq!(shown.result_revision, RESULT_REV);
    pipe.confirm(shown.artifact_digest).unwrap();
    let permit = pipe.begin_install().unwrap();

    // Копия образа: A и DATA обязаны остаться байт-в-байт.
    let mut dev = MemDev(DISK.to_vec());
    let a_before = dev.0[40 * 512..96 * 512].to_vec();
    let data_before = dev.0[156 * 512..221 * 512].to_vec();
    let mut boot = BootState::initial(BootSlot::A);
    let staged = stage_kernel(&mut dev, &mut boot, &permit, &outcome.artifact, &policy, Slot::A, 2)
        .unwrap();
    assert_eq!(staged.target, Slot::B);
    assert_eq!(staged.sequence, 42);
    assert_eq!(pipe.finish_install(true).unwrap(), Phase::Staged);
    assert_eq!(dev.0[40 * 512..96 * 512], a_before[..]);
    assert_eq!(dev.0[156 * 512..221 * 512], data_before[..]);
    // WP16.3 запись выбрала пробный B; WP16.4 автомат согласен.
    let (_, copies) = stage_ab::inspect_boot_control(&mut dev).unwrap();
    assert_eq!(stage_ab::selected_slot(&copies), Some(Slot::B));
    assert_eq!(boot.pending(), Some(BootSlot::B));
    // Пробная загрузка, подтверждение здоровьем, ручной откат в A.
    assert_eq!(
        boot.begin_trial().unwrap(),
        BootDecision::Trial {
            slot: BootSlot::B,
            tries_left: 1
        }
    );
    assert_eq!(boot.confirm(HealthChecks::ALL).unwrap(), BootSlot::B);
    assert_eq!(boot.manual_rollback().unwrap(), BootSlot::A);
    assert_eq!(dev.0[156 * 512..221 * 512], data_before[..]);
    pipe.mark_rolled_back().unwrap();
}

#[test]
fn kernel_without_verified_signature_is_blocked() {
    // Нет политики вызывающего — нет доказательства подписи.
    let mut pipe = Pipeline::new(kernel_request());
    let mut stand = LocalStandBuilder::new(PACKAGE.to_vec(), RESULT_REV);
    let err = submit_and_accept(&mut pipe, &mut stand, None).err().unwrap();
    assert_eq!(
        err,
        SubmitError::Pipeline(PipeError::Blocked(BlockReason::MissingSignature))
    );
    assert!(pipe.begin_install().is_err());
    // Подменённый байт пакета: WP16.2 подпись/хэш не проходят.
    let policy = read_policy(&mut &POLICY_BYTES[..]).unwrap();
    let mut tampered = PACKAGE.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut pipe = Pipeline::new(kernel_request());
    let mut stand = LocalStandBuilder::new(tampered, RESULT_REV);
    let err = submit_and_accept(&mut pipe, &mut stand, Some(&policy))
        .err()
        .unwrap();
    assert_eq!(
        err,
        SubmitError::Pipeline(PipeError::Blocked(BlockReason::MissingSignature))
    );
    // Подписанный пакет чужой ревизии не привязывается к claim.
    let mut pipe = Pipeline::new(kernel_request());
    let mut stand = LocalStandBuilder::new(PACKAGE.to_vec(), BASE_REV);
    let err = submit_and_accept(&mut pipe, &mut stand, Some(&policy))
        .err()
        .unwrap();
    assert_eq!(
        err,
        SubmitError::Pipeline(PipeError::Blocked(BlockReason::MissingSignature))
    );
}
