//! WP16.8 (PARTIAL): конвейер «просьба -> проверенное обновление».
//!
//! Живого CI нет: без транспорта запрос честно отказывает до отправки.
//! `workspace-update selftest` гоняет оба сценария на копиях/стенде:
//! приложение обновляется без перезагрузки (перезапуск-перечитывание) и
//! откатывается с сохранением данных; ядро — уже подписанный TEST ONLY
//! пакет WP16.2 (подпись только проверяется, помощник не подписывает и
//! не публикует) стейджится WP16.3 stage-ab в неактивный слот копии
//! образа, пробная загрузка/подтверждение/откат — автомат WP16.4.
//! Локальный стенд не CI и не компилирует: он возвращает заранее
//! подготовленный артефакт. Красный тест, несоответствие хэша и отмена
//! блокируют установку — это тоже проверяется в selftest.
#![no_std]
#![no_main]

extern crate alloc;

#[path = "../assistant_scope.rs"]
#[allow(dead_code)]
mod assistant_scope;
#[path = "../stage_ab.rs"]
#[allow(dead_code)]
mod stage_ab;
#[path = "../update_pipeline.rs"]
#[allow(dead_code)] // часть API — для хост-тестов и живого транспорта
mod update_pipeline;

use abi::boot_control::{BootDecision, HealthChecks, Slot as BootSlot, State as BootState};
use abi::release::read_policy;
use abi::sys::{
    errno,
    open_flags::O_RDWR,
    seek::{SEEK_END, SEEK_SET},
};
use abi::update_pipeline::{BuildRequest, FileChange, Kind, Phase, Pipeline};
use alloc::{string::String, vec::Vec};
use assistant_scope::{FsError, ScopeFs};
use stage_ab::layout::Slot;
use stage_ab::{DevError, Device};
use update_pipeline::{
    BuildTransport, FsAppInstaller, LocalStandBuilder, UnavailableTransport, sha256,
    stage_kernel, submit_and_accept,
};
use userland::io::File;
use userland::{Args, entry, println};

entry!(main);

const RESULT_REV: [u8; 20] = [
    0xc1, 0x9d, 0x7c, 0xb0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const BASE_REV: [u8; 20] = [0x28, 0x45, 0xc4, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Гостевая ФС поверх userland (та же, что у assistant WP16.7).
struct GuestFs;
fn map_err(e: userland::io::Error) -> FsError {
    match e {
        userland::io::Error::Os(code) if code == errno::ENOENT => FsError::NotFound,
        userland::io::Error::Os(code) if code == errno::EEXIST => FsError::Exists,
        _ => FsError::Io,
    }
}
impl ScopeFs for GuestFs {
    fn read_dir(&mut self, path: &str) -> Result<Vec<(String, bool, u32)>, FsError> {
        let entries = userland::directory::read_dir(path).map_err(map_err)?;
        Ok(entries
            .into_iter()
            .map(|e| (e.name, e.is_dir, e.size))
            .collect())
    }
    fn read_file(&mut self, path: &str, cap: usize) -> Result<Vec<u8>, FsError> {
        let mut buf = alloc::vec![0u8; cap];
        let n = userland::fs::read_bounded(path, &mut buf).map_err(map_err)?;
        buf.truncate(n);
        Ok(buf)
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError> {
        userland::fs::write(path, data).map_err(map_err)
    }
    fn mkdir(&mut self, path: &str) -> Result<(), FsError> {
        let rc = userland::mkdir(path);
        if rc == 0 {
            Ok(())
        } else if rc == -errno::EEXIST {
            Err(FsError::Exists)
        } else {
            Err(FsError::Io)
        }
    }
    fn remove(&mut self, path: &str) -> Result<(), FsError> {
        userland::io::remove_file(path).map_err(map_err)
    }
    fn exists(&mut self, path: &str) -> bool {
        userland::directory::read_dir(path).is_ok()
            || File::open(path, userland::open_flags::O_RDONLY).is_ok()
    }
}

/// Устройство-копия GPT-образа файлом (как stage-ab; flush = close+reopen,
/// fsync-syscall нет — то же честное ограничение WP16.3).
struct ImageFile {
    path: &'static str,
    file: Option<File>,
}
impl ImageFile {
    fn open(path: &'static str) -> Result<Self, DevError> {
        Ok(Self {
            path,
            file: Some(File::open(path, O_RDWR).map_err(|_| DevError::Io)?),
        })
    }
    fn seek_sector(&mut self, lba: u64) -> Result<(), DevError> {
        let offset = (lba * 512) as i64;
        let f = self.file.as_mut().ok_or(DevError::Io)?;
        if f.seek(offset, SEEK_SET).map_err(|_| DevError::Io)? != offset as u64 {
            return Err(DevError::Io);
        }
        Ok(())
    }
}
impl Device for ImageFile {
    fn len(&mut self) -> Result<u64, DevError> {
        self.file
            .as_mut()
            .ok_or(DevError::Io)?
            .seek(0, SEEK_END)
            .map_err(|_| DevError::Io)
    }
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> Result<(), DevError> {
        self.seek_sector(lba)?;
        self.file
            .as_mut()
            .ok_or(DevError::Io)?
            .read_exact(buf)
            .map_err(|_| DevError::Io)
    }
    fn write_sector(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), DevError> {
        self.seek_sector(lba)?;
        self.file
            .as_mut()
            .ok_or(DevError::Io)?
            .write_all(buf)
            .map_err(|_| DevError::Io)
    }
    fn flush(&mut self) -> Result<(), DevError> {
        if let Some(f) = self.file.take() {
            f.close().map_err(|_| DevError::Io)?;
        }
        self.file = Some(File::open(self.path, O_RDWR).map_err(|_| DevError::Io)?);
        Ok(())
    }
}

fn app_request() -> BuildRequest {
    let files = [FileChange::new("main.txt", sha256(b"line 2 changed\n"), 15).unwrap()];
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

fn read_all(fs: &mut GuestFs, path: &str, cap: usize) -> Option<Vec<u8>> {
    fs.read_file(path, cap).ok()
}

fn selftest() -> i32 {
    let mut ok = true;
    let mut check = |name: &str, cond: bool| {
        if !cond {
            ok = false;
            println!("workspace-update selftest: FAIL {name}");
        }
    };
    let mut fs = GuestFs;
    let _ = fs.mkdir("/updtest");
    let _ = fs.mkdir("/updtest/app");
    check(
        "seed app",
        fs.write_file("/updtest/app/current", b"notes v1\n").is_ok()
            && fs.write_file("/updtest/app/data", b"user data").is_ok(),
    );

    // Нет транспорта — отказ до отправки, конвейер остаётся Draft.
    let mut pipe = Pipeline::new(app_request());
    let mut none = UnavailableTransport;
    let refused = submit_and_accept(&mut pipe, &mut none, None);
    check(
        "no transport refusal",
        refused.is_err() && pipe.phase() == Phase::Draft,
    );
    println!(
        "workspace-update: no live CI transport; refused before sending, nothing sent"
    );

    // Приложение: стенд (не CI) -> показ -> подтверждение -> установка
    // без перезагрузки -> откат, данные целы.
    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    println!("workspace-update: builder is {}; assistant does not sign or publish", stand.name());
    let outcome = submit_and_accept(&mut pipe, &mut stand, None);
    check("app accept", outcome.is_ok());
    let outcome = outcome.unwrap();
    check("app install before present refused", pipe.begin_install().is_err());
    let shown = pipe.present().unwrap();
    println!(
        "workspace-update: present kind={} files={} tests-passed={} signature={}",
        shown.kind.label(),
        shown.file_count,
        shown.tests_passed,
        if shown.signature_sequence.is_some() { "verified" } else { "none (unsigned app)" }
    );
    check("confirm mismatch refused", pipe.confirm([0; 32]).is_err());
    check("confirm", pipe.confirm(shown.artifact_digest).is_ok());
    let permit = pipe.begin_install().unwrap();
    let mut installer = FsAppInstaller {
        fs: &mut fs,
        root: String::from("/updtest/app"),
    };
    let receipt = installer.install(&permit, &outcome.artifact);
    check(
        "app install restart v2",
        matches!(&receipt, Ok(r) if r.observed_version == "notes v2"),
    );
    check("app finish", pipe.finish_install(true) == Ok(Phase::Installed));
    check(
        "app data kept",
        read_all(installer.fs, "/updtest/app/data", 1024).as_deref() == Some(b"user data"),
    );
    let back = installer.rollback();
    check(
        "app rollback v1",
        matches!(&back, Ok(r) if r.observed_version == "notes v1"),
    );
    check("app rolled back", pipe.mark_rolled_back().is_ok());
    println!("workspace-update: application updated without reboot, rolled back, data kept");

    // Блокировки: красный тест, несоответствие хэша, отмена.
    let mut pipe = Pipeline::new(app_request());
    let mut red = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    red.failed = 1;
    check(
        "red tests block",
        submit_and_accept(&mut pipe, &mut red, None).is_err() && pipe.begin_install().is_err(),
    );
    let mut pipe = Pipeline::new(app_request());
    let mut tampered = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    tampered.tamper_artifact_byte = true;
    check(
        "hash mismatch blocks",
        submit_and_accept(&mut pipe, &mut tampered, None).is_err()
            && pipe.begin_install().is_err(),
    );
    let mut pipe = Pipeline::new(app_request());
    let mut stand = LocalStandBuilder::new(b"notes v2\n".to_vec(), RESULT_REV);
    check("cancel setup", submit_and_accept(&mut pipe, &mut stand, None).is_ok());
    let shown = pipe.present().unwrap();
    check("cancel", pipe.cancel().is_ok());
    check(
        "cancel blocks install",
        pipe.confirm(shown.artifact_digest).is_err() && pipe.begin_install().is_err(),
    );
    println!("workspace-update: red tests, hash mismatch and cancel block install");

    // Ядро: подписанный пакет WP16.2 (только проверка), стейдж WP16.3 в
    // копию образа, пробная загрузка/подтверждение/откат WP16.4.
    let package = read_all(&mut fs, "/relcheck/signed-good.qrp", 65536);
    let policy_bytes = read_all(&mut fs, "/relcheck/signed-good.rtp", 4096);
    let disk = read_all(&mut fs, "/stageimg/disk.img", 262144);
    check(
        "kernel fixtures",
        package.is_some() && policy_bytes.is_some() && disk.is_some(),
    );
    if let (Some(package), Some(policy_bytes), Some(disk)) = (package, policy_bytes, disk) {
        check(
            "disk copy",
            fs.write_file("/updtest/disk.img", &disk).is_ok(),
        );
        let policy = read_policy(&mut &policy_bytes[..]);
        check("policy", policy.is_ok());
        let policy = policy.unwrap();
        let files = [FileChange::new("kernel/src/main.rs", sha256(b"new kernel"), 10).unwrap()];
        let request = BuildRequest::new(
            Kind::Kernel,
            BASE_REV,
            0x5678,
            sha256(b"diff kernel"),
            "",
            &files,
        )
        .unwrap();
        let mut pipe = Pipeline::new(request);
        let mut stand = LocalStandBuilder::new(package, RESULT_REV);
        let outcome = submit_and_accept(&mut pipe, &mut stand, Some(&policy));
        check("kernel accept signed", outcome.is_ok());
        let outcome = outcome.unwrap();
        let shown = pipe.present().unwrap();
        check("kernel signature shown", shown.signature_sequence == Some(42));
        check("kernel confirm", pipe.confirm(shown.artifact_digest).is_ok());
        let permit = pipe.begin_install().unwrap();
        let mut dev = ImageFile::open("/updtest/disk.img").unwrap();
        let mut boot = BootState::initial(BootSlot::A);
        let staged = stage_kernel(
            &mut dev,
            &mut boot,
            &permit,
            &outcome.artifact,
            &policy,
            Slot::A,
            2,
        );
        check(
            "kernel staged B",
            matches!(&staged, Ok(s) if s.target == Slot::B && s.sequence == 42),
        );
        check("kernel finish", pipe.finish_install(true) == Ok(Phase::Staged));
        drop(dev);
        let after = read_all(&mut fs, "/updtest/disk.img", 262144).unwrap_or_default();
        check(
            "kernel active and data intact",
            after.len() == disk.len()
                && after[40 * 512..96 * 512] == disk[40 * 512..96 * 512]
                && after[156 * 512..221 * 512] == disk[156 * 512..221 * 512],
        );
        check(
            "trial boot B",
            boot.begin_trial()
                == Ok(BootDecision::Trial {
                    slot: BootSlot::B,
                    tries_left: 1,
                }),
        );
        check("confirm B", boot.confirm(HealthChecks::ALL) == Ok(BootSlot::B));
        check("rollback A", boot.manual_rollback() == Ok(BootSlot::A));
        check("kernel rolled back", pipe.mark_rolled_back().is_ok());
        println!(
            "workspace-update: kernel staged to inactive slot on image copy, trial confirmed, rolled back, data kept"
        );
    }

    // Убрать стенд из корня: состав корня виден на рабочем столе
    // (значки deskicons), лишняя папка сдвигает эталонные кадры WP15.12.
    for path in [
        "/updtest/app/current",
        "/updtest/app/previous",
        "/updtest/app/data",
        "/updtest/disk.img",
        "/updtest/app",
        "/updtest",
    ] {
        let _ = fs.remove(path);
    }
    check("stand cleaned from root", !fs.exists("/updtest"));

    if ok {
        println!("workspace: update verified");
        0
    } else {
        2
    }
}

fn main(args: Args) -> i32 {
    match (args.get(1), args.count()) {
        (Some("selftest"), 2) => selftest(),
        (None, 1) | (Some("status"), 2) => {
            println!(
                "workspace-update: no live CI transport configured; external build, signing key and access are owner decisions; nothing sent"
            );
            0
        }
        _ => {
            println!("usage: workspace-update status|selftest");
            2
        }
    }
}
