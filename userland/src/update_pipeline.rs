//! WP16.8 (PARTIAL): драйвер конвейера «просьба -> проверенное
//! обновление» поверх чистого автомата `abi::update_pipeline`.
//!
//! Здесь только интерфейсы и честный тестовый стенд:
//! * [`BuildTransport`] — транспорт внешней сборки/CI. Живого транспорта
//!   нет: [`UnavailableTransport`] — и драйвер отказывает ДО отправки,
//!   манифест даже не кодируется в сеть. Подключение живого CI, его
//!   доступы и правила — решение владельца.
//! * [`LocalStandBuilder`] — локальный сборщик-стенд для тестов и гостевого
//!   смоука. Он НЕ CI и НЕ компилирует: возвращает заранее подготовленный
//!   артефакт и отчёт, честно помечен `local-test-stand (not CI)` везде,
//!   где показывается. Подписывать он не умеет и не пытается: для ядра
//!   артефакт — уже подписанный пакет WP16.2, подпись только проверяется
//!   существующим `abi::release::verify_package` по политике вызывающего.
//! * Установка приложения — [`FsAppInstaller`]: прежние байты сохраняются,
//!   новые пишутся после перепроверки хэша, «перезапуск» на стенде —
//!   перечитывание и проверка маркера версии; данные приложения
//!   (`data`) установщик не трогает, откат возвращает прежние байты.
//!   Настоящий перезапуск процесса приложения через менеджер служб —
//!   остаток интеграции, стенд его не имитирует за настоящий.
//! * Установка ядра — [`stage_kernel`]: компоненты подписанного пакета
//!   пишутся существующим WP16.3 `stage_ab::stage` только в неактивный
//!   слот копии образа, затем WP16.4 `boot_control::State::stage`
//!   вооружает пробную загрузку; подтверждение/откат — автомат WP16.4.
//!   Привязка к реальному загрузочному диску — остаток WP16.3/16.4.

use abi::boot_control;
use abi::release::{self, Policy, VerifiedRelease};
use abi::update_pipeline::{
    ArtifactClaim, BuildRequest, Error as PipeError, InstallPermit, Kind, Pipeline, TestReport,
};
use alloc::{format, string::String, vec::Vec};

use crate::assistant_scope::{FsError, ScopeFs};
use crate::stage_ab::{self, Component, Device, Source, StageError};
use crate::stage_ab::layout::Slot;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    release::sha256(bytes).expect("bounded input")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    /// Транспорта нет: отказ до отправки, ничего не ушло.
    Unavailable,
    /// Транспорт есть, но сборка не удалась/не ответила.
    Failed,
    /// Манифест запроса не прошёл разбор на стороне сборщика.
    BadManifest,
}
impl TransportError {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "no external build transport configured; refused before sending, nothing sent",
            Self::Failed => "external build failed; nothing installed",
            Self::BadManifest => "build request manifest rejected by builder; nothing installed",
        }
    }
}

/// Результат внешней сборки: утверждение + отчёт + байты артефакта.
/// Политика доверия сюда не входит: её даёт вызывающий, не сборщик.
pub struct BuildOutcome {
    pub claim: ArtifactClaim,
    pub report: TestReport,
    pub artifact: Vec<u8>,
}

/// Транспорт внешней сборки. `is_available` проверяется драйвером до
/// кодирования и отправки манифеста: нет транспорта — отказ до отправки.
pub trait BuildTransport {
    fn is_available(&self) -> bool;
    /// Честное имя для показа пользователю (стенд не выдаёт себя за CI).
    fn name(&self) -> &'static str;
    fn submit(&mut self, manifest: &[u8]) -> Result<BuildOutcome, TransportError>;
}

/// Живого CI нет: транспорт отсутствует, отправка невозможна.
pub struct UnavailableTransport;
impl BuildTransport for UnavailableTransport {
    fn is_available(&self) -> bool {
        false
    }
    fn name(&self) -> &'static str {
        "none (live CI not configured)"
    }
    fn submit(&mut self, _manifest: &[u8]) -> Result<BuildOutcome, TransportError> {
        Err(TransportError::Unavailable)
    }
}

/// Локальный сборщик-стенд: НЕ CI, не компилирует и не подписывает.
/// Разбирает манифест запроса (как настоящий сборщик), возвращает заранее
/// подготовленный артефакт и отчёт с заданными счётчиками тестов.
/// Флаги `tamper_*` — только для негативных тестов блокировок.
pub struct LocalStandBuilder {
    pub artifact: Vec<u8>,
    pub result_revision: [u8; 20],
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub tamper_artifact_byte: bool,
    pub wrong_diff_binding: bool,
    pub submit_calls: usize,
}

impl LocalStandBuilder {
    pub fn new(artifact: Vec<u8>, result_revision: [u8; 20]) -> Self {
        Self {
            artifact,
            result_revision,
            passed: 1,
            failed: 0,
            skipped: 0,
            tamper_artifact_byte: false,
            wrong_diff_binding: false,
            submit_calls: 0,
        }
    }
}

impl BuildTransport for LocalStandBuilder {
    fn is_available(&self) -> bool {
        true
    }
    fn name(&self) -> &'static str {
        "local-test-stand (not CI, does not compile or sign)"
    }
    fn submit(&mut self, manifest: &[u8]) -> Result<BuildOutcome, TransportError> {
        self.submit_calls += 1;
        let request = BuildRequest::decode(manifest).map_err(|_| TransportError::BadManifest)?;
        let mut artifact = self.artifact.clone();
        let artifact_digest = sha256(&artifact);
        if self.tamper_artifact_byte {
            // Claim обещает хэш целых байтов, приходят повреждённые:
            // приём обязан заблокировать по несоответствию хэша.
            if let Some(b) = artifact.first_mut() {
                *b ^= 1;
            }
        }
        let mut diff_digest = request.diff_digest;
        if self.wrong_diff_binding {
            diff_digest[0] ^= 1;
        }
        let claim = ArtifactClaim {
            request_digest: request.digest(),
            base_revision: request.base_revision,
            diff_digest,
            result_revision: self.result_revision,
            artifact_digest,
            artifact_size: artifact.len() as u64,
            kind: request.kind,
        };
        let report = TestReport {
            request_digest: claim.request_digest,
            artifact_digest,
            passed: self.passed,
            failed: self.failed,
            skipped: self.skipped,
        };
        Ok(BuildOutcome {
            claim,
            report,
            artifact,
        })
    }
}

/// Отправка запроса: нет транспорта — отказ до кодирования/отправки,
/// конвейер остаётся в Draft. Есть — манифест уходит, фаза Requested,
/// артефакт принимается автоматом со всеми проверками привязок.
pub fn submit_and_accept<T: BuildTransport>(
    pipeline: &mut Pipeline,
    transport: &mut T,
    kernel_policy: Option<&Policy>,
) -> Result<BuildOutcome, SubmitError> {
    if !transport.is_available() {
        return Err(SubmitError::Transport(TransportError::Unavailable));
    }
    let mut manifest = [0u8; abi::update_pipeline::MAX_MANIFEST_BYTES];
    let n = pipeline
        .request()
        .encode(&mut manifest)
        .map_err(SubmitError::Pipeline)?;
    pipeline.mark_sent().map_err(SubmitError::Pipeline)?;
    let outcome = transport
        .submit(&manifest[..n])
        .map_err(SubmitError::Transport)?;
    accept_outcome(pipeline, &outcome, kernel_policy)?;
    Ok(outcome)
}

/// Приём готового исхода: для ядра подпись проверяется только WP16.2 по
/// политике вызывающего (нет политики — нет доказательства, автомат
/// заблокирует MissingSignature); помощник не подписывает.
pub fn accept_outcome(
    pipeline: &mut Pipeline,
    outcome: &BuildOutcome,
    kernel_policy: Option<&Policy>,
) -> Result<(), SubmitError> {
    let evidence = match (pipeline.request().kind, kernel_policy) {
        (Kind::Kernel, Some(policy)) => {
            let mut input: &[u8] = &outcome.artifact;
            match release::verify_package(&mut input, policy) {
                Ok(verified) => abi::update_pipeline::SignatureEvidence::from_verified_release(
                    &verified,
                    &outcome.claim,
                )
                .ok(),
                // Подпись/пакет не прошли WP16.2 или ревизия пакета не
                // совпала с claim: доказательства нет, автомат
                // заблокирует установку как MissingSignature.
                Err(_) => None,
            }
        }
        _ => None,
    };
    pipeline
        .accept_artifact(
            outcome.claim,
            outcome.report,
            sha256(&outcome.artifact),
            outcome.artifact.len() as u64,
            evidence,
        )
        .map_err(SubmitError::Pipeline)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitError {
    Transport(TransportError),
    Pipeline(PipeError),
}
impl SubmitError {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Transport(e) => e.label(),
            Self::Pipeline(e) => e.label(),
        }
    }
}

// ---- Установка приложения (без перезагрузки, с перезапуском на стенде)

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallError {
    HashMismatch,
    WrongKind,
    NoPrevious,
    Io,
    Stage(StageError),
    BootControl(boot_control::Error),
    BadPackage,
}
impl InstallError {
    pub fn label(&self) -> &'static str {
        match self {
            Self::HashMismatch => "artifact hash mismatch at install; previous version kept",
            Self::WrongKind => "install permit kind mismatch; refused",
            Self::NoPrevious => "no previous version to roll back to",
            Self::Io => "filesystem operation failed; previous version kept where possible",
            Self::Stage(_) => "stage-ab refused; active slot intact",
            Self::BootControl(_) => "boot-control refused; known-good slot kept",
            Self::BadPackage => "signed package layout does not match its manifest; refused",
        }
    }
}

pub struct RestartReceipt {
    /// Первая строка установленного артефакта после «перезапуска»
    /// (перечитывания): видимое новое поведение на стенде.
    pub observed_version: String,
    pub digest: [u8; 32],
}

/// Установщик приложения в пользовательском каталоге:
/// `<root>/current`, `<root>/previous`, `<root>/data` (не трогается).
pub struct FsAppInstaller<'a, F: ScopeFs> {
    pub fs: &'a mut F,
    pub root: String,
}

impl<F: ScopeFs> FsAppInstaller<'_, F> {
    fn path(&self, name: &str) -> String {
        format!("{}/{name}", self.root)
    }

    /// Установка только по разрешению автомата и только после
    /// перепроверки хэша байтов (TOCTOU). Прежние байты сохраняются до
    /// записи новых; сбой записи возвращает прежние на место.
    pub fn install(
        &mut self,
        permit: &InstallPermit,
        artifact: &[u8],
    ) -> Result<RestartReceipt, InstallError> {
        if permit.kind() != Kind::Application {
            return Err(InstallError::WrongKind);
        }
        if sha256(artifact) != permit.artifact_digest() {
            return Err(InstallError::HashMismatch);
        }
        let current = self
            .fs
            .read_file(&self.path("current"), 1 << 20)
            .map_err(|_| InstallError::Io)?;
        self.fs
            .write_file(&self.path("previous"), &current)
            .map_err(|_| InstallError::Io)?;
        if self.fs.write_file(&self.path("current"), artifact).is_err() {
            let _ = self.fs.write_file(&self.path("current"), &current);
            return Err(InstallError::Io);
        }
        self.restart()
    }

    /// Перезапуск на стенде: перечитать current, сверить хэш с ожидаемым
    /// из файла-маркера нет — сверяем с тем, что только что установили,
    /// через observed digest; версия — первая строка артефакта.
    pub fn restart(&mut self) -> Result<RestartReceipt, InstallError> {
        let bytes = self
            .fs
            .read_file(&self.path("current"), 1 << 20)
            .map_err(|_| InstallError::Io)?;
        let first = bytes.split(|b| *b == b'\n').next().unwrap_or(&[]);
        Ok(RestartReceipt {
            observed_version: String::from_utf8_lossy(first).into_owned(),
            digest: sha256(&bytes),
        })
    }

    /// Откат: прежние байты возвращаются в current, data не трогается.
    pub fn rollback(&mut self) -> Result<RestartReceipt, InstallError> {
        let previous = self
            .fs
            .read_file(&self.path("previous"), 1 << 20)
            .map_err(|e| match e {
                FsError::NotFound => InstallError::NoPrevious,
                _ => InstallError::Io,
            })?;
        self.fs
            .write_file(&self.path("current"), &previous)
            .map_err(|_| InstallError::Io)?;
        self.restart()
    }
}

// ---- Установка ядра через WP16.3 stage-ab + WP16.4 boot recovery

struct SliceSource<'a>(&'a [u8]);
impl Source for SliceSource<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, stage_ab::DevError> {
        let n = buf.len().min(self.0.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

/// Компоненты подписанного пакета по его проверенному манифесту:
/// container-заголовок и подпись пропускаются по формату WP16.2,
/// payload режется по размерам компонентов, каждый хэш перепроверяется.
pub fn extract_components<'a>(
    package: &'a [u8],
    verified: &VerifiedRelease,
) -> Result<[&'a [u8]; 3], InstallError> {
    if package.len() < 12 || &package[..8] != b"QAHREL02" {
        return Err(InstallError::BadPackage);
    }
    let manifest_len = u32::from_le_bytes(package[8..12].try_into().unwrap()) as usize;
    let payload_at = 12usize
        .checked_add(manifest_len)
        .and_then(|n| n.checked_add(64))
        .ok_or(InstallError::BadPackage)?;
    let mut at = payload_at;
    let mut out: [&[u8]; 3] = [&[], &[], &[]];
    for (i, comp) in verified.components.iter().enumerate() {
        let end = at
            .checked_add(comp.size as usize)
            .ok_or(InstallError::BadPackage)?;
        let bytes = package.get(at..end).ok_or(InstallError::BadPackage)?;
        if sha256(bytes) != comp.digest {
            return Err(InstallError::HashMismatch);
        }
        out[i] = bytes;
        at = end;
    }
    if at != package.len() {
        return Err(InstallError::BadPackage);
    }
    Ok(out)
}

pub struct KernelStaged {
    pub target: Slot,
    pub generation: u64,
    pub sequence: u64,
}

/// Стейдж ядра только по разрешению автомата: хэш пакета перепроверяется,
/// компоненты из подписанного манифеста пишутся WP16.3 stage-ab в
/// неактивный слот устройства (копия образа на стенде), а пробная
/// загрузка с бюджетом попыток вооружается той же записью BOOTCTRL,
/// которую читает загрузчик. Активный слот и DATA не трогаются
/// (гарантия stage-ab). `boot_state` вызывающего — только зеркало для
/// его автомата подтверждения/отката; авторитетна запись BOOTCTRL, и
/// зеркало предпроверяется до записи, чтобы отказ зеркала не оставил
/// вооружённую запись без ведома вызывающего.
pub fn stage_kernel<D: Device>(
    dev: &mut D,
    boot_state: &mut boot_control::State,
    permit: &InstallPermit,
    package: &[u8],
    policy: &Policy,
    active: Slot,
    tries: u8,
) -> Result<KernelStaged, InstallError> {
    if permit.kind() != Kind::Kernel {
        return Err(InstallError::WrongKind);
    }
    if sha256(package) != permit.artifact_digest() {
        return Err(InstallError::HashMismatch);
    }
    let evidence = permit.evidence().ok_or(InstallError::BadPackage)?;
    // Подпись перепроверяется здесь же, только WP16.2 и только по
    // политике вызывающего: байты пакета не доверяются по разрешению.
    let mut input: &[u8] = package;
    let verified = release::verify_package(&mut input, policy)
        .map_err(|_| InstallError::BadPackage)?;
    if evidence.sequence() != verified.sequence
        || evidence.manifest_digest() != verified.manifest_digest
    {
        return Err(InstallError::BadPackage);
    }
    let parts = extract_components(package, &verified)?;
    let mut sources = [
        SliceSource(parts[0]),
        SliceSource(parts[1]),
        SliceSource(parts[2]),
    ];
    let mut components: Vec<Component<'_>> = verified
        .components
        .iter()
        .zip(sources.iter_mut())
        .map(|(info, source)| Component {
            size: u64::from(info.size),
            sha256: info.digest,
            source,
        })
        .collect();
    let candidate = match active.other() {
        Slot::A => boot_control::Slot::A,
        Slot::B => boot_control::Slot::B,
    };
    // Pre-check the caller's mirror before the authoritative record is
    // armed; after this, mirroring cannot fail.
    if boot_state.pending().is_some() {
        return Err(InstallError::BootControl(boot_control::Error::AlreadyPending));
    }
    if boot_state.confirmed() == candidate {
        return Err(InstallError::BootControl(boot_control::Error::SameSlot));
    }
    if tries == 0 || tries > boot_control::MAX_TRIES {
        return Err(InstallError::BootControl(boot_control::Error::BadTries));
    }
    let staged =
        stage_ab::stage_with_tries(dev, active, verified.sequence, tries, &mut components)
            .map_err(InstallError::Stage)?;
    boot_state
        .stage(candidate, tries)
        .map_err(InstallError::BootControl)?;
    Ok(KernelStaged {
        target: staged.target,
        generation: staged.generation,
        sequence: verified.sequence,
    })
}
