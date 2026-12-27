//! WP16.8 — «просьба -> проверенное обновление»: чистый автомат конвейера
//! внешней сборки. Без живого CI, без подписи помощником, без записи куда
//! бы то ни было: модуль только связывает и проверяет.
//!
//! Цепочка привязок, каждая проверяется до установки:
//!   запрос (базовая ревизия + SHA-256 diff из WP16.7 + список файлов)
//!     -> request_digest (канонический манифест, он же уходит в транспорт)
//!   артефакт внешней сборки (claim: request/base/diff/result revision,
//!     SHA-256 и размер артефакта) сверяется с фактическими байтами
//!   отчёт тестов привязан к request_digest + artifact_digest; красный
//!     (failed > 0), пустой (passed == 0) или со SKIP отчёт блокирует
//!     установку — SKIP не PASS, пороги не ослабляются
//!   для ядра обязательна подпись: только проверка существующим WP16.2
//!     (`release::verify_package`); [`SignatureEvidence`] нельзя создать
//!     иначе, чем из `VerifiedRelease`, и она привязана к result revision
//!     claim-а. Помощник не подписывает и не публикует: в модуле нет ни
//!     одного пути подписи, только verify-сторона WP16.2.
//!   показ пользователю ([`Presentation`]) и отдельное подтверждение
//!     именно того artifact_digest, который был показан; отмена до
//!     установки блокирует её, после установки — только откат.
//!
//! Честные ограничения среза: транспорта внешней сборки и живого CI здесь
//! нет (интерфейс — в userland, нет транспорта = отказ до отправки);
//! формат подписи приложения не существует, поэтому приложение ставится
//! по хэшу+тестам+подтверждению в пользовательский каталог, и
//! [`Presentation::signature_sequence`] честно `None` — пользователь видит
//! «без подписи» до подтверждения. Подпись приложения и боевой ключ
//! выпуска — решения владельца, как и в WP16.2.

use crate::release::{ComponentInfo, VerifiedRelease, sha256};

pub const MAX_FILES: usize = 16;
pub const MAX_PATH: usize = 64;
pub const MAX_TARGET: usize = 32;
/// Верхняя граница закодированного манифеста запроса.
pub const MAX_MANIFEST_BYTES: usize = 2048;
const DOMAIN: &[u8] = b"QAH-BUILD-REQUEST-V1\0";
const MAGIC: &[u8; 8] = b"QAHBRQ01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Application,
    Kernel,
}
impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Application => "application",
            Self::Kernel => "kernel",
        }
    }
    fn wire(self) -> u8 {
        match self {
            Self::Application => 1,
            Self::Kernel => 2,
        }
    }
    fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Application),
            2 => Some(Self::Kernel),
            _ => None,
        }
    }
}

/// Один изменённый файл diff-а WP16.7: чистый относительный путь, хэш и
/// размер нового содержимого (для удаления — нулевой хэш и размер).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileChange {
    path: [u8; MAX_PATH],
    path_len: u8,
    pub new_digest: [u8; 32],
    pub new_size: u32,
    pub deleted: bool,
}

impl FileChange {
    pub fn new(path: &str, new_digest: [u8; 32], new_size: u32) -> Result<Self, Error> {
        Self::build(path, new_digest, new_size, false)
    }
    pub fn deleted(path: &str) -> Result<Self, Error> {
        Self::build(path, [0; 32], 0, true)
    }
    fn build(path: &str, new_digest: [u8; 32], new_size: u32, deleted: bool) -> Result<Self, Error> {
        validate_rel(path)?;
        if deleted != (new_digest == [0; 32] && new_size == 0) {
            return Err(Error::BadRequest);
        }
        let mut buf = [0u8; MAX_PATH];
        buf[..path.len()].copy_from_slice(path.as_bytes());
        Ok(Self {
            path: buf,
            path_len: path.len() as u8,
            new_digest,
            new_size,
            deleted,
        })
    }
    pub fn path(&self) -> &str {
        core::str::from_utf8(&self.path[..usize::from(self.path_len)]).unwrap_or("")
    }
}

/// Те же правила, что WP16.7 `validate_rel`: без абсолютных путей,
/// `.`/`..`/пустых компонентов, обратных слэшей и управляющих символов.
fn validate_rel(path: &str) -> Result<(), Error> {
    if path.is_empty() || path.len() > MAX_PATH || path.starts_with('/') {
        return Err(Error::BadPath);
    }
    let mut depth = 0;
    for comp in path.split('/') {
        depth += 1;
        if depth > 8
            || comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.chars().any(|c| c < ' ' || c == '\\' || c == ':')
        {
            return Err(Error::BadPath);
        }
    }
    Ok(())
}

/// Манифест запроса внешней сборки: что именно собирать и из чего.
/// `base_revision` — ревизия, на которую ложится diff (20 байт, как
/// source_revision WP16.2); `base_fingerprint` — отпечаток базы WP16.7;
/// `diff_digest` — SHA-256 текста diff-а, который видел пользователь.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BuildRequest {
    pub kind: Kind,
    pub base_revision: [u8; 20],
    pub base_fingerprint: u64,
    pub diff_digest: [u8; 32],
    target: [u8; MAX_TARGET],
    target_len: u8,
    files: [Option<FileChange>; MAX_FILES],
    file_count: usize,
}

impl BuildRequest {
    /// `target` — имя приложения для Kind::Application (одиночный чистый
    /// компонент), для ядра пустая строка. Файлы обязаны идти в строго
    /// возрастающем порядке путей: манифест каноничен, дубли запрещены.
    pub fn new(
        kind: Kind,
        base_revision: [u8; 20],
        base_fingerprint: u64,
        diff_digest: [u8; 32],
        target: &str,
        files: &[FileChange],
    ) -> Result<Self, Error> {
        if base_revision == [0; 20] || diff_digest == [0; 32] {
            return Err(Error::BadRequest);
        }
        match kind {
            Kind::Application => {
                if target.is_empty()
                    || target.len() > MAX_TARGET
                    || target.contains('/')
                    || target == "."
                    || target == ".."
                    || target.chars().any(|c| c < ' ' || c == '\\' || c == ':')
                {
                    return Err(Error::BadPath);
                }
            }
            Kind::Kernel => {
                if !target.is_empty() {
                    return Err(Error::BadRequest);
                }
            }
        }
        if files.is_empty() || files.len() > MAX_FILES {
            return Err(Error::BadRequest);
        }
        for pair in files.windows(2) {
            if pair[0].path() >= pair[1].path() {
                return Err(Error::BadRequest);
            }
        }
        let mut stored = [None; MAX_FILES];
        for (slot, f) in stored.iter_mut().zip(files) {
            *slot = Some(*f);
        }
        let mut target_buf = [0u8; MAX_TARGET];
        target_buf[..target.len()].copy_from_slice(target.as_bytes());
        Ok(Self {
            kind,
            base_revision,
            base_fingerprint,
            diff_digest,
            target: target_buf,
            target_len: target.len() as u8,
            files: stored,
            file_count: files.len(),
        })
    }

    pub fn target(&self) -> &str {
        core::str::from_utf8(&self.target[..usize::from(self.target_len)]).unwrap_or("")
    }
    pub fn files(&self) -> impl Iterator<Item = &FileChange> {
        self.files[..self.file_count].iter().flatten()
    }
    pub fn file_count(&self) -> usize {
        self.file_count
    }

    /// Каноническая кодировка манифеста: именно эти байты уходят в
    /// транспорт внешней сборки и именно они хэшируются в request_digest.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut w = Writer { out, at: 0 };
        w.bytes(MAGIC)?;
        w.u8(self.kind.wire())?;
        w.bytes(&self.base_revision)?;
        w.bytes(&self.base_fingerprint.to_le_bytes())?;
        w.bytes(&self.diff_digest)?;
        w.u8(self.target_len)?;
        w.bytes(&self.target[..usize::from(self.target_len)])?;
        w.u8(self.file_count as u8)?;
        for f in self.files() {
            w.u8(f.path_len)?;
            w.bytes(&f.path[..usize::from(f.path_len)])?;
            w.u8(u8::from(f.deleted))?;
            w.bytes(&f.new_digest)?;
            w.bytes(&f.new_size.to_le_bytes())?;
        }
        Ok(w.at)
    }

    /// Строгий разбор манифеста на стороне сборщика: лишние байты,
    /// неканонический порядок и грязные пути — отказ.
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let mut r = Reader { raw, at: 0 };
        if r.take::<8>()? != *MAGIC {
            return Err(Error::BadManifest);
        }
        let kind = Kind::from_wire(r.u8()?).ok_or(Error::BadManifest)?;
        let base_revision = r.take::<20>()?;
        let base_fingerprint = u64::from_le_bytes(r.take::<8>()?);
        let diff_digest = r.take::<32>()?;
        let target_len = usize::from(r.u8()?);
        if target_len > MAX_TARGET {
            return Err(Error::BadManifest);
        }
        let target = core::str::from_utf8(r.slice(target_len)?).map_err(|_| Error::BadManifest)?;
        let count = usize::from(r.u8()?);
        if count == 0 || count > MAX_FILES {
            return Err(Error::BadManifest);
        }
        let mut files = [None; MAX_FILES];
        for slot in files.iter_mut().take(count) {
            let path_len = usize::from(r.u8()?);
            if path_len == 0 || path_len > MAX_PATH {
                return Err(Error::BadManifest);
            }
            let path = core::str::from_utf8(r.slice(path_len)?).map_err(|_| Error::BadManifest)?;
            let deleted = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::BadManifest),
            };
            let digest = r.take::<32>()?;
            let size = u32::from_le_bytes(r.take::<4>()?);
            *slot = Some(if deleted {
                if digest != [0; 32] || size != 0 {
                    return Err(Error::BadManifest);
                }
                FileChange::deleted(path)?
            } else {
                FileChange::new(path, digest, size)?
            });
        }
        if r.at != raw.len() {
            return Err(Error::BadManifest);
        }
        let list: [FileChange; MAX_FILES] =
            core::array::from_fn(|i| files[i].unwrap_or_else(|| FileChange::deleted("x").unwrap()));
        Self::new(kind, base_revision, base_fingerprint, diff_digest, target, &list[..count])
            .map_err(|_| Error::BadManifest)
    }

    /// Привязка запроса: SHA-256 домена и канонического манифеста.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = [0u8; MAX_MANIFEST_BYTES];
        let n = self.encode(&mut buf).expect("manifest fits MAX_MANIFEST_BYTES");
        let mut msg = [0u8; DOMAIN.len() + MAX_MANIFEST_BYTES];
        msg[..DOMAIN.len()].copy_from_slice(DOMAIN);
        msg[DOMAIN.len()..DOMAIN.len() + n].copy_from_slice(&buf[..n]);
        sha256(&msg[..DOMAIN.len() + n]).expect("bounded input")
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}
impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        let end = self.at.checked_add(b.len()).ok_or(Error::BadManifest)?;
        let dst = self.out.get_mut(self.at..end).ok_or(Error::BadManifest)?;
        dst.copy_from_slice(b);
        self.at = end;
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.bytes(&[v])
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn slice(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::BadManifest)?;
        let s = self.raw.get(self.at..end).ok_or(Error::BadManifest)?;
        self.at = end;
        Ok(s)
    }
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.slice(N)?.try_into().map_err(|_| Error::BadManifest)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take::<1>()?[0])
    }
}

/// Что внешняя сборка утверждает о результате. Ни одно поле не доверяется:
/// всё сверяется с запросом и фактическими байтами артефакта.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactClaim {
    pub request_digest: [u8; 32],
    pub base_revision: [u8; 20],
    pub diff_digest: [u8; 32],
    /// Ревизия, получившаяся после применения diff к базе.
    pub result_revision: [u8; 20],
    pub artifact_digest: [u8; 32],
    pub artifact_size: u64,
    pub kind: Kind,
}

/// Отчёт тестов внешней сборки, привязанный к запросу и артефакту.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TestReport {
    pub request_digest: [u8; 32],
    pub artifact_digest: [u8; 32],
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
}
impl TestReport {
    /// Зелёный — только реальные PASS: ни одного FAIL, ни одного SKIP
    /// (SKIP не PASS) и хотя бы один пройденный тест.
    pub fn is_green(&self) -> bool {
        self.failed == 0 && self.skipped == 0 && self.passed > 0
    }
}

/// Доказательство подписи ядра. Создаётся только из уже проверенного
/// WP16.2 пакета и только если его source_revision равен result revision
/// claim-а: подпись привязана к той же ревизии, что и артефакт.
#[derive(Clone, Copy, Debug)]
pub struct SignatureEvidence {
    sequence: u64,
    manifest_digest: [u8; 32],
    components: [ComponentInfo; 3],
}
impl SignatureEvidence {
    pub fn from_verified_release(
        verified: &VerifiedRelease,
        claim: &ArtifactClaim,
    ) -> Result<Self, Error> {
        if claim.kind != Kind::Kernel || verified.source_revision != claim.result_revision {
            return Err(Error::SignatureBinding);
        }
        Ok(Self {
            sequence: verified.sequence,
            manifest_digest: verified.manifest_digest,
            components: verified.components,
        })
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }
    /// Компоненты подписанного манифеста — вход WP16.3 stage-ab.
    pub fn components(&self) -> [ComponentInfo; 3] {
        self.components
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockReason {
    BindingMismatch,
    ArtifactHashMismatch,
    RedTests,
    MissingSignature,
    InstallFailed,
}
impl BlockReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::BindingMismatch => "diff/revision/artifact binding mismatch",
            Self::ArtifactHashMismatch => "artifact hash mismatch",
            Self::RedTests => "red or incomplete test report",
            Self::MissingSignature => "kernel artifact without verified WP16.2 signature",
            Self::InstallFailed => "install failed; previous version kept",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Draft,
    Requested,
    Verified,
    Presented,
    Confirmed,
    Installing,
    /// Приложение установлено и перезапущено.
    Installed,
    /// Ядро записано в неактивный слот, пробная загрузка вооружена.
    Staged,
    RolledBack,
    Cancelled,
    Blocked(BlockReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadPath,
    BadRequest,
    BadManifest,
    WrongPhase,
    Blocked(BlockReason),
    /// Подтверждён не тот артефакт, который показывали.
    ConfirmMismatch,
    SignatureBinding,
    Cancelled,
}
impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::BadPath => "path is not a clean relative path; refused",
            Self::BadRequest => "build request is invalid; refused",
            Self::BadManifest => "build request manifest is malformed; refused",
            Self::WrongPhase => "pipeline step out of order; refused",
            Self::Blocked(r) => r.label(),
            Self::ConfirmMismatch => "confirmation does not match the presented artifact; refused",
            Self::SignatureBinding => "signed package revision does not match the artifact claim; refused",
            Self::Cancelled => "cancelled by user; install blocked",
        }
    }
}

/// То, что показывается пользователю до отдельного подтверждения:
/// diff, ревизии, артефакт, тесты и честный статус подписи.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Presentation {
    pub kind: Kind,
    pub base_revision: [u8; 20],
    pub result_revision: [u8; 20],
    pub diff_digest: [u8; 32],
    pub artifact_digest: [u8; 32],
    pub artifact_size: u64,
    pub file_count: usize,
    pub tests_passed: u32,
    /// `Some(sequence)` — подпись WP16.2 проверена; `None` — артефакт
    /// без подписи (приложение), пользователь видит это до подтверждения.
    pub signature_sequence: Option<u64>,
}

/// Разрешение на установку. Поля приватны: создать может только автомат
/// после показа и подтверждения; установщик обязан перепроверить хэш
/// байтов по `artifact_digest` при записи (TOCTOU, как в WP16.2/16.3).
#[derive(Clone, Copy, Debug)]
pub struct InstallPermit {
    kind: Kind,
    artifact_digest: [u8; 32],
    evidence: Option<SignatureEvidence>,
}
impl InstallPermit {
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn artifact_digest(&self) -> [u8; 32] {
        self.artifact_digest
    }
    pub fn evidence(&self) -> Option<SignatureEvidence> {
        self.evidence
    }
}

pub struct Pipeline {
    request: BuildRequest,
    phase: Phase,
    claim: Option<ArtifactClaim>,
    report: Option<TestReport>,
    evidence: Option<SignatureEvidence>,
}

impl Pipeline {
    pub fn new(request: BuildRequest) -> Self {
        Self {
            request,
            phase: Phase::Draft,
            claim: None,
            report: None,
            evidence: None,
        }
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub fn request(&self) -> &BuildRequest {
        &self.request
    }

    /// Транспорт принял запрос. Вызывающий обязан сначала проверить, что
    /// транспорт вообще есть: нет транспорта — отказ до отправки, фаза
    /// остаётся Draft (это проверяет userland-драйвер).
    pub fn mark_sent(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Draft {
            return Err(Error::WrongPhase);
        }
        self.phase = Phase::Requested;
        Ok(())
    }

    /// Приём артефакта: привязка diff/ревизия/артефакт, фактический хэш и
    /// размер, зелёный отчёт, для ядра — подпись WP16.2. Любое
    /// несоответствие блокирует конвейер терминально: установка из этого
    /// конвейера невозможна, нужен новый запрос.
    pub fn accept_artifact(
        &mut self,
        claim: ArtifactClaim,
        report: TestReport,
        actual_digest: [u8; 32],
        actual_size: u64,
        evidence: Option<SignatureEvidence>,
    ) -> Result<(), Error> {
        if self.phase == Phase::Cancelled {
            return Err(Error::Cancelled);
        }
        if self.phase != Phase::Requested {
            return Err(Error::WrongPhase);
        }
        let block = |p: &mut Self, r: BlockReason| {
            p.phase = Phase::Blocked(r);
            Err(Error::Blocked(r))
        };
        if claim.request_digest != self.request.digest()
            || claim.base_revision != self.request.base_revision
            || claim.diff_digest != self.request.diff_digest
            || claim.kind != self.request.kind
            || claim.result_revision == [0; 20]
            || report.request_digest != claim.request_digest
            || report.artifact_digest != claim.artifact_digest
        {
            return block(self, BlockReason::BindingMismatch);
        }
        if actual_digest != claim.artifact_digest
            || actual_size != claim.artifact_size
            || actual_size == 0
        {
            return block(self, BlockReason::ArtifactHashMismatch);
        }
        if !report.is_green() {
            return block(self, BlockReason::RedTests);
        }
        if self.request.kind == Kind::Kernel && evidence.is_none() {
            return block(self, BlockReason::MissingSignature);
        }
        self.claim = Some(claim);
        self.report = Some(report);
        self.evidence = evidence;
        self.phase = Phase::Verified;
        Ok(())
    }

    /// Показ пользователю. Только после всех проверок приёма.
    pub fn present(&mut self) -> Result<Presentation, Error> {
        if self.phase != Phase::Verified {
            return Err(Error::WrongPhase);
        }
        let claim = self.claim.expect("verified implies claim");
        let report = self.report.expect("verified implies report");
        self.phase = Phase::Presented;
        Ok(Presentation {
            kind: self.request.kind,
            base_revision: self.request.base_revision,
            result_revision: claim.result_revision,
            diff_digest: self.request.diff_digest,
            artifact_digest: claim.artifact_digest,
            artifact_size: claim.artifact_size,
            file_count: self.request.file_count(),
            tests_passed: report.passed,
            signature_sequence: self.evidence.map(|e| e.sequence()),
        })
    }

    /// Отдельное подтверждение: пользователь подтверждает именно тот
    /// artifact_digest, который ему показали. Несовпадение — отказ без
    /// блокировки (можно отменить или подтвердить верно).
    pub fn confirm(&mut self, seen_artifact_digest: [u8; 32]) -> Result<(), Error> {
        if self.phase == Phase::Cancelled {
            return Err(Error::Cancelled);
        }
        if self.phase != Phase::Presented {
            return Err(Error::WrongPhase);
        }
        if self.claim.expect("presented implies claim").artifact_digest != seen_artifact_digest {
            return Err(Error::ConfirmMismatch);
        }
        self.phase = Phase::Confirmed;
        Ok(())
    }

    /// Отмена до установки блокирует её. После установки/стейджа отмена
    /// невозможна — только откат.
    pub fn cancel(&mut self) -> Result<(), Error> {
        match self.phase {
            Phase::Draft
            | Phase::Requested
            | Phase::Verified
            | Phase::Presented
            | Phase::Confirmed => {
                self.phase = Phase::Cancelled;
                Ok(())
            }
            _ => Err(Error::WrongPhase),
        }
    }

    pub fn begin_install(&mut self) -> Result<InstallPermit, Error> {
        if self.phase == Phase::Cancelled {
            return Err(Error::Cancelled);
        }
        if self.phase != Phase::Confirmed {
            return Err(Error::WrongPhase);
        }
        self.phase = Phase::Installing;
        Ok(InstallPermit {
            kind: self.request.kind,
            artifact_digest: self.claim.expect("confirmed implies claim").artifact_digest,
            evidence: self.evidence,
        })
    }

    /// Установщик отчитался. Успех приложения — Installed (перезапуск без
    /// перезагрузки), ядра — Staged (активация при следующей загрузке,
    /// подтверждение/откат WP16.4). Сбой — Blocked, прежняя версия цела
    /// (это обязанность установщика, см. userland).
    pub fn finish_install(&mut self, ok: bool) -> Result<Phase, Error> {
        if self.phase != Phase::Installing {
            return Err(Error::WrongPhase);
        }
        self.phase = if !ok {
            Phase::Blocked(BlockReason::InstallFailed)
        } else {
            match self.request.kind {
                Kind::Application => Phase::Installed,
                Kind::Kernel => Phase::Staged,
            }
        };
        Ok(self.phase)
    }

    /// Откат после установки/стейджа выполнен установщиком (приложение —
    /// возврат прежних байтов, ядро — WP16.4 manual rollback); данные
    /// пользователя установщик не трогает.
    pub fn mark_rolled_back(&mut self) -> Result<(), Error> {
        match self.phase {
            Phase::Installed | Phase::Staged => {
                self.phase = Phase::RolledBack;
                Ok(())
            }
            _ => Err(Error::WrongPhase),
        }
    }
}
