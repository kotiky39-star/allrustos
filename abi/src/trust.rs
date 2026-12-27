//! WP16.5.4: интерфейсы доверия — корневой бандл, доверенное время,
//! энтропия и единый гейт перед TLS. PARTIAL: интерфейсы и отказы
//! готовы, боевых источников в ОС НЕТ и модуль их не имитирует.
//!
//! Что здесь есть:
//! * формат бандла корней `QAHROOTS` v1 (парсер + энкодер в буфер
//!   вызывающего): метаданные, SHA-256-отпечатки, лимиты, канонический
//!   порядок, проверка каждого корня как самоподписанного CA. Боевой
//!   бандл в код/образ НЕ вложен: источник корней (Mozilla/CCADB,
//!   ручной набор, подпись бандла ключом выпуска и т.п.) — решение
//!   Максима. Трейлер бандла — SHA-256 целостности: ловит порчу и
//!   усечение, но НЕ аутентифицирует источник; доверять бандлу можно
//!   только если канал его доставки доверенный (решение Максима).
//!   Тестовый бандл существует только в хост-тестах из фикстур 16.5.3.
//! * интерфейс доверенного времени: источник обязан назвать себя и
//!   неопределённость; недостоверный источник (голый RTC: ставится
//!   кем угодно, не аутентифицирован) гейт отклоняет ДО любых байтов
//!   TLS. Монотонная защита от отката/прыжка — [`MonotonicGuard`].
//!   Политика (NTP/NTS, ручное подтверждение, нижняя граница сборки,
//!   допустимая неопределённость) — решение Максима.
//! * интерфейс энтропии с честной оценкой качества. Факт на сегодня:
//!   в ядре есть RDRAND/RDSEED только для канарейки (WP10.5) и ASLR
//!   (WP10.2); virtio-rng драйвера нет, getrandom-сисколла нет,
//!   userland доступа к аппаратной случайности не имеет, CSPRNG-пула
//!   с reseeding/health-тестами/защитой от снапшотов ВМ нет. Поэтому
//!   в госте энтропии для TLS пока нет, и гейт честно отказывает.
//!   RDRAND сам по себе — кондиционированный DRBG и при доверенном CPU
//!   мог бы быть достаточным входом CSPRNG, RDSEED — сырой источник
//!   энтропии; но выдавать нынешнее «канарейка взяла rdrand» за
//!   готовый TLS-CSPRNG нельзя: нет пула, нет интерфейса в userland,
//!   нет оценки в QEMU/TCG (там инструкция эмулируется хостом) и на
//!   реальном железе Максима. Качество ниже [`EntropyQuality::
//!   HardwareDrbg`] гейт отклоняет; TSC-микс — никогда.
//! * [`authorize`] — единая предпроверка: нет бандла / бандл просрочен
//!   / время недостоверно или слишком неопределённо / энтропия слабая
//!   => отказ до касания транспорта, т.е. до ClientHello и тем более
//!   до прикладных данных и ключа помощника.

use crate::crypto::{ct_eq, sha256, Digest};
use crate::tls13::RandomSource;
use crate::x509::{self, TrustStore};

// ---------------------------------------------------------------------
// Корневой бандл QAHROOTS v1.
//
// Раскладка (все целые little-endian):
//   header: magic "QAHROOTS" (8) | version u16 = 1 | count u16 |
//           created_unix i64 | expires_unix i64 | bundle_id [u8;16]
//   entry*: fingerprint [u8;32] = SHA-256(DER) |
//           not_before i64 | not_after i64 (копия validity корня) |
//           der_len u32 | label_len u8 | reserved [u8;3] = 0 |
//           label (печатный ASCII, 1..=64) | DER корня
//   trailer: SHA-256 всех предшествующих байтов (целостность, не подпись)
// Каноничность: отпечатки строго возрастают (дубли и перестановки —
// отказ), reserved нули, хвостовых байтов нет. Каждый корень обязан
// парситься профилем 16.5.3, быть CA (basicConstraints cA=true),
// самоподписанным (subject == issuer и подпись сходится своим ключом),
// keyUsage при наличии — с keyCertSign, extKeyUsage при наличии —
// с serverAuth; метаданные сроков обязаны совпадать с сертификатом.
// ---------------------------------------------------------------------

pub const BUNDLE_MAGIC: &[u8; 8] = b"QAHROOTS";
pub const BUNDLE_VERSION: u16 = 1;
/// Потолок размера бандла целиком.
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
/// Потолок числа корней (реальные наборы — сотни; x509 MAX_ROOTS=512).
pub const MAX_BUNDLE_ROOTS: usize = 256;
pub const MAX_LABEL: usize = 64;
/// Потолок срока жизни бандла: просроченный набор корней не должен
/// молча жить вечно; продление — новый бандл от источника Максима.
pub const MAX_BUNDLE_LIFETIME_SECS: i64 = 3660 * 86_400;
const HEADER_LEN: usize = 8 + 2 + 2 + 8 + 8 + 16;
const ENTRY_FIXED: usize = 32 + 8 + 8 + 4 + 1 + 3;
const TRAILER_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError {
    TooLarge,
    Truncated,
    BadMagic,
    BadVersion,
    /// count = 0: пустой бандл — не «доверять всем», а ошибка формата;
    /// отсутствие бандла гейт различает отдельно (NoRoots).
    Empty,
    TooManyRoots,
    BadLifetime,
    /// Трейлер целостности не сошёлся (порча/усечение/подмена байтов).
    Integrity,
    TrailingBytes,
    BadLabel,
    BadReserved,
    /// Отпечатки не строго возрастают: дубль или неканоничный порядок.
    NotCanonical,
    FingerprintMismatch,
    /// DER не парсится профилем 16.5.3 или больше MAX_DER.
    BadRoot,
    /// Не CA / нет basicConstraints / KU без keyCertSign / EKU без serverAuth.
    NotCa,
    /// subject != issuer или подпись не сходится своим ключом.
    NotSelfSigned,
    /// Метаданные сроков не совпадают с validity сертификата.
    MetadataMismatch,
}

impl BundleError {
    pub fn label(self) -> &'static str {
        match self {
            Self::TooLarge => "bundle-too-large",
            Self::Truncated => "bundle-truncated",
            Self::BadMagic => "bundle-bad-magic",
            Self::BadVersion => "bundle-bad-version",
            Self::Empty => "bundle-empty",
            Self::TooManyRoots => "bundle-too-many-roots",
            Self::BadLifetime => "bundle-bad-lifetime",
            Self::Integrity => "bundle-integrity",
            Self::TrailingBytes => "bundle-trailing-bytes",
            Self::BadLabel => "bundle-bad-label",
            Self::BadReserved => "bundle-bad-reserved",
            Self::NotCanonical => "bundle-not-canonical",
            Self::FingerprintMismatch => "bundle-fingerprint-mismatch",
            Self::BadRoot => "bundle-bad-root",
            Self::NotCa => "bundle-root-not-ca",
            Self::NotSelfSigned => "bundle-root-not-self-signed",
            Self::MetadataMismatch => "bundle-metadata-mismatch",
        }
    }
}

/// Один корень бандла (заимствованные срезы, без alloc).
#[derive(Clone, Copy, Debug)]
pub struct RootEntry<'a> {
    pub fingerprint: Digest,
    pub not_before: i64,
    pub not_after: i64,
    pub label: &'a [u8],
    pub der: &'a [u8],
}

/// Проверенный бандл корней. Конструктор — только [`RootBundle::parse`]
/// (или энкодер, который в конце парсит свой результат): непроверенный
/// набор байтов типом не выразить.
#[derive(Clone, Copy, Debug)]
pub struct RootBundle<'a> {
    bytes: &'a [u8],
    created_unix: i64,
    expires_unix: i64,
    bundle_id: [u8; 16],
    count: usize,
}

fn rd_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn rd_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn rd_i64(b: &[u8], at: usize) -> i64 {
    i64::from_le_bytes(b[at..at + 8].try_into().expect("8"))
}

impl<'a> RootBundle<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BundleError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(BundleError::TooLarge);
        }
        if bytes.len() < HEADER_LEN + TRAILER_LEN {
            return Err(BundleError::Truncated);
        }
        if &bytes[..8] != BUNDLE_MAGIC {
            return Err(BundleError::BadMagic);
        }
        if rd_u16(bytes, 8) != BUNDLE_VERSION {
            return Err(BundleError::BadVersion);
        }
        let count = usize::from(rd_u16(bytes, 10));
        if count == 0 {
            return Err(BundleError::Empty);
        }
        if count > MAX_BUNDLE_ROOTS {
            return Err(BundleError::TooManyRoots);
        }
        let created_unix = rd_i64(bytes, 12);
        let expires_unix = rd_i64(bytes, 20);
        if created_unix <= 0
            || expires_unix <= created_unix
            || expires_unix - created_unix > MAX_BUNDLE_LIFETIME_SECS
        {
            return Err(BundleError::BadLifetime);
        }
        let mut bundle_id = [0u8; 16];
        bundle_id.copy_from_slice(&bytes[28..44]);
        // Целостность до разбора записей: битый бандл не разбираем.
        let (body, trailer) = bytes.split_at(bytes.len() - TRAILER_LEN);
        let digest = sha256(body).ok_or(BundleError::TooLarge)?;
        if !ct_eq(&digest, trailer) {
            return Err(BundleError::Integrity);
        }
        let bundle = Self {
            bytes,
            created_unix,
            expires_unix,
            bundle_id,
            count,
        };
        // Полная проверка каждой записи при парсинге: позже for_each_root
        // не должен встречать сюрпризов.
        let mut seen = 0usize;
        let mut prev: Option<Digest> = None;
        let mut err = None;
        bundle.walk(&mut |entry| {
            seen += 1;
            if let Some(p) = prev
                && entry.fingerprint <= p
            {
                err = Some(BundleError::NotCanonical);
                return false;
            }
            prev = Some(entry.fingerprint);
            if let Err(e) = check_root(&entry) {
                err = Some(e);
                return false;
            }
            true
        })?;
        if let Some(e) = err {
            return Err(e);
        }
        if seen != count {
            return Err(BundleError::Truncated);
        }
        Ok(bundle)
    }

    /// Обход записей с проверкой границ; `visit` false — ранняя остановка.
    fn walk(&self, visit: &mut dyn FnMut(RootEntry<'a>) -> bool) -> Result<(), BundleError> {
        let body_end = self.bytes.len() - TRAILER_LEN;
        let mut at = HEADER_LEN;
        for _ in 0..self.count {
            if at + ENTRY_FIXED > body_end {
                return Err(BundleError::Truncated);
            }
            let b = self.bytes;
            let mut fingerprint = [0u8; 32];
            fingerprint.copy_from_slice(&b[at..at + 32]);
            let not_before = rd_i64(b, at + 32);
            let not_after = rd_i64(b, at + 40);
            let der_len = rd_u32(b, at + 48) as usize;
            let label_len = usize::from(b[at + 52]);
            if b[at + 53..at + 56] != [0, 0, 0] {
                return Err(BundleError::BadReserved);
            }
            if label_len == 0 || label_len > MAX_LABEL {
                return Err(BundleError::BadLabel);
            }
            if der_len == 0 || der_len > x509::MAX_DER {
                return Err(BundleError::BadRoot);
            }
            let label_at = at + ENTRY_FIXED;
            let der_at = label_at + label_len;
            let end = der_at.checked_add(der_len).ok_or(BundleError::Truncated)?;
            if end > body_end {
                return Err(BundleError::Truncated);
            }
            let label = &b[label_at..der_at];
            if !label.iter().all(|&c| (0x20..0x7f).contains(&c)) {
                return Err(BundleError::BadLabel);
            }
            let entry = RootEntry {
                fingerprint,
                not_before,
                not_after,
                label,
                der: &b[der_at..end],
            };
            at = end;
            if !visit(entry) {
                return Ok(());
            }
        }
        if at != body_end {
            return Err(BundleError::TrailingBytes);
        }
        Ok(())
    }

    pub fn root_count(&self) -> usize {
        self.count
    }
    pub fn created_unix(&self) -> i64 {
        self.created_unix
    }
    pub fn expires_unix(&self) -> i64 {
        self.expires_unix
    }
    pub fn bundle_id(&self) -> [u8; 16] {
        self.bundle_id
    }
    /// Бандл действителен в момент `now` (включительно по expires).
    pub fn valid_at(&self, now_unix: i64) -> bool {
        now_unix >= self.created_unix && now_unix <= self.expires_unix
    }
    /// Запись по индексу (O(n) обход; диагностика, не горячий путь).
    pub fn entry(&self, index: usize) -> Option<RootEntry<'a>> {
        let mut found = None;
        let mut i = 0usize;
        let _ = self.walk(&mut |entry| {
            if i == index {
                found = Some(entry);
                return false;
            }
            i += 1;
            true
        });
        found
    }
    pub fn contains_fingerprint(&self, fingerprint: &Digest) -> bool {
        let mut found = false;
        let _ = self.walk(&mut |entry| {
            if ct_eq(&entry.fingerprint, fingerprint) {
                found = true;
                return false;
            }
            true
        });
        found
    }
}

fn check_root(entry: &RootEntry<'_>) -> Result<(), BundleError> {
    let digest = sha256(entry.der).ok_or(BundleError::BadRoot)?;
    if !ct_eq(&digest, &entry.fingerprint) {
        return Err(BundleError::FingerprintMismatch);
    }
    let cert = x509::parse(entry.der).map_err(|_| BundleError::BadRoot)?;
    if entry.not_before != cert.not_before.unix_seconds()
        || entry.not_after != cert.not_after.unix_seconds()
    {
        return Err(BundleError::MetadataMismatch);
    }
    if !cert.has_basic_constraints || !cert.is_ca {
        return Err(BundleError::NotCa);
    }
    if let Some(usage) = cert.key_usage
        && usage & x509::key_usage::KEY_CERT_SIGN == 0
    {
        return Err(BundleError::NotCa);
    }
    if cert.ext_key_usage_server_auth == Some(false) {
        return Err(BundleError::NotCa);
    }
    if cert.subject != cert.issuer || !cert.verify_signature_by(&cert) {
        return Err(BundleError::NotSelfSigned);
    }
    Ok(())
}

impl<'a> TrustStore<'a> for RootBundle<'a> {
    fn for_each_root(&self, visit: &mut dyn FnMut(&'a [u8]) -> bool) {
        let _ = self.walk(&mut |entry| visit(entry.der));
    }
}

/// Вход энкодера: метка + DER корня. Порядок обязан быть каноническим
/// (отпечатки строго возрастают) — энкодер не сортирует молча.
#[derive(Clone, Copy, Debug)]
pub struct RootInput<'a> {
    pub label: &'a [u8],
    pub der: &'a [u8],
}

/// Собрать бандл в буфер вызывающего; возвращает длину. Результат
/// перепроверяется полным парсером: энкодер не может выпустить то,
/// что парсер отклонит. Инструмент для будущего источника корней и
/// тестов; корней внутри нет.
pub fn encode_bundle(
    out: &mut [u8],
    created_unix: i64,
    expires_unix: i64,
    bundle_id: [u8; 16],
    roots: &[RootInput<'_>],
) -> Result<usize, BundleError> {
    if roots.is_empty() {
        return Err(BundleError::Empty);
    }
    if roots.len() > MAX_BUNDLE_ROOTS {
        return Err(BundleError::TooManyRoots);
    }
    let mut total = HEADER_LEN + TRAILER_LEN;
    for root in roots {
        total = total
            .checked_add(ENTRY_FIXED + root.label.len() + root.der.len())
            .ok_or(BundleError::TooLarge)?;
    }
    if total > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    if out.len() < total {
        return Err(BundleError::Truncated);
    }
    out[..8].copy_from_slice(BUNDLE_MAGIC);
    out[8..10].copy_from_slice(&BUNDLE_VERSION.to_le_bytes());
    out[10..12].copy_from_slice(&(roots.len() as u16).to_le_bytes());
    out[12..20].copy_from_slice(&created_unix.to_le_bytes());
    out[20..28].copy_from_slice(&expires_unix.to_le_bytes());
    out[28..44].copy_from_slice(&bundle_id);
    let mut at = HEADER_LEN;
    for root in roots {
        let cert = x509::parse(root.der).map_err(|_| BundleError::BadRoot)?;
        let fingerprint = sha256(root.der).ok_or(BundleError::BadRoot)?;
        out[at..at + 32].copy_from_slice(&fingerprint);
        out[at + 32..at + 40].copy_from_slice(&cert.not_before.unix_seconds().to_le_bytes());
        out[at + 40..at + 48].copy_from_slice(&cert.not_after.unix_seconds().to_le_bytes());
        out[at + 48..at + 52].copy_from_slice(&(root.der.len() as u32).to_le_bytes());
        out[at + 52] = u8::try_from(root.label.len()).map_err(|_| BundleError::BadLabel)?;
        out[at + 53..at + 56].copy_from_slice(&[0, 0, 0]);
        at += ENTRY_FIXED;
        out[at..at + root.label.len()].copy_from_slice(root.label);
        at += root.label.len();
        out[at..at + root.der.len()].copy_from_slice(root.der);
        at += root.der.len();
    }
    let digest = sha256(&out[..at]).ok_or(BundleError::TooLarge)?;
    out[at..at + TRAILER_LEN].copy_from_slice(&digest);
    let len = at + TRAILER_LEN;
    RootBundle::parse(&out[..len])?;
    Ok(len)
}

// ---------------------------------------------------------------------
// Доверенное время.
// ---------------------------------------------------------------------

/// Откуда время. Достоверность — свойство источника, а не значения:
/// «правильная на вид» дата из недостоверного источника не доверяется.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeSource {
    /// Голый CMOS RTC: ставится из BIOS/кем угодно, не аутентифицирован,
    /// в QEMU — время хоста. Для TLS НЕ достоверен сам по себе.
    RtcUnverified,
    /// RTC, сверенный пользователем вручную в этой сессии (политика
    /// Максима: допустимо ли и на какой срок — его решение).
    UserConfirmed,
    /// Аутентифицированная синхронизация (NTS и т.п.; в ОС пока нет).
    AuthenticatedSync,
    /// Нижняя граница из подписанного выпуска/бандла: время не раньше
    /// X. Сама по себе не даёт «сейчас», только отсекает откат в прошлое.
    BuildFloor,
}

impl TimeSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::RtcUnverified => "rtc-unverified",
            Self::UserConfirmed => "user-confirmed",
            Self::AuthenticatedSync => "authenticated-sync",
            Self::BuildFloor => "build-floor",
        }
    }
    /// Достаточно ли источника самого по себе для проверки сроков TLS.
    pub fn is_trusted(self) -> bool {
        matches!(self, Self::UserConfirmed | Self::AuthenticatedSync)
    }
}

/// Момент времени с заявленной неопределённостью: истинное время в
/// `[unix - uncertainty, unix + uncertainty]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedTime {
    pub unix: i64,
    pub uncertainty_secs: u32,
    pub source: TimeSource,
}

impl TrustedTime {
    pub fn new(unix: i64, uncertainty_secs: u32, source: TimeSource) -> Option<Self> {
        // Неположительное время и абсурдная неопределённость — не время.
        if unix <= 0 || uncertainty_secs > 366 * 86_400 {
            return None;
        }
        Some(Self {
            unix,
            uncertainty_secs,
            source,
        })
    }
    pub fn earliest(&self) -> i64 {
        self.unix - i64::from(self.uncertainty_secs)
    }
    pub fn latest(&self) -> i64 {
        self.unix + i64::from(self.uncertainty_secs)
    }
    /// Весь интервал неопределённости внутри окна валидности: при
    /// большой неопределённости «может, ещё не просрочен» — отказ.
    pub fn within_window(&self, not_before: i64, not_after: i64) -> bool {
        self.earliest() >= not_before && self.latest() <= not_after
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeError {
    /// Источника нет (нынешнее состояние гостя).
    Unavailable,
    /// Источник есть, но недостоверен (RTC без подтверждения).
    Untrusted,
    /// Неопределённость выше политики.
    TooUncertain,
    /// Откат/прыжок против монотонной защиты.
    Rollback,
}

impl TimeError {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unavailable => "time-unavailable",
            Self::Untrusted => "time-untrusted",
            Self::TooUncertain => "time-too-uncertain",
            Self::Rollback => "time-rollback",
        }
    }
}

/// Источник доверенного времени вызывающего/ОС.
pub trait TrustedClock {
    fn now(&self) -> Result<TrustedTime, TimeError>;
}

/// Честное «источника нет»: нынешний гость. Не RTC-подмена.
pub struct NoTrustedClock;
impl TrustedClock for NoTrustedClock {
    fn now(&self) -> Result<TrustedTime, TimeError> {
        Err(TimeError::Unavailable)
    }
}

/// Фиксированное время (тесты/стенд; в проде не источник).
#[derive(Clone, Copy, Debug)]
pub struct FixedClock(pub TrustedTime);
impl TrustedClock for FixedClock {
    fn now(&self) -> Result<TrustedTime, TimeError> {
        Ok(self.0)
    }
}

/// Политика времени: параметры решения Максима, не зашитые истины.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimePolicy {
    /// Максимальная допустимая неопределённость, секунды.
    pub max_uncertainty_secs: u32,
    /// Допустимый откат против монотонной защиты сверх неопределённости.
    pub max_rollback_secs: i64,
    /// Допустимый прыжок вперёд сверх прошедшего монотонного времени.
    pub max_forward_jump_secs: i64,
}

impl Default for TimePolicy {
    fn default() -> Self {
        // Консервативный старт до решения Максима: минута
        // неопределённости, откат/прыжок — минуты, не дни.
        Self {
            max_uncertainty_secs: 60,
            max_rollback_secs: 120,
            max_forward_jump_secs: 300,
        }
    }
}

/// Монотонная защита: принятое доверенное время не должно уходить
/// назад или прыгать вперёд быстрее монотонных часов вызывающего.
/// Состояние — у вызывающего (сессия/ОС), не глобал модуля.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonotonicGuard {
    last_unix: Option<i64>,
    last_mono_ms: u64,
}

impl MonotonicGuard {
    pub fn new() -> Self {
        Self::default()
    }
    /// Проверить и, при успехе, запомнить. `mono_ms` — монотонные мс
    /// того же источника, что дедлайны транспорта.
    pub fn check(
        &mut self,
        time: TrustedTime,
        mono_ms: u64,
        policy: &TimePolicy,
    ) -> Result<TrustedTime, TimeError> {
        if !time.source.is_trusted() {
            return Err(TimeError::Untrusted);
        }
        if time.uncertainty_secs > policy.max_uncertainty_secs {
            return Err(TimeError::TooUncertain);
        }
        if let Some(last) = self.last_unix {
            let elapsed_secs = (mono_ms.saturating_sub(self.last_mono_ms) / 1000) as i64;
            let slack = i64::from(time.uncertainty_secs);
            if time.latest() < last - policy.max_rollback_secs - slack {
                return Err(TimeError::Rollback);
            }
            if time.earliest() > last + elapsed_secs + policy.max_forward_jump_secs + slack {
                return Err(TimeError::Rollback);
            }
        }
        // Запоминаем максимум: принятый откат в пределах допуска не
        // должен сдвигать планку вниз для следующего отката.
        self.last_unix = Some(self.last_unix.map_or(time.unix, |last| last.max(time.unix)));
        self.last_mono_ms = mono_ms;
        Ok(time)
    }
    pub fn last_unix(&self) -> Option<i64> {
        self.last_unix
    }
}

/// Гражданские дата/время UTC -> unix с валидацией (для будущего
/// RTC-адаптера: сам перевод не делает RTC достоверным).
pub fn civil_to_unix(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<i64> {
    if !(1970..=9999).contains(&year) || hour >= 24 || minute >= 60 || second >= 60 {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 => 28 + u8::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    let cal = x509::Calendar {
        year,
        month,
        day,
        hour,
        minute,
        second,
    };
    let unix = cal.unix_seconds();
    (unix > 0).then_some(unix)
}

// ---------------------------------------------------------------------
// Энтропия.
// ---------------------------------------------------------------------

/// Честная оценка качества источника. Порядок — по возрастанию;
/// гейт требует не ниже `HardwareDrbg`, и даже он достаточен только
/// как вход CSPRNG при доверенном CPU/гипервизоре (решение Максима).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntropyQuality {
    /// Источника нет (нынешний userland гостя).
    None,
    /// TSC/адреса/миксы: непредсказуемость не доказана, для ключей нет.
    TscMix,
    /// RDRAND: кондиционированный DRBG CPU. В QEMU/TCG эмулируется
    /// хостом; доверия к CPU/гипервизору модуль не устанавливает.
    HardwareDrbg,
    /// RDSEED: сырая энтропия CPU, требует кондиционирования CSPRNG.
    HardwareSeed,
    /// virtio-rng от гипервизора (драйвера в ОС пока нет).
    VirtioRng,
    /// Готовый CSPRNG ОС с reseeding/health (в ОС пока нет).
    OsCsprng,
}

impl EntropyQuality {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TscMix => "tsc-mix-insufficient",
            Self::HardwareDrbg => "rdrand-drbg",
            Self::HardwareSeed => "rdseed-raw",
            Self::VirtioRng => "virtio-rng",
            Self::OsCsprng => "os-csprng",
        }
    }
    pub fn sufficient_for_tls(self) -> bool {
        self >= Self::HardwareDrbg
    }
}

/// Источник энтропии вызывающего/ОС. `fill` false — энтропии нет,
/// замены нет (как `tls13::RandomSource`, но с оценкой качества).
pub trait EntropySource {
    fn quality(&self) -> EntropyQuality;
    fn fill(&mut self, buf: &mut [u8]) -> bool;
}

/// Честное «источника нет»: нынешний userland гостя.
pub struct NoEntropy;
impl EntropySource for NoEntropy {
    fn quality(&self) -> EntropyQuality {
        EntropyQuality::None
    }
    fn fill(&mut self, _buf: &mut [u8]) -> bool {
        false
    }
}

/// Адаптер энтропии в `tls13::RandomSource` с проверками: качество
/// ниже порога — отказ без вызова fill; отказ fill, полностью нулевой
/// или полностью одинаковый вывод (залипший генератор) — отказ.
/// Это health-минимум, не замена CSPRNG-пула.
pub struct CheckedRandom<'a> {
    source: &'a mut dyn EntropySource,
}

impl<'a> CheckedRandom<'a> {
    pub fn new(source: &'a mut dyn EntropySource) -> Self {
        Self { source }
    }
    pub fn quality(&self) -> EntropyQuality {
        self.source.quality()
    }
}

impl RandomSource for CheckedRandom<'_> {
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        if !self.source.quality().sufficient_for_tls() {
            return false;
        }
        if !self.source.fill(buf) {
            return false;
        }
        // Залипший/нулевой генератор: все байты одинаковы при длине >= 16
        // (вероятность честно — пренебрежима, это именно health-check).
        if buf.len() >= 16 && buf.iter().all(|&b| b == buf[0]) {
            buf.fill(0);
            return false;
        }
        true
    }
}

// ---------------------------------------------------------------------
// Единый гейт доверия перед TLS.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Бандла корней нет (источник корней — решение Максима).
    NoRoots,
    /// Бандл просрочен/ещё не вступил в силу по доверенному времени.
    BundleExpired,
    Time(TimeError),
    /// Энтропия ниже порога или отсутствует.
    NoEntropy,
}

impl Refusal {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoRoots => "no trust roots configured (WP16.5.4); nothing sent",
            Self::BundleExpired => "trust root bundle expired (WP16.5.4); nothing sent",
            Self::Time(e) => match e {
                TimeError::Unavailable => "no trusted time configured (WP16.5.4); nothing sent",
                TimeError::Untrusted => "time source is not trusted (WP16.5.4); nothing sent",
                TimeError::TooUncertain => "time uncertainty too large (WP16.5.4); nothing sent",
                TimeError::Rollback => "trusted time rolled back (WP16.5.4); nothing sent",
            },
            Self::NoEntropy => "no sufficient entropy source (WP16.5.4); nothing sent",
        }
    }
}

/// Результат гейта: момент для `tls13::Config::now_unix` и метаданные
/// для диагностики. Сам бандл вызывающий передаёт валидатору отдельно
/// (`X509Validator::from_bundle`) — гейт гарантирует, что он есть,
/// не просрочен, время достоверно и энтропия не ниже порога.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authorized {
    pub now_unix: i64,
    pub uncertainty_secs: u32,
    pub time_source: TimeSource,
    pub root_count: usize,
    pub bundle_id: [u8; 16],
    pub entropy_quality: EntropyQuality,
}

/// Предпроверка доверия ДО касания транспорта. Порядок: корни ->
/// время (источник, неопределённость, монотонность) -> срок бандла
/// (весь интервал неопределённости внутри жизни бандла) -> энтропия.
pub fn authorize(
    bundle: Option<&RootBundle<'_>>,
    clock: &dyn TrustedClock,
    entropy_quality: EntropyQuality,
    policy: &TimePolicy,
    guard: &mut MonotonicGuard,
    mono_ms: u64,
) -> Result<Authorized, Refusal> {
    let bundle = bundle.ok_or(Refusal::NoRoots)?;
    let time = clock.now().map_err(Refusal::Time)?;
    let time = guard.check(time, mono_ms, policy).map_err(Refusal::Time)?;
    if !time.within_window(bundle.created_unix(), bundle.expires_unix()) {
        return Err(Refusal::BundleExpired);
    }
    if !entropy_quality.sufficient_for_tls() {
        return Err(Refusal::NoEntropy);
    }
    Ok(Authorized {
        now_unix: time.unix,
        uncertainty_secs: time.uncertainty_secs,
        time_source: time.source,
        root_count: bundle.root_count(),
        bundle_id: bundle.bundle_id(),
        entropy_quality,
    })
}

/// Диагностика состояния доверия без секретов (shell `trust-status`):
/// только факты наличия/качества, никаких ключей и случайных байтов.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustStatus {
    pub roots_configured: bool,
    pub root_count: usize,
    pub time_source: Option<TimeSource>,
    pub entropy_quality: EntropyQuality,
    /// Гейт сейчас пропустил бы TLS (все три условия выполнены).
    pub gate_open: bool,
}

impl TrustStatus {
    pub fn assess(
        bundle: Option<&RootBundle<'_>>,
        clock: &dyn TrustedClock,
        entropy_quality: EntropyQuality,
        policy: &TimePolicy,
    ) -> Self {
        let time = clock.now().ok();
        let gate_open = bundle.is_some()
            && time.is_some_and(|t| {
                t.source.is_trusted()
                    && t.uncertainty_secs <= policy.max_uncertainty_secs
                    && bundle.is_some_and(|b| t.within_window(b.created_unix(), b.expires_unix()))
            })
            && entropy_quality.sufficient_for_tls();
        Self {
            roots_configured: bundle.is_some(),
            root_count: bundle.map_or(0, RootBundle::root_count),
            time_source: time.map(|t| t.source),
            entropy_quality,
            gate_open,
        }
    }
}
