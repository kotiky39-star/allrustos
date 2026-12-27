//! WP16.5.4: интерфейсы доверия — бандл корней, доверенное время,
//! энтропия, гейт перед TLS. Тестовый бандл собирается только здесь,
//! из публичных фикстур 16.5.3; боевого бандла в коде нет и источник
//! корней — решение Максима. Живой сети здесь нет.

use abi::crypto::sha256;
use abi::tls13::{CertValidator, RandomSource, X509Validator};
use abi::trust::{
    authorize, civil_to_unix, encode_bundle, BundleError, CheckedRandom, EntropyQuality,
    EntropySource, FixedClock, MonotonicGuard, NoEntropy, NoTrustedClock, Refusal, RootBundle,
    RootInput, TimeError, TimePolicy, TimeSource, TrustedClock, TrustedTime, TrustStatus,
};

const NOW: i64 = 1_843_430_400; // 2028-06-01T00:00:00Z
const CREATED: i64 = 1_767_225_600; // 2026-01-01
const EXPIRES: i64 = 2_051_222_400; // 2035-01-01

fn fixture(name: &str) -> Vec<u8> {
    let text = match name {
        "root" => include_str!("fixtures/x509/root.der.b64"),
        "inter" => include_str!("fixtures/x509/inter.der.b64"),
        "leaf" => include_str!("fixtures/x509/leaf.der.b64"),
        "other-root" => include_str!("fixtures/x509/other-root.der.b64"),
        "nonca" => include_str!("fixtures/x509/nonca.der.b64"),
        other => panic!("unknown fixture {other}"),
    };
    unbase64(text)
}

fn unbase64(text: &str) -> Vec<u8> {
    fn value(byte: u8) -> u32 {
        match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let mut acc: u32 = 0;
        for &byte in chunk {
            acc = (acc << 6) | value(byte);
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    out
}

/// Тестовый бандл из заданных корней в каноническом порядке отпечатков.
fn bundle_bytes(roots: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut inputs: Vec<RootInput<'_>> = roots
        .iter()
        .map(|(label, der)| RootInput { label, der })
        .collect();
    inputs.sort_by_key(|r| sha256(r.der).unwrap());
    let mut buf = vec![0u8; 64 * 1024];
    let len = encode_bundle(&mut buf, CREATED, EXPIRES, [7u8; 16], &inputs)
        .expect("test bundle must encode");
    buf.truncate(len);
    buf
}

fn trusted(unix: i64) -> FixedClock {
    FixedClock(TrustedTime::new(unix, 5, TimeSource::AuthenticatedSync).unwrap())
}

#[test]
fn bundle_roundtrip_metadata_and_validator() {
    let (root, other, inter, leaf) = (
        fixture("root"),
        fixture("other-root"),
        fixture("inter"),
        fixture("leaf"),
    );
    let bytes = bundle_bytes(&[(b"test root", &root), (b"other root", &other)]);
    let bundle = RootBundle::parse(&bytes).expect("bundle parses");
    assert_eq!(bundle.root_count(), 2);
    assert_eq!(bundle.created_unix(), CREATED);
    assert_eq!(bundle.expires_unix(), EXPIRES);
    assert_eq!(bundle.bundle_id(), [7u8; 16]);
    assert!(bundle.valid_at(NOW));
    assert!(!bundle.valid_at(EXPIRES + 1));
    assert!(bundle.contains_fingerprint(&sha256(&root).unwrap()));
    let entry = bundle.entry(0).unwrap();
    assert_eq!(entry.fingerprint, sha256(entry.der).unwrap());
    assert!(entry.not_before < NOW && NOW < entry.not_after);
    // Валидатор поверх бандла: настоящая цепочка проходит, чужое имя нет.
    let validator = X509Validator::from_bundle(&bundle);
    let chain: &[&[u8]] = &[&leaf, &inter];
    assert!(validator.validate(chain, "api.example.test", NOW).is_ok());
    assert_eq!(validator.validate(chain, "other.example.test", NOW), Err(()));
}

#[test]
fn bundle_negatives() {
    let root = fixture("root");
    let good = bundle_bytes(&[(b"test root", &root)]);

    // Порча любого байта тела/трейлера — целостность.
    for at in [20usize, 60, good.len() - 1] {
        let mut bad = good.clone();
        bad[at] ^= 1;
        assert_eq!(RootBundle::parse(&bad).unwrap_err(), BundleError::Integrity, "at {at}");
    }
    // Усечение и хвост.
    assert!(RootBundle::parse(&good[..good.len() - 10]).is_err());
    let mut tail = good.clone();
    tail.push(0);
    assert_eq!(RootBundle::parse(&tail).unwrap_err(), BundleError::Integrity);
    // Магия/версия проверяются до целостности.
    let mut bad = good.clone();
    bad[0] = b'X';
    assert_eq!(RootBundle::parse(&bad).unwrap_err(), BundleError::BadMagic);
    let mut bad = good.clone();
    bad[8] = 2;
    assert_eq!(RootBundle::parse(&bad).unwrap_err(), BundleError::BadVersion);
    // Пустой бандл энкодер не выпускает.
    let mut buf = vec![0u8; 1024];
    assert_eq!(
        encode_bundle(&mut buf, CREATED, EXPIRES, [0u8; 16], &[]),
        Err(BundleError::Empty)
    );
    // Дубль корня — неканонично.
    let dup = [
        RootInput { label: b"a", der: &root },
        RootInput { label: b"b", der: &root },
    ];
    let mut buf = vec![0u8; 64 * 1024];
    assert_eq!(
        encode_bundle(&mut buf, CREATED, EXPIRES, [0u8; 16], &dup),
        Err(BundleError::NotCanonical)
    );
    // Не-CA корень (nonca: CA:false, подписан root) в бандл не попадает.
    let nonca = fixture("nonca");
    let inputs = [RootInput { label: b"nonca", der: &nonca }];
    assert!(encode_bundle(&mut buf, CREATED, EXPIRES, [0u8; 16], &inputs).is_err());
    // Срок жизни бандла: expires <= created и абсурдно долгий — отказ.
    let inputs = [RootInput { label: b"r", der: &root }];
    assert_eq!(
        encode_bundle(&mut buf, EXPIRES, CREATED, [0u8; 16], &inputs),
        Err(BundleError::BadLifetime)
    );
    assert_eq!(
        encode_bundle(&mut buf, CREATED, CREATED + 20 * 365 * 86_400, [0u8; 16], &inputs),
        Err(BundleError::BadLifetime)
    );
    // Метка с управляющим символом.
    let inputs = [RootInput { label: b"bad\x01label", der: &root }];
    assert_eq!(
        encode_bundle(&mut buf, CREATED, EXPIRES, [0u8; 16], &inputs),
        Err(BundleError::BadLabel)
    );
}

#[test]
fn bundle_metadata_tamper_with_fixed_trailer_still_refused() {
    // Подмена метаданных с пересчитанным трейлером: целостность сойдётся,
    // но отпечаток/сроки против сертификата — нет.
    let root = fixture("root");
    let mut bytes = bundle_bytes(&[(b"test root", &root)]);
    // not_before первой записи: header 44 + fingerprint 32.
    bytes[44 + 32] ^= 1;
    let digest = sha256(&bytes[..bytes.len() - 32]).unwrap();
    let n = bytes.len();
    bytes[n - 32..].copy_from_slice(&digest);
    assert_eq!(
        RootBundle::parse(&bytes).unwrap_err(),
        BundleError::MetadataMismatch
    );
    // Подмена отпечатка с пересчитанным трейлером.
    let mut bytes = bundle_bytes(&[(b"test root", &root)]);
    bytes[44] ^= 1;
    let digest = sha256(&bytes[..bytes.len() - 32]).unwrap();
    let n = bytes.len();
    bytes[n - 32..].copy_from_slice(&digest);
    assert_eq!(
        RootBundle::parse(&bytes).unwrap_err(),
        BundleError::FingerprintMismatch
    );
}

#[test]
fn trusted_time_sources_and_window() {
    assert!(!TimeSource::RtcUnverified.is_trusted());
    assert!(!TimeSource::BuildFloor.is_trusted());
    assert!(TimeSource::UserConfirmed.is_trusted());
    assert!(TimeSource::AuthenticatedSync.is_trusted());
    assert!(TrustedTime::new(0, 0, TimeSource::AuthenticatedSync).is_none());
    assert!(TrustedTime::new(-5, 0, TimeSource::AuthenticatedSync).is_none());
    let t = TrustedTime::new(NOW, 3600, TimeSource::AuthenticatedSync).unwrap();
    assert!(t.within_window(NOW - 3600, NOW + 3600));
    assert!(!t.within_window(NOW - 3599, NOW + 3600));
    assert_eq!(NoTrustedClock.now().unwrap_err(), TimeError::Unavailable);
    assert_eq!(civil_to_unix(2028, 6, 1, 0, 0, 0), Some(NOW));
    assert_eq!(civil_to_unix(2028, 2, 30, 0, 0, 0), None);
    assert_eq!(civil_to_unix(2028, 13, 1, 0, 0, 0), None);
    assert_eq!(civil_to_unix(1969, 1, 1, 0, 0, 0), None);
}

#[test]
fn monotonic_guard_rollback_and_jump() {
    let policy = TimePolicy::default();
    let mut guard = MonotonicGuard::new();
    let t = |unix| TrustedTime::new(unix, 5, TimeSource::AuthenticatedSync).unwrap();
    assert!(guard.check(t(NOW), 0, &policy).is_ok());
    // Откат на час при прошедших 10 секундах монотонных — отказ.
    assert_eq!(guard.check(t(NOW - 3600), 10_000, &policy), Err(TimeError::Rollback));
    // Планка не сдвинулась вниз: тот же откат снова отказ.
    assert_eq!(guard.check(t(NOW - 3600), 20_000, &policy), Err(TimeError::Rollback));
    // Нормальный ход вперёд.
    assert!(guard.check(t(NOW + 30), 30_000, &policy).is_ok());
    // Прыжок на сутки вперёд за 10 секунд — отказ.
    assert_eq!(
        guard.check(t(NOW + 86_400), 40_000, &policy),
        Err(TimeError::Rollback)
    );
    // RTC и большая неопределённость отклоняются до монотонности.
    let rtc = TrustedTime::new(NOW + 40, 5, TimeSource::RtcUnverified).unwrap();
    assert_eq!(guard.check(rtc, 50_000, &policy), Err(TimeError::Untrusted));
    let fuzzy = TrustedTime::new(NOW + 40, 3600, TimeSource::AuthenticatedSync).unwrap();
    assert_eq!(guard.check(fuzzy, 50_000, &policy), Err(TimeError::TooUncertain));
}

struct FakeEntropy {
    quality: EntropyQuality,
    byte: u8,
    fail: bool,
    fills: usize,
}
impl EntropySource for FakeEntropy {
    fn quality(&self) -> EntropyQuality {
        self.quality
    }
    fn fill(&mut self, buf: &mut [u8]) -> bool {
        self.fills += 1;
        if self.fail {
            return false;
        }
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = self.byte.wrapping_add(i as u8);
        }
        true
    }
}

#[test]
fn entropy_quality_gate_and_checked_random() {
    assert!(!EntropyQuality::None.sufficient_for_tls());
    assert!(!EntropyQuality::TscMix.sufficient_for_tls());
    assert!(EntropyQuality::HardwareDrbg.sufficient_for_tls());
    assert!(EntropyQuality::OsCsprng.sufficient_for_tls());

    // Слабое качество: fill даже не вызывается.
    let mut weak = FakeEntropy { quality: EntropyQuality::TscMix, byte: 1, fail: false, fills: 0 };
    let mut buf = [0u8; 32];
    assert!(!CheckedRandom::new(&mut weak).fill(&mut buf));
    assert_eq!(weak.fills, 0);
    // Нет источника.
    let mut none = NoEntropy;
    assert!(!CheckedRandom::new(&mut none).fill(&mut buf));
    // Отказ источника.
    let mut failing = FakeEntropy { quality: EntropyQuality::OsCsprng, byte: 1, fail: true, fills: 0 };
    assert!(!CheckedRandom::new(&mut failing).fill(&mut buf));
    // Залипший генератор: все байты одинаковы.
    struct Stuck;
    impl EntropySource for Stuck {
        fn quality(&self) -> EntropyQuality {
            EntropyQuality::HardwareDrbg
        }
        fn fill(&mut self, buf: &mut [u8]) -> bool {
            buf.fill(0xAA);
            true
        }
    }
    let mut stuck = Stuck;
    assert!(!CheckedRandom::new(&mut stuck).fill(&mut buf));
    assert!(buf.iter().all(|&b| b == 0));
    // Нормальный тестовый источник проходит.
    let mut good = FakeEntropy { quality: EntropyQuality::OsCsprng, byte: 3, fail: false, fills: 0 };
    assert!(CheckedRandom::new(&mut good).fill(&mut buf));
}

#[test]
fn authorize_gate_all_refusals_and_positive() {
    let root = fixture("root");
    let bytes = bundle_bytes(&[(b"test root", &root)]);
    let bundle = RootBundle::parse(&bytes).unwrap();
    let policy = TimePolicy::default();
    let clock = trusted(NOW);

    // Нет бандла.
    let mut guard = MonotonicGuard::new();
    assert_eq!(
        authorize(None, &clock, EntropyQuality::OsCsprng, &policy, &mut guard, 0),
        Err(Refusal::NoRoots)
    );
    // Нет времени / RTC-время.
    assert_eq!(
        authorize(Some(&bundle), &NoTrustedClock, EntropyQuality::OsCsprng, &policy, &mut guard, 0),
        Err(Refusal::Time(TimeError::Unavailable))
    );
    let rtc = FixedClock(TrustedTime::new(NOW, 5, TimeSource::RtcUnverified).unwrap());
    assert_eq!(
        authorize(Some(&bundle), &rtc, EntropyQuality::OsCsprng, &policy, &mut guard, 0),
        Err(Refusal::Time(TimeError::Untrusted))
    );
    // Слабая энтропия.
    assert_eq!(
        authorize(Some(&bundle), &clock, EntropyQuality::TscMix, &policy, &mut guard, 0),
        Err(Refusal::NoEntropy)
    );
    assert_eq!(
        authorize(Some(&bundle), &clock, EntropyQuality::None, &policy, &mut guard, 0),
        Err(Refusal::NoEntropy)
    );
    // Бандл просрочен по доверенному времени (2036 > expires 2035).
    let late = trusted(EXPIRES + 86_400);
    let mut fresh = MonotonicGuard::new();
    assert_eq!(
        authorize(Some(&bundle), &late, EntropyQuality::OsCsprng, &policy, &mut fresh, 0),
        Err(Refusal::BundleExpired)
    );
    // Позитив: все три условия выполнены.
    let mut guard = MonotonicGuard::new();
    let ok = authorize(Some(&bundle), &clock, EntropyQuality::OsCsprng, &policy, &mut guard, 0)
        .expect("gate opens with bundle+trusted time+entropy");
    assert_eq!(ok.now_unix, NOW);
    assert_eq!(ok.root_count, 1);
    // Диагностика без секретов согласуется с гейтом.
    let status = TrustStatus::assess(Some(&bundle), &clock, EntropyQuality::OsCsprng, &policy);
    assert!(status.gate_open && status.roots_configured && status.root_count == 1);
    let status = TrustStatus::assess(None, &NoTrustedClock, EntropyQuality::None, &policy);
    assert!(!status.gate_open && !status.roots_configured && status.root_count == 0);
}
