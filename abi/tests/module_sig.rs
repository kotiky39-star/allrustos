//! WP10.4: подпись модулей — формат трейлера, verify, политика warn/enforce,
//! парсер конфига. Фикстура подписана tools/module_sign.py опубликованным
//! TEST ONLY ключом 104 (seed в инструменте, боевого ключа в репозитории нет).

use abi::module_sig::{
    Config, Decision, Mode, Verdict, decide, elf_part, parse_anchor, parse_config, verify,
};

const ELF: &[u8] = b"\x7fELF fake module bytes for WP10.4 host test";
// sign_module(ELF, TEST_SEED, 104) из tools/module_sign.py.
const SIGNED_HEX: &str = "7f454c462066616b65206d6f64756c6520627974657320666f7220575031302e3420686f737420746573745141484b534947316800000000000000cc84ba1706d190bae722be7dd743eab9f99865031851f5372d482700137d89f20150a3003454eb655502453bc918d30e333c646265c11ba8e2a5e5d9711ca4e2f3749a0a853a959a54445235cac73cb5c19c970ddefb5be9e739430da240e703";
const TEST_CONFIG: &str = "mode warn\nkey 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 test-only\n";

fn signed() -> Vec<u8> {
    (0..SIGNED_HEX.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&SIGNED_HEX[i..i + 2], 16).unwrap())
        .collect()
}

fn config() -> Config {
    parse_config(TEST_CONFIG.as_bytes()).unwrap()
}

#[test]
fn valid_signature_verifies_and_elf_part_strips_trailer() {
    let data = signed();
    assert_eq!(elf_part(&data), ELF);
    assert_eq!(
        verify(&data, &config()),
        Verdict::Valid { key_id: 104, test_only: true }
    );
}

#[test]
fn unsigned_module_is_unsigned() {
    assert_eq!(verify(ELF, &config()), Verdict::Unsigned);
    assert_eq!(elf_part(ELF), ELF);
}

#[test]
fn tampered_elf_byte_fails_hash() {
    let mut data = signed();
    data[10] ^= 1;
    assert!(matches!(verify(&data, &config()), Verdict::Invalid(why) if why.contains("sha256")));
}

#[test]
fn tampered_signature_fails_verify() {
    let mut data = signed();
    let last = data.len() - 1;
    data[last] ^= 1;
    assert!(matches!(verify(&data, &config()), Verdict::Invalid(why) if why.contains("ed25519")));
}

#[test]
fn untrusted_key_is_invalid_not_unsigned() {
    // Конфиг без ключа 104: подпись есть, доверия нет.
    let empty = Config::default_warn();
    assert!(matches!(verify(&signed(), &empty), Verdict::Invalid(why) if why.contains("not trusted")));
}

#[test]
fn revoked_key_is_rejected_even_with_valid_signature() {
    let cfg = parse_config(
        b"mode enforce\nkey 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 test-only revoked\n",
    )
    .unwrap();
    assert_eq!(cfg.active_key_count(), 0);
    assert!(matches!(verify(&signed(), &cfg), Verdict::Invalid(why) if why.contains("revoked")));
    assert_eq!(decide(cfg.mode, verify(&signed(), &cfg)), Decision::Deny);
}

#[test]
fn anchor_requires_enforce_active_non_test_key() {
    // Не provisioned: только комментарии.
    assert!(parse_anchor(b"# public keys only\n").unwrap().is_none());
    // Ротация: старый отозван, новый active.
    let anchor = parse_anchor(
        b"mode enforce\nkey 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff revoked\nkey 2 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\n",
    )
    .unwrap()
    .expect("provisioned anchor");
    assert_eq!(anchor.mode, Mode::Enforce);
    assert_eq!(anchor.active_key_count(), 1);
    // Боевой якорь нельзя ослабить ни warn, ни test-only, ни отсутствием
    // active-ключа.
    for bad in [
        &b"key 2 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\n"[..],
        b"mode warn\nkey 2 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\n",
        b"mode enforce\nkey 2 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 test-only\n",
        b"mode enforce\nkey 2 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 revoked\n",
        b"mode enforce\n",
    ] {
        assert!(parse_anchor(bad).is_err(), "accepted anchor: {:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn policy_warn_allows_enforce_denies() {
    let valid = Verdict::Valid { key_id: 104, test_only: true };
    assert_eq!(decide(Mode::Warn, valid), Decision::Allow);
    assert_eq!(decide(Mode::Enforce, valid), Decision::Allow);
    assert_eq!(decide(Mode::Warn, Verdict::Unsigned), Decision::AllowWarn);
    assert_eq!(decide(Mode::Enforce, Verdict::Unsigned), Decision::Deny);
    assert_eq!(decide(Mode::Warn, Verdict::Invalid("x")), Decision::AllowWarn);
    assert_eq!(decide(Mode::Enforce, Verdict::Invalid("x")), Decision::Deny);
}

#[test]
fn config_parser_accepts_mode_keys_comments() {
    let cfg = parse_config(b"# comment\nmode enforce\nkey 7 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n").unwrap();
    assert_eq!(cfg.mode, Mode::Enforce);
    assert_eq!(cfg.key_count(), 1);
    assert!(!cfg.find(7).unwrap().test_only);
    // Без mode — warn по умолчанию.
    assert_eq!(parse_config(b"").unwrap().mode, Mode::Warn);
}

#[test]
fn config_parser_rejects_garbage() {
    for bad in [
        &b"mode strict\n"[..],
        b"mode warn\nmode enforce\n",
        b"key 0 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\n",
        b"key 104 xyz\n",
        b"key 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 bogus\n",
        b"key 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09 revoked revoked\n",
        b"trust everything\n",
        b"key 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\nkey 104 f94166181cde345bfd57ba3712638b93f35fad1d49ad6568d294a635f1b00d09\n",
    ] {
        assert!(parse_config(bad).is_err(), "accepted: {:?}", String::from_utf8_lossy(bad));
    }
}
