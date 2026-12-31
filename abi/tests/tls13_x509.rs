//! WP16.5.3+16.5.5 docking: the TLS `CertValidator` working path is
//! the real `abi::x509` validator (`X509Validator`), roots supplied
//! as a parameter. Fixtures are the WP16.5.3 OpenSSL chains in
//! `fixtures/x509/` (valid 2026-01-01..2036-01-01 UTC, `NOW` is
//! 2028-06-01); no roots are embedded in the validator itself.

use abi::tls13::{CertValidator, LeafKey, X509Validator};
use abi::x509::{self, PublicKey};

const NOW: i64 = 1_843_430_400; // 2028-06-01T00:00:00Z

fn fixture(name: &str) -> Vec<u8> {
    let text = match name {
        "root" => include_str!("fixtures/x509/root.der.b64"),
        "inter" => include_str!("fixtures/x509/inter.der.b64"),
        "leaf" => include_str!("fixtures/x509/leaf.der.b64"),
        "rsa-root" => include_str!("fixtures/x509/rsa-root.der.b64"),
        "rsa-leaf" => include_str!("fixtures/x509/rsa-leaf.der.b64"),
        "ed-root" => include_str!("fixtures/x509/ed-root.der.b64"),
        "ed-leaf" => include_str!("fixtures/x509/ed-leaf.der.b64"),
        "other-root" => include_str!("fixtures/x509/other-root.der.b64"),
        "p384-root" => include_str!("fixtures/x509/p384-root.der.b64"),
        "p384-inter" => include_str!("fixtures/x509/p384-inter.der.b64"),
        "p384-leaf" => include_str!("fixtures/x509/p384-leaf.der.b64"),
        other => panic!("unknown fixture {other}"),
    };
    unbase64(text)
}

fn unbase64(text: &str) -> Vec<u8> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(bytes.len() % 4, 0);
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let mut acc: u32 = 0;
        for &byte in chunk {
            acc = (acc << 6) | value(byte).unwrap_or(0);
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

#[test]
fn ec_chain_through_tls_validator_yields_leaf_spki() {
    let (root, inter, leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let roots: &[&[u8]] = &[&root];
    let validator = X509Validator::new(roots);
    let chain: &[&[u8]] = &[&leaf, &inter];
    let key = validator
        .validate(chain, "api.example.test", NOW)
        .expect("valid EC chain must pass the TLS validator");
    let PublicKey::EcP256(point) = x509::parse(&leaf).unwrap().spki else {
        panic!("leaf fixture must carry a P-256 SPKI");
    };
    assert_eq!(key, LeafKey::EcdsaP256(point));
}

#[test]
fn rsa_signed_and_ed25519_chains_yield_leaf_spki() {
    // rsa-leaf is an EC leaf signed by the RSA-2048 root: the RSA
    // signature path runs through the TLS validator, the returned
    // key is the leaf SPKI.
    let (rsa_root, rsa_leaf) = (fixture("rsa-root"), fixture("rsa-leaf"));
    let roots: &[&[u8]] = &[&rsa_root];
    let chain: &[&[u8]] = &[&rsa_leaf];
    let key = X509Validator::new(roots)
        .validate(chain, "api.example.test", NOW)
        .expect("valid RSA-signed chain must pass");
    let PublicKey::EcP256(point) = x509::parse(&rsa_leaf).unwrap().spki else {
        panic!("rsa-leaf fixture must carry a P-256 SPKI");
    };
    assert_eq!(key, LeafKey::EcdsaP256(point));

    let (ed_root, ed_leaf) = (fixture("ed-root"), fixture("ed-leaf"));
    let roots: &[&[u8]] = &[&ed_root];
    let chain: &[&[u8]] = &[&ed_leaf];
    let key = X509Validator::new(roots)
        .validate(chain, "api.example.test", NOW)
        .expect("valid Ed25519-signed chain must pass");
    // ed-leaf is likewise an EC leaf signed by the Ed25519 root.
    let PublicKey::EcP256(point) = x509::parse(&ed_leaf).unwrap().spki else {
        panic!("ed-leaf fixture must carry a P-256 SPKI");
    };
    assert_eq!(key, LeafKey::EcdsaP256(point));
}

#[test]
fn wrong_name_unknown_root_and_empty_inputs_refuse() {
    let (root, inter, leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let other_root = fixture("other-root");
    let chain: &[&[u8]] = &[&leaf, &inter];

    // Foreign name: SAN does not cover it.
    let roots: &[&[u8]] = &[&root];
    assert_eq!(
        X509Validator::new(roots).validate(chain, "other.example.test", NOW),
        Err(())
    );
    // Unknown root: the presented chain does not anchor here.
    let roots: &[&[u8]] = &[&other_root];
    assert_eq!(
        X509Validator::new(roots).validate(chain, "api.example.test", NOW),
        Err(())
    );
    // Empty root store is a parameter with no trust, not a fallback.
    let roots: &[&[u8]] = &[];
    assert_eq!(
        X509Validator::new(roots).validate(chain, "api.example.test", NOW),
        Err(())
    );
    // Empty chain and untrusted/expired time refuse too.
    let roots: &[&[u8]] = &[&root];
    let validator = X509Validator::new(roots);
    assert_eq!(validator.validate(&[], "api.example.test", NOW), Err(()));
    assert_eq!(validator.validate(chain, "api.example.test", -1), Err(()));
    assert_eq!(
        validator.validate(chain, "api.example.test", 2_082_758_401),
        Err(())
    );
}

#[test]
fn p384_chain_through_tls_validator_yields_p384_leaf_spki() {
    // The leaf key handed to CertificateVerify is the P-384 point,
    // so a 0x0503 ecdsa_secp384r1_sha384 signature can be checked.
    let (root, inter, leaf) = (
        fixture("p384-root"),
        fixture("p384-inter"),
        fixture("p384-leaf"),
    );
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&leaf, &inter];
    let key = X509Validator::new(roots)
        .validate(chain, "api.example.test", NOW)
        .expect("valid P-384 chain must pass the TLS validator");
    let PublicKey::EcP384(point) = x509::parse(&leaf).unwrap().spki else {
        panic!("p384-leaf fixture must carry a P-384 SPKI");
    };
    assert_eq!(key, LeafKey::EcdsaP384(point));
}
