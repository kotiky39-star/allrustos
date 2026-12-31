//! WP16.5.3 host tests: X.509 path validation.
//!
//! Fixtures are OpenSSL-generated on the host by
//! `tools/wp1653_x509_fixtures.sh` and committed as base64 text in
//! `abi/tests/fixtures/x509/` (see its README). Private keys were
//! throwaway and are not in the repository. Chains were cross-checked
//! with `openssl verify -purpose sslserver` at the same instant:
//! the positive chains verify OK there, pathLen/non-CA/wildcard
//! negatives fail there too. Certificates are valid
//! 2026-01-01..2036-01-01 UTC unless noted; `NOW` is 2028-06-01.

use abi::x509::{self, Error, PublicKey, SignatureAlgorithm, TrustStore};

const NOW: i64 = 1_843_430_400; // 2028-06-01T00:00:00Z

fn fixture(name: &str) -> Vec<u8> {
    let text = match name {
        "root" => include_str!("fixtures/x509/root.der.b64"),
        "inter" => include_str!("fixtures/x509/inter.der.b64"),
        "leaf" => include_str!("fixtures/x509/leaf.der.b64"),
        "rsa-root" => include_str!("fixtures/x509/rsa-root.der.b64"),
        "rsa-leaf" => include_str!("fixtures/x509/rsa-leaf.der.b64"),
        "pss-leaf" => include_str!("fixtures/x509/pss-leaf.der.b64"),
        "ed-root" => include_str!("fixtures/x509/ed-root.der.b64"),
        "ed-leaf" => include_str!("fixtures/x509/ed-leaf.der.b64"),
        "other-root" => include_str!("fixtures/x509/other-root.der.b64"),
        "other-leaf" => include_str!("fixtures/x509/other-leaf.der.b64"),
        "nonca" => include_str!("fixtures/x509/nonca.der.b64"),
        "nonca-leaf" => include_str!("fixtures/x509/nonca-leaf.der.b64"),
        "pl-inter" => include_str!("fixtures/x509/pl-inter.der.b64"),
        "pl-sub" => include_str!("fixtures/x509/pl-sub.der.b64"),
        "pl-leaf" => include_str!("fixtures/x509/pl-leaf.der.b64"),
        "exp-inter" => include_str!("fixtures/x509/exp-inter.der.b64"),
        "exp-leaf" => include_str!("fixtures/x509/exp-leaf.der.b64"),
        "eku-leaf" => include_str!("fixtures/x509/eku-leaf.der.b64"),
        "ku-leaf" => include_str!("fixtures/x509/ku-leaf.der.b64"),
        "cn-leaf" => include_str!("fixtures/x509/cn-leaf.der.b64"),
        "crit-leaf" => include_str!("fixtures/x509/crit-leaf.der.b64"),
        "ca-leaf" => include_str!("fixtures/x509/ca-leaf.der.b64"),
        "wild-leaf" => include_str!("fixtures/x509/wild-leaf.der.b64"),
        "pwild-leaf" => include_str!("fixtures/x509/pwild-leaf.der.b64"),
        "ip-leaf" => include_str!("fixtures/x509/ip-leaf.der.b64"),
        "manysan-leaf" => include_str!("fixtures/x509/manysan-leaf.der.b64"),
        "manyext-leaf" => include_str!("fixtures/x509/manyext-leaf.der.b64"),
        "noku-inter" => include_str!("fixtures/x509/noku-inter.der.b64"),
        "noku-leaf" => include_str!("fixtures/x509/noku-leaf.der.b64"),
        "eku-inter" => include_str!("fixtures/x509/eku-inter.der.b64"),
        "ekuca-leaf" => include_str!("fixtures/x509/ekuca-leaf.der.b64"),
        "deep-leaf" => include_str!("fixtures/x509/deep-leaf.der.b64"),
        "loop-a" => include_str!("fixtures/x509/loop-a.der.b64"),
        "loop-b2" => include_str!("fixtures/x509/loop-b2.der.b64"),
        "loop-leaf" => include_str!("fixtures/x509/loop-leaf.der.b64"),
        "p384-root" => include_str!("fixtures/x509/p384-root.der.b64"),
        "p384-inter" => include_str!("fixtures/x509/p384-inter.der.b64"),
        "p384-leaf" => include_str!("fixtures/x509/p384-leaf.der.b64"),
        "p384ca-p256leaf" => include_str!("fixtures/x509/p384ca-p256leaf.der.b64"),
        "p384ca-leaf-sha256" => include_str!("fixtures/x509/p384ca-leaf-sha256.der.b64"),
        "p256ca-root" => include_str!("fixtures/x509/p256ca-root.der.b64"),
        "p256ca-inter" => include_str!("fixtures/x509/p256ca-inter.der.b64"),
        "p256ca-leaf-sha384" => include_str!("fixtures/x509/p256ca-leaf-sha384.der.b64"),
        other => panic!("unknown fixture {other}"),
    };
    unbase64(text)
}

fn deep_intermediates() -> Vec<Vec<u8>> {
    [
        include_str!("fixtures/x509/d1.der.b64"),
        include_str!("fixtures/x509/d2.der.b64"),
        include_str!("fixtures/x509/d3.der.b64"),
        include_str!("fixtures/x509/d4.der.b64"),
        include_str!("fixtures/x509/d5.der.b64"),
        include_str!("fixtures/x509/d6.der.b64"),
        include_str!("fixtures/x509/d7.der.b64"),
    ]
    .iter()
    .map(|text| unbase64(text))
    .collect()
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

fn validate<'a>(
    leaf: &'a [u8],
    intermediates: &[&'a [u8]],
    roots: &[&'a [u8]],
    host: &str,
    now: Option<i64>,
) -> Result<usize, Error> {
    x509::validate(
        leaf,
        intermediates,
        &roots,
        host.as_bytes(),
        now,
    )
        .map(|validated| validated.chain_len)
}

#[test]
fn parse_exposes_tbs_fields() {
    let leaf = fixture("leaf");
    let cert = x509::parse(&leaf).unwrap();
    assert_eq!(cert.not_before.to_string(), "2026-01-01T00:00:00Z");
    assert_eq!(cert.not_after.to_string(), "2036-01-01T00:00:00Z");
    assert_eq!(cert.not_before.unix_seconds(), 1_767_225_600);
    assert_eq!(cert.not_after.unix_seconds(), 2_082_758_400);
    assert!(!cert.is_ca && cert.has_basic_constraints);
    assert_eq!(cert.path_len, None);
    assert_eq!(cert.signature_algorithm, SignatureAlgorithm::EcdsaSha256);
    assert!(matches!(cert.spki, PublicKey::EcP256(_)));
    assert!(cert.san.is_some());
    let inter = fixture("inter");
    let inter = x509::parse(&inter).unwrap();
    assert!(inter.is_ca);
    assert_eq!(inter.path_len, Some(0));
    assert_eq!(cert.issuer, inter.subject);
    let pss = fixture("pss-leaf");
    assert_eq!(
        x509::parse(&pss).unwrap().signature_algorithm,
        SignatureAlgorithm::RsaPssSha256 { salt_len: 32 }
    );
}

#[test]
fn ec_chain_validates_and_wildcard_is_one_label() {
    let (root, inter, leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(NOW)),
        Ok(3)
    );
    // Case-insensitive, one trailing dot tolerated.
    assert_eq!(
        validate(&leaf, chain, roots, "API.Example.Test.", Some(NOW)),
        Ok(3)
    );
    // Wildcard SAN *.wild.example.test: exactly one leftmost label.
    assert_eq!(
        validate(&leaf, chain, roots, "one.wild.example.test", Some(NOW)),
        Ok(3)
    );
    for host in [
        "wild.example.test",
        "two.one.wild.example.test",
        "other.example.test",
        "api.example.test.evil.test",
    ] {
        assert_eq!(
            validate(&leaf, chain, roots, host, Some(NOW)),
            Err(Error::NameMismatch),
            "{host}"
        );
    }
    // Irrelevant intermediates and their order do not matter.
    let other = fixture("other-root");
    let mixed: &[&[u8]] = &[&other, &inter];
    assert_eq!(
        validate(&leaf, mixed, roots, "api.example.test", Some(NOW)),
        Ok(3)
    );
}

#[test]
fn rsa_pss_and_ed25519_chains_validate() {
    let rsa_root = fixture("rsa-root");
    let roots: &[&[u8]] = &[&rsa_root];
    for leaf_name in ["rsa-leaf", "pss-leaf"] {
        let leaf = fixture(leaf_name);
        assert_eq!(
            validate(&leaf, &[], roots, "api.example.test", Some(NOW)),
            Ok(2),
            "{leaf_name}"
        );
    }
    let (ed_root, ed_leaf) = (fixture("ed-root"), fixture("ed-leaf"));
    let roots: &[&[u8]] = &[&ed_root];
    assert_eq!(
        validate(&ed_leaf, &[], roots, "api.example.test", Some(NOW)),
        Ok(2)
    );
}

#[test]
fn untrusted_time_refuses_before_anything() {
    let (root, inter, leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", None),
        Err(Error::UntrustedTime)
    );
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(-1)),
        Err(Error::UntrustedTime)
    );
}

#[test]
fn validity_window_enforced_for_leaf_and_intermediate() {
    let (root, inter, leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    // 2020: not yet valid. 2040: expired. Boundaries are inclusive.
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(1_577_836_800)),
        Err(Error::NotYetValid)
    );
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(2_208_988_800)),
        Err(Error::Expired)
    );
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(1_767_225_600)),
        Ok(3)
    );
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(2_082_758_400)),
        Ok(3)
    );
    // Intermediate expired 2027, leaf valid to 2036: still refused.
    let (exp_inter, exp_leaf) = (fixture("exp-inter"), fixture("exp-leaf"));
    let chain: &[&[u8]] = &[&exp_inter];
    assert_eq!(
        validate(&exp_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::Expired)
    );
}

#[test]
fn unknown_root_and_missing_intermediate_refuse() {
    let (root, leaf) = (fixture("root"), fixture("leaf"));
    let other_leaf = fixture("other-leaf");
    let roots: &[&[u8]] = &[&root];
    // Leaf issued by a root that is not in the store.
    assert_eq!(
        validate(&other_leaf, &[], roots, "api.example.test", Some(NOW)),
        Err(Error::UnknownIssuer)
    );
    // Empty store trusts nothing.
    let inter = fixture("inter");
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&leaf, chain, &[], "api.example.test", Some(NOW)),
        Err(Error::UnknownIssuer)
    );
    // Intermediate not presented.
    assert_eq!(
        validate(&leaf, &[], roots, "api.example.test", Some(NOW)),
        Err(Error::UnknownIssuer)
    );
}

#[test]
fn bad_signature_refuses() {
    let (root, inter, mut leaf) = (fixture("root"), fixture("inter"), fixture("leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    // Flip a bit inside the signature BIT STRING (last byte).
    let last = leaf.len() - 1;
    leaf[last] ^= 1;
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::BadSignature)
    );
    // Flip a bit inside TBSCertificate (subject CN text).
    let mut leaf = fixture("leaf");
    let pos = leaf
        .windows(b"api.example.test".len())
        .position(|w| w == b"api.example.test")
        .unwrap();
    leaf[pos] ^= 1;
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::BadSignature)
    );
}

#[test]
fn non_ca_intermediate_and_ca_leaf_refuse() {
    let root = fixture("root");
    let roots: &[&[u8]] = &[&root];
    let (nonca, nonca_leaf) = (fixture("nonca"), fixture("nonca-leaf"));
    let chain: &[&[u8]] = &[&nonca];
    assert_eq!(
        validate(&nonca_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::NotCa)
    );
    let (inter, ca_leaf) = (fixture("inter"), fixture("ca-leaf"));
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&ca_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::LeafIsCa)
    );
}

#[test]
fn pathlen_exceeded_refuses() {
    let root = fixture("root");
    let roots: &[&[u8]] = &[&root];
    let (pl_inter, pl_sub, pl_leaf) = (
        fixture("pl-inter"),
        fixture("pl-sub"),
        fixture("pl-leaf"),
    );
    let chain: &[&[u8]] = &[&pl_sub, &pl_inter];
    assert_eq!(
        validate(&pl_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::PathLenExceeded)
    );
}

#[test]
fn key_usage_and_ext_key_usage_enforced() {
    let (root, inter) = (fixture("root"), fixture("inter"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    let eku_leaf = fixture("eku-leaf");
    assert_eq!(
        validate(&eku_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::ExtKeyUsage)
    );
    let ku_leaf = fixture("ku-leaf");
    assert_eq!(
        validate(&ku_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::KeyUsage)
    );
    // CA without keyCertSign, and CA restricted to clientAuth.
    let (noku_inter, noku_leaf) = (fixture("noku-inter"), fixture("noku-leaf"));
    let chain: &[&[u8]] = &[&noku_inter];
    assert_eq!(
        validate(&noku_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::KeyUsage)
    );
    let (eku_inter, ekuca_leaf) = (fixture("eku-inter"), fixture("ekuca-leaf"));
    let chain: &[&[u8]] = &[&eku_inter];
    assert_eq!(
        validate(&ekuca_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::ExtKeyUsage)
    );
}

#[test]
fn cn_only_and_unknown_critical_and_partial_wildcard_refuse() {
    let (root, inter) = (fixture("root"), fixture("inter"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    // CN=api.example.test but no SAN: never an identity.
    let cn_leaf = fixture("cn-leaf");
    assert_eq!(
        validate(&cn_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::NoSan)
    );
    let crit_leaf = fixture("crit-leaf");
    assert_eq!(
        validate(&crit_leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::UnknownCriticalExtension)
    );
    // a*.example.test / foo.*.example.test are malformed SANs.
    let pwild_leaf = fixture("pwild-leaf");
    assert_eq!(x509::parse(&pwild_leaf).unwrap_err(), Error::San);
}

#[test]
fn wildcard_leaf_matches_exactly_one_label() {
    let (root, inter, wild) = (fixture("root"), fixture("inter"), fixture("wild-leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&wild, chain, roots, "a.example.test", Some(NOW)),
        Ok(3)
    );
    for host in ["example.test", "a.b.example.test"] {
        assert_eq!(
            validate(&wild, chain, roots, host, Some(NOW)),
            Err(Error::NameMismatch),
            "{host}"
        );
    }
}

#[test]
fn ip_san_matches_ip_literals_only() {
    let (root, inter, ip_leaf) = (fixture("root"), fixture("inter"), fixture("ip-leaf"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&ip_leaf, chain, roots, "192.0.2.41", Some(NOW)),
        Ok(3)
    );
    assert_eq!(
        validate(&ip_leaf, chain, roots, "2001:db8::1", Some(NOW)),
        Ok(3)
    );
    assert_eq!(
        validate(&ip_leaf, chain, roots, "2001:0db8:0000:0000:0000:0000:0000:0001", Some(NOW)),
        Ok(3)
    );
    assert_eq!(
        validate(&ip_leaf, chain, roots, "192.0.2.42", Some(NOW)),
        Err(Error::NameMismatch)
    );
    // Leading-zero IPv4 is not a reference identifier at all.
    assert_eq!(
        validate(&ip_leaf, chain, roots, "192.0.2.041", Some(NOW)),
        Err(Error::Host)
    );
    // A DNS-only leaf does not match an IP reference.
    let leaf = fixture("leaf");
    assert_eq!(
        validate(&leaf, chain, roots, "192.0.2.41", Some(NOW)),
        Err(Error::NoSan)
    );
}

#[test]
fn limits_enforced() {
    let (root, inter) = (fixture("root"), fixture("inter"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    // 65 SAN entries / 33 extensions.
    let manysan = fixture("manysan-leaf");
    assert_eq!(x509::parse(&manysan).unwrap_err(), Error::San);
    let manyext = fixture("manyext-leaf");
    assert_eq!(x509::parse(&manyext).unwrap_err(), Error::Extensions);
    // Oversized DER and trailing garbage.
    assert_eq!(x509::parse(&vec![0u8; x509::MAX_DER + 1]).unwrap_err(), Error::Der);
    let mut leaf = fixture("leaf");
    leaf.push(0);
    assert_eq!(x509::parse(&leaf).unwrap_err(), Error::Der);
    // Too many presented intermediates.
    let leaf = fixture("leaf");
    let many: Vec<&[u8]> = vec![&inter; x509::MAX_INTERMEDIATES + 1];
    assert_eq!(
        validate(&leaf, &many, roots, "api.example.test", Some(NOW)),
        Err(Error::LimitExceeded)
    );
    // Path of 9 certificates exceeds MAX_CHAIN=8.
    let deep = deep_intermediates();
    let deep_refs: Vec<&[u8]> = deep.iter().map(|c| c.as_slice()).collect();
    let deep_leaf = fixture("deep-leaf");
    assert_eq!(
        validate(&deep_leaf, &deep_refs, roots, "api.example.test", Some(NOW)),
        Err(Error::LimitExceeded)
    );
    // …but the same chain truncated at d1 as anchor validates:
    // leaf -> d7 -> … -> d2 -> d1(anchor) is 8 certificates.
    let d1 = &deep[0];
    let anchor: &[&[u8]] = &[d1];
    assert_eq!(
        validate(&deep_leaf, &deep_refs[1..], anchor, "api.example.test", Some(NOW)),
        Ok(8)
    );
    let _ = chain;
}

#[test]
fn cross_signed_loop_terminates_without_trust() {
    let root = fixture("root");
    let roots: &[&[u8]] = &[&root];
    let (a, b, leaf) = (fixture("loop-a"), fixture("loop-b2"), fixture("loop-leaf"));
    let chain: &[&[u8]] = &[&a, &b];
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::UnknownIssuer)
    );
}

#[test]
fn malformed_inputs_refuse_without_panic() {
    let leaf = fixture("leaf");
    // Every truncation must be an error, never a panic or Ok.
    for cut in 0..leaf.len() {
        assert!(x509::parse(&leaf[..cut]).is_err(), "cut {cut}");
    }
    // Single-byte corruptions: parse may succeed for some content
    // bytes, but validation must never pass — the signature covers
    // all of TBSCertificate, and the rest is framing/algorithm.
    let (root, inter) = (fixture("root"), fixture("inter"));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    // Sampled (every 16th byte): each validation is a full ECDSA
    // verify, and make unit must stay fast in a debug build.
    let mut accepted = 0usize;
    for i in (0..leaf.len()).step_by(16) {
        let mut mutated = leaf.clone();
        mutated[i] ^= 0xff;
        if validate(&mutated, chain, roots, "api.example.test", Some(NOW)).is_ok() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 0, "accepted {accepted} corruptions");
}

#[test]
fn trust_store_is_a_parameter() {
    // A custom store type, not just a slice: WP16.5.4 will plug the
    // real root store in here.
    // Корни хранилища живут 'a независимо от &self (как срез и бандл
    // 16.5.4): в тесте фикстуры утекаются в 'static.
    struct Store(Vec<&'static [u8]>);
    impl<'a> TrustStore<'a> for Store {
        fn for_each_root(&self, visit: &mut dyn FnMut(&'a [u8]) -> bool) {
            for root in &self.0 {
                if !visit(root) {
                    return;
                }
            }
        }
    }
    let leak = |name: &str| &*Box::leak(fixture(name).into_boxed_slice());
    let store = Store(vec![leak("other-root"), leak("root")]);
    let (inter, leaf) = (fixture("inter"), fixture("leaf"));
    let chain: &[&[u8]] = &[&inter];
    let validated = x509::validate(&leaf, chain, &store, b"api.example.test", Some(NOW))
        .expect("custom store validates");
    assert_eq!(validated.chain_len, 3);
    assert!(matches!(validated.leaf.spki, PublicKey::EcP256(_)));
}

#[test]
fn p384_chain_and_cross_hash_pairings_validate() {
    // All-P-384 chain, ecdsa-with-SHA384 at every link (the shape a
    // P-384 root/intermediate presents in live TLS, 16.5.8).
    let (root, inter, leaf) = (
        fixture("p384-root"),
        fixture("p384-inter"),
        fixture("p384-leaf"),
    );
    let cert = x509::parse(&leaf).unwrap();
    assert_eq!(cert.signature_algorithm, SignatureAlgorithm::EcdsaSha384);
    assert!(matches!(cert.spki, PublicKey::EcP384(_)));
    assert!(matches!(
        x509::parse(&root).unwrap().spki,
        PublicKey::EcP384(_)
    ));
    let roots: &[&[u8]] = &[&root];
    let chain: &[&[u8]] = &[&inter];
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", Some(NOW)),
        Ok(3)
    );
    // Self-signature of the P-384 root verifies (bundle admission).
    let root_cert = x509::parse(&root).unwrap();
    assert!(root_cert.verify_signature_by(&root_cert));
    // Cross pairings: P-256 leaf under the P-384 intermediate signed
    // SHA-384, and a leaf under the same intermediate signed SHA-256
    // (hash from the OID, curve from the issuer key).
    let p256_leaf = fixture("p384ca-p256leaf");
    assert!(matches!(
        x509::parse(&p256_leaf).unwrap().spki,
        PublicKey::EcP256(_)
    ));
    assert_eq!(
        validate(&p256_leaf, chain, roots, "api.example.test", Some(NOW)),
        Ok(3)
    );
    let sha256_leaf = fixture("p384ca-leaf-sha256");
    assert_eq!(
        x509::parse(&sha256_leaf).unwrap().signature_algorithm,
        SignatureAlgorithm::EcdsaSha256
    );
    assert_eq!(
        validate(&sha256_leaf, chain, roots, "api.example.test", Some(NOW)),
        Ok(3)
    );
    // Reverse cross: P-384 leaf under a P-256 intermediate, signed
    // ecdsa-with-SHA384 (digest truncated to the leftmost 256 bits).
    let (root256, inter256, leaf384) = (
        fixture("p256ca-root"),
        fixture("p256ca-inter"),
        fixture("p256ca-leaf-sha384"),
    );
    let roots256: &[&[u8]] = &[&root256];
    let chain256: &[&[u8]] = &[&inter256];
    assert_eq!(
        validate(&leaf384, chain256, roots256, "api.example.test", Some(NOW)),
        Ok(3)
    );
    // Negatives: a tampered leaf signature refuses, and
    // trusted-time rules are unchanged on the P-384 path. (Name and
    // unknown-anchor refusals are curve-independent and covered on
    // the P-256 path above.)
    let mut tampered = leaf.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        validate(&tampered, chain, roots, "api.example.test", Some(NOW)),
        Err(Error::BadSignature)
    );
    assert_eq!(
        validate(&leaf, chain, roots, "api.example.test", None),
        Err(Error::UntrustedTime)
    );
}
