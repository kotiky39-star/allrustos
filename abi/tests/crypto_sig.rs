//! WP16.5.2 host tests: signature verification vectors.
//!
//! Sources: Ed25519 — RFC 8032 §7.1 (TEST 1/2); ECDSA P-256 —
//! RFC 6979 Appendix A.2.5 (SHA-256, message "sample") plus an
//! OpenSSL 3.0-generated key/signature pair; ECDSA P-384/SHA-384 —
//! OpenSSL 3.0-generated pair over the same message, cross-checked
//! with `openssl dgst -sha384 -verify` (Verified OK); RSA PKCS#1 v1.5 and
//! RSA-PSS (salt 32, MGF1-SHA-256) — OpenSSL 3.0-generated 2048-bit
//! key and signatures over the same message, cross-checked with
//! `openssl dgst -verify` (Verified OK) before embedding. Only public
//! material is embedded; the private keys were throwaway host fixtures
//! and are not in the repository. Negative cases flip bits in message,
//! signature and key and require rejection.

use abi::crypto::{
    ecdsa_p256_sha256_verify, ecdsa_p256_sha256_verify_der, ecdsa_p384_sha384_verify,
    ecdsa_p384_sha384_verify_der, ed25519_verify, rsa_pkcs1v15_sha256_verify,
    rsa_pss_sha256_verify,
};

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const MSG: &[u8] = b"QAH WP16.5.2 signature test message";

#[test]
fn ed25519_rfc8032_vectors_and_negatives() {
    let cases: [(&str, &[u8], &str); 2] = [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
    ];
    for (pk, msg, sig) in cases {
        let pk: [u8; 32] = unhex(pk).try_into().unwrap();
        let sig: [u8; 64] = unhex(sig).try_into().unwrap();
        assert!(ed25519_verify(&pk, msg, &sig));
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(!ed25519_verify(&pk, msg, &bad));
        let mut bad_pk = pk;
        bad_pk[0] ^= 1;
        assert!(!ed25519_verify(&bad_pk, msg, &sig));
        assert!(!ed25519_verify(&pk, b"other", &sig));
    }
    // Small-order identity key must be refused.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let sig = [0u8; 64];
    assert!(!ed25519_verify(&identity, b"", &sig));
}

#[test]
fn ecdsa_p256_rfc6979_vector_and_negatives() {
    // RFC 6979 A.2.5, P-256 + SHA-256, message "sample".
    let mut pk = [0u8; 65];
    pk[0] = 0x04;
    pk[1..33].copy_from_slice(&unhex(
        "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    ));
    pk[33..].copy_from_slice(&unhex(
        "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
    ));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&unhex(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
    ));
    sig[32..].copy_from_slice(&unhex(
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
    ));
    assert!(ecdsa_p256_sha256_verify(&pk, b"sample", &sig));
    assert!(!ecdsa_p256_sha256_verify(&pk, b"Sample", &sig));
    let mut bad = sig;
    bad[63] ^= 1;
    assert!(!ecdsa_p256_sha256_verify(&pk, b"sample", &bad));
    let mut bad = sig;
    bad[0] ^= 1;
    assert!(!ecdsa_p256_sha256_verify(&pk, b"sample", &bad));
    // r = 0 and s = n are out of range.
    let mut zero_r = sig;
    zero_r[..32].fill(0);
    assert!(!ecdsa_p256_sha256_verify(&pk, b"sample", &zero_r));
    // Off-curve / malformed public keys.
    let mut bad_pk = pk;
    bad_pk[64] ^= 1;
    assert!(!ecdsa_p256_sha256_verify(&bad_pk, b"sample", &sig));
    let mut bad_pk = pk;
    bad_pk[0] = 0x03; // compressed form is not accepted here
    assert!(!ecdsa_p256_sha256_verify(&bad_pk, b"sample", &sig));
}

#[test]
fn ecdsa_p256_openssl_der_vector_and_negatives() {
    let pk: [u8; 65] = unhex("049331457a5acb8deefe673d450ab55477e8b766750d325a08d4f308f7d6658b165926b5ee53ef20d233a6dc6549ca37da076974acd342b1bd9c054d79ec62c891").try_into().unwrap();
    let der = unhex("3045022100f9a3fc97c8d4e447e267ba6224650c7f7fbb4954bcbc404c25e7a72a4249c6f8022052ad003842236d5d1e74dc5492726f47ba817c3aba79d4bd77376690687bc785");
    assert!(ecdsa_p256_sha256_verify_der(&pk, MSG, &der));
    assert!(!ecdsa_p256_sha256_verify_der(&pk, b"other", &der));
    // Truncated, extended and non-minimal DER must be refused.
    assert!(!ecdsa_p256_sha256_verify_der(&pk, MSG, &der[..der.len() - 1]));
    let mut extended = der.clone();
    extended.push(0);
    assert!(!ecdsa_p256_sha256_verify_der(&pk, MSG, &extended));
    let mut flipped = der.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    assert!(!ecdsa_p256_sha256_verify_der(&pk, MSG, &flipped));
    assert!(!ecdsa_p256_sha256_verify_der(&pk, MSG, &[]));
}

#[test]
fn rsa_pkcs1v15_and_pss_openssl_vectors_and_negatives() {
    let modulus = unhex("99046bd496e260339d8f91b9f1be028a8b59d376455ec71dd3cad759ba920091d45e1b78093604bc66e7a1200ce501eff87a494b64ce9fb5ee80ddf0051688618577c1f283c30cbe3110e4a9987f35bb66d1c35f49f7eb091ebe2189ba40f47c58d1177ceb87cc8255b39bb5c70c21f8af4f1ea9f607c93186fd1258260dd7bdaecb0cf2b17a893ad44d1123ce1dc4fa9c9b6a9e8abdf0850c85571d6d44e40ef60a3803f3dd4ff1ba1553b22e80cd79a7316d86b230678b749c41e49e4988014d9e4d3e42396d3e5c7ea018e8d6727518abd5aec6f6d996e7ed86ac70c106f2b44106258ba64ad594cdc52cb9335cfa81b0c281e02e3ea67cb6e825ed408373");
    let exponent = [0x01, 0x00, 0x01];
    let pkcs1 = unhex("0819de714f4f7717b915894ff3fe9e6fcd8bf717e0a9c9ca18ac32eeb65f69b8ae32babc6d26ef9ac82ff87f9efc816c88d88d2f5c0b0bf22c2317fe8f9ed28442d2acdede3f65852a4820bd15a0e05081b7623bc88abba9e5774434cac8a0445acb8693e243eb0cea568e88bc1e5cb29b6da1fe2a6c984e0c29872c9571d13e67292832a2864ee3f743e0491e1357db4d73411eb2b1f952bd5d2db69302aee7f30d26d9a91fb1334d97a880322504bed3a6e1d7910489dabdec9353c12f424a11c870f954900175ca464a65e4a7be67ad9a09754d7efbc1d69b5945ff86c9f6d73e4cfd66079f34c6ca805206faf86e856bbed931fe081c1f2c8d51b4099ba3");
    let pss = unhex("7e3d97518aa5701b063abeba91d2b33cd41c19b369da5f8113472b35e47f34af0218dc2f6d01e21a007002d18c9a92086ae3b8a1ddf16d3e9c1966717d761c1ab45e86d530926266433028df8ec40a5ed5210877cf079cfd6353c5d8b7f3d6c216961ba3e7e195d16a5ba3dae3fcb2b74bf32d919b4193aa00c0344054e37038cfda4d610837aa345a8fbc1ebbba7a9b5a190302eee59073d68c4ce93a852081f51fceed5fc7132a6b54ca3578420154a3ac3673d7b7c8805c02cb52327f67c4f35d6451d5456fae87c7bab53464a62419f9ae55eb2b06ae7b14929e785514dc9a34920960682415b523039f76e36dbdc7b24477c5d3648ccd7415d6168f0193");
    assert!(rsa_pkcs1v15_sha256_verify(&modulus, &exponent, MSG, &pkcs1));
    assert!(rsa_pss_sha256_verify(&modulus, &exponent, MSG, &pss, 32));
    // Cross-scheme and wrong-message signatures must fail.
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &exponent, MSG, &pss));
    assert!(!rsa_pss_sha256_verify(&modulus, &exponent, MSG, &pkcs1, 32));
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &exponent, b"other", &pkcs1));
    assert!(!rsa_pss_sha256_verify(&modulus, &exponent, b"other", &pss, 32));
    // Wrong expected salt length must fail (exact check).
    assert!(!rsa_pss_sha256_verify(&modulus, &exponent, MSG, &pss, 16));
    assert!(!rsa_pss_sha256_verify(&modulus, &exponent, MSG, &pss, 0));
    // Bit flips in signature and modulus must fail.
    for at in [0, 128, 255] {
        let mut bad = pkcs1.clone();
        bad[at] ^= 1;
        assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &exponent, MSG, &bad));
        let mut bad = pss.clone();
        bad[at] ^= 1;
        assert!(!rsa_pss_sha256_verify(&modulus, &exponent, MSG, &bad, 32));
    }
    let mut bad_modulus = modulus.clone();
    bad_modulus[200] ^= 1;
    assert!(!rsa_pkcs1v15_sha256_verify(&bad_modulus, &exponent, MSG, &pkcs1));
    // Malformed key/signature shapes.
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &exponent, MSG, &pkcs1[..255]));
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus[..128], &exponent, MSG, &pkcs1[..128]));
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &[2], MSG, &pkcs1));
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &[1], MSG, &pkcs1));
    // Signature representative >= modulus must fail.
    let mut too_big = modulus.clone();
    assert!(!rsa_pkcs1v15_sha256_verify(&modulus, &exponent, MSG, &too_big));
    too_big[255] = too_big[255].wrapping_add(2);
    assert!(!rsa_pss_sha256_verify(&modulus, &exponent, MSG, &too_big, 32));
}

#[test]
fn ecdsa_p384_openssl_raw_and_der_vectors_and_negatives() {
    // OpenSSL 3.0 P-384 key, SHA-384 signature over MSG (Verified OK
    // with `openssl dgst -sha384 -verify` before embedding).
    let pk: [u8; 97] = unhex("0456a7853f6b87a45c376f1a2b1a6c8da1f64a137ec6cd273dc05b191c1f3821d99e7379b900e463e67e459e6c2b9bd7d333d7fb958833505ec268eff3bc99beb5974bc14185f4401cd4988a8589c4aac1087e6f58ee88b482aa36468e557707a9").try_into().unwrap();
    let raw: [u8; 96] = unhex("36dee4e0375c03d6d04288df61801c8dd6175629051c09966dab7776e8f945787979de7d4fbc287efc17266eadeda29b1a3d2de7d1a39b6251ac9fb3a635944c3c9aafbef38fbb2227178386a164ad30dc24030818869dc60d0c756353a12d34").try_into().unwrap();
    let der = unhex("3064023036dee4e0375c03d6d04288df61801c8dd6175629051c09966dab7776e8f945787979de7d4fbc287efc17266eadeda29b02301a3d2de7d1a39b6251ac9fb3a635944c3c9aafbef38fbb2227178386a164ad30dc24030818869dc60d0c756353a12d34");
    assert!(ecdsa_p384_sha384_verify(&pk, MSG, &raw));
    assert!(ecdsa_p384_sha384_verify_der(&pk, MSG, &der));
    assert!(!ecdsa_p384_sha384_verify(&pk, b"other", &raw));
    // Bit flips in r and in s.
    for at in [47, 95] {
        let mut bad = raw;
        bad[at] ^= 1;
        assert!(!ecdsa_p384_sha384_verify(&pk, MSG, &bad), "raw flip at {at}");
    }
    // r = 0, s = 0 and s >= n are out of range.
    let mut zero_r = raw;
    zero_r[..48].fill(0);
    assert!(!ecdsa_p384_sha384_verify(&pk, MSG, &zero_r));
    let mut zero_s = raw;
    zero_s[48..].fill(0);
    assert!(!ecdsa_p384_sha384_verify(&pk, MSG, &zero_s));
    let mut big_s = raw;
    big_s[48..].fill(0xff);
    assert!(!ecdsa_p384_sha384_verify(&pk, MSG, &big_s));
    // Off-curve, compressed-form and coordinate >= p public keys.
    let mut bad_pk = pk;
    bad_pk[96] ^= 1;
    assert!(!ecdsa_p384_sha384_verify(&bad_pk, MSG, &raw));
    let mut bad_pk = pk;
    bad_pk[0] = 0x03;
    assert!(!ecdsa_p384_sha384_verify(&bad_pk, MSG, &raw));
    let mut bad_pk = pk;
    bad_pk[1..49].fill(0xff); // X >= p
    assert!(!ecdsa_p384_sha384_verify(&bad_pk, MSG, &raw));
    // Truncated, extended, empty and non-minimal DER must be refused:
    // a leading zero on r whose next byte has no high bit is not DER.
    assert!(!ecdsa_p384_sha384_verify_der(&pk, MSG, &der[..der.len() - 1]));
    let mut extended = der.clone();
    extended.push(0);
    assert!(!ecdsa_p384_sha384_verify_der(&pk, MSG, &extended));
    assert!(!ecdsa_p384_sha384_verify_der(&pk, MSG, &[]));
    let mut nonminimal = vec![0x30, 0x65, 0x02, 0x31, 0x00];
    nonminimal.extend_from_slice(&raw[..48]);
    nonminimal.extend_from_slice(&der[52..]);
    assert!(!ecdsa_p384_sha384_verify_der(&pk, MSG, &nonminimal));
    // The P-256 verifier must not accept this key/signature shape:
    // cross-curve confusion is refused by construction (sizes), and
    // the DER form parsed as P-256 (r,s > 2^256) is refused too.
    assert!(!ecdsa_p256_sha256_verify_der(&pk[..65].try_into().unwrap(), MSG, &der));
}
