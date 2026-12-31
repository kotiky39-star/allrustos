//! WP16.5.3: X.509 path validation for a future TLS 1.3 client.
//!
//! Strict DER parsing of TBSCertificate plus RFC 5280-style path
//! validation in a deliberately narrow profile, on top of the
//! signature checks from WP16.5.2 ([`crate::crypto`]). No external
//! crates, only `core`, no allocation: certificates are borrowed
//! slices, the path is a fixed-size array.
//!
//! Profile (anything outside it is refused, never silently accepted):
//! * X.509 v3 only, DER ≤ [`MAX_DER`] bytes per certificate, path
//!   length ≤ [`MAX_CHAIN`] certificates including leaf and anchor;
//! * signature algorithms: ECDSA with SHA-256 or SHA-384 (issuer key
//!   P-256 or P-384, any pairing: the OID names the hash, not the
//!   curve), RSA PKCS#1 v1.5/SHA-256, RSA-PSS/SHA-256/MGF1-SHA-256
//!   (parameters parsed, salt length enforced), Ed25519. No SHA-1,
//!   no SHA-512, no P-521;
//! * subject public keys: EC P-256, EC P-384, RSA 2048..=4096,
//!   Ed25519;
//! * basicConstraints CA/pathLen, keyUsage, extKeyUsage (serverAuth),
//!   subjectAltName are processed; an unknown critical extension, or
//!   a known-but-unprocessed one (nameConstraints, policy*,
//!   inhibitAnyPolicy) in any form, refuses the certificate;
//! * identity is RFC 6125: dNSName/iPAddress SAN only, wildcard is
//!   exactly one leftmost label, no CN fallback, no partial wildcard;
//! * issuer/subject chaining compares the exact DER encoding of Name
//!   (real chains are byte-identical there; no name normalisation);
//! * validity is checked against a caller-supplied trusted time.
//!   `None` (untrusted/unknown time) refuses before anything else —
//!   there is no "continue anyway" mode. Where trusted time and the
//!   root store come from is WP16.5.4 (a decision for Maxim); this
//!   module embeds no roots and reads no clock.
//!
//! Not implemented, honestly: CRL/OCSP revocation, certificate
//! policies, name constraints, AIA chasing, cross-certificate policy
//! mapping. A certificate that needs them is refused, not waved
//! through.

use crate::crypto::sig::{
    ecdsa_p256_sha256_verify_der, ecdsa_p256_sha384_verify_der, ecdsa_p384_sha256_verify_der,
    ecdsa_p384_sha384_verify_der,
};
use crate::crypto::{ed25519_verify, rsa_pkcs1v15_sha256_verify, rsa_pss_sha256_verify};
use core::fmt::{self, Display};

/// Maximum DER size of one certificate.
pub const MAX_DER: usize = 16 * 1024;
/// Maximum path length, leaf and trust anchor included.
pub const MAX_CHAIN: usize = 8;
/// Maximum number of presented intermediates considered.
pub const MAX_INTERMEDIATES: usize = 16;
/// Maximum extensions per certificate.
pub const MAX_EXTENSIONS: usize = 32;
/// Maximum GeneralName entries in subjectAltName.
pub const MAX_SAN: usize = 64;
/// Maximum DER size of an issuer/subject Name.
pub const MAX_NAME: usize = 1024;
/// Maximum roots enumerated from the trust store.
pub const MAX_ROOTS: usize = 512;
/// Budget of signature verifications during path building; bounds
/// work against crafted cross-signed intermediate sets.
pub const MAX_VERIFY_ATTEMPTS: usize = 64;

const SEQ: u8 = 0x30;
const SET: u8 = 0x31;
const OID_TAG: u8 = 0x06;

// Extension OIDs (DER content bytes).
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_IAN: &[u8] = &[0x55, 0x1d, 0x12]; // 2.5.29.18
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e]; // 2.5.29.30
const OID_CRLDP: &[u8] = &[0x55, 0x1d, 0x1f]; // 2.5.29.31
const OID_CERT_POLICIES: &[u8] = &[0x55, 0x1d, 0x20]; // 2.5.29.32
const OID_POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21]; // 2.5.29.33
const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e]; // 2.5.29.14
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23]; // 2.5.29.35
const OID_POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24]; // 2.5.29.36
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36]; // 2.5.29.54
const OID_AIA: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01]; // 1.3.6.1.5.5.7.1.1
const OID_SCT: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02,
]; // 1.3.6.1.4.1.11129.2.4.2
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const OID_ANY_EKU: &[u8] = &[0x55, 0x1d, 0x25, 0x00]; // 2.5.29.37.0

// Algorithm OIDs (DER content bytes).
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_RSA_PKCS1_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Why a certificate or path was refused. Every variant is a hard
/// refusal; there is no partial credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// DER framing is not strict/canonical or input is oversized.
    Der,
    /// Not an X.509 v3 certificate in the supported shape.
    Certificate,
    /// Serial number malformed.
    Serial,
    /// Issuer/subject Name malformed or oversized.
    Name,
    /// Validity fields malformed.
    Time,
    /// Extension set malformed (duplicates, limits, bad values).
    Extensions,
    /// Unknown critical extension, or a known extension this
    /// profile does not process (nameConstraints and friends).
    UnknownCriticalExtension,
    /// subjectAltName malformed (including partial wildcards).
    San,
    /// Signature or public-key algorithm outside the profile.
    UnsupportedAlgorithm,
    /// Public key malformed or too weak (e.g. RSA < 2048 bits).
    UnsupportedKey,
    /// Reference identifier is not a valid DNS name / IP literal.
    Host,
    /// Caller supplied no trusted time; refuse unconditionally.
    UntrustedTime,
    /// No chain to a trust anchor exists in the presented material.
    UnknownIssuer,
    /// Path would exceed [`MAX_CHAIN`] or a work/size limit hit.
    LimitExceeded,
    /// A signature on the path does not verify.
    BadSignature,
    /// An issuer on the path is not a CA (basicConstraints).
    NotCa,
    /// The leaf itself is a CA certificate.
    LeafIsCa,
    /// basicConstraints pathLenConstraint exceeded.
    PathLenExceeded,
    /// keyUsage does not permit the required use.
    KeyUsage,
    /// extKeyUsage does not permit serverAuth.
    ExtKeyUsage,
    /// Certificate is not yet valid at the trusted time.
    NotYetValid,
    /// Certificate is expired at the trusted time.
    Expired,
    /// Leaf has no dNSName (or iPAddress) SAN; CN is never used.
    NoSan,
    /// SAN present but does not match the reference identifier.
    NameMismatch,
}

impl Error {
    pub fn label(self) -> &'static str {
        match self {
            Self::Der => "der-framing",
            Self::Certificate => "unsupported-certificate-shape",
            Self::Serial => "invalid-serial",
            Self::Name => "invalid-name",
            Self::Time => "invalid-validity-fields",
            Self::Extensions => "invalid-extensions",
            Self::UnknownCriticalExtension => "unknown-critical-extension",
            Self::San => "invalid-san",
            Self::UnsupportedAlgorithm => "unsupported-algorithm",
            Self::UnsupportedKey => "unsupported-key",
            Self::Host => "unsupported-dns-name",
            Self::UntrustedTime => "untrusted-time",
            Self::UnknownIssuer => "unknown-issuer",
            Self::LimitExceeded => "limit-exceeded",
            Self::BadSignature => "bad-signature",
            Self::NotCa => "issuer-not-ca",
            Self::LeafIsCa => "leaf-is-ca",
            Self::PathLenExceeded => "pathlen-exceeded",
            Self::KeyUsage => "key-usage",
            Self::ExtKeyUsage => "ext-key-usage",
            Self::NotYetValid => "not-yet-valid",
            Self::Expired => "expired",
            Self::NoSan => "no-san",
            Self::NameMismatch => "name-mismatch",
        }
    }

    /// Preference when several candidate paths fail: a concrete
    /// failure on a complete path explains more than "no issuer".
    fn rank(self) -> u8 {
        match self {
            Self::UnknownIssuer => 0,
            Self::LimitExceeded => 1,
            Self::BadSignature => 2,
            _ => 3,
        }
    }
}

/// Calendar date-time (UTC) as written in the certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Calendar {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl Display for Calendar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

impl Calendar {
    /// Unix seconds. Days-from-civil (Howard Hinnant's algorithm);
    /// years here are 1950..=9999 so the result is exact in i64.
    pub fn unix_seconds(self) -> i64 {
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = i64::from((self.month + 9) % 12);
        let doy = (153 * mp + 2) / 5 + i64::from(self.day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.minute) * 60
            + i64::from(self.second)
    }
}

/// Subject public key, in the exact form the WP16.5.2 verifiers take.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicKey<'a> {
    /// Uncompressed SEC 1 point `0x04 || X || Y`.
    EcP256([u8; 65]),
    /// Uncompressed SEC 1 point `0x04 || X || Y` on P-384.
    EcP384([u8; 97]),
    /// RSA modulus (no leading zero) and exponent, big-endian.
    Rsa { modulus: &'a [u8], exponent: &'a [u8] },
    Ed25519([u8; 32]),
}

/// Signature algorithm of a certificate (inner and outer must agree).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// ecdsa-with-SHA256; issuer key may be P-256 or P-384.
    EcdsaSha256,
    /// ecdsa-with-SHA384; issuer key may be P-256 or P-384.
    EcdsaSha384,
    RsaPkcs1Sha256,
    RsaPssSha256 { salt_len: u16 },
    Ed25519,
}

/// keyUsage bits (RFC 5280 §4.2.1.3), bit 0 = digitalSignature.
pub mod key_usage {
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    pub const CRL_SIGN: u16 = 1 << 6;
}

/// A parsed certificate: borrowed DER, no allocation, no trust yet.
/// Parsing alone authenticates nothing; use [`validate`].
#[derive(Clone, Copy, Debug)]
pub struct Certificate<'a> {
    /// Whole certificate DER.
    pub der: &'a [u8],
    /// TBSCertificate DER (the signed bytes).
    pub tbs: &'a [u8],
    pub serial: &'a [u8],
    /// Issuer Name, exact DER TLV.
    pub issuer: &'a [u8],
    /// Subject Name, exact DER TLV.
    pub subject: &'a [u8],
    pub not_before: Calendar,
    pub not_after: Calendar,
    pub spki: PublicKey<'a>,
    pub signature_algorithm: SignatureAlgorithm,
    /// Signature bytes (BIT STRING contents, unused-bits byte removed).
    pub signature: &'a [u8],
    /// basicConstraints cA (false when the extension is absent).
    pub is_ca: bool,
    pub has_basic_constraints: bool,
    pub path_len: Option<u8>,
    /// keyUsage bits when the extension is present.
    pub key_usage: Option<u16>,
    /// `Some(true)` when extKeyUsage is present and permits
    /// serverAuth (directly or via anyExtendedKeyUsage).
    pub ext_key_usage_server_auth: Option<bool>,
    /// subjectAltName GeneralNames contents when present.
    pub san: Option<&'a [u8]>,
    pub san_critical: bool,
}

// ---------------------------------------------------------------------
// Strict DER reader: single-byte tags, minimal lengths, no indefinite
// form. Returns (tag, content, full TLV).
// ---------------------------------------------------------------------
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), Error> {
        let input = self.0;
        let ([tag, len], rest) = input.split_first_chunk::<2>().ok_or(Error::Der)?;
        if *tag == 0 || tag & 0x1f == 0x1f {
            return Err(Error::Der);
        }
        let (size, value) = if len & 0x80 == 0 {
            (usize::from(*len), rest)
        } else {
            let count = usize::from(len & 0x7f);
            if !(1..=2).contains(&count) {
                return Err(Error::Der);
            }
            let (encoded, tail) = rest.split_at_checked(count).ok_or(Error::Der)?;
            if encoded[0] == 0 {
                return Err(Error::Der);
            }
            let size = encoded
                .iter()
                .fold(0usize, |x, &b| (x << 8) | usize::from(b));
            if size < 128 {
                return Err(Error::Der);
            }
            (size, tail)
        };
        let (field, remaining) = value.split_at_checked(size).ok_or(Error::Der)?;
        let tlv = &input[..input.len() - remaining.len()];
        self.0 = remaining;
        Ok((*tag, field, tlv))
    }

    fn take(&mut self, expected: u8) -> Result<&'a [u8], Error> {
        let (tag, data, _) = self.next()?;
        if tag != expected {
            return Err(Error::Certificate);
        }
        Ok(data)
    }

    fn take_tlv(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), Error> {
        let (tag, data, tlv) = self.next()?;
        if tag != expected {
            return Err(Error::Certificate);
        }
        Ok((data, tlv))
    }

    fn done(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Der)
        }
    }
}

fn oid_valid(data: &[u8]) -> bool {
    if data.is_empty() || data.len() > 32 {
        return false;
    }
    let mut start = true;
    for &byte in data {
        if start && byte == 0x80 {
            return false;
        }
        start = byte & 0x80 == 0;
    }
    start
}

/// BIT STRING contents are well-formed DER (unused bits are zero).
fn bitstring_valid(data: &[u8]) -> bool {
    let Some((&unused, value)) = data.split_first() else {
        return false;
    };
    if unused > 7 {
        return false;
    }
    match value.last() {
        Some(&last) => unused == 0 || last & ((1u8 << unused) - 1) == 0,
        None => unused == 0,
    }
}

/// AlgorithmIdentifier: returns (OID content, parameters content+tag
/// when present). Parameters are returned as the full TLV.
fn algorithm_id<'a>(data: &'a [u8]) -> Result<(&'a [u8], Option<(u8, &'a [u8])>), Error> {
    let mut a = Der(data);
    let oid = a.take(OID_TAG)?;
    if !oid_valid(oid) {
        return Err(Error::Certificate);
    }
    let params = if a.0.is_empty() {
        None
    } else {
        let (tag, content, _) = a.next()?;
        Some((tag, content))
    };
    a.done()?;
    Ok((oid, params))
}

fn params_absent_or_null(params: Option<(u8, &[u8])>) -> bool {
    matches!(params, None | Some((0x05, [])))
}

/// RSASSA-PSS-params (RFC 8017 A.2.3): hash and MGF must be SHA-256 /
/// MGF1-SHA-256 explicitly (defaults are SHA-1 and refused), trailer
/// must be 1. Returns the salt length (default 20).
fn pss_salt_len(params: Option<(u8, &[u8])>) -> Result<u16, Error> {
    let Some((SEQ, content)) = params else {
        return Err(Error::UnsupportedAlgorithm);
    };
    let mut fields = Der(content);
    let mut salt_len: u16 = 20;
    let mut seen_hash = false;
    let mut seen_mgf = false;
    let mut last_tag = 0u8;
    while !fields.0.is_empty() {
        let (tag, value, _) = fields.next()?;
        if !(0xa0..=0xa3).contains(&tag) || tag <= last_tag {
            return Err(Error::UnsupportedAlgorithm);
        }
        last_tag = tag;
        let mut inner = Der(value);
        match tag {
            0xa0 => {
                let (oid, p) = algorithm_id(inner.take(SEQ)?)?;
                if oid != OID_SHA256 || !params_absent_or_null(p) {
                    return Err(Error::UnsupportedAlgorithm);
                }
                seen_hash = true;
            }
            0xa1 => {
                let (oid, p) = algorithm_id(inner.take(SEQ)?)?;
                if oid != OID_MGF1 {
                    return Err(Error::UnsupportedAlgorithm);
                }
                let Some((SEQ, mgf_params)) = p else {
                    return Err(Error::UnsupportedAlgorithm);
                };
                let (hash_oid, hp) = algorithm_id(mgf_params)?;
                if hash_oid != OID_SHA256 || !params_absent_or_null(hp) {
                    return Err(Error::UnsupportedAlgorithm);
                }
                seen_mgf = true;
            }
            0xa2 => {
                let raw = inner.take(0x02)?;
                salt_len = small_uint(raw).ok_or(Error::UnsupportedAlgorithm)?;
                if salt_len > 512 {
                    return Err(Error::UnsupportedAlgorithm);
                }
            }
            _ => {
                // trailerField, default 1; anything else is refused.
                if inner.take(0x02)? != [1] {
                    return Err(Error::UnsupportedAlgorithm);
                }
            }
        }
        inner.done()?;
    }
    if !seen_hash || !seen_mgf {
        return Err(Error::UnsupportedAlgorithm);
    }
    Ok(salt_len)
}

/// Non-negative DER INTEGER that fits in u16, minimal encoding.
fn small_uint(raw: &[u8]) -> Option<u16> {
    if raw.is_empty() || raw.len() > 3 || raw[0] & 0x80 != 0 {
        return None;
    }
    let value = if raw[0] == 0 {
        if raw.len() == 1 {
            return Some(0);
        }
        if raw[1] & 0x80 == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    if value.len() > 2 {
        return None;
    }
    Some(value.iter().fold(0u16, |x, &b| (x << 8) | u16::from(b)))
}

fn signature_algorithm(data: &[u8]) -> Result<SignatureAlgorithm, Error> {
    let (oid, params) = algorithm_id(data)?;
    match oid {
        OID_ECDSA_SHA256 | OID_ECDSA_SHA384 => {
            // RFC 5758: parameters MUST be absent.
            if params.is_some() {
                return Err(Error::UnsupportedAlgorithm);
            }
            Ok(if oid == OID_ECDSA_SHA256 {
                SignatureAlgorithm::EcdsaSha256
            } else {
                SignatureAlgorithm::EcdsaSha384
            })
        }
        OID_RSA_PKCS1_SHA256 => {
            if !params_absent_or_null(params) {
                return Err(Error::UnsupportedAlgorithm);
            }
            Ok(SignatureAlgorithm::RsaPkcs1Sha256)
        }
        OID_RSA_PSS => Ok(SignatureAlgorithm::RsaPssSha256 {
            salt_len: pss_salt_len(params)?,
        }),
        OID_ED25519 => {
            if params.is_some() {
                return Err(Error::UnsupportedAlgorithm);
            }
            Ok(SignatureAlgorithm::Ed25519)
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

fn spki<'a>(data: &'a [u8]) -> Result<PublicKey<'a>, Error> {
    let mut key = Der(data);
    let (oid, params) = algorithm_id(key.take(SEQ)?)?;
    let bits = key.take(0x03)?;
    key.done()?;
    if !bitstring_valid(bits) || bits.first() != Some(&0) {
        return Err(Error::UnsupportedKey);
    }
    let raw = &bits[1..];
    match oid {
        OID_EC_PUBLIC_KEY => {
            let Some((OID_TAG, curve)) = params else {
                return Err(Error::UnsupportedAlgorithm);
            };
            match curve {
                OID_P256 => {
                    let point: [u8; 65] =
                        raw.try_into().map_err(|_| Error::UnsupportedKey)?;
                    if point[0] != 0x04 {
                        return Err(Error::UnsupportedKey);
                    }
                    Ok(PublicKey::EcP256(point))
                }
                OID_P384 => {
                    let point: [u8; 97] =
                        raw.try_into().map_err(|_| Error::UnsupportedKey)?;
                    if point[0] != 0x04 {
                        return Err(Error::UnsupportedKey);
                    }
                    Ok(PublicKey::EcP384(point))
                }
                _ => Err(Error::UnsupportedAlgorithm),
            }
        }
        OID_RSA_ENCRYPTION | OID_RSA_PSS => {
            if oid == OID_RSA_ENCRYPTION {
                if !params_absent_or_null(params) {
                    return Err(Error::UnsupportedAlgorithm);
                }
            } else if params.is_some() {
                // PSS-restricted key: parameters must still be the
                // SHA-256 profile this module verifies.
                pss_salt_len(params)?;
            }
            let mut outer = Der(raw);
            let mut rsa = Der(outer.take(SEQ)?);
            outer.done()?;
            let modulus = rsa.take(0x02)?;
            let exponent = rsa.take(0x02)?;
            rsa.done()?;
            let modulus = strip_integer(modulus).ok_or(Error::UnsupportedKey)?;
            let exponent = strip_integer(exponent).ok_or(Error::UnsupportedKey)?;
            // Same bounds the WP16.5.2 verifier enforces; checked
            // here so a weak key is refused even before use.
            if !(256..=512).contains(&modulus.len())
                || modulus[modulus.len() - 1] & 1 == 0
                || exponent.is_empty()
                || exponent.len() > 8
                || exponent[exponent.len() - 1] & 1 == 0
            {
                return Err(Error::UnsupportedKey);
            }
            let e = exponent.iter().fold(0u64, |x, &b| (x << 8) | u64::from(b));
            if e < 3 {
                return Err(Error::UnsupportedKey);
            }
            Ok(PublicKey::Rsa { modulus, exponent })
        }
        OID_ED25519 => {
            if params.is_some() {
                return Err(Error::UnsupportedAlgorithm);
            }
            let key: [u8; 32] = raw.try_into().map_err(|_| Error::UnsupportedKey)?;
            Ok(PublicKey::Ed25519(key))
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// Positive minimal DER INTEGER contents without the sign pad.
fn strip_integer(raw: &[u8]) -> Option<&[u8]> {
    if raw.is_empty() || raw[0] & 0x80 != 0 {
        return None;
    }
    if raw[0] == 0 {
        if raw.len() == 1 || raw[1] & 0x80 == 0 {
            return None;
        }
        Some(&raw[1..])
    } else {
        Some(raw)
    }
}

/// Name ::= SEQUENCE OF RelativeDistinguishedName (SET OF ATV).
/// Structure and limits are checked; the value is compared as DER.
fn check_name(content: &[u8], allow_empty: bool) -> Result<(), Error> {
    if content.len() > MAX_NAME {
        return Err(Error::Name);
    }
    if content.is_empty() {
        return if allow_empty { Ok(()) } else { Err(Error::Name) };
    }
    let mut rdns = Der(content);
    let mut count = 0usize;
    while !rdns.0.is_empty() {
        count += 1;
        if count > 32 {
            return Err(Error::Name);
        }
        let mut set = Der(rdns.take(SET)?);
        if set.0.is_empty() {
            return Err(Error::Name);
        }
        let mut atvs = 0usize;
        while !set.0.is_empty() {
            atvs += 1;
            if atvs > 8 {
                return Err(Error::Name);
            }
            let mut atv = Der(set.take(SEQ)?);
            if !oid_valid(atv.take(OID_TAG)?) {
                return Err(Error::Name);
            }
            atv.next()?; // value: any single TLV
            atv.done()?;
        }
    }
    Ok(())
}

fn two_digits(a: &[u8]) -> Option<u8> {
    if let [x, y] = a
        && x.is_ascii_digit()
        && y.is_ascii_digit()
    {
        Some(10 * (x - b'0') + (y - b'0'))
    } else {
        None
    }
}

fn parse_time(tag: u8, raw: &[u8]) -> Option<Calendar> {
    if raw.last() != Some(&b'Z') {
        return None;
    }
    let (year, tail) = match tag {
        0x17 if raw.len() == 13 => {
            let y = u16::from(two_digits(&raw[..2])?);
            (if y >= 50 { 1900 + y } else { 2000 + y }, &raw[2..12])
        }
        0x18 if raw.len() == 15 => {
            let y = 100 * u16::from(two_digits(&raw[..2])?) + u16::from(two_digits(&raw[2..4])?);
            if y < 2050 {
                return None;
            }
            (y, &raw[4..14])
        }
        _ => return None,
    };
    let month = two_digits(&tail[..2])?;
    let day = two_digits(&tail[2..4])?;
    let hour = two_digits(&tail[4..6])?;
    let minute = two_digits(&tail[6..8])?;
    let second = two_digits(&tail[8..])?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        2 => 28 + u8::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return None,
    };
    if !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(Calendar {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

// ---------------------------------------------------------------------
// DNS names (RFC 6125 reference identifiers and SAN patterns).
// ---------------------------------------------------------------------

/// LDH DNS name: labels of letters/digits/hyphens, no leading or
/// trailing hyphen, total ≤253. A-labels (`xn--…`) are ordinary LDH
/// here; internationalised names must arrive already punycoded.
pub fn is_dns_name(host: &[u8]) -> bool {
    if !(1..=253).contains(&host.len()) {
        return false;
    }
    for label in host.split(|&v| v == b'.') {
        if !(1..=63).contains(&label.len())
            || !label[0].is_ascii_alphanumeric()
            || !label[label.len() - 1].is_ascii_alphanumeric()
            || label
                .iter()
                .any(|b| !b.is_ascii_alphanumeric() && *b != b'-')
        {
            return false;
        }
    }
    true
}

/// A SAN dNSName is either a DNS name or `*.` + DNS name with at
/// least two labels. Partial wildcards are malformed, full stop.
fn san_dns_pattern_valid(name: &[u8]) -> bool {
    if let Some(suffix) = name.strip_prefix(b"*.") {
        suffix.contains(&b'.') && is_dns_name(suffix)
    } else {
        !name.contains(&b'*') && is_dns_name(name)
    }
}

fn dns_pattern_matches(host: &[u8], pattern: &[u8]) -> bool {
    if let Some(suffix) = pattern.strip_prefix(b"*.") {
        let Some(at) = host.iter().position(|&b| b == b'.') else {
            return false;
        };
        host[at + 1..].eq_ignore_ascii_case(suffix)
    } else {
        host.eq_ignore_ascii_case(pattern)
    }
}

/// Parse an IPv4/IPv6 literal into 4 or 16 bytes (for iPAddress SAN
/// comparison). Leading zeros in IPv4 parts are refused (octal
/// ambiguity); IPv6 supports `::` and an embedded IPv4 tail.
fn parse_ip(host: &[u8]) -> Option<([u8; 16], usize)> {
    if host.contains(&b':') {
        parse_ipv6(host).map(|bytes| (bytes, 16))
    } else {
        parse_ipv4(host).map(|bytes| {
            let mut out = [0u8; 16];
            out[..4].copy_from_slice(&bytes);
            (out, 4)
        })
    }
}

fn parse_ipv4(host: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = host.split(|&b| b == b'.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part[0] == b'0') {
            return None;
        }
        let mut value: u16 = 0;
        for &b in part {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u16::from(b - b'0');
        }
        if value > 255 {
            return None;
        }
        *slot = value as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv6(host: &[u8]) -> Option<[u8; 16]> {
    // Split around "::" (at most one).
    let mut groups = [0u16; 8];
    let mut count = 0usize;
    let mut compress_at: Option<usize> = None;
    let mut rest = host;
    if let Some(tail) = rest.strip_prefix(b"::") {
        compress_at = Some(0);
        rest = tail;
        if rest.is_empty() {
            return Some([0u8; 16]);
        }
    } else if rest.first() == Some(&b':') {
        return None;
    }
    loop {
        if count >= 8 {
            return None;
        }
        let (group, tail) = match rest.iter().position(|&b| b == b':') {
            Some(at) => (&rest[..at], Some(&rest[at + 1..])),
            None => (rest, None),
        };
        if group.contains(&b'.') {
            // Embedded IPv4 tail fills the last two groups.
            if tail.is_some() || count > 6 {
                return None;
            }
            let v4 = parse_ipv4(group)?;
            groups[count] = u16::from_be_bytes([v4[0], v4[1]]);
            groups[count + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            count += 2;
            break;
        }
        if group.is_empty() || group.len() > 4 {
            return None;
        }
        let mut value: u16 = 0;
        for &b in group {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => return None,
            };
            value = (value << 4) | digit;
        }
        groups[count] = value;
        count += 1;
        match tail {
            None => break,
            Some(tail) => {
                if let Some(after) = tail.strip_prefix(b":") {
                    if compress_at.is_some() {
                        return None;
                    }
                    compress_at = Some(count);
                    if after.is_empty() {
                        break;
                    }
                    rest = after;
                } else {
                    if tail.is_empty() {
                        return None;
                    }
                    rest = tail;
                }
            }
        }
    }
    let mut out = [0u8; 16];
    match compress_at {
        None => {
            if count != 8 {
                return None;
            }
            for (i, g) in groups.iter().enumerate() {
                out[2 * i..2 * i + 2].copy_from_slice(&g.to_be_bytes());
            }
        }
        Some(at) => {
            if count >= 8 {
                return None;
            }
            let tail_groups = count - at;
            for i in 0..at {
                out[2 * i..2 * i + 2].copy_from_slice(&groups[i].to_be_bytes());
            }
            for i in 0..tail_groups {
                let pos = 8 - tail_groups + i;
                out[2 * pos..2 * pos + 2].copy_from_slice(&groups[at + i].to_be_bytes());
            }
        }
    }
    Some(out)
}

/// Result of comparing a DNS reference identifier with the SAN.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsMatch {
    Matches,
    Differs,
    NoDnsSan,
}

// ---------------------------------------------------------------------
// Extensions.
// ---------------------------------------------------------------------
struct Extensions<'a> {
    is_ca: bool,
    has_basic_constraints: bool,
    path_len: Option<u8>,
    key_usage: Option<u16>,
    ext_key_usage_server_auth: Option<bool>,
    san: Option<&'a [u8]>,
    san_critical: bool,
}

fn parse_basic_constraints(value: &[u8]) -> Result<(bool, Option<u8>), Error> {
    let mut wrapper = Der(value);
    let mut bc = Der(wrapper.take(SEQ)?);
    wrapper.done()?;
    let mut is_ca = false;
    let mut path_len = None;
    if !bc.0.is_empty() && bc.0[0] == 0x01 {
        // cA default FALSE must not be encoded (DER); only TRUE.
        if bc.take(0x01)? != [0xff] {
            return Err(Error::Extensions);
        }
        is_ca = true;
    }
    if !bc.0.is_empty() {
        let raw = bc.take(0x02)?;
        let value = small_uint(raw).ok_or(Error::Extensions)?;
        if !is_ca || value > 255 {
            return Err(Error::Extensions);
        }
        path_len = Some(value as u8);
    }
    bc.done()?;
    Ok((is_ca, path_len))
}

fn parse_key_usage(value: &[u8]) -> Result<u16, Error> {
    let mut wrapper = Der(value);
    let bits = wrapper.take(0x03)?;
    wrapper.done()?;
    if !bitstring_valid(bits) || bits.len() < 2 || bits.len() > 3 {
        return Err(Error::Extensions);
    }
    let unused = bits[0];
    let mut usage: u16 = 0;
    for (i, &byte) in bits[1..].iter().enumerate() {
        for bit in 0..8 {
            if byte & (0x80 >> bit) != 0 {
                usage |= 1 << (i * 8 + bit);
            }
        }
    }
    // DER: trailing zero bits are trimmed, so the last byte must be
    // non-zero and `unused` must match its trailing zeros exactly.
    let last = bits[bits.len() - 1];
    if last == 0 || unused != last.trailing_zeros() as u8 {
        return Err(Error::Extensions);
    }
    if usage == 0 {
        return Err(Error::Extensions);
    }
    Ok(usage)
}

fn parse_ext_key_usage(value: &[u8]) -> Result<bool, Error> {
    let mut wrapper = Der(value);
    let mut list = Der(wrapper.take(SEQ)?);
    wrapper.done()?;
    if list.0.is_empty() {
        return Err(Error::Extensions);
    }
    let mut server_auth = false;
    let mut count = 0usize;
    while !list.0.is_empty() {
        count += 1;
        if count > 32 {
            return Err(Error::Extensions);
        }
        let oid = list.take(OID_TAG)?;
        if !oid_valid(oid) {
            return Err(Error::Extensions);
        }
        if oid == OID_SERVER_AUTH || oid == OID_ANY_EKU {
            server_auth = true;
        }
    }
    Ok(server_auth)
}

/// Validate GeneralNames framing and every dNSName/iPAddress entry.
/// Other name forms are framed only and never used as identity.
fn check_san(value: &[u8]) -> Result<&[u8], Error> {
    let mut wrapper = Der(value);
    let names = wrapper.take(SEQ)?;
    wrapper.done()?;
    if names.is_empty() {
        return Err(Error::San);
    }
    let mut items = Der(names);
    let mut count = 0usize;
    while !items.0.is_empty() {
        count += 1;
        if count > MAX_SAN {
            return Err(Error::San);
        }
        let (tag, entry, _) = items.next().map_err(|_| Error::San)?;
        match tag {
            0x82 => {
                if !san_dns_pattern_valid(entry) {
                    return Err(Error::San);
                }
            }
            0x87 => {
                if !matches!(entry.len(), 4 | 16) {
                    return Err(Error::San);
                }
            }
            // otherName, rfc822Name, x400, directoryName, ediParty,
            // URI, registeredID: framing only, never identity.
            0xa0 | 0x81 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x88 => {}
            _ => return Err(Error::San),
        }
    }
    Ok(names)
}

fn parse_extensions<'a>(raw: &'a [u8]) -> Result<Extensions<'a>, Error> {
    // raw is the [3] EXPLICIT contents: one SEQUENCE OF Extension.
    let mut wrapper = Der(raw);
    let mut list = Der(wrapper.take(SEQ)?);
    wrapper.done()?;
    if list.0.is_empty() {
        return Err(Error::Extensions);
    }
    let mut out = Extensions {
        is_ca: false,
        has_basic_constraints: false,
        path_len: None,
        key_usage: None,
        ext_key_usage_server_auth: None,
        san: None,
        san_critical: false,
    };
    let mut seen: [&[u8]; MAX_EXTENSIONS] = [&[]; MAX_EXTENSIONS];
    let mut used = 0usize;
    while !list.0.is_empty() {
        if used == MAX_EXTENSIONS {
            return Err(Error::Extensions);
        }
        let mut ext = Der(list.take(SEQ)?);
        let oid = ext.take(OID_TAG)?;
        if !oid_valid(oid) {
            return Err(Error::Extensions);
        }
        if seen[..used].contains(&oid) {
            return Err(Error::Extensions);
        }
        seen[used] = oid;
        used += 1;
        let critical = if ext.0.first() == Some(&0x01) {
            // critical default FALSE must not be encoded (DER).
            if ext.take(0x01)? != [0xff] {
                return Err(Error::Extensions);
            }
            true
        } else {
            false
        };
        let value = ext.take(0x04)?;
        ext.done()?;
        match oid {
            OID_BASIC_CONSTRAINTS => {
                let (is_ca, path_len) = parse_basic_constraints(value)?;
                out.is_ca = is_ca;
                out.has_basic_constraints = true;
                out.path_len = path_len;
            }
            OID_KEY_USAGE => out.key_usage = Some(parse_key_usage(value)?),
            OID_EKU => {
                out.ext_key_usage_server_auth = Some(parse_ext_key_usage(value)?);
            }
            OID_SAN => {
                out.san = Some(check_san(value)?);
                out.san_critical = critical;
            }
            // Known, framed, and safe to ignore only when
            // non-critical: they carry no identity or constraint
            // this profile relies on.
            OID_SKI | OID_AKI | OID_IAN | OID_AIA | OID_CRLDP | OID_SCT => {
                if critical {
                    return Err(Error::UnknownCriticalExtension);
                }
                let mut framed = Der(value);
                framed.next().map_err(|_| Error::Extensions)?;
                framed.done().map_err(|_| Error::Extensions)?;
            }
            // Known constraints this profile does not process:
            // refuse in any form rather than ignore a constraint.
            OID_NAME_CONSTRAINTS
            | OID_CERT_POLICIES
            | OID_POLICY_MAPPINGS
            | OID_POLICY_CONSTRAINTS
            | OID_INHIBIT_ANY_POLICY => {
                return Err(Error::UnknownCriticalExtension);
            }
            _ => {
                if critical {
                    return Err(Error::UnknownCriticalExtension);
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Certificate parsing.
// ---------------------------------------------------------------------

/// Parse one DER certificate strictly. This authenticates nothing;
/// it only establishes shape. Use [`validate`] for trust.
pub fn parse(der: &[u8]) -> Result<Certificate<'_>, Error> {
    if !(1..=MAX_DER).contains(&der.len()) {
        return Err(Error::Der);
    }
    let mut top = Der(der);
    let cert_content = top.take(SEQ)?;
    top.done()?;
    let mut cert = Der(cert_content);
    let (tbs_content, tbs) = cert.take_tlv(SEQ)?;
    let outer_algorithm = cert.take(SEQ)?;
    let signature_bits = cert.take(0x03)?;
    cert.done()?;
    if !bitstring_valid(signature_bits) || signature_bits.first() != Some(&0) {
        return Err(Error::Certificate);
    }
    let signature = &signature_bits[1..];
    if signature.is_empty() {
        return Err(Error::Certificate);
    }
    let signature_algorithm = signature_algorithm(outer_algorithm)?;

    let mut tbs_der = Der(tbs_content);
    // version [0] EXPLICIT, v3 only in this profile.
    let mut version = Der(tbs_der.take(0xa0)?);
    if version.take(0x02)? != [2] {
        return Err(Error::Certificate);
    }
    version.done()?;
    let serial = tbs_der.take(0x02)?;
    if !(1..=20).contains(&serial.len())
        || serial[0] & 0x80 != 0
        || (serial.len() > 1 && serial[0] == 0 && serial[1] & 0x80 == 0)
        || serial == [0]
    {
        return Err(Error::Serial);
    }
    let inner_algorithm = tbs_der.take(SEQ)?;
    if inner_algorithm != outer_algorithm {
        return Err(Error::Certificate);
    }
    let (issuer_content, issuer) = tbs_der.take_tlv(SEQ)?;
    check_name(issuer_content, false)?;
    let mut validity = Der(tbs_der.take(SEQ)?);
    let (tag, raw) = {
        let (tag, data, _) = validity.next()?;
        (tag, data)
    };
    let not_before = parse_time(tag, raw).ok_or(Error::Time)?;
    let (tag, raw) = {
        let (tag, data, _) = validity.next()?;
        (tag, data)
    };
    let not_after = parse_time(tag, raw).ok_or(Error::Time)?;
    validity.done()?;
    if not_before > not_after {
        return Err(Error::Time);
    }
    let (subject_content, subject) = tbs_der.take_tlv(SEQ)?;
    check_name(subject_content, true)?;
    let spki = spki(tbs_der.take(SEQ)?)?;
    // issuerUniqueID [1] / subjectUniqueID [2] are outside the
    // profile; only extensions [3] may follow.
    let extensions = if tbs_der.0.is_empty() {
        Extensions {
            is_ca: false,
            has_basic_constraints: false,
            path_len: None,
            key_usage: None,
            ext_key_usage_server_auth: None,
            san: None,
            san_critical: false,
        }
    } else {
        parse_extensions(tbs_der.take(0xa3)?)?
    };
    tbs_der.done()?;
    // RFC 5280: an empty subject is only meaningful with a critical
    // subjectAltName carrying the identity.
    if subject_content.is_empty() && !(extensions.san.is_some() && extensions.san_critical) {
        return Err(Error::Name);
    }
    Ok(Certificate {
        der,
        tbs,
        serial,
        issuer,
        subject,
        not_before,
        not_after,
        spki,
        signature_algorithm,
        signature,
        is_ca: extensions.is_ca,
        has_basic_constraints: extensions.has_basic_constraints,
        path_len: extensions.path_len,
        key_usage: extensions.key_usage,
        ext_key_usage_server_auth: extensions.ext_key_usage_server_auth,
        san: extensions.san,
        san_critical: extensions.san_critical,
    })
}

impl Certificate<'_> {
    /// Compare a DNS reference identifier with the dNSName SANs.
    /// The identifier must already be a valid DNS name; CN is never
    /// consulted.
    pub fn dns_san_match(&self, host: &[u8]) -> DnsMatch {
        let Some(names) = self.san else {
            return DnsMatch::NoDnsSan;
        };
        let mut items = Der(names);
        let mut saw_dns = false;
        while !items.0.is_empty() {
            let Ok((tag, entry, _)) = items.next() else {
                return DnsMatch::Differs;
            };
            if tag == 0x82 {
                saw_dns = true;
                if dns_pattern_matches(host, entry) {
                    return DnsMatch::Matches;
                }
            }
        }
        if saw_dns {
            DnsMatch::Differs
        } else {
            DnsMatch::NoDnsSan
        }
    }

    fn ip_san_match(&self, ip: &[u8]) -> DnsMatch {
        let Some(names) = self.san else {
            return DnsMatch::NoDnsSan;
        };
        let mut items = Der(names);
        let mut saw_ip = false;
        while !items.0.is_empty() {
            let Ok((tag, entry, _)) = items.next() else {
                return DnsMatch::Differs;
            };
            if tag == 0x87 {
                saw_ip = true;
                if entry == ip {
                    return DnsMatch::Matches;
                }
            }
        }
        if saw_ip {
            DnsMatch::Differs
        } else {
            DnsMatch::NoDnsSan
        }
    }

    /// WP16.5.4: подпись этого сертификата ключом `issuer` (для
    /// самоподписанности корней бандла; доверие даёт не это, а источник).
    pub fn verify_signature_by(&self, issuer: &Certificate<'_>) -> bool {
        match (self.signature_algorithm, issuer.spki) {
            (SignatureAlgorithm::EcdsaSha256, PublicKey::EcP256(point)) => {
                ecdsa_p256_sha256_verify_der(&point, self.tbs, self.signature)
            }
            (SignatureAlgorithm::EcdsaSha384, PublicKey::EcP384(point)) => {
                ecdsa_p384_sha384_verify_der(&point, self.tbs, self.signature)
            }
            // Cross pairings occur in real chains (P-384 CA signing
            // with SHA-256, P-256 CA with SHA-384): the signature OID
            // fixes the hash, the issuer key fixes the curve.
            (SignatureAlgorithm::EcdsaSha256, PublicKey::EcP384(point)) => {
                ecdsa_p384_sha256_verify_der(&point, self.tbs, self.signature)
            }
            (SignatureAlgorithm::EcdsaSha384, PublicKey::EcP256(point)) => {
                ecdsa_p256_sha384_verify_der(&point, self.tbs, self.signature)
            }
            (
                SignatureAlgorithm::RsaPkcs1Sha256,
                PublicKey::Rsa { modulus, exponent },
            ) => rsa_pkcs1v15_sha256_verify(modulus, exponent, self.tbs, self.signature),
            (
                SignatureAlgorithm::RsaPssSha256 { salt_len },
                PublicKey::Rsa { modulus, exponent },
            ) => rsa_pss_sha256_verify(
                modulus,
                exponent,
                self.tbs,
                self.signature,
                usize::from(salt_len),
            ),
            (SignatureAlgorithm::Ed25519, PublicKey::Ed25519(key)) => {
                match self.signature.try_into() {
                    Ok(sig) => ed25519_verify(&key, self.tbs, &sig),
                    Err(_) => false,
                }
            }
            _ => false,
        }
    }
}

// ---------------------------------------------------------------------
// Path validation.
// ---------------------------------------------------------------------

/// Trust-anchor source, supplied by the caller (WP16.5.4 decides
/// what the store is; this module embeds no roots). Implementations
/// enumerate DER certificates; malformed entries simply cannot
/// establish trust and are skipped as candidates.
pub trait TrustStore<'a> {
    /// Visit each root DER; return `false` from `visit` to stop.
    fn for_each_root(&self, visit: &mut dyn FnMut(&'a [u8]) -> bool);
}

impl<'a> TrustStore<'a> for &[&'a [u8]] {
    fn for_each_root(&self, visit: &mut dyn FnMut(&'a [u8]) -> bool) {
        for root in self.iter() {
            if !visit(root) {
                return;
            }
        }
    }
}

impl<'a, const N: usize> TrustStore<'a> for [&'a [u8]; N] {
    fn for_each_root(&self, visit: &mut dyn FnMut(&'a [u8]) -> bool) {
        for root in self.iter() {
            if !visit(root) {
                return;
            }
        }
    }
}

/// A successfully validated path: the leaf (for its SPKI, e.g. TLS
/// CertificateVerify) and the path length including the anchor.
#[derive(Clone, Copy, Debug)]
pub struct Validated<'a> {
    pub leaf: Certificate<'a>,
    pub chain_len: usize,
}

struct Builder<'a, 'x> {
    intermediates: &'x [&'a [u8]],
    store: &'x dyn TrustStore<'a>,
    host: &'x [u8],
    now: i64,
    attempts: usize,
    best_error: Error,
}

impl<'a> Builder<'a, '_> {
    fn note_error(&mut self, error: Error) {
        if error.rank() > self.best_error.rank() {
            self.best_error = error;
        }
    }

    /// Try to extend `path[..len]` (leaf first) to a trust anchor.
    /// On success returns the total path length.
    fn build(&mut self, path: &mut [Option<Certificate<'a>>; MAX_CHAIN], len: usize) -> Option<usize> {
        let current = path[len - 1].unwrap();
        if len == MAX_CHAIN {
            self.note_error(Error::LimitExceeded);
            return None;
        }
        // Candidates from the trust store first: terminating at an
        // anchor is preferable to extending through a presented copy.
        let mut roots_seen = 0usize;
        let mut result = None;
        let mut candidates: [Option<Certificate<'a>>; 8] = [None; 8];
        let mut candidate_count = 0usize;
        self.store.for_each_root(&mut |der| {
            roots_seen += 1;
            if roots_seen > MAX_ROOTS {
                return false;
            }
            if let Ok(root) = parse(der)
                && root.subject == current.issuer
                && candidate_count < candidates.len()
                && !path[..len].iter().flatten().any(|c| c.der == root.der && len > 1)
            {
                candidates[candidate_count] = Some(root);
                candidate_count += 1;
            }
            true
        });
        if roots_seen > MAX_ROOTS {
            self.note_error(Error::LimitExceeded);
            return None;
        }
        for candidate in candidates[..candidate_count].iter().flatten() {
            if let Some(total) = self.try_issuer(path, len, *candidate, true) {
                result = Some(total);
                break;
            }
        }
        if result.is_some() {
            return result;
        }
        for &der in self.intermediates {
            let Ok(candidate) = parse(der) else {
                continue;
            };
            if candidate.subject != current.issuer {
                continue;
            }
            if path[..len].iter().flatten().any(|c| c.der == candidate.der) {
                continue; // loop in presented material
            }
            if let Some(total) = self.try_issuer(path, len, candidate, false) {
                return Some(total);
            }
        }
        None
    }

    fn try_issuer(
        &mut self,
        path: &mut [Option<Certificate<'a>>; MAX_CHAIN],
        len: usize,
        issuer: Certificate<'a>,
        is_anchor: bool,
    ) -> Option<usize> {
        if self.attempts >= MAX_VERIFY_ATTEMPTS {
            self.note_error(Error::LimitExceeded);
            return None;
        }
        self.attempts += 1;
        let current = path[len - 1].unwrap();
        if !current.verify_signature_by(&issuer) {
            self.note_error(Error::BadSignature);
            return None;
        }
        path[len] = Some(issuer);
        let result = if is_anchor {
            match check_path(&path[..len + 1], self.host, self.now) {
                Ok(()) => Some(len + 1),
                Err(error) => {
                    self.note_error(error);
                    None
                }
            }
        } else {
            self.build(path, len + 1)
        };
        path[len] = None;
        result
    }
}

/// Constraints over a complete path (leaf first, anchor last), once
/// signatures and chaining are established.
fn check_path(path: &[Option<Certificate<'_>>], host: &[u8], now: i64) -> Result<(), Error> {
    let certs: [Certificate<'_>; MAX_CHAIN] = {
        let mut out = [path[0].unwrap(); MAX_CHAIN];
        for (slot, cert) in out.iter_mut().zip(path.iter()) {
            *slot = cert.unwrap();
        }
        out
    };
    let certs = &certs[..path.len()];
    let leaf = certs[0];
    if leaf.is_ca {
        return Err(Error::LeafIsCa);
    }
    if let Some(usage) = leaf.key_usage
        && usage & key_usage::DIGITAL_SIGNATURE == 0
    {
        return Err(Error::KeyUsage);
    }
    // Identity: IP literal matches iPAddress SAN, otherwise dNSName.
    let identity = if let Some((ip, len)) = parse_ip(host) {
        leaf.ip_san_match(&ip[..len])
    } else {
        leaf.dns_san_match(host)
    };
    match identity {
        DnsMatch::Matches => {}
        DnsMatch::NoDnsSan => return Err(Error::NoSan),
        DnsMatch::Differs => return Err(Error::NameMismatch),
    }
    for (i, cert) in certs.iter().enumerate() {
        if now < cert.not_before.unix_seconds() {
            return Err(Error::NotYetValid);
        }
        if now > cert.not_after.unix_seconds() {
            return Err(Error::Expired);
        }
        if cert.ext_key_usage_server_auth == Some(false) {
            return Err(Error::ExtKeyUsage);
        }
        if i == 0 {
            continue;
        }
        // Every issuer, anchor included, must be a CA in this
        // profile: basicConstraints present with cA=true, and
        // keyCertSign when keyUsage is present.
        if !cert.has_basic_constraints || !cert.is_ca {
            return Err(Error::NotCa);
        }
        if let Some(usage) = cert.key_usage
            && usage & key_usage::KEY_CERT_SIGN == 0
        {
            return Err(Error::KeyUsage);
        }
        if let Some(path_len) = cert.path_len {
            // Non-self-issued CA certificates below this one.
            let below = certs[1..i]
                .iter()
                .filter(|c| c.subject != c.issuer)
                .count();
            if below > usize::from(path_len) {
                return Err(Error::PathLenExceeded);
            }
        }
    }
    Ok(())
}

/// Validate `leaf_der` for `host` at trusted time `now` (Unix
/// seconds), building a path through `intermediates` (presented,
/// untrusted, any order) to a certificate in `store`.
///
/// `now: None` means the caller has no trusted time and is refused
/// unconditionally ([`Error::UntrustedTime`]), before any parsing of
/// attacker-controlled material beyond the leaf shape check the
/// caller already needs. Application data must not be sent unless
/// this returns `Ok`.
pub fn validate<'a>(
    leaf_der: &'a [u8],
    intermediates: &[&'a [u8]],
    store: &dyn TrustStore<'a>,
    host: &[u8],
    now: Option<i64>,
) -> Result<Validated<'a>, Error> {
    let Some(now) = now.filter(|&now| now >= 0) else {
        return Err(Error::UntrustedTime);
    };
    // Reference identifier: DNS name (one trailing dot tolerated) or
    // IP literal. Anything else is refused before chain work.
    let host = host.strip_suffix(b".").unwrap_or(host);
    // An all-digits-and-dots identifier is an IPv4 literal or
    // nothing; it must not fall through to DNS matching.
    let ipv4_shaped = host.iter().all(|b| b.is_ascii_digit() || *b == b'.');
    if parse_ip(host).is_none() && (ipv4_shaped || !is_dns_name(host)) {
        return Err(Error::Host);
    }
    if intermediates.len() > MAX_INTERMEDIATES {
        return Err(Error::LimitExceeded);
    }
    let leaf = parse(leaf_der)?;
    let mut builder = Builder {
        intermediates,
        store,
        host,
        now,
        attempts: 0,
        best_error: Error::UnknownIssuer,
    };
    let mut path: [Option<Certificate<'_>>; MAX_CHAIN] = [None; MAX_CHAIN];
    path[0] = Some(leaf);
    match builder.build(&mut path, 1) {
        Some(chain_len) => Ok(Validated { leaf, chain_len }),
        None => Err(builder.best_error),
    }
}
