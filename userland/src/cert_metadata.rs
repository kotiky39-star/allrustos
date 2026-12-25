//! Bounded X.509 v3 target-field inspection for `cert-inspect`.
//! This is not a certificate validator: it produces no verified key,
//! chain, time or authority. Parsing itself lives in `abi::x509`
//! (WP16.5.3, shared with host tests); this module only keeps the
//! viewer's narrower profile and its historical `Reject` labels.
use abi::x509::{self, DnsMatch};

pub use abi::x509::{Calendar, MAX_DER};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    InputSize,
    Read,
    Host,
    Der,
    Certificate,
    Time,
    Extensions,
    Names,
}
impl Reject {
    pub fn label(self) -> &'static str {
        match self {
            Self::InputSize => "size",
            Self::Read => "file-read",
            Self::Host => "unsupported-dns-name",
            Self::Der => "der-framing",
            Self::Certificate => "unsupported-certificate-shape",
            Self::Time => "invalid-validity-fields",
            Self::Extensions => "invalid-extensions",
            Self::Names => "invalid-san",
        }
    }
}

impl From<x509::Error> for Reject {
    fn from(error: x509::Error) -> Self {
        match error {
            x509::Error::Der => Self::Der,
            x509::Error::Time => Self::Time,
            x509::Error::Extensions | x509::Error::UnknownCriticalExtension => {
                Self::Extensions
            }
            x509::Error::San => Self::Names,
            _ => Self::Certificate,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsComparison {
    Matches,
    Differs,
    NoDnsSan,
}
impl DnsComparison {
    pub fn label(self) -> &'static str {
        match self {
            Self::Matches => "DNS SAN matches",
            Self::Differs => "DNS SAN does not match",
            Self::NoDnsSan => "no DNS SAN (CN not used)",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Metadata {
    pub dns: DnsComparison,
    pub before: Calendar,
    pub after: Calendar,
}

pub fn load<'a>(
    buffer: &'a mut [u8; MAX_DER],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Reject>,
) -> Result<&'a [u8], Reject> {
    let mut pos = 0;
    while pos < buffer.len() {
        let n = read(&mut buffer[pos..])?;
        if n > buffer.len() - pos {
            return Err(Reject::Read);
        }
        if n == 0 {
            return if pos == 0 {
                Err(Reject::InputSize)
            } else {
                Ok(&buffer[..pos])
            };
        }
        pos += n;
    }
    let mut tail = [0u8; 1];
    match read(&mut tail)? {
        0 => Ok(&buffer[..pos]),
        1 => Err(Reject::InputSize),
        _ => Err(Reject::Read),
    }
}

/// Small non-internationalized DNS profile for the viewer: stricter
/// than the validator's reference identifier (no `xn--` A-labels, no
/// IP literals, alphabetic start of the last label so alternate
/// numeric textual IP spellings do not enter this DNS-only profile).
pub fn dns_host(host: &[u8]) -> bool {
    if !x509::is_dns_name(host) {
        return false;
    }
    let mut last = &b""[..];
    for label in host.split(|&v| v == b'.') {
        if label
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
        {
            return false;
        }
        last = label;
    }
    last.first().is_some_and(u8::is_ascii_alphabetic)
}

pub fn inspect(der: &[u8], host: &[u8]) -> Result<Metadata, Reject> {
    if !dns_host(host) {
        return Err(Reject::Host);
    }
    if !(1..=MAX_DER).contains(&der.len()) {
        return Err(Reject::InputSize);
    }
    let cert = x509::parse(der)?;
    let dns = match cert.dns_san_match(host) {
        DnsMatch::Matches => DnsComparison::Matches,
        DnsMatch::Differs => DnsComparison::Differs,
        DnsMatch::NoDnsSan => DnsComparison::NoDnsSan,
    };
    Ok(Metadata {
        dns,
        before: cert.not_before,
        after: cert.not_after,
    })
}
