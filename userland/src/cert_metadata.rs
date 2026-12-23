//! Bounded X.509 v3 target-field inspection. This is not a certificate
//! validator: it produces no verified key, chain, time or authority.
use core::fmt::{self, Display};

pub const MAX_DER: usize = 16 * 1024;
const MAX_EXT: usize = 32;
const MAX_NAMES: usize = 64;
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const SEQ: u8 = 0x30;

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

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Calendar {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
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

#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn next(&mut self) -> Result<(u8, &'a [u8]), Reject> {
        let ([tag, len], rest) = self.0.split_first_chunk::<2>().ok_or(Reject::Der)?;
        if *tag == 0 || tag & 0x1f == 0x1f {
            return Err(Reject::Der);
        }
        let (size, value) = if len & 0x80 == 0 {
            (usize::from(*len), rest)
        } else {
            let count = usize::from(len & 0x7f);
            if !(1..=2).contains(&count) {
                return Err(Reject::Der);
            }
            let (encoded, tail) = rest.split_at_checked(count).ok_or(Reject::Der)?;
            if encoded[0] == 0 {
                return Err(Reject::Der);
            }
            let size = encoded
                .iter()
                .fold(0usize, |x, &b| (x << 8) | usize::from(b));
            if size < 128 {
                return Err(Reject::Der);
            }
            (size, tail)
        };
        let (field, remaining) = value.split_at_checked(size).ok_or(Reject::Der)?;
        self.0 = remaining;
        Ok((*tag, field))
    }

    fn take(&mut self, expected: u8) -> Result<&'a [u8], Reject> {
        let (tag, data) = self.next()?;
        if tag != expected {
            return Err(Reject::Certificate);
        }
        Ok(data)
    }

    fn done(self) -> Result<(), Reject> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Reject::Der)
        }
    }
}

fn oid(data: &[u8]) -> bool {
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

fn algorithm(data: &[u8]) -> Result<(), Reject> {
    let mut a = Der(data);
    if !oid(a.take(0x06)?) {
        return Err(Reject::Certificate);
    }
    if !a.0.is_empty() {
        a.next()?;
    }
    a.done()
}

fn bitstring(data: &[u8]) -> bool {
    let Some((&unused, value)) = data.split_first() else {
        return false;
    };
    let Some(&last) = value.last() else {
        return false;
    };
    unused <= 7 && last & ((1u8 << unused) - 1) == 0
}

fn two(a: &[u8]) -> Option<u8> {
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
            let y = u16::from(two(&raw[..2])?);
            (if y >= 50 { 1900 + y } else { 2000 + y }, &raw[2..12])
        }
        0x18 if raw.len() == 15 => {
            let y = 100 * u16::from(two(&raw[..2])?) + u16::from(two(&raw[2..4])?);
            if y < 2050 {
                return None;
            }
            (y, &raw[4..14])
        }
        _ => return None,
    };
    let month = two(&tail[..2])?;
    let day = two(&tail[2..4])?;
    let hour = two(&tail[4..6])?;
    let minute = two(&tail[6..8])?;
    let second = two(&tail[8..])?;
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

fn validity(date: &[u8]) -> Result<(Calendar, Calendar), Reject> {
    let mut dates = Der(date);
    let (tag, a) = dates.next()?;
    let before = parse_time(tag, a).ok_or(Reject::Time)?;
    let (tag, b) = dates.next()?;
    let after = parse_time(tag, b).ok_or(Reject::Time)?;
    dates.done()?;
    if before > after {
        return Err(Reject::Time);
    }
    Ok((before, after))
}

/// Small non-internationalized DNS profile. Require an alphabetic start for the last label so alternate numeric
/// textual IP spellings do not enter this DNS-only inspection profile.
pub fn dns_host(host: &[u8]) -> bool {
    if !(1..=253).contains(&host.len()) {
        return false;
    }
    let mut last = &b""[..];
    for label in host.split(|&v| v == b'.') {
        if !(1..=63).contains(&label.len())
            || !label[0].is_ascii_alphanumeric()
            || !label[label.len() - 1].is_ascii_alphanumeric()
            || label
                .iter()
                .any(|b| !b.is_ascii_alphanumeric() && *b != b'-')
            || label
                .get(..4)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"xn--"))
        {
            return false;
        }
        last = label;
    }
    last.first().is_some_and(u8::is_ascii_alphabetic)
}

fn dns_match(host: &[u8], name: &[u8]) -> Result<bool, Reject> {
    if let Some(suffix) = name.strip_prefix(b"*.") {
        if name.len() > 253 || !suffix.contains(&b'.') || !dns_host(suffix) {
            return Err(Reject::Names);
        }
        let Some(at) = host.iter().position(|&b| b == b'.') else {
            return Ok(false);
        };
        return Ok(host[at + 1..].eq_ignore_ascii_case(suffix));
    }
    if !dns_host(name) {
        return Err(Reject::Names);
    }
    Ok(host.eq_ignore_ascii_case(name))
}

fn subject_alts(raw: &[u8], host: &[u8]) -> Result<DnsComparison, Reject> {
    let mut wrapper = Der(raw);
    let mut items = Der(wrapper.take(SEQ)?);
    wrapper.done()?;
    if items.0.is_empty() {
        return Err(Reject::Names);
    }
    let mut count = 0;
    let mut dns = 0;
    let mut matching = false;
    while !items.0.is_empty() {
        count += 1;
        if count > MAX_NAMES {
            return Err(Reject::Names);
        }
        let (tag, value) = items.next()?;
        match tag {
            0x82 => {
                dns += 1;
                matching |= dns_match(host, value)?;
            }
            0x87 if !matches!(value.len(), 4 | 16) => return Err(Reject::Names),
            // These other formats are parsed only for TLV framing and
            // never matched against a DNS reference identifier.
            0xa0 | 0x81 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x87 | 0x88 => {}
            _ => return Err(Reject::Names),
        }
    }
    Ok(if matching {
        DnsComparison::Matches
    } else if dns == 0 {
        DnsComparison::NoDnsSan
    } else {
        DnsComparison::Differs
    })
}

fn extension_attrs(extension: &[u8]) -> Result<(&[u8], &[u8]), Reject> {
    let mut attr = Der(extension);
    let id = attr.take(0x06)?;
    if !oid(id) {
        return Err(Reject::Extensions);
    }
    if attr.0.first() == Some(&0x01) && attr.take(0x01)? != [0xff] {
        return Err(Reject::Extensions);
    }
    let value = attr.take(0x04)?;
    attr.done()?;
    Ok((id, value))
}

fn inspect_extensions(raw: &[u8], host: &[u8]) -> Result<DnsComparison, Reject> {
    let mut wrapper = Der(raw);
    let mut ext = Der(wrapper.take(SEQ)?);
    wrapper.done()?;
    if ext.0.is_empty() {
        return Err(Reject::Extensions);
    }
    let mut known = [&b""[..]; MAX_EXT];
    let mut used = 0;
    let mut answer = DnsComparison::NoDnsSan;
    while !ext.0.is_empty() {
        if used == MAX_EXT {
            return Err(Reject::Extensions);
        }
        let (id, value) = extension_attrs(ext.take(SEQ)?)?;
        if known[..used].contains(&id) {
            return Err(Reject::Extensions);
        }
        known[used] = id;
        used += 1;
        if id == SAN {
            answer = subject_alts(value, host)?;
        }
    }
    Ok(answer)
}

pub fn inspect(der: &[u8], host: &[u8]) -> Result<Metadata, Reject> {
    if !dns_host(host) {
        return Err(Reject::Host);
    }
    if !(1..=MAX_DER).contains(&der.len()) {
        return Err(Reject::InputSize);
    }
    let mut top = Der(der);
    let mut cert = Der(top.take(SEQ)?);
    top.done()?;
    let mut tbs = Der(cert.take(SEQ)?);
    let outer_algorithm = cert.take(SEQ)?;
    algorithm(outer_algorithm)?;
    let sig = cert.take(0x03)?;
    if sig.first() != Some(&0) || !bitstring(sig) {
        return Err(Reject::Certificate);
    }
    cert.done()?;
    let mut version = Der(tbs.take(0xa0)?);
    if version.take(0x02)? != [2] {
        return Err(Reject::Certificate);
    }
    version.done()?;
    let serial = tbs.take(0x02)?;
    if !(1..=20).contains(&serial.len())
        || serial[0] & 0x80 != 0
        || (serial.len() > 1 && serial[0] == 0 && serial[1] & 0x80 == 0)
        || serial == [0]
    {
        return Err(Reject::Certificate);
    }
    let inner_algorithm = tbs.take(SEQ)?;
    if inner_algorithm != outer_algorithm {
        return Err(Reject::Certificate);
    }
    // Name contents deliberately not consulted, including Common Name.
    tbs.take(SEQ)?; // issuer
    let (before, after) = validity(tbs.take(SEQ)?)?;
    tbs.take(SEQ)?; // subject
    let mut subject_key = Der(tbs.take(SEQ)?);
    algorithm(subject_key.take(SEQ)?)?;
    if !bitstring(subject_key.take(0x03)?) {
        return Err(Reject::Certificate);
    }
    subject_key.done()?;
    let dns = if tbs.0.is_empty() {
        DnsComparison::NoDnsSan
    } else {
        inspect_extensions(tbs.take(0xa3)?, host)?
    };
    tbs.done()?;
    Ok(Metadata { dns, before, after })
}
