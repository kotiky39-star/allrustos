//! WP13.2: bounded, borrowed USB configuration descriptors (USB Ch. 9).
//! This module does not enumerate a bus or permit endpoint/DMA activation.
//! Transport candidates are descriptions, not authorization or speed admission.

const CONFIGURATION: u8 = 2;
const INTERFACE: u8 = 4;
const ENDPOINT: u8 = 5;
const SS_COMPANION: u8 = 0x30;
const HID: u8 = 0x21;
const HID_REPORT: u8 = 0x22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadConfigurationHeader,
    BadTotalLength,
    Truncated,
    TrailingBytes,
    BadDescriptorLength,
    UnexpectedDescriptor,
    BadInterfaceNumber,
    DuplicateAlternate,
    MissingDefaultAlternate,
    EndpointWithoutInterface,
    BadEndpointAddress,
    DuplicateEndpoint,
    DefaultEndpointConflict,
    EndpointCount,
    BadCompanion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParseError {
    pub offset: usize,
    pub reason: Error,
}

fn err(offset: usize, reason: Error) -> ParseError {
    ParseError { offset, reason }
}
fn u16_le(raw: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([raw[at], raw[at + 1]])
}

/// Length checking is kept in one place. Exact validated slices are borrowed.
fn raw_at(bytes: &[u8], at: usize) -> Result<&[u8], ParseError> {
    let tail = bytes.get(at..).ok_or_else(|| err(at, Error::Truncated))?;
    if tail.len() < 2 {
        return Err(err(at, Error::Truncated));
    }
    let count = usize::from(tail[0]);
    if count < 2 {
        return Err(err(at, Error::BadDescriptorLength));
    }
    tail.get(..count).ok_or_else(|| err(at, Error::Truncated))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Configuration<'a> {
    raw: &'a [u8],
}

impl<'a> Configuration<'a> {
    /// Exactly one control-transfer configuration reply.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, ParseError> {
        let (cfg, rest) = Self::take(bytes)?;
        if !rest.is_empty() {
            return Err(err(cfg.raw.len(), Error::TrailingBytes));
        }
        Ok(cfg)
    }

    /// Consume exactly the wTotalLength prefix, preserving any following bytes.
    /// Useful for read-only inspection tools which collect multiple configs.
    pub fn take(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), ParseError> {
        if bytes.len() < 9 {
            return Err(err(0, Error::Truncated));
        }
        if bytes[0] != 9 || bytes[1] != CONFIGURATION || bytes[5] == 0 {
            return Err(err(0, Error::BadConfigurationHeader));
        }
        let total = usize::from(u16_le(bytes, 2));
        if total < 9 {
            return Err(err(2, Error::BadTotalLength));
        }
        if total > bytes.len() {
            return Err(err(2, Error::Truncated));
        }
        let (raw, rest) = bytes.split_at(total);
        validate(raw)?;
        Ok((Self { raw }, rest))
    }

    pub fn value(self) -> u8 {
        self.raw[5]
    }
    pub fn interface_count(self) -> u8 {
        self.raw[4]
    }
    pub fn bytes(self) -> &'a [u8] {
        self.raw
    }
    pub fn interfaces(self) -> Interfaces<'a> {
        Interfaces {
            raw: &self.raw[9..],
            at: 0,
        }
    }
}

fn validate(raw: &[u8]) -> Result<(), ParseError> {
    struct Active {
        start: usize,
        expected: u8,
        seen: u8,
        addresses: u32,
        default_alternate: bool,
    }
    fn finish(current: Option<Active>) -> Result<(), ParseError> {
        match current {
            Some(i) if i.expected != i.seen => Err(err(i.start, Error::EndpointCount)),
            _ => Ok(()),
        }
    }

    let interface_count = raw[4];
    // One bit per alternate, per interface. Fixed 8 KiB regardless of USB input
    // length; no O(n²) rescans or allocation on untrusted descriptors.
    let mut alternates = [[0u64; 4]; 256];
    let mut default_count = 0u8;
    let mut default_addresses = 0u32;
    let mut active = None::<Active>;
    let mut previous_endpoint = false;
    let mut at = 9;
    while at < raw.len() {
        let d = raw_at(raw, at)?;
        let follows_endpoint = previous_endpoint;
        previous_endpoint = false;
        match d[1] {
            1 | CONFIGURATION | 7 => return Err(err(at, Error::UnexpectedDescriptor)),
            INTERFACE => {
                if d.len() < 9 {
                    return Err(err(at, Error::BadDescriptorLength));
                }
                finish(active.take())?;
                let (number, alternate) = (d[2], d[3]);
                if number >= interface_count {
                    return Err(err(at, Error::BadInterfaceNumber));
                }
                let bits = &mut alternates[usize::from(number)][usize::from(alternate) / 64];
                let bit = 1u64 << (alternate % 64);
                if *bits & bit != 0 {
                    return Err(err(at, Error::DuplicateAlternate));
                }
                *bits |= bit;
                if alternate == 0 {
                    default_count += 1;
                }
                active = Some(Active {
                    start: at,
                    expected: d[4],
                    seen: 0,
                    addresses: 0,
                    default_alternate: alternate == 0,
                });
            }
            ENDPOINT => {
                if d.len() < 7 {
                    return Err(err(at, Error::BadDescriptorLength));
                }
                let Some(i) = active.as_mut() else {
                    return Err(err(at, Error::EndpointWithoutInterface));
                };
                let address = d[2];
                let number = address & 0x0f;
                if number == 0 || address & 0x70 != 0 {
                    return Err(err(at, Error::BadEndpointAddress));
                }
                let slot = number + if address & 0x80 == 0 { 0 } else { 16 };
                let bit = 1u32 << slot;
                if i.addresses & bit != 0 {
                    return Err(err(at, Error::DuplicateEndpoint));
                }
                i.addresses |= bit;
                if i.default_alternate {
                    if default_addresses & bit != 0 {
                        return Err(err(at, Error::DefaultEndpointConflict));
                    }
                    default_addresses |= bit;
                }
                i.seen = i
                    .seen
                    .checked_add(1)
                    .ok_or_else(|| err(at, Error::EndpointCount))?;
                if i.seen > i.expected {
                    return Err(err(at, Error::EndpointCount));
                }
                previous_endpoint = true;
            }
            SS_COMPANION => {
                if !follows_endpoint || d.len() != 6 {
                    return Err(err(at, Error::BadCompanion));
                }
            }
            _ => {} // length-validated, class-specific bytes are not a pipe descriptor
        }
        at += d.len();
    }
    finish(active)?;
    if default_count != interface_count {
        return Err(err(4, Error::MissingDefaultAlternate));
    }
    Ok(())
}

pub struct Interfaces<'a> {
    raw: &'a [u8],
    at: usize,
}

impl<'a> Iterator for Interfaces<'a> {
    type Item = Interface<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        while self.at < self.raw.len() {
            let at = self.at;
            let d = raw_at(self.raw, at).ok()?;
            self.at += d.len();
            if d[1] != INTERFACE {
                continue;
            }
            let start = self.at;
            while self.at < self.raw.len() {
                let next = raw_at(self.raw, self.at).ok()?;
                if next[1] == INTERFACE {
                    break;
                }
                self.at += next.len();
            }
            return Some(Interface {
                descriptor: d,
                tail: &self.raw[start..self.at],
            });
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Interface<'a> {
    descriptor: &'a [u8],
    tail: &'a [u8],
}

impl<'a> Interface<'a> {
    pub fn number(self) -> u8 {
        self.descriptor[2]
    }
    pub fn alternate(self) -> u8 {
        self.descriptor[3]
    }
    pub fn class(self) -> (u8, u8, u8) {
        (self.descriptor[5], self.descriptor[6], self.descriptor[7])
    }
    pub fn endpoint_count(self) -> u8 {
        self.descriptor[4]
    }
    pub fn endpoints(self) -> Endpoints<'a> {
        Endpoints {
            raw: self.tail,
            at: 0,
        }
    }

    fn hid_report_length(self) -> Option<u16> {
        let mut at = 0;
        let mut report_len = None;
        let mut has_hid = false;
        while at < self.tail.len() {
            let d = raw_at(self.tail, at).ok()?;
            if d[1] == HID {
                if has_hid || d.len() < 9 || 6 + 3 * usize::from(d[5]) != d.len() {
                    return None;
                }
                has_hid = true;
                for item in d[6..].chunks_exact(3) {
                    if item[0] == HID_REPORT {
                        let len = u16_le(item, 1);
                        if len == 0 || report_len.is_some() {
                            return None;
                        }
                        report_len = Some(len);
                    }
                }
            }
            at += d.len();
        }
        report_len
    }

    /// Recognize only default-alternate boot HID keyboard and SCSI/Bulk-Only
    /// storage shapes. Do not select or program an endpoint using this alone:
    /// xHCI setup also depends on bus speed, companion fields and policy.
    pub fn candidate(self) -> Option<TransportCandidate> {
        if self.alternate() != 0 {
            return None;
        }
        match self.class() {
            (0x03, 0x01, 0x01) => {
                let mut input = None;
                let mut optional_output = None;
                for endpoint in self.endpoints() {
                    if endpoint.kind() != TransferType::Interrupt
                        || !(1..=1024).contains(&endpoint.packet_bytes())
                        || endpoint.interval == 0
                        || endpoint.transaction_bits() != 0
                    {
                        return None;
                    }
                    let slot = if endpoint.is_in() {
                        &mut input
                    } else {
                        &mut optional_output
                    };
                    if slot.replace(endpoint).is_some() {
                        return None;
                    }
                }
                let interrupt = input.filter(|ep| ep.packet_bytes() >= 8)?;
                Some(TransportCandidate::BootKeyboard {
                    interrupt_in: interrupt,
                    report_descriptor_bytes: self.hid_report_length()?,
                })
            }
            (0x08, 0x06, 0x50) => {
                if self.endpoint_count() != 2 {
                    return None;
                }
                let mut ins = None;
                let mut outs = None;
                for endpoint in self.endpoints() {
                    if endpoint.kind() != TransferType::Bulk
                        || !(1..=1024).contains(&endpoint.packet_bytes())
                        || endpoint.transaction_bits() != 0
                    {
                        return None;
                    }
                    let slot = if endpoint.is_in() {
                        &mut ins
                    } else {
                        &mut outs
                    };
                    if slot.replace(endpoint).is_some() {
                        return None;
                    }
                }
                Some(TransportCandidate::ScsiBulkOnly {
                    bulk_in: ins?,
                    bulk_out: outs?,
                })
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferType {
    Control,
    Isochronous,
    Bulk,
    Interrupt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SuperspeedCompanion {
    pub max_burst: u8,
    pub attributes: u8,
    pub bytes_per_interval: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    pub address: u8,
    pub attributes: u8,
    pub max_packet_size_raw: u16,
    pub interval: u8,
    pub companion: Option<SuperspeedCompanion>,
}

impl Endpoint {
    pub fn is_in(self) -> bool {
        self.address & 0x80 != 0
    }
    pub fn number(self) -> u8 {
        self.address & 0x0f
    }
    pub fn kind(self) -> TransferType {
        match self.attributes & 3 {
            0 => TransferType::Control,
            1 => TransferType::Isochronous,
            2 => TransferType::Bulk,
            _ => TransferType::Interrupt,
        }
    }
    pub fn packet_bytes(self) -> u16 {
        self.max_packet_size_raw & 0x07ff
    }
    /// Preserve all upper bits: mode-specific interpretation is a separate gate.
    pub fn transaction_bits(self) -> u16 {
        self.max_packet_size_raw >> 11
    }
}

pub struct Endpoints<'a> {
    raw: &'a [u8],
    at: usize,
}

impl Iterator for Endpoints<'_> {
    type Item = Endpoint;
    fn next(&mut self) -> Option<Endpoint> {
        while self.at < self.raw.len() {
            let d = raw_at(self.raw, self.at).ok()?;
            self.at += d.len();
            if d[1] != ENDPOINT {
                continue;
            }
            let c = raw_at(self.raw, self.at)
                .ok()
                .filter(|c| c[1] == SS_COMPANION);
            return Some(Endpoint {
                address: d[2],
                attributes: d[3],
                max_packet_size_raw: u16_le(d, 4),
                interval: d[6],
                companion: c.map(|c| SuperspeedCompanion {
                    max_burst: c[2],
                    attributes: c[3],
                    bytes_per_interval: u16_le(c, 4),
                }),
            });
        }
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportCandidate {
    BootKeyboard {
        interrupt_in: Endpoint,
        report_descriptor_bytes: u16,
    },
    ScsiBulkOnly {
        bulk_in: Endpoint,
        bulk_out: Endpoint,
    },
}
