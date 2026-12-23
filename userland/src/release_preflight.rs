//! Strict read-only preflight for an experimental pinned release container.
//! No authenticity, authorization, write handle, or installer interface.
//
// A policy file contains a caller-supplied manifest digest and compatibility
// context. It is not read from the package and is not a trusted key store.

#[path = "release_sha256.rs"]
mod release_sha256;
pub use release_sha256::{Digest, Sha256};

const CONTAINER: [u8; 8] = *b"QAHPT001";
const MANIFEST: [u8; 8] = *b"QAHMF001";
const POLICY: [u8; 8] = *b"QAHCK001";
const X64_UEFI: u32 = 1;
const MAX_MANIFEST: usize = 512;
const MAX_POLICY: usize = 256;
const MAX_DEPENDS: usize = 8;
const MAX_COMPONENTS: usize = 3;
// Fixed domain roles 1=UEFI loader, 2=kernel, 3=root image. No paths at all.
const LIMITS: [u32; MAX_COMPONENTS] = [4 << 20, 32 << 20, 96 << 20];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Io,
    InputContract,
    Short,
    Trailing,
    Format,
    ManifestSize,
    PolicySize,
    ManifestPin,
    Rollback,
    Platform,
    Abi,
    Base,
    Dependency,
    ComponentSize,
    ComponentDigest(u8),
}

pub trait Input {
    /// Returns at most buf.len() bytes, or zero exactly at EOF.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Reject>;
}

#[derive(Clone, Copy, Default)]
struct Dependency { id: u32, sequence: u64 }

struct Dependencies {
    entries: [Dependency; MAX_DEPENDS],
    count: usize,
}

impl Dependencies {
    fn parse(cur: &mut Bytes<'_>, count: usize) -> Result<Self, Reject> {
        if count > MAX_DEPENDS { return Err(Reject::Format); }
        let mut entries = [Dependency::default(); MAX_DEPENDS];
        let mut previous = 0;
        for entry in &mut entries[..count] {
            let id = cur.u32()?;
            let sequence = cur.u64()?;
            if id <= previous || sequence == 0 { return Err(Reject::Format); }
            previous = id;
            *entry = Dependency { id, sequence };
        }
        Ok(Self { entries, count })
    }

    fn items(&self) -> &[Dependency] {
        &self.entries[..self.count]
    }
}

struct Bytes<'a>(&'a [u8]);
impl Bytes<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Reject> {
        let (a, b) = self.0.split_at_checked(N).ok_or(Reject::Format)?;
        self.0 = b;
        a.try_into().map_err(|_| Reject::Format)
    }
    fn u8(&mut self) -> Result<u8, Reject> { Ok(self.take::<1>()?[0]) }
    fn u32(&mut self) -> Result<u32, Reject> { Ok(u32::from_le_bytes(self.take()?)) }
    fn u64(&mut self) -> Result<u64, Reject> { Ok(u64::from_le_bytes(self.take()?)) }
}

pub struct Policy {
    platform: u32,
    installed: u64,
    manifest_pin: Digest,
    abi: Digest,
    base: Digest,
    dependencies: Dependencies,
}

#[derive(Clone, Copy, Default)]
struct Component { size: u32, digest: Digest }

struct Manifest {
    platform: u32,
    sequence: u64,
    abi: Digest,
    base: Digest,
    dependencies: Dependencies,
    components: [Component; MAX_COMPONENTS],
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b != 0)
}

fn parse_manifest(raw: &[u8]) -> Result<Manifest, Reject> {
    let mut cur = Bytes(raw);
    if cur.take::<8>()? != MANIFEST { return Err(Reject::Format); }
    let platform = cur.u32()?;
    let sequence = cur.u64()?;
    let revision = cur.take::<20>()?;
    let abi: Digest = cur.take()?;
    let base: Digest = cur.take()?;
    if sequence == 0 || !nonzero(&revision) || !nonzero(&abi) || !nonzero(&base) {
        return Err(Reject::Format);
    }
    let dep_count = usize::from(cur.u8()?);
    if usize::from(cur.u8()?) != MAX_COMPONENTS { return Err(Reject::Format); }
    let dependencies = Dependencies::parse(&mut cur, dep_count)?;
    let mut components = [Component::default(); MAX_COMPONENTS];
    for (i, dst) in components.iter_mut().enumerate() {
        if usize::from(cur.u8()?) != i + 1 { return Err(Reject::Format); }
        let size = cur.u32()?;
        if size == 0 || size > LIMITS[i] { return Err(Reject::ComponentSize); }
        let digest = cur.take()?;
        *dst = Component { size, digest };
    }
    if !cur.0.is_empty() { return Err(Reject::Format); }
    Ok(Manifest { platform, sequence, abi, base, dependencies, components })
}

fn read_some(input: &mut impl Input, buf: &mut [u8]) -> Result<usize, Reject> {
    let n = input.read(buf)?;
    if n > buf.len() { return Err(Reject::InputContract); }
    Ok(n)
}

fn exact(input: &mut impl Input, mut buf: &mut [u8]) -> Result<(), Reject> {
    while !buf.is_empty() {
        let n = read_some(input, buf)?;
        if n == 0 { return Err(Reject::Short); }
        buf = &mut buf[n..];
    }
    Ok(())
}

pub fn read_policy(input: &mut impl Input) -> Result<Policy, Reject> {
    let mut buffer = [0; MAX_POLICY + 1];
    let mut n = 0;
    while n < buffer.len() {
        let at = read_some(input, &mut buffer[n..])?;
        if at == 0 { break; }
        n += at;
    }
    if n > MAX_POLICY { return Err(Reject::PolicySize); }
    let mut cur = Bytes(&buffer[..n]);
    if cur.take::<8>()? != POLICY { return Err(Reject::Format); }
    let platform = cur.u32()?;
    if platform != X64_UEFI { return Err(Reject::Platform); }
    let installed = cur.u64()?;
    let manifest_pin: Digest = cur.take()?;
    let abi: Digest = cur.take()?;
    let base: Digest = cur.take()?;
    if !nonzero(&manifest_pin) || !nonzero(&abi) || !nonzero(&base) { return Err(Reject::Format); }
    let count = usize::from(cur.u8()?);
    let dependencies = Dependencies::parse(&mut cur, count)?;
    if !cur.0.is_empty() { return Err(Reject::Format); }
    Ok(Policy { platform, installed, manifest_pin, abi, base, dependencies })
}

pub fn sha256(bytes: &[u8]) -> Option<Digest> {
    let mut state = Sha256::new();
    state.update(bytes)?;
    Some(state.finish())
}

/// Only a read-only preflight result. No sealed file handle or authority
/// for later staging is returned: bytes could change after this read.
pub fn verify(input: &mut impl Input, p: &Policy) -> Result<u64, Reject> {
    let mut framing = [0; 12];
    exact(input, &mut framing)?;
    let mut head = Bytes(&framing);
    if head.take::<8>()? != CONTAINER { return Err(Reject::Format); }
    let n = usize::try_from(head.u32()?).map_err(|_| Reject::ManifestSize)?;
    if n == 0 || n > MAX_MANIFEST { return Err(Reject::ManifestSize); }

    let mut buffer = [0; MAX_MANIFEST];
    exact(input, &mut buffer[..n])?;
    if sha256(&buffer[..n]).ok_or(Reject::ManifestSize)? != p.manifest_pin {
        return Err(Reject::ManifestPin);
    }
    let m = parse_manifest(&buffer[..n])?;
    if m.sequence <= p.installed { return Err(Reject::Rollback); }
    if m.platform != p.platform { return Err(Reject::Platform); }
    if m.abi != p.abi { return Err(Reject::Abi); }
    if m.base != p.base { return Err(Reject::Base); }
    for dep in m.dependencies.items() {
        if p.dependencies.items().iter().all(|known| known.id != dep.id || known.sequence < dep.sequence) {
            return Err(Reject::Dependency);
        }
    }

    let mut block = [0; 4096];
    for (i, component) in m.components.iter().enumerate() {
        let mut left = component.size;
        let mut sha = Sha256::new();
        while left > 0 {
            let n = (left as usize).min(block.len());
            exact(input, &mut block[..n])?;
            sha.update(&block[..n]).ok_or(Reject::ComponentSize)?;
            left -= n as u32;
        }
        if sha.finish() != component.digest {
            return Err(Reject::ComponentDigest((i + 1) as u8));
        }
    }
    if read_some(input, &mut block[..1])? != 0 { return Err(Reject::Trailing); }
    Ok(m.sequence)
}
