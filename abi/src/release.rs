//! WP16.2 — verifiable release package: signed manifest, trusted-key
//! verification before any install step, key rotation/revocation and
//! anti-downgrade. This is the public API the WP16.3 `stage-ab` writer is
//! expected to call; it performs no writes and returns no install
//! authority by itself.
//!
//! Format v2 (little-endian, deterministic, no JSON anywhere):
//! ```text
//! container: "QAHREL02" | manifest_len u32 | manifest | signature 64 | payload
//! manifest:  "QAHMF002" | key_id u32 | platform u32 | sequence u64
//!            | version major/minor/patch/reserved u16 x4 (reserved = 0)
//!            | source_revision 20 | abi_digest 32 | base_digest 32
//!            | dep_count u8 | component_count u8 (= 3)
//!            | deps (id u32, min_sequence u64), ids strictly increasing
//!            | components (role u8 = 1,2,3; size u32; sha256 32)
//! signature: Ed25519 over b"QAH-RELEASE-MANIFEST-V2\0" || manifest
//! policy:    "QAHRT002" | platform u32 | installed_sequence u64
//!            | abi_digest 32 | base_digest 32 | dep_count u8 | key_count u8
//!            | deps (id u32, available_sequence u64)
//!            | keys (id u32, status u8: 1 active / 2 revoked, public_key 32)
//! ```
//! Roles are fixed domain roles (1 = UEFI loader, 2 = kernel, 3 = root
//! image), never paths. The manifest binds version, source revision,
//! platform, ABI digest, admissible base digest, dependencies and the size
//! and SHA-256 of every component; the signature binds all of it to a
//! trusted key. The policy (trust store + installed context) is caller
//! input, never read from the package. Where the policy itself is stored
//! and how a real release key is provisioned is an owner decision; this
//! module only defines the verification contract. Test fixtures use
//! published TEST ONLY keys (tools/release_sign.py).
//!
//! Check order is deliberate: framing, strict manifest parse, key lookup
//! (unknown/revoked refused before signature work), signature, then
//! platform/ABI/base/dependencies/anti-downgrade, then component hashes
//! streamed from the input, then exact EOF. Nothing is written anywhere,
//! so a rejected package cannot have changed a destination disk.
//!
//! TOCTOU caveat for stage-ab: [`verify_package`] proves the bytes it read
//! were authentic; it does not seal them. The writer must hash components
//! again while copying (compare against [`VerifiedRelease::components`])
//! or re-verify from the staged copy before committing a trial boot.

// WP16.5.2 merge: Ed25519/SHA-512/SHA-256 live once in `abi::crypto`;
// this module re-exports them so existing `abi::release::…` paths keep
// working without a second copy of the implementations.
pub use crate::crypto::{ed25519, sha512};

pub mod sha256 {
    pub use crate::crypto::{Digest, Sha256, sha256};
}

pub use crate::crypto::{Digest, Sha256};

const CONTAINER: [u8; 8] = *b"QAHREL02";
const MANIFEST: [u8; 8] = *b"QAHMF002";
const POLICY: [u8; 8] = *b"QAHRT002";
const DOMAIN: &[u8] = b"QAH-RELEASE-MANIFEST-V2\0";
pub const PLATFORM_X64_UEFI: u32 = 1;
const MAX_MANIFEST: usize = 512;
const MAX_POLICY: usize = 1024;
const MAX_DEPENDS: usize = 8;
const MAX_KEYS: usize = 8;
pub const MAX_COMPONENTS: usize = 3;
// Fixed domain roles 1=UEFI loader, 2=kernel, 3=root image (as preflight).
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
    UnknownKey,
    RevokedKey,
    Signature,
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

impl Input for &[u8] {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Reject> {
        let n = buf.len().min(self.len());
        buf[..n].copy_from_slice(&self[..n]);
        *self = &self[n..];
        Ok(n)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyStatus {
    Active,
    Revoked,
}

/// One trusted release key. Rotation = several active entries; revocation
/// = status flip, after which packages signed by that key are refused even
/// if the signature is otherwise valid.
#[derive(Clone, Copy, Debug)]
pub struct TrustedKey {
    pub id: u32,
    pub status: KeyStatus,
    pub public_key: [u8; 32],
}

#[derive(Clone, Copy, Default)]
struct Dependency {
    id: u32,
    sequence: u64,
}

struct Dependencies {
    entries: [Dependency; MAX_DEPENDS],
    count: usize,
}

impl Dependencies {
    fn parse(cur: &mut Bytes<'_>, count: usize) -> Result<Self, Reject> {
        if count > MAX_DEPENDS {
            return Err(Reject::Format);
        }
        let mut entries = [Dependency::default(); MAX_DEPENDS];
        let mut previous = 0;
        for entry in &mut entries[..count] {
            let id = cur.u32()?;
            let sequence = cur.u64()?;
            if id <= previous || sequence == 0 {
                return Err(Reject::Format);
            }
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
    fn u8(&mut self) -> Result<u8, Reject> {
        Ok(self.take::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16, Reject> {
        Ok(u16::from_le_bytes(self.take()?))
    }
    fn u32(&mut self) -> Result<u32, Reject> {
        Ok(u32::from_le_bytes(self.take()?))
    }
    fn u64(&mut self) -> Result<u64, Reject> {
        Ok(u64::from_le_bytes(self.take()?))
    }
}

/// Caller-supplied trust store and installed context. Never parsed from
/// the package being verified.
pub struct Policy {
    platform: u32,
    installed_sequence: u64,
    abi: Digest,
    base: Digest,
    dependencies: Dependencies,
    keys: [Option<TrustedKey>; MAX_KEYS],
    key_count: usize,
}

impl Policy {
    /// Build a policy in code (stage-ab / tests). Duplicate key ids and an
    /// empty or oversized key list are refused: an ambiguous trust store
    /// must fail closed.
    pub fn new(
        platform: u32,
        installed_sequence: u64,
        abi: Digest,
        base: Digest,
        dependencies: &[(u32, u64)],
        keys: &[TrustedKey],
    ) -> Result<Self, Reject> {
        if keys.is_empty() || keys.len() > MAX_KEYS || dependencies.len() > MAX_DEPENDS {
            return Err(Reject::Format);
        }
        let mut stored = [None; MAX_KEYS];
        for (i, key) in keys.iter().enumerate() {
            if key.id == 0 || keys[..i].iter().any(|k| k.id == key.id) {
                return Err(Reject::Format);
            }
            stored[i] = Some(*key);
        }
        let mut deps = Dependencies { entries: [Dependency::default(); MAX_DEPENDS], count: 0 };
        let mut previous = 0;
        for (i, &(id, sequence)) in dependencies.iter().enumerate() {
            if id <= previous || sequence == 0 {
                return Err(Reject::Format);
            }
            previous = id;
            deps.entries[i] = Dependency { id, sequence };
        }
        deps.count = dependencies.len();
        Ok(Self {
            platform,
            installed_sequence,
            abi,
            base,
            dependencies: deps,
            keys: stored,
            key_count: keys.len(),
        })
    }

    fn key(&self, id: u32) -> Option<&TrustedKey> {
        self.keys[..self.key_count].iter().flatten().find(|k| k.id == id)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ComponentInfo {
    pub role: u8,
    pub size: u32,
    pub digest: Digest,
}

/// What a verified package claims, after signature and hash checks.
/// Stage-ab should compare staged bytes against `components` again while
/// writing (see module TOCTOU note).
#[derive(Clone, Copy, Debug)]
pub struct VerifiedRelease {
    pub key_id: u32,
    pub platform: u32,
    pub sequence: u64,
    pub version: [u16; 3],
    pub source_revision: [u8; 20],
    pub manifest_digest: Digest,
    pub components: [ComponentInfo; MAX_COMPONENTS],
}

struct Manifest {
    key_id: u32,
    platform: u32,
    sequence: u64,
    version: [u16; 3],
    source_revision: [u8; 20],
    abi: Digest,
    base: Digest,
    dependencies: Dependencies,
    components: [ComponentInfo; MAX_COMPONENTS],
}

fn nonzero(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b != 0)
}

fn parse_manifest(raw: &[u8]) -> Result<Manifest, Reject> {
    let mut cur = Bytes(raw);
    if cur.take::<8>()? != MANIFEST {
        return Err(Reject::Format);
    }
    let key_id = cur.u32()?;
    let platform = cur.u32()?;
    let sequence = cur.u64()?;
    let version = [cur.u16()?, cur.u16()?, cur.u16()?];
    if cur.u16()? != 0 {
        return Err(Reject::Format);
    }
    let source_revision = cur.take::<20>()?;
    let abi: Digest = cur.take()?;
    let base: Digest = cur.take()?;
    if key_id == 0 || sequence == 0 || !nonzero(&source_revision) || !nonzero(&abi)
        || !nonzero(&base)
    {
        return Err(Reject::Format);
    }
    let dep_count = usize::from(cur.u8()?);
    if usize::from(cur.u8()?) != MAX_COMPONENTS {
        return Err(Reject::Format);
    }
    let dependencies = Dependencies::parse(&mut cur, dep_count)?;
    let mut components = [ComponentInfo { role: 0, size: 0, digest: [0; 32] }; MAX_COMPONENTS];
    for (i, dst) in components.iter_mut().enumerate() {
        let role = cur.u8()?;
        if usize::from(role) != i + 1 {
            return Err(Reject::Format);
        }
        let size = cur.u32()?;
        if size == 0 || size > LIMITS[i] {
            return Err(Reject::ComponentSize);
        }
        let digest = cur.take()?;
        *dst = ComponentInfo { role, size, digest };
    }
    if !cur.0.is_empty() {
        return Err(Reject::Format);
    }
    Ok(Manifest {
        key_id,
        platform,
        sequence,
        version,
        source_revision,
        abi,
        base,
        dependencies,
        components,
    })
}

fn read_some(input: &mut impl Input, buf: &mut [u8]) -> Result<usize, Reject> {
    let n = input.read(buf)?;
    if n > buf.len() {
        return Err(Reject::InputContract);
    }
    Ok(n)
}

fn exact(input: &mut impl Input, mut buf: &mut [u8]) -> Result<(), Reject> {
    while !buf.is_empty() {
        let n = read_some(input, buf)?;
        if n == 0 {
            return Err(Reject::Short);
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Parse a binary policy file (format in module docs). The file is caller
/// input; authenticating where it came from is the caller's problem.
pub fn read_policy(input: &mut impl Input) -> Result<Policy, Reject> {
    let mut buffer = [0; MAX_POLICY + 1];
    let mut n = 0;
    while n < buffer.len() {
        let at = read_some(input, &mut buffer[n..])?;
        if at == 0 {
            break;
        }
        n += at;
    }
    if n > MAX_POLICY {
        return Err(Reject::PolicySize);
    }
    let mut cur = Bytes(&buffer[..n]);
    if cur.take::<8>()? != POLICY {
        return Err(Reject::Format);
    }
    let platform = cur.u32()?;
    if platform != PLATFORM_X64_UEFI {
        return Err(Reject::Platform);
    }
    let installed_sequence = cur.u64()?;
    let abi: Digest = cur.take()?;
    let base: Digest = cur.take()?;
    if !nonzero(&abi) || !nonzero(&base) {
        return Err(Reject::Format);
    }
    let dep_count = usize::from(cur.u8()?);
    let key_count = usize::from(cur.u8()?);
    let dependencies = Dependencies::parse(&mut cur, dep_count)?;
    if key_count == 0 || key_count > MAX_KEYS {
        return Err(Reject::Format);
    }
    let mut keys = [None; MAX_KEYS];
    for index in 0..key_count {
        let id = cur.u32()?;
        let status = match cur.u8()? {
            1 => KeyStatus::Active,
            2 => KeyStatus::Revoked,
            _ => return Err(Reject::Format),
        };
        let public_key = cur.take::<32>()?;
        if id == 0 || keys.iter().flatten().any(|k: &TrustedKey| k.id == id) {
            return Err(Reject::Format);
        }
        keys[index] = Some(TrustedKey { id, status, public_key });
    }
    if !cur.0.is_empty() {
        return Err(Reject::Format);
    }
    Ok(Policy { platform, installed_sequence, abi, base, dependencies, keys, key_count })
}

pub fn sha256(bytes: &[u8]) -> Option<Digest> {
    let mut state = Sha256::new();
    state.update(bytes)?;
    Some(state.finish())
}

/// Verify a signed release package against a caller-supplied policy.
/// Read-only: on rejection nothing has been written anywhere. On success
/// returns the manifest claims; staging must re-check component bytes
/// against them while copying (TOCTOU note in module docs).
pub fn verify_package(input: &mut impl Input, policy: &Policy) -> Result<VerifiedRelease, Reject> {
    let mut framing = [0; 12];
    exact(input, &mut framing)?;
    let mut head = Bytes(&framing);
    if head.take::<8>()? != CONTAINER {
        return Err(Reject::Format);
    }
    let n = usize::try_from(head.u32()?).map_err(|_| Reject::ManifestSize)?;
    if n == 0 || n > MAX_MANIFEST {
        return Err(Reject::ManifestSize);
    }
    let mut raw = [0; MAX_MANIFEST];
    exact(input, &mut raw[..n])?;
    let manifest_bytes = &raw[..n];
    let manifest = parse_manifest(manifest_bytes)?;

    let key = policy.key(manifest.key_id).ok_or(Reject::UnknownKey)?;
    if key.status == KeyStatus::Revoked {
        return Err(Reject::RevokedKey);
    }
    let mut signature = [0; 64];
    exact(input, &mut signature)?;
    // Domain separation without allocating: verify over DOMAIN || manifest
    // by hashing inside ed25519 over a joined view is not possible, so the
    // signed message is assembled in a bounded stack buffer.
    let mut message = [0; DOMAIN.len() + MAX_MANIFEST];
    message[..DOMAIN.len()].copy_from_slice(DOMAIN);
    message[DOMAIN.len()..DOMAIN.len() + n].copy_from_slice(manifest_bytes);
    if !ed25519::verify(&key.public_key, &message[..DOMAIN.len() + n], &signature) {
        return Err(Reject::Signature);
    }

    if manifest.platform != policy.platform {
        return Err(Reject::Platform);
    }
    if manifest.abi != policy.abi {
        return Err(Reject::Abi);
    }
    if manifest.base != policy.base {
        return Err(Reject::Base);
    }
    // Anti-downgrade: strictly newer than installed; equal is refused so a
    // replayed current release cannot be re-staged over itself.
    if manifest.sequence <= policy.installed_sequence {
        return Err(Reject::Rollback);
    }
    for dep in manifest.dependencies.items() {
        if policy.dependencies.items().iter().all(|known| known.id != dep.id || known.sequence < dep.sequence) {
            return Err(Reject::Dependency);
        }
    }

    let mut block = [0; 4096];
    for component in &manifest.components {
        let mut left = component.size;
        let mut sha = Sha256::new();
        while left > 0 {
            let take = (left as usize).min(block.len());
            exact(input, &mut block[..take])?;
            sha.update(&block[..take]).ok_or(Reject::ComponentSize)?;
            left -= take as u32;
        }
        if sha.finish() != component.digest {
            return Err(Reject::ComponentDigest(component.role));
        }
    }
    if read_some(input, &mut block[..1])? != 0 {
        return Err(Reject::Trailing);
    }
    Ok(VerifiedRelease {
        key_id: manifest.key_id,
        platform: manifest.platform,
        sequence: manifest.sequence,
        version: manifest.version,
        source_revision: manifest.source_revision,
        manifest_digest: sha256(manifest_bytes).ok_or(Reject::ManifestSize)?,
        components: manifest.components,
    })
}
