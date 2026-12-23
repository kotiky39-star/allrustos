//! Detached Live handoff proof over the final EFI descriptor byte format.
//! No pointers are dereferenced and this crate cannot mount or dispatch storage.
#![forbid(unsafe_code)]

pub use abi::boot as abi_boot;
use abi_boot::{EfiMemoryDescriptor, HHDM_BASE, KERNEL_VIRT_BASE, efi_memory_type};
use core::mem::{offset_of, size_of};

pub const PAGE: u64 = 4096;
const MIN_PHYS: u64 = 1024 * 1024;
const SECTOR: u64 = 512;
const MAX_PAYLOAD: u64 = 128 * 1024 * 1024;
pub const RECORD_BYTES: usize = 32;
const MAX_MAP_BYTES: usize = 256 * 1024;
const MAX_DESCRIPTOR_STRIDE: usize = 256;
const EFI_MEMORY_NV: u64 = 0x8000;
const EFI_MEMORY_RUNTIME: u64 = 1 << 63;

const TY: usize = offset_of!(EfiMemoryDescriptor, ty);
const PHYS: usize = offset_of!(EfiMemoryDescriptor, physical_start);
const PAGES: usize = offset_of!(EfiMemoryDescriptor, number_of_pages);
const ATTR: usize = offset_of!(EfiMemoryDescriptor, attribute);
const DESCRIPTOR_BYTES: usize = size_of::<EfiMemoryDescriptor>();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    start: u64,
    end: u64,
}

impl Span {
    pub fn from_len(start: u64, len: u64) -> Option<Self> {
        (len != 0).then_some(Self { start, end: start.checked_add(len)? })
    }
    pub const fn start(self) -> u64 { self.start }
    pub const fn end(self) -> u64 { self.end }
    pub const fn len(self) -> u64 { self.end - self.start }
    pub const fn is_empty(self) -> bool { self.end == self.start }
    fn overlaps(self, other: Self) -> bool { self.start < other.end && other.start < self.end }
    fn page_aligned(self) -> bool { (self.start | self.end) & (PAGE - 1) == 0 }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootLease {
    /// Independently recorded from allocation and counted EFI read calls.
    pub pages: Span,
    pub initialized: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryOwners<'a> {
    pub boot_record_page: Span,
    pub raw_map_buffer: Span,
    pub kernel_image: Span,
    /// Other validated regions such as firmware, EFI loader, and page tables.
    /// Never construct this list from the 32-byte root request being validated.
    pub protected: &'a [Span],
}

pub struct KernelBounds {
    pub physical_end: u64,
    pub direct_map_end: u64,
}

pub struct RawFinalMap<'a> {
    pub bytes: &'a [u8],
    pub reported_bytes: usize,
    pub stride: usize,
    pub version: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    Missing,
    Format,
    Version,
    NotLive,
    Size,
    Address,
    Ownership,
    Overlap,
    MapShape,
    MapOrder,
    NotVolatile,
    MapGap,
    Table,
    Permission,
}

/// This type permits reporting validation, not dereferencing any address.
/// There is deliberately no conventional return variant, disk handle or VFS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatedRamRoot {
    pages: Span,
    payload: Span,
}

impl ValidatedRamRoot {
    pub const fn pages(self) -> Span { self.pages }
    pub const fn payload(self) -> Span { self.payload }
}

fn w32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn w64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        b[at], b[at + 1], b[at + 2], b[at + 3],
        b[at + 4], b[at + 5], b[at + 6], b[at + 7],
    ])
}

fn root_claim(phys: u64, initialized: u64) -> Result<ValidatedRamRoot, Reject> {
    if !(SECTOR..=MAX_PAYLOAD).contains(&initialized) || initialized & (SECTOR - 1) != 0 {
        return Err(Reject::Size);
    }
    if phys < MIN_PHYS || phys & (PAGE - 1) != 0 {
        return Err(Reject::Address);
    }
    let bytes = initialized.checked_add(PAGE - 1).ok_or(Reject::Address)? & !(PAGE - 1);
    Ok(ValidatedRamRoot {
        pages: Span::from_len(phys, bytes).ok_or(Reject::Address)?,
        payload: Span::from_len(phys, initialized).ok_or(Reject::Address)?,
    })
}

pub fn encode_live(owned: &RootLease) -> Result<[u8; RECORD_BYTES], Reject> {
    if root_claim(owned.pages.start, owned.initialized)?.pages != owned.pages {
        return Err(Reject::Ownership);
    }
    let mut record = [0; RECORD_BYTES];
    record[0..8].copy_from_slice(b"QAHBOOT2");
    record[8..16].copy_from_slice(&[1, 0, 32, 0, 2, 0, 0, 0]);
    record[16..24].copy_from_slice(&owned.pages.start.to_le_bytes());
    record[24..32].copy_from_slice(&owned.initialized.to_le_bytes());
    Ok(record)
}

pub fn validate(
    request: Option<&[u8]>,
    owned: &RootLease,
    bounds: &KernelBounds,
    owners: &MemoryOwners<'_>,
    final_map: &RawFinalMap<'_>,
) -> Result<ValidatedRamRoot, Reject> {
    let request = request.ok_or(Reject::Missing)?;
    if request.len() != RECORD_BYTES || &request[..8] != b"QAHBOOT2" {
        return Err(Reject::Format);
    }
    if request[8..10] != [1, 0] {
        return Err(Reject::Version);
    }
    if request[10..12] != [32, 0] || request[14..16] != [0, 0] {
        return Err(Reject::Format);
    }
    if request[12..14] != [2, 0] {
        return Err(Reject::NotLive);
    }
    let root = root_claim(w64(request, 16), w64(request, 24))?;
    if owned.pages != root.pages || owned.initialized != root.payload.len() {
        return Err(Reject::Ownership);
    }
    // Within this high-half layout HHDM must not run into the kernel VA.
    if bounds.direct_map_end > KERNEL_VIRT_BASE - HHDM_BASE
        || (bounds.direct_map_end | bounds.physical_end) & (PAGE - 1) != 0
    {
        return Err(Reject::Address);
    }
    let claims = [root.pages, owners.boot_record_page, owners.raw_map_buffer, owners.kernel_image];
    for (i, span) in claims.iter().enumerate() {
        if span.start < MIN_PHYS || !span.page_aligned()
            || span.end > bounds.direct_map_end || span.end > bounds.physical_end
        {
            return Err(Reject::Address);
        }
        if claims[..i].iter().any(|other| other.overlaps(*span)) {
            return Err(Reject::Overlap);
        }
    }
    if owners.boot_record_page.len() != PAGE || owners.protected.iter().any(|s| s.overlaps(root.pages)) {
        return Err(Reject::Overlap);
    }
    prove_map(final_map, &claims, bounds.physical_end, owners.raw_map_buffer.len())?;
    Ok(root)
}

fn prove_map(
    raw: &RawFinalMap<'_>,
    claims: &[Span; 4],
    physical_end: u64,
    buffer_size: u64,
) -> Result<(), Reject> {
    prove_map_regions(raw, claims, [false; 4], physical_end, buffer_size)
}

fn prove_map_regions<const N: usize>(
    raw: &RawFinalMap<'_>,
    claims: &[Span; N],
    allow_loader_code: [bool; N],
    physical_end: u64,
    buffer_size: u64,
) -> Result<(), Reject> {
    if raw.version != 1
        || !(DESCRIPTOR_BYTES..=MAX_DESCRIPTOR_STRIDE).contains(&raw.stride)
        || raw.stride & 7 != 0
        || raw.bytes.len() != raw.reported_bytes
        || raw.bytes.is_empty()
        || raw.bytes.len() > MAX_MAP_BYTES
        || raw.bytes.len() as u64 > buffer_size
        || raw.bytes.len() % raw.stride != 0
    {
        return Err(Reject::MapShape);
    }
    let mut covered = claims.map(Span::start);
    let mut sort_end = 0;
    for d in raw.bytes.chunks_exact(raw.stride) {
        let start = w64(d, PHYS);
        let len = w64(d, PAGES).checked_mul(PAGE).ok_or(Reject::MapShape)?;
        let descriptor = Span::from_len(start, len).ok_or(Reject::MapShape)?;
        if !descriptor.page_aligned() || descriptor.end > physical_end {
            return Err(Reject::MapShape);
        }
        if start < sort_end {
            return Err(Reject::MapOrder);
        }
        sort_end = descriptor.end;
        for (i, claim) in claims.iter().enumerate() {
            if !claim.overlaps(descriptor) {
                continue;
            }
            let ty = w32(d, TY);
            if !(ty == efi_memory_type::LOADER_DATA ||
                    (allow_loader_code[i] && ty == efi_memory_type::LOADER_CODE))
                || w64(d, ATTR) & (EFI_MEMORY_NV | EFI_MEMORY_RUNTIME) != 0
            {
                return Err(Reject::NotVolatile);
            }
            if covered[i] != claim.start.max(start) {
                return Err(Reject::MapGap);
            }
            covered[i] = claim.end.min(descriptor.end);
        }
    }
    if covered != claims.map(Span::end) {
        return Err(Reject::MapGap);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: u64 = 0x20_0000;
    const STRIDE: usize = 48;
    const STAGED: u64 = 4 * PAGE + SECTOR;
    const ROOT_PAGES: u64 = 5 * PAGE;

    fn span(start: u64, len: u64) -> Span { Span::from_len(start, len).unwrap() }
    fn owned() -> RootLease {
        RootLease { pages: span(ROOT, ROOT_PAGES), initialized: STAGED }
    }
    fn bounds() -> KernelBounds {
        KernelBounds { physical_end: 16 * 1024 * 1024, direct_map_end: 16 * 1024 * 1024 }
    }
    fn owners(protected: &[Span]) -> MemoryOwners<'_> {
        MemoryOwners {
            boot_record_page: span(0x10_0000, PAGE),
            raw_map_buffer: span(0x11_0000, PAGE),
            kernel_image: span(0x12_0000, 4 * PAGE),
            protected,
        }
    }
    fn descriptor(start: u64, pages: u64, ty: u32, attr: u64) -> [u8; STRIDE] {
        // Explicit offsets independent of the decoder, and extension padding.
        let mut bytes = [0x93; STRIDE];
        bytes[0..4].copy_from_slice(&ty.to_le_bytes());
        bytes[8..16].copy_from_slice(&start.to_le_bytes());
        bytes[24..32].copy_from_slice(&pages.to_le_bytes());
        bytes[32..40].copy_from_slice(&attr.to_le_bytes());
        bytes
    }
    fn map() -> [u8; STRIDE * 5] {
        let slots = [
            descriptor(0x10_0000, 1, 2, 0),
            descriptor(0x11_0000, 1, 2, 0),
            descriptor(0x12_0000, 4, 2, 0),
            descriptor(ROOT, 3, 2, 0),
            descriptor(ROOT + 3 * PAGE, 2, 2, 0),
        ];
        let mut bytes = [0; STRIDE * 5];
        for (dst, src) in bytes.chunks_exact_mut(STRIDE).zip(slots) {
            dst.copy_from_slice(&src);
        }
        bytes
    }
    fn inspect(bytes: &[u8]) -> RawFinalMap<'_> {
        RawFinalMap { bytes, reported_bytes: bytes.len(), stride: STRIDE, version: 1 }
    }
    fn good(bytes: &[u8]) -> Result<ValidatedRamRoot, Reject> {
        validate(Some(&encode_live(&owned()).unwrap()), &owned(), &bounds(), &owners(&[]), &inspect(bytes))
    }

    #[test]
    fn exact_efi_descriptor_abi_can_prove_adjacent_volatile_extents() {
        assert_eq!((TY, PHYS, PAGES, ATTR, DESCRIPTOR_BYTES), (0, 8, 24, 32, 40));
        let root = good(&map()).unwrap();
        assert_eq!(root.pages(), span(ROOT, ROOT_PAGES));
        assert_eq!(root.payload(), span(ROOT, STAGED));
    }

    #[test]
    fn missing_legacy_and_foreign_mode_do_not_return_a_root() {
        let map = map();
        let data = inspect(&map);
        let gate = |request: Option<&[u8]>| validate(request, &owned(), &bounds(), &owners(&[]), &data);
        assert_eq!(gate(None), Err(Reject::Missing));
        assert_eq!(gate(Some(&[0; 31])), Err(Reject::Format));
        let mut legacy = [0; 32];
        legacy[..8].copy_from_slice(b"COSBOOT1");
        assert_eq!(gate(Some(&legacy)), Err(Reject::Format));
        let mut request = encode_live(&owned()).unwrap();
        request[8] = 2;
        assert_eq!(gate(Some(&request)), Err(Reject::Version));
        let mut ordinary = encode_live(&owned()).unwrap();
        ordinary[12] = 1;
        assert_eq!(gate(Some(&ordinary)), Err(Reject::NotLive));
    }

    #[test]
    fn checked_final_map_shape_and_allocated_buffer_precede_parsing() {
        let map = map();
        for wrong in [
            RawFinalMap { stride: 39, ..inspect(&map) },
            RawFinalMap { stride: 41, ..inspect(&map) },
            RawFinalMap { reported_bytes: map.len() + STRIDE, ..inspect(&map) },
            RawFinalMap { version: 0, ..inspect(&map) },
            inspect(&map[..map.len() - 1]),
        ] {
            assert_eq!(validate(Some(&encode_live(&owned()).unwrap()), &owned(), &bounds(),
                &owners(&[]), &wrong), Err(Reject::MapShape));
        }
    }

    #[test]
    fn stale_reclaimed_runtime_and_nonvolatile_claims_are_distinct_from_ram() {
        for (ty, attr) in [(7, 0), (11, 0), (14, 0), (2, EFI_MEMORY_NV), (2, EFI_MEMORY_RUNTIME)] {
            let mut final_map = map();
            final_map[4 * STRIDE..].copy_from_slice(&descriptor(ROOT + 3 * PAGE, 2, ty, attr));
            assert_eq!(good(&final_map), Err(Reject::NotVolatile));
        }
    }

    #[test]
    fn a_partial_final_map_cannot_certify_only_the_first_pages() {
        let map = map();
        assert_eq!(good(&map[..4 * STRIDE]), Err(Reject::MapGap));
        assert_eq!(good(&map[STRIDE..]), Err(Reject::MapGap)); // record page not owned
    }

    #[test]
    fn final_descriptors_cannot_overlap_or_wrap() {
        let mut final_map = map();
        final_map[4 * STRIDE..].copy_from_slice(&descriptor(ROOT + PAGE, 3, 2, 0));
        assert_eq!(good(&final_map), Err(Reject::MapOrder));
        final_map[4 * STRIDE..].copy_from_slice(&descriptor(ROOT + 3 * PAGE, u64::MAX, 2, 0));
        assert_eq!(good(&final_map), Err(Reject::MapShape));
    }

    #[test]
    fn proof_checks_reservation_padding_against_protected_pages() {
        let map = map();
        let protect = [span(ROOT + STAGED, 1)];
        assert_eq!(validate(Some(&encode_live(&owned()).unwrap()), &owned(), &bounds(),
            &owners(&protect), &inspect(&map)), Err(Reject::Overlap));
        let wrong = RootLease { initialized: STAGED + SECTOR, ..owned() };
        assert_eq!(validate(Some(&encode_live(&owned()).unwrap()), &wrong, &bounds(),
            &owners(&[]), &inspect(&map)), Err(Reject::Ownership));
    }

    #[test]
    fn packet_and_kernel_owners_cannot_alias_even_when_map_covers_both() {
        let map = map();
        let clean = owners(&[]);
        let aliased = MemoryOwners { boot_record_page: clean.kernel_image, ..clean };
        assert_eq!(validate(Some(&encode_live(&owned()).unwrap()), &owned(), &bounds(),
            &aliased, &inspect(&map)), Err(Reject::Overlap));
    }
}


/// d32's Live allocator admits only EFI Conventional pages. In this staged
/// profile LoaderCode, LoaderData and BootServices pages are never reclaimed.
/// Return the required HHDM ceiling after checking the whole descriptor map.
pub fn allocator_ceiling(raw: &RawFinalMap<'_>, physical_end: u64) -> Result<u64, Reject> {
    if raw.version != 1
        || !(DESCRIPTOR_BYTES..=MAX_DESCRIPTOR_STRIDE).contains(&raw.stride)
        || raw.stride & 7 != 0
        || raw.bytes.len() != raw.reported_bytes
        || raw.bytes.is_empty()
        || raw.bytes.len() > MAX_MAP_BYTES
        || raw.bytes.len() % raw.stride != 0
    {
        return Err(Reject::MapShape);
    }
    let mut previous = 0;
    let mut ceiling = 0;
    let mut max_bitmap_pages = 0;
    for d in raw.bytes.chunks_exact(raw.stride) {
        let start = w64(d, PHYS);
        let pages = w64(d, PAGES);
        let len = pages.checked_mul(PAGE).ok_or(Reject::MapShape)?;
        let span = Span::from_len(start, len).ok_or(Reject::MapShape)?;
        if !span.page_aligned() || span.end > physical_end {
            return Err(Reject::MapShape);
        }
        if start < previous {
            return Err(Reject::MapOrder);
        }
        previous = span.end;
        if w32(d, TY) == efi_memory_type::CONVENTIONAL {
            if w64(d, ATTR) & (EFI_MEMORY_NV | EFI_MEMORY_RUNTIME) != 0 {
                return Err(Reject::NotVolatile);
            }
            ceiling = span.end;
            if start >= MIN_PHYS {
                max_bitmap_pages = max_bitmap_pages.max(pages);
            }
        }
    }
    let bitmap_pages = ((ceiling / PAGE).div_ceil(64) * 8).div_ceil(PAGE);
    if ceiling == 0 || bitmap_pages > max_bitmap_pages {
        return Err(Reject::MapGap);
    }
    Ok(ceiling)
}

pub mod packet;

pub mod ptree;
