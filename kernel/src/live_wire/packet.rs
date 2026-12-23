//! Live memory checkpoint uses a versioned private handoff; old EFI/ELF cannot mix.
use super::{KernelBounds, MemoryOwners, PAGE, RECORD_BYTES, RawFinalMap, Reject, RootLease, Span,
            ValidatedRamRoot, allocator_ceiling, prove_map_regions, validate};
use super::abi_boot::HHDM_BASE;
use super::ptree::Layout;
pub use super::ptree::{LIVE_VA, MAX_KERNEL, direct_map_window};

pub const ENTRY_COOKIE: u64 = u64::from_le_bytes(*b"QAHLX002");
const FIELD_BYTES: usize = 22*8;
pub const BYTES: usize = FIELD_BYTES + RECORD_BYTES;
const MAGIC: u64 = u64::from_le_bytes(*b"QAHLPK02");
const LAYOUT: u64 = (BYTES as u64) << 32 | 2;
pub const MAP_CAPACITY: u64 = 256*1024;
pub const MAX_ROOT: u64 = 128*1024*1024;

#[derive(Clone, Copy)]
pub struct Packet {
    pub lease: RootLease,
    pub map_buffer: Span,
    pub map_used: u64,
    pub map_stride: u64,
    pub map_version: u32,
    pub loader_image: Span,
    pub layout: Layout,
    pub table_pages_used: u64,
    pub record: [u8; RECORD_BYTES],
}

fn interval(start:u64,len:u64) -> Result<Span,Reject> {
    Span::from_len(start,len).ok_or(Reject::Address)
}

pub fn physical_limit() -> Option<u64> {
    let max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    if max < 0x8000_0008 { return None; }
    let bits = core::arch::x86_64::__cpuid(0x8000_0008).eax & 255;
    (32..=52).contains(&bits).then(||1<<bits)
}

pub fn has_nx() -> bool {
    core::arch::x86_64::__cpuid(0x8000_0000).eax >= 0x8000_0001 &&
        core::arch::x86_64::__cpuid(0x8000_0001).edx & (1<<20) != 0
}

pub fn mapped_addr(start:u64,len:u64,direct_end:u64,physical_end:u64) -> Result<u64,Reject> {
    direct_map_window(direct_end)?;
    let own=interval(start,len)?;
    if direct_end > physical_end || own.start() < 1024*1024 ||
        own.start()%PAGE != 0 || own.end()>direct_end || own.end()>physical_end
    {
        return Err(Reject::Address);
    }
    HHDM_BASE.checked_add(own.start()).ok_or(Reject::Address)
}

impl Packet {
    pub fn to_wire(self) -> [u8;BYTES] {
        let l=self.layout;
        let words=[
            MAGIC,LAYOUT,
            self.lease.pages.start(),self.lease.pages.len(),self.lease.initialized,
            self.map_buffer.start(),self.map_buffer.len(),self.map_used,self.map_stride,u64::from(self.map_version),
            l.kernel.start(),l.kernel.len(),l.direct_end,self.loader_image.start(),self.loader_image.len(),
            l.arena.start(),l.arena.len(),self.table_pages_used,l.trampoline.start(),l.trampoline.len(),
            l.text_bytes,l.immutable_bytes,
        ];
        let mut bytes=[0;BYTES];
        for (out,word) in bytes[..FIELD_BYTES].chunks_exact_mut(8).zip(words) {
            out.copy_from_slice(&word.to_le_bytes());
        }
        bytes[FIELD_BYTES..].copy_from_slice(&self.record);
        bytes
    }
    pub fn parse(b:&[u8])->Result<Self,Reject> {
        if b.len()!=BYTES {return Err(Reject::Format);}
        let word=|i:usize| {
            let at=i*8;
            u64::from_le_bytes([b[at],b[at+1],b[at+2],b[at+3],b[at+4],b[at+5],b[at+6],b[at+7]])
        };
        if word(0)!=MAGIC {return Err(Reject::Format);}
        if word(1)!=LAYOUT {return Err(Reject::Version);}
        Ok(Self {
            lease:RootLease{pages:interval(word(2),word(3))?,initialized:word(4)},
            map_buffer:interval(word(5),word(6))?,map_used:word(7),map_stride:word(8),
            map_version:u32::try_from(word(9)).map_err(|_|Reject::MapShape)?,
            loader_image:interval(word(13),word(14))?,
            layout:Layout{
                kernel:interval(word(10),word(11))?,direct_end:word(12),
                arena:interval(word(15),word(16))?,trampoline:interval(word(18),word(19))?,
                text_bytes:word(20),immutable_bytes:word(21),
            },
            table_pages_used:word(17),
            record:b[FIELD_BYTES..].try_into().map_err(|_|Reject::Format)?,
        })
    }
    pub fn map_addr(self,limit:u64,physical_end:u64)->Result<u64,Reject>{
        if self.layout.direct_end!=limit || self.map_buffer.len()>MAP_CAPACITY ||
            self.map_buffer.len()%PAGE!=0 || self.map_used==0 || self.map_used>self.map_buffer.len()
        {
            return Err(Reject::MapShape);
        }
        mapped_addr(self.map_buffer.start(),self.map_buffer.len(),limit,physical_end)
    }
    pub fn verify(
        self,packet_page:u64,limit:u64,physical_end:u64,map:&[u8],
    )->Result<ValidatedRamRoot,Reject> {
        self.map_addr(limit,physical_end)?;
        self.layout.validate(physical_end)?;
        let l=self.layout;
        let image=self.loader_image;
        mapped_addr(image.start(),image.len(),limit,physical_end)?;
        if !image.page_aligned() || l.trampoline.start()<image.start() || l.trampoline.end()>image.end() {
            return Err(Reject::Ownership);
        }
        if self.table_pages_used==0 || self.table_pages_used>l.arena.len()/PAGE {
            return Err(Reject::Table);
        }
        let header=interval(packet_page,PAGE)?;
        let protection=[image,l.arena];
        if image.overlaps(l.arena) ||
            [self.lease.pages,header,self.map_buffer,l.kernel].iter()
                .any(|s|protection.iter().any(|r|r.overlaps(*s)))
        {
            return Err(Reject::Overlap);
        }
        let owners=MemoryOwners{
            boot_record_page:header,raw_map_buffer:self.map_buffer,kernel_image:l.kernel,protected:&protection,
        };
        let raw=RawFinalMap{bytes:map,reported_bytes:self.map_used.try_into().map_err(|_|Reject::MapShape)?,
            stride:self.map_stride.try_into().map_err(|_|Reject::MapShape)?,version:self.map_version};
        if allocator_ceiling(&raw,physical_end)?>limit {return Err(Reject::Address);}
        let root=validate(Some(&self.record),&self.lease,
                          &KernelBounds{physical_end,direct_map_end:limit},&owners,&raw)?;
        // Loader pages may have separate Code/Data EFI classifications. The
        // complete table arena, including its unlinked reserved suffix, is Data.
        prove_map_regions(&raw,&protection,[true,false],physical_end,self.map_buffer.len())?;
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use super::super::encode_live;
    use std::vec::Vec;
    const END:u64=1<<32;
    const HEADER:u64=0x10_0000;
    const MAP:u64=0x11_0000;
    const KERNEL:u64=0x12_0000;
    const LOADER:u64=0x13_0000;
    const TABLES:u64=0x14_0000;
    const ROOT:u64=0x20_0000;
    const FREE:u64=0x30_0000;

    fn sample()->Packet {
        let lease=RootLease{pages:interval(ROOT,2*PAGE).unwrap(),initialized:PAGE+512};
        Packet{
            lease,map_buffer:interval(MAP,PAGE).unwrap(),map_used:40*8,map_stride:40,map_version:1,
            loader_image:interval(LOADER,2*PAGE).unwrap(),table_pages_used:2,
            layout:Layout{
                kernel:interval(KERNEL,4*PAGE).unwrap(),direct_end:8*1024*1024,
                text_bytes:PAGE,immutable_bytes:2*PAGE,trampoline:interval(LOADER,PAGE).unwrap(),
                arena:interval(TABLES,3*PAGE).unwrap(),
            },
            record:encode_live(&lease).unwrap()
        }
    }
    fn descriptor(start:u64,pages:u64,ty:u32,attr:u64)->[u8;40] {
        let mut b=[0;40];
        b[0..4].copy_from_slice(&ty.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&pages.to_le_bytes());
        b[32..40].copy_from_slice(&attr.to_le_bytes());
        b
    }
    fn map()->[u8;320] {
        let descriptors=[
            (HEADER,1,2),(MAP,1,2),(KERNEL,4,2),(LOADER,1,1),(LOADER+PAGE,1,2),
            (TABLES,3,2),(ROOT,2,2),(FREE,32,7)
        ];
        let mut result=[0;320];
        for (dst,(addr,n,ty)) in result.chunks_exact_mut(40).zip(descriptors) {
            dst.copy_from_slice(&descriptor(addr,n,ty,0));
        }
        result
    }
    fn apply(p:Packet,m:&[u8])->Result<ValidatedRamRoot,Reject> {
        let p=Packet{map_used:m.len() as u64,..p};
        p.verify(HEADER,p.layout.direct_end,END,m)
    }
    #[test]
    fn exact_v2_roundtrip_maps_distinct_loader_code_data_table_and_root() {
        let p=sample();
        let other=Packet::parse(&p.to_wire()).unwrap();
        assert_eq!(other.layout,p.layout);
        assert_eq!(apply(other,&map()).unwrap().payload().len(),PAGE+512);
    }
    #[test]
    fn omitted_loader_half_or_arena_descriptors_never_pass() {
        let a=map();
        for omit in [3,4,5] {
            let m:Vec<u8>=a.chunks_exact(40).enumerate().filter(|(i,_)|*i!=omit)
                .flat_map(|(_,d)|d.iter().copied()).collect();
            assert_eq!(apply(sample(),&m),Err(Reject::MapGap));
        }
    }
    #[test]
    fn arena_must_cover_unused_suffix_and_reject_wrong_ownership_type() {
        for (replacement,expected) in [
            (descriptor(TABLES,2,2,0),Reject::MapGap),
            (descriptor(TABLES,3,1,0),Reject::NotVolatile),
            (descriptor(TABLES,3,7,0),Reject::NotVolatile),
            (descriptor(TABLES,3,2,1<<63),Reject::NotVolatile)
        ] {
            let mut m=map();
            m[200..240].copy_from_slice(&replacement);
            assert_eq!(apply(sample(),&m),Err(expected));
        }
    }
    #[test]
    fn mapped_but_wrong_loader_type_and_outside_trampoline_rejected() {
        let p=sample();
        let mut m=map();
        m[120..160].copy_from_slice(&descriptor(LOADER,1,3,0));
        assert_eq!(apply(p,&m),Err(Reject::NotVolatile));
        let bad=Packet{layout:Layout{trampoline:interval(0x16_0000,PAGE).unwrap(),..p.layout},..p};
        assert_eq!(apply(bad,&map()),Err(Reject::Ownership));
    }
    #[test]
    fn firmware_table_and_root_cannot_alias_even_when_all_are_ram() {
        let p=sample();
        assert_eq!(apply(Packet{loader_image:p.layout.kernel,..p},&map()),Err(Reject::Ownership));
        assert_eq!(apply(Packet{loader_image:interval(LOADER,0x12_0000).unwrap(),..p},&map()),Err(Reject::Overlap));
        let bad=Packet{layout:Layout{arena:p.lease.pages,..p.layout},..p};
        assert_eq!(apply(bad,&map()),Err(Reject::Overlap));
        assert_eq!(apply(Packet{table_pages_used:4,..p},&map()),Err(Reject::Table));
    }
    #[test]
    fn new_pair_refuses_legacy_mismatched_map_or_unbounded_allocator() {
        let p=sample();
        let mut legacy=p.to_wire();
        legacy[..8].copy_from_slice(b"QAHLPK01");
        assert_eq!(Packet::parse(&legacy).err(),Some(Reject::Format));
        assert_eq!(Packet::parse(&p.to_wire()[..160]).err(),Some(Reject::Format));
        assert_eq!(p.map_addr(p.layout.direct_end/2,END),Err(Reject::MapShape));
        let mut m=map();
        m[280..320].copy_from_slice(&descriptor(0x80_0000,8,7,0));
        assert_eq!(apply(p,&m),Err(Reject::Address));
    }
}

/// Byte-only proof for the allocator's non-default, disconnected constructor.
/// It does not certify the currently active HHDM or permit raw pointer access.
#[cfg(feature = "wp131-live-vfs")]
pub(crate) struct VerifiedFrameMap<'a> {
    raw: RawFinalMap<'a>,
    conventional_end: u64,
}

#[cfg(feature = "wp131-live-vfs")]
impl VerifiedFrameMap<'_> {
    pub(crate) fn conventional_end(&self) -> u64 { self.conventional_end }

    pub(crate) fn admitted(&self) -> impl Iterator<Item=Span> + '_ {
        use super::{w32,w64,TY,PHYS,PAGES};
        self.raw.bytes.chunks_exact(self.raw.stride)
            .filter(|d| w32(d,TY)==super::abi_boot::efi_memory_type::CONVENTIONAL)
            .map(|d| {
                // All descriptor extents and their volatility were checked
                // against the final map before this immutable view existed.
                let pages=w64(d,PAGES);
                Span::from_len(w64(d,PHYS),pages*PAGE).expect("preverified Conventional extent")
            })
    }
}

#[cfg(feature = "wp131-live-vfs")]
impl Packet {
    pub(crate) fn for_frame_allocator<'a>(
        self, packet_page:u64, limit:u64, physical_end:u64, map:&'a [u8],
    )->Result<VerifiedFrameMap<'a>,Reject> {
        self.verify(packet_page,limit,physical_end,map)?;
        let raw=RawFinalMap{bytes:map,reported_bytes:self.map_used.try_into().map_err(|_|Reject::MapShape)?,
                           stride:self.map_stride.try_into().map_err(|_|Reject::MapShape)?,version:self.map_version};
        let conventional_end=allocator_ceiling(&raw,physical_end)?;
        Ok(VerifiedFrameMap{raw,conventional_end})
    }
}
