use super::*;
use super::super::{alloc,alloc_contiguous,free,free_cow,init,ref_count,ref_dec,ref_inc,set_ref,stats};
use abi::boot::{BOOT_INFO_MAGIC,BootInfo,FramebufferInfo,MemoryMapInfo};
use crate::{CANARY, MAP_CALLS, Ram, TEST_LOCK};
use crate::live_wire::{RootLease, encode_live, packet::Packet, ptree::{self, Layout}};
use std::panic::catch_unwind;

const HEAD:u64=0x10_0000;
const MAP:u64=0x11_0000;
const KERNEL:u64=0x12_0000;
const LOADER:u64=0x13_0000;
const A:u64=0x18_0000;
const ROOT:u64=0x20_0000;
const EARLY_FREE:u64=0x24_0000;
const DEVICE:u64=0x27_0000;
const LARGE_FREE:u64=0x30_0000;
const HOLE:u64=0x29_0000;
const END:u64=0x80_0000;
const COUNT:u64=MAX_ARENA_PAGES;
const ENOUGH_PHYS:u64=1<<40;

fn s(start:u64,pages:u64)->Span{Span::from_len(start,pages*PAGE_SIZE).unwrap()}

fn descriptor(start:u64,pages:u64,kind:u32,attrs:u64)->[u8;40] {
    let mut b=[0;40];
    b[..4].copy_from_slice(&kind.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[24..32].copy_from_slice(&pages.to_le_bytes());
    b[32..40].copy_from_slice(&attrs.to_le_bytes());
    b
}

fn fixture()->(Packet,[u8;400]) {
    let record=RootLease{pages:s(ROOT,2),initialized:PAGE_SIZE+512};
    let packet=Packet{
        lease:record,map_buffer:s(MAP,1),map_used:400,map_stride:40,map_version:1,
        loader_image:s(LOADER,2),table_pages_used:9,
        layout:Layout{direct_end:END,kernel:s(KERNEL,4),text_bytes:PAGE_SIZE,immutable_bytes:2*PAGE_SIZE,
            trampoline:s(LOADER,1),arena:s(A,COUNT)},
        record:encode_live(&record).unwrap(),
    };
    let mut map=[0;400];
    for (out,(start,pages,kind)) in map.chunks_exact_mut(40).zip([
        (HEAD,1,2),(MAP,1,2),(KERNEL,4,2),(LOADER,1,1),(LOADER+PAGE_SIZE,1,2),
        (A,COUNT,2),(ROOT,2,2),(EARLY_FREE,48,7),(DEVICE,2,11),(LARGE_FREE,256,7),
    ]) {
        out.copy_from_slice(&descriptor(start,pages,kind,0));
    }
    (packet,map)
}

struct Reset;
impl Drop for Reset{
    fn drop(&mut self){
        *FRAMES.lock()=None;
        REF_COUNTS.lock().clear();
    }
}

fn isolated(f:impl FnOnce(&Ram)) {
    let _serial=TEST_LOCK.lock().unwrap();
    assert!(FRAMES.lock().is_none());
    let ram=Ram::new();
    let _reset=Reset;
    f(&ram);
}
fn start() {
    let (p,m)=fixture();
    let proof=p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m).unwrap();
    // SAFETY: the host harness projects all requested addresses to exclusive
    // owned process RAM, and these tests serialize the model clock/owner lock.
    unsafe { init_live_allocator(proof) }.unwrap();
}

#[test]
fn same_stock_allocator_reserves_next_unowned_contiguous_run() {
    isolated(|ram|{
        start();
        assert_eq!(alloc_contiguous(48),Some(LARGE_FREE));
        let root=LARGE_FREE+48*PAGE_SIZE;
        assert_eq!(ram.word(root),CANARY);
        let token=reserve_final_cr3_frames().unwrap();
        assert_eq!(token.checked_span(root),Ok(s(root,COUNT)));
        assert_eq!(ram.word(root),CANARY); // no eager zero or writes to arena itself
        assert_eq!(token.checked_span(root+PAGE_SIZE),Err(LiveFrameError::WrongRoot));
        assert_eq!(stats().free,46+256-48-COUNT);
        let views=token.checked_layout(root).unwrap();
        assert_eq!(views.used_bitmap,s(EARLY_FREE,1));
        assert_eq!(views.eligible_bitmap,s(EARLY_FREE+PAGE_SIZE,1));
        assert_eq!(views.used_bitmap.end(),views.eligible_bitmap.start());
        assert!(matches!(reserve_final_cr3_frames(),Err(LiveFrameError::FinalAlreadyReserved)));
    });
}

#[test]
fn ordinary_release_refcounts_and_cow_cannot_take_a_final_frame() {
    isolated(|_|{
        start();
        super::super::init_refcounts();
        let lease=reserve_final_cr3_frames().unwrap();
        let owned=s(LARGE_FREE,COUNT);
        assert_eq!(lease.checked_span(owned.start()),Ok(owned));
        let before=stats().free;
        for addr in [owned.start(),owned.start()+37*PAGE_SIZE,owned.end()-PAGE_SIZE] {
            assert_eq!(try_release_live_frame(addr),Err(LiveFrameError::FinalPinned));
            assert!(catch_unwind(||free(addr)).is_err());
            assert!(catch_unwind(||set_ref(addr,1)).is_err());
            assert!(catch_unwind(||ref_inc(addr)).is_err());
            assert!(!ref_dec(addr));
            assert!(!free_cow(addr));
            assert_eq!(ref_count(addr),0);
        }
        assert_eq!(stats().free,before);
        assert_eq!(lease.checked_span(owned.start()),Ok(owned));
    });
}

#[test]
fn bitmap_corruption_never_reissues_pinned_frames_via_either_stock_allocation() {
    isolated(|_|{
        start();
        let lease=reserve_final_cr3_frames().unwrap();
        let owned=s(LARGE_FREE,COUNT);
        // Deliberate in-process synthetic fault: corrupt only the mutable used
        // bitmap, not the independent pinned-owner state or immutable eligibility.
        {
            let mut slot=FRAMES.lock();
            let a=slot.as_mut().unwrap();
            for frame in owned.start()/PAGE_SIZE..owned.end()/PAGE_SIZE {a.set_free(frame);}
        }
        assert_eq!(lease.checked_span(owned.start()),Err(LiveFrameError::DamagedReservation));
        assert_eq!(alloc_contiguous(COUNT as usize),Some(owned.end()));
        let mut n=0;
        while let Some(addr)=alloc() {
            assert!(!(owned.start()..owned.end()).contains(&addr));
            n+=1;
        }
        assert_eq!(n,46);
        assert_eq!(try_release_live_frame(owned.start()),Err(LiveFrameError::FinalPinned));
    });
}

#[test]
fn dropped_token_and_legacy_initializer_cannot_reset_allocator_epoch() {
    isolated(|_|{
        start();
        {
            let lease=reserve_final_cr3_frames().unwrap();
            assert!(lease.checked_span(LARGE_FREE).is_ok());
        }
        let (p,m)=fixture();
        let proof=p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m).unwrap();
        let b=BootInfo{magic:BOOT_INFO_MAGIC,framebuffer:FramebufferInfo{base:0,size:0,width:0,height:0,
              stride:0,pixel_format:0},memory_map:MemoryMapInfo{buffer:MAP,size:400,descriptor_size:40,descriptor_version:1,reserved:0},
              kernel_phys_base:KERNEL,kernel_virt_base:0xffff_ffff_9000_0000,kernel_size:4*PAGE_SIZE,
              hhdm_base:abi::boot::HHDM_BASE,hhdm_size:END,rsdp_addr:0,efi_system_table:0,loader_pml4:A};
        let before=stats().free;
        assert!(catch_unwind(||init(&b)).is_err());
        // SAFETY: this live fixture provides an owned host HHDM projection.
        assert_eq!(unsafe{init_live_allocator(proof)},Err(LiveFrameError::AlreadyInitialized));
        assert_eq!(stats().free,before);
        assert!(matches!(reserve_final_cr3_frames(),Err(LiveFrameError::FinalAlreadyReserved)));
        assert_eq!(try_release_live_frame(LARGE_FREE),Err(LiveFrameError::FinalPinned));
    });
}

#[test]
fn loader_arena_ram_root_holes_mmio_and_bitmap_have_no_ordinary_owner() {
    isolated(|_|{
        start();
        assert_eq!(alloc_contiguous(256),Some(LARGE_FREE));
        for phys in [A,ROOT,HEAD,MAP,LOADER,DEVICE,HOLE,EARLY_FREE,EARLY_FREE+PAGE_SIZE] {
            assert_eq!(try_release_live_frame(phys),Err(LiveFrameError::Unmanaged));
        }
        // Repeat even if their mutable used bits are externally corrupted.
        {
            let mut lock=FRAMES.lock();
            let a=lock.as_mut().unwrap();
            for phys in [A,ROOT,HEAD,MAP,LOADER,DEVICE,HOLE,EARLY_FREE,EARLY_FREE+PAGE_SIZE] {a.set_free(phys/PAGE_SIZE);}
        }
        assert_eq!(alloc_contiguous(47),None); // two pages are allocator metadata
        assert_eq!(alloc_contiguous(46),Some(EARLY_FREE+2*PAGE_SIZE));
        assert_eq!(alloc(),None);
        assert_eq!(try_release_live_frame(A),Err(LiveFrameError::Unmanaged));
    });
}

#[test]
fn stale_data_reference_skips_candidate_and_foreign_epoch_is_denied() {
    isolated(|_|{
        start();
        super::super::init_refcounts();
        // A stale tracked reference must not let a nominal free bit
        // qualify as a final-CR3 table page.
        REF_COUNTS.lock()[(LARGE_FREE/PAGE_SIZE) as usize].store(1,Ordering::Release);
        let lease=reserve_final_cr3_frames().unwrap();
        let root=LARGE_FREE+PAGE_SIZE;
        assert_eq!(lease.checked_span(root),Ok(s(root,COUNT)));
        let wrong=FinalCr3Frames{pin:Pin{epoch:lease.pin.epoch+1,..lease.pin}};
        assert_eq!(wrong.checked_span(root),Err(LiveFrameError::ForeignToken));
        let moved=FinalCr3Frames{pin:Pin{pages:s(root+PAGE_SIZE,COUNT),..lease.pin}};
        assert_eq!(moved.checked_span(root+PAGE_SIZE),Err(LiveFrameError::ForeignToken));
        // A new ordinary reference to a pinned page is never accepted; a
        // deliberately corrupted reference ledger also invalidates the proof.
        REF_COUNTS.lock()[(root/PAGE_SIZE) as usize].store(1,Ordering::Release);
        assert_eq!(lease.checked_span(root),Err(LiveFrameError::DamagedReservation));
    });
}

#[test]
fn ordinary_release_still_returns_an_owned_conventional_frame() {
    isolated(|_|{
        start();
        assert_eq!(alloc(),Some(EARLY_FREE+2*PAGE_SIZE));
        let p=EARLY_FREE+2*PAGE_SIZE;
        assert_eq!(try_release_live_frame(p+1),Err(LiveFrameError::Unmanaged));
        assert_eq!(try_release_live_frame(p),Ok(()));
        assert_eq!(try_release_live_frame(p),Err(LiveFrameError::NotAllocated));
        assert_eq!(alloc(),Some(p));
        super::super::init_refcounts();
        set_ref(p,2);
        assert!(ref_count(p)==2 && !free_cow(p));
        assert!(ref_count(p)==1 && free_cow(p));
        assert_eq!(alloc(),Some(p));
    });
}

#[test]
fn official_nv_bit_rejects_but_cpu_crypto_capability_is_not_persistence() {
    let (p,mut m)=fixture();
    m[360..400].copy_from_slice(&descriptor(LARGE_FREE,256,7,0x8000));
    assert!(matches!(p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m),Err(crate::live_wire::Reject::NotVolatile)));
    m[360..400].copy_from_slice(&descriptor(LARGE_FREE,256,7,0x80000));
    assert!(p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m).is_ok());
    m[200..240].copy_from_slice(&descriptor(A,COUNT,2,0x8000));
    assert!(matches!(p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m),Err(crate::live_wire::Reject::NotVolatile)));
    m[200..240].copy_from_slice(&descriptor(A,COUNT,2,0x80000));
    assert!(p.for_frame_allocator(HEAD,END,ENOUGH_PHYS,&m).is_ok());
}

#[test]
fn undersized_contiguous_ledger_refuses_before_mapped_access() {
    isolated(|ram|{
        let (mut p,mut m)=fixture();
        p.layout.direct_end=ptree::MAX_DIRECT;
        m[360..400].copy_from_slice(&descriptor(ptree::MAX_DIRECT-512*PAGE_SIZE,512,7,0));
        let proof=p.for_frame_allocator(HEAD,p.layout.direct_end,ENOUGH_PHYS,&m).unwrap();
        // Previous one-bitmap budget could fit 512 pages; the independent
        // eligible ledger requires 1024, which this map never offered.
        // SAFETY: the synthetic planner must reject before any mapping; the
        // guarded host projection panics rather than touching any other RAM.
        assert_eq!(unsafe{init_live_allocator(proof)},Err(LiveFrameError::NoBitmapStorage));
        assert_eq!(MAP_CALLS.load(Ordering::Acquire),0);
        assert_eq!(ram.word(EARLY_FREE),CANARY);
        assert!(FRAMES.lock().is_none());
    });
}
