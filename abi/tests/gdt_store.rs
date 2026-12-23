extern crate alloc;
#[path = "../../kernel/src/arch/gdt_store.rs"]
mod gdt_store;
use gdt_store::{ApTables, GDT_LIMIT, IST_BYTES, Slot, TSS_SELECTOR, Tables};
use core::mem::size_of;

#[test]
fn no_ap_or_overflow_is_never_an_alias_of_bsp() {
    let empty = ApTables::new(0).unwrap();
    assert_eq!(empty.len(), 0);
    for id in [0,1,32,256,u32::MAX] { assert!(empty.slot(id).is_none()); }
    assert!(ApTables::new(usize::MAX).is_err());
    let early = Box::new(Slot::zeroed());
    assert_eq!(early.ptr() as usize % 16,0);
}

#[test]
fn two_hundred_fifty_five_real_allocated_slots_have_disjoint_stable_stacks() {
    let directory = ApTables::new(255).unwrap();
    assert_eq!(directory.len(),255);
    let first = directory.slot(1).unwrap().ptr();
    let directory = Box::new(directory); // moving the handle cannot move hardware-owned memory
    assert_eq!(directory.slot(1).unwrap().ptr(),first);
    assert!(directory.slot(0).is_none() && directory.slot(256).is_none());
    let mut previous_end=0;
    for id in 1..=255 {
        let p=directory.slot(id).unwrap().ptr();
        assert_eq!(p as usize % 16,0);
        // SAFETY: this test owns a pinned, initialized scratch slot; no hardware uses it.
        unsafe {
            assert!(Tables::stack_range(p,0).is_none() && Tables::stack_range(p,4).is_none());
            for n in 1..=3 {
                let (lo,hi)=Tables::stack_range(p,n).unwrap();
                assert!(lo>=previous_end); assert_eq!(hi-lo,IST_BYTES as u64);
                assert_eq!(lo%16,0); assert_eq!(hi%16,0);
                assert!(lo>=p as u64+160 && hi<=p as u64+size_of::<Slot>() as u64);
                previous_end=hi;
            }
        }
    }
}

#[test]
fn architectural_reader_checks_real_descriptor_bytes_rsp0_and_all_ist_tops() {
    let d=ApTables::new(2).unwrap();
    let p=d.slot(1).unwrap().ptr();let other=d.slot(2).unwrap().ptr();
    // SAFETY: these are exclusively owned test fixtures with stable addresses and no hardware users.
    unsafe {
        Tables::prepare(p);
        let b=p.cast::<u8>();let desc=b.add(5*8).cast::<u64>();
        let lo=desc.read();let hi=desc.add(1).read();
        let base=(lo>>16 & 0xFF_FFFF) | ((lo>>56 & 255)<<24) | (hi<<32);
        assert_eq!(base,b.add(56) as u64);
        assert_eq!(lo&0xffff,103);assert_eq!((lo>>40)&255,0x89);
        assert_eq!(b.add(56+102).cast::<u16>().read_unaligned(),104);
        assert!(!Tables::matches(p,p as u64,GDT_LIMIT,TSS_SELECTOR));
        desc.write(lo | 2<<40); // emulate only the architectural busy flag that LTR sets
        assert!(Tables::matches(p,p as u64,GDT_LIMIT,TSS_SELECTOR));
        assert!(!Tables::matches(p,other as u64,GDT_LIMIT,TSS_SELECTOR));
        assert!(!Tables::matches(p,p as u64,GDT_LIMIT-1,TSS_SELECTOR));
        assert!(!Tables::matches(p,p as u64,GDT_LIMIT,0));
        Tables::set_rsp0(p,0xaabb_ccdd_eeff_0010);
        assert_eq!(b.add(56+4).cast::<u64>().read_unaligned(),0xaabb_ccdd_eeff_0010);
        assert_eq!(other.cast::<u8>().add(56+4).cast::<u64>().read_unaligned(),0);
        for i in 0..7 {
            let at=b.add(56+36+i*8).cast::<u64>();let saved=at.read_unaligned();
            let top=if i<3 {Tables::stack_range(p,(i+1) as u8).unwrap().1} else {0};
            assert_eq!(saved,top);at.write_unaligned(saved.wrapping_add(16));
            assert!(!Tables::matches(p,p as u64,GDT_LIMIT,TSS_SELECTOR));at.write_unaligned(saved);
        }
        assert!(Tables::matches(p,p as u64,GDT_LIMIT,TSS_SELECTOR));
    }
}
