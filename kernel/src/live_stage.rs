//! Compile-only memory phase: verify first Live CR3, then halt before allocator or VFS.
use core::arch::asm;
use crate::{arch::cpu, serial, live_wire::{PAGE, packet::{BYTES, ENTRY_COOKIE, Packet, mapped_addr,
    physical_limit}, ptree::{self, LIVE_VA, MAX_DIRECT, ADDRESS}}};
use abi::boot::HHDM_BASE;

unsafe extern "C" {
    static __kernel_start:u8;
    static __text_end:u8;
    static __rodata_end:u8;
    static __kernel_end:u8;
}

const _: () = assert!(HHDM_BASE + MAX_DIRECT < crate::memory::heap::HEAP_START);

fn stop(message:core::fmt::Arguments<'_>)->! {
    crate::serial_println!("QAH Live memory checkpoint: {}",message);
    cpu::halt_forever()
}

fn registers()->(u64,u64,u64,u64,u64) {
    let (cr0,cr3,cr4,rflags):(u64,u64,u64,u64);
    let (lo,hi):(u32,u32);
    // SAFETY: this is the trusted ring-0 entry with its own mapped kernel stack.
    unsafe {
        asm!("mov {}, cr0",out(reg) cr0,options(nostack,nomem,preserves_flags));
        asm!("mov {}, cr3",out(reg) cr3,options(nostack,nomem,preserves_flags));
        asm!("mov {}, cr4",out(reg) cr4,options(nostack,nomem,preserves_flags));
        asm!("pushfq","pop {}",out(reg) rflags,options(preserves_flags));
        asm!("rdmsr",in("ecx") 0xc000_0080u32,out("eax") lo,out("edx") hi,options(nomem,nostack,preserves_flags));
    }
    (cr0,cr3,cr4,(u64::from(hi)<<32)|u64::from(lo),rflags)
}

pub fn enter(packet_phys:u64,packet_bytes:u64,cookie:u64,mapped_bytes:u64)->! {
    serial::init();
    if cookie!=ENTRY_COOKIE || packet_bytes!=BYTES as u64 {
        stop(format_args!("refused entry ABI"));
    }
    let (cr0,cr3,cr4,efer,rflags)=registers();
    if !ptree::controls_ok(cr0,cr4,efer,rflags) {
        stop(format_args!("refused missing NXE/WP or unexpected paging controls"));
    }
    let limit=physical_limit().unwrap_or_else(||stop(format_args!("refused CPU physical limit")));
    let addr=mapped_addr(packet_phys,PAGE,mapped_bytes,limit)
        .unwrap_or_else(|e|stop(format_args!("refused packet address: {:?}",e)));
    // SAFETY: exact producer supplies a validated, mapped, retained allocation.
    // These are a second check of that matching loader's handoff, not a way to
    // bootstrap trust from a pointer supplied by an arbitrary caller.
    let bytes=unsafe{core::slice::from_raw_parts(addr as *const u8,BYTES)};
    let p=Packet::parse(bytes).unwrap_or_else(|e|stop(format_args!("refused packet: {:?}",e)));
    if cr3!=p.layout.arena.start() || (cr3 & !ADDRESS)!=0 {
        stop(format_args!("refused incorrect transition CR3"));
    }
    let map_addr=p.map_addr(mapped_bytes,limit)
        .unwrap_or_else(|e|stop(format_args!("refused map bounds: {:?}",e)));
    // SAFETY: bounded by the matching producer's separately retained raw map.
    let map=unsafe{core::slice::from_raw_parts(map_addr as *const u8,p.map_used as usize)};
    let validated_root=p.verify(packet_phys,mapped_bytes,limit,map)
        .unwrap_or_else(|e|stop(format_args!("refused reserved memory claims: {:?}",e)));
    let link_start=&raw const __kernel_start as u64;
    let text=&raw const __text_end as u64;
    let ro=&raw const __rodata_end as u64;
    let end=&raw const __kernel_end as u64;
    if link_start!=LIVE_VA || text.checked_sub(link_start)!=Some(p.layout.text_bytes) ||
        ro.checked_sub(link_start)!=Some(p.layout.immutable_bytes) ||
        end.checked_sub(link_start)!=Some(p.layout.kernel.len())
    {
        stop(format_args!("refused ELF/linker permissions disagreement"));
    }
    ptree::verify(p.layout,p.table_pages_used,limit,|phys,index|{
        let table=mapped_addr(phys,PAGE,mapped_bytes,limit).ok()?;
        // SAFETY: verified arena ownership covers all descendants; ptree never
        // invokes this closure outside its allocated prefix or for index >=512.
        // Transition tables retain their pages and have only a RO+NX HHDM alias.
        Some(unsafe{core::ptr::read_volatile((table as *const u64).add(index))})
    }).unwrap_or_else(|e|stop(format_args!("refused first CR3 permissions or ownership: {:?}",e)));

    // Phase fence precedes the second CR3 builder, frame allocator, FAT, AP,
    // shell and physical storage. Retain the complete first-table arena.
    stop(format_args!("first CR3 audited; no final CR3, allocator or VFS; RAM bytes={}",
        validated_root.payload().len()))
}
