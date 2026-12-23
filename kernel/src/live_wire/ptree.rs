//! Ownership and x86-64 leaf policy for Live's first, sealed 4-level CR3.
use super::{PAGE, Reject, Span, abi_boot::HHDM_BASE};

pub const LIVE_VA: u64 = 0xffff_ffff_9000_0000;
pub const MAX_DIRECT: u64 = 64 * 1024 * 1024 * 1024;
pub const MAX_ARENA_PAGES: u64 = 128;
pub const MAX_KERNEL: u64 = 4 * 1024 * 1024;
pub const HUGE: u64 = 2 * 1024 * 1024;
const PRESENT: u64 = 1;
const WRITE: u64 = 2;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
const LARGE: u64 = 1 << 7;
const NX: u64 = 1 << 63;
pub const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const NONLEAF: u64 = PRESENT | WRITE;

fn contains(outer: Span, inner: Span) -> bool {
    inner.start() >= outer.start() && inner.end() <= outer.end()
}
fn span(start: u64, len: u64) -> Result<Span, Reject> {
    Span::from_len(start, len).ok_or(Reject::Address)
}
fn aligned(span: Span) -> bool {
    (span.start() | span.end()) & (PAGE - 1) == 0
}

pub fn direct_map_window(bytes: u64) -> Result<(), Reject> {
    if bytes == 0 || bytes % HUGE != 0 || bytes > MAX_DIRECT {
        return Err(Reject::Address);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    pub direct_end: u64,
    pub kernel: Span,
    /// Length from kernel start through the final executable byte rounded to pages.
    pub text_bytes: u64,
    /// Length from kernel start to the start of writable data (text + rodata).
    pub immutable_bytes: u64,
    pub trampoline: Span,
    /// Fixed lifetime after EBS; root is page zero and children are sequential.
    pub arena: Span,
}

impl Layout {
    pub fn validate(self, physical_end: u64) -> Result<(), Reject> {
        direct_map_window(self.direct_end)?;
        if physical_end > 1 << 52 || !physical_end.is_power_of_two() ||
            self.direct_end > physical_end ||
            !(2 * PAGE..=MAX_ARENA_PAGES * PAGE).contains(&self.arena.len()) ||
            self.trampoline.len() > 2 * PAGE ||
            self.kernel.len() > MAX_KERNEL ||
            !(PAGE..self.immutable_bytes).contains(&self.text_bytes) ||
            self.immutable_bytes >= self.kernel.len() ||
            (self.text_bytes | self.immutable_bytes) % PAGE != 0
        {
            return Err(Reject::Address);
        }
        let claims = [self.kernel, self.trampoline, self.arena];
        for (i, own) in claims.iter().enumerate() {
            if !aligned(*own) || own.start() < 1024*1024 || own.end() > self.direct_end {
                return Err(Reject::Address);
            }
            if claims[..i].iter().any(|other| other.overlaps(*own)) {
                return Err(Reject::Overlap);
            }
        }
        Ok(())
    }

    fn leaf(self, virt: u64, phys: u64, bytes: u64) -> Result<(usize,u64), Reject> {
        let v = span(virt, bytes)?;
        let p = span(phys, bytes)?;
        if (virt | phys) % bytes != 0 || (bytes != PAGE && bytes != HUGE) {
            return Err(Reject::Permission);
        }
        if contains(span(HHDM_BASE,self.direct_end)?,v) && virt-HHDM_BASE == phys {
            let protected = [span(self.kernel.start(),self.immutable_bytes)?,self.trampoline,self.arena];
            if protected.iter().any(|s| contains(*s,p)) {
                return Ok((0,PRESENT | NX));
            }
            if protected.iter().any(|s| s.overlaps(p)) {
                return Err(Reject::Permission); // require 4 KiB split at a role boundary
            }
            return Ok((0,PRESENT | WRITE | NX));
        }
        if bytes != PAGE {
            return Err(Reject::Permission);
        }
        if virt == phys && contains(self.trampoline,v) {
            return Ok((1,PRESENT));
        }
        if contains(span(LIVE_VA,self.kernel.len())?,v) &&
            phys == self.kernel.start() + (virt-LIVE_VA)
        {
            let off = virt-LIVE_VA;
            let f = if off < self.text_bytes { PRESENT }
                else if off < self.immutable_bytes { PRESENT | NX }
                else { PRESENT | WRITE | NX };
            return Ok((2,f));
        }
        Err(Reject::Permission)
    }
}

/// Access only the zero-filled, allocated arena; never expose arbitrary memory.
/// Index denotes a hardware word, not a byte offset.
pub trait Words {
    fn read(&self, physical_table: u64, index: usize) -> Option<u64>;
    fn write(&mut self, physical_table: u64, index: usize, value: u64) -> Option<()>;
}

struct Builder<'a, W> { l: Layout, used: u64, mem: &'a mut W }

impl<W: Words> Builder<'_,W> {
    fn alloc(&mut self) -> Result<u64,Reject> {
        if self.used >= self.l.arena.len()/PAGE {
            return Err(Reject::Table);
        }
        let next = self.l.arena.start()+self.used*PAGE;
        self.used += 1;
        Ok(next)
    }
    fn put(&mut self, va: u64, pa: u64, bytes: u64) -> Result<(),Reject> {
        let (_, flags) = self.l.leaf(va,pa,bytes)?;
        let mut table = self.l.arena.start();
        let levels: &[u32] = if bytes == HUGE { &[39,30] } else { &[39,30,21] };
        for level in levels {
            let i = ((va>>level)&511) as usize;
            let previous = self.mem.read(table,i).ok_or(Reject::Table)?;
            if previous == 0 {
                let child = self.alloc()?;
                self.mem.write(table,i,child|NONLEAF).ok_or(Reject::Table)?;
                table = child;
            } else {
                if previous & !ADDRESS != NONLEAF {
                    return Err(Reject::Table);
                }
                table = previous & ADDRESS;
                if table < self.l.arena.start() || table >= self.l.arena.start()+self.used*PAGE {
                    return Err(Reject::Table);
                }
            }
        }
        let i = ((va >> if bytes==HUGE {21} else {12}) & 511) as usize;
        if self.mem.read(table,i) != Some(0) { return Err(Reject::Table); }
        self.mem.write(table,i,pa|flags|if bytes==HUGE {LARGE} else {0}).ok_or(Reject::Table)
    }
}

pub fn build<W: Words>(l: Layout, physical_end: u64, memory: &mut W) -> Result<u64,Reject> {
    l.validate(physical_end)?;
    let mut b = Builder {l,used:1,mem:memory};
    for off in (0..l.direct_end).step_by(HUGE as usize) {
        if l.leaf(HHDM_BASE+off,off,HUGE).is_ok() {
            b.put(HHDM_BASE+off,off,HUGE)?;
        } else {
            for p in (off..off+HUGE).step_by(PAGE as usize) {
                b.put(HHDM_BASE+p,p,PAGE)?;
            }
        }
    }
    for p in (l.trampoline.start()..l.trampoline.end()).step_by(PAGE as usize) {
        b.put(p,p,PAGE)?;
    }
    for off in (0..l.kernel.len()).step_by(PAGE as usize) {
        b.put(LIVE_VA+off,l.kernel.start()+off,PAGE)?;
    }
    Ok(b.used)
}

struct Walk<F> {
    l: Layout, used: u64, see: [u64;2], tables: u64, coverage: [u64;3], read: F,
}
impl<F: FnMut(u64,usize)->Option<u64>> Walk<F> {
    fn visit(&mut self, phys: u64, level: u32, va: u64) -> Result<(),Reject> {
        if phys < self.l.arena.start() || phys & (PAGE-1) != 0 {
            return Err(Reject::Table);
        }
        let n = (phys-self.l.arena.start())/PAGE;
        if n >= self.used { return Err(Reject::Table); }
        let bit = 1u64 << (n%64);
        let seen = &mut self.see[(n/64) as usize];
        if *seen & bit != 0 { return Err(Reject::Table); }
        *seen |= bit;
        self.tables += 1;
        for i in 0..512 {
            let e = (self.read)(phys,i).ok_or(Reject::Table)?;
            if e == 0 { continue; }
            if e & PRESENT == 0 { return Err(Reject::Permission); }
            let dest = va | ((i as u64) << (12+(level-1)*9)) |
                if level==4 && i>=256 { 0xffff_0000_0000_0000 } else { 0 };
            let target = e & ADDRESS;
            let flags = e & !ADDRESS;
            if level==1 || (level==2 && flags & LARGE != 0) {
                let bytes = if level==1 {PAGE} else {HUGE};
                let (kind, expected) = self.l.leaf(dest,target,bytes)?;
                if (flags & !(ACCESSED|DIRTY)) != (expected | if bytes==HUGE {LARGE} else {0}) {
                    return Err(Reject::Permission);
                }
                self.coverage[kind] += bytes;
            } else {
                if flags & !ACCESSED != NONLEAF { return Err(Reject::Permission); }
                self.visit(target,level-1,dest)?;
            }
        }
        Ok(())
    }
}

/// Check the actual encoded tree and exact coverage, before CR3 and after entry.
/// Callback is never invoked outside the bounded allocated prefix of the arena.
pub fn verify<F: FnMut(u64,usize)->Option<u64>>(
    l: Layout, used: u64, physical_end: u64, read: F,
) -> Result<(),Reject> {
    l.validate(physical_end)?;
    if used == 0 || used > l.arena.len()/PAGE {
        return Err(Reject::Table);
    }
    let mut w = Walk {l,used,see:[0;2],tables:0,coverage:[0;3],read};
    w.visit(l.arena.start(),4,0)?;
    if w.tables != w.used { return Err(Reject::Table); }
    if w.coverage != [l.direct_end,l.trampoline.len(),l.kernel.len()] {
        return Err(Reject::Permission);
    }
    Ok(())
}

/// Features deliberately separated from d32's broader ordinary CPU init.
/// Confirm only what this phase uses; do not infer NMI/exception readiness.
pub fn controls_ok(cr0: u64, cr4: u64, efer: u64, rflags: u64) -> bool {
    const CR0: u64 = (1<<31) | (1<<16) | 1; // PG, WP, PE
    const EFER: u64 = (1<<11) | (1<<10) | (1<<8); // NXE, LMA, LME
    cr0 & CR0 == CR0 && efer & EFER == EFER && cr4 & (1<<5) != 0 &&
        cr4 & ((1<<24)|(1<<23)|(1<<17)|(1<<12)|(1<<7)) == 0 && rflags & ((1<<9)|(1<<8)) == 0
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{vec,vec::Vec};
    const PHYS: u64 = 1<<42;
    struct Memory { base:u64, v:Vec<u64> }
    impl Words for Memory {
        fn read(&self,a:u64,i:usize)->Option<u64> {
            self.v.get((a.checked_sub(self.base)?/8) as usize+i).copied()
        }
        fn write(&mut self,a:u64,i:usize,value:u64)->Option<()> {
            *self.v.get_mut((a.checked_sub(self.base)?/8) as usize+i)?=value;
            Some(())
        }
    }
    fn ready() -> (Layout,u64,Memory) {
        let l=Layout {
            direct_end:32*1024*1024,
            kernel:span(0x3f_f000,8*PAGE).unwrap(), // protected region crosses a huge boundary
            text_bytes:2*PAGE,immutable_bytes:4*PAGE,
            trampoline:span(0x19_f000,2*PAGE).unwrap(),
            arena:span(0x60_0000,MAX_ARENA_PAGES*PAGE).unwrap()
        };
        let mut m=Memory{base:l.arena.start(),v:vec![0;MAX_ARENA_PAGES as usize*512]};
        let used=build(l,PHYS,&mut m).unwrap();
        (l,used,m)
    }
    fn assert_tree(l:Layout,used:u64,m:&Memory,wanted:Result<(),Reject>) {
        assert_eq!(verify(l,used,PHYS,|p,i|m.read(p,i)),wanted);
    }
    fn entry(m:&Memory,va:u64)->(u64,usize) {
        let mut t=m.base;
        for s in [39,30,21,12] {
            let i=((va>>s)&511)as usize;
            let v=m.read(t,i).unwrap();
            assert!(v&PRESENT != 0);
            if s==12 || v & LARGE != 0 { return(t,i); }
            t=v&ADDRESS;
        }
        unreachable!()
    }
    fn mutate(m:&mut Memory,va:u64,f:impl FnOnce(u64)->u64) {
        let (t,i)=entry(m,va);
        let v=m.read(t,i).unwrap();
        m.write(t,i,f(v)).unwrap();
    }
    #[test]
    fn builds_real_bits_and_proves_all_aliases_and_first_table_coverage() {
        let (l,n,m)=ready();
        assert_tree(l,n,&m,Ok(()));
        for (address,expect) in [
            (LIVE_VA,PRESENT),
            (LIVE_VA+l.text_bytes,PRESENT|NX),
            (LIVE_VA+l.immutable_bytes,PRESENT|WRITE|NX),
            (HHDM_BASE+l.kernel.start(),PRESENT|NX),
            (HHDM_BASE+l.kernel.start()+l.text_bytes,PRESENT|NX),
            (HHDM_BASE+l.arena.start(),PRESENT|NX),
            (l.trampoline.start(),PRESENT),
            (HHDM_BASE+l.trampoline.start(),PRESENT|NX),
        ] { let (a,i)=entry(&m,address); assert_eq!(m.read(a,i).unwrap() & !ADDRESS,expect); }
    }
    #[test]
    fn refuses_writable_alias_to_either_trust_anchor_text() {
        for trampoline in [false,true] {
            let (l,n,mut m)=ready();
            let phys=if trampoline {l.trampoline.start()} else {l.kernel.start()};
            mutate(&mut m,HHDM_BASE+phys,|v| v|WRITE);
            assert_tree(l,n,&m,Err(Reject::Permission));
        }
    }
    #[test]
    fn refuses_executable_data_and_writable_high_text() {
        for (off,f) in [(0,WRITE),(4*PAGE,NX)] {
            let (l,n,mut m)=ready();
            mutate(&mut m,LIVE_VA+off,|v|v^f);
            assert_tree(l,n,&m,Err(Reject::Permission));
        }
    }
    #[test]
    fn refuses_foreign_page_and_never_asks_callback_to_read_it() {
        let (l,n,mut m)=ready();
        m.write(l.arena.start(),0,l.arena.end()|NONLEAF).unwrap();
        assert_eq!(verify(l,n,PHYS,|a,i|{
            assert!((l.arena.start()..l.arena.start()+n*PAGE).contains(&a));
            m.read(a,i)
        }),Err(Reject::Table));
    }
    #[test]
    fn refuses_cycle_duplicate_and_leftover_table_declared_owned() {
        let (l,n,mut m)=ready();
        assert_tree(l,n+1,&m,Err(Reject::Table));
        let high=m.read(l.arena.start(),511).unwrap();
        m.write(l.arena.start(),1,high).unwrap();
        assert!(verify(l,n,PHYS,|a,i|m.read(a,i)).is_err());
        m.write(l.arena.start(),0,l.arena.start()|NONLEAF).unwrap();
        assert_tree(l,n,&m,Err(Reject::Table));
    }
    #[test]
    fn refuses_user_leaf_reserved_large_leaf_and_missing_required_translation() {
        for mode in [0,1,2] {
            let (l,n,mut m)=ready();
            match mode {
                0=>mutate(&mut m,LIVE_VA,|v|v | 4),
                1=>mutate(&mut m,HHDM_BASE+0x100_0000,|v|v | PAGE),
                _=>mutate(&mut m,l.trampoline.start(),|_|0),
            }
            assert_tree(l,n,&m,Err(Reject::Permission));
        }
    }
    #[test]
    fn tolerates_cpu_accessed_dirty_but_not_unapproved_global_leaf() {
        let (l,n,mut m)=ready();
        let mut v=m.read(l.arena.start(),511).unwrap();
        v|=ACCESSED;
        m.write(l.arena.start(),511,v).unwrap();
        mutate(&mut m,LIVE_VA+4*PAGE,|v|v|ACCESSED|DIRTY);
        assert_tree(l,n,&m,Ok(()));
        mutate(&mut m,LIVE_VA+4*PAGE,|v|v|(1<<8));
        assert_tree(l,n,&m,Err(Reject::Permission));
    }
    #[test]
    fn finite_window_and_arena_capacity_are_limits() {
        assert_eq!(direct_map_window(MAX_DIRECT+HUGE),Err(Reject::Address));
        let (mut l,_,mut m)=ready();
        l.arena=span(l.arena.start(),2*PAGE).unwrap();
        m.v.fill(0);
        assert_eq!(build(l,PHYS,&mut m),Err(Reject::Table));
    }
    #[test]
    fn exact_max_direct_window_builds_with_the_fixed_arena() {
        let (mut l,_,mut m)=ready();
        m.v.fill(0);
        l.direct_end=MAX_DIRECT;
        let n=build(l,PHYS,&mut m).unwrap();
        assert!(n<MAX_ARENA_PAGES);
        assert_tree(l,n,&m,Ok(()));
    }
    #[test]
    fn cpu_transition_requires_wx_controls_and_global_translation_flush() {
        let cr0=(1<<31)|(1<<16)|1;
        let cr4=1<<5;
        let efer=(1<<11)|(1<<10)|(1<<8);
        assert!(controls_ok(cr0,cr4,efer,2));
        assert!(!controls_ok(cr0^(1<<16),cr4,efer,2));
        assert!(!controls_ok(cr0,cr4,efer^(1<<11),2));
        for bit in [7,12,17,23,24] { assert!(!controls_ok(cr0,cr4|(1<<bit),efer,2)); }
        assert!(!controls_ok(cr0,cr4,efer,2|(1<<9)));
        assert!(!controls_ok(cr0,cr4,efer,2|(1<<8)));
    }
}
