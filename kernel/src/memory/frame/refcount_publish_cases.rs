//! Only host fixtures: fake physical locators, bounded inline scratch, simulated HEAP growth.
use super::*;
use super::super::State;
use crate::sync::provider_unlocked;
use core::sync::atomic::AtomicUsize;
use std::sync::{Barrier, mpsc};

const SIZE: usize = 32;
const BUDGET: Admission = Admission::Ready { budget: SIZE * size_of::<AtomicU32>() };

fn a(n: u64) -> FrameAllocator {
    let words = n.div_ceil(64) as usize;
    FrameAllocator {
        // Never dereferenced. Geometry capture uses only the typed metadata.
        bitmap: core::ptr::null_mut(),
        words,
        total_frames: n,
        usable_frames: n,
        free_frames: n,
        next_word: 0,
        ownership: State {
            allowed: core::ptr::null(),
            words,
            bitmap_spans: [
                Span::from_len(0x20_0000, PAGE_SIZE).unwrap(),
                Span::from_len(0x21_0000, PAGE_SIZE).unwrap(),
            ],
            epoch: 1,
            final_pin: None,
        },
    }
}

struct Arena {
    frames: SpinLock<Option<FrameAllocator>>,
    heap: SpinLock<()>,
    attempts: AtomicUsize,
    grew: AtomicUsize,
    dropped: AtomicUsize,
}
impl Arena {
    fn new() -> Self {
        Self {
            frames: SpinLock::new("probe-frames", Some(a(SIZE as u64))),
            heap: SpinLock::new("probe-heap", ()),
            attempts: AtomicUsize::new(0),
            grew: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
        }
    }
    fn slot(&self) -> SpinLock<RefCountSlot<Scratch<'_>>> { SpinLock::new("probe-refcounts",RefCountSlot::empty()) }
    fn request(&self, r: Request, id: u8, grow: bool, failure: bool, short: bool) -> Result<Scratch<'_>,AllocationFailed> {
        provider_unlocked();
        self.attempts.fetch_add(1,Ordering::Relaxed);
        assert_eq!(r.entries, SIZE);
        assert_eq!(r.layout,Layout::array::<AtomicU32>(SIZE).unwrap());
        // The real heap can take FRAMES when growing. This is just an owned test mutex pair.
        {
            let _heap=self.heap.lock();
            if grow {
                self.frames.lock().as_mut().unwrap().free_frames -= 1;
                self.grew.fetch_add(1,Ordering::Relaxed);
            }
        }
        if failure { return Err(AllocationFailed); }
        Ok(Scratch { arena:self, id, cells:core::array::from_fn(|_|AtomicU32::new(0x6688)), short })
    }
    fn inspect(&self, refs:&SpinLock<RefCountSlot<Scratch<'_>>>, mark:Option<u32>) -> Option<(u8,u32)> {
        let (consistent, zeroed, id, first) = {
            let f=self.frames.lock();
            let other=refs.lock();
            let win=other.0.as_ref()?;
            let consistent=Some(win.geometry)==f.as_ref().map(EpochGeometry::capture);
            let zeroed=win.buffer.cells[1..].iter().all(|c|c.load(Ordering::Relaxed)==0);
            if let Some(value)=mark { win.buffer.cells[0].store(value,Ordering::Relaxed); }
            (consistent, zeroed, win.buffer.id, win.buffer.cells[0].load(Ordering::Relaxed))
        };
        assert!(consistent,"published stamp disagrees with live geometry");
        assert!(zeroed,"nonzero cells in the published ledger tail");
        Some((id,first))
    }
}

struct Scratch<'a> {
    arena: &'a Arena,
    id: u8,
    cells: [AtomicU32; SIZE],
    short: bool,
}
impl AsMut<[AtomicU32]> for Scratch<'_>{
    fn as_mut(&mut self)->&mut[AtomicU32]{
        provider_unlocked();
        let n=if self.short { SIZE-1 } else { SIZE };
        &mut self.cells[..n]
    }
}
impl Drop for Scratch<'_>{
    fn drop(&mut self) {
        provider_unlocked();
        // Demonstrate a legitimate potential HEAP→FRAMES action on cleanup too.
        let _heap=self.arena.heap.lock();
        let _frames=self.arena.frames.lock();
        let bit=1usize<<self.id;
        let old=self.arena.dropped.fetch_or(bit,Ordering::Relaxed);
        assert_eq!(old&bit,0,"same scratch released twice");
    }
}
fn never(_:Request)->Result<Scratch<'static>,AllocationFailed>{panic!("forbidden allocation attempt")}

#[test]
fn probe_grows_under_heap_and_never_while_publication_locks_are_held() {
    let arena=Arena::new(); let refs=arena.slot();
    assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,1,true,false,false)),Ok(Init::Published));
    assert_eq!(arena.grew.load(Ordering::Relaxed),1);
    assert_eq!(arena.inspect(&refs,None),Some((1,0)));
    assert_eq!(arena.dropped.load(Ordering::Relaxed),0);
    drop(refs);
    assert_eq!(arena.dropped.load(Ordering::Relaxed),1<<1);
}

#[test]
fn cycle_projection_detects_same_thread_reentry_without_sleep_or_hardware() {
    let arena=Arena::new();
    let _before=arena.frames.lock();
    let _heap=arena.heap.lock();
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _recursive=arena.frames.lock();
    })).is_err());
}

#[test]
fn probe_already_preserves_winner_without_needing_ready_heap_or_allocation() {
    let arena=Arena::new(); let refs=arena.slot();
    assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,1,false,false,false)),Ok(Init::Published));
    assert_eq!(arena.inspect(&refs,Some(23)),Some((1,23)));
    assert_eq!(publish(&arena.frames,&refs,Admission::NotReady, |_| panic!("already cannot allocate")),Ok(Init::Already));
    assert_eq!(arena.inspect(&refs,None),Some((1,23)));
    assert_eq!(arena.attempts.load(Ordering::Relaxed),1);
}

#[test]
fn probe_fails_closed_before_buffer_on_no_allocator_unready_heap_or_budget() {
    let arena=Arena::new(); let refs=arena.slot();
    assert_eq!(publish(&arena.frames,&refs,Admission::NotReady, |_| panic!("not ready")),Err(Fault::HeapNotQualified));
    assert_eq!(publish(&arena.frames,&refs,Admission::Ready{budget:127}, |_| panic!("budget")),Err(Fault::Budget));
    *arena.frames.lock()=None;
    assert_eq!(publish(&arena.frames,&refs,BUDGET, |_| panic!("no frames")),Err(Fault::NoFrameAllocator));
    assert!(refs_is_empty_after_missing_frames(&arena.frames,&refs));
}
fn refs_is_empty_after_missing_frames<B>(frames:&SpinLock<Option<FrameAllocator>>,refs:&SpinLock<RefCountSlot<B>>)->bool{
    let _f=frames.lock(); refs.lock().0.is_none()
}

#[test]
fn probe_oomeven_after_simulated_growth_never_publishes_and_retry_is_possible() {
    let arena=Arena::new(); let refs=arena.slot();
    for grow in [false,true] {
        assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,1,grow,true,false)),Err(Fault::Oom));
        assert_eq!(arena.inspect(&refs,None),None);
    }
    assert_eq!(arena.attempts.load(Ordering::Relaxed),2);
    assert_eq!(arena.grew.load(Ordering::Relaxed),1);
    assert_eq!(arena.dropped.load(Ordering::Relaxed),0);
    assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,2,false,false,false)),Ok(Init::Published));
    assert_eq!(arena.inspect(&refs,None),Some((2,0)));
}

#[test]
fn probe_short_provider_is_released_without_touching_live_slot() {
    let arena=Arena::new(); let refs=arena.slot();
    assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,1,false,false,true)),Err(Fault::BufferLength));
    assert_eq!(arena.inspect(&refs,None),None);
    assert_eq!(arena.dropped.load(Ordering::Relaxed),1<<1);
}

#[test]
fn probe_rejects_epoch_length_and_bitmap_geometry_drift_and_drops_temp_after_unlock() {
    for mutate in 0..4 {
        let arena=Arena::new(); let refs=arena.slot();
        assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|{
            let scratch=arena.request(r,1,true,false,false)?;
            let mut f=arena.frames.lock();
            let shape=f.as_mut().unwrap();
            match mutate {
                0 => shape.ownership.epoch += 1,
                1 => shape.total_frames -= 1,
                2 => shape.ownership.bitmap_spans[0]=Span::from_len(0x22_0000,PAGE_SIZE).unwrap(),
                _ => *f=None,
            }
            Ok(scratch)
        }),Err(Fault::StaleGeometryOrEpoch));
        assert!(refs_is_empty_after_missing_frames(&arena.frames,&refs));
        assert_eq!(arena.dropped.load(Ordering::Relaxed),1<<1);
    }
}

#[test]
fn probe_new_geometry_cannot_replace_older_published_ledger() {
    let arena=Arena::new(); let refs=arena.slot();
    assert_eq!(publish(&arena.frames,&refs,BUDGET,|r|arena.request(r,1,false,false,false)),Ok(Init::Published));
    assert_eq!(arena.inspect(&refs,Some(8)),Some((1,8)));
    arena.frames.lock().as_mut().unwrap().ownership.epoch += 1;
    assert_eq!(publish(&arena.frames,&refs,BUDGET, |_| panic!("alien ledger")),Err(Fault::OtherLedgerPresent));
    let _f=arena.frames.lock(); let r=refs.lock(); let ledger=r.0.as_ref().unwrap();
    assert_eq!(ledger.geometry.epoch,1);
    assert_eq!(ledger.buffer.cells[0].load(Ordering::Relaxed),8);
}

#[test]
fn probe_max_geometry_uses_checked_64_mib_without_allocating_or_touching_memory() {
    let frames=SpinLock::new("probe-frames",Some(a(MAX_DIRECT/PAGE_SIZE)));
    let refs=SpinLock::new("probe-refcounts",RefCountSlot::empty());
    assert_eq!(publish(&frames,&refs,Admission::Ready{budget:64<<20}, |r|{
        assert_eq!(r.entries,16_777_216);
        assert_eq!(r.layout.size(),64<<20);
        assert_eq!(r.layout.align(),core::mem::align_of::<AtomicU32>());
        Err::<Scratch<'static>,AllocationFailed>(AllocationFailed)
    }),Err(Fault::Oom));
    for n in [0,MAX_DIRECT/PAGE_SIZE+1,u64::MAX] {
        *frames.lock()=Some(a(n));
        assert_eq!(publish(&frames,&refs,BUDGET,never),Err(Fault::Geometry));
    }
    *frames.lock()=Some(a(SIZE as u64));
    frames.lock().as_mut().unwrap().ownership.words=0;
    assert_eq!(publish(&frames,&refs,BUDGET,never),Err(Fault::Geometry));
    assert!(refs_is_empty_after_missing_frames(&frames,&refs));
}

#[test]
fn probe_two_allocators_contend_one_publish_and_loser_never_resets_winner() {
    let arena=Arena::new(); let refs=arena.slot();
    let (appear_rx_sender,appear_rx)=mpsc::channel::<()>();
    let (winner_tx,winner_rx)=mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let a=&arena; let s=&refs;
        let b=scope.spawn(move ||publish(&a.frames,s,BUDGET,|r|{
            let t=a.request(r,2,true,false,false)?;
            appear_rx_sender.send(()).unwrap();
            winner_rx.recv().unwrap();
            Ok(t)
        }));
        appear_rx.recv().unwrap(); // B has the same plan and its own scratch.
        assert_eq!(publish(&a.frames,s,BUDGET,|r|a.request(r,1,true,false,false)),Ok(Init::Published));
        assert_eq!(a.inspect(s,Some(45)),Some((1,45)));
        winner_tx.send(()).unwrap();
        assert_eq!(b.join().unwrap(),Ok(Init::Already));
    });
    assert_eq!(arena.inspect(&refs,None),Some((1,45)));
    assert_eq!(arena.dropped.load(Ordering::Relaxed),1<<2);
}

#[test]
fn probe_thread_races_and_one_oom_do_not_publish_twice_or_drop_the_winner() {
    for iteration in 0..24 {
        let arena=Arena::new(); let refs=arena.slot(); let meet=Barrier::new(2);
        let b_oom=iteration%3==0;
        let (x,y)=std::thread::scope(|scope|{
            let a=&arena; let s=&refs; let m=&meet;
            let x=scope.spawn(move ||publish(&a.frames,s,BUDGET,|r|{
                let got=a.request(r,1,true,false,false);
                m.wait(); got
            }));
            let y=scope.spawn(move ||publish(&a.frames,s,BUDGET,|r|{
                let got=a.request(r,2,true,b_oom,false);
                m.wait(); got
            }));
            (x.join().unwrap(), y.join().unwrap())
        });
        let winner=arena.inspect(&refs,None).unwrap().0;
        if b_oom {
            assert_eq!((x,y),(Ok(Init::Published),Err(Fault::Oom)));
            assert_eq!(winner,1);
            assert_eq!(arena.dropped.load(Ordering::Relaxed),0);
        } else {
            assert_eq!(usize::from(x==Ok(Init::Published))+usize::from(y==Ok(Init::Published)),1);
            assert_eq!(usize::from(x==Ok(Init::Already))+usize::from(y==Ok(Init::Already)),1);
            assert_eq!(arena.dropped.load(Ordering::Relaxed),1<<(3-winner));
        }
    }
}
