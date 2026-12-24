//! Узкий наблюдатель приёмки WP9.4. Не участвует в принятии решений аллокатором.
use super::{FreeBlock, HEAP_START, Heap, MIN_BLOCK, round16};
use core::alloc::Layout;

const LIVE: usize = 4;
const EVENTS: usize = 12;
const NODES: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase {
    Init,
    Call,
    Exit,
    Reclaim,
    Rollback,
}

impl Phase {
    const fn label(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Call => "call",
            Self::Exit => "exit",
            Self::Reclaim => "reclaim",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Boundary {
    Unload,
    InitRollback,
}

impl Boundary {
    const fn label(self) -> &'static str {
        match self {
            Self::Unload => "unload",
            Self::InitRollback => "init-rollback",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fixture {
    Leakcheck,
    Initfail,
}

impl Fixture {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "wp94_leakcheck" => Some(Self::Leakcheck),
            "wp94_initfail" => Some(Self::Initfail),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Leakcheck => "wp94_leakcheck",
            Self::Initfail => "wp94_initfail",
        }
    }

    fn plan(self) -> (Boundary, &'static [Expected]) {
        use self::{Kind::*, Phase::*};
        const LEAK: &[Expected] = &[
            Expected(Init, Alloc, 1, 63, 64),
            Expected(Init, Alloc, 2, 29, 32),
            Expected(Init, Free, 2, 29, 32),
            Expected(Init, Alloc, 3, 11, 16),
            Expected(Call, Alloc, 4, 17, 32),
            Expected(Call, Free, 4, 17, 32),
            Expected(Exit, Free, 3, 11, 16),
            Expected(Reclaim, Free, 1, 63, 64),
        ];
        const FAIL: &[Expected] = &[
            Expected(Init, Alloc, 1, 87, 96),
            Expected(Rollback, Free, 1, 87, 96),
        ];
        match self {
            Self::Leakcheck => (Boundary::Unload, LEAK),
            Self::Initfail => (Boundary::InitRollback, FAIL),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Alloc,
    Free,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Alloc => "alloc",
            Self::Free => "free",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cover {
    Absent,
    Partial,
    Whole,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    Capacity,
    Concurrent,
    Shape,
    Layout,
    Duplicate,
    Counters,
    Coverage,
    Sequence,
}

impl Fault {
    const fn label(self) -> &'static str {
        match self {
            Self::Capacity => "observation-capacity",
            Self::Concurrent => "concurrent-fixtures",
            Self::Shape => "free-list-shape",
            Self::Layout => "layout-mismatch",
            Self::Duplicate => "duplicated-live-block",
            Self::Counters => "counter-delta",
            Self::Coverage => "free-list-coverage",
            Self::Sequence => "incomplete-sequence",
        }
    }
}

#[derive(Clone, Copy)]
struct Range {
    lo: usize,
    hi: usize,
}

#[derive(Clone, Copy)]
pub(super) struct View {
    bounds: Range,
    head: *mut FreeBlock,
    used: usize,
    allocs: u64,
    frees: u64,
}

impl View {
    pub(super) fn of(heap: &Heap) -> Self {
        #[cfg(not(test))]
        let bounds = Range {
            lo: HEAP_START as usize,
            hi: heap.end as usize,
        };
        #[cfg(test)]
        let bounds = heap.witness.test_bounds.unwrap_or(Range {
            lo: HEAP_START as usize,
            hi: heap.end as usize,
        });
        Self {
            bounds,
            head: heap.head,
            used: heap.used,
            allocs: heap.allocs,
            frees: heap.frees,
        }
    }

    // Вызывается сразу из allocator hooks под HEAP. Только метаданные списка.
    fn relation(self, target: Range) -> Result<Cover, Fault> {
        if target.lo < self.bounds.lo || target.hi > self.bounds.hi || target.lo >= target.hi {
            return Err(Fault::Shape);
        }
        let mut next = self.head;
        let mut previous_end = self.bounds.lo;
        let mut observed = Cover::Absent;
        for _ in 0..NODES {
            if next.is_null() {
                return Ok(observed);
            }
            let start = next as usize;
            if start < previous_end
                || start % core::mem::align_of::<FreeBlock>() != 0
                || start
                    .checked_add(core::mem::size_of::<FreeBlock>())
                    .is_none_or(|end| end > self.bounds.hi)
            {
                return Err(Fault::Shape);
            }
            // SAFETY: HEAP удерживается, указатель взят из штатного free-list;
            // проверены границы региона и выравнивание заголовка.
            let (size, following) = unsafe { ((*next).size, (*next).next) };
            let end = start.checked_add(size).ok_or(Fault::Shape)?;
            if size < MIN_BLOCK || size % MIN_BLOCK != 0 || end > self.bounds.hi {
                return Err(Fault::Shape);
            }
            if start <= target.lo && end >= target.hi {
                observed = Cover::Whole;
            } else if start < target.hi && end > target.lo && observed == Cover::Absent {
                observed = Cover::Partial;
            }
            previous_end = end;
            next = following;
        }
        if next.is_null() {
            Ok(observed)
        } else {
            Err(Fault::Capacity)
        }
    }
}

#[derive(Clone, Copy)]
struct Live {
    id: u8,
    span: Range,
    layout: Layout,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Expected(Phase, Kind, u8, usize, usize);

#[derive(Clone, Copy, Debug)]
struct Event {
    item: Expected,
    used_delta: usize,
    op_delta: u64,
    after: Cover,
}

struct Trace {
    slot: usize,
    owner: u64,
    serial: u64,
    fixture: Fixture,
    phase: Phase,
    next_id: u8,
    live: [Option<Live>; LIVE],
    events: [Option<Event>; EVENTS],
    len: usize,
    fault: Option<Fault>,
}

impl Trace {
    fn fail(&mut self, why: Fault) {
        self.fault.get_or_insert(why);
    }

    fn push(&mut self, event: Event) {
        if let Some(slot) = self.events.get_mut(self.len) {
            *slot = Some(event);
            self.len += 1;
        } else {
            self.fail(Fault::Capacity);
        }
    }

    fn finish(self, boundary: Boundary) -> Receipt {
        let (expected, plan) = self.fixture.plan();
        let correct_sequence = expected == boundary
            && self.live.iter().all(Option::is_none)
            && self.len == plan.len()
            && self.events[..self.len]
                .iter()
                .zip(plan)
                .all(|(event, want)| {
                    let Some(event) = event else {
                        return false;
                    };
                    event.item == *want
                        && event.used_delta == want.4
                        && event.op_delta == 1
                        && event.after
                            == if want.1 == Kind::Free {
                                Cover::Whole
                            } else {
                                Cover::Absent
                            }
                });
        Receipt {
            fixture: self.fixture,
            boundary,
            serial: self.serial,
            events: self.events,
            len: self.len,
            fault: self
                .fault
                .or((!correct_sequence).then_some(Fault::Sequence)),
        }
    }
}

pub(super) struct Observer {
    watch: Option<Trace>,
    serial: u64,
    #[cfg(test)]
    test_bounds: Option<Range>,
}

impl Observer {
    pub(super) const fn new() -> Self {
        Self {
            watch: None,
            serial: 0,
            #[cfg(test)]
            test_bounds: None,
        }
    }

    pub(super) fn arm(&mut self, slot: usize, owner: u64, name: &str) {
        let Some(fixture) = Fixture::from_name(name) else {
            return;
        };
        if let Some(previous) = &mut self.watch {
            previous.fail(Fault::Concurrent);
            return;
        }
        let Some(serial) = self.serial.checked_add(1) else {
            return;
        };
        self.serial = serial;
        self.watch = Some(Trace {
            slot,
            owner,
            serial,
            fixture,
            phase: Phase::Init,
            next_id: 0,
            live: [None; LIVE],
            events: [None; EVENTS],
            len: 0,
            fault: None,
        });
    }

    pub(super) fn phase(&mut self, owner: u64, phase: Phase) {
        if let Some(watch) = self.watch.as_mut().filter(|w| w.owner == owner) {
            watch.phase = phase;
        }
    }

    pub(super) fn alloc(
        &mut self,
        owner: u64,
        address: usize,
        layout: Layout,
        before: View,
        after: View,
    ) {
        let Some(watch) = self.watch.as_mut().filter(|w| w.owner == owner) else {
            return;
        };
        if watch.fault.is_some() {
            return;
        }
        let charged = round16(layout.size());
        let Some(hi) = address.checked_add(charged) else {
            watch.fail(Fault::Shape);
            return;
        };
        let span = Range { lo: address, hi };
        if address % layout.align() != 0 {
            watch.fail(Fault::Layout);
            return;
        }
        let Some(used_delta) = after.used.checked_sub(before.used) else {
            watch.fail(Fault::Counters);
            return;
        };
        let Some(op_delta) = after.allocs.checked_sub(before.allocs) else {
            watch.fail(Fault::Counters);
            return;
        };
        if used_delta != charged || op_delta != 1 || after.frees != before.frees {
            watch.fail(Fault::Counters);
            return;
        }
        match after.relation(span) {
            Ok(Cover::Absent) => {}
            Ok(_) => {
                watch.fail(Fault::Coverage);
                return;
            }
            Err(f) => {
                watch.fail(f);
                return;
            }
        }
        if watch.live.iter().flatten().any(|b| b.span.lo == address) {
            watch.fail(Fault::Duplicate);
            return;
        }
        let Some(spot) = watch.live.iter().position(Option::is_none) else {
            watch.fail(Fault::Capacity);
            return;
        };
        let Some(id) = watch.next_id.checked_add(1) else {
            watch.fail(Fault::Capacity);
            return;
        };
        watch.next_id = id;
        watch.live[spot] = Some(Live { id, span, layout });
        watch.push(Event {
            item: Expected(watch.phase, Kind::Alloc, id, layout.size(), charged),
            used_delta,
            op_delta,
            after: Cover::Absent,
        });
    }

    pub(super) fn before(&mut self, address: usize, layout: Layout, view: View) -> Option<Before> {
        let w = self.watch.as_mut()?;
        if w.fault.is_some() {
            return None;
        }
        let spot = w
            .live
            .iter()
            .position(|b| b.is_some_and(|b| b.span.lo == address))?;
        let live = w.live[spot]?;
        if live.layout != layout {
            w.fail(Fault::Layout);
            return None;
        }
        match view.relation(live.span) {
            Ok(Cover::Absent) => Some(Before { spot, live, view }),
            Ok(_) => {
                w.fail(Fault::Coverage);
                None
            }
            Err(f) => {
                w.fail(f);
                None
            }
        }
    }

    pub(super) fn after(&mut self, sample: Option<Before>, after: View) {
        let Some(Before {
            spot,
            live,
            view: before,
        }) = sample
        else {
            return;
        };
        let Some(w) = &mut self.watch else {
            return;
        };
        let charged = live.span.hi - live.span.lo;
        let Some(used_delta) = before.used.checked_sub(after.used) else {
            w.fail(Fault::Counters);
            return;
        };
        let Some(op_delta) = after.frees.checked_sub(before.frees) else {
            w.fail(Fault::Counters);
            return;
        };
        if used_delta != charged || op_delta != 1 || before.allocs != after.allocs {
            w.fail(Fault::Counters);
            return;
        }
        match after.relation(live.span) {
            Ok(Cover::Whole) => {}
            Ok(_) => {
                w.fail(Fault::Coverage);
                return;
            }
            Err(f) => {
                w.fail(f);
                return;
            }
        }
        w.live[spot] = None;
        w.push(Event {
            item: Expected(w.phase, Kind::Free, live.id, live.layout.size(), charged),
            used_delta,
            op_delta,
            after: Cover::Whole,
        });
    }

    pub(super) fn before_unmap(&mut self, slot: usize, boundary: Boundary) -> Option<Receipt> {
        if self.watch.as_ref().is_some_and(|w| w.slot == slot) {
            return self.watch.take().map(|w| w.finish(boundary));
        }
        None
    }

    #[cfg(test)]
    pub(super) fn test_bounds(&mut self, lo: usize, hi: usize) {
        self.test_bounds = Some(Range { lo, hi });
    }
}

pub(super) struct Before {
    spot: usize,
    live: Live,
    view: View,
}

// Ни адреса, ни содержимое, ни сырой владелец не попадают в отчёт.
pub(crate) struct Receipt {
    fixture: Fixture,
    boundary: Boundary,
    serial: u64,
    events: [Option<Event>; EVENTS],
    len: usize,
    fault: Option<Fault>,
}

impl Receipt {
    /// Вызывать вне HEAP и немедленно перед фактическим снятием образа.
    #[cfg(not(test))]
    pub(crate) fn emit(self) {
        let fixture = self.fixture.label();
        let serial = self.serial;
        for event in self.events[..self.len].iter().flatten() {
            let Expected(phase, kind, id, requested, charged) = event.item;
            crate::println!(
                "WP94 backing: case={} run={} id={} phase={} op={} requested={} charged={} used_delta={} op_delta={} free_span={}",
                fixture,
                serial,
                id,
                phase.label(),
                kind.label(),
                requested,
                charged,
                event.used_delta,
                event.op_delta,
                if event.after == Cover::Whole {
                    "whole"
                } else {
                    "absent"
                }
            );
        }
        crate::println!(
            "WP94 backing: case={} run={} boundary=before-unmap path={} events={} verdict={}",
            fixture,
            serial,
            self.boundary.label(),
            self.len,
            self.fault.map_or("observed", Fault::label)
        );
    }

    #[cfg(test)]
    pub(super) fn proof(
        &self,
    ) -> (
        &'static str,
        &'static str,
        u64,
        usize,
        &'static str,
        Option<(usize, usize, usize, u64, &'static str)>,
    ) {
        let last = self.events[..self.len].iter().flatten().last().map(|e| {
            (
                e.item.3,
                e.item.4,
                e.used_delta,
                e.op_delta,
                e.item.0.label(),
            )
        });
        (
            self.fixture.label(),
            self.boundary.label(),
            self.serial,
            self.len,
            self.fault.map_or("observed", Fault::label),
            last,
        )
    }
}
