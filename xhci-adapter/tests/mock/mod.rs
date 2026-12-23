//! An independent ordinary-memory lab. The only possible selected endpoint is
//! this xHC state in the test process. No real addresses are dereferenced.

use qah_xhci_adapter::{
    Acquire, Adapter, Bar, Dma, DmaEvidence, Limits, MapEvidence, Platform, Step,
};
use std::cell::{Ref, RefCell, RefMut};
use std::rc::Rc;

const BAR: u64 = 0x8100_0000;
const APERTURE: u64 = 0x4000;
const DMA: u64 = 0x1_2345_0000;
const NOOP: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x5c, 0, 0];
const ERST: [u8; 16] = [
    0x00, 0x10, 0x45, 0x23, 0x01, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0,
];
const CCE: [u8; 16] = [
    0, 0, 0x45, 0x23, 0x01, 0, 0, 0, 0, 0, 0, 0x01, 0x01, 0x84, 0, 0,
];

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Kind {
    Owner,
    Map,
    Pins,
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Event {
    Claim,
    Bar,
    Map,
    Pin,
    Open,
    Drain,
    Drained,
    Unpin,
    Unmap,
    Unclaim,
    Rd(u32, u32),
    W32(u32, u32),
    W64(u32, u64),
    Write(Dma, u16),
    Read(Dma, u16),
    Zero(Dma),
    Publish,
    Acquire,
    FetchErst,
    Clock,
    Relax,
    TicketDrop(Kind),
    BackendDrop,
}

#[derive(Clone, Copy)]
pub enum MapBad {
    WrongBase,
    Short,
    Cacheable,
    Alias,
}

#[derive(Clone, Copy)]
pub enum DmaBad {
    Misaligned,
    Size,
    Overflow,
    Incoherent,
    NotPinned,
}

pub struct Options {
    pub denied: Option<Step>,
    pub partial: Option<Step>,
    pub bar: (u64, u64),
    pub bad_map: Option<MapBad>,
    pub bad_dma: Option<DmaBad>,
    pub header: u32,
    pub cap_dma64: bool,
    pub stuck_reset: bool,
    pub after_stop_cnr: bool,
    pub stuck_halt: bool,
    pub lost_after_drain: bool,
    pub stale_after_drain: bool,
    pub drain_fails: bool,
    pub open_writes_then_fails: bool,
    pub dcbaa_writes_then_fails: bool,
    pub run_writes_then_fails: bool,
    pub omit_completion: bool,
    pub wrong_completion: bool,
    pub frozen_clock: bool,
    pub clock_backwards: bool,
    pub kill_clock: bool,
    pub fail_publish: bool,
    pub fail_consume: bool,
    pub release_fails: Option<Step>,
    pub panic_on_run: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            denied: None,
            partial: None,
            bar: (BAR, APERTURE),
            bad_map: None,
            bad_dma: None,
            header: 0x0100_0040,
            cap_dma64: true,
            stuck_reset: false,
            after_stop_cnr: false,
            stuck_halt: false,
            lost_after_drain: false,
            stale_after_drain: false,
            drain_fails: false,
            open_writes_then_fails: false,
            dcbaa_writes_then_fails: false,
            run_writes_then_fails: false,
            omit_completion: false,
            wrong_completion: false,
            frozen_clock: false,
            clock_backwards: false,
            kill_clock: false,
            fail_publish: false,
            fail_consume: false,
            release_fails: None,
            panic_on_run: false,
        }
    }
}

pub struct Lab {
    pub log: Vec<Event>,
    pub opts: Options,
    pub owned: bool,
    pub mapped: bool,
    pub pinned: bool,
    pub gate: bool,
    pub inflight: bool,
    pub detached: bool,
    pub cmd: u32,
    pub sts: u32,
    time: u64,
    tick: u32,
    reset_req: Option<u32>,
    halt_req: Option<u32>,
    reset_finished: bool,

    mutated: bool,
    pub has_dcbaa: bool,
    crcr: bool,
    erst: bool,
    erdp: bool,
    ring_buf: [[u8; 4096]; 4],
    visible: [[u8; 4096]; 4],
    consumed: bool,
}

#[derive(Clone)]
pub struct Witness(Rc<RefCell<Lab>>);

impl Witness {
    pub fn r(&self) -> Ref<'_, Lab> {
        self.0.borrow()
    }
    pub fn w(&self) -> RefMut<'_, Lab> {
        self.0.borrow_mut()
    }

    pub fn setup() -> (Adapter<MemoryPlatform>, Self) {
        let w = Self(Rc::new(RefCell::new(Lab {
            log: Vec::new(),
            opts: Options::default(),
            owned: false,
            mapped: false,
            pinned: false,
            gate: false,
            inflight: false,
            detached: false,
            cmd: 0,
            sts: 1,
            time: 100,
            tick: 0,
            reset_req: None,
            halt_req: None,
            reset_finished: false,
            mutated: false,
            has_dcbaa: false,
            crcr: false,
            erst: false,
            erdp: false,
            ring_buf: [[0xa5; 4096]; 4],
            visible: [[0xa5; 4096]; 4],
            consumed: false,
        })));
        (Adapter::new(MemoryPlatform(w.clone())), w)
    }
}

pub struct Ticket(Kind, Witness);

impl Drop for Ticket {
    fn drop(&mut self) {
        self.1.w().log.push(Event::TicketDrop(self.0));
    }
}

pub struct MemoryPlatform(Witness);

impl Drop for MemoryPlatform {
    fn drop(&mut self) {
        self.0.w().log.push(Event::BackendDrop);
    }
}

fn bounds(lim: Limits) {
    assert!((1..=64).contains(&lim.max_us()));
    assert!((1..=32).contains(&lim.max_samples()));
}

fn page(d: Dma) -> usize {
    match d {
        Dma::Commands => 0,
        Dma::Events => 1,
        Dma::Erst => 2,
        Dma::Dcbaa => 3,
    }
}

fn read(page: &[u8; 4096], offset: u16) -> u32 {
    let n = usize::from(offset);
    u32::from_le_bytes(page[n..n + 4].try_into().unwrap())
}

fn write(page: &mut [u8; 4096], offset: u16, v: u32) {
    let n = usize::from(offset);
    page[n..n + 4].copy_from_slice(&v.to_le_bytes());
}

impl Platform for MemoryPlatform {
    type Owner = Ticket;
    type Mapping = Ticket;
    type Pins = Ticket;
    type Error = &'static str;

    fn claim_halted_isolated(&mut self, lim: Limits) -> Acquire<Ticket, Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        s.log.push(Event::Claim);
        if s.opts.denied == Some(Step::Claim) {
            return Acquire::Refused("claim refused");
        }
        assert!(!s.owned && !s.gate && !s.inflight && s.cmd == 0 && s.sts == 1);
        s.owned = true;
        let ticket = Ticket(Kind::Owner, self.0.clone());
        if s.opts.partial == Some(Step::Claim) {
            Acquire::Partial(ticket, "claim partial")
        } else {
            Acquire::Granted(ticket)
        }
    }

    fn memory_bar(&mut self, o: &Ticket, lim: Limits) -> Result<(u64, u64), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!(o.0, Kind::Owner);
        assert!(s.owned && !s.gate);
        s.log.push(Event::Bar);
        if s.opts.denied == Some(Step::DescribeBar) {
            return Err("BAR unavailable");
        }
        Ok(s.opts.bar)
    }

    fn map_uc(
        &mut self,
        o: &Ticket,
        bar: Bar,
        lim: Limits,
    ) -> Acquire<(Ticket, MapEvidence), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!(o.0, Kind::Owner);
        assert!(s.owned && !s.mapped && !s.gate);
        assert_eq!(s.opts.bar, (bar.base(), u64::from(bar.bytes())));
        s.log.push(Event::Map);
        if s.opts.denied == Some(Step::MapUc) {
            return Acquire::Refused("map refused");
        }
        s.mapped = true;
        let mut e = MapEvidence {
            cpu_phys: bar.base(),
            bytes: u64::from(bar.bytes()),
            uncacheable: true,
            no_conflicting_alias: true,
        };
        match s.opts.bad_map {
            Some(MapBad::WrongBase) => e.cpu_phys += 0x1000,
            Some(MapBad::Short) => e.bytes -= 0x1000,
            Some(MapBad::Cacheable) => e.uncacheable = false,
            Some(MapBad::Alias) => e.no_conflicting_alias = false,
            None => (),
        }
        let v = (Ticket(Kind::Map, self.0.clone()), e);
        if s.opts.partial == Some(Step::MapUc) {
            Acquire::Partial(v, "map partial")
        } else {
            Acquire::Granted(v)
        }
    }

    fn pin_four_coherent(
        &mut self,
        o: &Ticket,
        lim: Limits,
    ) -> Acquire<(Ticket, DmaEvidence), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!(o.0, Kind::Owner);
        assert!(s.owned && s.mapped && !s.gate);
        s.log.push(Event::Pin);
        if s.opts.denied == Some(Step::Pin) {
            return Acquire::Refused("pin refused");
        }
        s.pinned = true;
        let mut e = DmaEvidence {
            bus_base: DMA,
            bytes: 0x4000,
            coherent: true,
            exclusive_pinned: true,
        };
        match s.opts.bad_dma {
            Some(DmaBad::Misaligned) => e.bus_base += 1,
            Some(DmaBad::Size) => e.bytes -= 0x1000,
            Some(DmaBad::Overflow) => e.bus_base = 0xffff_ffff_ffff_e000,
            Some(DmaBad::Incoherent) => e.coherent = false,
            Some(DmaBad::NotPinned) => e.exclusive_pinned = false,
            None => (),
        }
        let v = (Ticket(Kind::Pins, self.0.clone()), e);
        if s.opts.partial == Some(Step::Pin) {
            Acquire::Partial(v, "pin partial")
        } else {
            Acquire::Granted(v)
        }
    }

    fn open_for_pins(
        &mut self,
        o: &Ticket,
        m: &Ticket,
        p: &Ticket,
        lim: Limits,
    ) -> Result<(), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!((o.0, m.0, p.0), (Kind::Owner, Kind::Map, Kind::Pins));
        assert!(s.owned && s.mapped && s.pinned && !s.gate && s.reset_finished);
        assert!(s.cmd == 0 && s.sts == 1 && !s.has_dcbaa && !s.erst);
        assert_eq!(s.visible[2][..16], ERST);
        s.log.push(Event::Open);
        s.gate = true;
        if s.opts.open_writes_then_fails {
            return Err("gate state uncertain");
        }
        Ok(())
    }

    fn close_drain_detach(
        &mut self,
        o: &Ticket,
        m: &Ticket,
        p: &Ticket,
        lim: Limits,
    ) -> Result<(), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!((o.0, m.0, p.0), (Kind::Owner, Kind::Map, Kind::Pins));
        assert!(s.owned && s.mapped && s.pinned && s.cmd == 0 && s.sts == 1);
        s.log.push(Event::Drain);
        s.gate = false;
        if s.opts.drain_fails {
            return Err("still in flight");
        }
        s.inflight = false;
        s.detached = true;
        s.log.push(Event::Drained);
        if s.opts.stale_after_drain {
            // The final read must reject disagreement even after a successful
            // transport drain. This is a conservative proof boundary test.
            s.sts = 0;
        }
        Ok(())
    }

    fn release_pins(&mut self, o: &Ticket, p: &mut Ticket, lim: Limits) -> Result<(), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!((o.0, p.0), (Kind::Owner, Kind::Pins));
        assert!(s.owned && s.mapped && s.pinned && !s.gate && !s.inflight);
        if s.mutated {
            assert!(s.detached);
            assert!(matches!(
                s.log.last(),
                Some(Event::Rd(0x44, 1) | Event::Unpin)
            ));
        }
        s.log.push(Event::Unpin);
        if s.opts.release_fails == Some(Step::Unpin) {
            return Err("unpin incomplete");
        }
        s.pinned = false;
        Ok(())
    }
    fn unmap_uc(&mut self, o: &Ticket, m: &mut Ticket, lim: Limits) -> Result<(), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!((o.0, m.0), (Kind::Owner, Kind::Map));
        assert!(s.owned && s.mapped && !s.pinned && !s.gate && !s.inflight);
        s.log.push(Event::Unmap);
        if s.opts.release_fails == Some(Step::Unmap) {
            return Err("unmap incomplete");
        }
        s.mapped = false;
        Ok(())
    }
    fn release_owner(&mut self, o: &mut Ticket, lim: Limits) -> Result<(), Self::Error> {
        bounds(lim);
        let mut s = self.0.w();
        assert_eq!(o.0, Kind::Owner);
        assert!(s.owned && !s.pinned && !s.mapped && !s.gate && !s.inflight);
        s.log.push(Event::Unclaim);
        if s.opts.release_fails == Some(Step::Unclaim) {
            return Err("claim release incomplete");
        }
        s.owned = false;
        Ok(())
    }

    fn read32(&mut self, o: &Ticket, m: &Ticket, a: u32) -> Result<u32, Self::Error> {
        assert_eq!((o.0, m.0), (Kind::Owner, Kind::Map));
        let mut s = self.0.w();
        assert!(s.owned && s.mapped);
        let v = match a {
            0 => s.opts.header,
            4 => 0x0800_0108,
            8 => 0xf,
            0x10 => u32::from(s.opts.cap_dma64),
            0x14 => 0x2000,
            0x18 => 0x1000,
            0x40 | 0x44 if s.detached && s.opts.lost_after_drain => u32::MAX,
            0x40 => s.cmd,
            0x44 => s.sts,
            0x48 => 1,
            _ => panic!("unexpected register read at {a:#x}"),
        };
        s.log.push(Event::Rd(a, v));
        Ok(v)
    }

    fn write32(&mut self, o: &Ticket, m: &Ticket, a: u32, v: u32) -> Result<(), Self::Error> {
        assert_eq!((o.0, m.0), (Kind::Owner, Kind::Map));
        let mut s = self.0.w();
        assert!(s.owned && s.mapped && s.pinned && !s.detached);
        assert_eq!(s.sts & 0x800, 0);
        // A fresh time sample can fall between Publish and its doorbell;
        // it does not operate on this register bus or any DMA region.
        let previous = s.log.iter().rev().copied().find(|e| *e != Event::Clock);
        s.log.push(Event::W32(a, v));
        s.mutated = true;
        match (a, v) {
            (0x40, 0) => {
                if s.cmd == 1 || s.sts & 1 == 0 {
                    s.halt_req = Some(s.tick + 2);
                    if s.opts.after_stop_cnr {
                        s.sts |= 0x800;
                    }
                }
                s.cmd = 0;
            }
            (0x40, 2) => {
                assert!(s.sts == 1 && !s.gate);
                s.cmd = 2;
                s.sts = 0x801;
                s.reset_req = Some(s.tick + 2);
            }
            (0x78, 1) | (0x1020, 1) | (0x1028, 1) => assert!(s.reset_finished && s.sts == 1),
            (0x40, 1) => {
                assert!(s.gate && s.has_dcbaa && s.crcr && s.erst && s.erdp && s.sts == 1);
                s.cmd = 1;
                s.sts = 0;
                if s.opts.panic_on_run {
                    panic!("host fixture unwind after Run posted");
                }
                if s.opts.run_writes_then_fails {
                    return Err("run write uncertain");
                }
            }
            (0x2000, 0) => {
                assert_eq!(previous, Some(Event::Publish));
                assert!(s.gate && s.cmd == 1 && s.sts == 0);
                assert_eq!(s.visible[0][..16], NOOP);
                s.inflight = true;
                if !s.opts.omit_completion {
                    let mut completion = CCE;
                    if s.opts.wrong_completion {
                        completion[0] = 16;
                    }
                    s.visible[1][..16].copy_from_slice(&completion);
                }
            }
            _ => panic!("unexpected register write at {a:#x}: {v:#x}"),
        }
        Ok(())
    }

    fn write64(&mut self, o: &Ticket, m: &Ticket, a: u32, v: u64) -> Result<(), Self::Error> {
        assert_eq!((o.0, m.0), (Kind::Owner, Kind::Map));
        let mut s = self.0.w();
        assert!(s.owned && s.mapped && s.pinned && !s.detached);
        assert!(
            s.gate,
            "no DMA pointer may be exposed before the confined gate"
        );
        s.log.push(Event::W64(a, v));
        match a {
            0x70 => {
                assert_eq!(v, DMA + 0x3000);
                assert!(s.reset_finished && s.sts == 1 && !s.has_dcbaa);
                s.has_dcbaa = true;
                if s.opts.dcbaa_writes_then_fails {
                    return Err("pointer write uncertain");
                }
            }
            0x58 => {
                assert_eq!(v, DMA | 1);
                s.crcr = true;
            }
            0x1038 if s.cmd == 0 => {
                assert_eq!(v, DMA + 0x1000);
                s.erdp = true;
            }
            0x1038 => assert_eq!(v, DMA + 0x1018),
            0x1030 => {
                assert_eq!(v, DMA + 0x2000);
                // The ordinary controller is allowed to fetch ERST as this
                // register is programmed. It need not wait for Run/Stop.
                assert_eq!(s.visible[2][..16], ERST);
                s.log.push(Event::FetchErst);
                s.erst = true;
                s.inflight = true;
            }
            _ => panic!("unexpected reg64 at {a:#x}: {v:#x}"),
        }
        Ok(())
    }

    fn zero_page(&mut self, p: &Ticket, d: Dma) -> Result<(), Self::Error> {
        let mut s = self.0.w();
        assert_eq!(p.0, Kind::Pins);
        assert!(s.pinned && !s.gate);
        s.log.push(Event::Zero(d));
        s.ring_buf[page(d)] = [0; 4096];
        Ok(())
    }
    fn read_dma32(&mut self, p: &Ticket, d: Dma, offset: u16) -> Result<u32, Self::Error> {
        let mut s = self.0.w();
        assert_eq!(p.0, Kind::Pins);
        assert!(s.pinned && s.gate);
        assert_eq!(d, Dma::Events);
        s.log.push(Event::Read(d, offset));
        // Cycle may be observed first. Payload fields may only become
        // visible/orderable to the CPU after the acquire boundary.
        if offset == 12 || offset == 28 {
            return Ok(read(&s.visible[1], offset));
        }
        assert!(
            s.consumed,
            "completion payload read before the acquire fence"
        );
        Ok(read(&s.ring_buf[1], offset))
    }
    fn write_dma32(&mut self, p: &Ticket, d: Dma, offset: u16, v: u32) -> Result<(), Self::Error> {
        let mut s = self.0.w();
        assert_eq!(p.0, Kind::Pins);
        assert!(s.pinned);
        if d == Dma::Commands && offset == 12 {
            assert_eq!(s.log.last().copied(), Some(Event::Publish));
        }
        s.log.push(Event::Write(d, offset));
        write(&mut s.ring_buf[page(d)], offset, v);
        Ok(())
    }
    fn dma_release(&mut self, p: &Ticket) -> Result<(), Self::Error> {
        let mut s = self.0.w();
        assert_eq!(p.0, Kind::Pins);
        assert!(s.pinned);
        s.log.push(Event::Publish);
        if s.opts.fail_publish {
            return Err("publish blocked");
        }
        for i in [0, 2, 3] {
            s.visible[i] = s.ring_buf[i];
        }
        if !s.gate {
            s.visible[1] = s.ring_buf[1];
        }
        Ok(())
    }
    fn dma_acquire(&mut self, p: &Ticket) -> Result<(), Self::Error> {
        let mut s = self.0.w();
        assert_eq!(p.0, Kind::Pins);
        assert!(s.pinned && s.gate);
        s.log.push(Event::Acquire);
        if s.opts.fail_consume {
            return Err("acquire blocked");
        }
        s.ring_buf[1] = s.visible[1];
        s.consumed = true;
        Ok(())
    }
    fn monotonic_us(&mut self) -> Result<u64, Self::Error> {
        let mut s = self.0.w();
        s.log.push(Event::Clock);
        if s.opts.kill_clock {
            return Err("clock unavailable");
        }
        if s.opts.clock_backwards {
            return Ok(s.time - 10);
        }
        if !s.opts.frozen_clock {
            s.time += 1;
        }
        Ok(s.time)
    }
    fn relax(&mut self) {
        let mut s = self.0.w();
        s.log.push(Event::Relax);
        s.tick += 1;
        if !s.opts.stuck_reset && s.reset_req.is_some_and(|t| t <= s.tick) {
            s.reset_req = None;
            s.cmd = 0;
            s.sts = 1;
            s.reset_finished = true;
        }
        if !s.opts.stuck_halt && !s.opts.after_stop_cnr && s.halt_req.is_some_and(|t| t <= s.tick) {
            s.halt_req = None;
            s.sts = 1;
        }
    }
}
