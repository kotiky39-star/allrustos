//! Independent byte/register oracle from Intel xHCI r1.2b §§4.2, 4.6.2,
//! 4.9, 5.4, 5.5.2, 6.4 and 6.5. Only normal controller behavior and bounded
//! deviations in regular arrays. No emulator, device or hardware addresses.
use qah_xhci_core::{Budget, Capability, Controller, Dma, DmaPlan, Error, Interface, Phase, Stage};

const BASE: u64 = 0x1_2345_0000;
const EVENT_BASE: u64 = 0x1_2345_1000;
const ERST: [u8; 16] = [0x00,0x10,0x45,0x23,0x01,0,0,0, 0x10,0,0,0, 0,0,0,0];
const NOOP_ONE: [u8; 16] = [0,0,0,0,0,0,0,0,0,0,0,0, 0x01,0x5c,0,0];
const LINK_ONE: [u8; 16] = [0,0,0x45,0x23,0x01,0,0,0,0,0,0,0, 0x03,0x18,0,0];
const COMPLETION_ONE: [u8; 16] = [0,0,0x45,0x23,0x01,0,0,0, 0,0,0,0x01, 0x01,0x84,0,0];
const PORT_ONE: [u8; 16] = [0,0,0,0x01,0,0,0,0, 0,0,0,0x01,0x01,0x88,0,0];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Bus {
    W32(u32,u32),
    W64(u32,u64),
    Zero(Dma),
    Data(Dma,u16,u32),
    EventWord(u16),
    Publish,
    Acquire,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Edge { EntryReady, Halt, ResetClear, PostReady, Run }

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum Access {
    RegRead(u32,u32),
    RegWrite(u32,u32),
    EventRead(u16),
    WideWrite(u32,u64),
    FinalPublish,
}

#[derive(Clone, Copy)]
enum Reply {
    Good, None, StaleCycle, OtherPointer, OtherHighPointer, OtherSlot, FailedCode, PortThenGood,
    PortOnly, TransferInstead, Fatal,
}

struct Model {
    buf: [[u8;4096];4],
    bus: Vec<Bus>,
    cap_version: u32,
    cap_geom: u32,
    cap_res: u32,
    hcc: u32,
    db: u32,
    rt: u32,
    pages: u32,
    status: u32,
    cmd: u32,
    hw_ticks: u64,
    time: u64,
    frozen_time: bool,
    backward_time: bool,
    stalled: Option<Edge>,
    transition: Option<(u64, Edge)>,
    command_count: usize,
    event_count: usize,
    reply: Reply,
    in_callback: Option<(Access,i64)>,
}

fn index(r: Dma) -> usize {
    match r { Dma::Commands=>0, Dma::Events=>1, Dma::Erst=>2, Dma::Dcbaa=>3 }
}

impl Model {
    fn new() -> Self {
        Self {
            buf: [[0xa5;4096];4], bus: Vec::new(), cap_version:0x0100_0040,
            cap_geom:0x0800_0108, cap_res:0x0000_000f, hcc:0x0008_0001,
            db:0x2000, rt:0x1000, pages:1, status:0x800, cmd:5,
            hw_ticks:0, time:100, frozen_time:false, backward_time:false,
            stalled:None, transition:Some((2,Edge::EntryReady)), command_count:0,
            event_count:0, reply:Reply::Good, in_callback:None,
        }
    }

    fn spend_inside(&mut self, access: Access) {
        if let Some((expected,change))=self.in_callback {
            if access==expected {
                self.in_callback=None;
                self.time=self.time.checked_add_signed(change).unwrap();
            }
        }
    }

    fn set_after(&mut self, e: Edge) {
        self.transition=Some((self.hw_ticks+2,e));
    }

    fn push_event(&mut self, mut value:[u8;16], stale:bool) {
        let n=self.event_count;
        let mut cycle=(n/16)%2==0;
        if stale { cycle=!cycle; }
        value[12]=(value[12]&!1)|u8::from(cycle);
        let at=(n%16)*16;
        self.buf[1][at..at+16].copy_from_slice(&value);
        self.event_count+=1;
    }

    fn doorbell(&mut self) {
        assert_eq!(self.cmd,1);
        assert_eq!(self.status&0x801,0);
        let n=self.command_count;
        let at=(n%15)*16;
        let c=u8::from((n/15)%2==0);
        let mut command=NOOP_ONE;
        command[12]=c;
        assert_eq!(self.buf[0][at..at+16],command);
        if n%15==14 {
            let mut link=LINK_ONE;
            link[12]=2|c;
            assert_eq!(self.buf[0][240..256],link);
            let link_commit=self.bus.iter().rposition(|b| matches!(b,Bus::Data(Dma::Commands,252,_))).unwrap();
            let command_commit=self.bus.iter().rposition(|b| matches!(b,Bus::Data(Dma::Commands,236,_))).unwrap();
            assert!(link_commit<command_commit);
        }
        let mut completion=COMPLETION_ONE;
        // Byte placement taken from the spec's Command Completion record,
        // not an encoder or ring cursor exported by the product module.
        completion[0..8].copy_from_slice(&(BASE+at as u64).to_le_bytes());
        self.command_count+=1;
        match self.reply {
            Reply::Good => self.push_event(completion,false),
            Reply::None => (),
            Reply::StaleCycle => self.push_event(completion,true),
            Reply::OtherPointer => {
                completion[0]^=0x10;
                self.push_event(completion,false);
            }
            Reply::OtherHighPointer => {
                let low: [u8;4] = completion[..4].try_into().unwrap();
                completion[4]^=0x40;
                assert_eq!(completion[..4],low);
                self.push_event(completion,false);
            }
            Reply::OtherSlot => {
                completion[15]=1;
                self.push_event(completion,false);
            }
            Reply::FailedCode => {
                completion[11]=5;
                self.push_event(completion,false);
            }
            Reply::PortThenGood => {
                self.push_event(PORT_ONE,false);
                self.push_event(completion,false);
            }
            Reply::PortOnly => self.push_event(PORT_ONE,false),
            Reply::TransferInstead => {
                completion[13]=0x80;
                self.push_event(completion,false);
            }
            Reply::Fatal => {self.status|=1<<12;}
        }
    }

    fn reg_trace(&self) -> Vec<Bus> {
        self.bus.iter().copied().filter(|x| matches!(x,Bus::W32(..)|Bus::W64(..))).collect()
    }
}

impl Interface for Model {
    fn read_reg32(&mut self,a:u32)->u32 {
        let val=match a { 0=>self.cap_version, 4=>self.cap_geom, 8=>self.cap_res,
            0x10=>self.hcc, 0x14=>self.db, 0x18=>self.rt,
            0x40=>self.cmd, 0x44=>self.status, 0x48=>self.pages,
            _=>panic!("read outside the fixture register map: {a:#x}") };
        self.spend_inside(Access::RegRead(a,val));
        val
    }

    fn write_reg32(&mut self,a:u32,v:u32) {
        if a==0x2000 { assert_eq!(self.bus.last(),Some(&Bus::Publish)); }
        self.bus.push(Bus::W32(a,v));
        assert_eq!(self.status&0x800,0,"wrote while CNR was set");
        match (a,v) {
            (0x40,0) => {
                self.cmd=0;
                if self.status&1==0 { self.set_after(Edge::Halt); }
            }
            (0x40,2) => {
                assert_eq!(self.status&1,1,"reset while not halted");
                self.cmd=2;
                self.status=0x801;
                self.set_after(Edge::ResetClear);
            }
            (0x40,1) => {
                assert_eq!(self.status&1,1,"run without halt");
                self.cmd=1;
                self.set_after(Edge::Run);
            }
            (0x78,1)|(0x1020,1)|(0x1028,1) => assert_eq!(self.status&1,1),
            (0x2000,0) => self.doorbell(),
            _=>panic!("write outside the fixture: {a:#x} = {v:#x}"),
        }
        self.spend_inside(Access::RegWrite(a,v));
    }

    fn write_reg64(&mut self,a:u32,v:u64) {
        assert_eq!(self.status&0x800,0);
        if a!=0x1038 { assert_eq!(self.status&1,1); }
        match a {
            0x70=>assert_eq!(v,0x1_2345_3000),
            0x58=>assert_eq!(v,0x1_2345_0001),
            0x1030=>assert_eq!(v,0x1_2345_2000),
            0x1038=>assert!((EVENT_BASE..EVENT_BASE+256).contains(&(v&!0xf))),
            _=>panic!("64-bit write outside the fixture: {a:#x} = {v:#x}"),
        }
        self.bus.push(Bus::W64(a,v));
        self.spend_inside(Access::WideWrite(a,v));
    }

    fn dma_zero(&mut self,r:Dma) {
        assert_eq!(self.status&0x801,1);
        self.buf[index(r)].fill(0);
        self.bus.push(Bus::Zero(r));
    }

    fn dma_read32(&mut self,r:Dma,p:u16)->u32 {
        assert_eq!(r,Dma::Events);
        assert_eq!(p%4,0);
        assert!(p<256);
        self.bus.push(Bus::EventWord(p));
        self.spend_inside(Access::EventRead(p));
        let p=usize::from(p);
        u32::from_le_bytes(self.buf[index(r)][p..p+4].try_into().unwrap())
    }

    fn dma_write32(&mut self,r:Dma,p:u16,value:u32) {
        assert_eq!(p%4,0);
        match r {
            Dma::Commands=>{
                assert!(p<256);
                if p%16==12 { assert_eq!(self.bus.last(),Some(&Bus::Publish)); }
            }
            Dma::Erst=>assert!(p<16),
            _=>panic!("unexpected direct DMA update"),
        }
        self.bus.push(Bus::Data(r,p,value));
        let p=usize::from(p);
        self.buf[index(r)][p..p+4].copy_from_slice(&value.to_le_bytes());
    }

    fn release_to_device(&mut self) {
        // The independently pinned QA oracle distinguishes final release
        // (after control ownership) from the earlier status-to-cycle fence.
        if matches!(self.bus.last(),Some(Bus::Data(Dma::Commands,12,_))) {
            self.spend_inside(Access::FinalPublish);
        }
        self.bus.push(Bus::Publish);
    }
    fn acquire_from_device(&mut self) {self.bus.push(Bus::Acquire);}
    fn now_us(&mut self)->u64 {self.time}
    fn relax(&mut self) {
        self.hw_ticks+=1;
        if self.backward_time {self.time-=1;} else if !self.frozen_time {self.time+=1;}
        if let Some((when,edge))=self.transition {
            if self.hw_ticks<when || self.stalled==Some(edge) {return;}
            self.transition=None;
            match edge {
                Edge::EntryReady|Edge::PostReady=>self.status&=!0x800,
                Edge::Halt=>self.status|=1,
                Edge::ResetClear=>{
                    self.cmd&=!2;
                    self.set_after(Edge::PostReady);
                }
                Edge::Run=>self.status&=!1,
            }
        }
    }
}

fn probe(m:&mut Model)->Result<Controller,Error> {
    Controller::probe(m,0x4000,DmaPlan::from_aperture(BASE,16384).unwrap())
}
fn budget()->Budget { Budget::new(20,32).unwrap() }
fn running()->(Model,Controller) {
    let mut m=Model::new();
    let mut c=probe(&mut m).unwrap();
    c.reset_and_run(&mut m,budget()).unwrap();
    (m,c)
}

#[test]
fn registers_and_exact_first_noop_and_completion_golden() {
    let (mut m,mut c)=running();
    assert_eq!(m.buf[2][0..16],ERST);
    assert!(m.buf[2][16..].iter().chain(m.buf[3].iter()).all(|&b| b==0));
    let result=c.noop(&mut m,budget()).unwrap();
    assert_eq!((result.command_trb,result.queued_port_events_seen),(BASE,0));
    assert_eq!(m.buf[0][0..16],NOOP_ONE);
    assert_eq!(m.buf[1][0..16],COMPLETION_ONE);
    assert_eq!(m.reg_trace(),vec![
        Bus::W32(0x40,0), Bus::W32(0x40,2), Bus::W32(0x78,1),
        Bus::W64(0x70,0x1_2345_3000), Bus::W64(0x58,0x1_2345_0001),
        Bus::W32(0x1020,1), Bus::W32(0x1028,1), Bus::W64(0x1038,0x1_2345_1000),
        Bus::W64(0x1030,0x1_2345_2000), Bus::W32(0x40,1),
        Bus::W32(0x2000,0), Bus::W64(0x1038,0x1_2345_1018),
    ]);
    assert_eq!(m.bus.iter().filter(|&b| *b==Bus::Acquire).count(),1);
    assert!(c.has_programmed_dma());
}

#[test]
fn one_segment_links_and_both_cycle_states_wrap_independently() {
    let (mut m,mut c)=running();
    for n in 0..50usize {
        assert_eq!(c.noop(&mut m,budget()).unwrap().command_trb,BASE+(n%15) as u64*16);
    }
    assert_eq!((m.command_count,m.event_count),(50,50));
    assert_eq!(m.buf[0][252],3);
    assert_eq!(m.buf[0][16*4+12],0);
    assert_eq!(m.buf[1][16+12],0);
    assert!(m.buf[0][256..].iter().chain(m.buf[1][256..].iter()).all(|&b| b==0));
    let m_last=m.reg_trace().last().copied().unwrap();
    assert_eq!(m_last,Bus::W64(0x1038,EVENT_BASE+0x28));
}

#[test]
fn root_port_notice_is_neither_a_completion_nor_a_usb_ready_signal() {
    let (mut m,mut c)=running();
    m.reply=Reply::PortThenGood;
    let r=c.noop(&mut m,budget()).unwrap();
    assert_eq!(r.queued_port_events_seen,1);
    assert_eq!(m.buf[1][..16],PORT_ONE);
    let acks:Vec<_>=m.reg_trace().into_iter().filter(|v| matches!(v,Bus::W64(0x1038,_))).collect();
    // With both events already present, never acknowledge the second TRB before
    // actually consuming it. After draining, point to the first free TRB.
    assert_eq!(acks,[Bus::W64(0x1038,EVENT_BASE),Bus::W64(0x1038,EVENT_BASE+0x28)]);
    let (mut m,mut c)=running();
    m.reply=Reply::PortOnly;
    assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
}

#[test]
fn absence_and_wrong_cycle_cannot_advance_a_completion() {
    for reply in [Reply::None,Reply::StaleCycle] {
        let (mut m,mut c)=running();
        m.reply=reply;
        assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
        assert_eq!(c.phase(),Phase::Failed);
        assert_eq!(c.noop(&mut m,budget()),Err(Error::WrongPhase));
        assert_eq!(m.reg_trace().last(),Some(&Bus::W32(0x2000,0)));
        assert_eq!(m.bus.iter().filter(|&b| *b==Bus::Acquire).count(),0);
    }
}

#[test]
fn pointer_slot_and_type_must_match_and_success_code_is_distinct() {
    for (reply,error) in [
        (Reply::OtherPointer,Error::CompletionMismatch),
        (Reply::OtherSlot,Error::CompletionMismatch),
        (Reply::FailedCode,Error::CommandFailed(5)),
        (Reply::TransferInstead,Error::UnexpectedEvent(32)),
        (Reply::Fatal,Error::ControllerFault),
    ] {
        let (mut m,mut c)=running();
        m.reply=reply;
        assert_eq!(c.noop(&mut m,budget()),Err(error));
        assert_eq!(c.phase(),Phase::Failed);
        assert!(c.has_programmed_dma());
    }
}

#[test]
fn recovery_observes_halt_without_releasing_previously_programmed_memory() {
    let (mut m,mut c)=running();
    m.reply=Reply::None;
    assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
    assert!(c.has_programmed_dma());
    let saved=m.buf;
    c.observe_halt(&mut m,budget()).unwrap();
    assert_eq!(c.phase(),Phase::ObservedHalted);
    assert!(c.has_programmed_dma());
    assert_eq!(m.buf,saved);
    assert_eq!(c.reset_and_run(&mut m,budget()),Err(Error::WrongPhase));
}

#[test]
fn missing_halt_ack_never_reports_quiescence() {
    let (mut m,mut c)=running();
    m.stalled=Some(Edge::Halt);
    assert_eq!(c.observe_halt(&mut m,budget()),Err(Error::Timeout(Stage::StopHalt)));
    assert_eq!(c.phase(),Phase::Failed);
    assert!(c.has_programmed_dma());
}

#[test]
fn bounded_reset_halt_and_ready_edges_fail_before_programming_dma() {
    for (edge,stage) in [
        (Edge::EntryReady,Stage::ReadyAtEntry),(Edge::Halt,Stage::Halt),
        (Edge::ResetClear,Stage::Reset),(Edge::PostReady,Stage::ReadyAfterReset),
    ] {
        let mut m=Model::new();
        let mut c=probe(&mut m).unwrap();
        m.stalled=Some(edge);
        assert_eq!(c.reset_and_run(&mut m,budget()),Err(Error::Timeout(stage)));
        assert_eq!(c.phase(),Phase::Failed);
        assert!(!c.has_programmed_dma());
        assert_eq!(m.buf,[[0xa5;4096];4]);
    }
}

#[test]
fn bounded_run_timeout_keeps_dma_marked_as_live_to_the_adapter() {
    let mut m=Model::new();
    m.stalled=Some(Edge::Run);
    let mut c=probe(&mut m).unwrap();
    assert_eq!(c.reset_and_run(&mut m,budget()),Err(Error::Timeout(Stage::Run)));
    assert!(c.has_programmed_dma());
    assert_eq!(m.command_count,0);
}

#[test]
fn finite_samples_backwards_clock_and_exclusive_deadline() {
    for fault in 0..3 {
        let mut m=Model::new();
        let mut c=probe(&mut m).unwrap();
        let expected=match fault {
            0 => {
                m.frozen_time=true; m.stalled=Some(Edge::EntryReady);
                Error::Timeout(Stage::ReadyAtEntry)
            }
            1 => { m.backward_time=true; Error::ClockWentBack(Stage::ReadyAtEntry) }
            _ => Error::Timeout(Stage::ReadyAtEntry),
        };
        let limit=if fault==2 { Budget::new(2,32).unwrap() } else { Budget::new(1000,5).unwrap() };
        assert_eq!(c.reset_and_run(&mut m,limit),Err(expected));
        assert_eq!(m.hw_ticks,[5,1,2][fault]);
        assert!(m.bus.is_empty());
    }
    assert_eq!(Budget::new(0,1),Err(Error::Budget));
    assert_eq!(Budget::new(1,0),Err(Error::Budget));
    assert_eq!(Budget::new(1,1_000_001),Err(Error::Budget));
}

#[test]
fn invalid_bars_and_controller_capabilities_have_no_memory_or_register_writes() {
    type Case=(fn(&mut Model), Error);
    let cases:[Case;10]=[
        (|m|m.cap_version=0x0096_0040,Error::Unsupported(Capability::Version)),
        (|m|m.cap_version=0x0111_0040,Error::Unsupported(Capability::Version)),
        (|m|m.cap_version=0x0100_001c,Error::Unsupported(Capability::RegisterWindow)),
        (|m|m.db=0x1020,Error::Unsupported(Capability::RegisterWindow)),
        (|m|m.rt=0xffff_ffe0,Error::Unsupported(Capability::RegisterWindow)),
        (|m|m.cap_geom&=!0xff,Error::Unsupported(Capability::NoSlotOrInterrupter)),
        (|m|m.cap_geom&=!0x7ff00,Error::Unsupported(Capability::NoSlotOrInterrupter)),
        (|m|m.cap_res|=1<<21,Error::Unsupported(Capability::Scratchpads)),
        (|m|m.cap_res|=1<<27,Error::Unsupported(Capability::Scratchpads)),
        (|m|m.hcc|=4,Error::Unsupported(Capability::Context64)),
    ];
    for (modify,expected) in cases {
        let mut m=Model::new();
        modify(&mut m);
        assert_eq!(probe(&mut m).err(),Some(expected));
        assert!(m.bus.is_empty() && m.buf==[[0xa5;4096];4]);
    }
    let mut m=Model::new();
    assert_eq!(Controller::probe(&mut m,0x2000,DmaPlan::from_aperture(BASE,16384).unwrap()).err(),
               Some(Error::Unsupported(Capability::RegisterWindow)));
    m.cap_version=u32::MAX;
    assert_eq!(probe(&mut m).err(),Some(Error::UnavailableRegisters));
    assert!(m.bus.is_empty());
}

#[test]
fn pinned_four_page_aperture_and_dma32_boundary_are_checked() {
    assert_eq!(DmaPlan::from_aperture(BASE+1,16384),Err(Error::DmaAperture));
    assert_eq!(DmaPlan::from_aperture(BASE,16383),Err(Error::DmaAperture));
    assert_eq!(DmaPlan::from_aperture(0,16384),Err(Error::DmaAperture));
    assert_eq!(DmaPlan::from_aperture(u64::MAX&!0xfff,16384),Err(Error::DmaAperture));
    let mut m=Model::new();
    m.hcc&=!1;
    assert_eq!(probe(&mut m).err(),Some(Error::Unsupported(Capability::Dma32Range)));
    let crosses=DmaPlan::from_aperture(0xffff_d000,16384).unwrap();
    assert_eq!(Controller::probe(&mut m,0x4000,crosses).err(),Some(Error::Unsupported(Capability::Dma32Range)));
    let fits=DmaPlan::from_aperture(0xffff_c000,16384).unwrap();
    assert!(Controller::probe(&mut m,0x4000,fits).is_ok());
    assert!(m.bus.is_empty());
}

#[test]
fn missing_4k_page_size_stops_before_dma_and_command_doorbell() {
    let mut m=Model::new();
    m.pages=2;
    let mut c=probe(&mut m).unwrap();
    assert_eq!(c.reset_and_run(&mut m,budget()),Err(Error::Unsupported(Capability::Page4K)));
    assert_eq!(m.reg_trace(),[Bus::W32(0x40,0),Bus::W32(0x40,2)]);
    assert!(!c.has_programmed_dma());
    assert_eq!(m.buf,[[0xa5;4096];4]);
}

#[test]
fn detects_a_resettable_already_halted_controller_without_using_dma_early() {
    let mut m=Model::new();
    m.cmd=0;
    m.status=1;
    m.transition=None;
    let mut c=probe(&mut m).unwrap();
    assert_eq!(c.noop(&mut m,budget()),Err(Error::WrongPhase));
    assert!(m.bus.is_empty());
    c.reset_and_run(&mut m,budget()).unwrap();
    assert_eq!(c.phase(),Phase::Running);
    assert_eq!(c.noop(&mut m,budget()).unwrap().command_trb,BASE);
}

#[test]
fn positive_entry_poll_must_return_strictly_before_deadline() {
    for spent in [19,20,21] {
        let mut m=Model::new();
        m.cmd=0;
        m.status=1;
        m.transition=None;
        let mut c=probe(&mut m).unwrap();
        m.in_callback=Some((Access::RegRead(0x44,1),spent));
        let result=c.reset_and_run(&mut m,budget());
        assert_eq!(m.in_callback,None);
        if spent<20 {
            assert_eq!(result,Ok(()));
            assert_eq!(c.phase(),Phase::Running);
        } else {
            assert_eq!(result,Err(Error::Timeout(Stage::ReadyAtEntry)));
            assert_eq!(m.hw_ticks,0,"clock changed inside a successful read, never via relax");
            assert!(m.reg_trace().is_empty());
            assert!(!c.has_programmed_dma());
            assert_eq!(c.phase(),Phase::Failed);
        }
    }
}

#[test]
fn completion_payload_read_crossing_deadline_cannot_advance_erdp() {
    for (delta,expected) in [
        (19,None),
        (20,Some(Error::Timeout(Stage::NoOp))),
        (21,Some(Error::Timeout(Stage::NoOp))),
        (-1,Some(Error::ClockWentBack(Stage::NoOp))),
    ] {
        let (mut m,mut c)=running();
        let ticks=m.hw_ticks;
        m.in_callback=Some((Access::EventRead(8),delta));
        let result=c.noop(&mut m,budget());
        assert_eq!(m.in_callback,None);
        assert_eq!(m.hw_ticks,ticks,"no idle ticks in the interval");
        assert_eq!(m.command_count,1);
        assert_eq!(result.err(),expected);
        if expected.is_some() {
            assert_eq!(m.reg_trace().last(),Some(&Bus::W32(0x2000,0)));
            assert_eq!(c.phase(),Phase::Failed);
            assert!(c.has_programmed_dma());
            assert_eq!(c.noop(&mut m,budget()),Err(Error::WrongPhase));
        } else {
            assert_eq!(m.reg_trace().last(),Some(&Bus::W64(0x1038,EVENT_BASE+0x18)));
            assert_eq!(c.phase(),Phase::Running);
        }
    }
}

#[test]
fn slow_retirement_issue_may_be_posted_but_must_not_report_success() {
    let (mut m,mut c)=running();
    let ack=EVENT_BASE+0x18;
    m.in_callback=Some((Access::WideWrite(0x1038,ack),20));
    assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
    assert_eq!(m.in_callback,None);
    assert_eq!(m.reg_trace().last(),Some(&Bus::W64(0x1038,ack)));
    assert_eq!(c.phase(),Phase::Failed);
    assert!(c.has_programmed_dma());
}

#[test]
fn noop_preflight_and_submission_are_inside_the_timer() {
    let (mut m,mut c)=running();
    let before=m.reg_trace();
    m.in_callback=Some((Access::RegRead(0x44,0),20));
    assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
    assert_eq!(m.in_callback,None);
    assert_eq!(m.reg_trace(),before);
    assert_eq!(m.command_count,0);
    assert!(m.buf[0].iter().all(|&b|b==0));
}

#[test]
fn positive_stop_poll_at_its_deadline_does_not_publish_halted() {
    for spent in [17,18,19] {
        let (mut m,mut c)=running();
        let ticks=m.hw_ticks;
        // The modeled stop is visible after two relaxes; the successful
        // USBSTS read itself can run past the exclusive StopHalt bound.
        m.in_callback=Some((Access::RegRead(0x44,1),spent));
        let result=c.observe_halt(&mut m,budget());
        assert_eq!(m.in_callback,None);
        assert_eq!(m.hw_ticks,ticks+2);
        assert_eq!(m.status&1,1);
        if spent<18 {
            assert_eq!(result,Ok(()));
            assert_eq!(c.phase(),Phase::ObservedHalted);
        } else {
            assert_eq!(result,Err(Error::Timeout(Stage::StopHalt)));
            assert_eq!(c.phase(),Phase::Failed);
            assert!(c.has_programmed_dma());
        }
    }
}

#[test]
fn acquire_must_follow_cycle_and_precede_every_payload_word() {
    let (mut m,mut c)=running();
    let start=m.bus.len();
    c.noop(&mut m,budget()).unwrap();
    let reads: Vec<_>=m.bus[start..].iter().copied()
        .filter(|e|matches!(e,Bus::EventWord(..)|Bus::Acquire)).collect();
    assert_eq!(reads,[
        Bus::EventWord(12),Bus::Acquire,Bus::EventWord(0),Bus::EventWord(4),
        Bus::EventWord(8),Bus::EventWord(28),
    ]);
}

#[test]
fn distinct_high_completion_pointer_with_equal_low_half_is_rejected() {
    let (mut m,mut c)=running();
    m.reply=Reply::OtherHighPointer;
    assert_eq!(c.noop(&mut m,budget()),Err(Error::CompletionMismatch));
    assert_eq!(m.buf[1][..4],COMPLETION_ONE[..4]);
    assert_ne!(m.buf[1][4..8],COMPLETION_ONE[4..8]);
    assert_eq!(m.buf[1][8..16],COMPLETION_ONE[8..16]);
    assert_eq!(c.phase(),Phase::Failed);
}

#[path = "total_budget/mod.rs"]
mod total_budget_cases;

fn final_publish_issue_case(elapsed: i64, expect: Option<Error>) {
    let (mut m,mut c)=running();
    let before=m.time;
    let ticks=m.hw_ticks;
    let register_count=m.reg_trace().len();
    m.in_callback=Some((Access::FinalPublish,elapsed));
    let observed=c.noop(&mut m,budget()).map(|r|r.command_trb);
    assert_eq!(m.in_callback,None);
    assert_eq!(m.time,before.checked_add_signed(elapsed).unwrap());
    assert_eq!(m.hw_ticks,ticks);
    if let Some(error)=expect {
        assert_eq!(observed,Err(error));
        assert_eq!(m.command_count,0,"no new doorbell after invalid final release");
        assert_eq!(m.reg_trace().len(),register_count);
        assert!(c.has_programmed_dma());
        assert_eq!(c.phase(),Phase::Failed);
        assert_eq!(c.noop(&mut m,budget()),Err(Error::WrongPhase));
        c.observe_halt(&mut m,budget()).unwrap();
        assert_eq!(c.phase(),Phase::ObservedHalted);
    } else {
        assert_eq!(observed,Ok(BASE));
        assert_eq!(m.command_count,1);
        assert_eq!(c.phase(),Phase::Running);
    }
}

#[test]
fn final_publish_just_before_the_exclusive_edge_still_rings_once() {
    final_publish_issue_case(19,None);
}

#[test]
fn final_publish_exact_deadline_never_rings() {
    final_publish_issue_case(20,Some(Error::Timeout(Stage::NoOp)));
}

#[test]
fn final_publish_after_deadline_never_rings() {
    final_publish_issue_case(21,Some(Error::Timeout(Stage::NoOp)));
}

#[test]
fn final_publish_clock_regression_never_rings() {
    final_publish_issue_case(-1,Some(Error::ClockWentBack(Stage::NoOp)));
}

#[test]
fn slow_doorbell_that_started_in_time_is_not_cancelled_or_counted_as_success() {
    let (mut m,mut c)=running();
    m.in_callback=Some((Access::RegWrite(0x2000,0),20));
    assert_eq!(c.noop(&mut m,budget()),Err(Error::Timeout(Stage::NoOp)));
    assert_eq!(m.in_callback,None);
    assert_eq!(m.command_count,1);
    assert_eq!(m.reg_trace().last(),Some(&Bus::W32(0x2000,0)));
    assert_eq!(c.phase(),Phase::Failed);
    assert!(c.has_programmed_dma());
}
