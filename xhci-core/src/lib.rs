#![no_std]
#![forbid(unsafe_code)]

//! Bounded xHCI host command/event core. There is deliberately no PCI, physical
//! MMIO/DMA, USB enumeration, or input adapter here. The kernel does not use it.
//! One exclusively owned xHC, one ERST segment, one polled No-Op at a time.
//! See Intel xHCI r1.2b §§4.2, 4.6.2, 4.9, 5.4, 5.5.2, 6.4 and 6.5.

mod deadline;
mod ring;
use deadline::Deadline;
use ring::Position;

const PAGE: u64 = 4096;
const APERTURE: u64 = 4 * PAGE;
const HCSPARAMS1: u32 = 4;
const HCSPARAMS2: u32 = 8;
const HCCPARAMS1: u32 = 0x10;
const DBOFF: u32 = 0x14;
const RTSOFF: u32 = 0x18;
const USBCMD: u32 = 0;
const USBSTS: u32 = 4;
const PAGESIZE: u32 = 8;
const CRCR: u32 = 0x18;
const DCBAAP: u32 = 0x30;
const CONFIG: u32 = 0x38;
const IMAN0: u32 = 0x20;
const ERSTSZ0: u32 = 0x28;
const ERSTBA0: u32 = 0x30;
const ERDP0: u32 = 0x38;
const RS: u32 = 1;
const HCRST: u32 = 1 << 1;
const INTE: u32 = 1 << 2;
const HCH: u32 = 1;
const HSE: u32 = 1 << 2;
const CNR: u32 = 1 << 11;
const HCE: u32 = 1 << 12;
const EHB_ACK: u64 = 1 << 3;
const CCE: u8 = 33;
const PORT_CHANGE: u8 = 34;
const SUCCESS: u8 = 1;
// HCSPARAMS2 splits the count around the Scratchpad Restore flag (bit 26).
const SCRATCHPAD_COUNT: u32 = (0x1f << 21) | (0x1f << 27);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dma {
    Commands,
    Events,
    Erst,
    Dcbaa,
}

impl Dma {
    const fn page(self) -> u64 {
        match self {
            Self::Commands => 0,
            Self::Events => 1,
            Self::Erst => 2,
            Self::Dcbaa => 3,
        }
    }
}

/// Future kernel adapter owns the selected controller (including firmware/PCI
/// ownership), a checked UC BAR, and four contiguous pinned DMA pages for the
/// supplied plan. It must keep that ownership on failures. Implement device
/// access width, volatility and DMA ordering according to the platform; use a
/// bounded/non-blocking backend clock and relax operation. No adapter is supplied.
pub trait Interface {
    fn read_reg32(&mut self, offset: u32) -> u32;
    fn write_reg32(&mut self, offset: u32, value: u32);
    /// Full native value; the adapter handles the 64-bit MMIO access convention.
    fn write_reg64(&mut self, offset: u32, value: u64);
    fn dma_zero(&mut self, region: Dma);
    /// Offsets are 32-bit aligned and inside one selected page, never pointers.
    fn dma_read32(&mut self, region: Dma, byte_offset: u16) -> u32;
    fn dma_write32(&mut self, region: Dma, byte_offset: u16, value: u32);
    fn release_to_device(&mut self);
    fn acquire_from_device(&mut self);
    fn now_us(&mut self) -> u64;
    fn relax(&mut self);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmaPlan { base: u64, last: u64 }

impl DmaPlan {
    /// Exactly four pages. Neither this constructor nor the core dereferences
    /// the advertised addresses; the transport backs these regions explicitly.
    pub fn from_aperture(base: u64, bytes: u64) -> Result<Self, Error> {
        let last = base.checked_add(APERTURE - 1).ok_or(Error::DmaAperture)?;
        if base == 0 || base % PAGE != 0 || bytes != APERTURE {
            return Err(Error::DmaAperture);
        }
        Ok(Self { base, last })
    }

    pub const fn physical(self, page: Dma) -> u64 {
        self.base + page.page() * PAGE
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    RegisterWindow,
    Version,
    NoSlotOrInterrupter,
    Scratchpads,
    Context64,
    Dma32Range,
    Page4K,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    ReadyAtEntry,
    Halt,
    Reset,
    ReadyAfterReset,
    Run,
    NoOp,
    StopReady,
    StopHalt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unsupported(Capability),
    DmaAperture,
    Budget,
    WrongPhase,
    ClockWentBack(Stage),
    Timeout(Stage),
    UnavailableRegisters,
    ControllerFault,
    CompletionMismatch,
    CommandFailed(u8),
    UnexpectedEvent(u8),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget { us: u64, samples: u32, total: Option<(u64, u32)> }

impl Budget {
    /// Per waiting stage. Time is exclusive at the deadline; the sample bound
    /// also terminates if a clock supplies no progress at all. The default
    /// whole-operation cap is the sum of those caps: at most five stages
    /// for reset/start, two for stop, and one for No-Op. It counts elapsed
    /// time including preflight, register/DMA work, and gaps between stages.
    pub fn new(us: u64, samples: u32) -> Result<Self, Error> {
        if us == 0 || samples == 0 || samples > 1_000_000 {
            return Err(Error::Budget);
        }
        Ok(Self { us, samples, total: None })
    }

    /// Tightens the whole-operation cap without extending any stage or
    /// resetting the cap between stages. Polls count observations, not the
    /// clock reads bracketing them; the last allowed on-time poll can succeed.
    pub fn with_total(mut self, us: u64, polls: u32) -> Result<Self, Error> {
        if us == 0 || polls == 0 || polls > 5_000_000 { return Err(Error::Budget); }
        self.total = Some(self.total.map_or((us, polls), |(prior_us, prior_polls)| {
            (prior_us.min(us), prior_polls.min(polls))
        }));
        Ok(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Fresh,
    Running,
    Failed,
    ObservedHalted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoOpReceipt {
    /// Internal correlation token, not public logging data.
    pub command_trb: u64,
    pub queued_port_events_seen: u32,
}

struct Registers { op: u32, rt: u32, db: u32 }

impl Registers {
    fn detect(port: &mut impl Interface, bytes: u32, plan: DmaPlan) -> Result<Self, Error> {
        let unsupported = Error::Unsupported;
        if bytes < RTSOFF + 4 {
            return Err(unsupported(Capability::RegisterWindow));
        }
        let header = read(port, 0)?;
        let version = header >> 16;
        if !matches!(version, 0x0100 | 0x0110 | 0x0120) {
            return Err(unsupported(Capability::Version));
        }
        let op = header & 0xff;
        let db = read(port, DBOFF)? & !3;
        let rt = read(port, RTSOFF)? & !31;
        let end = |at, len| u32::checked_add(at, len).filter(|n| *n <= bytes);
        let ranges = [(op, end(op, CONFIG + 4)), (rt, end(rt, ERDP0 + 8)), (db, end(db, 4))];
        if op < 0x20 || op % 4 != 0
            || ranges.iter().any(|&(at, end)| at < op || end.is_none())
            || ranges.iter().enumerate().any(|(i, &(start, end))| {
                ranges[i + 1..].iter().any(|&(other, other_end)| {
                    start < other_end.unwrap_or(0) && other < end.unwrap_or(0)
                })
            })
        {
            return Err(unsupported(Capability::RegisterWindow));
        }
        let hcs1 = read(port, HCSPARAMS1)?;
        if hcs1 & 0xff == 0 || hcs1 & 0x0007_ff00 == 0 {
            return Err(unsupported(Capability::NoSlotOrInterrupter));
        }
        let hcs2 = read(port, HCSPARAMS2)?;
        if hcs2 & SCRATCHPAD_COUNT != 0 {
            return Err(unsupported(Capability::Scratchpads));
        }
        let hcc = read(port, HCCPARAMS1)?;
        if hcc & (1 << 2) != 0 {
            return Err(unsupported(Capability::Context64));
        }
        if hcc & 1 == 0 && plan.last > u64::from(u32::MAX) {
            return Err(unsupported(Capability::Dma32Range));
        }
        Ok(Self { op, rt, db })
    }
}

pub struct Controller {
    regs: Registers,
    plan: DmaPlan,
    phase: Phase,
    cmd: Position,
    event: Position,
    last_erdp: u64,
    dma_programmed: bool,
}

impl Controller {
    /// Only capability reads. The transport must already have exclusively
    /// obtained the controller. No firmware handoff or PCI action is performed.
    pub fn probe(port: &mut impl Interface, bar_bytes: u32, plan: DmaPlan) -> Result<Self, Error> {
        Ok(Self {
            regs: Registers::detect(port, bar_bytes, plan)?,
            plan,
            phase: Phase::Fresh,
            cmd: Position::new(),
            event: Position::new(),
            last_erdp: plan.physical(Dma::Events),
            dma_programmed: false,
        })
    }

    pub fn phase(&self) -> Phase { self.phase }
    /// Sticky after programming any DMA pointer. ObservedHalted is not a
    /// release/unmap authorization; the native adapter must quiesce ownership.
    pub fn has_programmed_dma(&self) -> bool { self.dma_programmed }

    pub fn reset_and_run(&mut self, port: &mut impl Interface, budget: Budget) -> Result<(), Error> {
        if self.phase != Phase::Fresh { return Err(Error::WrongPhase); }
        self.phase = Phase::Failed;
        let op = self.regs.op;
        let rt = self.regs.rt;
        let mut clock = Deadline::new(port, budget, 5);

        // A command already resetting must finish before changing R/S.
        clock.window(port, Stage::ReadyAtEntry)?.wait(port, |io| {
            Ok((read(io, op + USBSTS)? & CNR == 0 && read(io, op + USBCMD)? & HCRST == 0)
                .then_some(()))
        })?;
        let command = read(port, op + USBCMD)?;
        clock.before_action(port, Stage::Halt)?;
        port.write_reg32(op + USBCMD, command & !(RS | INTE));
        wait_mask(port, &mut clock, Stage::Halt, op + USBSTS, HCH, HCH)?;
        clock.before_action(port, Stage::Reset)?;
        port.write_reg32(op + USBCMD, HCRST);
        wait_mask(port, &mut clock, Stage::Reset, op + USBCMD, HCRST, 0)?;
        wait_mask(port, &mut clock, Stage::ReadyAfterReset, op + USBSTS, CNR | HCH, HCH)?;
        let pages = read(port, op + PAGESIZE)?;
        clock.check(port, Stage::ReadyAfterReset)?;
        if pages & 1 == 0 {
            return Err(Error::Unsupported(Capability::Page4K));
        }
        clock.before_action(port, Stage::Run)?;

        for page in [Dma::Commands, Dma::Events, Dma::Erst, Dma::Dcbaa] {
            port.dma_zero(page);
        }
        let event_base = self.plan.physical(Dma::Events);
        port.dma_write32(Dma::Erst, 0, event_base as u32);
        port.dma_write32(Dma::Erst, 4, (event_base >> 32) as u32);
        port.dma_write32(Dma::Erst, 8, u32::from(ring::ENTRIES));
        port.release_to_device();

        clock.before_action(port, Stage::Run)?;
        port.write_reg32(op + CONFIG, 1);
        clock.before_action(port, Stage::Run)?;
        self.dma_programmed = true;
        port.write_reg64(op + DCBAAP, self.plan.physical(Dma::Dcbaa));
        clock.before_action(port, Stage::Run)?;
        port.write_reg64(op + CRCR, self.plan.physical(Dma::Commands) | 1);
        clock.before_action(port, Stage::Run)?;
        // IP is RW1C. Acknowledge it with IE left disabled in this polled slice.
        port.write_reg32(rt + IMAN0, 1);
        clock.before_action(port, Stage::Run)?;
        port.write_reg32(rt + ERSTSZ0, 1);
        clock.before_action(port, Stage::Run)?;
        port.write_reg64(rt + ERDP0, event_base);
        clock.before_action(port, Stage::Run)?;
        port.write_reg64(rt + ERSTBA0, self.plan.physical(Dma::Erst));
        clock.before_action(port, Stage::Run)?;
        port.write_reg32(op + USBCMD, RS);
        clock.window(port, Stage::Run)?.wait(port, |io| {
            Ok((operational_status(io, op)? & (CNR | HCH) == 0).then_some(()))
        })?;
        self.phase = Phase::Running;
        Ok(())
    }

    pub fn noop(&mut self, port: &mut impl Interface, budget: Budget) -> Result<NoOpReceipt, Error> {
        if self.phase != Phase::Running { return Err(Error::WrongPhase); }
        // Do not reuse the slot after any ambiguous or failed completion.
        self.phase = Phase::Failed;
        let mut clock = Deadline::new(port, budget, 1);
        let mut wait = clock.window(port, Stage::NoOp)?;
        let status = operational_status(port, self.regs.op)?;
        wait.check(port)?;
        if status & (CNR | HCH) != 0 {
            return Err(Error::ControllerFault);
        }
        let ptr = self.cmd.submit_noop(port, self.plan.physical(Dma::Commands));
        wait.check(port)?;
        port.release_to_device();
        // The final release itself can consume the remaining deadline. Take
        // a fresh in-window sample before issuing another device operation.
        // This cannot cancel a doorbell callback once it has been issued.
        wait.check(port)?;
        port.write_reg32(self.regs.db, 0);
        let mut pending = 0u32;

        loop {
            let (next, event, rest_has_event) = wait.wait(port, |io| {
                if operational_status(io, self.regs.op)? & (CNR | HCH) != 0 {
                    return Err(Error::ControllerFault);
                }
                // Read via a temporary cursor. An expired observation cannot
                // advance the shared cursor or write ERDP. This does not undo
                // the command which was already submitted.
                let mut next = self.event;
                let Some(event) = next.take_event(io) else { return Ok(None); };
                let rest_has_event = next.event_present(io);
                Ok(Some((next, event, rest_has_event)))
            })?;
            let retire = if rest_has_event { event.offset } else { next.offset() };
            let erdp = self.plan.physical(Dma::Events) + u64::from(retire);
            if self.last_erdp != erdp {
                port.write_reg64(self.regs.rt + ERDP0, erdp | EHB_ACK);
                self.last_erdp = erdp;
                // If this issue itself took too long, it cannot be recalled.
                // Keep Failed instead of returning a successful receipt.
                wait.check(port)?;
            }
            self.event = next;
            match event.kind {
                PORT_CHANGE if event.code == SUCCESS => {
                    pending += 1;
                    port.relax();
                }
                CCE => {
                    if event.parameter != ptr || event.slot != 0 {
                        return Err(Error::CompletionMismatch);
                    }
                    if event.code != SUCCESS { return Err(Error::CommandFailed(event.code)); }
                    self.phase = Phase::Running;
                    return Ok(NoOpReceipt { command_trb: ptr, queued_port_events_seen: pending });
                }
                kind => return Err(Error::UnexpectedEvent(kind)),
            }
        }
    }

    /// Requests stop only after registers are ready. Does not free DMA,
    /// remove an MMIO map, or reinitialize this controller.
    pub fn observe_halt(&mut self, port: &mut impl Interface, budget: Budget) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Failed | Phase::Running) { return Err(Error::WrongPhase); }
        self.phase = Phase::Failed;
        let op = self.regs.op;
        let mut clock = Deadline::new(port, budget, 2);
        clock.window(port, Stage::StopReady)?.wait(port, |io| {
            Ok((read(io, op + USBSTS)? & CNR == 0 && read(io, op + USBCMD)? & HCRST == 0)
                .then_some(()))
        })?;
        let cmd = read(port, op + USBCMD)?;
        clock.before_action(port, Stage::StopHalt)?;
        port.write_reg32(op + USBCMD, cmd & !(RS | INTE));
        wait_mask(port, &mut clock, Stage::StopHalt, op + USBSTS, HCH, HCH)?;
        self.phase = Phase::ObservedHalted;
        Ok(())
    }
}

fn read(port: &mut impl Interface, offset: u32) -> Result<u32, Error> {
    let v = port.read_reg32(offset);
    if v == u32::MAX { Err(Error::UnavailableRegisters) } else { Ok(v) }
}

fn operational_status(port: &mut impl Interface, op: u32) -> Result<u32, Error> {
    let status = read(port, op + USBSTS)?;
    if status & (HSE | HCE) != 0 { Err(Error::ControllerFault) } else { Ok(status) }
}

fn wait_mask<P: Interface>(
    port: &mut P, clock: &mut Deadline, stage: Stage, reg: u32, mask: u32, wanted: u32,
) -> Result<(), Error> {
    clock.window(port, stage)?.wait(port, |io| Ok((read(io, reg)? & mask == wanted).then_some(())))
}
