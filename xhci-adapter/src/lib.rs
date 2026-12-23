#![no_std]
#![forbid(unsafe_code)]

//! Exclusive xHCI lifetime policy for the separately sealed polled core.
//! No platform implementation is supplied. The only backend in this candidate
//! is a host fixture in regular memory. Retention on uncertain teardown is an
//! intentional fail-closed tradeoff; ordinary Drop never accesses a device.

pub use qah_xhci_core::Dma;
use qah_xhci_core::{Budget, Controller, DmaPlan, Error as CoreError, Phase};

mod transport;
use transport::{Bus, Mode, Port};

const PAGE: u64 = 4096;
const DMA_BYTES: u64 = PAGE * 4;

/// Each stage gets both bounds; the per-access transport callbacks must be
/// nonblocking. Longer hand-off/administrative platform methods must honor
/// these bounds independently, with a clock not derived from this xHC.
#[derive(Clone, Copy)]
pub struct Limits {
    core: Budget,
    max_us: u64,
    max_samples: u32,
}

impl Limits {
    pub fn new(max_us: u64, max_samples: u32) -> Result<Self, CoreError> {
        Ok(Self {
            core: Budget::new(max_us, max_samples)?,
            max_us,
            max_samples,
        })
    }

    pub const fn max_us(self) -> u64 {
        self.max_us
    }
    pub const fn max_samples(self) -> u32 {
        self.max_samples
    }
}

/// A dedicated page-aligned memory BAR, in CPU physical resource space. The
/// platform must already have validated that the PCI function owns this region.
/// Deliberately rejects sub-page/shared BARs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bar {
    base: u64,
    bytes: u32,
}

impl Bar {
    fn check(base: u64, bytes: u64) -> Option<Self> {
        let span = u32::try_from(bytes).ok()?;
        if base == 0 || bytes < PAGE || !bytes.is_power_of_two() || base % bytes != 0 {
            return None;
        }
        base.checked_add(bytes)?;
        Some(Self { base, bytes: span })
    }

    pub const fn base(self) -> u64 {
        self.base
    }
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    fn includes(self, offset: u32, width: u32) -> bool {
        offset % width == 0 && offset.checked_add(width).is_some_and(|n| n <= self.bytes)
    }
}

/// The named lease owns an exactly covered UC region without a conflicting
/// CPU cache alias. A backend must not label a generic HHDM alias as UC.
#[derive(Clone, Copy, Debug)]
pub struct MapEvidence {
    pub cpu_phys: u64,
    pub bytes: u64,
    pub uncacheable: bool,
    pub no_conflicting_alias: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct DmaEvidence {
    /// Controller-visible bus address, not necessarily a CPU physical address.
    pub bus_base: u64,
    pub bytes: u64,
    pub coherent: bool,
    pub exclusive_pinned: bool,
}

/// An administrative acquisition may fail after reserving resources. Partial
/// must carry a stable cleanup ticket; Refused means no retained reservation
/// or platform side effect requiring cleanup. A partially obtained ownership
/// ticket is never exercised by this adapter and needs out-of-band recovery.
pub enum Acquire<T, E> {
    Granted(T),
    Refused(E),
    Partial(T, E),
}

/// Trusted transport boundary; deliberately no native implementation.
/// See Intel xHCI r1.2b §§4.21.2, 4.22.1 and 5.1. If a method cannot attest
/// a fact it must fail rather than report success. No other actor may mutate
/// the selected function, its mappings, or its clock epochs while leased.
///
/// Method errors are allowed after effects (including posted/split writes).
/// Do not unwind across a partially acquired lease: return its ticket instead.
/// Release methods are monotonic/idempotent across Err; a ticket remains
/// valid for the remaining cleanup, and Drop of a *successfully* released
/// ticket is inert. Losing ownership makes further device access fail
/// without contacting the function. A partially created mapping/pin must
/// not open the gate or publish a DMA pointer. No raw address is dereferenced
/// in this crate.
pub trait Platform {
    type Owner;
    type Mapping;
    type Pins;
    type Error;

    /// A grant attests a single identified xHC exclusively reserved, proven
    /// firmware handoff, interrupts masked/no active callback, prior run
    /// stopped (R/S=0, HCHalted=1), and DMA issuance closed and drained.
    /// Any provisional resources belong to this transaction; a partial
    /// ticket pins them until separate recovery (not supplied here).
    fn claim_halted_isolated(&mut self, limit: Limits) -> Acquire<Self::Owner, Self::Error>;
    /// Returns only the assigned memory BAR aperture and its probed size,
    /// not two unverified address dwords. No function reset/rebind.
    fn memory_bar(&mut self, owner: &Self::Owner, limit: Limits)
    -> Result<(u64, u64), Self::Error>;
    fn map_uc(
        &mut self,
        owner: &Self::Owner,
        bar: Bar,
        limit: Limits,
    ) -> Acquire<(Self::Mapping, MapEvidence), Self::Error>;
    /// Four fixed, distinct, coherent, contiguous pinned I/O pages in command,
    /// event, ERST, DCBAA order. No mapping may provide device access while the
    /// gate is closed; the CPU mapping remains pinned until explicit release.
    fn pin_four_coherent(
        &mut self,
        owner: &Self::Owner,
        limit: Limits,
    ) -> Acquire<(Self::Pins, DmaEvidence), Self::Error>;

    /// Opens access only to the named pinned generation while Halted: after
    /// reset and device publication of ring memory, before the first pointer
    /// register. ERSTBA programming can initiate an ERST fetch while starting
    /// the event-ring state machine. Covers all relevant hardware permissions,
    /// not just a software flag. Failing can leave it open.
    fn open_for_pins(
        &mut self,
        owner: &Self::Owner,
        map: &Self::Mapping,
        pins: &Self::Pins,
        limit: Limits,
    ) -> Result<(), Self::Error>;
    /// Called only after fresh R/S=0/HCHalted=1. Attests closed issuance
    /// (read back where relevant), settled posted register writes and all
    /// in-flight DMA, and no reuse of this stale DMA generation on later
    /// re-claim/re-enable. Native proof may need reset or mapping revocation;
    /// a BME write or ordering fence alone cannot attest drainage.
    /// Keep ownership, IRQ mask, CPU pins and the live UC map intact.
    fn close_drain_detach(
        &mut self,
        owner: &Self::Owner,
        map: &Self::Mapping,
        pins: &Self::Pins,
        limit: Limits,
    ) -> Result<(), Self::Error>;

    fn release_pins(
        &mut self,
        owner: &Self::Owner,
        pins: &mut Self::Pins,
        limit: Limits,
    ) -> Result<(), Self::Error>;
    fn unmap_uc(
        &mut self,
        owner: &Self::Owner,
        map: &mut Self::Mapping,
        limit: Limits,
    ) -> Result<(), Self::Error>;
    /// Never re-enable or restore a runnable configuration with this
    /// generation's former pointers. Called last, only on a solid grant.
    fn release_owner(&mut self, owner: &mut Self::Owner, limit: Limits) -> Result<(), Self::Error>;

    /// Ordered, volatile MMIO semantics for the specified width and owner.
    /// Readbacks must order prior same-function writes where the core checks
    /// transitions. A 64-bit write must be native or the approved xHCI ordered
    /// pair for the platform. This contract does not assert no posted writes.
    fn read32(
        &mut self,
        owner: &Self::Owner,
        map: &Self::Mapping,
        offset: u32,
    ) -> Result<u32, Self::Error>;
    fn write32(
        &mut self,
        owner: &Self::Owner,
        map: &Self::Mapping,
        offset: u32,
        value: u32,
    ) -> Result<(), Self::Error>;
    fn write64(
        &mut self,
        owner: &Self::Owner,
        map: &Self::Mapping,
        offset: u32,
        value: u64,
    ) -> Result<(), Self::Error>;
    /// The pinned roles have per-page, little-endian 32-bit access, never a
    /// caller-supplied pointer or a slice aliased with device writes.
    fn zero_page(&mut self, pins: &Self::Pins, page: Dma) -> Result<(), Self::Error>;
    fn read_dma32(
        &mut self,
        pins: &Self::Pins,
        page: Dma,
        byte_offset: u16,
    ) -> Result<u32, Self::Error>;
    fn write_dma32(
        &mut self,
        pins: &Self::Pins,
        page: Dma,
        byte_offset: u16,
        value: u32,
    ) -> Result<(), Self::Error>;
    /// Device-visible release before ownership and before its doorbell;
    /// acquire after observing a matching event cycle, before payload loads.
    /// Compiler-only fences are not a substitute for platform DMA ordering.
    fn dma_release(&mut self, pins: &Self::Pins) -> Result<(), Self::Error>;
    fn dma_acquire(&mut self, pins: &Self::Pins) -> Result<(), Self::Error>;
    /// Independent, nonblocking monotonically increasing microseconds. The
    /// adapter rejects backwards values even across separate core waits.
    fn monotonic_us(&mut self) -> Result<u64, Self::Error>;
    /// Nonblocking bounded relaxation; not an uncontrolled sleep/wait.
    fn relax(&mut self);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    New,
    Prepared,
    Running,
    Faulted,
    Retained,
    Released,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Claim,
    DescribeBar,
    MapUc,
    Pin,
    Open,
    Drain,
    Unpin,
    Unmap,
    Unclaim,
    MmioRead,
    MmioWrite,
    DmaRead,
    DmaWrite,
    DmaRelease,
    DmaAcquire,
    Clock,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Fault<E> {
    Platform(Step, E),
    Core(CoreError),
    Bar,
    Mapping,
    Dma,
    RegisterAccess,
    DmaAccess,
    UnexpectedTransition,
    ClockRegressed,
    HaltNotProven,
    OwnershipUncertain,
    WrongState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoOpObserved {
    pub pending_port_events: u32,
}

struct Held<P: Platform> {
    bus: Bus<P>,
    controller: Option<Controller>,
    state: State,
    must_retain: bool,
    claim_partial: bool,
    release_ready: bool,
}

impl<P: Platform> Held<P> {
    fn prepare(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        self.must_retain = true; // set before the first fallible ownership operation
        match self.bus.platform.claim_halted_isolated(limits) {
            Acquire::Granted(owner) => self.bus.owner = Some(owner),
            Acquire::Refused(error) => {
                self.must_retain = false;
                return Err(Fault::Platform(Step::Claim, error));
            }
            Acquire::Partial(owner, error) => {
                self.bus.owner = Some(owner);
                self.claim_partial = true;
                return Err(Fault::Platform(Step::Claim, error));
            }
        }
        let owner = self.bus.owner.as_ref().expect("claimed");
        let (base, bytes) = self
            .bus
            .platform
            .memory_bar(owner, limits)
            .map_err(|e| Fault::Platform(Step::DescribeBar, e))?;
        let bar = Bar::check(base, bytes).ok_or(Fault::Bar)?;
        let evidence = match self.bus.platform.map_uc(owner, bar, limits) {
            Acquire::Granted((map, evidence)) => {
                self.bus.map = Some(map);
                evidence
            }
            Acquire::Partial((map, _), e) => {
                self.bus.map = Some(map);
                return Err(Fault::Platform(Step::MapUc, e));
            }
            Acquire::Refused(e) => return Err(Fault::Platform(Step::MapUc, e)),
        };
        if !evidence.uncacheable
            || !evidence.no_conflicting_alias
            || evidence.cpu_phys != bar.base()
            || evidence.bytes != u64::from(bar.bytes())
        {
            return Err(Fault::Mapping);
        }
        self.bus.bar = Some(bar);

        let evidence = match self.bus.platform.pin_four_coherent(owner, limits) {
            Acquire::Granted((pins, evidence)) => {
                self.bus.pins = Some(pins);
                evidence
            }
            Acquire::Partial((pins, _), e) => {
                self.bus.pins = Some(pins);
                return Err(Fault::Platform(Step::Pin, e));
            }
            Acquire::Refused(e) => return Err(Fault::Platform(Step::Pin, e)),
        };
        if !evidence.coherent || !evidence.exclusive_pinned || evidence.bytes != DMA_BYTES {
            return Err(Fault::Dma);
        }
        let plan =
            DmaPlan::from_aperture(evidence.bus_base, evidence.bytes).map_err(Fault::Core)?;
        self.bus.dcbaa = Some(plan.physical(Dma::Dcbaa));
        let mut port = Port::new(&mut self.bus, Mode::Probe, limits);
        let result = Controller::probe(&mut port, bar.bytes(), plan);
        self.controller = Some(port.finish(result)?);
        if self.bus.op.is_none() {
            return Err(Fault::RegisterAccess);
        }
        Ok(())
    }

    fn teardown(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        if self.claim_partial {
            return Err(Fault::OwnershipUncertain);
        }
        if self.bus.owner.is_none() {
            // Includes an unwound claim that never reported its disposition.
            if self.must_retain {
                return Err(Fault::OwnershipUncertain);
            }
            return Ok(());
        }
        // The never-exposed branch is safe solely under the grant's attested,
        // continuously closed/drained isolation. Even a failed mutating MMIO
        // attempt switches permanently to the full proof branch.
        if self.bus.mmio_write_attempted && !self.release_ready {
            let core = self
                .controller
                .as_mut()
                .expect("mutation requires probed core");
            if core.phase() != Phase::ObservedHalted {
                let mut port = Port::new(&mut self.bus, Mode::Stop, limits);
                let observed = core.observe_halt(&mut port, limits.core);
                port.finish(observed)?;
            }
            Port::new(&mut self.bus, Mode::Stop, limits).verify_quiet()?;
            self.bus.close(limits)?;
            Port::new(&mut self.bus, Mode::Stop, limits).verify_quiet()?;
            self.release_ready = true;
        }

        let owner = self.bus.owner.as_mut().expect("claimed");
        if let Some(pins) = self.bus.pins.as_mut() {
            self.bus
                .platform
                .release_pins(owner, pins, limits)
                .map_err(|e| Fault::Platform(Step::Unpin, e))?;
            self.bus.pins = None;
        }
        if let Some(map) = self.bus.map.as_mut() {
            self.bus
                .platform
                .unmap_uc(owner, map, limits)
                .map_err(|e| Fault::Platform(Step::Unmap, e))?;
            self.bus.map = None;
        }
        self.bus
            .platform
            .release_owner(owner, limits)
            .map_err(|e| Fault::Platform(Step::Unclaim, e))?;
        self.bus.owner = None;
        self.must_retain = false;
        Ok(())
    }
}

/// Single-use exclusive lease. Keep this value on failures and call teardown
/// to retry explicit cleanup. Abandoning a live/partial lease intentionally
/// leaks its *whole backend and all live tickets* (including their Drop
/// actions). A native binding must retain quarantined leases in a manager and
/// not invoke this fail-closed destructor as its normal lifecycle.
#[must_use]
pub struct Adapter<P: Platform> {
    held: Option<Held<P>>,
}

impl<P: Platform> Adapter<P> {
    pub fn new(platform: P) -> Self {
        Self {
            held: Some(Held {
                bus: Bus::new(platform),
                controller: None,
                state: State::New,
                must_retain: false,
                claim_partial: false,
                release_ready: false,
            }),
        }
    }

    fn inner(&mut self) -> &mut Held<P> {
        self.held.as_mut().expect("adapter held")
    }

    pub fn state(&self) -> State {
        self.held.as_ref().expect("adapter held").state
    }

    pub fn prepare(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        let h = self.inner();
        if h.state != State::New {
            return Err(Fault::WrongState);
        }
        h.state = State::Faulted;
        h.prepare(limits)?;
        h.state = State::Prepared;
        Ok(())
    }

    pub fn start(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        let h = self.inner();
        if h.state != State::Prepared {
            return Err(Fault::WrongState);
        }
        h.state = State::Faulted;
        let mut port = Port::new(&mut h.bus, Mode::Start, limits);
        let result = h
            .controller
            .as_mut()
            .expect("prepared")
            .reset_and_run(&mut port, limits.core);
        port.finish(result)?;
        if !h.bus.gate_attempted {
            return Err(Fault::UnexpectedTransition);
        }
        h.state = State::Running;
        Ok(())
    }

    pub fn noop(&mut self, limits: Limits) -> Result<NoOpObserved, Fault<P::Error>> {
        let h = self.inner();
        if h.state != State::Running {
            return Err(Fault::WrongState);
        }
        h.state = State::Faulted;
        let mut port = Port::new(&mut h.bus, Mode::Command, limits);
        port.prime_clock();
        let result = h
            .controller
            .as_mut()
            .expect("running")
            .noop(&mut port, limits.core);
        let observed = port.finish(result)?;
        h.state = State::Running;
        Ok(NoOpObserved {
            pending_port_events: observed.queued_port_events_seen,
        })
    }

    pub fn teardown(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        let h = self.inner();
        if h.state == State::Released {
            return Ok(());
        }
        h.state = State::Retained;
        h.teardown(limits)?;
        h.state = State::Released;
        Ok(())
    }

    /// Does not implicitly tear a live claim down; a failed move returns the
    /// retaining lease to its owner.
    pub fn into_released_platform(mut self) -> Result<P, Self> {
        if self.state() != State::Released {
            return Err(self);
        }
        Ok(self.held.take().expect("released adapter").bus.platform)
    }
}

impl<P: Platform> Drop for Adapter<P> {
    fn drop(&mut self) {
        if self.held.as_ref().is_some_and(|h| h.must_retain) {
            // No I/O and no backend/token destructor under unresolved ownership.
            core::mem::forget(self.held.take());
        }
    }
}
