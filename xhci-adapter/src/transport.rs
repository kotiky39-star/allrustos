use qah_xhci_core::{Error as CoreError, Interface};

use crate::{Bar, Dma, Fault, Limits, PAGE, Platform, Step};

const CAP_HEADER: u32 = 0;
const STS_FROM_CMD: u32 = 4;
const CMD_RS: u32 = 1;
const CMD_HCRST: u32 = 1 << 1;
const CMD_INTE: u32 = 1 << 2;
const STS_HALTED: u32 = 1;
const STS_CNR: u32 = 1 << 11;
const STS_FAULT: u32 = (1 << 2) | (1 << 12);
const DCBAAP_FROM_CMD: u32 = 0x30;

pub(super) struct Bus<P: Platform> {
    pub platform: P,
    pub owner: Option<P::Owner>,
    pub map: Option<P::Mapping>,
    pub pins: Option<P::Pins>,
    pub bar: Option<Bar>,
    pub op: Option<u32>,
    pub dcbaa: Option<u64>,
    // Sticky before the *attempt*, even on platform error or unwind.
    pub mmio_write_attempted: bool,
    pub gate_attempted: bool,
    last_time: Option<u64>,
}

impl<P: Platform> Bus<P> {
    pub fn new(platform: P) -> Self {
        Self {
            platform,
            owner: None,
            map: None,
            pins: None,
            bar: None,
            op: None,
            dcbaa: None,
            mmio_write_attempted: false,
            gate_attempted: false,
            last_time: None,
        }
    }

    pub fn close(&mut self, limits: Limits) -> Result<(), Fault<P::Error>> {
        let owner = self.owner.as_ref().expect("proved claim");
        let map = self.map.as_ref().expect("validated BAR");
        let pins = self.pins.as_ref().expect("validated DMA");
        self.platform
            .close_drain_detach(owner, map, pins, limits)
            .map_err(|e| Fault::Platform(Step::Drain, e))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Probe,
    Start,
    Command,
    Stop,
}

/// The core's infallible transport has a one-operation sticky error adapter:
/// preserve the first failing platform step, block every subsequent operation
/// of that call, and prefer that error to the core's sentinel/derived errors.
pub(super) struct Port<'a, P: Platform> {
    bus: &'a mut Bus<P>,
    mode: Mode,
    limits: Limits,
    first_fault: Option<Fault<P::Error>>,
    reset_requested: bool,
    initial_release: bool,
}

impl<'a, P: Platform> Port<'a, P> {
    pub fn new(bus: &'a mut Bus<P>, mode: Mode, limits: Limits) -> Self {
        Self {
            bus,
            mode,
            limits,
            first_fault: None,
            reset_requested: false,
            initial_release: false,
        }
    }

    pub fn prime_clock(&mut self) {
        let _ = self.now_us();
    }

    pub fn finish<T>(self, result: Result<T, CoreError>) -> Result<T, Fault<P::Error>> {
        match self.first_fault {
            Some(fault) => Err(fault),
            None => result.map_err(Fault::Core),
        }
    }

    fn fail(&mut self, fault: Fault<P::Error>) {
        if self.first_fault.is_none() {
            self.first_fault = Some(fault);
        }
    }

    fn record<T>(&mut self, result: Result<T, P::Error>, at: Step) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.fail(Fault::Platform(at, error));
                None
            }
        }
    }

    fn reg_ok(&mut self, offset: u32, width: u32) -> bool {
        if self.first_fault.is_some() {
            return false;
        }
        if !self.bus.bar.is_some_and(|bar| bar.includes(offset, width)) {
            self.fail(Fault::RegisterAccess);
            return false;
        }
        true
    }

    fn dma_ok(&mut self, allowed: bool, offset: u16) -> bool {
        if self.first_fault.is_some() {
            return false;
        }
        if !allowed || offset % 4 != 0 || u64::from(offset) + 4 > PAGE {
            self.fail(Fault::DmaAccess);
            return false;
        }
        true
    }

    fn see_quiet(&mut self, activating: bool) -> bool {
        let Some(op) = self.bus.op else {
            self.fail(Fault::RegisterAccess);
            return false;
        };
        let _ = self.now_us();
        let cmd = self.read_reg32(op);
        let status = self.read_reg32(op + STS_FROM_CMD);
        if cmd == u32::MAX || status == u32::MAX {
            self.fail(Fault::Core(CoreError::UnavailableRegisters));
        } else if cmd & (CMD_RS | CMD_HCRST | CMD_INTE) != 0
            || status & (STS_HALTED | STS_CNR) != STS_HALTED
        {
            self.fail(Fault::HaltNotProven);
        } else if activating && status & STS_FAULT != 0 {
            self.fail(Fault::Core(CoreError::ControllerFault));
        }
        self.first_fault.is_none()
    }

    pub fn verify_quiet(mut self) -> Result<(), Fault<P::Error>> {
        self.see_quiet(false);
        self.finish(Ok(()))
    }

    fn open_for_first_pointer(&mut self, offset: u32, value: u64) -> bool {
        if self.mode != Mode::Start
            || self.bus.op.map(|op| op + DCBAAP_FROM_CMD) != Some(offset)
            || self.bus.dcbaa != Some(value)
            || !self.reset_requested
            || !self.initial_release
        {
            self.fail(Fault::UnexpectedTransition);
            return false;
        }
        // The sealed reset sequence has already completed. Open confined DMA
        // before any pointer is presented, including ERSTBA. Do not rely on
        // an xHC postponing its initial ERST fetch until R/S is set.
        if !self.see_quiet(true) {
            return false;
        }
        self.bus.gate_attempted = true;
        self.bus.mmio_write_attempted = true;
        let owner = self.bus.owner.as_ref().expect("proved claim");
        let map = self.bus.map.as_ref().expect("validated BAR");
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let opened = self
            .bus
            .platform
            .open_for_pins(owner, map, pins, self.limits);
        self.record(opened, Step::Open).is_some()
    }
}

impl<P: Platform> Interface for Port<'_, P> {
    fn read_reg32(&mut self, offset: u32) -> u32 {
        if !self.reg_ok(offset, 4) {
            return u32::MAX;
        }
        let owner = self.bus.owner.as_ref().expect("proved claim");
        let map = self.bus.map.as_ref().expect("validated BAR");
        let read = self.bus.platform.read32(owner, map, offset);
        let value = self.record(read, Step::MmioRead).unwrap_or(u32::MAX);
        if self.mode == Mode::Probe && offset == CAP_HEADER && value != u32::MAX {
            let op = value & 0xff;
            // Accept only apertures where the production core's mixed-width
            // operational registers can all be accessed naturally aligned.
            if op < 0x20 || op % 8 != 0 {
                self.fail(Fault::RegisterAccess);
                return u32::MAX;
            }
            self.bus.op = Some(op);
        }
        value
    }

    fn write_reg32(&mut self, offset: u32, value: u32) {
        if !self.reg_ok(offset, 4) {
            return;
        }
        let is_cmd = self.bus.op == Some(offset);
        if self.mode == Mode::Probe
            || (self.mode == Mode::Stop && !is_cmd)
            || (self.mode == Mode::Command && is_cmd)
        {
            self.fail(Fault::UnexpectedTransition);
            return;
        }
        if is_cmd && value & CMD_RS != 0 {
            if self.mode != Mode::Start || value != CMD_RS || !self.bus.gate_attempted {
                self.fail(Fault::UnexpectedTransition);
                return;
            }
            if !self.see_quiet(true) {
                return;
            }
        }
        self.bus.mmio_write_attempted = true;
        let owner = self.bus.owner.as_ref().expect("proved claim");
        let map = self.bus.map.as_ref().expect("validated BAR");
        let written = self.bus.platform.write32(owner, map, offset, value);
        let succeeded = self.record(written, Step::MmioWrite).is_some();
        if self.mode == Mode::Start && is_cmd && value == CMD_HCRST && succeeded {
            self.reset_requested = true;
        }
    }

    fn write_reg64(&mut self, offset: u32, value: u64) {
        if !self.reg_ok(offset, 8) {
            return;
        }
        if !matches!(self.mode, Mode::Start | Mode::Command) {
            self.fail(Fault::UnexpectedTransition);
            return;
        }
        if !self.bus.gate_attempted && !self.open_for_first_pointer(offset, value) {
            return;
        }
        self.bus.mmio_write_attempted = true;
        let owner = self.bus.owner.as_ref().expect("proved claim");
        let map = self.bus.map.as_ref().expect("validated BAR");
        let written = self.bus.platform.write64(owner, map, offset, value);
        self.record(written, Step::MmioWrite);
    }

    fn dma_zero(&mut self, page: Dma) {
        if !self.dma_ok(self.mode == Mode::Start && !self.bus.gate_attempted, 0) {
            return;
        }
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let zeroed = self.bus.platform.zero_page(pins, page);
        self.record(zeroed, Step::DmaWrite);
    }

    fn dma_read32(&mut self, page: Dma, offset: u16) -> u32 {
        if !self.dma_ok(self.mode == Mode::Command && page == Dma::Events, offset) {
            return 0;
        }
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let read = self.bus.platform.read_dma32(pins, page, offset);
        self.record(read, Step::DmaRead).unwrap_or(0)
    }

    fn dma_write32(&mut self, page: Dma, offset: u16, value: u32) {
        let allowed = (self.mode == Mode::Start && !self.bus.gate_attempted && page == Dma::Erst)
            || (self.mode == Mode::Command && page == Dma::Commands);
        if !self.dma_ok(allowed, offset) {
            return;
        }
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let written = self.bus.platform.write_dma32(pins, page, offset, value);
        self.record(written, Step::DmaWrite);
    }

    fn release_to_device(&mut self) {
        if !self.dma_ok(matches!(self.mode, Mode::Start | Mode::Command), 0) {
            return;
        }
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let released = self.bus.platform.dma_release(pins);
        let succeeded = self.record(released, Step::DmaRelease).is_some();
        if self.mode == Mode::Start && succeeded {
            self.initial_release = true;
        }
    }

    fn acquire_from_device(&mut self) {
        if !self.dma_ok(self.mode == Mode::Command, 0) {
            return;
        }
        let pins = self.bus.pins.as_ref().expect("validated DMA");
        let acquired = self.bus.platform.dma_acquire(pins);
        self.record(acquired, Step::DmaAcquire);
    }

    fn now_us(&mut self) -> u64 {
        let prior = self.bus.last_time;
        if self.first_fault.is_some() {
            return prior.unwrap_or(0);
        }
        let read = self.bus.platform.monotonic_us();
        let Some(now) = self.record(read, Step::Clock) else {
            return prior.unwrap_or(0);
        };
        if prior.is_some_and(|p| now < p) {
            self.fail(Fault::ClockRegressed);
            return prior.unwrap_or(0);
        }
        self.bus.last_time = Some(now);
        now
    }

    fn relax(&mut self) {
        if self.first_fault.is_none() {
            self.bus.platform.relax();
        }
    }
}
