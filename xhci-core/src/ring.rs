//! One segment per ring, one controller command outstanding. No device I/O.
use crate::{Dma, Interface};

pub(crate) const ENTRIES: u16 = 16;
const LAST_COMMAND: u16 = ENTRIES - 2;
const LINK: u16 = ENTRIES - 1;
const TRB_BYTES: u16 = 16;
const CYCLE: u32 = 1;
const TOGGLE: u32 = 1 << 1;
const TYPE_SHIFT: u32 = 10;
const TYPE_LINK: u32 = 6;
const TYPE_NO_OP_COMMAND: u32 = 23;

#[derive(Clone, Copy)]
pub(crate) struct Position {
    index: u16,
    cycle: bool,
}

impl Position {
    pub(crate) const fn new() -> Self {
        Self { index: 0, cycle: true }
    }

    pub(crate) fn offset(self) -> u16 {
        self.index * TRB_BYTES
    }

    fn cycle_word(self) -> u32 {
        u32::from(self.cycle) * CYCLE
    }

    pub(crate) fn submit_noop(&mut self, port: &mut impl Interface, base: u64) -> u64 {
        let ptr = base + u64::from(self.offset());
        if self.index == LAST_COMMAND {
            // Publish the link before the preceding command can give the xHC
            // ownership of the remaining entries in this traversal.
            write_trb(port, LINK * TRB_BYTES, base,
                      (TYPE_LINK << TYPE_SHIFT) | TOGGLE | self.cycle_word());
        }
        write_trb(port, self.offset(), 0, (TYPE_NO_OP_COMMAND << TYPE_SHIFT) | self.cycle_word());
        if self.index == LAST_COMMAND {
            self.index = 0;
            self.cycle = !self.cycle;
        } else {
            self.index += 1;
        }
        ptr
    }

    pub(crate) fn event_present(self, port: &mut impl Interface) -> bool {
        port.dma_read32(Dma::Events, self.offset() + 12) & CYCLE == self.cycle_word()
    }

    pub(crate) fn take_event(&mut self, port: &mut impl Interface) -> Option<Event> {
        let off = self.offset();
        let control = port.dma_read32(Dma::Events, off + 12);
        if control & CYCLE != self.cycle_word() {
            return None;
        }
        port.acquire_from_device();
        let lo = port.dma_read32(Dma::Events, off);
        let hi = port.dma_read32(Dma::Events, off + 4);
        let status = port.dma_read32(Dma::Events, off + 8);
        self.index += 1;
        if self.index == ENTRIES {
            self.index = 0;
            self.cycle = !self.cycle;
        }
        Some(Event {
            offset: off,
            parameter: u64::from(lo) | (u64::from(hi) << 32),
            kind: ((control >> TYPE_SHIFT) & 0x3f) as u8,
            slot: (control >> 24) as u8,
            code: (status >> 24) as u8,
        })
    }
}

fn write_trb(port: &mut impl Interface, offset: u16, parameter: u64, control: u32) {
    port.dma_write32(Dma::Commands, offset, parameter as u32);
    port.dma_write32(Dma::Commands, offset + 4, (parameter >> 32) as u32);
    port.dma_write32(Dma::Commands, offset + 8, 0);
    // Write ownership last, after fields are visible to the device.
    port.release_to_device();
    port.dma_write32(Dma::Commands, offset + 12, control);
}

pub(crate) struct Event {
    pub(crate) offset: u16,
    pub(crate) parameter: u64,
    pub(crate) kind: u8,
    pub(crate) slot: u8,
    pub(crate) code: u8,
}
