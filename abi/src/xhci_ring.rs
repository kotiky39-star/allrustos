//! WP13.2: passive xHCI single-segment ring ownership model.
//! Borrowed storage here is ordinary CPU memory. No DMA address is resolved or
//! dereferenced, no controller is published to, and no MMIO is performed.

use core::num::NonZeroU64;

const TRB_BYTES: u64 = 16;
const SEGMENT_ALIGN: u64 = 64;
const REGION_BOUNDARY: u64 = 65536;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_NO_OP_COMMAND: u32 = 23;
const EVENT_COMPLETION: u32 = 33;
const EVENT_PORT_CHANGE: u32 = 34;
const CODE_SUCCESS: u32 = 1;
const CODE_NO_SLOTS: u32 = 9;
const KIND_MASK: u32 = 0x3f << 10;
const CYCLE: u32 = 1;
const TOGGLE: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct Trb([u32; 4]);

impl Trb {
    pub const fn from_words(words: [u32; 4]) -> Self {
        Self(words)
    }
    pub const fn words(self) -> [u32; 4] {
        self.0
    }
    pub fn from_le_bytes(bytes: [u8; 16]) -> Self {
        let mut words = [0; 4];
        for (i, d) in bytes.chunks_exact(4).enumerate() {
            words[i] = u32::from_le_bytes(d.try_into().expect("fixed dword"));
        }
        Self(words)
    }
    pub fn to_le_bytes(self) -> [u8; 16] {
        let mut raw = [0; 16];
        for (d, bytes) in self.0.into_iter().zip(raw.chunks_exact_mut(4)) {
            bytes.copy_from_slice(&d.to_le_bytes());
        }
        raw
    }
    fn cycle(self) -> bool {
        self.0[3] & CYCLE != 0
    }
    fn kind(self) -> u32 {
        (self.0[3] & KIND_MASK) >> 10
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressWidth {
    Bits32,
    Bits64,
}

/// The caller declares the window belonging to its allocator. Numeric validation
/// is not proof of actual physical ownership, translation, pinning or DMA rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allocation {
    pub base: u64,
    pub bytes: u64,
    pub width: AddressWidth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentDecl {
    pub base: u64,
    pub trbs: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    Allocation,
    AddressWidth,
    Alignment,
    SegmentSize,
    Boundary64KiB,
    OutsideAllocation,
    Overlap,
    HostBufferLength,
}

#[derive(Clone, Copy, Debug)]
struct Segment {
    decl: SegmentDecl,
    used_end: u64,
    reserved_end: u64,
}

impl Segment {
    fn check(d: SegmentDecl, a: Allocation, allocation_end: u64) -> Result<Self, LayoutError> {
        if d.base == 0 || !d.base.is_multiple_of(SEGMENT_ALIGN) {
            return Err(LayoutError::Alignment);
        }
        if !(16..=4096).contains(&d.trbs) {
            return Err(LayoutError::SegmentSize);
        }
        let bytes = u64::from(d.trbs) * TRB_BYTES;
        let rounded = (bytes + SEGMENT_ALIGN - 1) & !(SEGMENT_ALIGN - 1);
        let reserved_end = d
            .base
            .checked_add(rounded)
            .ok_or(LayoutError::OutsideAllocation)?;
        if d.base < a.base || reserved_end > allocation_end {
            return Err(LayoutError::OutsideAllocation);
        }
        if d.base / REGION_BOUNDARY != (reserved_end - 1) / REGION_BOUNDARY {
            return Err(LayoutError::Boundary64KiB);
        }
        Ok(Self {
            decl: d,
            used_end: d.base + bytes,
            reserved_end,
        })
    }

    fn address(self, index: usize) -> u64 {
        self.decl.base + (index as u64) * TRB_BYTES
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    command: Segment,
    event: Segment,
}

impl Layout {
    pub fn check(
        a: Allocation,
        command: SegmentDecl,
        event: SegmentDecl,
    ) -> Result<Self, LayoutError> {
        if a.base == 0 || a.bytes == 0 {
            return Err(LayoutError::Allocation);
        }
        let end = a.base.checked_add(a.bytes).ok_or(LayoutError::Allocation)?;
        if a.width == AddressWidth::Bits32 && end > 1u64 << 32 {
            return Err(LayoutError::AddressWidth);
        }
        let command = Segment::check(command, a, end)?;
        let event = Segment::check(event, a, end)?;
        if command.decl.base < event.reserved_end && event.decl.base < command.reserved_end {
            return Err(LayoutError::Overlap);
        }
        Ok(Self { command, event })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    NoOp,
    EnableSlot { slot_type: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    InvalidCommand,
    QueueFull,
    SessionExhausted,
    Quarantined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completion {
    NoOp,
    SlotEnabled(u8),
    NoSlots,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    epoch: NonZeroU64,
    index: u16,
    address: u64,
}

impl Ticket {
    pub fn epoch(self) -> NonZeroU64 {
        self.epoch
    }
    pub fn address(self) -> u64 {
        self.address
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventCursor {
    epoch: NonZeroU64,
    receipt: u64,
    address: u64,
    cycle: bool,
}

impl EventCursor {
    pub fn address(self) -> u64 {
        self.address
    }
    pub fn cycle(self) -> bool {
        self.cycle
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Empty,
    Completed(Ticket, Completion),
    PortStatusChange(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventError {
    WrongEpoch,
    StaleCursor,
    WrongEventAddress,
    UnknownEvent,
    ReservedBits,
    BadPort,
    BadCompletion,
    CompletionPointerOutside,
    CompletionPointerUnaligned,
    LinkIsNotCommand,
    OutOfOrder,
    StaleCommand,
    NotIssued,
    SlotAlreadyOwned,
    SequenceOverflow,
    Quarantined,
}

/// A one-epoch passive image. Addresses issued once are never reused here:
/// a real Completion Event reports its TRB pointer, not a software epoch.
/// Timeout, abort, stopped-ring recovery and rearming are intentionally absent.
pub struct Session<'a> {
    layout: Layout,
    image: &'a mut [Trb],
    epoch: NonZeroU64,
    issued: usize,
    retired: usize,
    producer_cycle: bool,
    event_index: usize,
    event_receipt: u64,
    consumer_cycle: bool,
    max_ports: u8,
    max_slots: u8,
    slots: [u64; 4],
    quarantined: bool,
}

impl<'a> Session<'a> {
    /// epoch is an identity of the caller's owned session, not a device field.
    /// CPU backing is explicitly zeroed, and there is no event DMA backing here.
    pub fn new(
        layout: Layout,
        image: &'a mut [Trb],
        epoch: NonZeroU64,
        max_ports: u8,
        max_slots: u8,
    ) -> Result<Self, LayoutError> {
        if image.len() != usize::from(layout.command.decl.trbs) {
            return Err(LayoutError::HostBufferLength);
        }
        image.fill(Trb::default());
        Ok(Self {
            layout,
            image,
            epoch,
            issued: 0,
            retired: 0,
            producer_cycle: true,
            event_index: 0,
            event_receipt: 0,
            consumer_cycle: true,
            max_ports,
            max_slots,
            slots: [0; 4],
            quarantined: false,
        })
    }

    pub fn host_command_image(&self) -> &[Trb] {
        self.image
    }
    pub fn producer_cycle(&self) -> bool {
        self.producer_cycle
    }
    pub fn pending(&self) -> usize {
        self.issued - self.retired
    }
    pub fn quarantined(&self) -> bool {
        self.quarantined
    }

    fn ticket(&self, index: usize) -> Ticket {
        Ticket {
            epoch: self.epoch,
            index: index as u16,
            address: self.layout.command.address(index),
        }
    }

    pub fn stage(&mut self, command: Command) -> Result<Ticket, SubmitError> {
        if self.quarantined {
            return Err(SubmitError::Quarantined);
        }
        let link_index = self.image.len() - 1;
        if self.issued == link_index {
            return Err(SubmitError::SessionExhausted);
        }
        // Keep one command cell empty in addition to the distinct return link.
        if self.pending() >= link_index - 1 {
            return Err(SubmitError::QueueFull);
        }
        let opcode = match command {
            Command::NoOp => TRB_NO_OP_COMMAND << 10,
            Command::EnableSlot { slot_type } if slot_type < 32 && self.max_slots != 0 => {
                (TRB_ENABLE_SLOT << 10) | (u32::from(slot_type) << 16)
            }
            _ => return Err(SubmitError::InvalidCommand),
        };
        let cycle = u32::from(self.producer_cycle);
        let at = self.issued;
        if at + 1 == link_index {
            let base = self.layout.command.decl.base;
            self.image[link_index] = Trb::from_words([
                base as u32,
                (base >> 32) as u32,
                0,
                (TRB_LINK << 10) | TOGGLE | cycle,
            ]);
            self.producer_cycle = !self.producer_cycle;
        }
        self.image[at] = Trb::from_words([0, 0, 0, opcode | cycle]);
        self.issued += 1;
        Ok(self.ticket(at))
    }

    pub fn cursor(&self) -> EventCursor {
        EventCursor {
            epoch: self.epoch,
            receipt: self.event_receipt,
            address: self.layout.event.address(self.event_index),
            cycle: self.consumer_cycle,
        }
    }

    /// The caller must take a coherent command/event snapshot of CPU-owned
    /// bytes at this cursor. The cursor is a stale-*software-read* token, not
    /// an architecturally supplied generation or a DMA ordering primitive.
    pub fn observe(
        &mut self,
        at: EventCursor,
        observed_address: u64,
        event: Trb,
    ) -> Result<Event, EventError> {
        if self.quarantined {
            return Err(EventError::Quarantined);
        }
        if at.epoch != self.epoch {
            return Err(EventError::WrongEpoch);
        }
        if at != self.cursor() {
            return Err(EventError::StaleCursor);
        }
        if observed_address != at.address {
            return Err(EventError::WrongEventAddress);
        }
        if event.cycle() != self.consumer_cycle {
            return Ok(Event::Empty);
        }

        let accepted = match self.event_receipt.checked_add(1) {
            Some(next) => self.decode(event).map(|result| (next, result)),
            None => Err(EventError::SequenceOverflow),
        };
        match accepted {
            Ok((next, result)) => {
                self.event_receipt = next;
                self.event_index += 1;
                if self.event_index == usize::from(self.layout.event.decl.trbs) {
                    self.event_index = 0;
                    self.consumer_cycle = !self.consumer_cycle;
                }
                Ok(result)
            }
            Err(error) => {
                self.quarantined = true;
                Err(error)
            }
        }
    }

    fn decode(&mut self, event: Trb) -> Result<Event, EventError> {
        let [lo, hi, status, control] = event.words();
        let code = status >> 24;
        match event.kind() {
            EVENT_PORT_CHANGE => {
                if lo & 0x00ff_ffff != 0
                    || hi != 0
                    || status & 0x00ff_ffff != 0
                    || control & !(KIND_MASK | CYCLE) != 0
                {
                    return Err(EventError::ReservedBits);
                }
                let port = (lo >> 24) as u8;
                if port == 0 || port > self.max_ports {
                    return Err(EventError::BadPort);
                }
                if code != CODE_SUCCESS {
                    return Err(EventError::BadCompletion);
                }
                Ok(Event::PortStatusChange(port))
            }
            EVENT_COMPLETION => {
                if status & 0x00ff_ffff != 0 || control & !(0xff00_0000 | KIND_MASK | CYCLE) != 0 {
                    return Err(EventError::ReservedBits);
                }
                let addr = (u64::from(hi) << 32) | u64::from(lo);
                let cmd = self.layout.command;
                if addr < cmd.decl.base || addr >= cmd.used_end {
                    return Err(EventError::CompletionPointerOutside);
                }
                if !addr.is_multiple_of(TRB_BYTES) {
                    return Err(EventError::CompletionPointerUnaligned);
                }
                let index = ((addr - cmd.decl.base) / TRB_BYTES) as usize;
                if index + 1 == self.image.len() {
                    return Err(EventError::LinkIsNotCommand);
                }
                if index < self.retired {
                    return Err(EventError::StaleCommand);
                }
                if index >= self.issued {
                    return Err(EventError::NotIssued);
                }
                if index != self.retired {
                    return Err(EventError::OutOfOrder);
                }
                let slot = (control >> 24) as u8;
                let result = match (self.image[index].kind(), code, slot) {
                    (TRB_NO_OP_COMMAND, CODE_SUCCESS, 0) => Completion::NoOp,
                    (TRB_ENABLE_SLOT, CODE_NO_SLOTS, 0) => Completion::NoSlots,
                    (TRB_ENABLE_SLOT, CODE_SUCCESS, id) if id != 0 && id <= self.max_slots => {
                        let map = &mut self.slots[usize::from(id) / 64];
                        let bit = 1u64 << (id % 64);
                        if *map & bit != 0 {
                            return Err(EventError::SlotAlreadyOwned);
                        }
                        *map |= bit;
                        Completion::SlotEnabled(id)
                    }
                    _ => return Err(EventError::BadCompletion),
                };
                self.retired += 1;
                Ok(Event::Completed(self.ticket(index), result))
            }
            _ => Err(EventError::UnknownEvent),
        }
    }
}
