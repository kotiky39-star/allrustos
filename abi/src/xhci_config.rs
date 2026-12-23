//! WP13.2: inspect an ordinary byte snapshot and check an inert initial layout.
//! No address is mapped or dereferenced; no registers or DMA storage are written.

use crate::xhci_ring::{AddressWidth, Allocation, Layout, LayoutError, SegmentDecl};

const HEADER_BYTES: u64 = 0x20;
const OP_CORE_BYTES: u64 = 0x3c;
const PORTS: u64 = 0x400;
const PORT_BYTES: u64 = 16;
const RUNTIME_HEADER_BYTES: u64 = 0x20;
const INTERRUPTER_BYTES: u64 = 0x20;
const LINE: u64 = 64;
const LIMIT_32: u64 = 1 << 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageError {
    Snapshot,
    Version,
    CapLength,
    Counts,
    ScratchpadRestore,
    PageSize,
    BarSpan,
    RegisterOverlap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    start: u64,
    end: u64,
}

impl Span {
    fn new(start: u64, bytes: u64) -> Option<Self> {
        (bytes != 0)
            .then(|| start.checked_add(bytes))
            .flatten()
            .map(|end| Self { start, end })
    }
    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
    fn within(self, outer: Self) -> bool {
        self.start >= outer.start && self.end <= outer.end
    }
    fn in_one_page(self, page: u64) -> bool {
        self.start / page == (self.end - 1) / page
    }
    pub const fn start(self) -> u64 {
        self.start
    }
    pub const fn end(self) -> u64 {
        self.end
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterSpans {
    pub fixed_capabilities: Span,
    pub operational_core: Span,
    pub ports: Span,
    pub runtime: Span,
    pub doorbells: Span,
    /// First four bytes only. No extended capability list was validated.
    pub first_extended_header: Option<Span>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    version: u16,
    max_slots: u8,
    interrupters: u16,
    ports: u8,
    scratchpads: u16,
    scratch_restore: bool,
    page_bytes: u64,
    addr_width: AddressWidth,
    context_bytes: u8,
    registers: RegisterSpans,
}

fn le32(snapshot: &[u8], offset: usize) -> Result<u32, ImageError> {
    let bytes = snapshot
        .get(offset..offset + 4)
        .ok_or(ImageError::Snapshot)?;
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| ImageError::Snapshot)?,
    ))
}

impl Capabilities {
    /// Partial prefix of an *offline* copy starting at BAR offset zero.
    /// The separately declared BAR length bounds derived addresses; the prefix
    /// itself need only include the mandatory header and operational PAGESIZE.
    pub fn from_image(bar_bytes: u64, prefix: &[u8]) -> Result<Self, ImageError> {
        if prefix.len() < HEADER_BYTES as usize || prefix.len() as u64 > bar_bytes {
            return Err(ImageError::Snapshot);
        }
        let version = u16::from_le_bytes([prefix[2], prefix[3]]);
        if !matches!(version, 0x0100 | 0x0110 | 0x0120) {
            return Err(ImageError::Version);
        }
        let cap_length = u64::from(prefix[0]);
        if cap_length < HEADER_BYTES || cap_length % 4 != 0 {
            return Err(ImageError::CapLength);
        }
        let hcs1 = le32(prefix, 4)?;
        let max_slots = hcs1 as u8;
        let interrupters = ((hcs1 >> 8) & 0x7ff) as u16;
        let ports = (hcs1 >> 24) as u8;
        if max_slots == 0 || !(1..=1024).contains(&interrupters) || ports == 0 {
            return Err(ImageError::Counts);
        }
        let hcs2 = le32(prefix, 8)?;
        let scratchpads = ((((hcs2 >> 21) & 31) << 5) | (hcs2 >> 27)) as u16;
        let scratch_restore = hcs2 & (1 << 26) != 0;
        if scratch_restore && scratchpads == 0 {
            return Err(ImageError::ScratchpadRestore);
        }
        let hcc1 = le32(prefix, 0x10)?;
        let db_off = u64::from(le32(prefix, 0x14)? & !3);
        let rt_off = u64::from(le32(prefix, 0x18)? & !31);
        let first_ext = u64::from(hcc1 >> 16) * 4;
        let bounded = |start, bytes| {
            Span::new(start, bytes)
                .filter(|s| s.end <= bar_bytes)
                .ok_or(ImageError::BarSpan)
        };
        let registers = RegisterSpans {
            fixed_capabilities: bounded(0, HEADER_BYTES)?,
            operational_core: bounded(cap_length, OP_CORE_BYTES)?,
            ports: bounded(cap_length + PORTS, u64::from(ports) * PORT_BYTES)?,
            runtime: bounded(
                rt_off,
                RUNTIME_HEADER_BYTES + u64::from(interrupters) * INTERRUPTER_BYTES,
            )?,
            doorbells: bounded(db_off, (u64::from(max_slots) + 1) * 4)?,
            first_extended_header: if first_ext == 0 {
                None
            } else {
                Some(bounded(first_ext, 4)?)
            },
        };
        let spans = [
            Some(registers.fixed_capabilities),
            Some(registers.operational_core),
            Some(registers.ports),
            Some(registers.runtime),
            Some(registers.doorbells),
            registers.first_extended_header,
        ];
        for (i, section) in spans.iter().copied().enumerate() {
            if let Some(section) = section
                && spans[..i]
                    .iter()
                    .flatten()
                    .any(|other| section.overlaps(*other))
            {
                return Err(ImageError::RegisterOverlap);
            }
        }
        let pages = le32(prefix, cap_length as usize + 8)? & 0xffff;
        // The modeled profile accepts one reported size and PSZ 12..=20
        // (xHCI 1.2b §§6.6.1, 7.7.1); it cannot choose or change device state.
        if !pages.is_power_of_two() || pages.trailing_zeros() > 8 {
            return Err(ImageError::PageSize);
        }
        Ok(Self {
            version,
            max_slots,
            interrupters,
            ports,
            scratchpads,
            scratch_restore,
            page_bytes: 4096u64 << pages.trailing_zeros(),
            addr_width: if hcc1 & 1 == 0 {
                AddressWidth::Bits32
            } else {
                AddressWidth::Bits64
            },
            context_bytes: if hcc1 & 4 == 0 { 32 } else { 64 },
            registers,
        })
    }

    pub const fn version(self) -> u16 {
        self.version
    }
    pub const fn max_slots(self) -> u8 {
        self.max_slots
    }
    pub const fn interrupters(self) -> u16 {
        self.interrupters
    }
    pub const fn ports(self) -> u8 {
        self.ports
    }
    pub const fn scratchpads(self) -> u16 {
        self.scratchpads
    }
    pub const fn scratch_restore(self) -> bool {
        self.scratch_restore
    }
    pub const fn page_bytes(self) -> u64 {
        self.page_bytes
    }
    pub const fn address_width(self) -> AddressWidth {
        self.addr_width
    }
    pub const fn context_bytes(self) -> u8 {
        self.context_bytes
    }
    pub const fn registers(self) -> RegisterSpans {
        self.registers
    }
}

/// All addresses are inert numbers in a single caller-declared arena. Each
/// scratchpad address must appear exactly once, in ascending address order.
#[derive(Clone, Copy, Debug)]
pub struct Placement<'a> {
    pub dcbaa: u64,
    pub scratch_array: Option<u64>,
    pub scratch_pages: &'a [u64],
    pub command: SegmentDecl,
    pub primary_event: SegmentDecl,
    pub primary_erst: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    Slots,
    ScratchShape,
    Arena,
    AddressWidth,
    Alignment,
    OutsideArena,
    PageBoundary,
    Overlap,
    ScratchOrder,
    Ring(LayoutError),
}

#[derive(Clone, Copy, Debug)]
pub struct InitialPlan<'a> {
    caps: Capabilities,
    enabled_slots: u8,
    dcbaa: Span,
    scratch_array: Option<Span>,
    scratch_pages: &'a [u64],
    rings: Layout,
    primary_erst: Span,
}

fn rounded(bytes: u64) -> u64 {
    // All callers supply values derived from <=1023 entries or <=4096 TRBs.
    (bytes + LINE - 1) & !(LINE - 1)
}

impl<'a> InitialPlan<'a> {
    pub fn check(
        caps: Capabilities,
        slots: u8,
        mut allocation: Allocation,
        p: Placement<'a>,
    ) -> Result<Self, PlanError> {
        if slots == 0 || slots > caps.max_slots {
            return Err(PlanError::Slots);
        }
        if p.scratch_pages.len() != usize::from(caps.scratchpads)
            || p.scratch_array.is_some() != (caps.scratchpads != 0)
        {
            return Err(PlanError::ScratchShape);
        }
        let arena = Span::new(allocation.base, allocation.bytes)
            .filter(|s| s.start != 0)
            .ok_or(PlanError::Arena)?;
        if caps.addr_width == AddressWidth::Bits32 {
            allocation.width = AddressWidth::Bits32;
        }
        if allocation.width == AddressWidth::Bits32 && arena.end > LIMIT_32 {
            return Err(PlanError::AddressWidth);
        }
        let page = caps.page_bytes;
        let checked = |address: u64, bytes, alignment, page_bounded| {
            if address == 0 || !address.is_multiple_of(alignment) {
                return Err(PlanError::Alignment);
            }
            let s = Span::new(address, bytes)
                .filter(|s| s.within(arena))
                .ok_or(PlanError::OutsideArena)?;
            if page_bounded && !s.in_one_page(page) {
                return Err(PlanError::PageBoundary);
            }
            Ok(s)
        };
        let dcbaa = checked(p.dcbaa, rounded((u64::from(slots) + 1) * 8), LINE, true)?;
        let scratch_array = p
            .scratch_array
            .map(|base| checked(base, rounded(u64::from(caps.scratchpads) * 8), LINE, true))
            .transpose()?;
        let primary_erst = checked(p.primary_erst, LINE, LINE, false)?;
        let rings =
            Layout::check(allocation, p.command, p.primary_event).map_err(PlanError::Ring)?;
        let cmd = checked(
            p.command.base,
            rounded(u64::from(p.command.trbs) * 16),
            LINE,
            false,
        )?;
        let event = checked(
            p.primary_event.base,
            rounded(u64::from(p.primary_event.trbs) * 16),
            LINE,
            false,
        )?;
        let spans = [
            Some(dcbaa),
            scratch_array,
            Some(primary_erst),
            Some(cmd),
            Some(event),
        ];
        for (i, s) in spans.iter().copied().enumerate() {
            if let Some(s) = s
                && spans[..i].iter().flatten().any(|other| s.overlaps(*other))
            {
                return Err(PlanError::Overlap);
            }
        }
        let mut previous_end = None;
        for &address in p.scratch_pages {
            let buffer = checked(address, page, page, true)?;
            if previous_end.is_some_and(|end| address < end) {
                return Err(PlanError::ScratchOrder);
            }
            if spans.iter().flatten().any(|s| buffer.overlaps(*s)) {
                return Err(PlanError::Overlap);
            }
            previous_end = Some(buffer.end);
        }
        Ok(Self {
            caps,
            enabled_slots: slots,
            dcbaa,
            scratch_array,
            scratch_pages: p.scratch_pages,
            rings,
            primary_erst,
        })
    }

    pub const fn capabilities(self) -> Capabilities {
        self.caps
    }
    pub const fn enabled_slots(self) -> u8 {
        self.enabled_slots
    }
    pub const fn dcbaa(self) -> Span {
        self.dcbaa
    }
    pub const fn dcbaa_entries(self) -> u16 {
        self.enabled_slots as u16 + 1
    }
    pub fn dcbaa_initial_entry(self, slot: u16) -> Option<u64> {
        (slot < self.dcbaa_entries()).then(|| {
            if slot == 0 {
                self.scratch_array.map_or(0, Span::start)
            } else {
                0
            }
        })
    }
    pub const fn scratch_array(self) -> Option<Span> {
        self.scratch_array
    }
    pub const fn scratch_pages(self) -> &'a [u64] {
        self.scratch_pages
    }
    pub const fn rings(self) -> Layout {
        self.rings
    }
    pub const fn primary_erst(self) -> Span {
        self.primary_erst
    }
}
