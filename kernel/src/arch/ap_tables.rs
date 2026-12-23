//! BSP-only reservation of private, lifetime-stable descriptor tables.
//! A failed reserve cannot publish a partially constructed AP directory.
use super::{gdt_store, idt, idt_store};
use crate::sync::Once;

struct Directory {
    gdt: gdt_store::ApTables,
    idt: idt_store::ApIdts<idt::IdtEntry>,
}
static DIRECTORY: Once<Directory> = Once::new();

pub(crate) fn prepare_ap_tables(count: usize) -> Result<(), &'static str> {
    if count >= abi::cpuset::CAPACITY {
        return Err("AP table roster exceeds slot capacity");
    }
    if let Some(old) = DIRECTORY.get() {
        return if old.gdt.len() == count { Ok(()) } else { Err("AP table roster changed") };
    }
    if count == 0 { return Ok(()); }
    // Both owned allocations remain unpublished if either one fails.
    let gdt = gdt_store::ApTables::new(count).map_err(|_| "insufficient memory for AP GDT/TSS/IST")?;
    let idt = idt::reserve_private_idts(count)?;
    let published = DIRECTORY.call_once(|| Directory { gdt, idt });
    if published.gdt.len() == count { Ok(()) } else { Err("AP table roster changed") }
}

pub(super) fn gdt(slot: u32) -> Option<&'static gdt_store::Slot> {
    DIRECTORY.get()?.gdt.slot(slot)
}
pub(super) fn idt(slot: u32) -> Option<&'static [idt::IdtEntry;256]> {
    DIRECTORY.get()?.idt.table(slot)
}
