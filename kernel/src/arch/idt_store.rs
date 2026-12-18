//! Неизменяемые частные IDT: индекс — логический слот, не аппаратный APIC ID.
use alloc::collections::TryReserveError;
use alloc::vec::Vec;

// 256 16-byte gates occupy exactly one page. No two hardware IDTRs share a page.
#[repr(C, align(4096))]
struct IdtPage<T>([T; 256]);

pub(super) struct ApIdts<T> {
    pages: Vec<IdtPage<T>>,
}

impl<T: Copy> ApIdts<T> {
    /// Prepared once by the BSP, when the final gate template is available.
    /// Reserve before cloning: an allocation error cannot publish a partial set.
    pub(super) fn from_template(aps: usize, template: &[T; 256]) -> Result<Self, TryReserveError> {
        let mut pages = Vec::new();
        pages.try_reserve_exact(aps)?;
        pages.resize_with(aps, || IdtPage(*template));
        Ok(Self { pages })
    }

    pub(super) fn table(&self, logical_slot: u32) -> Option<&[T; 256]> {
        let idx = usize::try_from(logical_slot.checked_sub(1)?).ok()?;
        self.pages.get(idx).map(|p| &p.0)
    }
}
