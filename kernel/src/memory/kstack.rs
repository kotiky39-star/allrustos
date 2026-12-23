//! Стеки задач ядра с защитными (guard) страницами.
//!
//! Каждый стек занимает слот в регионе `KSTACK_REGION`: нижняя страница слота
//! не отображается, поэтому переполнение стека вызывает #PF, а затем #DF на
//! отдельном IST-стеке с понятным дампом вместо тихой порчи памяти.

use super::{PAGE_SIZE, frame, paging, phys_to_virt};
use crate::sync::SpinLock;

/// Размер стека задачи.
pub const KSTACK_SIZE: u64 = 64 * 1024;
const KSTACK_REGION: u64 = 0xFFFF_E000_0000_0000;
const SLOT_SIZE: u64 = KSTACK_SIZE + PAGE_SIZE;
const MAX_SLOTS: usize = 4096;

const SLOT_WORDS: usize = MAX_SLOTS / 64;
const _: () = assert!(MAX_SLOTS % 64 == 0);

/// Preallocated occupancy: returning a slot cannot try to grow a Vec
/// precisely while an allocator or page-table reservation is failing.
struct Slots([u64; SLOT_WORDS]);
impl Slots {
    fn claim(&mut self) -> Option<usize> {
        for (index, word) in self.0.iter_mut().enumerate() {
            if *word != u64::MAX {
                let bit = (!*word).trailing_zeros() as usize;
                *word |= 1u64 << bit;
                return Some(index * 64 + bit);
            }
        }
        None
    }

    fn release(&mut self, slot: usize) {
        let word = &mut self.0[slot / 64];
        let bit = 1u64 << (slot % 64);
        assert_ne!(*word & bit, 0, "kernel stack slot double release");
        *word &= !bit;
    }
}

static SLOTS: SpinLock<Slots> = SpinLock::new("kstack-slots", Slots([0; SLOT_WORDS]));

/// Стек ядра (освобождается при drop).
pub struct KernelStack {
    slot: usize,
    bottom: u64,
}

impl KernelStack {
    /// Выделяет стек; None — нет памяти или слотов.
    pub fn new() -> Option<Self> {
        let slot = SLOTS.lock().claim()?;
        let bottom = KSTACK_REGION + slot as u64 * SLOT_SIZE + PAGE_SIZE;
        let flags = paging::flags::WRITABLE | paging::flags::GLOBAL | paging::nx();
        let mut offset = 0;
        while offset < KSTACK_SIZE {
            let mapped = frame::alloc().and_then(|phys| {
                // SAFETY: фрейм только что выделен и отображён в HHDM; обнуляем его.
                unsafe { core::ptr::write_bytes(phys_to_virt(phys) as *mut u8, 0, PAGE_SIZE as usize) };
                match paging::kernel_map(bottom + offset, phys, flags) {
                    Ok(()) => Some(()),
                    Err(_) => {
                        frame::free(phys);
                        None
                    }
                }
            });
            if mapped.is_none() {
                // No KernelStack is constructed until all pages are mapped.
                // A temporary RAII owner here would also Drop after release,
                // incorrectly unmap the full slot and return it a second time.
                Self::release(slot, bottom, offset);
                return None;
            }
            offset += PAGE_SIZE;
        }
        Some(KernelStack { slot, bottom })
    }

    fn release(slot: usize, bottom: u64, mapped_bytes: u64) {
        let mut offset = 0;
        while offset < mapped_bytes {
            if let Some(phys) = paging::kernel_unmap(bottom + offset) {
                frame::free(phys);
            }
            offset += PAGE_SIZE;
        }
        SLOTS.lock().release(slot);
    }

    /// Вершина стека (выровнена на 16).
    pub fn top(&self) -> u64 {
        self.bottom + KSTACK_SIZE
    }

}

impl Drop for KernelStack {
    fn drop(&mut self) {
        Self::release(self.slot, self.bottom, KSTACK_SIZE);
    }
}
