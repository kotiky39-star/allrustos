//! Стеки задач ядра с защитными (guard) страницами.
//!
//! Каждый стек занимает слот в регионе `KSTACK_REGION`: нижняя страница слота
//! не отображается, поэтому переполнение стека вызывает #PF, а затем #DF на
//! отдельном IST-стеке с понятным дампом вместо тихой порчи памяти.

use alloc::vec::Vec;

use super::{PAGE_SIZE, frame, paging, phys_to_virt};
use crate::sync::SpinLock;

/// Размер стека задачи.
pub const KSTACK_SIZE: u64 = 64 * 1024;
const KSTACK_REGION: u64 = 0xFFFF_E000_0000_0000;
const SLOT_SIZE: u64 = KSTACK_SIZE + PAGE_SIZE;
const MAX_SLOTS: usize = 4096;

struct Slots {
    next: usize,
    free: Vec<usize>,
}

static SLOTS: SpinLock<Slots> = SpinLock::new("kstack-slots", Slots { next: 0, free: Vec::new() });

/// Стек ядра (освобождается при drop).
pub struct KernelStack {
    slot: usize,
    bottom: u64,
}

impl KernelStack {
    /// Выделяет стек; None — нет памяти или слотов.
    pub fn new() -> Option<Self> {
        let slot = {
            let mut slots = SLOTS.lock();
            match slots.free.pop() {
                Some(s) => s,
                None if slots.next < MAX_SLOTS => {
                    slots.next += 1;
                    slots.next - 1
                }
                None => return None,
            }
        };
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
                let partial = KernelStack { slot, bottom };
                partial.release(offset);
                return None;
            }
            offset += PAGE_SIZE;
        }
        Some(KernelStack { slot, bottom })
    }

    fn release(&self, mapped_bytes: u64) {
        let mut offset = 0;
        while offset < mapped_bytes {
            if let Some(phys) = paging::kernel_unmap(self.bottom + offset) {
                frame::free(phys);
            }
            offset += PAGE_SIZE;
        }
        SLOTS.lock().free.push(self.slot);
    }

    /// Вершина стека (выровнена на 16).
    pub fn top(&self) -> u64 {
        self.bottom + KSTACK_SIZE
    }

}

impl Drop for KernelStack {
    fn drop(&mut self) {
        self.release(KSTACK_SIZE);
    }
}
