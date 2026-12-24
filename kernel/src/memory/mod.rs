//! Управление памятью: физические фреймы, таблицы страниц, куча, стеки ядра.
//!
//! Виртуальная раскладка ядра (верхняя половина, общая для всех процессов):
//! * `0xFFFF_8000_0000_0000` — HHDM: вся физическая память (2-МиБ страницы);
//! * `0xFFFF_C000_0000_0000` — куча ядра (растёт по требованию);
//! * `0xFFFF_D000_0000_0000` — модули ядра (WP3.1, слоты по 2 МиБ, см. `lkm.rs`);
//! * `0xFFFF_E000_0000_0000` — стеки задач ядра с guard-страницами;
//! * `0xFFFF_F000_0000_0000` — тестовая страница самотеста TLB (WP10.3.3,
//!   вне окна образа ядра);
//! * `0xFFFF_FFFF_8000_0000` — окно образа ядра, верхние 2 ГиБ (WP10.3;
//!   .text RX, .rodata R, .data/.bss RW, фактическая база = link-base + slide).
//!
//! Нижняя половина (`< 0x0000_8000_0000_0000`) принадлежит процессам.

pub mod frame;
pub mod heap;
pub mod kstack;
pub mod paging;

use abi::boot::{BootInfo, EfiMemoryDescriptor, HHDM_BASE};

/// Размер страницы.
pub const PAGE_SIZE: u64 = 4096;

/// Физический адрес -> виртуальный в HHDM.
#[inline]
pub const fn phys_to_virt(phys: u64) -> u64 {
    HHDM_BASE + phys
}

/// Выравнивание вверх (align — степень двойки).
#[inline]
pub const fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

/// Выравнивание вниз (align — степень двойки).
#[inline]
pub const fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

/// Итератор по дескрипторам карты памяти UEFI (читаются через HHDM).
pub fn memory_map(boot_info: &BootInfo) -> impl Iterator<Item = EfiMemoryDescriptor> + '_ {
    let map = boot_info.memory_map;
    let stride = map.descriptor_size.max(core::mem::size_of::<EfiMemoryDescriptor>() as u64);
    let count = if stride == 0 { 0 } else { map.size / stride };
    (0..count).map(move |i| {
        let addr = phys_to_virt(map.buffer + i * stride);
        // SAFETY: буфер карты памяти лежит в EfiLoaderData (не освобождается) и
        // отображён в HHDM; i < count, шаг — descriptor_size.
        unsafe { core::ptr::read_unaligned(addr as *const EfiMemoryDescriptor) }
    })
}

/// Полная инициализация памяти: фреймы -> собственные таблицы страниц -> куча.
pub fn init(boot_info: &BootInfo) {
    frame::init(boot_info);
    paging::init(boot_info);
    heap::init();
}
