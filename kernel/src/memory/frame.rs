//! Аллокатор физических фреймов (4 КиБ) на битовой карте.
//!
//! Бит = 1 — фрейм занят. Карта строится по карте памяти UEFI: свободными
//! считаются Conventional, BootServicesCode/Data и LoaderCode (после
//! ExitBootServices они не нужны прошивке). LoaderData (ядро, BootInfo,
//! карта памяти, таблицы загрузчика), Runtime, ACPI и MMIO остаются занятыми.
//! Первый мегабайт не выдаётся никогда. Сама битовая карта размещается в
//! первом подходящем Conventional-регионе и помечается занятой.

use alloc::vec::Vec;

use abi::boot::BootInfo;
#[cfg(not(feature = "wp131-live-vfs"))]
use abi::boot::efi_memory_type;

use super::{PAGE_SIZE, phys_to_virt};
#[cfg(not(feature = "wp131-live-vfs"))]
use super::memory_map;
use core::sync::atomic::{AtomicU32, Ordering};
use crate::sync::SpinLock;

const LOW_RESERVED: u64 = 0x10_0000;
#[cfg(feature = "wp131-live-vfs")]
#[path = "frame/live_owner.rs"]
mod live_owner;
#[cfg(feature = "wp131-live-vfs")]
#[allow(unused_imports)] // no runtime caller before independent Live phase review
pub(crate) use live_owner::{FinalCr3Frames, LiveFrameError, init_live_allocator, reserve_final_cr3_frames, try_release_live_frame};


struct FrameAllocator {
    bitmap: *mut u64,
    words: usize,
    total_frames: u64,
    usable_frames: u64,
    free_frames: u64,
    next_word: usize,
    #[cfg(feature = "wp131-live-vfs")]
    ownership: live_owner::State,
}

// SAFETY: битовая карта — память ядра в HHDM; доступ сериализован замком FRAMES.
unsafe impl Send for FrameAllocator {}

static FRAMES: SpinLock<Option<FrameAllocator>> = SpinLock::new("frames", None);

/// WP5.1: счётчики ссылок на фреймы (COW). Индекс — номер фрейма (phys / PAGE_SIZE).
/// 0 — фрейм не отслеживается (ядро, таблицы). 1 — единственный владелец.
/// >1 — разделяется (COW-страницы родителя и потомка).
static REF_COUNTS: SpinLock<Vec<AtomicU32>> = SpinLock::new("refcounts", Vec::new());

/// Инициализирует счётчики ссылок после frame::init (размер = total_frames).
pub fn init_refcounts() {
    let guard = FRAMES.lock();
    if let Some(alloc) = guard.as_ref() {
        let n = alloc.total_frames as usize;
        *REF_COUNTS.lock() = (0..n).map(|_| AtomicU32::new(0)).collect();
    }
}

/// Устанавливает начальный счётчик ссылок для фрейма (обычно 1).
pub fn set_ref(phys: u64, n: u32) {
    #[cfg(feature = "wp131-live-vfs")]
    let _owner = live_owner::lock_ref_owner(phys)
        .unwrap_or_else(|e| panic!("Live refuses a new frame reference at {:#x}: {:?}",phys,e));
    let frame = phys / PAGE_SIZE;
    let counts = REF_COUNTS.lock();
    if (frame as usize) < counts.len() {
        counts[frame as usize].store(n, Ordering::Relaxed);
    }
}

/// Увеличивает счётчик ссылок (при общем владении: fork COW, MAP_SHARED).
pub fn ref_inc(phys: u64) {
    #[cfg(feature = "wp131-live-vfs")]
    let _owner = live_owner::lock_ref_owner(phys)
        .unwrap_or_else(|e| panic!("Live refuses a new frame reference at {:#x}: {:?}",phys,e));
    let frame = phys / PAGE_SIZE;
    let counts = REF_COUNTS.lock();
    if (frame as usize) < counts.len() {
        counts[frame as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Уменьшает счётчик; возвращает true, если фрейм более не используется (можно освобождать).
pub fn ref_dec(phys: u64) -> bool {
    #[cfg(feature = "wp131-live-vfs")]
    let Ok(_owner) = live_owner::lock_ref_owner(phys) else { return false; };
    let frame = phys / PAGE_SIZE;
    let counts = REF_COUNTS.lock();
    if (frame as usize) >= counts.len() {
        return true; // не отслеживается — освобождаем
    }
    let c = &counts[frame as usize];
    if c.fetch_sub(1, Ordering::Relaxed) > 1 {
        false
    } else {
        true
    }
}

/// Текущее число ссылок на фрейм для обработчика COW.
pub fn ref_count(phys: u64) -> u32 {
    let frame = phys / PAGE_SIZE;
    let counts = REF_COUNTS.lock();
    if (frame as usize) < counts.len() {
        counts[frame as usize].load(Ordering::Relaxed)
    } else {
        0
    }
}

/// Статистика фреймов.
#[derive(Clone, Copy, Debug)]
pub struct FrameStats {
    /// Фреймов RAM, которыми управляет аллокатор.
    pub usable: u64,
    /// Свободно сейчас.
    pub free: u64,
}

impl FrameAllocator {
    fn word(&self, index: usize) -> &mut u64 {
        debug_assert!(index < self.words);
        // SAFETY: index < words; битовая карта целиком отображена и принадлежит аллокатору.
        unsafe { &mut *self.bitmap.add(index) }
    }

    fn is_used(&self, frame: u64) -> bool {
        *self.word((frame / 64) as usize) & (1 << (frame % 64)) != 0
    }

    fn set_used(&mut self, frame: u64) {
        let w = self.word((frame / 64) as usize);
        if *w & (1 << (frame % 64)) == 0 {
            *w |= 1 << (frame % 64);
            self.free_frames -= 1;
        }
    }

    fn set_free(&mut self, frame: u64) {
        let w = self.word((frame / 64) as usize);
        if *w & (1 << (frame % 64)) != 0 {
            *w &= !(1 << (frame % 64));
            self.free_frames += 1;
        }
    }

    fn alloc(&mut self) -> Option<u64> {
        if self.free_frames == 0 {
            return None;
        }
        for step in 0..self.words {
            let index = (self.next_word + step) % self.words;
            let value = *self.word(index);
            #[cfg(feature = "wp131-live-vfs")]
            let value = value | !self.ownership.ordinary_word(index);
            if value != u64::MAX {
                let bit = (!value).trailing_zeros() as u64;
                let frame = index as u64 * 64 + bit;
                if frame >= self.total_frames {
                    continue;
                }
                *self.word(index) |= 1 << bit;
                self.free_frames -= 1;
                self.next_word = index;
                return Some(frame * PAGE_SIZE);
            }
        }
        None
    }

    /// WP6.3: первый run из `count` подряд свободных фреймов (для DMA-очереди,
    /// которой нужен непрерывный физический регион).
    #[cfg(not(feature = "wp131-live-vfs"))]
    fn alloc_run(&mut self, count: u64) -> Option<u64> {
        if count == 0 || self.free_frames < count {
            return None;
        }
        let mut run = 0u64;
        let mut start = 0u64;
        for frame in 0..self.total_frames {
            if self.is_used(frame) {
                run = 0;
                continue;
            }
            if run == 0 {
                start = frame;
            }
            run += 1;
            if run == count {
                for f in start..start + count {
                    self.set_used(f);
                }
                return Some(start * PAGE_SIZE);
            }
        }
        None
    }
    #[cfg(feature = "wp131-live-vfs")]
    fn find_live_run(&self,count:u64,mut permit:impl FnMut(u64)->bool)->Option<u64> {
        if count==0 || self.free_frames<count {return None;}
        let (mut run,mut first)=(0,0);
        for frame in 0..self.total_frames {
            if !self.ownership.ordinary_frame(frame) || self.is_used(frame) || !permit(frame) {
                run=0;
                continue;
            }
            if run==0 {first=frame;}
            run += 1;
            if run==count {return Some(first);}
        }
        None
    }

    #[cfg(feature = "wp131-live-vfs")]
    fn alloc_run(&mut self,count:u64)->Option<u64> {
        let first=self.find_live_run(count, |_| true)?;
        for f in first..first+count { self.set_used(f); }
        Some(first*PAGE_SIZE)
    }
}

#[cfg(not(feature = "wp131-live-vfs"))]
fn allocatable(ty: u32) -> bool {
    efi_memory_type::is_usable_after_exit(ty)
}

#[cfg(feature = "wp131-live-vfs")]
pub fn init(_boot_info: &BootInfo) {
    // The ordinary BootInfo route is never an implicit authority in Live.
    panic!("Live allocator needs a verified handoff and early fault/NMI phase");
}

/// Строит битовую карту по карте памяти UEFI.
#[cfg(not(feature = "wp131-live-vfs"))]
pub fn init(boot_info: &BootInfo) {
    let mut highest_end = 0u64;
    for d in memory_map(boot_info) {
        if allocatable(d.ty) {
            highest_end = highest_end.max(d.physical_start + d.number_of_pages * PAGE_SIZE);
        }
    }
    let total_frames = highest_end / PAGE_SIZE;
    let words = total_frames.div_ceil(64) as usize;
    let bitmap_bytes = (words * 8) as u64;
    let bitmap_pages = bitmap_bytes.div_ceil(PAGE_SIZE);

    let bitmap_phys = memory_map(boot_info)
        .find(|d| {
            d.ty == efi_memory_type::CONVENTIONAL
                && d.physical_start >= LOW_RESERVED
                && d.number_of_pages >= bitmap_pages
        })
        .map(|d| d.physical_start)
        .expect("no conventional memory region for the frame bitmap");

    let bitmap = phys_to_virt(bitmap_phys) as *mut u64;
    // SAFETY: регион Conventional достаточного размера, отображён в HHDM загрузчиком
    // и больше никем не используется.
    unsafe { core::ptr::write_bytes(bitmap, 0xFF, words) };

    let mut allocator = FrameAllocator {
        bitmap,
        words,
        total_frames,
        usable_frames: 0,
        free_frames: 0,
        next_word: 0,
    };
    for d in memory_map(boot_info) {
        if !allocatable(d.ty) {
            continue;
        }
        let first = d.physical_start / PAGE_SIZE;
        for frame in first..first + d.number_of_pages {
            if frame < total_frames && frame * PAGE_SIZE >= LOW_RESERVED {
                allocator.set_free(frame);
            }
        }
    }
    let first_bitmap_frame = bitmap_phys / PAGE_SIZE;
    for frame in first_bitmap_frame..first_bitmap_frame + bitmap_pages {
        allocator.set_used(frame);
    }
    allocator.usable_frames = allocator.free_frames + bitmap_pages;
    allocator.next_word = (LOW_RESERVED / PAGE_SIZE / 64) as usize;
    *FRAMES.lock() = Some(allocator);
}

/// Выделяет фрейм (содержимое не определено).
pub fn alloc() -> Option<u64> {
    FRAMES.lock().as_mut()?.alloc()
}

/// WP6.3: выделяет `count` физически непрерывных обнулённых фреймов (DMA).
/// `None` — подходящего региона или памяти нет.
pub fn alloc_contiguous(count: usize) -> Option<u64> {
    let start = FRAMES.lock().as_mut()?.alloc_run(count as u64)?;
    // SAFETY: регион только что выделен вызывающему и целиком отображён в HHDM.
    unsafe { core::ptr::write_bytes(phys_to_virt(start) as *mut u8, 0, count * PAGE_SIZE as usize) };
    Some(start)
}

/// Выделяет обнулённый фрейм.
pub fn alloc_zeroed() -> Option<u64> {
    let frame = alloc()?;
    // SAFETY: фрейм только что выделен и принадлежит вызывающему; отображён в HHDM.
    unsafe { core::ptr::write_bytes(phys_to_virt(frame) as *mut u8, 0, PAGE_SIZE as usize) };
    Some(frame)
}

/// Освобождает фрейм.
#[cfg(feature = "wp131-live-vfs")]
pub fn free(phys:u64) {
    live_owner::try_release_live_frame(phys)
        .unwrap_or_else(|e| panic!("Live refuses a frame release at {:#x}: {:?}",phys,e));
}

/// Освобождает фрейм.
#[cfg(not(feature = "wp131-live-vfs"))]
pub fn free(phys: u64) {
    let mut guard = FRAMES.lock();
    let Some(allocator) = guard.as_mut() else { return };
    let frame = phys / PAGE_SIZE;
    if frame >= allocator.total_frames || phys < LOW_RESERVED {
        return;
    }
    assert!(allocator.is_used(frame), "double free of frame {:#x}", phys);
    allocator.set_free(frame);
    let word = (frame / 64) as usize;
    if word < allocator.next_word {
        allocator.next_word = word;
    }
}

/// WP5.1: освобождение с учётом счётчика ссылок (для COW-страниц).
/// Уменьшает счётчик; если стал 0 — физически освобождает. Возвращает true,
/// если фрейм реально освобождён.
pub fn free_cow(phys: u64) -> bool {
    if ref_dec(phys) {
        free(phys);
        true
    } else {
        false
    }
}

/// Статистика.
pub fn stats() -> FrameStats {
    let guard = FRAMES.lock();
    match guard.as_ref() {
        Some(a) => FrameStats { usable: a.usable_frames, free: a.free_frames },
        None => FrameStats { usable: 0, free: 0 },
    }
}
