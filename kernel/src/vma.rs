//! WP2.2: Virtual Memory Areas — учёт mmap-областей процесса.
//!
//! Каждая `Vma` описывает диапазон виртуальных адресов и его права.
//! Для файловых MAP_SHARED каждая VMA удерживает ровно свои страницы.
//! При разрезе сохраняются исходные ключи страниц и право на запись.
//! WP5.3: частичные munmap/mprotect режут области на границах диапазона
//! ([`VmaList::carve`], [`VmaList::protect`]); список остаётся отсортированным.
//! WP5.2: `Vma::lazy` — страницы не выделены; #PF внутри области выделяет
//! обнулённый фрейм (см. [`VmaList::find`]).
//! WP5.4: `Vma::shared` — разделяемая область (общие фреймы между процессами).

use alloc::sync::Arc;
use crate::memory::PAGE_SIZE;
use crate::vfs::mapped::FilePage;
use alloc::vec::Vec;

/// Одна область виртуальной памяти (mmap-результат).
#[derive(Clone, Default)]
pub struct Vma {
    /// Начальный виртуальный адрес (выровнен по PAGE_SIZE).
    pub start: u64,
    /// Конечный виртуальный адрес (исключительно).
    pub end: u64,
    /// Права: PROT_READ | PROT_WRITE | PROT_EXEC.
    pub prot: u64,
    /// WP5.2: страницы области ещё не выделены (demand paging).
    pub lazy: bool,
    /// WP5.4: MAP_SHARED — фреймы разделяются, а не копируются при fork.
    pub shared: bool,
    /// Пусто для анонимных областей и MAP_PRIVATE.
    pub pages: Vec<Arc<FilePage>>,
    /// У MAP_SHARED из O_RDONLY нельзя вернуть запись через mprotect.
    pub read_only: bool,
}

impl Vma {
    fn part(&self, start: u64, end: u64, prot: u64) -> Self {
        let pages = if self.pages.is_empty() {
            Vec::new()
        } else {
            let from = ((start - self.start) / PAGE_SIZE) as usize;
            let to = ((end - self.start) / PAGE_SIZE) as usize;
            self.pages[from..to].to_vec()
        };
        Self { start, end, prot, pages, lazy: self.lazy, shared: self.shared, read_only: self.read_only }
    }
}

/// Таблица VMAs процесса.
#[derive(Clone, Default)]
pub struct VmaList {
    pub areas: Vec<Vma>,
}

impl VmaList {
    pub fn new() -> Self {
        Self { areas: Vec::new() }
    }

    /// Ищет свободный диапазон `len` байт (выровнен) выше `hint`.
    /// Сканирует от `hint` (или 0x4000_0000) с шагом 4 KiB.
    pub fn find_free(&self, len: u64, hint: u64) -> Option<u64> {
        let page: u64 = 4096;
        let mut addr = if hint == 0 { 0x4000_0000 } else { hint };
        addr = (addr + page - 1) & !(page - 1);
        // Ограничение: не выше 0x7FFF_FFFF_F000 (стек ниже).
        let limit: u64 = 0x0000_7FFF_FFFF_F000;
        let mut attempts: u32 = 0;
        while addr + len <= limit && attempts < 4096 {
            let conflict = self.areas.iter().any(|v| v.start < addr + len && addr < v.end);
            if !conflict {
                return Some(addr);
            }
            // Прыгаем за конфликтующую область.
            if let Some(v) = self.areas.iter().find(|v| v.start >= addr) {
                addr = (v.end + page - 1) & !(page - 1);
            } else {
                addr += len;
            }
            attempts += 1;
        }
        None
    }

    /// Добавляет VMA, сортирует по start.
    pub fn insert(&mut self, vma: Vma) {
        let pos = self.areas.partition_point(|v| v.start < vma.start);
        self.areas.insert(pos, vma);
    }

    /// WP5.3: вырезает [start, end): частично задетые области обрезаются или
    /// делятся надвое. Раньше удалялась вся пересекающаяся область, хотя
    /// снимались только страницы диапазона: оставшиеся страницы выпадали из
    /// учёта, и `find_free` мог выдать их адрес повторно.
    pub fn carve(&mut self, start: u64, end: u64) {
        let mut out = Vec::with_capacity(self.areas.len() + 1);
        for v in self.areas.drain(..) {
            if v.end <= start || v.start >= end {
                out.push(v);
                continue;
            }
            if v.start < start {
                out.push(v.part(v.start, start, v.prot));
            }
            if v.end > end {
                out.push(v.part(end, v.end, v.prot));
            }
        }
        self.areas = out;
    }

    /// WP5.3: права `prot` на [start, end) с разрезом областей на границах.
    /// WP5.2: границы раздела наследуют `lazy`/`shared` прежней области —
    /// новые границы не меняют способ выделения страниц.
    pub fn protect(&mut self, start: u64, end: u64, prot: u64) {
        let mut out = Vec::with_capacity(self.areas.len() + 2);
        for v in self.areas.drain(..) {
            if v.end <= start || v.start >= end {
                out.push(v);
                continue;
            }
            if v.start < start {
                out.push(v.part(v.start, start, v.prot));
            }
            out.push(v.part(v.start.max(start), v.end.min(end), prot));
            if v.end > end {
                out.push(v.part(end, v.end, v.prot));
            }
        }
        self.areas = out;
    }

    /// Закрепляет страницы до снятия SCHED. Для неявной записи пропускаем
    /// области без права записи. Явный msync синхронизирует и читаемые копии.
    pub fn file_pages(&self, start: u64, end: u64, explicit: bool) -> Vec<Arc<FilePage>> {
        let mut pages = Vec::new();
        for v in &self.areas {
            if v.pages.is_empty() || v.end <= start || v.start >= end || (v.read_only && !explicit) {
                continue;
            }
            let from = ((start.max(v.start) - v.start) / PAGE_SIZE) as usize;
            let to = ((end.min(v.end) - v.start) / PAGE_SIZE) as usize;
            pages.extend_from_slice(&v.pages[from..to]);
        }
        pages
    }

    /// WP5.2: ищет VMA, покрывающий `addr`.
    pub fn find(&self, addr: u64) -> Option<&Vma> {
        self.areas.iter().find(|v| addr >= v.start && addr < v.end)
    }
}
