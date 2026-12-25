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
use crate::vfs::mapped::{FileObject, FilePage};
use alloc::vec::Vec;

/// 15.5 строка 3: файловый backing области — объект и смещение её начала.
/// Нужен #PF: страница за EOF даёт SIGBUS, после роста файла поднимается
/// (shared — общая страница кэша, private — свежий снимок).
#[derive(Clone)]
pub struct FileBacking {
    pub object: Arc<FileObject>,
    pub offset: u64,
    pub shared: bool,
}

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
    /// Страницы MAP_SHARED; `None` — страница целиком за EOF (PTE нет,
    /// доступ — SIGBUS). Пусто для анонимных областей и MAP_PRIVATE.
    pub pages: Vec<Option<Arc<FilePage>>>,
    /// У MAP_SHARED из O_RDONLY нельзя вернуть запись через mprotect.
    pub read_only: bool,
    /// 15.5/2: резерв роста главного стека [top-8MiB, top): верхние страницы
    /// отображены при exec, остальные demand-ятся только при фолте рядом с
    /// RSP (см. handle_page_fault) — дикий указатель в резерв не
    /// отображает страницу молча.
    pub stack: bool,
    /// 15.5 строка 18: guard-страница под резервом главного стека
    /// (PROT_NONE, без PTE): mmap/MAP_FIXED/munmap/mprotect поверх неё
    /// запрещены, иначе переполнение стека молча уходило бы в чужое
    /// отображение вместо SIGSEGV.
    pub guard: bool,
    /// Файловый backing (shared и private), `None` у анонимных областей.
    pub backing: Option<FileBacking>,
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
        let backing = self.backing.as_ref().map(|b| FileBacking {
            object: b.object.clone(),
            offset: b.offset + (start - self.start),
            shared: b.shared,
        });
        Self { start, end, prot, pages, lazy: self.lazy, shared: self.shared, read_only: self.read_only, stack: self.stack, guard: self.guard, backing }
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

    /// Ищет свободный диапазон `len` байт (выровнен) от `hint` вверх, целиком
    /// ниже `limit`. WP10.2: вызывающий задаёт окно ASLR как [hint, limit),
    /// поэтому поиск не уезжает в чужие окна при коллизии. Список отсортирован
    /// по start: кандидат прыгает за каждую пересекающуюся область.
    pub fn find_free(&self, len: u64, hint: u64, limit: u64) -> Option<u64> {
        let page: u64 = 4096;
        let mut addr = hint.checked_add(page - 1)? & !(page - 1);
        for v in &self.areas {
            if v.end <= addr {
                continue;
            }
            if addr.checked_add(len).is_some_and(|end| end <= v.start) {
                break;
            }
            addr = v.end.checked_add(page - 1)? & !(page - 1);
        }
        addr.checked_add(len).filter(|&end| end <= limit).map(|_| addr)
    }

    /// Пересекается ли [start, end) с какой-либо областью (WP10.2: проверка
    /// случайной базы `.so` перед повторной попыткой).
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.areas.iter().any(|v| v.start < end && start < v.end)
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
            pages.extend(v.pages[from..to].iter().filter_map(|p| p.clone()));
        }
        pages
    }

    /// WP5.2: ищет VMA, покрывающий `addr`.
    pub fn find(&self, addr: u64) -> Option<&Vma> {
        self.areas.iter().find(|v| addr >= v.start && addr < v.end)
    }
}
