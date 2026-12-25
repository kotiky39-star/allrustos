//! Файловые страницы MAP_SHARED и идентичность открытого файла (15.5, строка 3).
//!
//! Открытый файл — объект [`FileObject`] с уникальным id: дескрипторы и
//! отображения держат `Arc`, реестр по позиции записи каталога — только
//! `Weak`. Поэтому `unlink` живого объекта не ломает его: объект помечается
//! detached, цепочка кластеров не освобождается, пока жив последний
//! дескриптор/отображение, а слот каталога и имя сразу доступны новому файлу
//! (у него будет другой id, страницы не смешаются). Освобождение цепочки
//! отложено до ближайшей операции с томом ([`reap_orphans`]): `Drop`
//! объекта может случиться под замками планировщика/страниц, диск там запрещён.
//!
//! Размер объекта — авторитетный для EOF: `O_TRUNC`/запись обновляют его под
//! мьютексом тома, страницы целиком за EOF не отображаются (доступ — SIGBUS,
//! см. `process::handle_file_fault`), при усечении PTE за новым EOF снимаются
//! во всех задачах (`scheduler::zap_mapped`), хвост последней страницы
//! обнуляется. Создание страниц и операции над файлом сериализованы мьютексом
//! тома. Под PAGES/OBJECTS нет диска и ожиданий планировщика.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use abi::sys::errno;
use fat::DirEntry;
use crate::memory::{frame, phys_to_virt, PAGE_SIZE};
use crate::sync::SpinLock;
use super::{errno_of, with_volume};

/// Ключ страницы: (id объекта, смещение страницы в файле).
type Key = (u64, u64);
static PAGES: SpinLock<BTreeMap<Key, Weak<FilePage>>> =
    SpinLock::new("mapped files", BTreeMap::new());
/// Живые именованные объекты по позиции короткой записи каталога.
static OBJECTS: SpinLock<BTreeMap<(u64, u16), Weak<FileObject>>> =
    SpinLock::new("file objects", BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Цепочки detached-объектов, ждущие освобождения на ближайшей операции тома.
static ORPHANS: SpinLock<Vec<u32>> = SpinLock::new("orphan chains", Vec::new());
/// Живые detached-объекты: fsck/shutdown обязаны их видеть, иначе цепочку
/// примут за потерянную и освободят из-под открытого файла.
static DETACHED_LIVE: AtomicU64 = AtomicU64::new(0);

/// Открытый файл как объект: переживает unlink и усечение имени.
pub struct FileObject {
    pub id: u64,
    /// Снимок записи каталога; для detached — единственный источник
    /// first_cluster/size (запись на диске уже чужая или удалена).
    entry: SpinLock<DirEntry>,
    size: AtomicU64,
    detached: AtomicBool,
}

impl Drop for FileObject {
    fn drop(&mut self) {
        if self.detached.load(Ordering::Acquire) {
            DETACHED_LIVE.fetch_sub(1, Ordering::AcqRel);
            let first = self.entry.lock().first_cluster;
            if first != 0 {
                ORPHANS.lock().push(first);
            }
        }
    }
}

impl FileObject {
    pub fn size(&self) -> u64 {
        self.size.load(Ordering::Acquire)
    }

    pub fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    /// Снимок записи с актуальными size/first_cluster объекта.
    pub fn snapshot(&self) -> DirEntry {
        let mut e = self.entry.lock().clone();
        e.size = self.size() as u32;
        e
    }

    /// Фиксирует размер и первый кластер после операции под мьютексом тома.
    pub fn note(&self, entry: &DirEntry) {
        *self.entry.lock() = entry.clone();
        self.size.store(u64::from(entry.size), Ordering::Release);
    }
}

/// Объект для записи каталога: существующий живой или новый. Вызывать под
/// мьютексом тома со свежей записью, чтобы размер не откатывался назад.
pub(super) fn object_for(entry: &DirEntry) -> Option<Arc<FileObject>> {
    let pos = entry.pos?;
    let key = (pos.lba, pos.offset);
    if let Some(obj) = OBJECTS.lock().get(&key).and_then(Weak::upgrade) {
        if !obj.is_detached() {
            obj.note(entry);
            return Some(obj);
        }
    }
    let obj = Arc::new(FileObject {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        entry: SpinLock::new("file-object", entry.clone()),
        size: AtomicU64::new(u64::from(entry.size)),
        detached: AtomicBool::new(false),
    });
    OBJECTS.lock().insert(key, Arc::downgrade(&obj));
    Some(obj)
}

/// Живой объект по записи, если он есть (без создания).
pub(super) fn live_object(entry: &DirEntry) -> Option<Arc<FileObject>> {
    let pos = entry.pos?;
    OBJECTS.lock().get(&(pos.lba, pos.offset)).and_then(Weak::upgrade)
        .filter(|o| !o.is_detached())
}

/// Помечает объект detached и убирает из реестра имён: слот каталога после
/// этого может занять другой файл с другим id. Под мьютексом тома.
pub(super) fn detach(obj: &FileObject) {
    if !obj.detached.swap(true, Ordering::AcqRel) {
        DETACHED_LIVE.fetch_add(1, Ordering::AcqRel);
    }
    let pos = obj.entry.lock().pos;
    if let Some(pos) = pos {
        let mut reg = OBJECTS.lock();
        if reg.get(&(pos.lba, pos.offset)).is_some_and(|w| core::ptr::eq(w.as_ptr(), obj)) {
            reg.remove(&(pos.lba, pos.offset));
        }
    }
}

/// Освобождает цепочки умерших detached-объектов. Вызывать под мьютексом
/// тома в начале операций с файлами; ошибка освобождения не должна ломать
/// саму операцию — цепочка останется занятой до перезагрузки (утечка, не
/// порча), поэтому результат игнорируется вызывающими через `let _ =`.
pub(super) fn reap_orphans(fs: &mut super::Volume) {
    let chains: Vec<u32> = core::mem::take(&mut *ORPHANS.lock());
    for first in chains {
        let _ = fs.free_orphan_chain(first);
    }
}

/// Один владелец кадра в кэше и по одной ссылке на каждую PTE.
/// Слабый индекс позволяет освободить кадр сразу после последней VMA.
pub struct FilePage {
    pub object: Arc<FileObject>,
    /// Смещение страницы в файле (кратно PAGE_SIZE).
    pub offset: u64,
    pub phys: u64,
}

impl Drop for FilePage {
    fn drop(&mut self) {
        {
            let mut index = PAGES.lock();
            // За время между последним decrement и Drop другой CPU мог
            // уже создать новый кадр для той же страницы.
            let key = (self.object.id, self.offset);
            if index.get(&key).is_some_and(|p| core::ptr::eq(p.as_ptr(), self)) {
                index.remove(&key);
            }
        }
        frame::free_cow(self.phys);
    }
}

impl FilePage {
    /// Ring 3 может менять байты через другое отображение на соседнем CPU.
    /// Не создаём срез Rust с обещанием неизменности памяти.
    fn byte(&self, index: usize) -> &AtomicU8 {
        assert!(index < PAGE_SIZE as usize);
        // SAFETY: FilePage удерживает кадр в HHDM. Индекс внутри кадра,
        // AtomicU8 выровнен на один байт, обращения ядра атомарны.
        unsafe { AtomicU8::from_ptr((phys_to_virt(self.phys) as *mut u8).add(index)) }
    }

    fn copy_out(&self, offset: usize, buf: &mut [u8]) {
        for (i, dst) in buf.iter_mut().enumerate() {
            *dst = self.byte(offset + i).load(Ordering::Relaxed);
        }
    }

    fn zero_from(&self, offset: usize) {
        for i in offset..PAGE_SIZE as usize {
            self.byte(i).store(0, Ordering::Relaxed);
        }
    }
}

/// Под VOLUME. Даже страница без уже установленной PTE считается живой,
/// пока создающий вызов держит сильную ссылку.
pub(super) fn has_live_file_pages() -> bool {
    DETACHED_LIVE.load(Ordering::Acquire) != 0
        || PAGES.lock().values().any(|page| page.strong_count() != 0)
}

pub(super) fn has_live_detached() -> bool {
    DETACHED_LIVE.load(Ordering::Acquire) != 0
}

/// Первая страница, целиком лежащая за EOF размера `size` (её и дальше
/// доступ обязан давать SIGBUS); страница, содержащая EOF, остаётся.
pub fn first_page_past_eof(size: u64) -> u64 {
    if size % PAGE_SIZE == 0 { size } else { (size & !(PAGE_SIZE - 1)) + PAGE_SIZE }
}

/// Усечение живого объекта: размер уже изменён на диске вызывающим под
/// мьютексом тома. Обнуляем хвост страницы с EOF и все страницы за ним
/// (чтобы повторный рост не воскресил старые данные), PTE за EOF снимает
/// вызывающий через `scheduler::zap_mapped` после освобождения тома —
/// под SCHED нельзя держать мьютекс тома (порядок замков).
pub(super) fn note_truncate(obj: &FileObject, entry: &DirEntry) {
    obj.note(entry);
    let size = obj.size();
    let tail_page = size & !(PAGE_SIZE - 1);
    let pages: Vec<Arc<FilePage>> = PAGES.lock()
        .range((obj.id, tail_page)..=(obj.id, u64::MAX))
        .filter_map(|(_, p)| p.upgrade())
        .collect();
    for page in pages {
        if page.offset == tail_page && size % PAGE_SIZE != 0 {
            page.zero_from((size % PAGE_SIZE) as usize);
        } else if page.offset >= first_page_past_eof(size) {
            page.zero_from(0);
        }
    }
}

/// Страницы MAP_SHARED диапазона: `None` — страница целиком за EOF, PTE для
/// неё не ставится (доступ даст SIGBUS, рост файла поднимет её по #PF).
/// Хвост последней страницы за EOF обнулён при загрузке кадра.
pub fn acquire(obj: &Arc<FileObject>, offset: u64, len: u64)
    -> Result<Vec<Option<Arc<FilePage>>>, i64>
{
    with_volume(|fs| {
        reap_orphans(fs);
        let entry = fresh_entry(fs, obj)?;
        let size = u64::from(entry.size);
        let mut pages = Vec::new();
        pages.try_reserve_exact((len / PAGE_SIZE) as usize).map_err(|_| errno::ENOMEM)?;
        for off in (offset..offset + len).step_by(PAGE_SIZE as usize) {
            if off >= first_page_past_eof(size) {
                pages.push(None);
                continue;
            }
            pages.push(Some(acquire_page(fs, obj, &entry, off)?));
        }
        Ok(pages)
    })
}

/// Одна страница объекта по #PF после роста файла. `None` — всё ещё за EOF.
pub fn acquire_one(obj: &Arc<FileObject>, offset: u64) -> Result<Option<Arc<FilePage>>, i64> {
    with_volume(|fs| {
        reap_orphans(fs);
        let entry = fresh_entry(fs, obj)?;
        if offset >= first_page_past_eof(u64::from(entry.size)) {
            return Ok(None);
        }
        acquire_page(fs, obj, &entry, offset).map(Some)
    })
}

fn acquire_page(fs: &mut super::Volume, obj: &Arc<FileObject>, entry: &DirEntry, off: u64)
    -> Result<Arc<FilePage>, i64>
{
    let key = (obj.id, off);
    if let Some(page) = PAGES.lock().get(&key).and_then(Weak::upgrade) {
        return Ok(page);
    }
    let phys = frame::alloc_zeroed().ok_or(errno::ENOMEM)?;
    frame::set_ref(phys, 1);
    let page = Arc::new(FilePage { object: obj.clone(), offset: off, phys });
    // SAFETY: фрейм только выделен и ещё не опубликован ни в PTE,
    // ни в индексе. В HHDM доступна вся страница.
    let dst = unsafe {
        core::slice::from_raw_parts_mut(phys_to_virt(phys) as *mut u8, PAGE_SIZE as usize)
    };
    let n = fs.read_file(entry, off, dst).map_err(errno_of)?;
    if n as u64 != PAGE_SIZE.min(u64::from(entry.size) - off) {
        return Err(errno::EIO);
    }
    PAGES.lock().insert(key, Arc::downgrade(&page));
    Ok(page)
}

/// Актуальная запись объекта под мьютексом тома: именованный перечитывается
/// с диска (размер мог изменить другой дескриптор), detached берётся из
/// снимка — его запись на диске удалена или уже чужая.
pub(super) fn fresh_entry(fs: &mut super::Volume, obj: &FileObject) -> Result<DirEntry, i64> {
    if obj.is_detached() {
        return Ok(obj.snapshot());
    }
    let snap = obj.snapshot();
    match fs.refresh(&snap) {
        Ok(fresh) => {
            obj.note(&fresh);
            Ok(fresh)
        }
        // Запись исчезла мимо detach (не должно случаться): честно считаем
        // объект detached, а не пишем в чужой слот.
        Err(_) => {
            detach(obj);
            Ok(obj.snapshot())
        }
    }
}

/// Обход затронутых резидентных страниц при обычных read/write.
fn visit(obj: &FileObject, start: u64, len: usize, mut f: impl FnMut(&FilePage, usize, core::ops::Range<usize>)) {
    let mut done = 0;
    while done < len {
        let off = start + done as u64;
        let base = off & !(PAGE_SIZE - 1);
        let within = (off - base) as usize;
        let end = len.min(done + PAGE_SIZE as usize - within);
        let page = PAGES.lock().get(&(obj.id, base)).and_then(Weak::upgrade);
        if let Some(page) = page {
            f(&page, within, done..end);
        }
        done = end;
    }
}

pub(super) fn overlay(obj: &FileObject, start: u64, data: &mut [u8]) {
    visit(obj, start, data.len(), |page, offset, range| page.copy_out(offset, &mut data[range]));
}

pub(super) fn update(obj: &FileObject, start: u64, data: &[u8]) {
    visit(obj, start, data.len(), |page, offset, range| {
        for (i, &byte) in data[range].iter().enumerate() {
            page.byte(offset + i).store(byte, Ordering::Relaxed);
        }
    });
}

/// Снимок и запись под мьютексом тома, без SCHED и PAGES. Расход памяти
/// на данные ограничен одной страницей независимо от длины области.
/// Detached-объект пишется в свою удержанную цепочку без записи каталога:
/// данные видны через дескрипторы/отображения и умирают с объектом.
pub fn flush(pages: &[Arc<FilePage>], sync: bool) -> Result<(), i64> {
    if pages.is_empty() {
        return Ok(());
    }
    with_volume(|fs| {
        reap_orphans(fs);
        let mut buf = [0u8; PAGE_SIZE as usize];
        for page in pages {
            let obj = &page.object;
            let mut file = fresh_entry(fs, obj)?;
            let off = page.offset;
            let n = u64::from(file.size).saturating_sub(off).min(PAGE_SIZE) as usize;
            if n == 0 {
                continue;
            }
            page.copy_out(0, &mut buf[..n]);
            let written = if obj.is_detached() {
                fs.write_file_detached(&mut file, off, &buf[..n])
            } else {
                fs.write_file(&mut file, off, &buf[..n])
            }.map_err(errno_of)?;
            if written != n {
                return Err(errno::EIO);
            }
            obj.note(&file);
        }
        if sync {
            fs.sync().map_err(errno_of)?;
        }
        Ok(())
    })
}

/// Снимок страницы для MAP_PRIVATE по #PF после роста файла: данные файла
/// (включая незаписанные shared-правки через overlay), хвост за EOF — нули
/// вызывающего буфера.
pub fn read_snapshot(obj: &FileObject, offset: u64, buf: &mut [u8]) -> Result<(), i64> {
    with_volume(|fs| {
        reap_orphans(fs);
        let entry = fresh_entry(fs, obj)?;
        let n = fs.read_file(&entry, offset, buf).map_err(errno_of)?;
        overlay(obj, offset, &mut buf[..n]);
        Ok(())
    })
}
