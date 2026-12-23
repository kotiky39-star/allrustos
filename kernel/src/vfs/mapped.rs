//! Файловые страницы MAP_SHARED. На единственном томе запись каталога
//! однозначно задаёт файл, в том числе для короткого имени и его LFN.
//! Создание страниц и операции над файлом сериализованы мьютексом тома.
//! Под PAGES нет диска, ожиданий планировщика и уничтожения сильных ссылок.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, Ordering};
use abi::sys::errno;
use fat::DirEntry;
use crate::memory::{frame, phys_to_virt, PAGE_SIZE};
use crate::sync::SpinLock;
use super::{errno_of, with_volume};

type Key = (u64, u16, u64);
static PAGES: SpinLock<BTreeMap<Key, Weak<FilePage>>> =
    SpinLock::new("mapped files", BTreeMap::new());

/// Один владелец кадра в кэше и по одной ссылке на каждую PTE.
/// Слабый индекс позволяет освободить кадр сразу после последней VMA.
pub struct FilePage {
    key: Key,
    file: Arc<DirEntry>,
    pub phys: u64,
}

impl Drop for FilePage {
    fn drop(&mut self) {
        {
            let mut index = PAGES.lock();
            // За время между последним decrement и Drop другой CPU мог
            // уже создать новый кадр для той же страницы.
            if index.get(&self.key).is_some_and(|p| core::ptr::eq(p.as_ptr(), self)) {
                index.remove(&self.key);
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
}

/// Пока файл отображён, его запись каталога нельзя удалить или обнулить.
/// Проверяем под мьютексом тома, как и создание нового отображения.
pub(super) fn busy(entry: &DirEntry) -> bool {
    let Some(pos) = entry.pos else { return false };
    PAGES.lock().range((pos.lba, pos.offset, 0)..=(pos.lba, pos.offset, u64::MAX))
        .any(|(_, p)| p.strong_count() != 0)
}

/// Под VOLUME, как и acquire. Даже страница без уже установленной PTE
/// считается живой, пока создающий вызов держит сильную ссылку.
pub(super) fn has_live_file_pages() -> bool {
    PAGES.lock().values().any(|page| page.strong_count() != 0)
}

pub fn acquire(entry: &DirEntry, offset: u64, len: u64) -> Result<Vec<Arc<FilePage>>, i64> {
    let pos = entry.pos.ok_or(errno::EINVAL)?;
    with_volume(|fs| {
        let file = Arc::new(fs.refresh(entry).map_err(errno_of)?);
        // COS не имеет SIGBUS за EOF. Разрешаем хвост последней страницы,
        // но не отображения с целыми страницами вне файла.
        if offset + len - PAGE_SIZE >= u64::from(file.size) {
            return Err(errno::EINVAL);
        }
        let mut pages = Vec::new();
        pages.try_reserve_exact((len / PAGE_SIZE) as usize).map_err(|_| errno::ENOMEM)?;
        for off in (offset..offset + len).step_by(PAGE_SIZE as usize) {
            let key = (pos.lba, pos.offset, off);
            let existing = PAGES.lock().get(&key).and_then(Weak::upgrade);
            if let Some(page) = existing {
                pages.push(page);
                continue;
            }
            let phys = frame::alloc_zeroed().ok_or(errno::ENOMEM)?;
            frame::set_ref(phys, 1);
            let page = Arc::new(FilePage { key, file: file.clone(), phys });
            // SAFETY: фрейм только выделен и ещё не опубликован ни в PTE,
            // ни в индексе. В HHDM доступна вся страница.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(phys_to_virt(phys) as *mut u8, PAGE_SIZE as usize)
            };
            let n = fs.read_file(&file, off, dst).map_err(errno_of)?;
            if n as u64 != PAGE_SIZE.min(u64::from(file.size) - off) {
                return Err(errno::EIO);
            }
            PAGES.lock().insert(key, Arc::downgrade(&page));
            pages.push(page);
        }
        Ok(pages)
    })
}

/// Обход затронутых резидентных страниц при обычных read/write.
fn visit(entry: &DirEntry, start: u64, len: usize, mut f: impl FnMut(&FilePage, usize, core::ops::Range<usize>)) {
    let Some(pos) = entry.pos else { return };
    let mut done = 0;
    while done < len {
        let off = start + done as u64;
        let base = off & !(PAGE_SIZE - 1);
        let within = (off - base) as usize;
        let end = len.min(done + PAGE_SIZE as usize - within);
        let key = (pos.lba, pos.offset, base);
        let page = PAGES.lock().get(&key).and_then(Weak::upgrade);
        if let Some(page) = page {
            f(&page, within, done..end);
        }
        done = end;
    }
}

pub(super) fn overlay(entry: &DirEntry, start: u64, data: &mut [u8]) {
    visit(entry, start, data.len(), |page, offset, range| page.copy_out(offset, &mut data[range]));
}

pub(super) fn update(entry: &DirEntry, start: u64, data: &[u8]) {
    visit(entry, start, data.len(), |page, offset, range| {
        for (i, &byte) in data[range].iter().enumerate() {
            page.byte(offset + i).store(byte, Ordering::Relaxed);
        }
    });
}

/// Снимок и запись под мьютексом тома, без SCHED и PAGES. Расход памяти
/// на данные ограничен одной страницей независимо от длины области.
pub fn flush(pages: &[Arc<FilePage>], sync: bool) -> Result<(), i64> {
    if pages.is_empty() {
        return Ok(());
    }
    with_volume(|fs| {
        let mut buf = [0u8; PAGE_SIZE as usize];
        for page in pages {
            let mut file = fs.refresh(&page.file).map_err(errno_of)?;
            let off = page.key.2;
            let n = u64::from(file.size).saturating_sub(off).min(PAGE_SIZE) as usize;
            if n == 0 {
                continue;
            }
            page.copy_out(0, &mut buf[..n]);
            if fs.write_file(&mut file, off, &buf[..n]).map_err(errno_of)? != n {
                return Err(errno::EIO);
            }
        }
        if sync {
            fs.sync().map_err(errno_of)?;
        }
        Ok(())
    })
}
