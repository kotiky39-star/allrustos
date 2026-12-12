//! Временные 4-уровневые таблицы страниц загрузчика.
//!
//! Строятся до ExitBootServices из страниц `EfiLoaderData` и содержат:
//! * тождественное отображение [0, hhdm_size) 2-МиБ страницами — чтобы код
//!   загрузчика продолжал работать сразу после `mov cr3`;
//! * HHDM: `HHDM_BASE + phys -> phys` того же диапазона;
//! * образ ядра по адресу линковки (`KERNEL_VIRT_BASE`) 4-КиБ страницами.
//!
//! Ядро позже строит собственные таблицы и переключается на них.

use crate::efi::{ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, EFI_SUCCESS, EfiBootServices, EfiStatus};

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

const SIZE_4K: u64 = 0x1000;
const SIZE_2M: u64 = 0x20_0000;

/// Построитель таблиц; таблицы адресуются физически (UEFI держит тождественное отображение).
pub struct PageTableBuilder {
    bs: *mut EfiBootServices,
    pml4: u64,
    tables: usize,
}

impl PageTableBuilder {
    /// Выделяет пустой PML4.
    pub fn new(bs: *mut EfiBootServices) -> Result<Self, EfiStatus> {
        let mut builder = PageTableBuilder { bs, pml4: 0, tables: 0 };
        builder.pml4 = builder.alloc_table()?;
        Ok(builder)
    }

    /// Физический адрес PML4.
    pub fn pml4(&self) -> u64 {
        self.pml4
    }

    /// Сколько страниц ушло на таблицы.
    pub fn table_count(&self) -> usize {
        self.tables
    }

    fn alloc_table(&mut self) -> Result<u64, EfiStatus> {
        let mut addr: u64 = 0;
        // SAFETY: `bs` — действующая таблица boot services (вызывается до ExitBootServices).
        let status = unsafe { ((*self.bs).allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 1, &mut addr) };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        // SAFETY: страница только что выделена прошивкой, адрес тождественно отображён,
        // размер ровно 4 КиБ.
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, SIZE_4K as usize) };
        self.tables += 1;
        Ok(addr)
    }

    /// Возвращает следующую таблицу по индексу, создавая её при отсутствии.
    fn next_table(&mut self, table: u64, index: usize) -> Result<u64, EfiStatus> {
        let entry_ptr = (table as *mut u64).wrapping_add(index);
        // SAFETY: `table` — страница таблицы, выделенная этим построителем; index < 512.
        let entry = unsafe { entry_ptr.read() };
        if entry & PRESENT != 0 {
            return Ok(entry & ADDR_MASK);
        }
        let new = self.alloc_table()?;
        // SAFETY: см. выше — запись в собственную таблицу.
        unsafe { entry_ptr.write(new | PRESENT | WRITABLE) };
        Ok(new)
    }

    /// Отображает одну 2-МиБ страницу.
    pub fn map_2m(&mut self, virt: u64, phys: u64) -> Result<(), EfiStatus> {
        let pdpt = self.next_table(self.pml4, ((virt >> 39) & 0x1FF) as usize)?;
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize)?;
        let entry_ptr = (pd as *mut u64).wrapping_add(((virt >> 21) & 0x1FF) as usize);
        // SAFETY: `pd` — таблица этого построителя, индекс < 512.
        unsafe { entry_ptr.write((phys & ADDR_MASK) | PRESENT | WRITABLE | HUGE) };
        Ok(())
    }

    /// Отображает одну 4-КиБ страницу.
    pub fn map_4k(&mut self, virt: u64, phys: u64) -> Result<(), EfiStatus> {
        let pdpt = self.next_table(self.pml4, ((virt >> 39) & 0x1FF) as usize)?;
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize)?;
        let pt = self.next_table(pd, ((virt >> 21) & 0x1FF) as usize)?;
        let entry_ptr = (pt as *mut u64).wrapping_add(((virt >> 12) & 0x1FF) as usize);
        // SAFETY: `pt` — таблица этого построителя, индекс < 512.
        unsafe { entry_ptr.write((phys & ADDR_MASK) | PRESENT | WRITABLE) };
        Ok(())
    }

    /// Отображает диапазон 2-МиБ страницами (`size` кратен 2 МиБ).
    pub fn map_range_2m(&mut self, virt: u64, phys: u64, size: u64) -> Result<(), EfiStatus> {
        let mut offset = 0;
        while offset < size {
            self.map_2m(virt + offset, phys + offset)?;
            offset += SIZE_2M;
        }
        Ok(())
    }
}
