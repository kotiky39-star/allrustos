//! 4-уровневые таблицы страниц x86_64 (PML4 -> PDPT -> PD -> PT).
//!
//! Ядро строит собственную иерархию взамен временной от загрузчика:
//! * HHDM всей физической памяти 2-МиБ страницами (RAM — WB, дыры MMIO — UC);
//! * образ ядра 4-КиБ страницами с правами секций (W^X);
//! * PDPT для всех 256 записей верхней половины выделяются заранее, поэтому
//!   любые будущие отображения ядра (куча, стеки) сразу видны во всех
//!   адресных пространствах процессов, которые копируют эти 256 записей.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use abi::boot::{BootInfo, HHDM_BASE, efi_memory_type};

use super::{PAGE_SIZE, frame, memory_map, phys_to_virt};
use crate::arch::cpu::{self, Feature};
use crate::sync::SpinLock;

/// Биты записей таблиц страниц.
pub mod flags {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const WRITE_THROUGH: u64 = 1 << 3;
    pub const NO_CACHE: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    pub const HUGE: u64 = 1 << 7;
    pub const GLOBAL: u64 = 1 << 8;
    /// WP5.1: программный бит — страница разделяется по Copy-On-Write.
    /// Обрабатывается ядром (#PF handler), процессором не интерпретируется.
    pub const COW: u64 = 1 << 9;
    pub const NO_EXECUTE: u64 = 1 << 63;
}

use flags::*;

/// Маска физического адреса в записи.
pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const SIZE_2M: u64 = 0x20_0000;

static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);
static KERNEL_MAP_LOCK: SpinLock<()> = SpinLock::new("kernel-map", ());

/// Ошибки отображения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    OutOfMemory,
    AlreadyMapped,
    HugePage,
}

unsafe extern "C" {
    static __kernel_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
}

/// Бит NX, если процессор его поддерживает.
pub fn nx() -> u64 {
    if cpu::has(Feature::Nx) { NO_EXECUTE } else { 0 }
}

#[inline]
fn entry_ptr(table_phys: u64, index: u64) -> *mut u64 {
    (phys_to_virt(table_phys) as *mut u64).wrapping_add(index as usize)
}

#[inline]
fn read_entry(table_phys: u64, index: u64) -> u64 {
    // SAFETY: table_phys — фрейм таблицы страниц (отображён в HHDM), index < 512.
    unsafe { core::ptr::read_volatile(entry_ptr(table_phys, index)) }
}

#[inline]
fn write_entry(table_phys: u64, index: u64, value: u64) {
    // SAFETY: table_phys — фрейм таблицы страниц (отображён в HHDM), index < 512;
    // вызывающий владеет иерархией (замок ядра или собственное пространство задачи).
    unsafe { core::ptr::write_volatile(entry_ptr(table_phys, index), value) }
}

/// Следующая таблица по индексу; создаётся при отсутствии.
fn next_table(table_phys: u64, index: u64, user: bool) -> Result<u64, MapError> {
    let value = read_entry(table_phys, index);
    if value & PRESENT != 0 {
        if value & HUGE != 0 {
            return Err(MapError::HugePage);
        }
        if user && value & USER == 0 {
            write_entry(table_phys, index, value | USER);
        }
        return Ok(value & ADDR_MASK);
    }
    let new = frame::alloc_zeroed().ok_or(MapError::OutOfMemory)?;
    write_entry(table_phys, index, new | PRESENT | WRITABLE | if user { USER } else { 0 });
    Ok(new)
}

/// Отображает 4-КиБ страницу `virt -> phys` в иерархии `pml4`.
pub fn map_in(pml4: u64, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    let user = flags & USER != 0;
    let pdpt = next_table(pml4, (virt >> 39) & 0x1FF, user)?;
    let pd = next_table(pdpt, (virt >> 30) & 0x1FF, user)?;
    let pt = next_table(pd, (virt >> 21) & 0x1FF, user)?;
    let index = (virt >> 12) & 0x1FF;
    if read_entry(pt, index) & PRESENT != 0 {
        return Err(MapError::AlreadyMapped);
    }
    write_entry(pt, index, (phys & ADDR_MASK) | flags | PRESENT);
    Ok(())
}

fn map_huge_2m(pml4: u64, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    let pdpt = next_table(pml4, (virt >> 39) & 0x1FF, false)?;
    let pd = next_table(pdpt, (virt >> 30) & 0x1FF, false)?;
    write_entry(pd, (virt >> 21) & 0x1FF, (phys & ADDR_MASK) | flags | PRESENT | HUGE);
    Ok(())
}

/// Снимает отображение 4-КиБ страницы; возвращает физический адрес.
pub fn unmap_in(pml4: u64, virt: u64) -> Option<u64> {
    let mut table = pml4;
    for shift in [39u64, 30, 21] {
        let value = read_entry(table, (virt >> shift) & 0x1FF);
        if value & PRESENT == 0 || value & HUGE != 0 {
            return None;
        }
        table = value & ADDR_MASK;
    }
    let index = (virt >> 12) & 0x1FF;
    let value = read_entry(table, index);
    if value & PRESENT == 0 {
        return None;
    }
    write_entry(table, index, 0);
    Some(value & ADDR_MASK)
}

/// Перевод адреса: (физический адрес, эффективные флаги PRESENT|WRITABLE|USER|NX).
pub fn translate_in(pml4: u64, virt: u64) -> Option<(u64, u64)> {
    let mut table = pml4;
    let mut effective = PRESENT | WRITABLE | USER;
    let mut no_exec = 0;
    for (level, shift) in [39u64, 30, 21, 12].into_iter().enumerate() {
        let value = read_entry(table, (virt >> shift) & 0x1FF);
        if value & PRESENT == 0 {
            return None;
        }
        effective &= (value & (WRITABLE | USER)) | PRESENT;
        no_exec |= value & NO_EXECUTE;
        let huge = (level == 1 || level == 2) && value & HUGE != 0;
        if huge || level == 3 {
            let page = 1u64 << shift;
            let base = value & ADDR_MASK & !(page - 1);
            // WP5.1: программный бит COW есть только в листовой 4-КиБ записи;
            // без него handle_cow_fault не отличит COW-страницу от настоящей RO.
            let cow = if level == 3 { value & COW } else { 0 };
            return Some((base + (virt & (page - 1)), effective | no_exec | cow));
        }
        table = value & ADDR_MASK;
    }
    None
}

/// PML4 ядра.
pub fn kernel_pml4() -> u64 {
    KERNEL_PML4.load(Ordering::Relaxed)
}

/// Перевод адреса в текущем адресном пространстве.
pub fn translate(virt: u64) -> Option<(u64, u64)> {
    translate_in(cpu::read_cr3() & ADDR_MASK, virt)
}

/// Отображает страницу в верхней половине (видна во всех адресных пространствах).
pub fn kernel_map(virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    let _guard = KERNEL_MAP_LOCK.lock();
    map_in(kernel_pml4(), virt, phys, flags)?;
    // WP1.1f-b: invlpg локален, а CR4.PGE включён — нужен shootdown.
    crate::tlb::invalidate(virt);
    Ok(())
}

/// Снимает отображение страницы ядра.
pub fn kernel_unmap(virt: u64) -> Option<u64> {
    let _guard = KERNEL_MAP_LOCK.lock();
    let phys = unmap_in(kernel_pml4(), virt);
    // WP1.1f-b: до возврата фрейма аллокатору TLB всех CPU обязан быть сброшен.
    crate::tlb::invalidate(virt);
    phys
}

/// WP3.1: создаёт (если нет) PD, покрывающую `virt` в верхней половине, —
/// чтобы последующие отображения модулей не выделяли разделяемую инфраструктуру.
pub fn kernel_prepare_pd(virt: u64) -> Result<(), MapError> {
    let _guard = KERNEL_MAP_LOCK.lock();
    let pdpt = next_table(kernel_pml4(), (virt >> 39) & 0x1FF, false)?;
    next_table(pdpt, (virt >> 30) & 0x1FF, false)?;
    Ok(())
}

/// WP3.1: меняет флаги отображённой 4-КиБ страницы ядра (`set`/`clear`) и
/// инвалидирует её TLB на всех CPU. false — страница не отображена.
pub fn kernel_update_flags(virt: u64, set: u64, clear: u64) -> bool {
    let _guard = KERNEL_MAP_LOCK.lock();
    let Some(pt) = kernel_pt_of(virt) else { return false };
    let index = (virt >> 12) & 0x1FF;
    let value = read_entry(pt, index);
    if value & PRESENT == 0 {
        return false;
    }
    write_entry(pt, index, (value | set) & !clear);
    crate::tlb::invalidate(virt);
    true
}

/// PT ядра, покрывающая `virt` (без создания).
fn kernel_pt_of(virt: u64) -> Option<u64> {
    let mut table = kernel_pml4();
    for shift in [39u64, 30, 21] {
        let value = read_entry(table, (virt >> shift) & 0x1FF);
        if value & PRESENT == 0 || value & HUGE != 0 {
            return None;
        }
        table = value & ADDR_MASK;
    }
    Some(table)
}

/// WP3.1: существует ли таблица PT для 2-МиБ области `virt` (запись PD присутствует).
pub fn kernel_pt_present(virt: u64) -> bool {
    let _guard = KERNEL_MAP_LOCK.lock();
    kernel_pt_of(virt).is_some()
}

/// WP3.1: снимает ПУСТУЮ таблицу PT 2-МиБ области `virt` из PD ядра и
/// возвращает её фрейм (освобождает вызывающий). None — таблицы нет или в
/// ней остались отображения. `invlpg` сбрасывает и кэши структур страниц.
pub fn kernel_release_pt(virt: u64) -> Option<u64> {
    let _guard = KERNEL_MAP_LOCK.lock();
    let pdpt = read_entry(kernel_pml4(), (virt >> 39) & 0x1FF);
    if pdpt & PRESENT == 0 {
        return None;
    }
    let pd = read_entry(pdpt & ADDR_MASK, (virt >> 30) & 0x1FF);
    if pd & PRESENT == 0 || pd & HUGE != 0 {
        return None;
    }
    let pd = pd & ADDR_MASK;
    let pd_index = (virt >> 21) & 0x1FF;
    let pde = read_entry(pd, pd_index);
    if pde & PRESENT == 0 || pde & HUGE != 0 {
        return None;
    }
    let pt = pde & ADDR_MASK;
    if (0..512u64).any(|i| read_entry(pt, i) & PRESENT != 0) {
        return None;
    }
    write_entry(pd, pd_index, 0);
    crate::tlb::invalidate(virt);
    Some(pt)
}

/// Переключается на таблицы ядра (если активны другие).
pub fn activate_kernel_space() {
    let pml4 = kernel_pml4();
    if cpu::read_cr3() & ADDR_MASK != pml4 {
        // SAFETY: таблицы ядра отображают всё ядро, стеки и HHDM.
        unsafe { cpu::write_cr3(pml4) };
    }
}

/// Строит и активирует таблицы страниц ядра.
pub fn init(boot_info: &BootInfo) {
    let nx = nx();
    let pml4 = frame::alloc_zeroed().expect("out of memory for PML4");
    for index in 256..512 {
        let pdpt = frame::alloc_zeroed().expect("out of memory for kernel PDPT");
        write_entry(pml4, index, pdpt | PRESENT | WRITABLE);
    }

    // HHDM: RAM кэшируется, дыры (MMIO: LAPIC, IOAPIC, фреймбуфер) — нет.
    let mut phys = 0u64;
    while phys < boot_info.hhdm_size {
        let end = phys + SIZE_2M;
        let ram = memory_map(boot_info).any(|d| {
            let d_end = d.physical_start + d.number_of_pages * PAGE_SIZE;
            efi_memory_type::is_ram(d.ty) && d.physical_start < end && d_end > phys
        });
        let mut f = PRESENT | WRITABLE | GLOBAL | nx;
        if !ram {
            f |= NO_CACHE | WRITE_THROUGH;
        }
        map_huge_2m(pml4, HHDM_BASE + phys, phys, f).expect("HHDM mapping failed");
        phys = end;
    }

    // Образ ядра с правами секций.
    let start = &raw const __kernel_start as u64;
    let text_end = &raw const __text_end as u64;
    let rodata_end = &raw const __rodata_end as u64;
    let end = &raw const __kernel_end as u64;
    let mut va = start;
    while va < end {
        let pa = boot_info.kernel_phys_base + (va - boot_info.kernel_virt_base);
        let f = if va < text_end {
            PRESENT | GLOBAL
        } else if va < rodata_end {
            PRESENT | GLOBAL | nx
        } else {
            PRESENT | WRITABLE | GLOBAL | nx
        };
        map_in(pml4, va, pa, f).expect("kernel image mapping failed");
        va += PAGE_SIZE;
    }

    KERNEL_PML4.store(pml4, Ordering::Relaxed);
    // SAFETY: новые таблицы отображают текущий код (образ ядра), стек загрузки
    // (.bss ядра), HHDM (BootInfo, фреймбуфер, таблицы) — продолжение безопасно.
    unsafe { cpu::write_cr3(pml4) };
    cpu::enable_global_pages();
}

/// WP10.1: самотест SMAP на временном адресном пространстве: чтение страницы
/// пользователя ядром без STAC обязано дать #PF (перехватывается пробой), со
/// STAC — пройти. Вызывать до запуска планировщика: переключение задач
/// посреди пробы сменило бы CR3.
pub fn smap_self_test() -> Result<&'static str, &'static str> {
    if !cpu::has(Feature::Smap) {
        return Err("CPU has no SMAP (QEMU: -cpu qemu64,+smap)");
    }
    const VA: u64 = 0x0010_0000;
    let space = AddressSpace::new_user().map_err(|_| "out of memory")?;
    space.alloc_and_map(VA, PRESENT | USER | WRITABLE | nx()).map_err(|_| "out of memory")?;
    let irq = cpu::irq_save();
    let old = cpu::read_cr3();
    // SAFETY: новое пространство содержит общую с ядром верхнюю половину
    // (код, стек, HHDM); возвращаем исходный CR3 сразу после проб.
    unsafe { cpu::write_cr3(space.pml4()) };
    // SAFETY: проба перехватывает #PF (cpu::fixup_probe).
    let blocked = unsafe { cpu::probe_read(VA) } == 1;
    // SAFETY: см. выше; внутри окна STAC страница пользователя доступна.
    let allowed = cpu::with_user_access(|| unsafe { cpu::probe_read(VA) }) == 0;
    // SAFETY: исходные таблицы активного контекста.
    unsafe { cpu::write_cr3(old) };
    cpu::irq_restore(irq);
    drop(space);
    match (blocked, allowed) {
        (true, true) => Ok("SMAP: on (kernel read of a user page faults without stac, works with stac)"),
        (false, _) => Err("SMAP: kernel read a user page without stac"),
        (true, false) => Err("SMAP: user page unreadable even with stac"),
    }
}

/// Адресное пространство пользовательского процесса.
///
/// Нижняя половина принадлежит процессу; верхняя (256 записей PML4) общая с ядром.
pub struct AddressSpace {
    pml4: u64,
    /// 15.5 строка 3: сериализует правки таблиц между потоками одного
    /// пространства и zap при усечении файла из чужой задачи. Лист: под ним
    /// только таблицы/фреймы/TLB, диска и SCHED нет.
    lock: SpinLock<()>,
    /// Пространство разделяют потоки: правки прав обязаны сбрасывать TLB
    /// и на соседнем CPU, а не только локально.
    shared: AtomicBool,
    /// 15.5 строка 3: сериализует mmap/munmap/mprotect потоков (выбор
    /// адреса, VMA, PTE — одна операция). Mutex уступает CPU; порядок:
    /// mm -> vfs -> scheduler -> lock таблиц. Zap mm не берёт.
    pub mm: crate::sync::Mutex<()>,
    /// Сериализует COW-копирование одной страницы потоками (без диска).
    pub cow: SpinLock<()>,
}

impl AddressSpace {
    /// Новое пустое пространство с отображённым ядром.
    ///
    /// 15.5 строка 17: возвращается сразу `Arc`, а объект строится в
    /// куче по полям. При 256 слотах каждый `SpinLock` — 16 КиБ MCS-
    /// узлов, и `AddressSpace` по значению (32 КиБ) переполнял стек
    /// ядра 64 КиБ на пути spawn (double fault в prepare_image).
    /// Пул MCS-узлов строки 16 уменьшит замки, но heap-конструкция
    /// останется корректной и без него.
    pub fn new_user() -> Result<Arc<Self>, MapError> {
        let mut space = Arc::<Self>::new_uninit();
        let pml4 = frame::alloc_zeroed().ok_or(MapError::OutOfMemory)?;
        let kernel = kernel_pml4();
        for index in 256..512 {
            write_entry(pml4, index, read_entry(kernel, index));
        }
        // SAFETY: Arc только что выделен и ни с кем не разделяется;
        // каждое поле пишется ровно один раз до assume_init, паникующих
        // операций между записями нет.
        unsafe {
            let raw = Arc::get_mut(&mut space).expect("fresh Arc is unique").as_mut_ptr();
            core::ptr::addr_of_mut!((*raw).pml4).write(pml4);
            core::ptr::addr_of_mut!((*raw).lock).write(SpinLock::new("address-space", ()));
            core::ptr::addr_of_mut!((*raw).shared).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*raw).mm).write(crate::sync::Mutex::new("mm", ()));
            core::ptr::addr_of_mut!((*raw).cow).write(SpinLock::new("cow", ()));
            Ok(space.assume_init())
        }
    }

    /// Физический адрес PML4 (значение для CR3).
    pub fn pml4(&self) -> u64 {
        self.pml4
    }

    fn is_active(&self) -> bool {
        cpu::read_cr3() & ADDR_MASK == self.pml4
    }

    /// Отображает страницу.
    pub fn map(&self, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
        self.map_inner(virt, phys, flags)
    }

    fn map_inner(&self, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
        let _guard = self.lock.lock();
        map_in(self.pml4, virt, phys, flags)?;
        // WP5.1: новый фрейм при отображении — счётчик = 1 (эксклюзивное владение)
        frame::set_ref(phys, 1);
        if self.is_active() {
            cpu::invlpg(virt);
        }
        Ok(())
    }

    /// WP11.1.3: отображает свежую обнулённую страницу в пространство,
    /// разделяемое потоками (`Arc<AddressSpace>`, `&mut` недоступен).
    /// Только для диапазонов, чьё выделение сериализует вызывающий
    /// (блок TLS нового потока при `clone`: VA выдаёт замок состояния TLS,
    /// диапазон приватно принадлежит одному потоку, чужие потоки его не
    /// трогают). Общий путь `mmap`/`load_so` по-прежнему требует
    /// эксклюзивного пространства.
    pub fn alloc_and_map_shared(&self, virt: u64, flags: u64) -> Result<u64, MapError> {
        let phys = frame::alloc_zeroed().ok_or(MapError::OutOfMemory)?;
        if let Err(e) = self.map_inner(virt, phys, flags) {
            frame::free(phys);
            return Err(e);
        }
        Ok(phys)
    }

    /// Дополнительная PTE для живой файловой страницы. Начальный
    /// счётчик принадлежит FilePage, перезаписывать его через map нельзя.
    pub fn map_shared(&self, virt: u64, page: &crate::vfs::mapped::FilePage, flags: u64) -> Result<(), MapError> {
        let _guard = self.lock.lock();
        map_in(self.pml4, virt, page.phys, flags)?;
        frame::ref_inc(page.phys);
        if self.is_active() {
            cpu::invlpg(virt);
        }
        Ok(())
    }

    /// WP5.1: заменяет отображение существующей страницы (для COW fault handler).
    /// Перезаписывает PTE без ошибки AlreadyMapped; старый фрейм НЕ освобождает
    /// (вызывающий сам управляет счётчиком). `&self`: фолт может прийти в
    /// потоке разделяемого пространства (15.5/2, раньше здесь была паника
    /// Arc::get_mut); таблицы сериализует замок пространства (строка 3).
    pub fn remap(&self, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
        let _guard = self.lock.lock();
        let pdpt = next_table(self.pml4, (virt >> 39) & 0x1FF, true)?;
        let pd = next_table(pdpt, (virt >> 30) & 0x1FF, true)?;
        let pt = next_table(pd, (virt >> 21) & 0x1FF, true)?;
        let index = (virt >> 12) & 0x1FF;
        write_entry(pt, index, (phys & ADDR_MASK) | flags | PRESENT);
        frame::set_ref(phys, 1);
        // 15.5/2+3: другой поток того же пространства на другом CPU мог
        // закэшировать старую PTE — нужен shootdown, не локальный invlpg.
        if self.is_active() || self.shared.load(Ordering::Acquire) {
            crate::tlb::invalidate(virt);
        }
        Ok(())
    }

    /// Выделяет обнулённый фрейм и отображает его по `virt`.
    pub fn alloc_and_map(&self, virt: u64, flags: u64) -> Result<u64, MapError> {
        let phys = frame::alloc_zeroed().ok_or(MapError::OutOfMemory)?;
        if let Err(e) = self.map(virt, phys, flags) {
            frame::free(phys);
            return Err(e);
        }
        Ok(phys)
    }

    /// Меняет флаги отображённой 4-КиБ страницы: ставит `set`, снимает `clear`.
    /// `&self` по той же причине, что и `remap`: demand-фолт потока.
    pub fn update_flags(&self, virt: u64, set: u64, clear: u64) -> bool {
        let _guard = self.lock.lock();
        let mut table = self.pml4;
        for shift in [39u64, 30, 21] {
            let value = read_entry(table, (virt >> shift) & 0x1FF);
            if value & PRESENT == 0 || value & HUGE != 0 {
                return false;
            }
            table = value & ADDR_MASK;
        }
        let index = (virt >> 12) & 0x1FF;
        let value = read_entry(table, index);
        if value & PRESENT == 0 {
            return false;
        }
        write_entry(table, index, (value | set) & !clear);
        if self.is_active() || self.shared.load(Ordering::Acquire) {
            crate::tlb::invalidate(virt);
        }
        true
    }

    /// Снимает страницу и освобождает фрейм (WP5.1: через free_cow — если счётчик > 1,
    /// физически не освобождает, только уменьшает ссылку).
    pub fn unmap(&self, virt: u64) -> Option<u64> {
        self.unmap_inner(virt)
    }

    /// WP11.1.3: снимает страницу разделяемого пространства — парный к
    /// [`AddressSpace::alloc_and_map_shared`] путь освобождения блока TLS
    /// завершившегося потока. TLB сбрасывается на всех CPU до возврата
    /// фрейма аллокатору, как в обычном `unmap`.
    pub fn unmap_shared(&self, virt: u64) -> Option<u64> {
        self.unmap_inner(virt)
    }

    fn unmap_inner(&self, virt: u64) -> Option<u64> {
        let _guard = self.lock.lock();
        let phys = unmap_in(self.pml4, virt)?;
        if self.is_active() || self.shared.load(Ordering::Acquire) {
            crate::tlb::invalidate(virt);
        }
        frame::free_cow(phys);
        Some(phys)
    }

    /// WP5.7: освобождает пустые таблицы PT/PD/PDPT после munmap.
    /// Вызывается после снятия всех страниц диапазона — возвращает фреймы таблиц,
    /// которые стали полностью пустыми (все 512 записей = 0).
    pub fn free_empty_tables(&self, start: u64, end: u64) {
        let _guard = self.lock.lock();
        let page = 0x20_0000u64; // 2 MiB — размер, покрываемый одной PT
        let mut addr = crate::memory::align_down(start, page);
        while addr < end {
            if addr >= 0x0000_8000_0000_0000 {
                break; // верхняя половина — ядро, не трогаем
            }
            // Спускаемся: PML4 -> PDPT -> PD -> PT
            let l4_idx = (addr >> 39) & 0x1FF;
            let l4 = read_entry(self.pml4, l4_idx);
            if l4 & PRESENT == 0 {
                addr += page;
                continue;
            }
            let pdpt = l4 & ADDR_MASK;
            let l3_idx = (addr >> 30) & 0x1FF;
            let l3 = read_entry(pdpt, l3_idx);
            if l3 & PRESENT == 0 || l3 & HUGE != 0 {
                addr += page;
                continue;
            }
            let pd = l3 & ADDR_MASK;
            let l2_idx = (addr >> 21) & 0x1FF;
            let l2 = read_entry(pd, l2_idx);
            if l2 & PRESENT == 0 || l2 & HUGE != 0 {
                addr += page;
                continue;
            }
            let pt = l2 & ADDR_MASK;
            // Проверяем, пуста ли PT
            if (0..512u64).any(|i| read_entry(pt, i) & PRESENT != 0) {
                addr += page;
                continue;
            }
            // PT пуста — снимаем её из PD и освобождаем
            write_entry(pd, l2_idx, 0);
            if self.is_active() || self.shared.load(Ordering::Acquire) {
                crate::tlb::invalidate(addr);
            }
            frame::free(pt);
            // Проверяем, пуста ли PD после снятия PT
            if (0..512u64).any(|i| read_entry(pd, i) & PRESENT != 0) {
                addr += page;
                continue;
            }
            write_entry(pdpt, l3_idx, 0);
            if self.is_active() || self.shared.load(Ordering::Acquire) {
                crate::tlb::invalidate(addr);
            }
            frame::free(pd);
            // Проверяем, пуста ли PDPT
            if (0..512u64).any(|i| read_entry(pdpt, i) & PRESENT != 0) {
                addr += page;
                continue;
            }
            write_entry(self.pml4, l4_idx, 0);
            if self.is_active() || self.shared.load(Ordering::Acquire) {
                crate::tlb::invalidate(addr);
            }
            frame::free(pdpt);
            addr += page;
        }
    }

    /// WP5.2: выделяет и отображает обнулённый фрейм по `virt` (demand paging).
    /// Если страница уже отображена — возвращает false (уже есть, другая ошибка).
    pub fn demand_page(&self, virt: u64, flags: u64) -> bool {
        // Фрейм выделяется ДО отображения: раньше при отказе аллокатора
        // `unwrap_or(0)` отображался нулевой фрейм вместо отказа.
        let Some(phys) = frame::alloc_zeroed() else { return false };
        match self.map_inner(virt, phys, flags) {
            Ok(()) => {
                if self.is_active() {
                    crate::tlb::invalidate(virt);
                }
                true
            }
            Err(_) => {
                // 15.5/2: при AlreadyMapped (гонка потоков одного
                // пространства) фрейм раньше утекал — он никуда не
                // отображён, освобождаем при любой ошибке.
                frame::free(phys);
                false
            }
        }
    }

    /// Перевод адреса в этом пространстве.
    pub fn translate(&self, virt: u64) -> Option<(u64, u64)> {
        let _guard = self.lock.lock();
        translate_in(self.pml4, virt)
    }

    /// Отмечает пространство разделяемым потоками (clone).
    pub fn mark_shared(&self) {
        self.shared.store(true, Ordering::Release);
    }

    /// 15.5 строка 3: снимает PTE из чужой задачи (zap за EOF при
    /// усечении): TLB сбрасывается безусловно — пространство может быть
    /// активно на соседнем CPU, а не на этом.
    pub fn unmap_remote(&self, virt: u64) -> Option<u64> {
        let _guard = self.lock.lock();
        let phys = unmap_in(self.pml4, virt)?;
        crate::tlb::invalidate(virt);
        frame::free_cow(phys);
        Some(phys)
    }

    /// Обходит все пользовательские листовые записи: f(virt, entry).
    fn for_each_user_page(&self, mut f: impl FnMut(u64, u64)) {
        let _guard = self.lock.lock();
        for i in 0..256u64 {
            let l4 = read_entry(self.pml4, i);
            if l4 & PRESENT == 0 {
                continue;
            }
            let pdpt = l4 & ADDR_MASK;
            for j in 0..512u64 {
                let l3 = read_entry(pdpt, j);
                if l3 & PRESENT == 0 || l3 & HUGE != 0 {
                    continue;
                }
                let pd = l3 & ADDR_MASK;
                for k in 0..512u64 {
                    let l2 = read_entry(pd, k);
                    if l2 & PRESENT == 0 || l2 & HUGE != 0 {
                        continue;
                    }
                    let pt = l2 & ADDR_MASK;
                    for l in 0..512u64 {
                        let l1 = read_entry(pt, l);
                        if l1 & PRESENT != 0 {
                            f((i << 39) | (j << 30) | (k << 21) | (l << 12), l1);
                        }
                    }
                }
            }
        }
    }

    /// Число отображённых пользовательских страниц.
    pub fn user_pages(&self) -> usize {
        let mut count = 0;
        self.for_each_user_page(|_, _| count += 1);
        count
    }

    /// WP5.1: COW-клон — страницы родителя и потомка разделяются (read-only + COW),
    /// счётчик ссылок на каждый фрейм = 2. При записи возникает #PF, ядро выделяет
    /// новый фрейм, копирует данные и обновляет PTE.
    ///
    /// WP5.4: страницы внутри shared-VMA (`is_shared(virt) == true`) не делаются
    /// COW — они остаются WRITABLE и разделяются напрямую (ref_inc), чтобы запись
    /// видна в обоих процессах.
    ///
    /// WP5.1-fix: страницы, уже бывшие только для чтения (RELRO, `mprotect`),
    /// НЕ получают бит COW — они разделяются RO, и запись в них по-прежнему
    /// даёт `SIGSEGV`. Раньше COW ставился всем, и потомок мог писать в RO-страницу.
    /// WP5.1-fix: PTE родителя тоже переводятся в read-only + COW, иначе запись
    /// родителя шла в общий фрейм и была видна потомку (изоляция нарушалась).
    pub fn clone_cow(&self, is_shared: impl Fn(u64) -> bool) -> Result<Arc<AddressSpace>, MapError> {
        use crate::memory::frame;
        let child = AddressSpace::new_user()?;
        let mut result = Ok(());
        self.for_each_user_page(|virt, entry| {
            if result.is_err() {
                return;
            }
            let phys = entry & ADDR_MASK;
            let flags = if is_shared(virt) {
                // WP5.4: общая страница — сохраняем права целиком (WRITABLE),
                // счётчик += 1: запись видна в обоих пространствах.
                entry & !ADDR_MASK & !(ACCESSED | DIRTY)
            } else if entry & WRITABLE == 0 {
                // WP5.1-fix: уже RO — разделяем как есть, COW не ставим.
                entry & !ADDR_MASK & !(ACCESSED | DIRTY)
            } else {
                // WP5.1: приватная — read-only + COW (отдельный бит COW в PTE).
                entry & !ADDR_MASK & !WRITABLE & !(ACCESSED | DIRTY) | ACCESSED | COW
            };
            if let Err(e) = map_in(child.pml4, virt, phys, flags) {
                result = Err(e);
                return;
            }
            frame::ref_inc(phys);
            // WP5.1-fix: родитель тоже обязан стать read-only + COW для страниц,
            // которые мы только что сделали COW (иначе его запись шла бы мимо).
            if flags & COW != 0 {
                self.set_cow_flags(virt, flags, phys);
            }
        });
        result.map(|_| child)
    }

    /// WP5.1: переписывает PTE родителя на границе COW-клона: read-only + COW.
    /// Сбрасывает TLB для адреса (страница могла быть writable в кэше TLB).
    fn set_cow_flags(&self, virt: u64, flags: u64, phys: u64) {
        let mut table = self.pml4;
        for shift in [39u64, 30, 21] {
            let value = read_entry(table, (virt >> shift) & 0x1FF);
            if value & PRESENT == 0 || value & HUGE != 0 {
                return;
            }
            table = value & ADDR_MASK;
        }
        let index = (virt >> 12) & 0x1FF;
        write_entry(table, index, (phys & ADDR_MASK) | flags | PRESENT);
        if self.is_active() {
            // 15.5/2: поток родителя на другом CPU с writable TLB-записью
            // писал бы в общий фрейм мимо COW — shootdown обязателен.
            crate::tlb::invalidate(virt);
        }
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        if self.is_active() {
            activate_kernel_space();
        }
        for i in 0..256u64 {
            let l4 = read_entry(self.pml4, i);
            if l4 & PRESENT == 0 {
                continue;
            }
            let pdpt = l4 & ADDR_MASK;
            for j in 0..512u64 {
                let l3 = read_entry(pdpt, j);
                if l3 & PRESENT == 0 || l3 & HUGE != 0 {
                    continue;
                }
                let pd = l3 & ADDR_MASK;
                for k in 0..512u64 {
                    let l2 = read_entry(pd, k);
                    if l2 & PRESENT == 0 || l2 & HUGE != 0 {
                        continue;
                    }
                    let pt = l2 & ADDR_MASK;
                    for l in 0..512u64 {
                        let l1 = read_entry(pt, l);
                        if l1 & PRESENT != 0 {
                            // WP5.1: используем free_cow — если счётчик > 1 (родитель
                            // ещё держит), физически не освобождаем.
                            frame::free_cow(l1 & ADDR_MASK);
                        }
                    }
                    frame::free(pt);
                }
                frame::free(pd);
            }
            frame::free(pdpt);
        }
        frame::free(self.pml4);
    }
}

/// Проверяет существующее загрузочное отображение UC для ядра, не переназначая страницы.
#[cfg(feature="wp87-exact")]
pub(crate) fn boot_uc_hhdm_window(phys: u64, len: u64) -> Option<u64> {
    let last = phys.checked_add(len.checked_sub(1)?)?;
    let pml4 = kernel_pml4();
    if pml4 == 0 || cpu::read_cr3() & ADDR_MASK != pml4
        || last >= crate::boot_info().hhdm_size || phys / SIZE_2M != last / SIZE_2M
    {
        return None;
    }
    let safe_type = super::memory_map(crate::boot_info()).all(|d| {
        let Some(end) = d.number_of_pages.checked_mul(PAGE_SIZE)
            .and_then(|size| d.physical_start.checked_add(size)) else { return false };
        if d.physical_start > last || end <= phys { return true; }
        // Перекрытия с описанными диапазонами допустимы только для явного MMIO,
        // но не для RAM или неизвестного резерва. Для фиксированного блока ПК допустим пробел.
        d.ty == efi_memory_type::MMIO
    });
    let virt = HHDM_BASE.checked_add(phys)?;
    if !safe_type { return None; }
    let pml4e = read_entry(pml4, (virt >> 39) & 0x1ff);
    if pml4e & (PRESENT|WRITABLE) != PRESENT|WRITABLE { return None; }
    let pdpte = read_entry(pml4e & ADDR_MASK, (virt >> 30) & 0x1ff);
    if pdpte & (PRESENT|WRITABLE) != PRESENT|WRITABLE || pdpte & HUGE != 0 { return None; }
    let leaf = read_entry(pdpte & ADDR_MASK, (virt >> 21) & 0x1ff);
    let required = PRESENT | WRITABLE | HUGE | NO_CACHE | WRITE_THROUGH;
    const HUGE_PAT: u64 = 1 << 12;
    if leaf & (required | USER | HUGE_PAT) != required
        || (leaf & ADDR_MASK & !(SIZE_2M - 1)) + (virt & (SIZE_2M - 1)) != phys
        || cpu::cpuid(1, 0).edx & (1 << 16) == 0
    {
        return None;
    }
    // SAFETY: CPUID.1 EDX[16] подтвердил наличие IA32_PAT; MSR только читаем.
    let pat = unsafe { cpu::rdmsr(0x277) };
    // Стандартный селектор PAT 3 (PAT=0, PCD=PWT=1) должен задавать именно строгий UC.
    ((pat >> 24) & 0xff == 0).then_some(virt)
}
