//! WP3.1: загружаемые модули ядра (LKM).
//!
//! Модуль — позиционно-независимый ET_DYN (`.ko`), собранный под
//! `x86_64-unknown-none` (soft-float, без red zone — те же ограничения, что у
//! ядра; Makefile дополнительно отвергает модули с SSE-инструкциями).
//! Компоновку выполняет общий загрузчик [`crate::ld`] с целью [`KernelSpace`]:
//! страницы отображаются в таблицы ядра (видны во всех адресных пространствах,
//! без бита USER, W^X, RELRO), а неопределённые символы модуля разрешаются по
//! таблице экспортов ядра [`KERNEL_EXPORTS`].
//!
//! Раскладка: область `MODULE_REGION` (`0xFFFF_D000_0000_0000`) поделена на
//! слоты по 2 МиБ; модуль занимает один слот, т.е. ровно одну таблицу PT.
//! PD области создаётся при загрузке системы ([`init`]) и общая для всех
//! слотов, а PT слота освобождается при выгрузке вместе со всеми страницами —
//! выгрузка не оставляет ни фреймов, ни таблиц (проверяется и печатается).
//!
//! Жизненный цикл: `insmod` → компоновка → `cos_module_init() -> i32`
//! (0 — успех, иначе откат); `rmmod` → `cos_module_exit()` (если есть) →
//! снятие страниц и PT. Вызов функции модуля из ядра (`modcall`) и live-патч
//! на код модуля (WP3.2) держат счётчик пользователей — такой модуль выгрузить
//! нельзя (EBUSY).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::sys::errno;

use crate::ld::{self, LinkTarget, LoadedSo};
use crate::memory::paging::{self, flags};
use crate::memory::{PAGE_SIZE, frame};
use crate::sync::SpinLock;
use crate::vfs;

#[cfg(feature = "wp94-module-heap")]
#[path = "lkm/heap_owner.rs"]
mod heap_owner;

/// Начало области модулей (между кучей 0xFFFF_C000… и стеками 0xFFFF_E000…).
pub const MODULE_REGION: u64 = 0xFFFF_D000_0000_0000;
/// Слот модуля: 2 МиБ = одна таблица PT.
const SLOT_SIZE: u64 = 0x20_0000;
/// Предел числа одновременно загруженных модулей.
const MAX_MODULES: usize = 8;

/// Экспорт ядра для модулей: имя символа и адрес.
pub struct KernelExport {
    pub name: &'static str,
    pub addr: *const (),
}

// SAFETY: таблица неизменяема; адреса — функции ядра, не данные.
unsafe impl Sync for KernelExport {}

/// Таблица экспортов ядра (ABI модулей: только `extern "C"`).
pub static KERNEL_EXPORTS: [KernelExport; 3] = [
    KernelExport { name: "cos_log", addr: export_log as *const () },
    KernelExport { name: "cos_log_u64", addr: export_log_u64 as *const () },
    KernelExport { name: "cos_uptime_ms", addr: export_uptime_ms as *const () },
];

/// Строка из памяти модуля (модуль — доверенный код ядра; длина ограничена).
fn module_str<'a>(ptr: *const u8, len: usize) -> &'a str {
    if ptr.is_null() || len > 1024 {
        return "<bad string>";
    }
    // SAFETY: модуль передаёт указатель на строку в своём образе (отображён,
    // пока модуль загружен); длина ограничена выше.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
    core::str::from_utf8(bytes).unwrap_or("<invalid utf-8>")
}

/// `cos_log(ptr, len)`: печать строки модуля в консоль.
extern "C" fn export_log(ptr: *const u8, len: usize) {
    crate::println!("{}", module_str(ptr, len));
}

/// `cos_log_u64(ptr, len, value)`: печать строки и числа (модуль без core::fmt).
extern "C" fn export_log_u64(ptr: *const u8, len: usize, value: u64) {
    crate::println!("{}{}", module_str(ptr, len), value);
}

/// `cos_uptime_ms()`: миллисекунды с загрузки.
extern "C" fn export_uptime_ms() -> u64 {
    crate::time::uptime_ms()
}

/// Адрес экспорта ядра по имени.
fn kernel_export(name: &[u8]) -> Option<u64> {
    KERNEL_EXPORTS.iter().find(|e| e.name.as_bytes() == name).map(|e| e.addr as u64)
}

/// Фреймов во владении всех модулей (страницы образов + таблицы PT).
static MODULE_FRAMES: AtomicU64 = AtomicU64::new(0);

/// Цель компоновки «ядро»: глобальные страницы супервизора в таблицах ядра.
struct KernelSpace;

impl LinkTarget for KernelSpace {
    fn page_flags(&self, writable: bool, executable: bool) -> u64 {
        let mut f = flags::PRESENT | flags::GLOBAL;
        if writable {
            f |= flags::WRITABLE;
        }
        if !executable {
            f |= paging::nx();
        }
        f
    }

    fn phys(&self, virt: u64) -> Option<u64> {
        paging::translate_in(paging::kernel_pml4(), virt).map(|(phys, _)| phys)
    }

    fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64> {
        let phys = frame::alloc_zeroed().ok_or(errno::ENOMEM)?;
        if paging::kernel_map(virt, phys, flags).is_err() {
            frame::free(phys);
            return Err(errno::ENOMEM);
        }
        MODULE_FRAMES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool {
        paging::kernel_update_flags(virt, set, clear)
    }

    fn unmap_free(&mut self, virt: u64) {
        if let Some(phys) = paging::kernel_unmap(virt) {
            frame::free(phys);
            MODULE_FRAMES.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Загруженный модуль.
struct Module {
    name: String,
    so: LoadedSo,
    /// Фреймов во владении: страницы образа + таблица PT слота.
    frames: u64,
    /// Ядерных символов разрешено при компоновке.
    imports: u32,
    exit: Option<u64>,
    #[cfg(feature = "wp94-module-heap")]
    owned: Option<heap_owner::Owned>,
    /// Активные вызовы из ядра (`modcall`): пока > 0, выгрузка запрещена.
    users: u32,
}

enum Slot {
    Free,
    /// Идёт загрузка или выгрузка (слот занят, модуль не виден).
    Busy {
        #[cfg(feature = "wp94-module-heap")]
        name: String,
    },
    Live(Module),
}

fn busy(name: &str) -> Slot {
    #[cfg(not(feature = "wp94-module-heap"))]
    let _ = name;
    Slot::Busy {
        #[cfg(feature = "wp94-module-heap")]
        name: String::from(name),
    }
}

fn reserved_name(slot: &Slot, name: &str) -> bool {
    match slot {
        Slot::Live(m) => m.name == name,
        #[cfg(feature = "wp94-module-heap")]
        Slot::Busy { name: reserved } => reserved == name,
        _ => false,
    }
}

static SLOTS: SpinLock<[Slot; MAX_MODULES]> = SpinLock::new("lkm", [const { Slot::Free }; MAX_MODULES]);

fn slot_base(slot: usize) -> u64 {
    MODULE_REGION + slot as u64 * SLOT_SIZE
}

/// Ошибка с пояснением для оболочки.
pub struct LkmError {
    pub code: i64,
    pub detail: String,
    #[cfg(feature = "wp94-module-heap")]
    pub slot_retained: bool,
}

impl LkmError {
    fn with_detail(code: i64, detail: String) -> Self {
        Self {
            code,
            detail,
            #[cfg(feature = "wp94-module-heap")]
            slot_retained: false,
        }
    }

    #[cfg(feature = "wp94-module-heap")]
    fn retained(detail: String) -> Self {
        Self { code: errno::EBUSY, detail, slot_retained: true }
    }
}

impl From<i64> for LkmError {
    fn from(code: i64) -> Self {
        Self::with_detail(code, String::new())
    }
}

/// Сведения о модуле (insmod/lsmod).
pub struct ModInfo {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub pages: u64,
    pub relocs: u64,
    pub relro_pages: u64,
    pub imports: u32,
    pub users: u32,
    #[cfg(feature = "wp94-module-heap")]
    pub heap_bytes: Option<usize>,
}

impl ModInfo {
    fn of(m: &Module) -> Self {
        ModInfo {
            name: m.name.clone(),
            start: m.so.start,
            end: m.so.end,
            pages: m.so.pages,
            relocs: m.so.relocs,
            relro_pages: m.so.relro_pages,
            imports: m.imports,
            users: m.users,
            #[cfg(feature = "wp94-module-heap")]
            heap_bytes: None,
        }
    }
}

/// Итог выгрузки.
pub struct UnloadInfo {
    pub pages: u64,
    pub tables: u64,
    pub leaked: u64,
    #[cfg(feature = "wp94-module-heap")]
    pub reclaimed_heap_bytes: Option<usize>,
    /// В слоте не осталось ни отображений, ни таблицы PT.
    pub slot_clear: bool,
}

/// Готовит область модулей: PD создаётся один раз и общая для всех слотов.
/// Возвращает (начало области, число слотов, число экспортов).
pub fn init() -> Result<(u64, usize, usize), &'static str> {
    paging::kernel_prepare_pd(MODULE_REGION).map_err(|_| "out of memory for the module PD")?;
    Ok((MODULE_REGION, MAX_MODULES, KERNEL_EXPORTS.len()))
}

/// Фреймов во владении модулей сейчас.
pub fn frames_in_use() -> u64 {
    MODULE_FRAMES.load(Ordering::Relaxed)
}

/// Имя модуля: последний компонент пути без расширения `.ko`.
fn module_name(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    String::from(base.strip_suffix(".ko").unwrap_or(base))
}

/// Снимает все страницы образа; возвращает число освобождённых фреймов.
fn unmap_image(start: u64, end: u64) -> u64 {
    let mut freed = 0;
    let mut page = start;
    while page < end {
        if KernelSpace.phys(page).is_some() {
            KernelSpace.unmap_free(page);
            freed += 1;
        }
        page += PAGE_SIZE;
    }
    freed
}

/// Освобождает PT слота (если есть). Возвращает 1, если таблица освобождена.
fn release_table(slot: usize) -> u64 {
    match paging::kernel_release_pt(slot_base(slot)) {
        Some(pt) => {
            frame::free(pt);
            MODULE_FRAMES.fetch_sub(1, Ordering::Relaxed);
            1
        }
        None => 0,
    }
}

/// insmod: загружает модуль `path` (диск читается до захвата замков).
pub fn load(cwd: &str, path: &str) -> Result<ModInfo, LkmError> {
    let abs = vfs::resolve(cwd, path);
    let name = module_name(&abs);
    let data = vfs::read_all("/", &abs)?;
    let slot = {
        let mut slots = SLOTS.lock();
        if slots.iter().any(|s| reserved_name(s, &name)) {
            return Err(LkmError::with_detail(errno::EEXIST, format!("module '{}' is already loaded", name)));
        }
        let i = slots.iter().position(|s| matches!(s, Slot::Free)).ok_or(errno::ENOMEM)?;
        slots[i] = busy(&name);
        i
    };
    match link_and_init(&data, slot, name, &abs) {
        Ok(module) => {
            let info = ModInfo::of(&module);
            #[cfg(feature = "wp94-module-heap")]
            let info = with_heap_usage(info, module.owned);
            SLOTS.lock()[slot] = Slot::Live(module);
            Ok(info)
        }
        Err(e) => {
            #[cfg(feature = "wp94-module-heap")]
            if e.slot_retained {
                return Err(e);
            }
            SLOTS.lock()[slot] = Slot::Free;
            Err(e)
        }
    }
}

/// Компоновка в слот и вызов `cos_module_init`; при ошибке слот очищается.
fn link_and_init(data: &[u8], slot: usize, name: String, path: &str) -> Result<Module, LkmError> {
    let base = slot_base(slot);
    if paging::kernel_pt_present(base) {
        #[cfg(feature = "wp94-module-heap")]
        return Err(LkmError::retained(String::from("slot page table was not released")));
        #[cfg(not(feature = "wp94-module-heap"))]
        return Err(LkmError::with_detail(errno::EBUSY, String::from("slot page table was not released")));
    }
    let imports = Cell::new(0u32);
    let missing: RefCell<Option<String>> = RefCell::new(None);
    #[cfg(feature = "wp94-module-heap")]
    let imports_heap = Cell::new(false);
    #[cfg(feature = "wp94-module-heap")]
    let imports_legacy = Cell::new(false);
    let resolve = |sym: &[u8]| {
        #[cfg(feature = "wp94-module-heap")]
        if let Some(addr) = heap_owner::export(sym) {
            imports_heap.set(true);
            imports.set(imports.get() + 1);
            return Some(addr);
        }
        match kernel_export(sym) {
            Some(addr) => {
                #[cfg(feature = "wp94-module-heap")]
                imports_legacy.set(true);
                imports.set(imports.get() + 1);
                Some(addr)
            }
            None => {
                *missing.borrow_mut() = Some(String::from_utf8_lossy(sym).into_owned());
                None
            }
        }
    };
    let linked = ld::link_image(
        data,
        &mut KernelSpace,
        |span| if span <= SLOT_SIZE { Ok(base) } else { Err(errno::EFBIG) },
        &resolve,
        path,
    );
    // PT слота выделил kernel_map при первом отображении: учитываем её как
    // фрейм модуля (до этого её в слоте не было — проверено выше).
    if paging::kernel_pt_present(base) {
        MODULE_FRAMES.fetch_add(1, Ordering::Relaxed);
    }
    let fail = |code: i64, detail: String| {
        // Страницы образа уже сняты (откат link_image) или снимаются здесь.
        #[cfg(feature = "wp94-heap-witness")]
        module_backing_before_unmap(slot, crate::memory::heap::ModuleWitnessBoundary::InitRollback);
        unmap_image(base, base + SLOT_SIZE);
        release_table(slot);
        Err(LkmError::with_detail(code, detail))
    };
    let so = match linked {
        Ok(so) => so,
        Err(code) => {
            let detail = match missing.borrow_mut().take() {
                Some(sym) => format!("unresolved symbol '{}'", sym),
                None => String::new(),
            };
            return fail(code, detail);
        }
    };
    #[cfg(feature = "wp94-module-heap")]
    match heap_owner::hooks(&so, imports_heap.get(), imports_legacy.get()) {
        Ok(Some(hooks)) => {
            let owned = match heap_owner::init(slot, hooks, &name) {
                Ok(owned) => owned,
                Err(e) if e.slot_retained => return Err(e),
                Err(e) => return fail(e.code, e.detail),
            };
            let frames = so.pages + 1;
            return Ok(Module {
                name, so, frames, imports: imports.get(), exit: None, users: 0, owned: Some(owned),
            });
        }
        Ok(None) => {}
        Err(e) => return fail(e.code, e.detail),
    }
    let Some(init) = ld::find_symbol(&KernelSpace, &so, b"cos_module_init") else {
        return fail(errno::ENOEXEC, String::from("no cos_module_init export"));
    };
    let exit = ld::find_symbol(&KernelSpace, &so, b"cos_module_exit");
    // SAFETY: `init` — экспорт модуля с ABI `extern "C" fn() -> i32` (контракт
    // модулей); образ отображён как код ядра (R+X) и скомпонован.
    let init_fn = unsafe { core::mem::transmute::<usize, extern "C" fn() -> i32>(init as usize) };
    let rc = init_fn();
    if rc != 0 {
        return fail(errno::EIO, format!("cos_module_init returned {}", rc));
    }
    let frames = so.pages + 1;
    Ok(Module {
        name, so, frames, imports: imports.get(), exit, users: 0,
        #[cfg(feature = "wp94-module-heap")]
        owned: None,
    })
}

/// rmmod: вызывает `cos_module_exit` и освобождает страницы и PT слота.
pub fn unload(name: &str) -> Result<UnloadInfo, LkmError> {
    let (slot, module) = {
        let mut slots = SLOTS.lock();
        let i = slots
            .iter()
            .position(|s| matches!(s, Slot::Live(m) if m.name == name))
            .ok_or_else(|| LkmError::with_detail(errno::ENOENT, format!("module '{}' is not loaded", name)))?;
        if let Slot::Live(m) = &slots[i]
            && m.users > 0
        {
            return Err(LkmError::with_detail(errno::EBUSY, format!("{} user(s): active calls or live patches", m.users)));
        }
        match core::mem::replace(&mut slots[i], busy(name)) {
            Slot::Live(m) => (i, m),
            _ => unreachable!("slot state checked under the lock"),
        }
    };
    #[cfg(feature = "wp94-module-heap")]
    let reclaimed_heap_bytes = match module.owned {
        None => None,
        Some(owned) => match heap_owner::exit(owned) {
            Ok(usage) => Some(usage.bytes),
            Err(e) => {
                if !e.slot_retained {
                    SLOTS.lock()[slot] = Slot::Live(module);
                }
                return Err(e);
            }
        },
    };
    if let Some(exit) = module.exit {
        // SAFETY: экспорт модуля с ABI `extern "C" fn()`; модуль ещё отображён.
        let exit_fn = unsafe { core::mem::transmute::<usize, extern "C" fn()>(exit as usize) };
        exit_fn();
    }
    #[cfg(feature = "wp94-heap-witness")]
    module_backing_before_unmap(slot, crate::memory::heap::ModuleWitnessBoundary::Unload);
    let pages = unmap_image(module.so.start, module.so.end);
    let tables = release_table(slot);
    let base = slot_base(slot);
    let mut slot_clear = !paging::kernel_pt_present(base);
    let mut page = base;
    while slot_clear && page < base + SLOT_SIZE {
        slot_clear = KernelSpace.phys(page).is_none();
        page += PAGE_SIZE;
    }
    SLOTS.lock()[slot] = Slot::Free;
    Ok(UnloadInfo {
        pages, tables, leaked: module.frames.saturating_sub(pages + tables), slot_clear,
        #[cfg(feature = "wp94-module-heap")]
        reclaimed_heap_bytes,
    })
}

#[cfg(feature = "wp94-heap-witness")]
fn module_backing_before_unmap(slot: usize, boundary: crate::memory::heap::ModuleWitnessBoundary) {
    // Записанный под HEAP снимок печатается после отпускания замка.
    if let Some(receipt) = crate::memory::heap::module_witness_before_unmap(slot, boundary) {
        receipt.emit();
    }
}

/// Закрепляет модуль и возвращает адрес его экспорта `symbol`: пока закреплён
/// (users > 0), выгрузка запрещена. Используют `modcall` и live patching (WP3.2).
pub fn pin(name: &str, symbol: &str) -> Result<u64, LkmError> {
    let mut slots = SLOTS.lock();
    let m = slots
        .iter_mut()
        .find_map(|s| match s {
            Slot::Live(m) if m.name == name => Some(m),
            _ => None,
        })
        .ok_or_else(|| LkmError::with_detail(errno::ENOENT, format!("module '{}' is not loaded", name)))?;
    #[cfg(feature = "wp94-module-heap")]
    if m.owned.is_some() {
        return Err(LkmError::with_detail(errno::EPERM, String::from("module-heap-v1 excludes legacy pinning/livepatch")));
    }
    let addr = ld::find_symbol(&KernelSpace, &m.so, symbol.as_bytes())
        .ok_or_else(|| LkmError::with_detail(errno::ESRCH, format!("no symbol '{}' in {}", symbol, name)))?;
    m.users += 1;
    Ok(addr)
}

/// Снимает одно закрепление модуля.
pub fn unpin(name: &str) {
    let mut slots = SLOTS.lock();
    if let Some(m) = slots.iter_mut().find_map(|s| match s {
        Slot::Live(m) if m.name == name => Some(m),
        _ => None,
    }) {
        #[cfg(feature = "wp94-module-heap")]
        if m.owned.is_some() {
            return;
        }
        m.users = m.users.saturating_sub(1);
    }
}

#[cfg(feature = "wp94-module-heap")]
struct HeapCall {
    slot: usize,
    owned: heap_owner::Owned,
    retain: bool,
}

#[cfg(feature = "wp94-module-heap")]
impl Drop for HeapCall {
    fn drop(&mut self) {
        if self.retain {
            return; // контракт вызова нарушен: образ и слот пока не освобождаем
        }
        if let Slot::Live(m) = &mut SLOTS.lock()[self.slot]
            && m.owned.is_some_and(|active| active.owner == self.owned.owner)
        {
            m.users = 0;
        }
    }
}

#[cfg(feature = "wp94-module-heap")]
fn acquire_heap_call(name: &str, symbol: &str) -> Result<Option<HeapCall>, LkmError> {
    let mut slots = SLOTS.lock();
    for (slot, entry) in slots.iter_mut().enumerate() {
        if let Slot::Live(m) = entry
            && m.name == name
        {
            let Some(owned) = m.owned else { return Ok(None); };
            if symbol != heap_owner::CALL {
                return Err(LkmError::with_detail(errno::ESRCH, String::from("module-heap-v1 only accepts its versioned call hook")));
            }
            if m.users != 0 {
                return Err(errno::EBUSY.into());
            }
            m.users = 1;
            return Ok(Some(HeapCall { slot, owned, retain: false }));
        }
    }
    Ok(None)
}

/// modcall: вызывает экспорт модуля `extern "C" fn() -> u64` (модуль закреплён на время вызова).
pub fn call(name: &str, symbol: &str) -> Result<u64, LkmError> {
    #[cfg(feature = "wp94-module-heap")]
    if let Some(mut call) = acquire_heap_call(name, symbol)? {
        let result = heap_owner::call(call.owned);
        call.retain = result.as_ref().is_err_and(|e| e.slot_retained);
        return result;
    }
    let addr = pin(name, symbol)?;
    // SAFETY: экспорт модуля с контрактом `extern "C" fn() -> u64`; пока
    // модуль закреплён, он не выгружается.
    let f = unsafe { core::mem::transmute::<usize, extern "C" fn() -> u64>(addr as usize) };
    let value = f();
    unpin(name);
    Ok(value)
}

#[cfg(feature = "wp94-module-heap")]
fn with_heap_usage(mut info: ModInfo, owned: Option<heap_owner::Owned>) -> ModInfo {
    info.heap_bytes = owned.and_then(|m| heap_owner::usage(m.owner).map(|u| u.bytes));
    info
}

/// lsmod: снимок загруженных модулей.
pub fn list() -> Vec<ModInfo> {
    #[cfg(feature = "wp94-module-heap")]
    {
        let snapshot: Vec<_> = SLOTS.lock().iter().filter_map(|s| match s {
            Slot::Live(m) => Some((ModInfo::of(m), m.owned)),
            _ => None,
        }).collect();
        // Перед чтением учёта отпускаем SLOTS. Если поколение поменяется
        // между снимками, байты нового модуля не попадут в старую строку.
        return snapshot.into_iter().map(|(info, owned)| with_heap_usage(info, owned)).collect();
    }
    #[cfg(not(feature = "wp94-module-heap"))]
    SLOTS
        .lock()
        .iter()
        .filter_map(|s| match s {
            Slot::Live(m) => Some(ModInfo::of(m)),
            _ => None,
        })
        .collect()
}
