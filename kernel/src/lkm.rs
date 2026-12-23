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

#[cfg(feature = "wp94-owner")]
mod wp94_owner;
#[cfg(feature = "wp94-owner")]
use abi::module_heap::Owner;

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
    #[cfg(feature = "wp94-owner")]
    owned: Option<(Owner, u64)>,
    #[cfg(feature = "wp94-scoped-alloc")]
    scoped: bool,
    /// Активные вызовы из ядра (`modcall`): пока > 0, выгрузка запрещена.
    users: u32,
}

enum Slot {
    Free,
    /// Идёт загрузка или выгрузка (слот занят, модуль не виден).
    #[cfg(not(feature = "wp94-owner"))]
    Busy,
    #[cfg(feature = "wp94-owner")]
    Busy(String),
    Live(Module),
}

static SLOTS: SpinLock<[Slot; MAX_MODULES]> = SpinLock::new("lkm", [const { Slot::Free }; MAX_MODULES]);

fn slot_base(slot: usize) -> u64 {
    MODULE_REGION + slot as u64 * SLOT_SIZE
}

/// Ошибка с пояснением для оболочки.
pub struct LkmError {
    pub code: i64,
    pub detail: String,
}

impl From<i64> for LkmError {
    fn from(code: i64) -> Self {
        LkmError { code, detail: String::new() }
    }
}

fn busy(name: &str) -> Slot {
    #[cfg(not(feature = "wp94-owner"))]
    { let _ = name; Slot::Busy }
    #[cfg(feature = "wp94-owner")]
    { Slot::Busy(String::from(name)) }
}

fn holds_name(slot: &Slot, name: &str) -> bool {
    match slot {
        Slot::Live(m) => m.name == name,
        #[cfg(feature = "wp94-owner")]
        Slot::Busy(claim) => claim == name,
        _ => false,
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
        }
    }
}

/// Итог выгрузки.
pub struct UnloadInfo {
    pub pages: u64,
    pub tables: u64,
    pub leaked: u64,
    /// В слоте не осталось ни отображений, ни таблицы PT.
    pub slot_clear: bool,
    #[cfg(feature = "wp94-scoped-alloc")]
    pub heap_leaked: Option<abi::module_heap::Usage>,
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
    let claim = busy(&name);
    let slot = {
        let mut slots = SLOTS.lock();
        if slots.iter().any(|s| holds_name(s, &name)) {
            return Err(LkmError { code: errno::EEXIST, detail: format!("module '{}' is already loaded", name) });
        }
        let i = slots.iter().position(|s| matches!(s, Slot::Free)).ok_or(errno::ENOMEM)?;
        slots[i] = claim;
        i
    };
    let result = link_and_init(&data, slot, name, &abs);
    #[cfg(feature = "wp94-owner")]
    let reusable = !wp94_owner::occupied(slot);
    #[cfg(not(feature = "wp94-owner"))]
    let reusable = true;
    let mut slots = SLOTS.lock();
    match result {
        Ok(module) => {
            let info = ModInfo::of(&module);
            slots[slot] = Slot::Live(module);
            Ok(info)
        }
        Err(e) => {
            if reusable { slots[slot] = Slot::Free; }
            Err(e)
        }
    }
}

/// Компоновка в слот и вызов `cos_module_init`; при ошибке слот очищается.
fn link_and_init(data: &[u8], slot: usize, name: String, path: &str) -> Result<Module, LkmError> {
    let base = slot_base(slot);
    if paging::kernel_pt_present(base) {
        return Err(LkmError { code: errno::EBUSY, detail: String::from("slot page table was not released") });
    }
    let imports = Cell::new(0u32);
    let missing: RefCell<Option<String>> = RefCell::new(None);
    let resolve = |sym: &[u8]| match kernel_export(sym) {
        Some(addr) => {
            imports.set(imports.get() + 1);
            Some(addr)
        }
        None => {
            *missing.borrow_mut() = Some(String::from_utf8_lossy(sym).into_owned());
            None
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
        unmap_image(base, base + SLOT_SIZE);
        release_table(slot);
        Err(LkmError { code, detail })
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
    #[cfg(feature = "wp94-owner")]
    let selected = match wp94_owner::hooks(&so, data) {
        Ok(v) => v,
        Err(e) => return fail(e.code, e.detail),
    };
    #[cfg(feature = "wp94-owner")]
    if let Some(h) = selected {
        #[cfg(feature = "wp94-scoped-alloc")]
        if h.scoped && name != wp94_owner::scoped::NAME {
            return fail(errno::ENOEXEC, String::from("scoped-v2 qualification fixture must retain its fixed module name"));
        }
        let owner = match wp94_owner::start(slot) {
            Ok(owner) => owner,
            Err(e) if wp94_owner::occupied(slot) => return Err(e),
            Err(e) => return fail(e.code, e.detail),
        };
        let legacy_v1_init = || {
            // SAFETY: local trusted module explicitly declared owner-v1, with
            // distinct global function hooks mapped supervisor RX by this loader.
            let init = unsafe { core::mem::transmute::<usize, extern "C" fn(u64) -> i32>(h.init as usize) };
            init(owner.word())
        };
        #[cfg(feature = "wp94-scoped-alloc")]
        let rc = if h.scoped {
            // SAFETY: this leased, not-yet-published module has its approved
            // exact embedded bytes and a validated synchronous v2 init hook.
            match unsafe { wp94_owner::scoped::init(owner, h.init) } {
                Ok(rc) => rc,
                Err(e @ wp94_owner::scoped::ScopeError::Poisoned) => return Err(wp94_owner::scope_error(e)),
                Err(e) => {
                    wp94_owner::exit(owner)?;
                    wp94_owner::reclaim(slot, owner)?;
                    let e = wp94_owner::scope_error(e);
                    return fail(e.code, e.detail);
                }
            }
        } else { legacy_v1_init() };
        #[cfg(not(feature = "wp94-scoped-alloc"))]
        let rc = legacy_v1_init();
        if rc != 0 {
            // Like legacy init failure, no exit hook. If lifecycle is uncertain
            // keep mappings and the reservation instead of reusing either.
            wp94_owner::exit(owner)?;
            let reclaimed = wp94_owner::reclaim(slot, owner)?;
            #[cfg(feature = "wp94-scoped-alloc")]
            if h.scoped {
                return fail(errno::EIO, format!(
                    "cos_module_init_scoped_v2 returned {}; reclaimed {} bytes in {} allocations",
                    rc, reclaimed.bytes, reclaimed.blocks));
            }
            let _ = reclaimed;
            return fail(errno::EIO, format!("cos_module_init_owned_v1 returned {}", rc));
        }
        wp94_owner::live(owner)?;
        let frames = so.pages + 1;
        return Ok(Module { name, so, frames, imports: imports.get(), exit: Some(h.exit),
                           users: 0, owned: Some((owner, h.call)),
                           #[cfg(feature = "wp94-scoped-alloc")] scoped: h.scoped, });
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
    Ok(Module { name, so, frames, imports: imports.get(), exit, users: 0,
                #[cfg(feature = "wp94-owner")] owned: None,
                #[cfg(feature = "wp94-scoped-alloc")] scoped: false, })
}

/// rmmod: вызывает `cos_module_exit` и освобождает страницы и PT слота.
pub fn unload(name: &str) -> Result<UnloadInfo, LkmError> {
    // Sample before SLOTS::lock saves/disables IF. An unsupported caller must
    // not mark the only qualification instance busy before declining exit.
    #[cfg(feature = "wp94-scoped-alloc")]
    let scoped_exit_allowed = crate::arch::cpu::interrupts_enabled();
    let claim = busy(name);
    let (slot, module) = {
        let mut slots = SLOTS.lock();
        let i = slots
            .iter()
            .position(|s| matches!(s, Slot::Live(m) if m.name == name))
            .ok_or(LkmError { code: errno::ENOENT, detail: format!("module '{}' is not loaded", name) })?;
        if let Slot::Live(m) = &slots[i]
            && m.users > 0
        {
            return Err(LkmError { code: errno::EBUSY, detail: format!("{} user(s): active calls or live patches", m.users) });
        }
        #[cfg(feature = "wp94-scoped-alloc")]
        if matches!(&slots[i], Slot::Live(m) if m.scoped) && !scoped_exit_allowed {
            return Err(wp94_owner::scope_error(wp94_owner::scoped::ScopeError::Rejected));
        }
        match core::mem::replace(&mut slots[i], claim) {
            Slot::Live(m) => (i, m),
            _ => unreachable!("slot state checked under the lock"),
        }
    };
    #[cfg(feature = "wp94-owner")]
    let owned_exit = module.owned.map(|(owner, _)| owner);
    #[cfg(feature = "wp94-scoped-alloc")]
    let mut heap_leaked = None;
    #[cfg(feature = "wp94-owner")]
    if let Some(owner) = owned_exit {
        wp94_owner::exit(owner)?;
        let addr = module.exit.ok_or(LkmError { code: errno::ENOEXEC, detail: String::from("owner-v1 exit missing; slot retained") })?;
        #[cfg(feature = "wp94-scoped-alloc")]
        let scoped = module.scoped;
        #[cfg(not(feature = "wp94-scoped-alloc"))]
        let scoped = false;
        if !scoped {
            // SAFETY: validated v1 hook remains mapped after all calls have left.
            let exit = unsafe { core::mem::transmute::<usize, extern "C" fn(u64)>(addr as usize) };
            exit(owner.word());
        }
        #[cfg(feature = "wp94-scoped-alloc")]
        if scoped {
            // SAFETY: this exact v2 fixture remains mapped with no users and
            // has entered owner exit. Alloc is denied; free is still allowed.
            unsafe { wp94_owner::scoped::exit(owner, addr) }.map_err(wp94_owner::scope_error)?;
        }
        let reclaimed = wp94_owner::reclaim(slot, owner)?;
        #[cfg(feature = "wp94-scoped-alloc")]
        if scoped { heap_leaked = Some(reclaimed); }
        let _ = reclaimed;
    }
    #[cfg(feature = "wp94-owner")]
    let call_legacy_exit = owned_exit.is_none();
    #[cfg(not(feature = "wp94-owner"))]
    let call_legacy_exit = true;
    if call_legacy_exit && let Some(exit) = module.exit {
        // SAFETY: экспорт модуля с ABI `extern "C" fn()`; модуль ещё отображён.
        let exit_fn = unsafe { core::mem::transmute::<usize, extern "C" fn()>(exit as usize) };
        exit_fn();
    }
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
    Ok(UnloadInfo { pages, tables, leaked: module.frames.saturating_sub(pages + tables), slot_clear,
                    #[cfg(feature = "wp94-scoped-alloc")] heap_leaked })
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
        .ok_or(LkmError { code: errno::ENOENT, detail: format!("module '{}' is not loaded", name) })?;
    #[cfg(feature = "wp94-owner")]
    if m.owned.is_some() {
        return Err(LkmError { code: errno::EPERM, detail: String::from("owner-v1 exports require a sanctioned owner call") });
    }
    let addr = ld::find_symbol(&KernelSpace, &m.so, symbol.as_bytes())
        .ok_or(LkmError { code: errno::ESRCH, detail: format!("no symbol '{}' in {}", symbol, name) })?;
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
        #[cfg(feature = "wp94-owner")]
        if m.owned.is_some() { return; }
        m.users = m.users.saturating_sub(1);
    }
}

#[cfg(feature = "wp94-owner")]
struct OwnedCall {
    slot: usize, owner: Owner, address: u64,
    #[cfg(feature = "wp94-scoped-alloc")] scoped: bool,
}

#[cfg(feature = "wp94-owner")]
impl Drop for OwnedCall {
    fn drop(&mut self) {
        let mut slots = SLOTS.lock();
        if let Slot::Live(module) = &mut slots[self.slot]
            && module.owned.is_some_and(|(owner, _)| owner == self.owner)
        {
            module.users -= 1;
        }
    }
}

#[cfg(feature = "wp94-owner")]
fn acquire_owned(name: &str) -> Result<OwnedCall, LkmError> {
    let mut slots = SLOTS.lock();
    let (slot, module) = slots.iter_mut().enumerate().find_map(|(slot, entry)| match entry {
        Slot::Live(module) if module.name == name => Some((slot, module)),
        _ => None,
    }).ok_or(errno::ENOENT)?;
    let (owner, address) = module.owned.ok_or(LkmError { code: errno::EPERM, detail: String::from("module did not opt in to owner-v1") })?;
    module.users = module.users.checked_add(1).ok_or(errno::EAGAIN)?;
    Ok(OwnedCall { slot, owner, address,
                   #[cfg(feature = "wp94-scoped-alloc")] scoped: module.scoped })
}

/// modcall: вызывает экспорт модуля `extern "C" fn() -> u64` (модуль закреплён на время вызова).
pub fn call(name: &str, symbol: &str) -> Result<u64, LkmError> {
    #[cfg(feature = "wp94-scoped-alloc")]
    if symbol == wp94_owner::scoped::CALL {
        let lease = acquire_owned(name)?;
        if !lease.scoped { return Err(wp94_owner::scope_error(wp94_owner::scoped::ScopeError::Rejected)); }
        // SAFETY: exact admitted fixture, v2 call and generation pinned atomically.
        let result = unsafe { wp94_owner::scoped::call(lease.owner, lease.address) };
        if let Err(wp94_owner::scoped::ScopeError::Poisoned) = result {
            // Do not unpin on a context violation: retained frame lifetime is unknown.
            core::mem::forget(lease);
        }
        return result.map_err(wp94_owner::scope_error);
    }

    #[cfg(feature = "wp94-owner")]
    if symbol == wp94_owner::CALL {
        let lease = acquire_owned(name)?;
        #[cfg(feature = "wp94-scoped-alloc")]
        if lease.scoped { return Err(wp94_owner::scope_error(wp94_owner::scoped::ScopeError::Rejected)); }
        // SAFETY: exact sanctioned owner-v1 hook, validated at admission.
        // The generation-bound RAII pin prevents unmapping across the callback.
        let call = unsafe { core::mem::transmute::<usize, extern "C" fn(u64) -> u64>(lease.address as usize) };
        return Ok(call(lease.owner.word()));
    }

    let addr = pin(name, symbol)?;
    // SAFETY: экспорт модуля с контрактом `extern "C" fn() -> u64`; пока
    // модуль закреплён, он не выгружается.
    let f = unsafe { core::mem::transmute::<usize, extern "C" fn() -> u64>(addr as usize) };
    let value = f();
    unpin(name);
    Ok(value)
}

/// lsmod: снимок загруженных модулей.
pub fn list() -> Vec<ModInfo> {
    SLOTS
        .lock()
        .iter()
        .filter_map(|s| match s {
            Slot::Live(m) => Some(ModInfo::of(m)),
            _ => None,
        })
        .collect()
}

#[cfg(feature = "wp94-scoped-alloc")]
pub fn scoped_heap_usage(name: &str) -> Option<abi::module_heap::Usage> {
    let owner = {
        let slots = SLOTS.lock();
        slots.iter().find_map(|s| match s {
            Slot::Live(m) if m.name == name && m.scoped => m.owned.map(|(owner, _)| owner),
            _ => None,
        })
    }?;
    wp94_owner::usage(owner)
}
