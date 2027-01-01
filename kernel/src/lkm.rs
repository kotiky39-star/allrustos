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
//!
//! WP9.5: зависимости между модулями по DT_NEEDED (`<имя>.ko`). Зависимость
//! обязана быть уже загружена: при `insmod` она проверяется и закрепляется
//! (`users += 1`) до компоновки, неопределённые символы резолвятся в порядке
//! ядро → heap-экспорты → экспорты зависимостей (приоритет ядру: модуль не
//! перехватывает `cos_*`), при откате загрузки и при `rmmod` зависимого
//! закрепление снимается после его `exit`. Поэтому `rmmod` базового при
//! живом зависимом — EBUSY, а циклы невозможны по построению (зависимость
//! всегда старше зависимого; самозависимость отклоняется). Граница WP9.4:
//! heap-модуль не может быть ни зависимостью, ни зависимым — контракт
//! запрещает его закрепление, отказ EPERM с причиной.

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
/// Набор и порядок обязаны совпадать с `abi::module_abi::KERNEL_EXPORT_NAMES`
/// (15.5 строка 10, `docs/module-abi.md`): расхождение — ошибка компиляции,
/// а не молча другой ABI.
pub static KERNEL_EXPORTS: [KernelExport; 4] = [
    KernelExport { name: "cos_log", addr: export_log as *const () },
    KernelExport { name: "cos_log_u64", addr: export_log_u64 as *const () },
    KernelExport { name: "cos_uptime_ms", addr: export_uptime_ms as *const () },
    // WP9.3.2: стенд live patch — спящий внутри замены (реестр §7.6).
    KernelExport { name: "cos_lp_sleeper_wait", addr: crate::livepatch::cos_lp_sleeper_wait as *const () },
];

const _: () = {
    assert!(KERNEL_EXPORTS.len() == abi::module_abi::KERNEL_EXPORT_NAMES.len());
    let mut i = 0;
    while i < KERNEL_EXPORTS.len() {
        assert!(KERNEL_EXPORTS[i].name.as_bytes().len() == abi::module_abi::KERNEL_EXPORT_NAMES[i].len());
        let mut j = 0;
        while j < KERNEL_EXPORTS[i].name.len() {
            assert!(
                KERNEL_EXPORTS[i].name.as_bytes()[j] == abi::module_abi::KERNEL_EXPORT_NAMES[i].as_bytes()[j]
            );
            j += 1;
        }
        i += 1;
    }
};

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

    fn flags_at(&self, virt: u64) -> Option<u64> {
        paging::translate_in(paging::kernel_pml4(), virt).map(|(_, f)| f)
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
    /// 15.5 строка 11: FNV-1a64 файла образа при загрузке — точная
    /// идентичность для секции диагностики дампа и символизации.
    image_hash: u64,
    /// Фреймов во владении: страницы образа + таблица PT слота.
    frames: u64,
    /// Ядерных символов разрешено при компоновке.
    imports: u32,
    exit: Option<u64>,
    #[cfg(feature = "wp94-module-heap")]
    owned: Option<heap_owner::Owned>,
    /// WP9.5: имена зависимостей (DT_NEEDED без `.ko`), закреплённых на
    /// время жизни этого модуля; снимаются при выгрузке после `exit`.
    deps: Vec<String>,
    /// Активные вызовы из ядра (`modcall`), live-патчи и живые зависимые
    /// модули (WP9.5): пока > 0, выгрузка запрещена (EBUSY).
    users: u32,
    /// 15.5 строка 10: снимок экспортов `.dynsym` (имя, адрес, размер)
    /// для символизации адресов модуля в панике/дампе; сортировка по адресу.
    symbols: Vec<(String, u64, u64)>,
}

/// Снимок образа для символизации, пока модуль ещё не Live (идёт
/// `cos_module_init`) или уже не Live (идёт `cos_module_exit`): паника
/// внутри init/exit обязана символизироваться так же, как в обычном коде.
struct ImageSymbols {
    name: String,
    start: u64,
    end: u64,
    symbols: Vec<(String, u64, u64)>,
}

/// Heap-модуль WP9.4 (его закрепление запрещено контрактом).
#[cfg(feature = "wp94-module-heap")]
fn is_heap(m: &Module) -> bool {
    m.owned.is_some()
}

#[cfg(not(feature = "wp94-module-heap"))]
fn is_heap(_m: &Module) -> bool {
    false
}

enum Slot {
    Free,
    /// Идёт загрузка или выгрузка (слот занят, модуль не виден для
    /// insmod/rmmod/modcall, но снимок символов уже/ещё доступен
    /// символизации паники).
    Busy { name: String, image: Option<ImageSymbols> },
    Live(Module),
}

fn busy(name: &str) -> Slot {
    Slot::Busy { name: String::from(name), image: None }
}

fn reserved_name(slot: &Slot, name: &str) -> bool {
    match slot {
        Slot::Live(m) => m.name == name,
        Slot::Busy { name: reserved, .. } => reserved == name,
        Slot::Free => false,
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
    pub slot: usize,
    pub start: u64,
    pub end: u64,
    pub pages: u64,
    pub relocs: u64,
    pub relro_pages: u64,
    pub imports: u32,
    pub users: u32,
    /// FNV-1a64 файла образа (идентичность для дампа, 15.5 строка 11).
    pub image_hash: u64,
    /// WP9.5: имена зависимостей модуля (DT_NEEDED без `.ko`).
    pub deps: Vec<String>,
    /// 15.5 строка 10: экспортов в снимке символизации.
    pub symbols: usize,
    /// Номер события загрузки в журнале модулей (0 для lsmod-снимка).
    pub journal_seq: u64,
    #[cfg(feature = "wp94-module-heap")]
    pub heap_bytes: Option<usize>,
}

impl ModInfo {
    fn of(m: &Module, slot: usize) -> Self {
        ModInfo {
            name: m.name.clone(),
            slot,
            start: m.so.start,
            end: m.so.end,
            pages: m.so.pages,
            relocs: m.so.relocs,
            relro_pages: m.so.relro_pages,
            imports: m.imports,
            users: m.users,
            image_hash: m.image_hash,
            deps: m.deps.clone(),
            symbols: m.symbols.len(),
            journal_seq: 0,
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
    /// WP9.5: зависимости, чьё закрепление снято этой выгрузкой.
    pub released_deps: Vec<String>,
    /// Номер события выгрузки в журнале модулей.
    pub journal_seq: u64,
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

/// 15.5 строка 10: монотонный номер события журнала модулей. Журнал —
/// строки консоли `lkm journal #N: load|unload <имя> deps=[...]`:
/// порядок загрузки/выгрузки зависимых модулей читается из журнала
/// напрямую (базовый загружается раньше зависимого и выгружается позже),
/// а не восстанавливается по косвенным строкам оболочки.
static JOURNAL_SEQ: AtomicU64 = AtomicU64::new(0);

fn journal(action: &str, name: &str, deps: &[String]) -> u64 {
    let seq = JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    crate::println!("lkm journal #{}: {} {} deps=[{}]", seq, action, name, deps.join(","));
    seq
}

/// Результат символизации адреса модуля: фиксированный буфер без
/// аллокаций — путь паники не вправе зависеть от кучи.
pub struct Symbolized {
    buf: [u8; 192],
    len: usize,
}

impl Symbolized {
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("<bad symbol>")
    }
}

struct FixedWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl core::fmt::Write for FixedWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn format_symbolized(name: &str, start: u64, symbols: &[(String, u64, u64)], probe: u64, addr: u64) -> Symbolized {
    use core::fmt::Write as _;
    let mut out = Symbolized { buf: [0; 192], len: 0 };
    let mut w = FixedWriter { buf: &mut out.buf, len: 0 };
    // Ближайший предшествующий экспорт; локальные функции в .dynsym не
    // попадают и покажутся смещением от него (честная граница снимка).
    match symbols.iter().rev().find(|(_, sym_addr, _)| *sym_addr <= probe) {
        Some((sym, sym_addr, _)) => {
            let _ = write!(w, "{}:{}+{:#x}", name, sym, addr - sym_addr);
        }
        None => {
            let _ = write!(w, "{}+{:#x}", name, addr - start);
        }
    }
    out.len = w.len;
    out
}

/// 15.5 строка 10: символизация адреса внутри образа загруженного (или
/// загружающегося/выгружающегося) модуля: `<модуль>:<экспорт>+<смещение>`.
/// `try_lock`: паника могла случиться при удержанном замке слотов —
/// тогда честно `None` (адрес напечатается сырым), а не дедлок в панике.
pub fn symbolize(addr: u64) -> Option<Symbolized> {
    symbolize_frame(addr, false)
}

/// Как [`symbolize`], но для кадра бэктрейса: ближайший экспорт ищется
/// по `addr - 1` для адреса возврата (после `call` в конце функции он
/// может указывать уже на следующую), а смещение печатается от
/// настоящего `addr` — та же конвенция, что у kallsyms в print_frame.
pub fn symbolize_frame(addr: u64, is_return: bool) -> Option<Symbolized> {
    let probe = if is_return { addr.wrapping_sub(1) } else { addr };
    let slots = SLOTS.try_lock()?;
    for slot in slots.iter() {
        let (name, start, end, symbols) = match slot {
            Slot::Live(m) => (&m.name, m.so.start, m.so.end, &m.symbols),
            Slot::Busy { image: Some(img), .. } => (&img.name, img.start, img.end, &img.symbols),
            _ => continue,
        };
        if probe >= start && probe < end {
            return Some(format_symbolized(name, start, symbols, probe, addr));
        }
    }
    None
}

/// Адрес экспорта загруженного модуля (для `modsym`; без закрепления —
/// только показ, модуль вправе выгрузиться сразу после).
pub fn symbol_addr(name: &str, symbol: &str) -> Result<u64, LkmError> {
    let slots = SLOTS.lock();
    let m = slots
        .iter()
        .find_map(|s| match s {
            Slot::Live(m) if m.name == name => Some(m),
            _ => None,
        })
        .ok_or_else(|| LkmError::with_detail(errno::ENOENT, format!("module '{}' is not loaded", name)))?;
    ld::find_symbol(&KernelSpace, &m.so, symbol.as_bytes())
        .ok_or_else(|| LkmError::with_detail(errno::ESRCH, format!("no symbol '{}' in {}", symbol, name)))
}

/// 15.5 строка 10: таблица символов модулей для секции дампа краша.
/// Формат — текст, по строке на запись, только целые строки:
/// `M <имя> <start:x> <end:x>` и `S <адрес:x> <размер:x> <модуль>:<символ>`.
/// Имена вне `[A-Za-z0-9_.:-]` заменяются на `_` (имя файла модуля могло
/// содержать пробел; для диагностики это приемлемо и оговорено).
/// `try_lock`, как в [`symbolize`]: при удержанном замке секция пуста.
pub fn dump_symbol_table(out: &mut [u8]) -> usize {
    use core::fmt::Write as _;
    let Some(slots) = SLOTS.try_lock() else { return 0 };
    let mut written = 0usize;
    let mut line = [0u8; 256];
    for slot in slots.iter() {
        let (name, start, end, symbols) = match slot {
            Slot::Live(m) => (&m.name, m.so.start, m.so.end, &m.symbols),
            Slot::Busy { image: Some(img), .. } => (&img.name, img.start, img.end, &img.symbols),
            _ => continue,
        };
        let clean = |s: &str| {
            let mut buf = [0u8; 128];
            let n = s.len().min(buf.len());
            for (i, b) in s.as_bytes()[..n].iter().enumerate() {
                buf[i] = if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') { *b } else { b'_' };
            }
            (buf, n)
        };
        let (name_buf, name_len) = clean(name);
        let name = core::str::from_utf8(&name_buf[..name_len]).unwrap_or("module");
        let mut emit = |written: &mut usize, text: &[u8]| {
            if *written + text.len() <= out.len() {
                out[*written..*written + text.len()].copy_from_slice(text);
                *written += text.len();
            }
        };
        let mut w = FixedWriter { buf: &mut line, len: 0 };
        let _ = write!(w, "M {} {:x} {:x}\n", name, start, end);
        let n = w.len;
        emit(&mut written, &line[..n]);
        for (sym, addr, size) in symbols {
            let (sym_buf, sym_len) = clean(sym);
            let sym = core::str::from_utf8(&sym_buf[..sym_len]).unwrap_or("sym");
            let mut w = FixedWriter { buf: &mut line, len: 0 };
            let _ = write!(w, "S {:x} {:x} {}:{}\n", addr, size, name, sym);
            let n = w.len;
            emit(&mut written, &line[..n]);
        }
    }
    written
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

/// WP9.5: имена зависимостей из DT_NEEDED файла: каждая обязана быть
/// `<имя>.ko`, без путей и не сам модуль. Циклы невозможны: зависимость
/// проверяется уже загруженной в [`load`], т.е. всегда старше зависимого.
fn dependency_names(data: &[u8], name: &str) -> Result<Vec<String>, LkmError> {
    let needed = ld::needed_libraries(data)
        .map_err(|code| LkmError::with_detail(code, String::from("malformed DT_NEEDED")))?;
    let mut deps = Vec::new();
    for soname in &needed {
        let Some(dep) = soname.strip_suffix(".ko") else {
            return Err(LkmError::with_detail(
                errno::EINVAL,
                format!("dependency '{}' is not a kernel module (.ko)", soname),
            ));
        };
        if dep.is_empty() || dep.contains('/') || dep == "." || dep == ".." {
            return Err(LkmError::with_detail(errno::EINVAL, format!("malformed dependency name '{}'", soname)));
        }
        if dep == name {
            return Err(LkmError::with_detail(errno::EINVAL, format!("module '{}' depends on itself", name)));
        }
        deps.push(String::from(dep));
    }
    Ok(deps)
}

/// WP9.5: снимает по одному закреплению с каждой зависимости.
/// Heap-модули не закреплялись (отказ в [`load`]) — их не трогаем.
fn unpin_deps(deps: &[String]) {
    if deps.is_empty() {
        return;
    }
    let mut slots = SLOTS.lock();
    for dep in deps {
        if let Some(m) = slots.iter_mut().find_map(|s| match s {
            Slot::Live(m) if &m.name == dep => Some(m),
            _ => None,
        }) && !is_heap(m)
        {
            m.users = m.users.saturating_sub(1);
        }
    }
}


// ---- WP10.4: подпись модулей ----

use abi::module_sig::{self, Config as SigConfig, Decision as SigDecision, Mode as SigMode, Verdict as SigVerdict};

struct SigState {
    config: SigConfig,
    /// Откуда взят конфиг (для `modsig`): якорь, путь, default или ошибка.
    source: String,
    /// Политика из встроенного публичного якоря: диск-конфиг игнорируется,
    /// ручное понижение режима запрещено.
    anchored: bool,
    seq: u64,
    journal: Vec<String>,
}

static SIG_STATE: SpinLock<Option<SigState>> = SpinLock::new("modsig", None);

/// Публичный якорь, встроенный в образ ядра. Только публичные ключи;
/// приватный ключ владельца в репозиторий и образ не попадает.
const TRUST_ANCHOR: &[u8] = include_bytes!("../module-trust-anchor.conf");

/// Ленивая загрузка политики при первом insmod/modsig (VFS к этому моменту
/// поднята). Provisioned якорь имеет приоритет и полностью заменяет
/// конфиг на диске; битый якорь — fail closed без отката к диску. Без
/// якоря: нет файла — warn без ключей; битый конфиг — fail closed
/// (enforce без ключей) с записью в журнал, а не тихое доверие.
fn sig_ensure() {
    if SIG_STATE.lock().is_some() {
        return;
    }
    let (config, source, anchored) = match module_sig::parse_anchor(TRUST_ANCHOR) {
        Ok(Some(config)) => (
            config,
            String::from("built-in trust anchor (kernel/module-trust-anchor.conf)"),
            true,
        ),
        Err(why) => {
            let mut config = SigConfig::default_warn();
            config.mode = SigMode::Enforce;
            (
                config,
                format!("built-in trust anchor (parse error: {}; fail closed)", why),
                true,
            )
        }
        Ok(None) => match vfs::read_all("/", module_sig::CONFIG_PATH) {
            Ok(bytes) => match module_sig::parse_config(&bytes) {
                Ok(config) => (config, String::from(module_sig::CONFIG_PATH), false),
                Err(why) => {
                    let mut config = SigConfig::default_warn();
                    config.mode = SigMode::Enforce;
                    (
                        config,
                        format!("{} (parse error: {}; fail closed)", module_sig::CONFIG_PATH, why),
                        false,
                    )
                }
            },
            Err(code) if code == errno::ENOENT => {
                (SigConfig::default_warn(), String::from("default (no config file)"), false)
            }
            Err(code) => {
                let mut config = SigConfig::default_warn();
                config.mode = SigMode::Enforce;
                (
                    config,
                    format!("config unreadable ({}); fail closed", errno::describe(code)),
                    false,
                )
            }
        },
    };
    let mut state = SIG_STATE.lock();
    if state.is_none() {
        let mut st = SigState { config, source, anchored, seq: 0, journal: Vec::new() };
        let loaded = format!(
            "policy loaded: mode={} trusted_keys={} source={}",
            st.config.mode.name(), st.config.key_count(), st.source
        );
        sig_journal(&mut st, loaded);
        *state = Some(st);
    }
}

fn sig_journal(state: &mut SigState, text: String) -> String {
    state.seq += 1;
    let line = format!("modsig #{}: {}", state.seq, text);
    crate::println!("{}", line);
    state.journal.push(line.clone());
    if state.journal.len() > 32 {
        state.journal.remove(0);
    }
    line
}

/// Проверка подписи перед компоновкой; возвращает длину ELF-части
/// (трейлер в линкер не попадает). Отказ в enforce — до захвата слота.
fn sig_check(name: &str, data: &[u8]) -> Result<usize, LkmError> {
    sig_ensure();
    let elf_len = module_sig::elf_part(data).len();
    let mut guard = SIG_STATE.lock();
    let state = guard.as_mut().expect("sig_ensure initialized state");
    let verdict = module_sig::verify(data, &state.config);
    let decision = module_sig::decide(state.config.mode, verdict);
    let (key_desc, decision_desc) = match (verdict, decision) {
        (SigVerdict::Valid { key_id, test_only }, _) => (
            format!("key={}{}", key_id, if test_only { " (TEST ONLY)" } else { "" }),
            "allow",
        ),
        (_, SigDecision::AllowWarn) => (String::from("key=-"), "allow-warn (WARNING: untrusted module loaded)"),
        (_, SigDecision::Deny) => (String::from("key=-"), "deny"),
        (_, SigDecision::Allow) => (String::from("key=-"), "allow"),
    };
    sig_journal(state, format!(
        "{} {} {} mode={} decision={}",
        name, verdict.describe(), key_desc, state.config.mode.name(), decision_desc
    ));
    match decision {
        SigDecision::Deny => Err(LkmError::with_detail(
            errno::EACCES,
            format!("module signature policy (enforce): {}", verdict.describe()),
        )),
        _ => Ok(elf_len),
    }
}

/// Снимок политики для `modsig`: (режим, ключи, источник конфига).
pub fn sig_status() -> (SigMode, Vec<module_sig::TrustedKey>, String) {
    sig_ensure();
    let guard = SIG_STATE.lock();
    let state = guard.as_ref().expect("sig_ensure initialized state");
    (
        state.config.mode,
        state.config.keys.iter().flatten().copied().collect(),
        state.source.clone(),
    )
}

/// Ручное переключение режима из shell (root; журналируется). Пока якорь
/// не provisioned, снятие enforce вручную возможно для тестового образа.
/// С боевым якорем понижение запрещено: иначе root-shell или подменённый
/// диск-конфиг сводили бы якорь на нет.
pub fn sig_set_mode(mode: SigMode) -> bool {
    sig_ensure();
    let mut guard = SIG_STATE.lock();
    let state = guard.as_mut().expect("sig_ensure initialized state");
    if state.anchored && mode != SigMode::Enforce {
        sig_journal(state, String::from("mode downgrade refused (built-in trust anchor)"));
        return false;
    }
    let old = state.config.mode;
    state.config.mode = mode;
    sig_journal(state, format!("mode {} -> {} (shell, root)", old.name(), mode.name()));
    true
}

/// Последние решения журнала подписей (кольцо на 32 записи).
pub fn sig_journal_lines() -> Vec<String> {
    sig_ensure();
    let guard = SIG_STATE.lock();
    guard.as_ref().expect("sig_ensure initialized state").journal.clone()
}

/// insmod: загружает модуль `path` (диск читается до захвата замков).
pub fn load(cwd: &str, path: &str) -> Result<ModInfo, LkmError> {
    let abs = vfs::resolve(cwd, path);
    let name = module_name(&abs);
    let data = vfs::read_all("/", &abs)?;
    // WP10.4: подпись проверяется до зависимостей/слота: отказ в enforce
    // не оставляет ни закреплений, ни занятого слота. Дальше — только
    // ELF-часть без трейлера подписи.
    let elf_len = sig_check(&name, &data)?;
    let data = &data[..elf_len];
    let deps = dependency_names(data, &name)?;
    let (slot, dep_images) = {
        let mut slots = SLOTS.lock();
        if slots.iter().any(|s| reserved_name(s, &name)) {
            return Err(LkmError::with_detail(errno::EEXIST, format!("module '{}' is already loaded", name)));
        }
        // WP9.5: сначала проверяем ВСЕ зависимости, только потом закрепляем:
        // частичный pin при отказе на второй зависимости не должен утекать.
        let mut dep_slots = Vec::new();
        for dep in &deps {
            match slots.iter().position(|s| matches!(s, Slot::Live(m) if &m.name == dep)) {
                Some(i) => {
                    if let Slot::Live(m) = &slots[i]
                        && is_heap(m)
                    {
                        return Err(LkmError::with_detail(
                            errno::EPERM,
                            format!("dependency '{}' is a heap module; WP9.4 contract forbids pinning it", dep),
                        ));
                    }
                    dep_slots.push(i);
                }
                None if slots.iter().any(|s| reserved_name(s, dep)) => {
                    return Err(LkmError::with_detail(
                        errno::EBUSY,
                        format!("dependency '{}' is busy (loading or unloading)", dep),
                    ));
                }
                None => {
                    return Err(LkmError::with_detail(
                        errno::ENOENT,
                        format!("missing dependency '{}' (DT_NEEDED {}.ko): insmod it first", dep, dep),
                    ));
                }
            }
        }
        let i = slots.iter().position(|s| matches!(s, Slot::Free)).ok_or(errno::ENOMEM)?;
        // Закрепляем зависимости и снимаем их образы для резолвера: пока
        // users > 0, rmmod базового даёт EBUSY и образ не уедет из-под нас.
        let mut dep_images = Vec::new();
        for &di in &dep_slots {
            if let Slot::Live(m) = &mut slots[di] {
                m.users += 1;
                dep_images.push(m.so.clone());
            }
        }
        slots[i] = busy(&name);
        (i, dep_images)
    };
    match link_and_init(data, slot, name, &abs, deps.clone(), &dep_images) {
        Ok(module) => {
            let info = ModInfo::of(&module, slot);
            #[cfg(feature = "wp94-module-heap")]
            let info = with_heap_usage(info, module.owned);
            let mut info = info;
            SLOTS.lock()[slot] = Slot::Live(module);
            info.journal_seq = journal("load", &info.name, &info.deps);
            Ok(info)
        }
        Err(e) => {
            // Откат загрузки (включая отказ init) снимает закрепления
            // зависимостей: утёкший pin навсегда запретил бы rmmod базового.
            // Heap-модуль с зависимостями отклоняется до heap-init, поэтому
            // slot_retained здесь зависимостей не держит.
            unpin_deps(&deps);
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
/// `deps`/`dep_images` — уже проверенные и закреплённые зависимости (WP9.5);
/// при ошибке закрепления снимает вызывающий [`load`].
/// FNV-1a64 образа модуля: идентичность для дампа (не криптография —
/// та же роль, что у build-id ядра: отличить другую сборку).
pub fn image_hash(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn link_and_init(
    data: &[u8],
    slot: usize,
    name: String,
    path: &str,
    deps: Vec<String>,
    dep_images: &[LoadedSo],
) -> Result<Module, LkmError> {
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
        // WP10.5: символы канарейки — не legacy-API, а рантайм компилятора:
        // модуль с -Z stack-protector=strong импортирует их всегда, когда
        // хоть одна функция инструментирована. Разрешаем в канарейку и
        // обработчик ядра и НЕ помечаем как legacy-импорт, иначе heap-модуль
        // WP9.4 отклонялся бы контрактом "cannot mix legacy imports".
        if sym == b"__stack_chk_guard" {
            imports.set(imports.get() + 1);
            return Some(ld::Resolved::Addr(&raw const crate::stack_protector::__stack_chk_guard as u64));
        }
        if sym == b"__stack_chk_fail" {
            imports.set(imports.get() + 1);
            return Some(ld::Resolved::Addr(crate::stack_protector::__stack_chk_fail as *const () as u64));
        }
        #[cfg(feature = "wp94-module-heap")]
        if let Some(addr) = heap_owner::export(sym) {
            imports_heap.set(true);
            imports.set(imports.get() + 1);
            return Some(ld::Resolved::Addr(addr));
        }
        if let Some(addr) = kernel_export(sym) {
            #[cfg(feature = "wp94-module-heap")]
            imports_legacy.set(true);
            imports.set(imports.get() + 1);
            return Some(ld::Resolved::Addr(addr));
        }
        // WP9.5: экспорты зависимостей — после ядра, чтобы модуль не мог
        // перехватить cos_* своим экспортом с тем же именем.
        for dep in dep_images {
            if let Some(addr) = ld::find_symbol(&KernelSpace, dep, sym) {
                #[cfg(feature = "wp94-module-heap")]
                imports_legacy.set(true);
                imports.set(imports.get() + 1);
                return Some(ld::Resolved::Addr(addr));
            }
        }
        *missing.borrow_mut() = Some(String::from_utf8_lossy(sym).into_owned());
        None
    };
    // WP11.1.3: состояния TLS у модулей ядра нет — PT_TLS с данными
    // link_image честно отклонит (ENOEXEC), как до этого этапа.
    let linked = ld::link_image(
        data,
        &mut KernelSpace,
        |span| if span <= SLOT_SIZE { Ok(base) } else { Err(errno::EFBIG) },
        &resolve,
        path,
        None,
        None,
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
    // WP9.5: DT_NEEDED скомпонованного образа обязан совпасть с тем, что
    // проверяли и закрепляли до линковки (тот же файл, но не доверяем молча).
    // 15.5 строка 7: IFUNC/IRELATIVE в модуле ядра не поддерживается:
    // резолвер вызывал бы ring 3, которого у модуля нет, а ядро чужой код
    // при загрузке не исполняет. Честный отказ вместо незаполненных слотов.
    if !so.irelatives.is_empty() {
        return fail(errno::ENOEXEC, String::from("IFUNC/IRELATIVE not supported in kernel modules"));
    }
    if so.needed.len() != deps.len()
        || so.needed.iter().zip(&deps).any(|(soname, dep)| soname.strip_suffix(".ko") != Some(dep.as_str()))
    {
        return fail(errno::ENOEXEC, String::from("DT_NEEDED mismatch after linking"));
    }
    // 15.5 строка 10: снимок экспортов для символизации — до init, и в
    // Busy-слот тоже: паника внутри cos_module_init/heap-init обязана
    // показать имя модуля, а не сырой адрес области модулей.
    let symbols = ld::defined_symbols(&KernelSpace, &so);
    if let Slot::Busy { image, .. } = &mut SLOTS.lock()[slot] {
        *image = Some(ImageSymbols {
            name: name.clone(),
            start: so.start,
            end: so.end,
            symbols: symbols.clone(),
        });
    }
    // WP9.5/WP9.4: heap-модуль не может быть зависимым — его жизненный цикл
    // (поколение владельца, reclaim при rmmod) не рассчитан на закрепление
    // чужих образов; честный отказ до heap-init.
    #[cfg(feature = "wp94-module-heap")]
    if imports_heap.get() && !deps.is_empty() {
        return fail(
            errno::EPERM,
            String::from("heap module cannot have dependencies; WP9.4 contract forbids pinning"),
        );
    }
    #[cfg(feature = "wp94-module-heap")]
    match heap_owner::hooks(&so, imports_heap.get(), imports_legacy.get()) {
        Ok(Some(hooks)) => {
            if !deps.is_empty() {
                return fail(
                    errno::EPERM,
                    String::from("heap module cannot have dependencies; WP9.4 contract forbids pinning"),
                );
            }
            let owned = match heap_owner::init(slot, hooks, &name) {
                Ok(owned) => owned,
                Err(e) if e.slot_retained => return Err(e),
                Err(e) => return fail(e.code, e.detail),
            };
            let frames = so.pages + 1;
            return Ok(Module {
                name, so, image_hash: image_hash(data), frames, imports: imports.get(),
                exit: None, users: 0, owned: Some(owned), deps, symbols,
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
        name, so, image_hash: image_hash(data), frames, imports: imports.get(), exit, users: 0, deps, symbols,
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
            // WP9.5: сюда же попадают живые зависимые модули — базовый
            // нельзя выгрузить, пока зависимый держит его экспорты.
            return Err(LkmError::with_detail(
                errno::EBUSY,
                format!("{} user(s): active calls, live patches or dependent modules", m.users),
            ));
        }
        // Снимок символов остаётся в Busy-слоте на время exit: паника
        // внутри cos_module_exit символизируется именем модуля.
        let image = match &slots[i] {
            Slot::Live(m) => Some(ImageSymbols {
                name: m.name.clone(),
                start: m.so.start,
                end: m.so.end,
                symbols: m.symbols.clone(),
            }),
            _ => None,
        };
        match core::mem::replace(&mut slots[i], Slot::Busy { name: String::from(name), image }) {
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
    // WP9.5: закрепления зависимостей снимаем только после exit и снятия
    // образа зависимого — до этого момента его код мог вызывать базовый.
    // Heap-модуль зависимостей не имеет (отказ при insmod), его путь выше
    // при ошибке exit возвращает модуль в Live и сюда не доходит.
    unpin_deps(&module.deps);
    let journal_seq = journal("unload", &module.name, &module.deps);
    Ok(UnloadInfo {
        pages, tables, leaked: module.frames.saturating_sub(pages + tables), slot_clear,
        released_deps: module.deps.clone(),
        journal_seq,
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
    if is_heap(m) {
        return Err(LkmError::with_detail(errno::EPERM, String::from("module-heap-v1 excludes legacy pinning/livepatch")));
    }
    let addr = ld::find_symbol(&KernelSpace, &m.so, symbol.as_bytes())
        .ok_or_else(|| LkmError::with_detail(errno::ESRCH, format!("no symbol '{}' in {}", symbol, name)))?;
    m.users += 1;
    Ok(addr)
}

/// Снимает одно закрепление модуля.
pub fn unpin(name: &str) {
    unpin_deps(&[String::from(name)]);
}

/// WP9.3.2: диапазон `[start, end)` образа загруженного модуля —
/// консервативная граница «внутри модуля» для сканера стеков: любой
/// адрес возврата в образ считается блокером выгрузки.
pub fn image_range(name: &str) -> Option<(u64, u64)> {
    let slots = SLOTS.lock();
    slots.iter().find_map(|s| match s {
        Slot::Live(m) if m.name == name => Some((m.so.start, m.so.end)),
        _ => None,
    })
}

/// WP9.2: копия метаданных `.cos_patch` модуля (символ `cos_patch_meta`).
///
/// Данные модуля недоверенные: адрес и размер берутся из `.dynsym`, но
/// диапазон обязан целиком лежать внутри образа модуля, быть не больше
/// `MAX_RECORDS` записей и каждая страница — отображена, не для записи и
/// не исполняемая (`.cos_patch` живёт в R-сегменте). Копия делается под
/// замком слотов, чтобы модуль не выгрузили посреди чтения; дальше ядро
/// работает только с копией (`abi::patch_meta::parse`).
pub fn patch_meta_bytes(name: &str) -> Result<Vec<u8>, LkmError> {
    let slots = SLOTS.lock();
    let m = slots
        .iter()
        .find_map(|s| match s {
            Slot::Live(m) if m.name == name => Some(m),
            _ => None,
        })
        .ok_or_else(|| LkmError::with_detail(errno::ENOENT, format!("module '{}' is not loaded", name)))?;
    if is_heap(m) {
        return Err(LkmError::with_detail(errno::EPERM, String::from("module-heap-v1 excludes legacy pinning/livepatch")));
    }
    let (resolved, size) = ld::find_symbol_sized(&KernelSpace, &m.so, b"cos_patch_meta")
        .ok_or_else(|| LkmError::with_detail(errno::ENOEXEC, format!("module '{}' has no .cos_patch metadata", name)))?;
    let ld::Resolved::Addr(addr) = resolved else {
        return Err(LkmError::with_detail(errno::ENOEXEC, format!("module '{}' .cos_patch is a TLS symbol", name)));
    };
    let max = (abi::patch_meta::MAX_RECORDS * abi::patch_meta::RECORD_LEN) as u64;
    let end = addr.checked_add(size).filter(|&e| e <= m.so.end);
    if size == 0 || size > max || addr < m.so.start || end.is_none() {
        return Err(LkmError::with_detail(errno::ENOEXEC, format!("module '{}' .cos_patch range is outside its image", name)));
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end.unwrap() {
        let ok = paging::translate_in(paging::kernel_pml4(), page)
            .is_some_and(|(_, f)| f & flags::USER == 0 && f & flags::WRITABLE == 0 && f & flags::NO_EXECUTE != 0);
        if !ok {
            return Err(LkmError::with_detail(errno::ENOEXEC, format!("module '{}' .cos_patch is not in read-only data", name)));
        }
        page += PAGE_SIZE;
    }
    let mut out = Vec::new();
    out.resize(size as usize, 0);
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: диапазон проверен выше: внутри образа живого модуля,
        // страницы отображены R+NX, замок слотов держится до конца копии.
        *b = unsafe { core::ptr::read_volatile((addr + i as u64) as *const u8) };
    }
    Ok(out)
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
        let snapshot: Vec<_> = SLOTS.lock().iter().enumerate().filter_map(|(slot, s)| match s {
            Slot::Live(m) => Some((ModInfo::of(m, slot), m.owned)),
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
        .enumerate()
        .filter_map(|(slot, s)| match s {
            Slot::Live(m) => Some(ModInfo::of(m, slot)),
            _ => None,
        })
        .collect()
}

/// Модуль в снимке секции диагностики дампа (15.5 строка 11).
#[derive(Clone, Copy, Default)]
pub struct CrashModule {
    pub name: [u8; 32],
    pub base: u64,
    pub start: u64,
    pub end: u64,
    pub image_hash: u64,
    pub slot: u32,
}

/// Снимок модулей для дампа после остановки остальных CPU: только
/// try_lock, без кучи. `None` — замок держал остановленный CPU, дамп
/// честно отметит недоступность вместо рваных данных.
pub fn crash_modules(out: &mut [CrashModule]) -> Option<usize> {
    let slots = SLOTS.try_lock()?;
    let mut n = 0;
    for (slot, s) in slots.iter().enumerate() {
        if let Slot::Live(m) = s {
            if n >= out.len() {
                break;
            }
            let mut name = [0u8; 32];
            let take = m.name.len().min(31);
            name[..take].copy_from_slice(&m.name.as_bytes()[..take]);
            out[n] = CrashModule {
                name, base: m.so.base, start: m.so.start, end: m.so.end,
                image_hash: m.image_hash, slot: slot as u32,
            };
            n += 1;
        }
    }
    Some(n)
}

/// Символ загруженного модуля по смещению от базы — только при точном
/// совпадении имени И хэша образа с записью дампа (15.5 строка 11):
/// другая сборка того же модуля имён не даёт.
pub fn symbol_at(name: &str, image_hash: u64, offset: u64) -> Option<String> {
    let slots = SLOTS.lock();
    let m = slots.iter().find_map(|s| match s {
        Slot::Live(m) if m.name == name && m.image_hash == image_hash => Some(m),
        _ => None,
    })?;
    let addr = m.so.base.wrapping_add(offset);
    let (sym, off) = ld::reverse_symbol(&KernelSpace, &m.so, addr)?;
    Some(format!("{}!{}+{:#x}", name, sym, off))
}
