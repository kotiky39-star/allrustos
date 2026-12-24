//! WP4.8: таблица символов ядра (kallsyms) — имена функций в бэктрейсах.
//!
//! В `.rodata` резервируется область [`AREA`] байт с маркером-заполнителем.
//! После линковки `tools/kallsyms.py` (Makefile, правило образа) записывает в
//! неё таблицу из `llvm-nm -C` — без второй линковки, поэтому адреса функций
//! не сдвигаются. Область объявлена в `global_asm!`: для компилятора её
//! содержимое неизвестно, и чтения не сворачиваются в константы.
//!
//! Формат (little-endian): заголовок 32 Б — магия `KSYMTAB3`, число записей,
//! смещение и длина пула имён, FNV-1a от build-id, записей и имён, затем
//! build-id (первые 8 байт SHA-256 ELF с нулевыми FNV и build-id);
//! затем записи по 24 Б `{offset: u64, size: u32, name_off: u32, name_len: u32, _: u32}`,
//! отсортированные по offset; затем пул имён (UTF-8).
//!
//! WP10.3.3: запись хранит offset символа от link-base
//! ([`LINK_BASE`]), а не абсолютный адрес: таблица не содержит
//! указателей на образ (полнота релокаций проверяется без исключения
//! kallsyms) и не устаревает при slide. Фактический адрес символа —
//! фактическая база загрузки ([`init`], из BootInfo через kaslr info)
//! плюс offset; `lookup`/`find`/`extent` прибавляют её сами. Схема
//! build-id не изменилась (тот же SHA-256 ELF, те же 8 байт в
//! заголовке), поэтому штампы livepatch WP9.2 работают как раньше.
//!
//! Поиск — двоичный, без кучи и замков: пригоден для пути паники (INV-6).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Размер зарезервированной области (должен совпадать с заполнителем).
const AREA: usize = 256 * 1024;
const HEADER: usize = 32;
const ENTRY: usize = 24;
const MAGIC: &[u8; 8] = b"KSYMTAB3";
/// Link-time база образа ядра; обязана совпадать с
/// `abi::boot::KERNEL_VIRT_BASE` (const-assert в `kernel/src/kaslr.rs`;
/// здесь константа локальная, чтобы файл собирался в хост-тестах
/// `tools/crashdump_test.rs` без крейта abi).
pub(crate) const LINK_BASE: u64 = 0xFFFF_FFFF_8000_0000;
/// Размер окна образа ядра (верхние 2 ГиБ): offset символа обязан
/// лежать внутри, иначе таблица не от этого формата/образа.
const WINDOW: u64 = 1 << 31;

// Заполнитель: маркер (16 Б) + размер области (u32) + нули. Инструмент ищет
// маркер в файле ядра и записывает таблицу на его место.
core::arch::global_asm!(
    ".pushsection .rodata.cos_kallsyms, \"a\", @progbits",
    ".balign 16",
    ".globl cos_kallsyms",
    "cos_kallsyms:",
    ".ascii \"COSKSYM_EMPTY___\"",
    ".long {size}",
    ".fill {rest}, 1, 0",
    ".popsection",
    size = const AREA,
    rest = const AREA - 20,
);

unsafe extern "C" {
    static cos_kallsyms: u8;
}

/// Таблица проверена при загрузке ([`init`]).
static VALID: AtomicBool = AtomicBool::new(false);
/// Фактическая база загрузки образа (link-base + slide); до [`init`]
/// ноль: потребители закрыты флагом VALID, а инициализатор link-base
/// в .data выглядел бы абсолютным указателем без релокации
/// (tools/check_kernel_relocs.py).
static ACTUAL_BASE: AtomicU64 = AtomicU64::new(0);

fn area() -> &'static [u8] {
    // SAFETY: область из AREA байт в .rodata ядра (global_asm выше),
    // отображена на всё время работы и не изменяется.
    unsafe { core::slice::from_raw_parts(&raw const cos_kallsyms, AREA) }
}

fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from(u32_at(data, off)) | (u64::from(u32_at(data, off + 4)) << 32)
}

/// (число записей, смещение пула имён, длина пула) — если заголовок корректен.
fn layout(data: &[u8]) -> Option<(usize, usize, usize)> {
    if &data[..8] != MAGIC {
        return None;
    }
    let count = u32_at(data, 8) as usize;
    let names_off = u32_at(data, 12) as usize;
    let names_len = u32_at(data, 16) as usize;
    let entries_end = HEADER.checked_add(count.checked_mul(ENTRY)?)?;
    let names_end = names_off.checked_add(names_len)?;
    (entries_end <= names_off && names_end <= data.len()).then_some((count, names_off, names_len))
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Проверяет таблицу при загрузке и запоминает фактическую базу
/// образа (`BootInfo.kernel_virt_base`): offset-ы записей отсчитываются
/// от link-base, адреса потребителям нужны фактические. Возвращает
/// (символов, байт), если таблица встроена.
pub fn init(actual_base: u64) -> Result<(usize, usize), &'static str> {
    let result = validate(area())?;
    ACTUAL_BASE.store(actual_base, Ordering::Release);
    VALID.store(true, Ordering::Release);
    Ok(result)
}

/// Фактическая база, от которой отсчитываются offset-ы таблицы.
fn actual_base() -> u64 {
    ACTUAL_BASE.load(Ordering::Acquire)
}

pub(crate) fn validate(data: &[u8]) -> Result<(usize, usize), &'static str> {
    if data.len() < HEADER { return Err("short symbol table"); }
    let (count, names_off, names_len) = layout(data).ok_or("symbol table is not embedded (tools/kallsyms.py)")?;
    let end = names_off + names_len;
    if fnv1a(&data[24..end]) != u32_at(data, 20) {
        return Err("symbol table checksum mismatch");
    }
    // WP10.3.3: offset-ы строго возрастают и лежат в окне образа;
    // абсолютный адрес старого формата (KSYMTAB2) сюда не пройдёт.
    let mut prev: Option<u64> = None;
    for i in 0..count {
        let offset = u64_at(data, HEADER + i * ENTRY);
        if offset >= WINDOW || prev.is_some_and(|p| offset <= p) {
            return Err("symbol table offsets out of order or outside kernel window");
        }
        prev = Some(offset);
    }
    Ok((count, end))
}

/// Таблица встроена и прошла проверку.
pub fn available() -> bool {
    VALID.load(Ordering::Acquire)
}

pub fn build_id() -> u64 {
    if available() { u64_at(area(), 24).swap_bytes() } else { 0 }
}

/// WP9.2: сырые 8 байт build-id из заголовка — именно они штампуются в
/// `.cos_patch` модуля (`tools/stamp_patch.py`) и сравниваются побайтно,
/// без вопросов порядка байт. Без таблицы — нули (ни один патч не пройдёт).
pub fn build_id_bytes() -> [u8; 8] {
    if !available() {
        return [0; 8];
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&area()[24..32]);
    out
}

/// Имя функции, содержащей фактический адрес `addr`, и смещение от её начала.
pub fn lookup(addr: u64) -> Option<(&'static str, u64)> {
    if !VALID.load(Ordering::Acquire) {
        return None;
    }
    lookup_in(area(), actual_base(), addr)
}

/// Как [`lookup`], но по явной таблице и фактической базе (хост-тесты
/// dumpcat: таблица читается из файла образа, база — link-base).
pub(crate) fn lookup_in(data: &[u8], base: u64, addr: u64) -> Option<(&str, u64)> {
    let (count, names_off, names_len) = layout(data)?;
    // Записи хранят offset от link-base: адрес переводим в offset.
    let addr = addr.checked_sub(base)?;
    if addr >= WINDOW {
        return None;
    }
    // Последняя запись с offset <= addr.
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if u64_at(data, HEADER + mid * ENTRY) <= addr {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let e = HEADER + lo.checked_sub(1)? * ENTRY;
    let start = u64_at(data, e);
    let size = u64::from(u32_at(data, e + 8));
    if size != 0 && addr >= start.checked_add(size)? {
        return None;
    }
    let name_off = u32_at(data, e + 12) as usize;
    let name_len = u32_at(data, e + 16) as usize;
    if name_off.checked_add(name_len)? > names_len {
        return None;
    }
    let bytes = &data[names_off + name_off..names_off + name_off + name_len];
    Some((core::str::from_utf8(bytes).ok()?, addr - start))
}

/// WP9.3.2: диапазон `[start, end)` символа, начинающегося ровно по
/// фактическому адресу `addr`: конец — по размеру символа, а если размер не
/// записан, по адресу следующего символа. `None`, если символа по
/// этому адресу нет или конец определить нельзя.
pub fn extent(addr: u64) -> Option<(u64, u64)> {
    if !VALID.load(Ordering::Acquire) {
        return None;
    }
    let data = area();
    let (count, _, _) = layout(data)?;
    // Фактический адрес -> offset от link-base; результат — обратно
    // в фактических адресах.
    let base = actual_base();
    let addr = addr.checked_sub(base)?;
    if addr >= WINDOW {
        return None;
    }
    // Первая запись с offset >= addr.
    let (mut lo, mut hi) = (0usize, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if u64_at(data, HEADER + mid * ENTRY) < addr {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo >= count || u64_at(data, HEADER + lo * ENTRY) != addr {
        return None;
    }
    let size = u64::from(u32_at(data, HEADER + lo * ENTRY + 8));
    if size != 0 {
        return Some((base + addr, base.checked_add(addr.checked_add(size)?)?));
    }
    // Размер не записан: до следующего символа с другим offset.
    (lo + 1..count)
        .map(|i| u64_at(data, HEADER + i * ENTRY))
        .find(|&next| next > addr)
        .map(|next| (base + addr, base + next))
}

/// Фактический адрес символа по имени: полное имя (`kernel::mouse::sensitivity`) или его
/// суффикс по границе `::` (`mouse::sensitivity`, `sensitivity`). Неоднозначный
/// суффикс (несколько подходящих символов) — None: лучше отказ, чем не та цель.
pub fn find(name: &str) -> Option<u64> {
    if name.is_empty() || !VALID.load(Ordering::Acquire) {
        return None;
    }
    let data = area();
    let (count, names_off, names_len) = layout(data)?;
    let mut found = None;
    for i in 0..count {
        let e = HEADER + i * ENTRY;
        let name_off = u32_at(data, e + 12) as usize;
        let name_len = u32_at(data, e + 16) as usize;
        if name_off.checked_add(name_len)? > names_len {
            continue;
        }
        let bytes = &data[names_off + name_off..names_off + name_off + name_len];
        let Ok(full) = core::str::from_utf8(bytes) else { continue };
        // Полное совпадение или name как последние компоненты пути.
        let matches = full == name || full.strip_suffix(name).is_some_and(|prefix| prefix.ends_with("::"));
        if !matches {
            continue;
        }
        if full == name {
            return Some(actual_base() + u64_at(data, e));
        }
        if found.is_some() {
            return None;
        }
        found = Some(actual_base() + u64_at(data, e));
    }
    found
}
