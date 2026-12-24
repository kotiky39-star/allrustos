//! WP4.8: таблица символов ядра (kallsyms) — имена функций в бэктрейсах.
//!
//! В `.rodata` резервируется область [`AREA`] байт с маркером-заполнителем.
//! После линковки `tools/kallsyms.py` (Makefile, правило образа) записывает в
//! неё таблицу из `llvm-nm -C` — без второй линковки, поэтому адреса функций
//! не сдвигаются. Область объявлена в `global_asm!`: для компилятора её
//! содержимое неизвестно, и чтения не сворачиваются в константы.
//!
//! Формат (little-endian): заголовок 32 Б — магия `KSYMTAB2`, число записей,
//! смещение и длина пула имён, FNV-1a от build-id, записей и имён, затем
//! build-id (первые 8 байт SHA-256 ELF с нулевыми FNV и build-id);
//! затем записи по 24 Б `{addr: u64, size: u32, name_off: u32, name_len: u32, _: u32}`,
//! отсортированные по адресу; затем пул имён (UTF-8).
//!
//! Поиск — двоичный, без кучи и замков: пригоден для пути паники (INV-6).

use core::sync::atomic::{AtomicBool, Ordering};

/// Размер зарезервированной области (должен совпадать с заполнителем).
const AREA: usize = 256 * 1024;
const HEADER: usize = 32;
const ENTRY: usize = 24;
const MAGIC: &[u8; 8] = b"KSYMTAB2";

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

/// Проверяет таблицу при загрузке. Возвращает (символов, байт), если она встроена.
pub fn init() -> Result<(usize, usize), &'static str> {
    let result = validate(area())?;
    VALID.store(true, Ordering::Release);
    Ok(result)
}

pub(crate) fn validate(data: &[u8]) -> Result<(usize, usize), &'static str> {
    if data.len() < HEADER { return Err("short symbol table"); }
    let (count, names_off, names_len) = layout(data).ok_or("symbol table is not embedded (tools/kallsyms.py)")?;
    let end = names_off + names_len;
    if fnv1a(&data[24..end]) != u32_at(data, 20) {
        return Err("symbol table checksum mismatch");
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

/// Имя функции, содержащей `addr`, и смещение от её начала.
pub fn lookup(addr: u64) -> Option<(&'static str, u64)> {
    if !VALID.load(Ordering::Acquire) {
        return None;
    }
    lookup_in(area(), addr)
}

pub(crate) fn lookup_in(data: &[u8], addr: u64) -> Option<(&str, u64)> {
    let (count, names_off, names_len) = layout(data)?;
    // Последняя запись с адресом <= addr.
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
/// адресу `addr`: конец — по размеру символа, а если размер не
/// записан, по адресу следующего символа. `None`, если символа по
/// этому адресу нет или конец определить нельзя.
pub fn extent(addr: u64) -> Option<(u64, u64)> {
    if !VALID.load(Ordering::Acquire) {
        return None;
    }
    let data = area();
    let (count, _, _) = layout(data)?;
    // Первая запись с адресом >= addr.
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
        return Some((addr, addr.checked_add(size)?));
    }
    // Размер не записан: до следующего символа с другим адресом.
    (lo + 1..count)
        .map(|i| u64_at(data, HEADER + i * ENTRY))
        .find(|&next| next > addr)
        .map(|next| (addr, next))
}

/// Адрес символа по имени: полное имя (`kernel::mouse::sensitivity`) или его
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
            return Some(u64_at(data, e));
        }
        if found.is_some() {
            return None;
        }
        found = Some(u64_at(data, e));
    }
    found
}
