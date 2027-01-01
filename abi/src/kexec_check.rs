//! WP9.7.1: валидация образа ядра для kexec **без перехода**.
//!
//! Чистая логика `kexec --check <path>`: те же проверки, что делает
//! `load_kernel` UEFI-загрузчика перед копированием PT_LOAD, плюс лимит
//! по бюджету свободной памяти и чтение build-id из kallsyms-таблицы
//! образа (если она проштампована `tools/kallsyms.py`). Никакого
//! staging, quiesce и прыжка здесь нет — это подэтапы 9.7.2–9.7.4;
//! решения о подписи образа, судьбе старого образа и подтверждении
//! в shell этот код не предрешает.
//!
//! Бюджет: вызывающий код (ядро) передаёт половину свободной памяти.
//! Файл целиком читается в кучу, а будущий staging (9.7.2) выделит ещё
//! непрерывный блок под span образа, поэтому и файл, и span обязаны
//! влезать в бюджет каждый по отдельности; вторая половина свободной
//! памяти остаётся работающей системе.

use crate::boot::KERNEL_VIRT_BASE;
use crate::elf::{ElfError, ElfFile};
use crate::kaslr::{self, RelocError};

/// Размер страницы образа (как `PAGE_SIZE` загрузчика).
pub const PAGE_SIZE: u64 = 4096;

/// Отчёт успешной проверки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KexecReport {
    /// Размер файла в байтах.
    pub file_bytes: u64,
    /// Число PT_LOAD-сегментов с ненулевым `p_memsz`.
    pub segments: usize,
    /// Нижняя граница span PT_LOAD (`vmin` загрузчика).
    pub vmin: u64,
    /// Верхняя граница span PT_LOAD (исключающая).
    pub vmax: u64,
    /// Страниц под образ: `align_up(vmax - vmin, PAGE_SIZE) / PAGE_SIZE`.
    pub image_pages: u64,
    /// Фактическая точка входа по плану загрузки (`e_entry + slide`).
    pub entry: u64,
    /// WP10.3.3/10.3.4: slide по общему слот-плану
    /// `abi::kaslr::plan_load_base`. У `check` (без энтропии) — 0:
    /// проверка детерминирована и базу не выбирает; случайный slide
    /// выбирает только staging (`check_with_entropy`).
    pub slide: u64,
    /// Фактическая база образа (`vmin + slide`) для staging-таблиц и
    /// `BootInfo.kernel_virt_base` нового ядра.
    pub base: u64,
    /// Build-id из kallsyms-таблицы образа, если таблица есть и цела.
    pub build_id: Option<[u8; 8]>,
    /// WP10.3.2: число RELATIVE-релокаций перемещаемого образа
    /// (0 у прежнего ET_EXEC); таблица полностью провалидирована.
    pub relocations: usize,
}

/// Причина отказа: образ не пригоден для kexec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KexecError {
    /// ELF не прошёл разбор (магия, тип, машина, сегменты вне файла…).
    Elf(ElfError),
    /// Нет ни одного PT_LOAD с ненулевым `p_memsz`.
    NoLoadSegments,
    /// `vmin` ниже `KERNEL_VIRT_BASE` или не выровнен на страницу:
    /// образ слинкован не как ядро (проверка загрузчика).
    BadBase { vmin: u64 },
    /// Сегмент нарушает выравнивание: `p_align` не степень двойки либо
    /// `p_vaddr` и `p_offset` не согласованы по модулю `p_align`.
    BadAlignment { vaddr: u64, align: u64 },
    /// Точка входа вне span PT_LOAD (проверка загрузчика).
    EntryOutsideSpan { entry: u64, vmin: u64, vmax: u64 },
    /// Файл или span образа не влезает в бюджет свободной памяти.
    TooLarge { needed: u64, budget: u64 },
    /// WP10.3.2: таблица RELATIVE-релокаций ET_DYN-образа невалидна.
    Relocations(RelocError),
}

impl KexecError {
    /// Короткое описание для shell/журнала.
    pub fn as_str(self) -> &'static str {
        match self {
            KexecError::Elf(e) => e.as_str(),
            KexecError::NoLoadSegments => "no loadable segments",
            KexecError::BadBase { .. } => "not linked at KERNEL_VIRT_BASE",
            KexecError::BadAlignment { .. } => "segment alignment mismatch",
            KexecError::EntryOutsideSpan { .. } => "entry point outside of loaded image",
            KexecError::TooLarge { .. } => "image exceeds free-memory budget",
            KexecError::Relocations(e) => e.as_str(),
        }
    }
}

/// Проверяет образ ядра в памяти. `budget_bytes` — лимит и на размер
/// файла, и на span образа (см. заголовок модуля). Slide в отчёте — 0:
/// это валидация, а не выбор базы.
pub fn check(data: &[u8], budget_bytes: u64) -> Result<KexecReport, KexecError> {
    check_with_entropy(data, budget_bytes, None)
}

/// WP10.3.4: та же проверка для kexec staging с выбором случайного
/// slide из энтропии ядра — как загрузчик выбирает базу при обычной
/// загрузке, иначе kexec откатывал бы KASLR на фиксированную базу.
/// Неперемещаемый ET_EXEC slide не получает (релокаций у него нет).
pub fn check_with_entropy(
    data: &[u8],
    budget_bytes: u64,
    entropy: Option<u64>,
) -> Result<KexecReport, KexecError> {
    if data.len() as u64 > budget_bytes {
        return Err(KexecError::TooLarge { needed: data.len() as u64, budget: budget_bytes });
    }
    // parse() проверяет заголовок, таблицу программ и то, что каждый
    // PT_LOAD целиком лежит внутри файла (p_offset + p_filesz), а также
    // p_filesz <= p_memsz и отсутствие переполнения p_vaddr + p_memsz.
    // WP10.3.2: образ ядра теперь перемещаемый ET_DYN; прежний ET_EXEC
    // принимается тем же путём (релокаций у него нет).
    let elf = ElfFile::parse_kernel(data).map_err(KexecError::Elf)?;
    let (vmin, vmax) = elf.load_span().ok_or(KexecError::NoLoadSegments)?;
    if vmin < KERNEL_VIRT_BASE || vmin % PAGE_SIZE != 0 {
        return Err(KexecError::BadBase { vmin });
    }
    let mut segments = 0usize;
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        segments += 1;
        // ELF-инвариант выравнивания: p_align — 0/1 или степень двойки, и
        // p_vaddr ≡ p_offset (mod p_align). Загрузчик копирует сегменты
        // в непрерывный блок по смещению от vmin, поэтому рассогласование
        // означало бы образ, который нельзя отобразить страницами как есть.
        let align = ph.p_align;
        if align > 1 && (!align.is_power_of_two() || ph.p_vaddr % align != ph.p_offset % align) {
            return Err(KexecError::BadAlignment { vaddr: ph.p_vaddr, align });
        }
    }
    let entry = elf.entry();
    if entry < vmin || entry >= vmax {
        return Err(KexecError::EntryOutsideSpan { entry, vmin, vmax });
    }
    // WP10.3.3/10.3.4: база выбирается тем же слот-планом, что в
    // загрузчике; случайный slide — только для перемещаемого ET_DYN
    // и только когда вызывающий дал энтропию (staging, не --check).
    let slide = match entropy {
        Some(rand) if elf.header().e_type == crate::elf::ET_DYN => {
            kaslr::pick_slide(rand, vmax - vmin).unwrap_or(0)
        }
        _ => 0,
    };
    let plan = kaslr::plan_load_base(vmin, vmax, entry, slide)
        .ok_or(KexecError::BadBase { vmin })?;
    let image_bytes = (vmax - vmin).div_ceil(PAGE_SIZE) * PAGE_SIZE;
    if image_bytes > budget_bytes {
        return Err(KexecError::TooLarge { needed: image_bytes, budget: budget_bytes });
    }
    // WP10.3.2: та же валидация релокаций, что при загрузке stub-ом:
    // --check обязан отказать образу, который загрузчик не применит.
    let relocations = kaslr::validate_kernel_relocations(data, &elf).map_err(KexecError::Relocations)?;
    Ok(KexecReport {
        file_bytes: data.len() as u64,
        segments,
        vmin,
        vmax,
        image_pages: image_bytes / PAGE_SIZE,
        entry: plan.entry,
        slide: plan.slide,
        base: plan.base,
        build_id: build_id_in(data),
        relocations,
    })
}

// ─── Build-id из kallsyms-таблицы образа ────────────────────────────────────
//
// Формат таблицы — `kernel/src/kallsyms.rs`: заголовок 32 Б (магия
// `KSYMTAB3` — записи хранят offset от link-base, WP10.3.3; число
// записей, смещение и длина пула имён, FNV-1a от
// байтов [24..конец таблицы), build-id в байтах [24..32)), затем записи
// по 24 Б и пул имён. Непроштампованный образ содержит заполнитель
// `COSKSYM_EMPTY___` вместо таблицы — тогда build-id нет.

const KSYM_MAGIC: &[u8; 8] = b"KSYMTAB3";
const KSYM_HEADER: usize = 32;
const KSYM_ENTRY: usize = 24;

fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Ищет целую kallsyms-таблицу в образе и возвращает её build-id.
/// Кандидат по магии принимается только если раскладка таблицы влезает
/// в файл и FNV-1a сходится: сама магия встречается и как константа
/// в `.rodata` ядра, такие совпадения отбрасываются проверкой.
pub fn build_id_in(data: &[u8]) -> Option<[u8; 8]> {
    let mut from = 0usize;
    while from + KSYM_HEADER <= data.len() {
        let rel = data[from..].windows(KSYM_MAGIC.len()).position(|w| w == KSYM_MAGIC)?;
        let at = from + rel;
        if let Some(id) = build_id_at(data, at) {
            return Some(id);
        }
        from = at + 1;
    }
    None
}

/// Build-id таблицы по смещению `at`, если заголовок и FNV сходятся.
fn build_id_at(data: &[u8], at: usize) -> Option<[u8; 8]> {
    let table = data.get(at..)?;
    if table.len() < KSYM_HEADER || &table[..8] != KSYM_MAGIC {
        return None;
    }
    let count = u32_at(table, 8) as usize;
    let names_off = u32_at(table, 12) as usize;
    let names_len = u32_at(table, 16) as usize;
    let entries_end = KSYM_HEADER.checked_add(count.checked_mul(KSYM_ENTRY)?)?;
    let end = names_off.checked_add(names_len)?;
    if entries_end > names_off || end > table.len() {
        return None;
    }
    if fnv1a(&table[24..end]) != u32_at(table, 20) {
        return None;
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&table[24..32]);
    Some(id)
}

#[cfg(test)]
mod tests;
