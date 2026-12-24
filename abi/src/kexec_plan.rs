//! WP9.7.2: чистая логика плана перехода kexec — синтез карты памяти,
//! проверка биткарты фреймов нового ядра, размер HHDM, оценка таблиц
//! страниц и кодирование трамплина. **Без перехода**: здесь нет ни
//! выделения памяти, ни записи в чужую память, ни исполнения трамплина;
//! ядро (`kernel/src/kexec.rs`) выделяет диапазоны, строит staging по
//! этому плану и всегда откатывает всё обратно (подэтап 9.7.2).
//! Подпись образа, судьба старого образа и подтверждение в shell этим
//! кодом не предрешаются — это решения владельца перед 9.7.4.
//!
//! Контракт входа нового ядра тот же, что у UEFI-загрузчика: образ,
//! `BootInfo`, копия карты памяти и таблицы страниц лежат в памяти,
//! помеченной в передаваемой карте как `LoaderData` — аллокатор фреймов
//! нового ядра такую память не трогает (`is_usable_after_exit` её не
//! включает). Синтез карты — сердце подэтапа: ошибка здесь означала бы,
//! что новое ядро переиспользует собственную память под биткарту,
//! кучу или страницы процессов.

use crate::boot::{efi_memory_type, EfiMemoryDescriptor};

/// Размер страницы (как `PAGE_SIZE` загрузчика и ядра).
pub const PAGE_SIZE: u64 = 4096;

/// Первый мегабайт аллокатор фреймов не выдаёт никогда (зеркало
/// `LOW_RESERVED` в `kernel/src/memory/frame.rs`).
pub const LOW_RESERVED: u64 = 0x10_0000;

/// Атрибут `EFI_MEMORY_RUNTIME`: у синтезированных `LoaderData`-кусков
/// снимается — staging не является runtime-памятью прошивки.
const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

const GIB: u64 = 1024 * 1024 * 1024;

/// Физический диапазон страниц `[start, start + pages * PAGE_SIZE)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRange {
    /// Начало, выровнено на страницу.
    pub start: u64,
    /// Число страниц (> 0 у валидного диапазона).
    pub pages: u64,
}

impl PhysRange {
    /// Конец диапазона (исключающий); переполнение — `u64::MAX`.
    pub fn end(self) -> u64 {
        self.start
            .saturating_add(self.pages.saturating_mul(PAGE_SIZE))
    }

    /// Пересекаются ли диапазоны (касание границ — не пересечение).
    pub fn overlaps(self, other: PhysRange) -> bool {
        self.start < other.end() && other.start < self.end()
    }
}

/// Причина отказа плана: staging по таким входным данным строить нельзя.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Диапазон staging пуст (`pages == 0`).
    EmptyRange { start: u64 },
    /// Начало диапазона не выровнено на страницу.
    UnalignedRange { start: u64 },
    /// Диапазоны staging не отсортированы по возрастанию или пересекаются.
    OverlappingRanges,
    /// Диапазон не покрыт целиком памятью, которую ядро вправе забрать
    /// после ExitBootServices: вырезать `LoaderData` можно только из неё,
    /// иначе синтез украл бы Runtime/ACPI/MMIO или дыру в карте.
    RangeOutsideUsable { start: u64 },
    /// Входной дескриптор битый: начало не выровнено на страницу
    /// (спецификация UEFI выравнивание гарантирует).
    BadDescriptor { start: u64 },
    /// Выходной буфер дескрипторов мал; `needed` — сколько нужно.
    OutputTooSmall { needed: usize },
    /// В синтезированной карте нет Conventional-региона под биткарту
    /// фреймов нового ядра: оно не смогло бы стартовать.
    NoBitmapRegion,
    /// Биткарта фреймов нового ядра легла бы на диапазон staging.
    BitmapOverlapsStaged,
    /// Диапазон staging в синтезированной карте не помечен `LoaderData`
    /// целиком: новое ядро переиспользовало бы эту память.
    StagedNotLoaderData { start: u64 },
    /// HHDM не покрывает RAM/фреймбуфер/staging либо не кратен 1 ГиБ
    /// либо абсурдно велик для таблиц загрузочного образца.
    BadHhdmSize { hhdm_size: u64 },
    /// Буфер трамплина меньше [`TRAMPOLINE_LEN`].
    TrampolineBufferTooSmall,
}

impl PlanError {
    /// Короткое описание для shell/журнала.
    pub fn as_str(self) -> &'static str {
        match self {
            PlanError::EmptyRange { .. } => "empty staging range",
            PlanError::UnalignedRange { .. } => "staging range not page aligned",
            PlanError::OverlappingRanges => "staging ranges overlap or unsorted",
            PlanError::RangeOutsideUsable { .. } => "staging range outside usable memory",
            PlanError::BadDescriptor { .. } => "memory map descriptor not page aligned",
            PlanError::OutputTooSmall { .. } => "synthesized memory map buffer too small",
            PlanError::NoBitmapRegion => "no conventional region for the new frame bitmap",
            PlanError::BitmapOverlapsStaged => "new frame bitmap would overlap staging",
            PlanError::StagedNotLoaderData { .. } => "staging range not marked LoaderData",
            PlanError::BadHhdmSize { .. } => "HHDM size does not cover RAM/framebuffer/staging",
            PlanError::TrampolineBufferTooSmall => "trampoline buffer too small",
        }
    }
}

/// Проверяет список диапазонов staging: непустые, выровненные,
/// отсортированные по возрастанию и непересекающиеся. Вызывающий код
/// сортирует сам (в ядре диапазонов пять, сортировка фиксированного
/// массива не требует кучи).
fn validate_ranges(staged: &[PhysRange]) -> Result<(), PlanError> {
    let mut prev_end = 0u64;
    for (i, range) in staged.iter().enumerate() {
        if range.pages == 0 {
            return Err(PlanError::EmptyRange { start: range.start });
        }
        if range.start % PAGE_SIZE != 0 {
            return Err(PlanError::UnalignedRange { start: range.start });
        }
        if range.end() <= range.start {
            return Err(PlanError::RangeOutsideUsable { start: range.start });
        }
        if i > 0 && range.start < prev_end {
            return Err(PlanError::OverlappingRanges);
        }
        prev_end = range.end();
    }
    Ok(())
}

/// Покрыт ли `[start, end)` целиком дескрипторами, для которых
/// `accept(ty)` истинно. Порядок дескрипторов не предполагается.
fn covered_by(
    map: &[EfiMemoryDescriptor],
    start: u64,
    end: u64,
    accept: fn(u32) -> bool,
) -> bool {
    let mut cursor = start;
    while cursor < end {
        // Дескриптор, продолжающий покрытие с cursor; дыра или
        // неприемлемый тип на cursor — покрытие неполное.
        let mut next = cursor;
        for d in map {
            if d.number_of_pages == 0 || !accept(d.ty) {
                continue;
            }
            let d_start = d.physical_start;
            let d_end = d_start.saturating_add(d.number_of_pages.saturating_mul(PAGE_SIZE));
            if d_start <= cursor && cursor < d_end {
                next = next.max(d_end);
            }
        }
        if next == cursor {
            return false;
        }
        cursor = next;
    }
    true
}

/// Синтезирует карту памяти для нового ядра: копия входной, в которой
/// каждый диапазон staging вырезан из исходных дескрипторов и помечен
/// `LoaderData` (разрезание дескрипторов на границах диапазонов).
/// Остальные дескрипторы и их порядок сохраняются как есть.
///
/// Диапазоны обязаны целиком лежать в памяти `is_usable_after_exit`
/// (Conventional/BootServices/LoaderCode): именно оттуда аллокатор
/// фреймов действующего ядра их и выделил; всё прочее — отказ, а не
/// молчаливая кража чужой памяти. Соседние `LoaderData`-куски не
/// сливаются: число дескрипторов растёт не более чем на 2 на диапазон,
/// вызывающий размеряет `out` как `input.len() + 2 * staged.len()`.
///
/// Возвращает число записанных дескрипторов.
pub fn synthesize_map(
    input: &[EfiMemoryDescriptor],
    staged: &[PhysRange],
    out: &mut [EfiMemoryDescriptor],
) -> Result<usize, PlanError> {
    validate_ranges(staged)?;
    for d in input {
        if d.number_of_pages > 0 && d.physical_start % PAGE_SIZE != 0 {
            return Err(PlanError::BadDescriptor { start: d.physical_start });
        }
    }
    for range in staged {
        if !covered_by(input, range.start, range.end(), efi_memory_type::is_usable_after_exit) {
            return Err(PlanError::RangeOutsideUsable { start: range.start });
        }
    }
    // Два прохода одной логикой: сначала подсчёт (честный
    // OutputTooSmall без частичной записи), затем запись.
    let needed = emit_map(input, staged, None);
    if needed > out.len() {
        return Err(PlanError::OutputTooSmall { needed });
    }
    Ok(emit_map(input, staged, Some(out)))
}

/// Проход разрезания: без `out` только считает дескрипторы.
fn emit_map(
    input: &[EfiMemoryDescriptor],
    staged: &[PhysRange],
    mut out: Option<&mut [EfiMemoryDescriptor]>,
) -> usize {
    let mut count = 0usize;
    for d in input {
        if d.number_of_pages == 0 {
            continue;
        }
        let d_start = d.physical_start;
        let d_end = d_start.saturating_add(d.number_of_pages.saturating_mul(PAGE_SIZE));
        let mut cursor = d_start;
        while cursor < d_end {
            // Кусок внутри диапазона staging помечается LoaderData,
            // кусок вне — сохраняет исходный тип; граница куска —
            // ближайшая граница диапазона или конец дескриптора.
            let inside = staged.iter().find(|r| r.start <= cursor && cursor < r.end());
            let (piece_end, ty) = match inside {
                Some(range) => (range.end().min(d_end), efi_memory_type::LOADER_DATA),
                None => {
                    let next_boundary = staged
                        .iter()
                        .map(|r| r.start)
                        .filter(|&s| cursor < s && s < d_end)
                        .min()
                        .unwrap_or(d_end);
                    (next_boundary, d.ty)
                }
            };
            if let Some(buf) = out.as_deref_mut() {
                buf[count] = EfiMemoryDescriptor {
                    ty,
                    pad: 0,
                    physical_start: cursor,
                    virtual_start: 0,
                    number_of_pages: (piece_end - cursor) / PAGE_SIZE,
                    attribute: if ty == efi_memory_type::LOADER_DATA {
                        d.attribute & !EFI_MEMORY_RUNTIME
                    } else {
                        d.attribute
                    },
                };
            }
            count += 1;
            cursor = piece_end;
        }
    }
    count
}

/// Куда новое ядро положит биткарту фреймов по этой карте — точное
/// зеркало `frame::init` ядра: размер биткарты от высшего конца
/// usable-памяти, размещение — начало первого (в порядке карты)
/// Conventional-региона не ниже первого мегабайта достаточного размера.
pub fn bitmap_region(map: &[EfiMemoryDescriptor]) -> Option<PhysRange> {
    let mut highest_end = 0u64;
    for d in map {
        if efi_memory_type::is_usable_after_exit(d.ty) {
            highest_end = highest_end.max(
                d.physical_start
                    .saturating_add(d.number_of_pages.saturating_mul(PAGE_SIZE)),
            );
        }
    }
    let total_frames = highest_end / PAGE_SIZE;
    let words = total_frames.div_ceil(64);
    let bitmap_pages = (words * 8).div_ceil(PAGE_SIZE);
    map.iter()
        .find(|d| {
            d.ty == efi_memory_type::CONVENTIONAL
                && d.physical_start >= LOW_RESERVED
                && d.number_of_pages >= bitmap_pages
        })
        .map(|d| PhysRange { start: d.physical_start, pages: bitmap_pages })
}

/// Размер HHDM по образцу загрузчика: покрыть RAM (только `is_ram`,
/// зарезервированные дыры HHDM не раздувают), фреймбуфер (может лежать
/// вне RAM) и минимум 4 ГиБ, округлить вверх до 1 ГиБ.
pub fn hhdm_size_for(map: &[EfiMemoryDescriptor], framebuffer_end: u64) -> u64 {
    let mut max_phys = 0u64;
    for d in map {
        if efi_memory_type::is_ram(d.ty) {
            max_phys = max_phys.max(
                d.physical_start
                    .saturating_add(d.number_of_pages.saturating_mul(PAGE_SIZE)),
            );
        }
    }
    let need = max_phys.max(4 * GIB).max(framebuffer_end);
    need.div_ceil(GIB) * GIB
}

/// Верхняя оценка числа страниц таблиц образца загрузчика
/// (identity + HHDM 2-МиБ страницами, образ ядра 4-КиБ страницами):
/// пул таблиц staging выделяется этим размером одним непрерывным
/// блоком, неиспользованные страницы пула остаются `LoaderData`.
pub fn table_pages(hhdm_size: u64, image_pages: u64) -> u64 {
    // На каждое из отображений identity/HHDM: PDPT на 512 ГиБ и PD на 1 ГиБ.
    let per_map = hhdm_size.div_ceil(512 * GIB).max(1) + hhdm_size.div_ceil(GIB).max(1);
    // Образ: PDPT + PD + PT на каждые 512 страниц, +1 PT на случай,
    // что span пересекает лишнюю границу 2 МиБ.
    let kernel = 2 + image_pages.div_ceil(512) + 1;
    // PML4.
    1 + 2 * per_map + kernel
}

/// Полная проверка плана перед тем, как staging считается построенным:
/// каждый диапазон целиком `LoaderData` в синтезированной карте,
/// биткарта нового ядра существует и не пересекается со staging,
/// HHDM покрывает RAM, фреймбуфер и все диапазоны staging.
/// Возвращает диапазон биткарты (для отчёта).
pub fn verify_plan(
    synthesized: &[EfiMemoryDescriptor],
    staged: &[PhysRange],
    hhdm_size: u64,
    framebuffer_end: u64,
) -> Result<PhysRange, PlanError> {
    validate_ranges(staged)?;
    for range in staged {
        if !covered_by(synthesized, range.start, range.end(), |ty| {
            ty == efi_memory_type::LOADER_DATA
        }) {
            return Err(PlanError::StagedNotLoaderData { start: range.start });
        }
    }
    let bitmap = bitmap_region(synthesized).ok_or(PlanError::NoBitmapRegion)?;
    if staged.iter().any(|r| r.overlaps(bitmap)) {
        return Err(PlanError::BitmapOverlapsStaged);
    }
    // Таблицы образца загрузчика отображают [0, hhdm_size) тождественно
    // и в HHDM; всё, к чему новое ядро обратится до своих таблиц
    // (BootInfo, карта, образ через HHDM, фреймбуфер), обязано влезать.
    let staged_end = staged.iter().map(|r| r.end()).max().unwrap_or(0);
    if hhdm_size % GIB != 0
        || hhdm_size < hhdm_size_for(synthesized, framebuffer_end)
        || hhdm_size < staged_end
        || hhdm_size > 256 * GIB
    {
        return Err(PlanError::BadHhdmSize { hhdm_size });
    }
    Ok(bitmap)
}

/// Длина закодированного трамплина перехода в байтах.
pub const TRAMPOLINE_LEN: usize = 41;

/// Кодирует трамплин перехода в отдельную страницу: `cli; cld;
/// mov rax, pml4; mov cr3, rax; mov rdi, boot_info; mov rax, entry;
/// jmp rax; hlt; jmp $-3`. Это та же последовательность, что
/// `enter_kernel` загрузчика, но как данные страницы staging:
/// в подэтапе 9.7.2 трамплин только строится и **не исполняется**
/// (исполнение — 9.7.4, там же трамплин надо отобразить исполняемым
/// в действующих таблицах: HHDM ядра помечен NX).
/// Возвращает число записанных байт ([`TRAMPOLINE_LEN`]).
pub fn encode_trampoline(
    pml4: u64,
    boot_info: u64,
    entry: u64,
    out: &mut [u8],
) -> Result<usize, PlanError> {
    if out.len() < TRAMPOLINE_LEN {
        return Err(PlanError::TrampolineBufferTooSmall);
    }
    let mut at = 0usize;
    let mut emit = |bytes: &[u8], out: &mut [u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    emit(&[0xFA], out); // cli
    emit(&[0xFC], out); // cld
    emit(&[0x48, 0xB8], out); // mov rax, imm64
    emit(&pml4.to_le_bytes(), out);
    emit(&[0x48, 0x0F, 0x22, 0xD8], out); // mov cr3, rax
    emit(&[0x48, 0xBF], out); // mov rdi, imm64
    emit(&boot_info.to_le_bytes(), out);
    emit(&[0x48, 0xB8], out); // mov rax, imm64
    emit(&entry.to_le_bytes(), out);
    emit(&[0xFF, 0xE0], out); // jmp rax
    emit(&[0xF4, 0xEB, 0xFD], out); // hlt; jmp $-3 (страховка, недостижимо)
    debug_assert_eq!(at, TRAMPOLINE_LEN);
    Ok(at)
}

#[cfg(test)]
mod tests;
