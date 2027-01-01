//! WP9.7.1/9.7.2: `kexec --check <path>` — валидация образа ядра без
//! перехода; `kexec --stage <path>` — staging перехода с полным откатом.
//!
//! `--check`: файл читается через vfs, чистая логика —
//! `abi::kexec_check` (те же проверки, что `load_kernel` загрузчика).
//! `--stage` играет роль загрузчика изнутри: непрерывный блок под
//! образ (PT_LOAD скопированы, .bss занулён выделением), страницы под
//! новый `BootInfo` и копию карты памяти, таблицы страниц
//! identity+HHDM+ядро по образцу `uefi-stub/paging.rs`, трамплин
//! перехода в отдельной странице; все диапазоны помечены `LoaderData`
//! в синтезированной карте (`abi::kexec_plan`), framebuffer/RSDP/
//! efi_system_table скопированы из текущего `BootInfo`. Затем всё
//! освобождается: доказательство отката до точки невозврата —
//! свободные фреймы до и после равны. Трамплин только строится и не
//! исполняется; quiesce устройств, остановка AP и прыжок — подэтапы
//! 9.7.3–9.7.4. Подпись образа, судьба старого образа (утечка при
//! реальном переходе) и подтверждение в shell — решения владельца,
//! этот код их не предрешает и переход не выполняет ни при каких
//! аргументах: staging всегда откатывается целиком.
//!
//! Лимит памяти: бюджет — половина свободной RAM. Размер файла
//! проверяется по `stat` **до** чтения, чтобы огромный файл не
//! выделял кучу впустую; span образа и суммарный staging проверяются
//! тем же бюджетом (файл в куче и staging существуют одновременно,
//! вторая половина свободной памяти остаётся работающей системе).
//! Чтение с диска идёт без удержанных замков ядра (INV-3):
//! shell-контекст, внутри vfs — только замок тома на время операции.
//!
//! Учёт фреймов отката честный, а не подогнанный: свободные фреймы
//! замеряются после чтения файла и предвыделения буферов и сразу
//! после освобождения staging, до форматирования отчёта; между
//! замерами staging не выделяет кучу (фиксированные массивы и
//! предвыделенные буферы), поэтому разница могла бы дать только
//! чужая активность системы — и она была бы видна в строке как есть.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use abi::boot::{BOOT_INFO_MAGIC, BootInfo, EfiMemoryDescriptor, HHDM_BASE, MemoryMapInfo};
use abi::elf::ElfFile;
use abi::kexec_check::{self, KexecError};
use abi::kexec_plan::{self, PhysRange, PlanError};
use abi::sys::errno;

use crate::memory::{self, frame, phys_to_virt};
use crate::vfs;

const PAGE_SIZE: u64 = kexec_check::PAGE_SIZE;
/// Диапазонов staging: образ, таблицы, карта памяти, BootInfo, трамплин.
const STAGED_RANGES: usize = 5;

/// Бюджет: половина свободной физической памяти в байтах.
fn budget_bytes() -> u64 {
    frame::stats().free * PAGE_SIZE / 2
}

/// Читает файл образа с проверкой размера по `stat` до чтения.
fn read_image(cwd: &str, path: &str, budget: u64) -> Result<Vec<u8>, String> {
    let entry = vfs::stat(cwd, path).map_err(|e| format!("{path}: {}", errno::describe(e)))?;
    if entry.is_dir() {
        return Err(format!("{path}: {}", errno::describe(errno::EISDIR)));
    }
    if u64::from(entry.size) > budget {
        return Err(format!(
            "{path}: refused: {} ({} bytes, budget {} bytes of free memory)",
            KexecError::TooLarge { needed: u64::from(entry.size), budget }.as_str(),
            entry.size,
            budget
        ));
    }
    // Диск — до замков (INV-3): замков ядра здесь не удержано, vfs сам
    // берёт замок тома на время чтения.
    vfs::read_all(cwd, path).map_err(|e| format!("{path}: {}", errno::describe(e)))
}

/// Проверяет образ по пути; возвращает строку отчёта или причину отказа
/// (обе — для печати в shell, отказ без префикса `kexec:`).
pub fn check(cwd: &str, path: &str) -> Result<String, String> {
    let budget = budget_bytes();
    let data = read_image(cwd, path, budget)?;
    let report = kexec_check::check(&data, budget).map_err(|e| match e {
        KexecError::TooLarge { needed, budget } => format!(
            "{path}: refused: {} ({} bytes, budget {} bytes of free memory)",
            e.as_str(),
            needed,
            budget
        ),
        _ => format!("{path}: refused: {}", e.as_str()),
    })?;
    let build_id = match report.build_id {
        Some(id) => {
            let mut hex = String::with_capacity(16);
            for byte in id {
                hex.push_str(&format!("{byte:02x}"));
            }
            hex
        }
        None => String::from("none"),
    };
    Ok(format!(
        "{path} ok, {} bytes, entry {:#x}, {} page(s) image ({} segment(s), span {:#x}-{:#x}), {} relocations, slide {:#x}, build-id {} (check only, no transition)",
        report.file_bytes,
        report.entry,
        report.image_pages,
        report.segments,
        report.vmin,
        report.vmax,
        report.relocations,
        report.slide,
        build_id
    ))
}

// ─── WP9.7.2: staging с полным откатом ─────────────────────────────────────

/// Отчёт построенного (и уже откаченного) staging: только числа,
/// форматирование — после замера свободных фреймов.
#[derive(Clone, Copy)]
struct StageReport {
    /// WP10.3.4: случайный slide staging по общему слот-плану.
    slide: u64,
    image_start: u64,
    image_end: u64,
    bootinfo: u64,
    descriptors: usize,
    table_pages: u64,
    pml4: u64,
    trampoline: u64,
    bitmap: u64,
}

/// Причина отказа staging (без кучи: форматирование после замера).
#[derive(Clone, Copy)]
enum StageFailure {
    Check(KexecError),
    Plan(PlanError),
    /// Непрерывного блока под диапазон не нашлось (честный ENOMEM,
    /// уже выделенное откачено guard-ом).
    NoMemory(&'static str),
    /// Построенный staging не прошёл обратную проверку содержимого.
    Verify(&'static str),
}

impl StageFailure {
    fn describe(self, path: &str) -> String {
        match self {
            StageFailure::Check(KexecError::TooLarge { needed, budget }) => format!(
                "{path}: refused: {} ({} bytes, budget {} bytes of free memory)",
                KexecError::TooLarge { needed, budget }.as_str(),
                needed,
                budget
            ),
            StageFailure::Check(e) => format!("{path}: refused: {}", e.as_str()),
            StageFailure::Plan(e) => format!("{path}: refused: {}", e.as_str()),
            StageFailure::NoMemory(what) => {
                format!("{path}: refused: no contiguous memory for {what} (ENOMEM)")
            }
            StageFailure::Verify(what) => {
                format!("{path}: refused: staged {what} failed read-back verification")
            }
        }
    }
}

/// Владение диапазонами staging: `Drop` освобождает всё, на любом
/// пути выхода. Двойного освобождения нет: диапазон записывается
/// один раз при выделении и освобождается один раз в `Drop`.
struct StagedRanges {
    ranges: [PhysRange; STAGED_RANGES],
    count: usize,
}

impl StagedRanges {
    fn new() -> Self {
        StagedRanges { ranges: [PhysRange { start: 0, pages: 0 }; STAGED_RANGES], count: 0 }
    }

    /// Выделяет непрерывный занулённый блок и берёт его под откат.
    fn alloc(&mut self, pages: u64, what: &'static str) -> Result<u64, StageFailure> {
        debug_assert!(self.count < STAGED_RANGES);
        let start = frame::alloc_contiguous(pages as usize)
            .ok_or(StageFailure::NoMemory(what))?;
        self.ranges[self.count] = PhysRange { start, pages };
        self.count += 1;
        Ok(start)
    }

    /// Диапазоны, отсортированные по началу (требование плана).
    fn sorted(&self) -> [PhysRange; STAGED_RANGES] {
        let mut sorted = self.ranges;
        sorted[..self.count].sort_unstable_by_key(|r| r.start);
        sorted
    }
}

impl Drop for StagedRanges {
    fn drop(&mut self) {
        for range in &self.ranges[..self.count] {
            for page in 0..range.pages {
                frame::free(range.start + page * PAGE_SIZE);
            }
        }
    }
}

/// Строит staging образа по пути и **полностью откатывает** его;
/// возвращает строку отчёта или причину отказа (без префикса `kexec:`).
/// Переход не выполняется никогда: трамплин не исполняется, AP и
/// устройства не трогаются.
pub fn stage(cwd: &str, path: &str) -> Result<String, String> {
    let free_entry = frame::stats().free;
    let budget = budget_bytes();
    let data = match read_image(cwd, path, budget) {
        Ok(data) => data,
        Err(reason) => {
            let free_after = frame::stats().free;
            return Err(format!(
                "{reason} (stage rolled back, frames free {free_entry} -> {free_after})"
            ));
        }
    };
    // Буферы карты — до замера: между замерами staging кучу не выделяет.
    let boot = crate::boot_info();
    let input: Vec<EfiMemoryDescriptor> = memory::memory_map(boot).collect();
    let mut synthesized =
        alloc::vec![EfiMemoryDescriptor::default(); input.len() + 2 * STAGED_RANGES];
    let free_before = frame::stats().free;
    let result = stage_inner(&data, budget, boot, &input, &mut synthesized);
    // Guard внутри stage_inner уже освободил все диапазоны.
    let free_after = frame::stats().free;
    match result {
        Ok(r) => Ok(format!(
            "staged image phys {:#x}-{:#x}, slide {:#x}, bootinfo {:#x}, memmap {} descriptors, \
             tables {} page(s) pml4 {:#x}, trampoline {:#x}, bitmap {:#x}, \
             rolled back, frames free {free_before} -> {free_after} (stage only, no transition)",
            r.image_start,
            r.image_end,
            r.slide,
            r.bootinfo,
            r.descriptors,
            r.table_pages,
            r.pml4,
            r.trampoline,
            r.bitmap
        )),
        Err(failure) => Err(format!(
            "{} (stage rolled back, frames free {free_before} -> {free_after})",
            failure.describe(path)
        )),
    }
}

/// Тело staging: валидация, выделение, построение, проверка плана.
/// Куча не выделяется; guard откатывает диапазоны при любом исходе.
fn stage_inner(
    data: &[u8],
    budget: u64,
    boot: &BootInfo,
    input: &[EfiMemoryDescriptor],
    synthesized: &mut [EfiMemoryDescriptor],
) -> Result<StageReport, StageFailure> {
    // WP10.3.4: staging выбирает случайный slide из случайности ядра,
    // как загрузчик при обычной загрузке; --check базу не выбирает.
    let report = kexec_check::check_with_entropy(data, budget, Some(crate::aslr::random_u64()))
        .map_err(StageFailure::Check)?;
    let framebuffer_end = if boot.framebuffer.size == 0 {
        0
    } else {
        boot.framebuffer.base.saturating_add(boot.framebuffer.size)
    };
    let hhdm_size = kexec_plan::hhdm_size_for(input, framebuffer_end);
    let table_pages = kexec_plan::table_pages(hhdm_size, report.image_pages);
    let descriptor_bytes = core::mem::size_of::<EfiMemoryDescriptor>() as u64;
    let memmap_pages = (synthesized.len() as u64 * descriptor_bytes).div_ceil(PAGE_SIZE);
    let total_pages = report.image_pages + table_pages + memmap_pages + 2;
    if total_pages * PAGE_SIZE > budget {
        return Err(StageFailure::Check(KexecError::TooLarge {
            needed: total_pages * PAGE_SIZE,
            budget,
        }));
    }

    // Образ первым: самый большой непрерывный блок, вероятнее всего
    // откажет именно он; остальные малы.
    let mut guard = StagedRanges::new();
    let image = guard.alloc(report.image_pages, "kernel image")?;
    let tables = guard.alloc(table_pages, "page tables")?;
    let memmap = guard.alloc(memmap_pages, "memory map")?;
    let bootinfo = guard.alloc(1, "BootInfo")?;
    let trampoline = guard.alloc(1, "trampoline")?;
    let sorted = guard.sorted();

    // Синтез и проверка плана — до записи чего-либо: план, по которому
    // биткарта нового ядра легла бы на staging, отклоняется сразу.
    let descriptors = kexec_plan::synthesize_map(input, &sorted, synthesized)
        .map_err(StageFailure::Plan)?;
    let bitmap = kexec_plan::verify_plan(
        &synthesized[..descriptors],
        &sorted,
        hhdm_size,
        framebuffer_end,
    )
    .map_err(StageFailure::Plan)?;

    // Образ: блок занулён выделением (.bss уже нули), копируем PT_LOAD
    // по смещению от vmin — как load_kernel загрузчика.
    // WP10.3.2: перемещаемый ET_DYN или прежний ET_EXEC — как в stub.
    let elf = ElfFile::parse_kernel(data).map_err(|e| StageFailure::Check(KexecError::Elf(e)))?;
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        let bytes = elf
            .segment_data(&ph)
            .map_err(|e| StageFailure::Check(KexecError::Elf(e)))?;
        let dest = phys_to_virt(image + (ph.p_vaddr - report.vmin)) as *mut u8;
        // SAFETY: блок образа выделен guard-ом на image_pages и отображён
        // в HHDM; parse() проверил сегмент внутри файла, а
        // [p_vaddr, p_vaddr + p_memsz) входит в span [vmin, vmax),
        // поэтому dest + bytes.len() внутри блока; источники не
        // пересекаются (файл в куче, образ во фреймах).
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len()) };
    }
    // Обратная проверка: байты сегментов совпадают с файлом, .bss нули.
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        let bytes = elf
            .segment_data(&ph)
            .map_err(|e| StageFailure::Check(KexecError::Elf(e)))?;
        let staged = phys_to_virt(image + (ph.p_vaddr - report.vmin)) as *const u8;
        // SAFETY: тот же диапазон блока образа, что при копировании;
        // p_memsz байт от staged лежат внутри блока по span-проверке.
        let staged = unsafe { core::slice::from_raw_parts(staged, ph.p_memsz as usize) };
        if staged[..bytes.len()] != *bytes
            || staged[bytes.len()..].iter().any(|&b| b != 0)
        {
            return Err(StageFailure::Verify("kernel image"));
        }
    }
    // WP10.3.2/10.3.4: релокации staging-образа при случайном slide —
    // как load_kernel stub-а, база из того же слот-плана
    // abi::kaslr::plan_load_base.
    // Проверка выше шла по байтам файла, поэтому применение после неё:
    // слоты в файле нулевые и после применения обязаны отличаться.
    // SAFETY: блок образа выделен guard-ом на image_pages, отображён в
    // HHDM и целиком принадлежит staging; span образа внутри блока.
    let staged_image = unsafe {
        core::slice::from_raw_parts_mut(
            phys_to_virt(image) as *mut u8,
            (report.image_pages * PAGE_SIZE) as usize,
        )
    };
    let applied = abi::kaslr::apply_kernel_relocations(data, &elf, staged_image, report.slide)
        .map_err(|e| StageFailure::Check(KexecError::Relocations(e)))?;
    if applied != report.relocations {
        return Err(StageFailure::Verify("kernel relocations"));
    }

    // Таблицы страниц по образцу загрузчика из пула staging.
    let mut pool = TablePool { base: tables, pages: table_pages, used: 0 };
    let pml4 = pool.build(hhdm_size, report.base, image, report.image_pages)?;

    // Копия синтезированной карты памяти в её страницы staging.
    // SAFETY: memmap выделен guard-ом на memmap_pages, размер которых
    // посчитан от вместимости synthesized (>= descriptors), отображён
    // в HHDM; источник — предвыделенный буфер, не пересекается.
    unsafe {
        core::ptr::copy_nonoverlapping(
            synthesized.as_ptr(),
            phys_to_virt(memmap) as *mut EfiMemoryDescriptor,
            descriptors,
        );
    }

    // Новый BootInfo: framebuffer/RSDP/efi_system_table — из текущего,
    // остальное описывает staging. Магия обычная BOOT_INFO_MAGIC:
    // расширение boot_source (WP16.3) новому ядру не обещается.
    let new_boot = BootInfo {
        magic: BOOT_INFO_MAGIC,
        framebuffer: boot.framebuffer,
        memory_map: MemoryMapInfo {
            buffer: memmap,
            size: descriptors as u64 * descriptor_bytes,
            descriptor_size: descriptor_bytes,
            descriptor_version: boot.memory_map.descriptor_version,
            reserved: 0,
        },
        kernel_phys_base: image,
        kernel_virt_base: report.base,
        kernel_size: report.image_pages * PAGE_SIZE,
        hhdm_base: HHDM_BASE,
        hhdm_size,
        rsdp_addr: boot.rsdp_addr,
        efi_system_table: boot.efi_system_table,
        loader_pml4: pml4,
        // WP13.1: Live/RAM переживает kexec — барьер нельзя снять
        // переходом. WP10.3.4: источник KASLR — случайность ядра
        // этого staging (slide выбран выше), прежний источник загрузчика
        // к новому образу не относится.
        flags: (boot.flags
            & !(abi::boot::BOOT_FLAG_KASLR_SOURCE_MASK | abi::boot::BOOT_FLAG_KASLR_FORCED))
            | if report.relocations > 0 {
                abi::kaslr::EntropySource::Kernel.flags_bits()
            } else {
                0
            },
    };
    // SAFETY: страница BootInfo выделена guard-ом, отображена в HHDM,
    // размер BootInfo меньше страницы.
    unsafe { core::ptr::write(phys_to_virt(bootinfo) as *mut BootInfo, new_boot) };
    // A/B: решение о слоте и геометрия разделов переживают kexec, иначе
    // новое ядро на GPT-диске потеряло бы корень выбранного слота.
    // Расширение пишется всегда (нулевая магия без GPT), как в stub.
    let slot_info = crate::boot_slot_info().unwrap_or_default();
    // SAFETY: та же страница BootInfo; расширение внутри неё по смещению ABI.
    unsafe {
        core::ptr::write(
            phys_to_virt(bootinfo + abi::boot::BOOT_SLOT_INFO_OFFSET as u64)
                as *mut abi::boot::BootSlotInfo,
            slot_info,
        );
    }

    // Трамплин: только построить, не исполнять (9.7.4). Остаток
    // страницы — int3, чтобы случайный прыжок не ушёл в нули.
    let mut code = [0u8; kexec_plan::TRAMPOLINE_LEN];
    kexec_plan::encode_trampoline(pml4, bootinfo, report.entry, &mut code)
        .map_err(StageFailure::Plan)?;
    // SAFETY: страница трамплина выделена guard-ом и отображена в HHDM;
    // запись ровно одной страницы.
    unsafe {
        let page = phys_to_virt(trampoline) as *mut u8;
        core::ptr::write_bytes(page, 0xCC, PAGE_SIZE as usize);
        core::ptr::copy_nonoverlapping(code.as_ptr(), page, code.len());
    }

    // Обратная проверка BootInfo и трамплина по физическим страницам.
    // SAFETY: страницы BootInfo и трамплина выделены guard-ом выше и
    // отображены в HHDM; читается то, что только что записано.
    let (magic_ok, cli_ok) = unsafe {
        let written = core::ptr::read(phys_to_virt(bootinfo) as *const BootInfo);
        (written.magic == BOOT_INFO_MAGIC && written.kernel_phys_base == image,
         *(phys_to_virt(trampoline) as *const u8) == 0xFA)
    };
    if !magic_ok {
        return Err(StageFailure::Verify("BootInfo"));
    }
    if !cli_ok {
        return Err(StageFailure::Verify("trampoline"));
    }

    Ok(StageReport {
        slide: report.slide,
        image_start: image,
        image_end: image + report.image_pages * PAGE_SIZE,
        bootinfo,
        descriptors,
        table_pages,
        pml4,
        trampoline,
        bitmap: bitmap.start,
    })
    // guard освобождает все пять диапазонов здесь, при любом исходе.
}

// ─── Таблицы страниц staging (образец: uefi-stub/paging.rs) ────────────────

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
const SIZE_2M: u64 = 0x20_0000;

/// Построитель таблиц из непрерывного пула staging: таблицы адресуются
/// физически, доступ к ним — через HHDM действующего ядра. Флаги как у
/// загрузчика (без NX): identity-отображение должно исполнять трамплин
/// после переключения CR3, образ ядра — свой `_start`.
struct TablePool {
    base: u64,
    pages: u64,
    used: u64,
}

impl TablePool {
    /// Следующая страница пула (занулена выделением блока).
    fn alloc_table(&mut self) -> Result<u64, StageFailure> {
        if self.used >= self.pages {
            return Err(StageFailure::NoMemory("page tables (pool exhausted)"));
        }
        let table = self.base + self.used * PAGE_SIZE;
        self.used += 1;
        Ok(table)
    }

    fn entry(&self, table: u64, index: usize) -> *mut u64 {
        debug_assert!(index < 512);
        (phys_to_virt(table) as *mut u64).wrapping_add(index)
    }

    /// Следующая таблица по индексу, создавая её при отсутствии.
    fn next_table(&mut self, table: u64, index: usize) -> Result<u64, StageFailure> {
        // SAFETY: table — страница пула staging, отображена в HHDM,
        // index < 512; запись — только в собственную таблицу пула.
        unsafe {
            let entry = self.entry(table, index).read();
            if entry & PRESENT != 0 {
                return Ok(entry & ADDR_MASK);
            }
            let new = self.alloc_table()?;
            self.entry(table, index).write(new | PRESENT | WRITABLE);
            Ok(new)
        }
    }

    fn map_2m(&mut self, pml4: u64, virt: u64, phys: u64) -> Result<(), StageFailure> {
        let pdpt = self.next_table(pml4, ((virt >> 39) & 0x1FF) as usize)?;
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize)?;
        // SAFETY: pd — таблица пула staging, индекс < 512, запись в неё.
        unsafe {
            self.entry(pd, ((virt >> 21) & 0x1FF) as usize)
                .write((phys & ADDR_MASK) | PRESENT | WRITABLE | HUGE);
        }
        Ok(())
    }

    fn map_4k(&mut self, pml4: u64, virt: u64, phys: u64) -> Result<(), StageFailure> {
        let pdpt = self.next_table(pml4, ((virt >> 39) & 0x1FF) as usize)?;
        let pd = self.next_table(pdpt, ((virt >> 30) & 0x1FF) as usize)?;
        let pt = self.next_table(pd, ((virt >> 21) & 0x1FF) as usize)?;
        // SAFETY: pt — таблица пула staging, индекс < 512, запись в неё.
        unsafe {
            self.entry(pt, ((virt >> 12) & 0x1FF) as usize)
                .write((phys & ADDR_MASK) | PRESENT | WRITABLE);
        }
        Ok(())
    }

    /// Строит identity + HHDM (2-МиБ) и образ ядра (4-КиБ), как
    /// загрузчик; возвращает физический адрес PML4.
    fn build(
        &mut self,
        hhdm_size: u64,
        image_virt: u64,
        image_phys: u64,
        image_pages: u64,
    ) -> Result<u64, StageFailure> {
        let pml4 = self.alloc_table()?;
        let mut offset = 0;
        while offset < hhdm_size {
            self.map_2m(pml4, offset, offset)?;
            self.map_2m(pml4, HHDM_BASE + offset, offset)?;
            offset += SIZE_2M;
        }
        for page in 0..image_pages {
            self.map_4k(
                pml4,
                image_virt + page * PAGE_SIZE,
                image_phys + page * PAGE_SIZE,
            )?;
        }
        Ok(pml4)
    }
}
