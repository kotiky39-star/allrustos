//! WP10.3: план KASLR и релокации перемещаемого образа ядра.
//!
//! 10.3.1: окно базы, выравнивание slide и число слотов — чистая
//! арифметика, чтобы измерение (shell `kaslr`, `/proc/kaslr`) и
//! загрузчик считали одинаково.
//!
//! 10.3.2: ядро — перемещаемый образ (PIC при `code-model=kernel`,
//! линковка `rust-lld -pie`): `ET_DYN` + `PT_DYNAMIC` + `.rela.dyn`
//! только из `R_X86_64_RELATIVE`. Здесь валидация и применение этих
//! релокаций — общий код UEFI-загрузчика и kexec staging: образ ядра
//! самодостаточен (нет `DT_NEEDED`, конструкторов и символьных
//! релокаций), слоты в файле нулевые, значение слота после применения —
//! `addend + slide`; весь путь исполняется при каждой загрузке.
//!
//! 10.3.3: slide-aware потребители при slide=0 — общий план загрузки
//! [`plan_load_base`] для stub и kexec (kallsyms хранит offset от
//! link-base, crashdump несёт slide; см. kernel/src/kallsyms.rs и
//! kernel/src/crashdump/format.rs).
//!
//! 10.3.4: случайный slide включён. Энтропию даёт CPU (`rdrand`, иначе
//! `rdseed`; [`hardware_entropy`]) — общий код UEFI- и legacy-загрузчиков,
//! kexec берёт случайность ядра. Без аппаратной энтропии slide=0 и
//! загрузчик громко пишет об этом в журнал: молчаливой деградации нет,
//! но машина без `rdrand`/`rdseed` всё равно загружается (политика по
//! умолчанию, решение Максима 2026-12-31 — безопасный вариант выбирает
//! исполнитель). Источник кодируется в битах `BootInfo.flags`
//! (`KASLR_SOURCE_*`), точный slide в журнал не печатается.
//!
//! 10.3.5: hardening и края. Выбор слота — multiply-high (Lemire)
//! вместо `rand % slots` (нет модульного смещения к младшим слотам);
//! принудительный slide для краёв слот-плана задаётся только
//! build-time переменной сборки stub (`QAH_KASLR_FORCED_SLIDE`,
//! [`forced_slide`]), не файлом на ESP, и честно помечается битом
//! `BOOT_FLAG_KASLR_FORCED`.

use crate::boot::KERNEL_VIRT_BASE;
use crate::elf::{
    DF_BIND_NOW, DT_DEBUG, DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_HASH, DT_NULL, DT_RELA,
    DT_RELAENT, DT_RELACOUNT, DT_RELASZ, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB, ET_DYN,
    ET_EXEC, ElfFile, R_X86_64_RELATIVE,
};

/// Окно базы ядра: верхние 2 ГиБ адресного пространства.
pub const KERNEL_WINDOW: (u64, u64) = (KERNEL_VIRT_BASE, 0);
/// Выравнивание slide: 64 КиБ. При span ≈5.5 МиБ это ≈32 700 слотов
/// (≈15 бит), совпадение баз двух загрузок ≈3e-5; 2 МиБ дало бы
/// ≈10 бит и флак приёмки ~0.1%.
pub const SLIDE_ALIGN: u64 = 64 * 1024;
/// Максимальный span образа ядра, для которого план применим.
pub const MAX_KERNEL_SPAN: u64 = 64 << 20;

/// Число слотов slide для образа размером `span`; 0, если не помещается
/// или span вне плана. Верх окна — конец адресного пространства (2^64),
/// поэтому размер окна считается как `2^31` от базы.
pub fn slot_count(span: u64) -> u64 {
    if span == 0 || span > MAX_KERNEL_SPAN {
        return 0;
    }
    let window = 1u64 << 31;
    if span > window {
        return 0;
    }
    (window - span) / SLIDE_ALIGN + 1
}

/// Slide из 64-битного случайного числа; `None`, если образ вне плана.
/// WP10.3.5: multiply-high (Lemire) вместо `rand % slots`: остаток от
/// деления смещал распределение к младшим слотам, здесь каждый слот
/// получает почти равный интервал 2^64/slots (отклонение < 1 значения
/// на слот при slots << 2^64).
pub fn pick_slide(rand: u64, span: u64) -> Option<u64> {
    let slots = slot_count(span);
    if slots == 0 {
        return None;
    }
    let slot = ((u128::from(rand) * u128::from(slots)) >> 64) as u64;
    Some(slot * SLIDE_ALIGN)
}

/// WP10.3.5: принудительный slide тестовой сборки stub из build-time
/// спецификации `QAH_KASLR_FORCED_SLIDE`: `0` — первый слот (link-base),
/// `max` — последний слот плана, `tlb` — слот у бывшей тестовой
/// страницы TLB (`0xFFFF_FFFF_C000_0000`, slide `0x4000_0000`), иначе
/// десятичный или `0x`-индекс слота. `None` — спецификация битая или
/// слот вне плана: stub обязан упасть громко, а не откатиться к
/// случайному slide (иначе краевой прогон молча станет обычным).
pub fn forced_slide(spec: &str, span: u64) -> Option<u64> {
    let slots = slot_count(span);
    if slots == 0 {
        return None;
    }
    let slot = match spec {
        "0" => 0,
        "max" => slots - 1,
        "tlb" => 0x4000_0000 / SLIDE_ALIGN,
        _ => {
            let (digits, radix) = match spec.strip_prefix("0x") {
                Some(hex) => (hex, 16),
                None => (spec, 10),
            };
            if digits.is_empty() {
                return None;
            }
            u64::from_str_radix(digits, radix).ok()?
        }
    };
    if slot >= slots {
        return None;
    }
    Some(slot * SLIDE_ALIGN)
}

/// WP10.3.4: откуда взят slide. Коды совпадают с `KASLR_SOURCE_*`
/// в битах `BootInfo.flags` (abi::boot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySource {
    /// Энтропии нет: slide=0, KASLR выключен.
    None,
    Rdrand,
    Rdseed,
    /// Случайность ядра при kexec staging.
    Kernel,
}

impl EntropySource {
    pub fn code(self) -> u64 {
        match self {
            EntropySource::None => 0,
            EntropySource::Rdrand => crate::boot::KASLR_SOURCE_RDRAND,
            EntropySource::Rdseed => crate::boot::KASLR_SOURCE_RDSEED,
            EntropySource::Kernel => crate::boot::KASLR_SOURCE_KERNEL,
        }
    }

    pub fn from_flags(flags: u64) -> Self {
        match (flags & crate::boot::BOOT_FLAG_KASLR_SOURCE_MASK)
            >> crate::boot::BOOT_FLAG_KASLR_SOURCE_SHIFT
        {
            crate::boot::KASLR_SOURCE_RDRAND => EntropySource::Rdrand,
            crate::boot::KASLR_SOURCE_RDSEED => EntropySource::Rdseed,
            crate::boot::KASLR_SOURCE_KERNEL => EntropySource::Kernel,
            _ => EntropySource::None,
        }
    }

    /// Биты для `BootInfo.flags` (остальные флаги не трогает вызывающий).
    pub fn flags_bits(self) -> u64 {
        self.code() << crate::boot::BOOT_FLAG_KASLR_SOURCE_SHIFT
    }

    pub fn name(self) -> &'static str {
        match self {
            EntropySource::None => "none",
            EntropySource::Rdrand => "rdrand",
            EntropySource::Rdseed => "rdseed",
            EntropySource::Kernel => "kernel",
        }
    }
}

/// WP10.3.4: slide из энтропии загрузчика. `None` на входе (нет
/// аппаратной энтропии) или образ вне слот-плана — slide 0 и источник
/// `None`: вызывающий обязан напечатать это в журнал, а не молчать.
pub fn slide_from_entropy(entropy: Option<(u64, EntropySource)>, span: u64) -> (u64, EntropySource) {
    match entropy {
        Some((rand, source)) => match pick_slide(rand, span) {
            Some(slide) => (slide, source),
            None => (0, EntropySource::None),
        },
        None => (0, EntropySource::None),
    }
}

/// Один регистр CPUID (`reg`: 0=EAX, 1=EBX, 2=ECX, 3=EDX), как в ядре
/// WP10.5: rbx сохраняется вручную (LLVM резервирует его), лист сверх
/// максимального даёт 0, а не мусор.
#[cfg(target_arch = "x86_64")]
fn cpuid_reg(leaf: u32, reg: usize) -> u32 {
    let run = |leaf: u32| -> [u32; 4] {
        let eax: u32;
        let ebx: u64;
        let ecx: u32;
        let edx: u32;
        // SAFETY: CPUID доступна на любом x86_64, побочных эффектов нет;
        // rbx сохраняется/восстанавливается внутри блока.
        unsafe {
            core::arch::asm!(
                "mov {rbx_save}, rbx",
                "cpuid",
                "xchg {rbx_save}, rbx",
                rbx_save = out(reg) ebx,
                inout("eax") leaf => eax,
                inout("ecx") 0u32 => ecx,
                out("edx") edx,
                options(nostack, preserves_flags),
            );
        }
        [eax, ebx as u32, ecx, edx]
    };
    if leaf > run(0)[0] {
        return 0;
    }
    run(leaf)[reg]
}

/// Одна попытка `rdrand`/`rdseed`: `None` при CF=0 (генератор занят).
#[cfg(target_arch = "x86_64")]
fn hw_random(rdseed: bool) -> Option<u64> {
    let value: u64;
    let ok: u8;
    // SAFETY: вызывающий проверил бит CPUID соответствующей инструкции;
    // инструкция пишет только регистр и флаги.
    unsafe {
        if rdseed {
            core::arch::asm!(
                "rdseed {value}",
                "setc {ok}",
                value = lateout(reg) value,
                ok = lateout(reg_byte) ok,
            );
        } else {
            core::arch::asm!(
                "rdrand {value}",
                "setc {ok}",
                value = lateout(reg) value,
                ok = lateout(reg_byte) ok,
            );
        }
    }
    (ok != 0).then_some(value)
}

/// WP10.3.4: аппаратная энтропия для slide: `rdrand` (DRBG, до 16
/// попыток), иначе `rdseed` (до 16 попыток). `None` — CPU не умеет
/// ни того ни другого или генератор не отдал значение: slide будет 0
/// с громкой строкой в журнале загрузчика. Для slide достаточно DRBG;
/// это не ключевой материал.
#[cfg(target_arch = "x86_64")]
pub fn hardware_entropy() -> Option<(u64, EntropySource)> {
    // rdrand: CPUID.01H:ECX[30]; rdseed: CPUID.07H.0:EBX[18].
    if cpuid_reg(1, 2) & (1 << 30) != 0 {
        for _ in 0..16 {
            if let Some(v) = hw_random(false) {
                return Some((v, EntropySource::Rdrand));
            }
        }
    }
    if cpuid_reg(7, 1) & (1 << 18) != 0 {
        for _ in 0..16 {
            if let Some(v) = hw_random(true) {
                return Some((v, EntropySource::Rdseed));
            }
        }
    }
    None
}

/// Не-x86_64 (хост-тесты abi на другой архитектуре): энтропии нет.
#[cfg(not(target_arch = "x86_64"))]
pub fn hardware_entropy() -> Option<(u64, EntropySource)> {
    None
}

/// База ядра при данном slide.
pub fn base_for_slide(slide: u64) -> u64 {
    KERNEL_VIRT_BASE.wrapping_add(slide)
}

/// Slide фактической базы относительно link-time базы.
pub fn slide_of(base: u64) -> u64 {
    base.wrapping_sub(KERNEL_VIRT_BASE)
}

/// WP10.3.3: общий план загрузки образа ядра для UEFI-stub и kexec:
/// фактическая база и точка входа при данном slide. Slide пока всегда
/// 0 (случайный выбор из энтропии — 10.3.4), но выбор базы уже идёт
/// одним путём: stub и kexec не могут разойтись в арифметике.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadPlan {
    pub slide: u64,
    /// Фактическая база образа (`vmin + slide`).
    pub base: u64,
    /// Фактическая точка входа (`entry + slide`).
    pub entry: u64,
}

/// Проверяет образ `[vmin, vmax)` с точкой входа `entry` и строит план
/// загрузки при `slide`. `None`, если образ вне окна ядра, slide не
/// кратен [`SLIDE_ALIGN`], выходит за слот-план для span образа или
/// ненулевой slide запрошен для образа, слинкованного не по link-base
/// (релокации такого образа адресуют link-time базу, а не `vmin`).
/// При slide=0 план совпадает с прежним поведением загрузчика.
pub fn plan_load_base(vmin: u64, vmax: u64, entry: u64, slide: u64) -> Option<LoadPlan> {
    if vmin < KERNEL_VIRT_BASE || vmin % 4096 != 0 || vmax <= vmin || !(vmin..vmax).contains(&entry) {
        return None;
    }
    let span = vmax - vmin;
    // WP10.3.5: образ шире окна верхних 2 ГиБ не помещается ни при
    // каком slide, включая 0 (раньше это ловил только слот-план при
    // ненулевом slide).
    if span > (1u64 << 31) || slide % SLIDE_ALIGN != 0 {
        return None;
    }
    // Конец образа при slide не выходит за окно: ровно 2^64 (верх
    // адресного пространства при максимальном слоте) допустим, поэтому
    // считаем в u128, а не checked_add по u64.
    if u128::from(vmax - KERNEL_VIRT_BASE) + u128::from(slide) > (1u128 << 31) {
        return None;
    }
    if slide != 0 {
        if vmin != KERNEL_VIRT_BASE {
            return None;
        }
        let slots = slot_count(span);
        if slots == 0 || slide > (slots - 1) * SLIDE_ALIGN {
            return None;
        }
    }
    Some(LoadPlan {
        slide,
        base: vmin.checked_add(slide)?,
        entry: entry.checked_add(slide)?,
    })
}

/// Целые биты энтропии при данном span (floor log2 числа слотов).
pub fn entropy_bits(span: u64) -> u32 {
    let slots = slot_count(span);
    if slots == 0 {
        return 0;
    }
    63 - slots.leading_zeros()
}

// ─── WP10.3.2: RELATIVE-релокации образа ядра ────────────────────────────────

/// Размер записи `.rela.dyn` (Elf64_Rela).
const RELA_ENT: u64 = 24;
/// Размер записи `.dynamic` (Elf64_Dyn).
const DYN_ENT: u64 = 16;

/// Почему образ ядра не пригоден как перемещаемый.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocError {
    /// ET_DYN без PT_DYNAMIC.
    NoDynamic,
    /// `.dynamic` не читается, дубли тегов или нет DT_RELA/DT_RELASZ.
    BadDynamic,
    /// Тег, которого у самодостаточного образа ядра быть не должно
    /// (DT_NEEDED, DT_TEXTREL, конструкторы, символьные релокации…).
    UnsupportedTag(i64),
    /// `.rela.dyn` пуста: перемещаемый образ без релокаций подозрителен.
    NoRelocations,
    /// Таблица релокаций вне файловых байтов PT_LOAD или битый размер.
    BadRelocTable,
    /// Тип релокации не R_X86_64_RELATIVE.
    BadRelocType(u32),
    /// RELATIVE с ненулевым индексом символа.
    BadRelocSymbol(u32),
    /// `r_offset` не выровнен, вне образа или вне файловых байтов сегмента.
    BadOffset(u64),
    /// Addend вне образа (допустим и ровно конец образа).
    BadAddend(u64),
    /// `r_offset` не строго возрастает (дубль или беспорядок таблицы).
    DuplicateOffset(u64),
    /// Буфер загруженного образа меньше span.
    ImageTooSmall,
}

impl RelocError {
    /// Короткое описание для логов загрузчика и shell.
    pub fn as_str(self) -> &'static str {
        match self {
            RelocError::NoDynamic => "kernel image has no PT_DYNAMIC",
            RelocError::BadDynamic => "bad .dynamic in kernel image",
            RelocError::UnsupportedTag(_) => "unsupported .dynamic tag in kernel image",
            RelocError::NoRelocations => "kernel image has no RELATIVE relocations",
            RelocError::BadRelocTable => "bad .rela.dyn table in kernel image",
            RelocError::BadRelocType(_) => "non-RELATIVE relocation in kernel image",
            RelocError::BadRelocSymbol(_) => "RELATIVE relocation with a symbol in kernel image",
            RelocError::BadOffset(_) => "relocation offset outside kernel image",
            RelocError::BadAddend(_) => "relocation addend outside kernel image",
            RelocError::DuplicateOffset(_) => "duplicate relocation offset in kernel image",
            RelocError::ImageTooSmall => "loaded kernel image smaller than its span",
        }
    }
}

fn u64_at(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().expect("8 bytes checked by caller"))
}

/// Файловый диапазон `[vaddr, vaddr + len)` внутри файловых байтов
/// одного PT_LOAD; `None`, если такого сегмента нет.
fn file_range<'a>(data: &'a [u8], elf: &ElfFile, vaddr: u64, len: u64) -> Option<&'a [u8]> {
    let end = vaddr.checked_add(len)?;
    for ph in elf.load_segments() {
        let seg_end = ph.p_vaddr.checked_add(ph.p_filesz)?;
        if vaddr >= ph.p_vaddr && end <= seg_end {
            let off = usize::try_from(ph.p_offset + (vaddr - ph.p_vaddr)).ok()?;
            return data.get(off..off.checked_add(usize::try_from(len).ok()?)?);
        }
    }
    None
}

/// Проверенная таблица релокаций: байты `.rela.dyn` и span образа.
struct RelocTable<'a> {
    entries: &'a [u8],
    vmin: u64,
    vmax: u64,
}

/// Разбирает и полностью валидирует релокации ET_DYN-образа ядра.
/// Для ET_EXEC возвращает `None` (релокаций нет и не нужно).
fn reloc_table<'a>(data: &'a [u8], elf: &ElfFile) -> Result<Option<RelocTable<'a>>, RelocError> {
    match elf.header().e_type {
        ET_EXEC => return Ok(None),
        ET_DYN => {}
        _ => return Err(RelocError::BadDynamic),
    }
    let (vmin, vmax) = elf.load_span().ok_or(RelocError::BadRelocTable)?;
    let dynamic = elf.dynamic_segment().ok_or(RelocError::NoDynamic)?;
    if dynamic.p_filesz % DYN_ENT != 0 {
        return Err(RelocError::BadDynamic);
    }
    let dyn_bytes = elf.segment_data(&dynamic).map_err(|_| RelocError::BadDynamic)?;
    let mut rela: Option<u64> = None;
    let mut relasz: Option<u64> = None;
    let mut relacount: Option<u64> = None;
    for chunk in dyn_bytes.chunks_exact(DYN_ENT as usize) {
        let tag = u64_at(chunk, 0) as i64;
        let val = u64_at(chunk, 8);
        // Белый список: всё, что rust-lld пишет для самодостаточного
        // -pie без зависимостей. DT_NEEDED/DT_INIT*/DT_JMPREL/DT_TEXTREL
        // и прочее — отказ, а не молчаливое игнорирование (INV-4).
        let slot = match tag {
            DT_NULL => break,
            DT_RELA => &mut rela,
            DT_RELASZ => &mut relasz,
            DT_RELACOUNT => &mut relacount,
            DT_RELAENT => {
                if val != RELA_ENT {
                    return Err(RelocError::BadDynamic);
                }
                continue;
            }
            DT_HASH | DT_GNU_HASH | DT_STRTAB | DT_STRSZ | DT_SYMTAB | DT_SYMENT | DT_DEBUG
            | DT_FLAGS_1 => continue,
            DT_FLAGS => {
                // Только немедленное связывание: ленивый PLT дал бы
                // JUMP_SLOT, который загрузчик не применяет.
                if val & !DF_BIND_NOW != 0 {
                    return Err(RelocError::UnsupportedTag(tag));
                }
                continue;
            }
            other => return Err(RelocError::UnsupportedTag(other)),
        };
        if slot.is_some() {
            return Err(RelocError::BadDynamic);
        }
        *slot = Some(val);
    }
    let (rela, relasz) = match (rela, relasz) {
        (Some(rela), Some(relasz)) => (rela, relasz),
        _ => return Err(RelocError::BadDynamic),
    };
    if relasz == 0 {
        return Err(RelocError::NoRelocations);
    }
    if relasz % RELA_ENT != 0 {
        return Err(RelocError::BadRelocTable);
    }
    if let Some(count) = relacount {
        if count != relasz / RELA_ENT {
            return Err(RelocError::BadRelocTable);
        }
    }
    let entries = file_range(data, elf, rela, relasz).ok_or(RelocError::BadRelocTable)?;
    let mut prev: Option<u64> = None;
    for chunk in entries.chunks_exact(RELA_ENT as usize) {
        let r_offset = u64_at(chunk, 0);
        let r_info = u64_at(chunk, 8);
        let addend = u64_at(chunk, 16);
        let (sym, typ) = ((r_info >> 32) as u32, r_info as u32);
        if typ != R_X86_64_RELATIVE {
            return Err(RelocError::BadRelocType(typ));
        }
        if sym != 0 {
            return Err(RelocError::BadRelocSymbol(sym));
        }
        if r_offset % 8 != 0
            || r_offset < vmin
            || r_offset.checked_add(8).is_none_or(|end| end > vmax)
            || file_range(data, elf, r_offset, 8).is_none()
        {
            return Err(RelocError::BadOffset(r_offset));
        }
        if !(vmin..=vmax).contains(&addend) {
            return Err(RelocError::BadAddend(addend));
        }
        if prev.is_some_and(|p| r_offset <= p) {
            return Err(RelocError::DuplicateOffset(r_offset));
        }
        prev = Some(r_offset);
    }
    Ok(Some(RelocTable { entries, vmin, vmax }))
}

/// Число RELATIVE-релокаций образа ядра после полной валидации
/// (ET_EXEC — 0). Ничего не пишет.
pub fn validate_kernel_relocations(data: &[u8], elf: &ElfFile) -> Result<usize, RelocError> {
    Ok(reloc_table(data, elf)?.map_or(0, |t| t.entries.len() / RELA_ENT as usize))
}

/// Применяет RELATIVE-релокации к загруженной копии образа: `image` —
/// span образа начиная с `vmin` (может быть округлён вверх до страницы),
/// каждый слот получает `addend + slide`. Валидация целиком проходит до
/// первой записи: битый образ не оставляет частично поправленную копию.
/// ET_EXEC — 0 записей, копия не трогается.
pub fn apply_kernel_relocations(
    data: &[u8],
    elf: &ElfFile,
    image: &mut [u8],
    slide: u64,
) -> Result<usize, RelocError> {
    let Some(table) = reloc_table(data, elf)? else {
        return Ok(0);
    };
    if (image.len() as u64) < table.vmax - table.vmin {
        return Err(RelocError::ImageTooSmall);
    }
    let mut count = 0usize;
    for chunk in table.entries.chunks_exact(RELA_ENT as usize) {
        let at = usize::try_from(u64_at(chunk, 0) - table.vmin).map_err(|_| RelocError::BadOffset(0))?;
        let value = u64_at(chunk, 16).wrapping_add(slide);
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{DT_NEEDED, Elf64Header, Elf64ProgramHeader, PT_DYNAMIC, PT_LOAD};
    use std::vec::Vec;

    #[test]
    fn slots_for_current_span() {
        // span ≈5.5 МиБ: (2^31 - span)/64КиБ + 1 ≈ 32679 слотов, 14 бит floor.
        let slots = slot_count(11 << 19);
        assert!(slots > 32_000 && slots < 32_768, "slots={slots}");
        assert_eq!(entropy_bits(11 << 19), 14);
    }

    #[test]
    fn slide_aligned_and_in_window() {
        for rand in [0u64, 1, 12345, u64::MAX] {
            let slide = pick_slide(rand, 11 << 19).unwrap();
            assert_eq!(slide % SLIDE_ALIGN, 0);
            assert!(base_for_slide(slide) >= KERNEL_VIRT_BASE);
            assert_eq!(slide_of(base_for_slide(slide)), slide);
        }
    }

    #[test]
    fn load_plan_slide_zero_and_slots() {
        let (vmin, vmax, entry) = (KERNEL_VIRT_BASE, KERNEL_VIRT_BASE + (11 << 19), KERNEL_VIRT_BASE);
        // Slide=0: план совпадает с link-time адресами (прежнее поведение).
        assert_eq!(
            plan_load_base(vmin, vmax, entry, 0),
            Some(LoadPlan { slide: 0, base: vmin, entry })
        );
        // Ненулевой slide внутри слот-плана сдвигает базу и вход.
        let plan = plan_load_base(vmin, vmax, entry, SLIDE_ALIGN).unwrap();
        assert_eq!((plan.base, plan.entry), (vmin + SLIDE_ALIGN, entry + SLIDE_ALIGN));
        // Максимальный слот допустим, следующий — нет.
        let max_slide = (slot_count(vmax - vmin) - 1) * SLIDE_ALIGN;
        assert!(plan_load_base(vmin, vmax, entry, max_slide).is_some());
        assert_eq!(plan_load_base(vmin, vmax, entry, max_slide + SLIDE_ALIGN), None);
        // Невыровненный slide, образ вне окна, вход вне span — отказ.
        assert_eq!(plan_load_base(vmin, vmax, entry, 4096), None);
        assert_eq!(plan_load_base(vmin - 4096, vmax, entry, 0), None);
        assert_eq!(plan_load_base(vmin, vmax, vmax, 0), None);
        // Ненулевой slide для образа не по link-base — отказ, slide=0 — ок.
        assert!(plan_load_base(vmin + 4096, vmax, entry + 4096, 0).is_some());
        assert_eq!(plan_load_base(vmin + 4096, vmax, entry + 4096, SLIDE_ALIGN), None);
    }

    #[test]
    fn slide_from_entropy_and_flags() {
        let span = 11 << 19;
        // Нет энтропии — slide 0 и честный источник None.
        assert_eq!(slide_from_entropy(None, span), (0, EntropySource::None));
        // Энтропия есть — slide из слот-плана, источник сохранён.
        let (slide, source) = slide_from_entropy(Some((12345, EntropySource::Rdrand)), span);
        assert_eq!(source, EntropySource::Rdrand);
        assert_eq!(slide, pick_slide(12345, span).unwrap());
        assert!(plan_load_base(KERNEL_VIRT_BASE, KERNEL_VIRT_BASE + span, KERNEL_VIRT_BASE, slide).is_some());
        // Образ вне плана — деградация в slide 0/None, а не случайная база.
        assert_eq!(
            slide_from_entropy(Some((7, EntropySource::Rdseed)), 0),
            (0, EntropySource::None)
        );
        // Кодировка источника в BootInfo.flags обратима и не трогает чужие биты.
        for source in [EntropySource::None, EntropySource::Rdrand, EntropySource::Rdseed, EntropySource::Kernel] {
            let flags = 0b11 | source.flags_bits();
            assert_eq!(EntropySource::from_flags(flags), source);
            assert_eq!(flags & 0b11, 0b11);
        }
    }

    #[test]
    fn pick_slide_edges_and_no_modulo_bias_shape() {
        let span = 11 << 19;
        let slots = slot_count(span);
        // Края диапазона энтропии дают крайние слоты, не выход за план.
        assert_eq!(pick_slide(0, span), Some(0));
        assert_eq!(pick_slide(u64::MAX, span), Some((slots - 1) * SLIDE_ALIGN));
        // Монотонность по rand и попадание в план на плотной выборке.
        let mut prev = 0;
        for i in 0..=1024u64 {
            let rand = i * (u64::MAX / 1024);
            let slide = pick_slide(rand, span).unwrap();
            assert!(slide >= prev && slide % SLIDE_ALIGN == 0);
            assert!(plan_load_base(KERNEL_VIRT_BASE, KERNEL_VIRT_BASE + span, KERNEL_VIRT_BASE, slide).is_some());
            prev = slide;
        }
    }

    #[test]
    fn forced_slide_edges() {
        let span = 11 << 19;
        let slots = slot_count(span);
        assert_eq!(forced_slide("0", span), Some(0));
        assert_eq!(forced_slide("max", span), Some((slots - 1) * SLIDE_ALIGN));
        assert_eq!(forced_slide("tlb", span), Some(0x4000_0000));
        assert_eq!(forced_slide("1", span), Some(SLIDE_ALIGN));
        assert_eq!(forced_slide("0x10", span), Some(16 * SLIDE_ALIGN));
        // Битые спецификации и слоты вне плана — отказ, не fallback.
        for bad in ["", "junk", "-1", "0x", "1.5", " max"] {
            assert_eq!(forced_slide(bad, span), None, "spec {bad:?}");
        }
        let too_far = slots.to_string();
        assert_eq!(forced_slide(&too_far, span), None);
        assert_eq!(forced_slide("max", 0), None);
        // Каждый принудительный край допустим планом загрузки.
        for spec in ["0", "max", "tlb"] {
            let slide = forced_slide(spec, span).unwrap();
            assert!(plan_load_base(KERNEL_VIRT_BASE, KERNEL_VIRT_BASE + span, KERNEL_VIRT_BASE, slide).is_some());
        }
    }

    #[test]
    fn out_of_plan_span_refused() {
        assert_eq!(slot_count(0), 0);
        assert_eq!(slot_count(MAX_KERNEL_SPAN + 1), 0);
        assert_eq!(pick_slide(7, 0), None);
        assert_eq!(entropy_bits(0), 0);
    }

    // ─── WP10.3.2: синтетический ET_DYN-образ ядра ──────────────────────
    // Один PT_LOAD [B, B+0x2000) по файловому смещению 0x1000,
    // PT_DYNAMIC по B+0x100, .rela.dyn по B+0x200, слоты по B+0x1000.

    const B: u64 = KERNEL_VIRT_BASE;

    fn phdr(p_type: u32, offset: u64, vaddr: u64, filesz: u64) -> Elf64ProgramHeader {
        Elf64ProgramHeader {
            p_type,
            p_flags: 4,
            p_offset: offset,
            p_vaddr: vaddr,
            p_paddr: vaddr,
            p_filesz: filesz,
            p_memsz: filesz,
            p_align: 0x1000,
        }
    }

    fn dyn_image(tags: &[(i64, u64)], relas: &[(u64, u64, u64)]) -> Vec<u8> {
        let mut data = std::vec![0u8; 0x3000];
        let header = Elf64Header {
            ident: [0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            e_type: ET_DYN,
            e_machine: 62,
            e_version: 1,
            e_entry: B,
            e_phoff: 64,
            e_shoff: 0,
            e_flags: 0,
            e_ehsize: 64,
            e_phentsize: 56,
            e_phnum: 2,
            e_shentsize: 0,
            e_shnum: 0,
            e_shstrndx: 0,
        };
        // SAFETY: буфер вмещает заголовок и два заголовка программ; POD.
        unsafe {
            core::ptr::write_unaligned(data.as_mut_ptr() as *mut Elf64Header, header);
            core::ptr::write_unaligned(
                data.as_mut_ptr().add(64) as *mut Elf64ProgramHeader,
                phdr(PT_LOAD, 0x1000, B, 0x2000),
            );
            core::ptr::write_unaligned(
                data.as_mut_ptr().add(64 + 56) as *mut Elf64ProgramHeader,
                phdr(PT_DYNAMIC, 0x1100, B + 0x100, (tags.len() * 16) as u64),
            );
        }
        for (i, (tag, val)) in tags.iter().enumerate() {
            data[0x1100 + i * 16..0x1108 + i * 16].copy_from_slice(&tag.to_le_bytes());
            data[0x1108 + i * 16..0x1110 + i * 16].copy_from_slice(&val.to_le_bytes());
        }
        for (i, (off, info, addend)) in relas.iter().enumerate() {
            let at = 0x1200 + i * 24;
            data[at..at + 8].copy_from_slice(&off.to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
            data[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
        }
        data
    }

    fn good_tags(n: u64) -> [(i64, u64); 5] {
        [
            (DT_RELA, B + 0x200),
            (DT_RELASZ, n * 24),
            (DT_RELAENT, 24),
            (DT_RELACOUNT, n),
            (DT_NULL, 0),
        ]
    }

    fn relative(offset: u64, addend: u64) -> (u64, u64, u64) {
        (offset, u64::from(R_X86_64_RELATIVE), addend)
    }

    #[test]
    fn relocations_validate_and_apply_with_slide() {
        let data = dyn_image(
            &good_tags(2),
            &[relative(B + 0x1000, B + 0x40), relative(B + 0x1008, B + 0x2000)],
        );
        let elf = ElfFile::parse_kernel(&data).expect("ET_DYN kernel image");
        assert_eq!(validate_kernel_relocations(&data, &elf), Ok(2));
        let mut image = std::vec![0u8; 0x2000];
        let slide = 0x1_0000;
        assert_eq!(apply_kernel_relocations(&data, &elf, &mut image, slide), Ok(2));
        assert_eq!(u64_at(&image, 0x1000), B + 0x40 + slide);
        assert_eq!(u64_at(&image, 0x1008), B + 0x2000 + slide);
    }

    #[test]
    fn relocations_refuse_bad_images() {
        let check = |data: &[u8]| {
            let elf = ElfFile::parse_kernel(data).expect("parse");
            validate_kernel_relocations(data, &elf)
        };
        // Тип не RELATIVE / символ у RELATIVE.
        let d = dyn_image(&good_tags(1), &[(B + 0x1000, 6, B)]);
        assert_eq!(check(&d), Err(RelocError::BadRelocType(6)));
        let d = dyn_image(&good_tags(1), &[(B + 0x1000, (1 << 32) | 8, B)]);
        assert_eq!(check(&d), Err(RelocError::BadRelocSymbol(1)));
        // Смещение не выровнено / вне образа / addend вне образа.
        let d = dyn_image(&good_tags(1), &[relative(B + 0x1004, B)]);
        assert_eq!(check(&d), Err(RelocError::BadOffset(B + 0x1004)));
        let d = dyn_image(&good_tags(1), &[relative(B + 0x2000, B)]);
        assert_eq!(check(&d), Err(RelocError::BadOffset(B + 0x2000)));
        let d = dyn_image(&good_tags(1), &[relative(B + 0x1000, B - 8)]);
        assert_eq!(check(&d), Err(RelocError::BadAddend(B - 8)));
        // Дубли смещений.
        let d = dyn_image(&good_tags(2), &[relative(B + 0x1000, B), relative(B + 0x1000, B)]);
        assert_eq!(check(&d), Err(RelocError::DuplicateOffset(B + 0x1000)));
        // DT_NEEDED и пустая таблица запрещены.
        let mut tags = good_tags(1);
        tags[3] = (DT_NEEDED, 0);
        let d = dyn_image(&tags, &[relative(B + 0x1000, B)]);
        assert_eq!(check(&d), Err(RelocError::UnsupportedTag(DT_NEEDED)));
        let d = dyn_image(&good_tags(0), &[]);
        assert_eq!(check(&d), Err(RelocError::NoRelocations));
    }

    #[test]
    fn exec_image_has_no_relocations() {
        let mut data = dyn_image(&good_tags(1), &[relative(B + 0x1000, B)]);
        data[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        let elf = ElfFile::parse_kernel(&data).expect("ET_EXEC kernel image");
        assert_eq!(validate_kernel_relocations(&data, &elf), Ok(0));
        let mut image = std::vec![0u8; 0x2000];
        assert_eq!(apply_kernel_relocations(&data, &elf, &mut image, 0), Ok(0));
        assert!(image.iter().all(|&b| b == 0));
    }
}
