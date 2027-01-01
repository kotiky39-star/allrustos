//! WP10.3: измерение базы ядра, план KASLR и проверка релокаций.
//!
//! Фактическая база берётся из BootInfo (`kernel_virt_base`), slide —
//! относительно link-time `KERNEL_VIRT_BASE`. С 10.3.2 образ
//! перемещаемый (ET_DYN, RELATIVE-релокации применяет загрузчик), с
//! 10.3.3 потребители slide-aware (kallsyms хранит offset от link-base
//! и прибавляет фактическую базу отсюда, crashdump несёт slide), с
//! 10.3.4 slide случайный: загрузчик выбирает его из энтропии CPU,
//! kexec staging — из случайности ядра, источник кодируется в битах
//! `BootInfo.flags`. Без энтропии slide=0 и это честно видно здесь и
//! в журнале. Shell `kaslr` показывает оператору полные цифры;
//! `/proc/kaslr` читает ring 3, поэтому там база скрыта (redacted),
//! а точный slide не печатается и в журнал загрузки.

use abi::kaslr;

// kallsyms держит локальную копию link-base (хост-тесты без abi):
// расхождение констант — ошибка сборки, а не тихий промах имён.
const _: () = assert!(crate::kallsyms::LINK_BASE == abi::boot::KERNEL_VIRT_BASE);

pub struct Report {
    pub base: u64,
    pub slide: u64,
    pub span: u64,
    pub slots: u64,
    pub bits: u32,
    /// WP10.3.4: источник энтропии slide из `BootInfo.flags`;
    /// `None` — энтропии не было, slide=0, KASLR выключен.
    pub source: kaslr::EntropySource,
    /// WP10.3.5: slide задан принудительно build-time переменной
    /// сборки stub (тестовая сборка краёв); в штатном образе всегда
    /// `false`.
    pub forced: bool,
}

impl Report {
    pub fn enabled(&self) -> bool {
        self.source != kaslr::EntropySource::None || self.forced
    }
}

pub fn report() -> Report {
    let info = crate::boot_info();
    Report {
        base: info.kernel_virt_base,
        slide: kaslr::slide_of(info.kernel_virt_base),
        span: info.kernel_size,
        slots: kaslr::slot_count(info.kernel_size),
        bits: kaslr::entropy_bits(info.kernel_size),
        source: kaslr::EntropySource::from_flags(info.flags),
        forced: info.flags & abi::boot::BOOT_FLAG_KASLR_FORCED != 0,
    }
}

/// Строка для shell: полные цифры оператору (консоль доверенная).
pub fn shell_line() -> alloc::string::String {
    let r = report();
    alloc::format!(
        "kaslr: base {:#x} slide {:#x} span {} slots {} entropy {} bits enabled: {} source: {} forced: {}",
        r.base,
        r.slide,
        r.span,
        r.slots,
        r.bits,
        if r.enabled() { "yes" } else { "no" },
        r.source.name(),
        if r.forced { "yes" } else { "no" }
    )
}

/// Содержимое /proc/kaslr: без точной базы и slide (ring 3).
pub fn proc_text() -> alloc::string::String {
    let r = report();
    alloc::format!(
        "enabled: {}\nslide: redacted\nslots: {}\nentropy_bits: {}\nsource: {}\nforced: {}\n",
        if r.enabled() { "yes" } else { "no" },
        r.slots,
        r.bits,
        r.source.name(),
        if r.forced { "yes" } else { "no" }
    )
}

unsafe extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
    static __rela_dyn_start: u8;
    static __rela_dyn_end: u8;
}

/// WP10.3.2: проверка, что загрузчик применил все RELATIVE-релокации:
/// каждая запись `.rela.dyn` — RELATIVE без символа, слот внутри образа
/// и содержит `addend + slide`. Возвращает число записей. Вывод stub
/// виден только на GOP, поэтому строка журнала загрузки печатается
/// отсюда, в serial, и только после этой проверки.
pub fn verify_relocations() -> Result<usize, &'static str> {
    let slide = report().slide;
    // Символы определены linker.ld и ограничивают загруженный образ и
    // его .rela.dyn; берутся только адреса, не значения.
    let (start, end, rela_start, rela_end) = (
        &raw const __kernel_start as u64,
        &raw const __kernel_end as u64,
        &raw const __rela_dyn_start as u64,
        &raw const __rela_dyn_end as u64,
    );
    if rela_end <= rela_start || (rela_end - rela_start) % 24 != 0 {
        return Err("empty or misaligned .rela.dyn");
    }
    let mut count = 0usize;
    let mut at = rela_start;
    while at < rela_end {
        // SAFETY: at внутри [__rela_dyn_start, __rela_dyn_end), шаг 24;
        // записи Elf64_Rela — три u64, read_unaligned не требует
        // выравнивания сверх фактического.
        let (r_offset, r_info, addend) = unsafe {
            (
                core::ptr::read_unaligned(at as *const u64),
                core::ptr::read_unaligned((at + 8) as *const u64),
                core::ptr::read_unaligned((at + 16) as *const u64),
            )
        };
        if r_info != u64::from(abi::elf::R_X86_64_RELATIVE) {
            return Err("non-RELATIVE relocation in kernel image");
        }
        // r_offset/addend — link-time адреса; фактические сдвинуты на slide.
        let slot = r_offset.wrapping_add(slide);
        if r_offset % 8 != 0 || slot < start || slot + 8 > end {
            return Err("relocation slot outside kernel image");
        }
        // SAFETY: slot проверен внутри образа выше; слот — u64 указатель,
        // уже применённый загрузчиком до прыжка в ядро.
        let value = unsafe { core::ptr::read_unaligned(slot as *const u64) };
        if value != addend.wrapping_add(slide) {
            return Err("relocation slot not applied by loader");
        }
        count += 1;
        at += 24;
    }
    Ok(count)
}
