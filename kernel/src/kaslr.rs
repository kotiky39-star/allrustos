//! WP10.3: измерение базы ядра, план KASLR и проверка релокаций.
//!
//! Фактическая база берётся из BootInfo (`kernel_virt_base`), slide —
//! относительно link-time `KERNEL_VIRT_BASE`. С 10.3.2 образ
//! перемещаемый (ET_DYN, RELATIVE-релокации применяет загрузчик), но
//! slide пока всегда 0: случайный выбор базы — 10.3.4. С 10.3.3
//! потребители slide-aware: kallsyms хранит offset от link-base и
//! прибавляет фактическую базу отсюда, crashdump несёт slide, kexec
//! и stub выбирают базу общим `abi::kaslr::plan_load_base`. Shell `kaslr`
//! показывает оператору полные цифры; `/proc/kaslr` читает ring 3,
//! поэтому там база скрыта (redacted).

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
}

pub fn report() -> Report {
    let info = crate::boot_info();
    Report {
        base: info.kernel_virt_base,
        slide: kaslr::slide_of(info.kernel_virt_base),
        span: info.kernel_size,
        slots: kaslr::slot_count(info.kernel_size),
        bits: kaslr::entropy_bits(info.kernel_size),
    }
}

/// Строка для shell: полные цифры оператору.
pub fn shell_line() -> alloc::string::String {
    let r = report();
    alloc::format!(
        "kaslr: base {:#x} slide {:#x} span {} slots {} entropy {} bits enabled: no (WP10.3.3 slide-aware consumers, slide 0)",
        r.base, r.slide, r.span, r.slots, r.bits
    )
}

/// Содержимое /proc/kaslr: без точной базы (ring 3).
pub fn proc_text() -> alloc::string::String {
    let r = report();
    alloc::format!(
        "enabled: no\nslide: redacted\nslots: {}\nentropy_bits: {}\n",
        r.slots, r.bits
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
