//! WP9.7.1: хост-тесты валидации образа ядра (`make unit`).

use super::*;
use crate::elf::{ELFCLASS64, ELFDATA2LSB, EM_X86_64, ET_EXEC, EV_CURRENT, PF_R, PF_X, PT_LOAD};
use crate::elf::{Elf64Header, Elf64ProgramHeader};
use std::vec::Vec;

const EHDR: usize = core::mem::size_of::<Elf64Header>();
const PHDR: usize = core::mem::size_of::<Elf64ProgramHeader>();
const BUDGET: u64 = 64 * 1024 * 1024;

/// Образ ядра: заголовок, один PT_LOAD на `KERNEL_VIRT_BASE`, `tail`
/// байт данных сегмента. Точка входа — начало сегмента.
fn kernel_image(tail: usize) -> Vec<u8> {
    let data_off = (EHDR + PHDR) as u64;
    let header = Elf64Header {
        ident: [0x7F, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        e_type: ET_EXEC,
        e_machine: EM_X86_64,
        e_version: 1,
        e_entry: KERNEL_VIRT_BASE,
        e_phoff: EHDR as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: EHDR as u16,
        e_phentsize: PHDR as u16,
        e_phnum: 1,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    };
    let ph = Elf64ProgramHeader {
        p_type: PT_LOAD,
        p_flags: PF_R | PF_X,
        p_offset: data_off,
        p_vaddr: KERNEL_VIRT_BASE,
        p_paddr: KERNEL_VIRT_BASE,
        p_filesz: tail as u64,
        p_memsz: tail as u64,
        p_align: PAGE_SIZE,
    };
    let mut out = std::vec![0u8; EHDR + PHDR + tail];
    // SAFETY: буфер вмещает заголовок и таблицу; структуры — POD.
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut Elf64Header, header);
        core::ptr::write_unaligned(out.as_mut_ptr().add(EHDR) as *mut Elf64ProgramHeader, ph);
    }
    out
}

/// Переписывает поле u64 по смещению (для порчи образа в тестах).
fn poke_u64(data: &mut [u8], off: usize, value: u64) {
    data[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn valid_kernel_image() {
    // p_offset = 120 не согласован с p_vaddr по модулю 4096, поэтому
    // выравнивание сегмента в фикстуре — как у настоящего kernel.elf,
    // где p_offset кратен странице; здесь сдвигаем p_align на 1…
    let mut data = kernel_image(0x2000);
    poke_u64(&mut data, EHDR + 48, 1); // p_align = 1: без требования
    let report = check(&data, BUDGET).expect("valid kernel image");
    assert_eq!(report.file_bytes, data.len() as u64);
    assert_eq!(report.segments, 1);
    assert_eq!(report.vmin, KERNEL_VIRT_BASE);
    assert_eq!(report.vmax, KERNEL_VIRT_BASE + 0x2000);
    assert_eq!(report.image_pages, 2);
    assert_eq!(report.entry, KERNEL_VIRT_BASE);
    // WP10.3.3: общий слот-план, у --check slide 0, база = vmin.
    assert_eq!((report.slide, report.base), (0, KERNEL_VIRT_BASE));
    assert_eq!(report.build_id, None);
    // WP10.3.4: неперемещаемый ET_EXEC энтропию staging не получает —
    // релокаций у него нет, сдвинутая база сломала бы абсолютные адреса.
    let staged = check_with_entropy(&data, BUDGET, Some(12345)).expect("valid kernel image");
    assert_eq!((staged.slide, staged.base), (0, KERNEL_VIRT_BASE));
}

#[test]
fn text_file_refused() {
    let data = b"Hello from FAT\n".repeat(16);
    assert_eq!(check(&data, BUDGET), Err(KexecError::Elf(ElfError::BadMagic)));
}

#[test]
fn truncated_image_refused() {
    // Заголовок и таблица целы, данные сегмента обрезаны.
    let mut data = kernel_image(0x2000);
    data.truncate(EHDR + PHDR + 0x100);
    assert_eq!(check(&data, BUDGET), Err(KexecError::Elf(ElfError::SegmentOutOfFile)));
}

#[test]
fn low_base_refused() {
    // Пользовательский ELF на 0x400000 — не ядро.
    let mut data = kernel_image(0x1000);
    poke_u64(&mut data, 24, 0x40_0000); // e_entry
    poke_u64(&mut data, EHDR + 16, 0x40_0000); // p_vaddr
    poke_u64(&mut data, EHDR + 48, 1); // p_align
    assert_eq!(check(&data, BUDGET), Err(KexecError::BadBase { vmin: 0x40_0000 }));
}

#[test]
fn unaligned_base_refused() {
    let mut data = kernel_image(0x1000);
    poke_u64(&mut data, 24, KERNEL_VIRT_BASE + 0x100); // e_entry
    poke_u64(&mut data, EHDR + 16, KERNEL_VIRT_BASE + 0x100); // p_vaddr
    poke_u64(&mut data, EHDR + 48, 1); // p_align
    assert_eq!(
        check(&data, BUDGET),
        Err(KexecError::BadBase { vmin: KERNEL_VIRT_BASE + 0x100 })
    );
}

#[test]
fn segment_alignment_mismatch_refused() {
    // p_align = 4096, но p_offset (120) не согласован с p_vaddr (0 mod 4096).
    let data = kernel_image(0x1000);
    assert_eq!(
        check(&data, BUDGET),
        Err(KexecError::BadAlignment { vaddr: KERNEL_VIRT_BASE, align: PAGE_SIZE })
    );
}

#[test]
fn entry_outside_span_refused() {
    let mut data = kernel_image(0x1000);
    poke_u64(&mut data, EHDR + 48, 1); // p_align
    poke_u64(&mut data, 24, KERNEL_VIRT_BASE + 0x9000); // e_entry за span
    assert_eq!(
        check(&data, BUDGET),
        Err(KexecError::EntryOutsideSpan {
            entry: KERNEL_VIRT_BASE + 0x9000,
            vmin: KERNEL_VIRT_BASE,
            vmax: KERNEL_VIRT_BASE + 0x1000,
        })
    );
}

#[test]
fn budget_refused() {
    let mut data = kernel_image(0x2000);
    poke_u64(&mut data, EHDR + 48, 1); // p_align
    // Файл больше бюджета.
    assert_eq!(
        check(&data, 1024),
        Err(KexecError::TooLarge { needed: data.len() as u64, budget: 1024 })
    );
    // Файл влезает, span (bss раздувает p_memsz) — нет.
    poke_u64(&mut data, EHDR + 40, 0x40_0000); // p_memsz = 4 МиБ
    assert_eq!(
        check(&data, 1024 * 1024),
        Err(KexecError::TooLarge { needed: 0x40_0000, budget: 1024 * 1024 })
    );
}

#[test]
fn build_id_from_kallsyms_table() {
    // Минимальная целая таблица: 1 запись, пул имён "f\0".
    let id = [0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4];
    let names_off = KSYM_HEADER + KSYM_ENTRY;
    let end = names_off + 2;
    let mut table = std::vec![0u8; end];
    table[..8].copy_from_slice(KSYM_MAGIC);
    table[8..12].copy_from_slice(&1u32.to_le_bytes());
    table[12..16].copy_from_slice(&(names_off as u32).to_le_bytes());
    table[16..20].copy_from_slice(&2u32.to_le_bytes());
    table[24..32].copy_from_slice(&id);
    table[names_off] = b'f';
    let fnv = fnv1a(&table[24..end]);
    table[20..24].copy_from_slice(&fnv.to_le_bytes());

    // Ложная магия (константа в .rodata) перед настоящей таблицей.
    let mut data = std::vec![0u8; 64];
    data[..8].copy_from_slice(KSYM_MAGIC);
    data.extend_from_slice(&table);
    assert_eq!(build_id_in(&data), Some(id));

    // Испорченный FNV — таблицы нет.
    let mut broken = data.clone();
    let last = broken.len() - 1;
    broken[last] ^= 0xFF;
    assert_eq!(build_id_in(&broken), None);

    // Заполнитель непроштампованного образа — build-id нет.
    assert_eq!(build_id_in(b"COSKSYM_EMPTY___\x00\x00\x00\x00"), None);
}
