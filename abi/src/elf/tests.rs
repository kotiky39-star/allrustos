//! WP4.3: хост-тесты разбора ELF64 (`make unit`).
//!
//! `sysv_hash` проверяется независимой реализацией: хэш-таблицей DT_HASH, которую
//! построил `rust-lld` в `build/so/libdemo.so` — каждое имя из `.dynsym` обязано
//! находиться по нашей функции в цепочках, разложенных линковщиком.

use super::*;
use std::vec::Vec;

const EHDR: usize = size_of::<Elf64Header>();
const PHDR: usize = size_of::<Elf64ProgramHeader>();

fn header(e_type: u16, phnum: u16) -> Elf64Header {
    Elf64Header {
        ident: [0x7F, b'E', b'L', b'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        e_type,
        e_machine: EM_X86_64,
        e_version: 1,
        e_entry: 0x40_1000,
        e_phoff: EHDR as u64,
        e_shoff: 0,
        e_flags: 0,
        e_ehsize: EHDR as u16,
        e_phentsize: PHDR as u16,
        e_phnum: phnum,
        e_shentsize: 0,
        e_shnum: 0,
        e_shstrndx: 0,
    }
}

fn load(offset: u64, vaddr: u64, filesz: u64, memsz: u64) -> Elf64ProgramHeader {
    Elf64ProgramHeader {
        p_type: PT_LOAD,
        p_flags: PF_R,
        p_offset: offset,
        p_vaddr: vaddr,
        p_paddr: vaddr,
        p_filesz: filesz,
        p_memsz: memsz,
        p_align: 0x1000,
    }
}

/// Файл: заголовок, заголовки программ и `tail` байт данных.
fn image(h: Elf64Header, phdrs: &[Elf64ProgramHeader], tail: usize) -> Vec<u8> {
    let mut out = std::vec![0u8; EHDR + phdrs.len() * PHDR + tail];
    // SAFETY: буфер вмещает заголовок и таблицу; структуры — POD.
    unsafe {
        core::ptr::write_unaligned(out.as_mut_ptr() as *mut Elf64Header, h);
        for (i, ph) in phdrs.iter().enumerate() {
            core::ptr::write_unaligned(out.as_mut_ptr().add(EHDR + i * PHDR) as *mut Elf64ProgramHeader, *ph);
        }
    }
    out
}

fn exec_ok() -> Vec<u8> {
    let data_off = (EHDR + PHDR) as u64;
    image(header(ET_EXEC, 1), &[load(data_off, 0x40_0000, 0x10, 0x20)], 0x10)
}

#[test]
fn valid_executable() {
    let data = exec_ok();
    let elf = ElfFile::parse(&data).expect("valid ET_EXEC");
    assert_eq!(elf.entry(), 0x40_1000);
    assert_eq!(elf.load_span(), Some((0x40_0000, 0x40_0020)));
    let ph = elf.load_segments().next().expect("one PT_LOAD");
    assert_eq!(elf.segment_data(&ph).map(|d| d.len()), Ok(0x10));
    assert_eq!(ElfFile::parse_shared(&data).err(), Some(ElfError::NotSharedObject));
}

#[test]
fn header_errors() {
    let good = exec_ok();
    assert_eq!(ElfFile::parse(&good[..10]).err(), Some(ElfError::TooSmall));
    let patched = |at: usize, value: u8| {
        let mut d = good.clone();
        d[at] = value;
        ElfFile::parse(&d).err()
    };
    assert_eq!(patched(1, b'X'), Some(ElfError::BadMagic));
    assert_eq!(patched(4, 1), Some(ElfError::NotElf64));
    assert_eq!(patched(5, 2), Some(ElfError::NotLittleEndian));
    assert_eq!(patched(6, 0), Some(ElfError::BadVersion));
    assert_eq!(patched(18, 3), Some(ElfError::WrongMachine)); // e_machine = 3 (i386)
    // 15.5 строка 7: чужой EI_OSABI и битые e_version/e_ehsize/e_flags —
    // UnsupportedAbi, а не молчаливый запуск; GNU OSABI допустим.
    assert_eq!(patched(7, 9), Some(ElfError::UnsupportedAbi)); // EI_OSABI = FreeBSD
    assert_eq!(patched(7, ELFOSABI_GNU), None);
    assert_eq!(patched(20, 2), Some(ElfError::UnsupportedAbi)); // e_version
    assert_eq!(patched(52, 63), Some(ElfError::UnsupportedAbi)); // e_ehsize
    assert_eq!(patched(48, 1), Some(ElfError::UnsupportedAbi)); // e_flags
    assert_eq!(patched(54, 55), Some(ElfError::BadProgramHeaders)); // e_phentsize
    assert_eq!(patched(56, 200), Some(ElfError::BadProgramHeaders)); // e_phnum за концом файла
    let dyn_file = image(header(ET_DYN, 0), &[], 0);
    assert_eq!(ElfFile::parse(&dyn_file).err(), Some(ElfError::NotExecutable));
}

#[test]
fn segment_errors() {
    let off = (EHDR + PHDR) as u64;
    let bad = |ph: Elf64ProgramHeader| ElfFile::parse(&image(header(ET_EXEC, 1), &[ph], 0x10)).err();
    assert_eq!(bad(load(off, 0x40_0000, 0x20, 0x10)), Some(ElfError::BadSegment)); // filesz > memsz
    assert_eq!(bad(load(off, 0x40_0000, 0x11, 0x20)), Some(ElfError::SegmentOutOfFile));
    assert_eq!(bad(load(u64::MAX, 0x40_0000, 1, 1)), Some(ElfError::SegmentOutOfFile));
    assert_eq!(bad(load(off, u64::MAX - 4, 0x10, 0x10)), Some(ElfError::BadSegment)); // переполнение
}

#[test]
fn rela_info_fields() {
    let r = Elf64Rela { r_offset: 0, r_info: (5 << 32) | u64::from(R_X86_64_JUMP_SLOT), r_addend: 0 };
    assert_eq!((r.sym(), r.typ()), (5, R_X86_64_JUMP_SLOT));
}

/// Файловое смещение виртуального адреса (по PT_LOAD).
fn file_offset(elf: &ElfFile, vaddr: u64) -> usize {
    let ph = elf
        .load_segments()
        .find(|ph| vaddr >= ph.p_vaddr && vaddr < ph.p_vaddr + ph.p_filesz)
        .expect("address inside a PT_LOAD");
    (vaddr - ph.p_vaddr + ph.p_offset) as usize
}

#[test]
fn sysv_hash_matches_linker_table() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../build/so/libdemo.so");
    let data = std::fs::read(path).expect("build/so/libdemo.so (make unit builds it first)");
    let elf = ElfFile::parse_shared(&data).expect("valid ET_DYN");
    let dynamic = elf.dynamic_segment().expect("PT_DYNAMIC");
    let mut tags = std::collections::BTreeMap::new();
    for i in 0..(dynamic.p_filesz as usize / size_of::<Elf64Dyn>()) {
        let d: Elf64Dyn = read_pod(&data, dynamic.p_offset as usize + i * size_of::<Elf64Dyn>()).expect("dyn");
        if d.d_tag == DT_NULL {
            break;
        }
        tags.insert(d.d_tag, d.d_val);
    }
    let hash = file_offset(&elf, tags[&DT_HASH]);
    let symtab = file_offset(&elf, tags[&DT_SYMTAB]);
    let strtab = file_offset(&elf, tags[&DT_STRTAB]);
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("u32"));
    let (nbucket, nchain) = (word(hash), word(hash + 4));
    let mut found = Vec::new();
    for idx in 1..nchain {
        let sym: Elf64Sym = read_pod(&data, symtab + idx as usize * size_of::<Elf64Sym>()).expect("sym");
        if !sym.is_defined() {
            continue;
        }
        let name_at = strtab + sym.st_name as usize;
        let len = data[name_at..].iter().position(|&b| b == 0).expect("NUL");
        let name = &data[name_at..name_at + len];
        // Цепочка из корзины sysv_hash(name) обязана привести к idx.
        let mut cur = word(hash + 8 + (sysv_hash(name) % nbucket) as usize * 4);
        let mut steps = 0;
        while cur != idx && cur != 0 && steps < nchain {
            cur = word(hash + 8 + (nbucket + cur) as usize * 4);
            steps += 1;
        }
        assert_eq!(cur, idx, "symbol {:?} not reachable by sysv_hash", core::str::from_utf8(name));
        found.push(std::string::String::from_utf8_lossy(name).into_owned());
    }
    for expected in ["cos_add", "cos_inc", "cos_twice_add", "cos_apply", "COS_COUNTER", "COS_ADD_PTR"] {
        assert!(found.iter().any(|n| n == expected), "{} missing", expected);
    }
}

#[test]
fn gnu_hash_vectors() {
    // djb2: h=5381, h=h*33+c (значения посчитаны вручную по спецификации).
    assert_eq!(gnu_hash(b""), 5381);
    assert_eq!(gnu_hash(b"a"), 177_670);
    assert_eq!(gnu_hash(b"abc"), 193_485_963);
}

/// WP11.1.2: `gnu_hash` и разбор `.gnu.hash` проверяются независимой
/// реализацией — таблицей, которую построил `rust-lld` в
/// `build/so/libgnu.so` (`--hash-style=gnu`, DT_HASH в файле нет):
/// число символов выводится из максимальной корзины, каждый определённый
/// символ находится bloom+bucket/chain поиском, хэш цепочки совпадает
/// с именем.
#[test]
fn gnu_hash_matches_linker_table() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../build/so/libgnu.so");
    let data = std::fs::read(path).expect("build/so/libgnu.so (make unit builds it first)");
    let elf = ElfFile::parse_shared(&data).expect("valid ET_DYN");
    let dynamic = elf.dynamic_segment().expect("PT_DYNAMIC");
    let mut tags = std::collections::BTreeMap::new();
    for i in 0..(dynamic.p_filesz as usize / size_of::<Elf64Dyn>()) {
        let d: Elf64Dyn = read_pod(&data, dynamic.p_offset as usize + i * size_of::<Elf64Dyn>()).expect("dyn");
        if d.d_tag == DT_NULL {
            break;
        }
        tags.insert(d.d_tag, d.d_val);
    }
    assert!(!tags.contains_key(&DT_HASH), "libgnu.so обязана быть gnu-only");
    let gnu = file_offset(&elf, tags[&DT_GNU_HASH]);
    let symtab = file_offset(&elf, tags[&DT_SYMTAB]);
    let strtab = file_offset(&elf, tags[&DT_STRTAB]);
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().expect("u32"));
    let (nbuckets, symoffset, bloom_size, bloom_shift) =
        (word(gnu), word(gnu + 4), word(gnu + 8), word(gnu + 12));
    assert!(nbuckets > 0 && bloom_shift < 64);
    let bloom = gnu + 16;
    let buckets = bloom + bloom_size as usize * 8;
    let chain = buckets + nbuckets as usize * 4;
    // Число символов — как в загрузчике: максимальная корзина + её цепочка.
    let max_bucket = (0..nbuckets).map(|i| word(buckets + i as usize * 4)).max().expect("buckets");
    assert!(max_bucket >= symoffset && symoffset >= 1);
    let mut count = max_bucket;
    loop {
        let entry = word(chain + (count - symoffset) as usize * 4);
        count += 1;
        if entry & 1 != 0 {
            break;
        }
    }
    let name_of = |idx: u32| {
        let sym: Elf64Sym = read_pod(&data, symtab + idx as usize * size_of::<Elf64Sym>()).expect("sym");
        let name_at = strtab + sym.st_name as usize;
        let len = data[name_at..].iter().position(|&b| b == 0).expect("NUL");
        (sym, &data[name_at..name_at + len])
    };
    // Хэш каждой записи цепочки совпадает с именем символа.
    for idx in symoffset..count {
        let (_sym, name) = name_of(idx);
        let entry = word(chain + (idx - symoffset) as usize * 4);
        assert_eq!(entry & !1, gnu_hash(name) & !1, "chain hash for {:?}", core::str::from_utf8(name));
    }
    // Поиск каждого определённого символа: bloom, корзина, цепочка.
    let mut found = Vec::new();
    for idx in 1..count {
        let (sym, name) = name_of(idx);
        if !sym.is_defined() {
            continue;
        }
        let h = gnu_hash(name);
        if bloom_size > 0 {
            let at = bloom + ((h / 64) % bloom_size) as usize * 8;
            let word64 = u64::from_le_bytes(data[at..at + 8].try_into().expect("u64"));
            assert!(word64 >> (h % 64) & 1 != 0, "bloom bit1 for {:?}", core::str::from_utf8(name));
            assert!(
                word64 >> ((h >> bloom_shift) % 64) & 1 != 0,
                "bloom bit2 for {:?}",
                core::str::from_utf8(name)
            );
        }
        let mut cur = word(buckets + (h % nbuckets) as usize * 4);
        assert!(cur >= symoffset && cur < count, "bucket for {:?}", core::str::from_utf8(name));
        loop {
            let entry = word(chain + (cur - symoffset) as usize * 4);
            if entry & !1 == h & !1 && name_of(cur).1 == name {
                break;
            }
            assert!(entry & 1 == 0 && cur + 1 < count, "symbol {:?} not in GNU chain", core::str::from_utf8(name));
            cur += 1;
        }
        assert_eq!(cur, idx, "symbol {:?} resolved to wrong index", core::str::from_utf8(name));
        found.push(std::string::String::from_utf8_lossy(name).into_owned());
    }
    for expected in ["gnu_answer", "gnu_add", "gnu_mul", "gnu_inc", "GNU_COUNTER"] {
        assert!(found.iter().any(|n| n == expected), "{} missing", expected);
    }
}

/// WP11.2.1: PIE-проверка ET_DYN — entry в исполняемом PT_LOAD; `.so`
/// (entry 0) и entry в данных отклоняются. WP11.2.2: PT_INTERP здесь не
/// отклоняется (путь проверяет загрузчик), а читается `interp_path`.
#[test]
fn pie_entry_validation() {
    let data_off = (EHDR + PHDR) as u64;
    let mut text = load(data_off, 0, 0x10, 0x1000);
    text.p_flags = PF_R | PF_X;
    let mut h = header(ET_DYN, 1);
    h.e_entry = 0x100;
    let data = image(h, &[text], 0x10);
    let elf = ElfFile::parse_shared(&data).expect("valid ET_DYN PIE");
    assert_eq!(elf.pie_entry(), Ok(0x100));
    // ET_EXEC тем же путём не принимается.
    let exec = image(header(ET_EXEC, 1), &[text], 0x10);
    assert_eq!(ElfFile::parse(&exec).expect("ET_EXEC").pie_entry(), Err(ElfError::BadSegment));
    // .so: entry 0.
    h.e_entry = 0;
    let so = image(h, &[text], 0x10);
    assert_eq!(ElfFile::parse_shared(&so).expect(".so").pie_entry(), Err(ElfError::BadSegment));
    // Entry вне исполняемого сегмента.
    h.e_entry = 0x2000;
    let bad = image(h, &[text], 0x10);
    assert_eq!(ElfFile::parse_shared(&bad).expect("ET_DYN").pie_entry(), Err(ElfError::BadSegment));
    // PT_INTERP (WP11.2.2): pie_entry не отклоняет, путь отдаёт interp_path.
    h.e_entry = 0x100;
    h.e_phnum = 2;
    let interp_off = (EHDR + 2 * PHDR) as u64;
    let mut interp = load(interp_off, 0x2000, 0x10, 0x10);
    interp.p_type = PT_INTERP;
    let mut dyn_prog = image(h, &[text, interp], 0x10);
    dyn_prog[interp_off as usize..interp_off as usize + 14].copy_from_slice(b"/lib/ld-qah.so");
    let elf = ElfFile::parse_shared(&dyn_prog).expect("ET_DYN+interp");
    assert_eq!(elf.pie_entry(), Ok(0x100));
    assert_eq!(elf.interp_path(), Ok(Some("/lib/ld-qah.so")));
    // Без PT_INTERP — None; без NUL в сегменте — битый файл, не игнор.
    let plain = image(header(ET_DYN, 1), &[text], 0x10);
    assert_eq!(ElfFile::parse_shared(&plain).expect("PIE").interp_path(), Ok(None));
    dyn_prog[interp_off as usize..interp_off as usize + 0x10].copy_from_slice(b"/lib/ld-qah.soXX");
    assert_eq!(
        ElfFile::parse_shared(&dyn_prog).expect("ET_DYN+interp").interp_path(),
        Err(ElfError::BadSegment)
    );
}

#[test]
fn binding_modes_and_dynamic_flags() {
    // 15.5 строка 7: lazy — ни одного признака немедленного связывания;
    // now — любой из DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW.
    assert!(!bind_now(0, 0, false));
    assert!(bind_now(0, 0, true));
    assert!(bind_now(DF_BIND_NOW, 0, false));
    assert!(bind_now(0, DF_1_NOW, false));
    assert!(bind_now(DF_BIND_NOW | DF_STATIC_TLS, DF_1_NOW | DF_1_PIE, false));
    // Поддерживаемые биты проходят, семантические — нет.
    assert!(dynamic_flags_supported(0, 0));
    assert!(dynamic_flags_supported(DF_BIND_NOW | DF_STATIC_TLS | DF_ORIGIN, DF_1_NOW | DF_1_GLOBAL | DF_1_PIE));
    assert!(!dynamic_flags_supported(DF_SYMBOLIC, 0));
    assert!(!dynamic_flags_supported(DF_TEXTREL, 0));
    assert!(!dynamic_flags_supported(0, DF_1_NODELETE));
    assert!(!dynamic_flags_supported(0, DF_1_NOOPEN));
    // Теги: понимаемые проходят, неподдерживаемая семантика — нет.
    for tag in [DT_NEEDED, DT_JMPREL, DT_PLTGOT, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_GNU_HASH, DT_SONAME] {
        assert!(dynamic_tag_supported(tag), "tag {tag}");
    }
    for tag in [DT_RPATH, DT_RUNPATH, DT_TEXTREL, DT_PREINIT_ARRAY, DT_RELR, DT_VERSYM, DT_VERDEF, DT_VERNEED] {
        assert!(!dynamic_tag_supported(tag), "tag {tag}");
    }
}

#[test]
fn symbol_visibility_export() {
    let sym = |bind: u8, vis: u8, shndx: u16| Elf64Sym {
        st_name: 1,
        st_info: (bind << 4) | 2,
        st_other: vis,
        st_shndx: shndx,
        st_value: 0x1000,
        st_size: 8,
    };
    assert!(sym(1, STV_DEFAULT, 1).is_exported());
    assert!(sym(STB_WEAK, STV_PROTECTED, 1).is_exported());
    assert!(!sym(1, STV_HIDDEN, 1).is_exported());
    assert!(!sym(1, STV_INTERNAL, 1).is_exported());
    assert!(!sym(STB_LOCAL, STV_DEFAULT, 1).is_exported());
    assert!(!sym(1, STV_DEFAULT, SHN_UNDEF).is_exported());
}
