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
