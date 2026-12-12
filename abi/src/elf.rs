//! Минимальный разбор ELF64 (только то, что нужно загрузчикам).
//!
//! Используется UEFI-загрузчиком (загрузка ядра) и ядром (загрузка
//! пользовательских программ). Все чтения структур — `read_unaligned`
//! с предварительной проверкой границ, поэтому разбор безопасен на любом
//! входе, в том числе на мусорном файле с диска.

use core::mem::size_of;

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_STACK: u32 = 0x6474_E551;
/// Диапазон, который после релокаций становится только для чтения.
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

/// Заголовок ELF64 (Elf64_Ehdr).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Header {
    pub ident: [u8; 16],
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
    pub e_shentsize: u16,
    pub e_shnum: u16,
    pub e_shstrndx: u16,
}

/// Заголовок программы ELF64 (Elf64_Phdr).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

/// Ошибки разбора ELF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooSmall,
    BadMagic,
    NotElf64,
    NotLittleEndian,
    BadVersion,
    NotExecutable,
    NotSharedObject,
    WrongMachine,
    BadProgramHeaders,
    SegmentOutOfFile,
    BadSegment,
}

impl ElfError {
    /// Короткое описание для логов.
    pub fn as_str(self) -> &'static str {
        match self {
            ElfError::TooSmall => "file too small",
            ElfError::BadMagic => "bad ELF magic",
            ElfError::NotElf64 => "not ELF64",
            ElfError::NotLittleEndian => "not little-endian",
            ElfError::BadVersion => "bad ELF version",
            ElfError::NotExecutable => "not an ET_EXEC executable",
            ElfError::NotSharedObject => "not an ET_DYN shared object",
            ElfError::WrongMachine => "not x86_64",
            ElfError::BadProgramHeaders => "bad program header table",
            ElfError::SegmentOutOfFile => "segment outside of file",
            ElfError::BadSegment => "inconsistent segment sizes",
        }
    }
}

/// Плоские данные, которые можно читать из байтов (все поля — целые числа,
/// любой битовый шаблон допустим). WP2.3: публичный — загрузчик `.so` читает
/// эти структуры из памяти процесса.
pub trait Pod: Copy {}
impl Pod for Elf64Header {}
impl Pod for Elf64ProgramHeader {}

/// Читает POD-структуру по смещению с проверкой границ.
fn read_pod<T: Pod>(data: &[u8], offset: usize) -> Option<T> {
    let end = offset.checked_add(size_of::<T>())?;
    if end > data.len() {
        return None;
    }
    // SAFETY: диапазон [offset, offset + size_of::<T>()) проверен выше и лежит
    // внутри `data`; T — POD из целых чисел (любой битовый шаблон допустим),
    // read_unaligned не требует выравнивания.
    Some(unsafe { core::ptr::read_unaligned(data.as_ptr().add(offset) as *const T) })
}

/// Проверенный ELF-файл в памяти.
#[derive(Clone, Copy)]
pub struct ElfFile<'a> {
    data: &'a [u8],
    header: Elf64Header,
}

impl<'a> ElfFile<'a> {
    /// Проверяет заголовок и таблицу заголовков программ исполняемого файла (ET_EXEC).
    pub fn parse(data: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse_typed(data, ET_EXEC, ElfError::NotExecutable)
    }

    /// WP2.3: то же для разделяемого объекта (ET_DYN, позиционно-независимый).
    /// ET_EXEC здесь не принимается: его адреса абсолютны и не переносятся на базу.
    pub fn parse_shared(data: &'a [u8]) -> Result<Self, ElfError> {
        Self::parse_typed(data, ET_DYN, ElfError::NotSharedObject)
    }

    /// Общая проверка: тип файла `e_type`, иначе ошибка `wrong_type`.
    fn parse_typed(data: &'a [u8], e_type: u16, wrong_type: ElfError) -> Result<Self, ElfError> {
        let header: Elf64Header = read_pod(data, 0).ok_or(ElfError::TooSmall)?;
        if header.ident[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if header.ident[4] != ELFCLASS64 {
            return Err(ElfError::NotElf64);
        }
        if header.ident[5] != ELFDATA2LSB {
            return Err(ElfError::NotLittleEndian);
        }
        if header.ident[6] != EV_CURRENT {
            return Err(ElfError::BadVersion);
        }
        if header.e_type != e_type {
            return Err(wrong_type);
        }
        if header.e_machine != EM_X86_64 {
            return Err(ElfError::WrongMachine);
        }
        if header.e_phentsize as usize != size_of::<Elf64ProgramHeader>() {
            return Err(ElfError::BadProgramHeaders);
        }
        let table_size = (header.e_phnum as u64)
            .checked_mul(size_of::<Elf64ProgramHeader>() as u64)
            .ok_or(ElfError::BadProgramHeaders)?;
        let table_end = header
            .e_phoff
            .checked_add(table_size)
            .ok_or(ElfError::BadProgramHeaders)?;
        if table_end > data.len() as u64 {
            return Err(ElfError::BadProgramHeaders);
        }
        let file = ElfFile { data, header };
        for ph in file.program_headers() {
            if ph.p_type != PT_LOAD {
                continue;
            }
            if ph.p_filesz > ph.p_memsz {
                return Err(ElfError::BadSegment);
            }
            ph.p_vaddr.checked_add(ph.p_memsz).ok_or(ElfError::BadSegment)?;
            let end = ph.p_offset.checked_add(ph.p_filesz).ok_or(ElfError::SegmentOutOfFile)?;
            if end > data.len() as u64 {
                return Err(ElfError::SegmentOutOfFile);
            }
        }
        Ok(file)
    }

    /// Заголовок файла.
    pub fn header(&self) -> &Elf64Header {
        &self.header
    }

    /// Точка входа.
    pub fn entry(&self) -> u64 {
        self.header.e_entry
    }

    /// Итератор по заголовкам программ.
    pub fn program_headers(&self) -> impl Iterator<Item = Elf64ProgramHeader> + 'a {
        let data = self.data;
        let base = self.header.e_phoff as usize;
        (0..self.header.e_phnum as usize).filter_map(move |i| {
            read_pod::<Elf64ProgramHeader>(data, base + i * size_of::<Elf64ProgramHeader>())
        })
    }

    /// Итератор только по загружаемым сегментам (PT_LOAD).
    pub fn load_segments(&self) -> impl Iterator<Item = Elf64ProgramHeader> + 'a {
        self.program_headers().filter(|ph| ph.p_type == PT_LOAD)
    }

    /// Байты сегмента в файле (`p_filesz` байт начиная с `p_offset`).
    pub fn segment_data(&self, ph: &Elf64ProgramHeader) -> Result<&'a [u8], ElfError> {
        let start = ph.p_offset as usize;
        let end = start.checked_add(ph.p_filesz as usize).ok_or(ElfError::SegmentOutOfFile)?;
        self.data.get(start..end).ok_or(ElfError::SegmentOutOfFile)
    }

    /// Диапазон виртуальных адресов [min, max) всех PT_LOAD.
    pub fn load_span(&self) -> Option<(u64, u64)> {
        let mut min = u64::MAX;
        let mut max = 0u64;
        for ph in self.load_segments() {
            if ph.p_memsz == 0 {
                continue;
            }
            min = min.min(ph.p_vaddr);
            max = max.max(ph.p_vaddr + ph.p_memsz);
        }
        if min < max { Some((min, max)) } else { None }
    }

    /// Заголовок PT_DYNAMIC (если есть).
    pub fn dynamic_segment(&self) -> Option<Elf64ProgramHeader> {
        self.program_headers().find(|ph| ph.p_type == PT_DYNAMIC)
    }

    /// Заголовок PT_GNU_RELRO (если есть).
    pub fn relro_segment(&self) -> Option<Elf64ProgramHeader> {
        self.program_headers().find(|ph| ph.p_type == PT_GNU_RELRO)
    }
}

// ─── WP2.3: структуры динамической компоновки ────────────────────────────────

pub const DT_NULL: i64 = 0;
pub const DT_PLTRELSZ: i64 = 2;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_REL: i64 = 17;
pub const DT_PLTREL: i64 = 20;
pub const DT_JMPREL: i64 = 23;

pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;

/// Неопределённый символ (индекс секции).
pub const SHN_UNDEF: u16 = 0;
pub const STB_LOCAL: u8 = 0;
pub const STB_WEAK: u8 = 2;

/// Запись .dynamic (Elf64_Dyn).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Dyn {
    pub d_tag: i64,
    pub d_val: u64,
}

/// Запись релокации с addend (Elf64_Rela).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Rela {
    pub r_offset: u64,
    pub r_info: u64,
    pub r_addend: i64,
}

impl Elf64Rela {
    /// Индекс символа в .dynsym.
    #[inline]
    pub fn sym(&self) -> u32 {
        (self.r_info >> 32) as u32
    }
    /// Тип релокации (R_X86_64_*).
    #[inline]
    pub fn typ(&self) -> u32 {
        (self.r_info & 0xFFFF_FFFF) as u32
    }
}

/// Запись таблицы символов (Elf64_Sym).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Elf64Sym {
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Elf64Sym {
    /// Привязка (STB_LOCAL / STB_GLOBAL / STB_WEAK).
    #[inline]
    pub fn bind(&self) -> u8 {
        self.st_info >> 4
    }
    /// Символ определён в этом объекте.
    #[inline]
    pub fn is_defined(&self) -> bool {
        self.st_shndx != SHN_UNDEF
    }
}

/// Хэш имени символа для таблицы DT_HASH (System V ABI, `elf_hash`).
pub fn sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &c in name {
        h = (h << 4).wrapping_add(u32::from(c));
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

impl Pod for Elf64Dyn {}
impl Pod for Elf64Rela {}
impl Pod for Elf64Sym {}

#[cfg(test)]
mod tests;
