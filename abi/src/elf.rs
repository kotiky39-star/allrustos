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
/// 15.5 строка 7: поддерживаемые EI_OSABI — System V (0, пишет rust-lld)
/// и GNU/Linux (3). Чужая ABI (FreeBSD, Solaris и т.д.) — честный отказ
/// разбора, а не молчаливый запуск образа с чужой семантикой.
pub const ELFOSABI_NONE: u8 = 0;
pub const ELFOSABI_GNU: u8 = 3;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
/// WP11.2.1: интерпретатор динамически скомпонованной программы (ld.so);
/// WP11.2.2: путь читает [`ElfFile::interp_path`].
pub const PT_INTERP: u32 = 3;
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
    /// EI_OSABI / e_flags / e_ehsize вне поддерживаемого профиля x86_64.
    UnsupportedAbi,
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
            ElfError::NotExecutable => "not an ET_EXEC/ET_DYN executable",
            ElfError::NotSharedObject => "not an ET_DYN shared object",
            ElfError::WrongMachine => "not x86_64",
            ElfError::UnsupportedAbi => "unsupported ELF ABI (OSABI/flags)",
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

    /// WP10.3.2: образ ядра — перемещаемый ET_DYN (PIC + `-pie`,
    /// релокации валидирует и применяет `abi::kaslr`) либо прежний
    /// ET_EXEC (kexec старых образов не ломается). Какой из двух типов
    /// пришёл, смотрит вызывающий по `header().e_type`.
    pub fn parse_kernel(data: &'a [u8]) -> Result<Self, ElfError> {
        match Self::parse_typed(data, ET_DYN, ElfError::NotExecutable) {
            Ok(elf) => Ok(elf),
            Err(ElfError::NotExecutable) => Self::parse(data),
            Err(e) => Err(e),
        }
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
        // 15.5 строка 7: неподдерживаемый ABI диагностируется, а не
        // игнорируется: чужой EI_OSABI, ненулевые e_flags (у x86_64 флагов
        // нет), e_version/e_ehsize не по спецификации ELF64.
        if header.ident[7] != ELFOSABI_NONE && header.ident[7] != ELFOSABI_GNU {
            return Err(ElfError::UnsupportedAbi);
        }
        if header.e_version != u32::from(EV_CURRENT)
            || header.e_flags != 0
            || header.e_ehsize as usize != size_of::<Elf64Header>()
        {
            return Err(ElfError::UnsupportedAbi);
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

    /// WP11.1.3: заголовок PT_TLS (если есть). Больше одного сегмента
    /// загрузчик отклоняет сам — здесь возвращается первый.
    pub fn tls_segment(&self) -> Option<Elf64ProgramHeader> {
        self.program_headers().find(|ph| ph.p_type == PT_TLS)
    }

    /// WP11.2.2: путь интерпретатора из PT_INTERP (`None` — сегмента нет).
    /// Строка обязана целиком лежать в файловых байтах сегмента, быть
    /// NUL-терминированной и UTF-8; битый PT_INTERP — ошибка, а не
    /// молчаливое игнорирование. Какой путь допустим, решает загрузчик
    /// ядра (`ld::PIE_INTERP`): отдельного ld.so в проекте нет, зависимости
    /// компонует само ядро.
    pub fn interp_path(&self) -> Result<Option<&str>, ElfError> {
        let Some(ph) = self.program_headers().find(|ph| ph.p_type == PT_INTERP) else {
            return Ok(None);
        };
        let start = usize::try_from(ph.p_offset).map_err(|_| ElfError::SegmentOutOfFile)?;
        let end = start
            .checked_add(usize::try_from(ph.p_filesz).map_err(|_| ElfError::SegmentOutOfFile)?)
            .filter(|&end| end <= self.data.len())
            .ok_or(ElfError::SegmentOutOfFile)?;
        let bytes = &self.data[start..end];
        let len = bytes.iter().position(|&b| b == 0).ok_or(ElfError::BadSegment)?;
        core::str::from_utf8(&bytes[..len]).map(Some).map_err(|_| ElfError::BadSegment)
    }

    /// WP11.2.1: проверка ET_DYN как исполняемой программы (PIE), а не `.so`:
    /// точка входа ненулевая и лежит в исполняемом PT_LOAD. PT_INTERP с
    /// WP11.2.2 не отклоняется здесь: путь проверяет загрузчик ядра по
    /// [`ElfFile::interp_path`]. Возвращает `e_entry` (виртуальный адрес
    /// файла; абсолютный — база + это значение).
    pub fn pie_entry(&self) -> Result<u64, ElfError> {
        if self.header.e_type != ET_DYN {
            return Err(ElfError::BadSegment);
        }
        let entry = self.header.e_entry;
        let executable = entry != 0
            && self.load_segments().any(|ph| {
                ph.p_flags & PF_X != 0
                    && entry >= ph.p_vaddr
                    && entry - ph.p_vaddr < ph.p_memsz
            });
        if executable { Ok(entry) } else { Err(ElfError::BadSegment) }
    }
}

// ─── WP2.3: структуры динамической компоновки ────────────────────────────────

pub const DT_NULL: i64 = 0;
/// WP9.5: зависимость от другого разделяемого объекта (имя в `.dynstr`).
pub const DT_NEEDED: i64 = 1;
pub const DT_PLTRELSZ: i64 = 2;
/// Адрес .got.plt: GOT[1] — дескриптор библиотеки, GOT[2] — резолвер
/// ленивого связывания (15.5 строка 7).
pub const DT_PLTGOT: i64 = 3;
pub const DT_HASH: i64 = 4;
pub const DT_STRTAB: i64 = 5;
pub const DT_SYMTAB: i64 = 6;
pub const DT_RELA: i64 = 7;
pub const DT_RELASZ: i64 = 8;
pub const DT_RELAENT: i64 = 9;
pub const DT_STRSZ: i64 = 10;
pub const DT_SYMENT: i64 = 11;
pub const DT_SONAME: i64 = 14;
/// Поиск зависимостей по путям из файла не поддерживается (только /lib по
/// простому имени): DT_RPATH/DT_RUNPATH — честный ENOEXEC загрузчика.
pub const DT_RPATH: i64 = 15;
pub const DT_RUNPATH: i64 = 29;
pub const DT_REL: i64 = 17;
pub const DT_PLTREL: i64 = 20;
pub const DT_JMPREL: i64 = 23;
/// 15.5 строка 7: немедленное связывание PLT (`-z now` без флагов):
/// все JUMP_SLOT разрешаются при загрузке, отсутствующий сильный символ —
/// отказ загрузки, а не сюрприз при первом вызове.
pub const DT_BIND_NOW: i64 = 24;
/// Preinit-массив главного образа не поддерживается (конструкторы —
/// DT_INIT/INIT_ARRAY): честный отказ вместо молчаливого пропуска.
pub const DT_PREINIT_ARRAY: i64 = 32;
pub const DT_PREINIT_ARRAYSZ: i64 = 33;
/// Упакованные релокации RELR не поддерживаются: отказ, а не пропуск
/// (пропуск оставил бы битые указатели в образе).
pub const DT_RELR: i64 = 36;
pub const DT_RELRSZ: i64 = 35;
pub const DT_RELRENT: i64 = 37;
/// Версионные символы не поддерживаются: отказ вместо связывания по
/// имени без учёта версии.
pub const DT_VERSYM: i64 = 0x6fff_fff0;
pub const DT_VERDEF: i64 = 0x6fff_fffc;
pub const DT_VERNEED: i64 = 0x6fff_fffe;
/// WP11.1.1: конструктор библиотеки (адрес функции в образе).
pub const DT_INIT: i64 = 12;
/// WP11.1.1: массив конструкторов и его размер в байтах.
pub const DT_INIT_ARRAY: i64 = 25;
pub const DT_INIT_ARRAYSZ: i64 = 27;
/// WP11.1.4: финализатор библиотеки и массив финализаторов с размером.
/// Порядок вызова (как glibc): FINI_ARRAY в обратном порядке массива,
/// затем DT_FINI; зависимые библиотеки раньше своих зависимостей.
pub const DT_FINI: i64 = 13;
pub const DT_FINI_ARRAY: i64 = 26;
pub const DT_FINI_ARRAYSZ: i64 = 28;
/// WP11.1.2: хэш-таблица GNU (`.gnu.hash`); значение тега — из диапазона
/// расширений GNU, в i64 помещается без знака.
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// WP10.3.2: теги `.dynamic` перемещаемого образа ядра. `DT_DEBUG` и
/// `DT_FLAGS_1` (DF_1_PIE) пишет rust-lld для `-pie`; `DT_RELACOUNT` —
/// число RELATIVE-записей в начале `.rela.dyn`; `DT_TEXTREL` в образе
/// ядра запрещён (релокаций в .text быть не должно).
pub const DT_DEBUG: i64 = 21;
/// Флаги компоновки; `DF_BIND_NOW` — немедленное связывание (`-z now`).
pub const DT_FLAGS: i64 = 30;
pub const DF_ORIGIN: u64 = 0x1;
pub const DF_SYMBOLIC: u64 = 0x2;
pub const DF_TEXTREL: u64 = 0x4;
pub const DF_BIND_NOW: u64 = 0x8;
pub const DF_STATIC_TLS: u64 = 0x10;
/// 15.5 строка 7: биты DT_FLAGS, семантику которых загрузчик честно
/// выполняет: BIND_NOW — немедленное связывание, STATIC_TLS — модули TLS
/// и так выделяются статически при загрузке. ORIGIN без RPATH/RUNPATH
/// безвреден (путей поиска всё равно нет; сами теги отклоняются).
/// SYMBOLIC (особый порядок поиска) и TEXTREL (релокации в .text, против
/// W^X) не поддерживаются — ENOEXEC, а не молчаливое игнорирование.
pub const DF_SUPPORTED: u64 = DF_ORIGIN | DF_BIND_NOW | DF_STATIC_TLS;
/// Биты DT_FLAGS_1: NOW — немедленное связывание, GLOBAL — символы и так
/// видны последующим загрузкам, PIE — главный образ, NODUMP — подсказка
/// дампа. Остальное (NODELETE, NOOPEN, INITFIRST, DIRECT, INTERPOSE,
/// фильтры и т.д.) меняет семантику, которую загрузчик не выполняет, —
/// честный ENOEXEC.
pub const DF_1_NOW: u64 = 0x1;
pub const DF_1_GLOBAL: u64 = 0x2;
pub const DF_1_NODELETE: u64 = 0x8;
pub const DF_1_NOOPEN: u64 = 0x40;
pub const DF_1_NODUMP: u64 = 0x1000;
pub const DF_1_PIE: u64 = 0x0800_0000;
pub const DF_1_SUPPORTED: u64 = DF_1_NOW | DF_1_GLOBAL | DF_1_NODUMP | DF_1_PIE;

/// 15.5 строка 7: немедленное ли связывание PLT у образа: DT_BIND_NOW
/// либо DF_BIND_NOW, либо DF_1_NOW. Без них — ленивое: JUMP_SLOT
/// разрешается резолвером при первом вызове через PLT.
pub fn bind_now(flags: u64, flags_1: u64, bind_now_tag: bool) -> bool {
    bind_now_tag || flags & DF_BIND_NOW != 0 || flags_1 & DF_1_NOW != 0
}

/// 15.5 строка 7: все ли биты DT_FLAGS/DT_FLAGS_1 поддерживаются
/// загрузчиком (см. DF_SUPPORTED/DF_1_SUPPORTED).
pub fn dynamic_flags_supported(flags: u64, flags_1: u64) -> bool {
    flags & !DF_SUPPORTED == 0 && flags_1 & !DF_1_SUPPORTED == 0
}

/// 15.5 строка 7: тег .dynamic, который загрузчик понимает или честно
/// может пропустить без изменения семантики (SONAME, DEBUG, RELACOUNT —
/// подсказка порядка RELATIVE, все релокации применяются и без неё).
/// Всё остальное (RPATH/RUNPATH, версии символов, RELR, фильтры,
/// preinit, TEXTREL...) — неподдерживаемая семантика: ENOEXEC.
pub fn dynamic_tag_supported(tag: i64) -> bool {
    matches!(
        tag,
        DT_NULL
            | DT_NEEDED
            | DT_PLTRELSZ
            | DT_PLTGOT
            | DT_HASH
            | DT_STRTAB
            | DT_SYMTAB
            | DT_RELA
            | DT_RELASZ
            | DT_RELAENT
            | DT_STRSZ
            | DT_SYMENT
            | DT_INIT
            | DT_FINI
            | DT_SONAME
            | DT_REL
            | DT_DEBUG
            | DT_PLTREL
            | DT_JMPREL
            | DT_BIND_NOW
            | DT_INIT_ARRAY
            | DT_FINI_ARRAY
            | DT_INIT_ARRAYSZ
            | DT_FINI_ARRAYSZ
            | DT_FLAGS
            | DT_GNU_HASH
            | DT_RELACOUNT
            | DT_FLAGS_1
    )
}
pub const DT_TEXTREL: i64 = 22;
pub const DT_RELACOUNT: i64 = 0x6fff_fff9;
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;

pub const R_X86_64_NONE: u32 = 0;
pub const R_X86_64_64: u32 = 1;
/// WP11.2.2: копия объекта зависимости в главный образ (не-PIC доступ к
/// данным `.so`); размер — `st_size` символа главного образа.
pub const R_X86_64_COPY: u32 = 5;
pub const R_X86_64_GLOB_DAT: u32 = 6;
pub const R_X86_64_JUMP_SLOT: u32 = 7;
pub const R_X86_64_RELATIVE: u32 = 8;
/// WP11.1.3: TLS-релокации x86_64 (номера — psABI). `TPOFF` — смещение
/// символа от TP (initial-exec), `DTPMOD`/`DTPOFF` — пара global-dynamic
/// для `__tls_get_addr`, `GOTTPOFF` — 32-битный слот GOT с тем же
/// значением, что `TPOFF32`. `TLSGD`/`TLSLD`/`TLSDESC` в динамических
/// релокациях не встречаются (это линковочные) — загрузчик их отклоняет.
pub const R_X86_64_DTPMOD64: u32 = 16;
pub const R_X86_64_DTPOFF64: u32 = 17;
pub const R_X86_64_TPOFF64: u32 = 18;
pub const R_X86_64_TLSGD: u32 = 19;
pub const R_X86_64_TLSLD: u32 = 20;
pub const R_X86_64_DTPOFF32: u32 = 21;
pub const R_X86_64_GOTTPOFF: u32 = 22;
pub const R_X86_64_TPOFF32: u32 = 23;
pub const R_X86_64_TLSDESC: u32 = 36;
/// 15.5 строка 7: IFUNC — слот заполняет результат вызова резолвера
/// (addend — виртуальный адрес резолвера в образе). Резолвер вызывает
/// ring 3 (обёртка load_so / трамплин PIE), ядро код ring 3 не исполняет.
pub const R_X86_64_IRELATIVE: u32 = 37;

/// Неопределённый символ (индекс секции).
pub const SHN_UNDEF: u16 = 0;
pub const STB_LOCAL: u8 = 0;
pub const STB_WEAK: u8 = 2;
/// Тип символа `STT_TLS`: `st_value` — смещение внутри TLS-сегмента модуля,
/// а не виртуальный адрес (WP11.1.3).
pub const STT_TLS: u8 = 6;
/// 15.5 строка 7: тип символа GNU IFUNC: st_value — адрес резолвера,
/// а не реализации; релокации на такой символ — IRELATIVE-очередь.
pub const STT_GNU_IFUNC: u8 = 10;
/// Видимость символа (младшие 2 бита st_other): hidden/internal не
/// экспортируются (dlsym и чужие библиотеки их не видят), protected
/// экспортируется, но собственное определение не перехватывается.
pub const STV_DEFAULT: u8 = 0;
pub const STV_INTERNAL: u8 = 1;
pub const STV_HIDDEN: u8 = 2;
pub const STV_PROTECTED: u8 = 3;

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
    /// Тип символа (`STT_*`, младший полубайт `st_info`).
    #[inline]
    pub fn typ(&self) -> u8 {
        self.st_info & 0xF
    }
    /// Видимость символа (`STV_*`, младшие 2 бита `st_other`).
    #[inline]
    pub fn visibility(&self) -> u8 {
        self.st_other & 0x3
    }
    /// Экспортируется ли символ наружу: определён, не локальный и не
    /// hidden/internal (15.5 строка 7).
    #[inline]
    pub fn is_exported(&self) -> bool {
        self.is_defined()
            && self.bind() != STB_LOCAL
            && self.visibility() != STV_HIDDEN
            && self.visibility() != STV_INTERNAL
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

/// Хэш имени символа для таблицы DT_GNU_HASH (алгоритм djb2 из GNU ld):
/// `h = 5381`, далее `h = h * 33 + c` по байтам имени. В цепочках таблицы
/// хранится `h & !1`, младший бит — признак конца цепочки.
pub fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &c in name {
        h = h.wrapping_mul(33).wrapping_add(u32::from(c));
    }
    h
}

impl Pod for Elf64Dyn {}
impl Pod for Elf64Rela {}
impl Pod for Elf64Sym {}

#[cfg(test)]
mod tests;
