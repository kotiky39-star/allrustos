//! WP2.3: динамический загрузчик разделяемых объектов (ET_DYN, `.so`) — аналог ld.so.
//! WP3.1: тот же компоновщик загружает модули ядра (`lkm.rs`) — цель компоновки
//! абстрагирована трейтом [`LinkTarget`] (адресное пространство процесса или ядро),
//! внешние символы разрешает переданный резолвер (у модулей — таблица экспортов ядра).
//!
//! Для процессов работает по запросу (`SYS_LOAD_SO` / `SYS_DLSYM`):
//! * PT_LOAD-сегменты отображаются по свободной базе (подсказка [`SO_BASE_HINT`])
//!   с правами сегментов (W^X: код R+X, данные R+W+NX);
//! * из PT_DYNAMIC берутся `.dynsym`, `.dynstr`, DT_HASH и таблицы релокаций;
//! * релокации `.rela.dyn` (DT_RELA) и `.rela.plt` (DT_JMPREL) применяются сразу
//!   (немедленное связывание, как `LD_BIND_NOW`): R_X86_64_RELATIVE, R_X86_64_64,
//!   R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT;
//! * затем PT_GNU_RELRO становится только для чтения (GOT, `.data.rel.ro`);
//! * `dlsym` ищет экспорт по хэш-таблице SysV (DT_HASH: nbucket/nchain).
//!
//! Безопасность: запись идёт через HHDM, т.е. в обход прав страниц, поэтому
//! КАЖДЫЙ адрес из файла (таблицы, слоты релокаций) проверяется на попадание
//! в образ этой библиотеки — иначе подделанный `.so` мог бы переписать код
//! основной программы. Любая ошибка снимает уже отображённые страницы.
//!
//! Известные ограничения: нет DT_NEEDED (зависимостей между библиотеками) —
//! неопределённый сильный символ, не найденный резолвером, даёт ENOEXEC,
//! слабый резолвится в 0;
//! DT_INIT/DT_INIT_ARRAY не вызываются; TLS (PT_TLS) не поддерживается.

use alloc::string::String;
use core::mem::size_of;

use abi::elf::*;
use abi::sys::{errno, mman};

use crate::memory::paging::{self, AddressSpace, MapError, flags};
use crate::memory::{PAGE_SIZE, align_down, align_up, phys_to_virt};
use crate::vma::{Vma, VmaList};

/// Подсказка базы: 256 МиБ — выше образа программы (0x400000) и ниже
/// mmap-областей (от 0x4000_0000). Держим библиотеки ниже 2 ГиБ: программы
/// собраны с code-model=small, и указатели на код .so остаются «малыми».
pub const SO_BASE_HINT: u64 = 0x1000_0000;
/// Предел размера образа одной библиотеки.
const MAX_SO_SPAN: u64 = 16 << 20;
/// Предел числа записей `.dynamic`.
const MAX_DYN_ENTRIES: u64 = 256;
/// Абсолютный символ (значение не переносится на базу).
const SHN_ABS: u16 = 0xFFF1;
const RELA_SIZE: u64 = size_of::<Elf64Rela>() as u64;
const SYM_SIZE: u64 = size_of::<Elf64Sym>() as u64;
const DYN_SIZE: u64 = size_of::<Elf64Dyn>() as u64;

/// Разделяемый объект, загруженный в адресное пространство процесса.
#[derive(Clone)]
pub struct LoadedSo {
    /// Абсолютный путь (повторная загрузка того же пути возвращает ту же базу).
    pub path: String,
    /// База: адрес, к которому прибавляются виртуальные адреса файла (дескриптор для dlsym).
    pub base: u64,
    /// Образ [start, end) в адресном пространстве процесса.
    pub start: u64,
    pub end: u64,
    /// Отображено страниц / применено релокаций / страниц RELRO (для журнала).
    pub pages: u64,
    pub relocs: u64,
    pub relro_pages: u64,
    /// Абсолютные адреса таблиц (внутри образа).
    symtab: u64,
    strtab: u64,
    strsz: u64,
    hash: u64,
    nbucket: u32,
    /// Число символов в `.dynsym` (по SysV ABI nchain == числу символов).
    nchain: u32,
}

/// Границы образа: проверка, что диапазон из файла лежит внутри библиотеки.
#[derive(Clone, Copy)]
struct Image {
    /// База (start - lo; может «перевернуться» при lo > start — считаем с wrapping).
    base: u64,
    /// Начало образа в процессе и наименьший (выровненный) vaddr файла.
    start: u64,
    lo: u64,
    span: u64,
}

impl Image {
    /// Абсолютный адрес `vaddr` файла, если [vaddr, vaddr + len) внутри образа.
    fn addr(&self, vaddr: u64, len: u64) -> Result<u64, i64> {
        let off = vaddr.checked_sub(self.lo).ok_or(errno::ENOEXEC)?;
        if off > self.span || len > self.span - off {
            return Err(errno::ENOEXEC);
        }
        Ok(self.start + off)
    }

    fn end(&self) -> u64 {
        self.start + self.span
    }
}

/// Поля PT_DYNAMIC, нужные загрузчику (виртуальные адреса файла).
#[derive(Default)]
struct DynInfo {
    rela: u64,
    relasz: u64,
    relaent: u64,
    jmprel: u64,
    pltrelsz: u64,
    pltrel: u64,
    symtab: u64,
    syment: u64,
    strtab: u64,
    strsz: u64,
    hash: u64,
    has_rel: bool,
}

fn map_err(e: MapError) -> i64 {
    match e {
        MapError::OutOfMemory => errno::ENOMEM,
        MapError::AlreadyMapped | MapError::HugePage => errno::ENOEXEC,
    }
}

/// Куда компонуется образ: адресное пространство процесса или ядро (WP3.1).
pub trait LinkTarget {
    /// Флаги новой страницы для сегмента с такими правами.
    fn page_flags(&self, writable: bool, executable: bool) -> u64;
    /// Физический адрес отображённой страницы.
    fn phys(&self, virt: u64) -> Option<u64>;
    /// Выделяет обнулённый фрейм и отображает его по `virt`.
    fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64>;
    /// Меняет флаги отображённой страницы.
    fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool;
    /// Снимает страницу и освобождает её фрейм.
    fn unmap_free(&mut self, virt: u64);
}

impl LinkTarget for AddressSpace {
    fn page_flags(&self, writable: bool, executable: bool) -> u64 {
        let mut f = flags::PRESENT | flags::USER;
        if writable {
            f |= flags::WRITABLE;
        }
        if !executable {
            f |= paging::nx();
        }
        f
    }

    fn phys(&self, virt: u64) -> Option<u64> {
        self.translate(virt).map(|(phys, _)| phys)
    }

    fn map_new(&mut self, virt: u64, flags: u64) -> Result<(), i64> {
        self.alloc_and_map(virt, flags).map(|_| ()).map_err(map_err)
    }

    fn update_flags(&mut self, virt: u64, set: u64, clear: u64) -> bool {
        AddressSpace::update_flags(self, virt, set, clear)
    }

    fn unmap_free(&mut self, virt: u64) {
        self.unmap(virt);
    }
}

/// Резолвер внешних (неопределённых в объекте) символов по имени.
pub type Resolver<'a> = &'a dyn Fn(&[u8]) -> Option<u64>;

/// Копирует байты из образа цели через HHDM (страница за страницей).
fn read_from<T: LinkTarget + ?Sized>(target: &T, mut virt: u64, mut buf: &mut [u8]) -> Result<(), i64> {
    while !buf.is_empty() {
        let phys = target.phys(virt).ok_or(errno::EFAULT)?;
        let in_page = (PAGE_SIZE - (virt & (PAGE_SIZE - 1))) as usize;
        let n = in_page.min(buf.len());
        // SAFETY: phys — фрейм, отображённый в цели; HHDM покрывает всю RAM;
        // n не выходит за границу страницы.
        unsafe { core::ptr::copy_nonoverlapping(phys_to_virt(phys) as *const u8, buf.as_mut_ptr(), n) };
        virt += n as u64;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// Копирует байты в образ цели через HHDM (в обход прав страниц — только
/// по адресам, проверенным [`Image::addr`]).
fn write_to<T: LinkTarget + ?Sized>(target: &T, mut virt: u64, mut data: &[u8]) -> Result<(), i64> {
    while !data.is_empty() {
        let phys = target.phys(virt).ok_or(errno::EFAULT)?;
        let in_page = (PAGE_SIZE - (virt & (PAGE_SIZE - 1))) as usize;
        let n = in_page.min(data.len());
        // SAFETY: см. read_from; фрейм принадлежит загружаемому образу.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), phys_to_virt(phys) as *mut u8, n) };
        virt += n as u64;
        data = &data[n..];
    }
    Ok(())
}

/// Читает POD-структуру ELF из образа.
fn read_pod<T: Pod, L: LinkTarget + ?Sized>(target: &L, virt: u64) -> Result<T, i64> {
    let mut raw = [0u8; 64];
    let size = size_of::<T>();
    debug_assert!(size <= raw.len());
    read_from(target, virt, &mut raw[..size])?;
    // SAFETY: T — POD из целых чисел (любой битовый шаблон допустим), буфер
    // содержит size_of::<T>() байт; read_unaligned не требует выравнивания.
    Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const T) })
}

fn read_u32<L: LinkTarget + ?Sized>(target: &L, virt: u64) -> Result<u32, i64> {
    let mut raw = [0u8; 4];
    read_from(target, virt, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

/// Загружает `.so` из `data` в адресное пространство процесса (WP2.3).
/// Внешних символов у пользовательских библиотек нет: резолвер пустой.
pub fn load_shared_object(
    data: &[u8],
    space: &mut AddressSpace,
    vmas: &mut VmaList,
    path: &str,
) -> Result<LoadedSo, i64> {
    let lib = link_image(data, space, |span| vmas.find_free(span, SO_BASE_HINT).ok_or(errno::ENOMEM), &|_| None, path)?;
    vmas.insert(Vma {
        start: lib.start,
        end: lib.end,
        prot: mman::PROT_READ | mman::PROT_WRITE | mman::PROT_EXEC,
        ..Default::default()
    });
    Ok(lib)
}

/// Отображает и компонует ET_DYN-образ в цели `target`.
/// `place(span)` выбирает начало образа размером `span` байт; диапазон обязан
/// быть пустым. При любой ошибке всё отображённое снимается.
pub fn link_image<T: LinkTarget>(
    data: &[u8],
    target: &mut T,
    place: impl FnOnce(u64) -> Result<u64, i64>,
    resolve: Resolver,
    path: &str,
) -> Result<LoadedSo, i64> {
    let elf = ElfFile::parse_shared(data).map_err(|_| errno::ENOEXEC)?;
    let (min_vaddr, max_vaddr) = elf.load_span().ok_or(errno::ENOEXEC)?;
    let lo = align_down(min_vaddr, PAGE_SIZE);
    let hi = max_vaddr.checked_add(PAGE_SIZE - 1).ok_or(errno::ENOEXEC)? & !(PAGE_SIZE - 1);
    let span = hi - lo;
    if span > MAX_SO_SPAN {
        return Err(errno::ENOMEM);
    }
    let start = place(span)?;
    // Для процесса VMA учитывает только mmap-области (образа программы и стека
    // в списке нет), поэтому проверяем сами таблицы — диапазон обязан быть пустым.
    let mut page = start;
    while page < start + span {
        if target.phys(page).is_some() {
            return Err(errno::ENOMEM);
        }
        page += PAGE_SIZE;
    }
    let img = Image { base: start.wrapping_sub(lo), start, lo, span };
    link(&elf, target, img, resolve, path).inspect_err(|_| {
        // Откат: весь диапазон был пуст до загрузки — всё отображённое наше.
        let mut page = start;
        while page < start + span {
            if target.phys(page).is_some() {
                target.unmap_free(page);
            }
            page += PAGE_SIZE;
        }
    })
}

/// Отображение сегментов, разбор `.dynamic`, релокации и RELRO.
fn link<T: LinkTarget>(elf: &ElfFile, space: &mut T, img: Image, resolve: Resolver, path: &str) -> Result<LoadedSo, i64> {
    let base = img.base;
    let mut pages = 0u64;
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        let vaddr = img.addr(ph.p_vaddr, ph.p_memsz)?;
        let end = vaddr + ph.p_memsz;
        let writable = ph.p_flags & PF_W != 0;
        let executable = ph.p_flags & PF_X != 0;
        let page_flags = space.page_flags(writable, executable);
        let mut page = align_down(vaddr, PAGE_SIZE);
        while page < align_up(end, PAGE_SIZE) {
            if space.phys(page).is_some() {
                // Страница общая с предыдущим сегментом этого же объекта: объединяем права.
                let set = if writable { flags::WRITABLE } else { 0 };
                let clear = if executable { flags::NO_EXECUTE } else { 0 };
                space.update_flags(page, set, clear);
            } else {
                space.map_new(page, page_flags)?;
                pages += 1;
            }
            page += PAGE_SIZE;
        }
        let bytes = elf.segment_data(&ph).map_err(|_| errno::ENOEXEC)?;
        write_to(space, vaddr, bytes)?;
    }

    // ─── .dynamic ───
    let dyn_ph = elf.dynamic_segment().ok_or(errno::ENOEXEC)?;
    let count = (dyn_ph.p_memsz / DYN_SIZE).min(MAX_DYN_ENTRIES);
    let dyn_addr = img.addr(dyn_ph.p_vaddr, count * DYN_SIZE)?;
    let mut info = DynInfo::default();
    for i in 0..count {
        let d: Elf64Dyn = read_pod(space, dyn_addr + i * DYN_SIZE)?;
        match d.d_tag {
            DT_NULL => break,
            DT_RELA => info.rela = d.d_val,
            DT_RELASZ => info.relasz = d.d_val,
            DT_RELAENT => info.relaent = d.d_val,
            DT_JMPREL => info.jmprel = d.d_val,
            DT_PLTRELSZ => info.pltrelsz = d.d_val,
            DT_PLTREL => info.pltrel = d.d_val,
            DT_SYMTAB => info.symtab = d.d_val,
            DT_SYMENT => info.syment = d.d_val,
            DT_STRTAB => info.strtab = d.d_val,
            DT_STRSZ => info.strsz = d.d_val,
            DT_HASH => info.hash = d.d_val,
            DT_REL => info.has_rel = true,
            _ => {}
        }
    }
    // x86_64 использует только RELA; SysV-хэш обязателен (сборка с --hash-style=sysv).
    let bad_rela = info.relaent != 0 && info.relaent != RELA_SIZE;
    let bad_plt = info.pltrelsz != 0 && info.pltrel != DT_RELA as u64;
    let bad_sym = info.syment != 0 && info.syment != SYM_SIZE;
    if info.has_rel || bad_rela || bad_plt || bad_sym || info.symtab == 0 || info.strtab == 0 || info.hash == 0 {
        return Err(errno::ENOEXEC);
    }
    let hash = img.addr(info.hash, 8)?;
    let nbucket = read_u32(space, hash)?;
    let nchain = read_u32(space, hash + 4)?;
    img.addr(info.hash, 8 + (u64::from(nbucket) + u64::from(nchain)) * 4)?;
    let mut lib = LoadedSo {
        path: String::from(path),
        base,
        start: img.start,
        end: img.end(),
        pages,
        relocs: 0,
        relro_pages: 0,
        symtab: img.addr(info.symtab, u64::from(nchain) * SYM_SIZE)?,
        strtab: img.addr(info.strtab, info.strsz)?,
        strsz: info.strsz,
        hash,
        nbucket,
        nchain,
    };

    // ─── Релокации: .rela.dyn, затем .rela.plt (немедленное связывание) ───
    if info.relasz != 0 {
        lib.relocs += relocate(space, img, &lib, resolve, info.rela, info.relasz)?;
    }
    if info.pltrelsz != 0 {
        lib.relocs += relocate(space, img, &lib, resolve, info.jmprel, info.pltrelsz)?;
    }

    // ─── RELRO: после релокаций GOT и .data.rel.ro только для чтения ───
    if let Some(relro) = elf.relro_segment() {
        let from = img.addr(relro.p_vaddr, relro.p_memsz)?;
        let mut page = align_down(from, PAGE_SIZE);
        // Как в glibc: защищаем только страницы, целиком лежащие в диапазоне.
        while page < align_down(from + relro.p_memsz, PAGE_SIZE) {
            if space.update_flags(page, 0, flags::WRITABLE) {
                lib.relro_pages += 1;
            }
            page += PAGE_SIZE;
        }
    }
    Ok(lib)
}

/// Применяет таблицу Elf64_Rela; возвращает число применённых записей.
fn relocate<T: LinkTarget>(
    space: &mut T,
    img: Image,
    lib: &LoadedSo,
    resolve: Resolver,
    table: u64,
    size: u64,
) -> Result<u64, i64> {
    let count = size / RELA_SIZE;
    let table = img.addr(table, count * RELA_SIZE)?;
    let mut applied = 0;
    for i in 0..count {
        let r: Elf64Rela = read_pod(space, table + i * RELA_SIZE)?;
        let value = match r.typ() {
            R_X86_64_NONE => continue,
            // B + A
            R_X86_64_RELATIVE => img.base.wrapping_add(r.r_addend as u64),
            // S + A
            R_X86_64_64 => symbol_value(space, lib, resolve, r.sym())?.wrapping_add(r.r_addend as u64),
            // S (psABI: addend не используется)
            R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => symbol_value(space, lib, resolve, r.sym())?,
            _ => return Err(errno::ENOEXEC),
        };
        let slot = img.addr(r.r_offset, 8)?;
        write_to(space, slot, &value.to_le_bytes())?;
        applied += 1;
    }
    Ok(applied)
}

/// Значение символа `idx` для релокации.
fn symbol_value<T: LinkTarget>(space: &T, lib: &LoadedSo, resolve: Resolver, idx: u32) -> Result<u64, i64> {
    if idx >= lib.nchain {
        return Err(errno::ENOEXEC);
    }
    let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE)?;
    if s.is_defined() {
        return Ok(if s.st_shndx == SHN_ABS { s.st_value } else { lib.base.wrapping_add(s.st_value) });
    }
    let mut buf = [0u8; 128];
    let name = read_name(space, lib, s.st_name, &mut buf).ok_or(errno::ENOEXEC)?;
    if let Some(addr) = resolve(name) {
        return Ok(addr);
    }
    if s.bind() == STB_WEAK {
        // Отсутствующий слабый символ по ABI равен нулю.
        Ok(0)
    } else {
        // Внешняя зависимость, которую резолвер не знает (DT_NEEDED не поддерживается).
        Err(errno::ENOEXEC)
    }
}

/// Имя символа из `.dynstr` (без завершающего нуля) в буфере `buf`.
fn read_name<'b, T: LinkTarget + ?Sized>(space: &T, lib: &LoadedSo, st_name: u32, buf: &'b mut [u8]) -> Option<&'b [u8]> {
    let off = u64::from(st_name);
    let avail = lib.strsz.checked_sub(off)?;
    let n = (buf.len() as u64).min(avail) as usize;
    read_from(space, lib.strtab + off, &mut buf[..n]).ok()?;
    let len = buf[..n].iter().position(|&b| b == 0)?;
    Some(&buf[..len])
}

/// Ищет экспорт `name` в одной библиотеке по хэш-таблице SysV.
pub fn find_symbol<T: LinkTarget + ?Sized>(space: &T, lib: &LoadedSo, name: &[u8]) -> Option<u64> {
    if lib.nbucket == 0 {
        return None;
    }
    let buckets = lib.hash + 8;
    let chains = buckets + u64::from(lib.nbucket) * 4;
    let h = sysv_hash(name);
    let mut idx = read_u32(space, buckets + u64::from(h % lib.nbucket) * 4).ok()?;
    let mut buf = [0u8; 256];
    // Цепочка не длиннее числа символов: защита от зацикленной таблицы.
    for _ in 0..lib.nchain {
        if idx == 0 || idx >= lib.nchain {
            return None;
        }
        let s: Elf64Sym = read_pod(space, lib.symtab + u64::from(idx) * SYM_SIZE).ok()?;
        if s.is_defined() && s.bind() != STB_LOCAL && read_name(space, lib, s.st_name, &mut buf) == Some(name) {
            return Some(if s.st_shndx == SHN_ABS { s.st_value } else { lib.base.wrapping_add(s.st_value) });
        }
        idx = read_u32(space, chains + u64::from(idx) * 4).ok()?;
    }
    None
}

/// Exact, unique declarations from the linked image's own dynamic symbol
/// table. Import names are not declarations. Do not select one duplicate by
/// hash-chain order for a versioned privileged callback.
#[cfg(feature = "wp94-owner")]
pub(crate) fn declared_symbols<T: LinkTarget, const N: usize>(
    space: &T, lib: &LoadedSo, policy: [&[u8]; N],
) -> Result<[Option<Elf64Sym>; N], i64> {
    let mut matched = [None; N];
    let mut buf = [0u8; 128];
    for index in 1..lib.nchain {
        let sym: Elf64Sym = read_pod(space, lib.symtab + u64::from(index) * SYM_SIZE)?;
        if !sym.is_defined() || sym.st_name == 0 { continue; }
        let Some(name) = read_name(space, lib, sym.st_name, &mut buf) else { continue; };
        if let Some(i) = policy.iter().position(|&reserved| name == reserved)
            && matched[i].replace(sym).is_some()
        {
            return Err(errno::ENOEXEC);
        }
    }
    Ok(matched)
}

/// `dlsym`: адрес экспорта `name` в библиотеке с базой `handle` (0 — во всех по порядку загрузки).
pub fn dlsym(libs: &[LoadedSo], space: &AddressSpace, handle: u64, name: &str) -> Option<u64> {
    libs.iter()
        .filter(|lib| handle == 0 || lib.base == handle)
        .find_map(|lib| find_symbol(space, lib, name.as_bytes()))
}
