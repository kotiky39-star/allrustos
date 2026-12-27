//! WP11.7.2: объектный формат QOBJ, архив QARC и линкер `qasld`.
//!
//! `qasm -c` пишет объектный файл собственного формата (не ELF `.o`:
//! ядру объектный файл не нужен, а ELF-совместимость ради
//! совместимости — лишний объём; решение пересмотреть, если
//! понадобится линковать объекты хостового rustc). Линкер собирает
//! несколько объектов и статических архивов в ELF64 `ET_EXEC` по той
//! же раскладке, что прямой режим 11.7.1 (база `0x400000`, код с
//! `0x401000`, `PT_LOAD` R+X и R+W). Полная спецификация форматов —
//! `docs/qasm-object-format.md`; здесь краткая сводка, расхождение
//! кода и документа — баг.
//!
//! QOBJ v1: заголовок 64 байта (magic `QOBJ`, версия, размеры секций
//! `.text`/`.data`/`.bss`, выравнивания, числа символов/релокаций,
//! длина таблицы строк), затем байты `.text`, байты `.data`, таблица
//! символов (16 байт: смещение имени, секция, привязка local/global,
//! значение-смещение), таблица релокаций (24 байта: секция, тип
//! ABS64/ABS32/REL32, индекс символа или `0xFFFFFFFF` для абсолютной
//! цели, смещение поля, addend), таблица строк (имена с NUL).
//! `.bss` байтов не имеет, только длину. Все числа little-endian,
//! резервные поля обязаны быть нулевыми, хвостовых байтов нет:
//! читатель отклоняет всё, что не укладывается в спецификацию.
//!
//! QARC v1: заголовок 16 байт (magic `QARC`, версия, число членов),
//! затем члены: длина имени, длина данных, имя (basename, без `/`),
//! байты QOBJ. Времени/владельцев в архиве нет — выход детерминирован.
//!
//! Линковка: обычные объекты включаются все в порядке командной
//! строки; из архивов подтягиваются только члены, определяющие
//! глобальный символ, на который уже есть неразрешённая ссылка
//! (повторные проходы по архивам до неподвижной точки, порядок
//! архивов относительно объектов не важен — сознательное отступление
//! от классического ld ради удобства). Дублирующиеся глобальные
//! определения и неразрешённые ссылки — ошибки с именами символов и
//! объектов; выходной файл при ошибке не создаётся (линковка целиком
//! в памяти). Слабых символов и common-символов нет.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::qasm::{
    MAX_SECTION, ObjectParts, ObjReloc, ObjSymbol, RelocKind, SEC_BSS, SEC_DATA, SEC_TEXT,
    SEC_UNDEF, TEXT_VADDR, align_up, write_elf,
};

/// Magic объектного файла QOBJ.
pub const OBJECT_MAGIC: &[u8; 4] = b"QOBJ";
/// Версия формата QOBJ; читатель принимает только её.
pub const OBJECT_VERSION: u16 = 1;
/// Magic архива QARC.
pub const ARCHIVE_MAGIC: &[u8; 4] = b"QARC";
/// Версия формата QARC; читатель принимает только её.
pub const ARCHIVE_VERSION: u16 = 1;
/// Пределы таблиц: больше — ошибка записи/чтения, не усечение.
pub const MAX_SYMBOLS: usize = 32768;
pub const MAX_RELOCS: usize = 65536;
pub const MAX_ARCHIVE_MEMBERS: usize = 1024;
pub const MAX_NAME: usize = 1024;
/// Предел суммарного размера каждой секции после линковки.
pub const MAX_LINKED_SECTION: u64 = 16 * 1024 * 1024;

const OBJECT_HEADER: usize = 64;
const ARCHIVE_HEADER: usize = 16;
const SYMBOL_ENTRY: usize = 16;
const RELOC_ENTRY: usize = 24;
/// Индекс символа в релокации с абсолютной целью (S = 0).
const NO_SYMBOL: u32 = 0xFFFF_FFFF;

/// Ошибка формата/линковки с именами символов и объектов, где уместно.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinkError {
    pub message: String,
}

impl fmt::Display for LinkError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.message)
    }
}

fn err<T>(message: impl Into<String>) -> Result<T, LinkError> {
    Err(LinkError { message: message.into() })
}

fn kind_code(kind: RelocKind) -> u8 {
    match kind {
        RelocKind::Abs64 => 1,
        RelocKind::Abs32 => 2,
        RelocKind::Rel32 => 3,
    }
}

fn kind_name(kind: RelocKind) -> &'static str {
    match kind {
        RelocKind::Abs64 => "ABS64",
        RelocKind::Abs32 => "ABS32",
        RelocKind::Rel32 => "REL32",
    }
}

/// Проверка содержимого объекта перед записью и после чтения: одни и
/// те же инварианты формата в обе стороны.
fn validate(parts: &ObjectParts) -> Result<(), LinkError> {
    let section_lens = [parts.text.len() as u64, parts.data.len() as u64, parts.bss_len];
    for (index, len) in section_lens.iter().enumerate() {
        if *len > MAX_SECTION {
            return err(alloc::format!("section {index} exceeds 1 MiB limit"));
        }
        let align = parts.aligns[index];
        if align == 0 || align > 4096 || align & (align - 1) != 0 {
            return err(alloc::format!(
                "section {index} alignment {align} is not a power of two up to 4096"
            ));
        }
    }
    if parts.symbols.len() > MAX_SYMBOLS {
        return err("too many symbols");
    }
    if parts.relocs.len() > MAX_RELOCS {
        return err("too many relocations");
    }
    for symbol in &parts.symbols {
        if symbol.name.is_empty() || symbol.name.len() > MAX_NAME {
            return err(alloc::format!("bad symbol name '{}'", symbol.name));
        }
        match symbol.section {
            SEC_TEXT | SEC_DATA | SEC_BSS => {
                if symbol.value > section_lens[symbol.section as usize] {
                    return err(alloc::format!(
                        "symbol '{}' value past end of its section",
                        symbol.name
                    ));
                }
            }
            SEC_UNDEF => {
                if !symbol.global || symbol.value != 0 {
                    return err(alloc::format!(
                        "undefined symbol '{}' must be global with value 0",
                        symbol.name
                    ));
                }
            }
            other => return err(alloc::format!("symbol '{}' has bad section {other}", symbol.name)),
        }
    }
    for reloc in &parts.relocs {
        if reloc.section != SEC_TEXT && reloc.section != SEC_DATA {
            return err("relocation outside .text/.data");
        }
        let section_len = section_lens[reloc.section as usize];
        if reloc.offset.checked_add(reloc.kind.field_len()).is_none_or(|end| end > section_len) {
            return err("relocation field past end of its section");
        }
        if let Some(index) = reloc.symbol {
            if index as usize >= parts.symbols.len() {
                return err("relocation symbol index out of range");
            }
        }
    }
    Ok(())
}

/// Сериализует объект в байты QOBJ v1. Детерминированно: одинаковое
/// содержимое — одинаковые байты (таблица строк в порядке символов).
pub fn write_object(parts: &ObjectParts) -> Result<Vec<u8>, LinkError> {
    validate(parts)?;
    let mut strtab: Vec<u8> = Vec::new();
    let mut name_offsets: Vec<u32> = Vec::new();
    for symbol in &parts.symbols {
        name_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(symbol.name.as_bytes());
        strtab.push(0);
    }
    let mut out = Vec::new();
    out.extend_from_slice(OBJECT_MAGIC);
    out.extend_from_slice(&OBJECT_VERSION.to_le_bytes());
    out.extend_from_slice(&(OBJECT_HEADER as u16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&(parts.symbols.len() as u32).to_le_bytes());
    out.extend_from_slice(&(parts.relocs.len() as u32).to_le_bytes());
    out.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
    out.extend_from_slice(&(parts.text.len() as u64).to_le_bytes());
    out.extend_from_slice(&(parts.data.len() as u64).to_le_bytes());
    out.extend_from_slice(&parts.bss_len.to_le_bytes());
    for align in parts.aligns {
        out.extend_from_slice(&align.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    debug_assert_eq!(out.len(), OBJECT_HEADER);
    out.extend_from_slice(&parts.text);
    out.extend_from_slice(&parts.data);
    for (symbol, name_off) in parts.symbols.iter().zip(&name_offsets) {
        out.extend_from_slice(&name_off.to_le_bytes());
        out.push(symbol.section);
        out.push(u8::from(symbol.global));
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved
        out.extend_from_slice(&symbol.value.to_le_bytes());
    }
    for reloc in &parts.relocs {
        out.push(reloc.section);
        out.push(kind_code(reloc.kind));
        out.extend_from_slice(&0u16.to_le_bytes()); // reserved
        out.extend_from_slice(&reloc.symbol.unwrap_or(NO_SYMBOL).to_le_bytes());
        out.extend_from_slice(&reloc.offset.to_le_bytes());
        out.extend_from_slice(&reloc.addend.to_le_bytes());
    }
    out.extend_from_slice(&strtab);
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    fn u16_at(&self, at: usize) -> u16 {
        u16::from_le_bytes(self.bytes[at..at + 2].try_into().unwrap_or([0; 2]))
    }
    fn u32_at(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap_or([0; 4]))
    }
    fn u64_at(&self, at: usize) -> u64 {
        u64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap_or([0; 8]))
    }
    fn i64_at(&self, at: usize) -> i64 {
        i64::from_le_bytes(self.bytes[at..at + 8].try_into().unwrap_or([0; 8]))
    }
}

/// Читает и полностью проверяет QOBJ v1: magic/версия, точный размер
/// без хвоста, резервные поля нулевые, таблицы и имена внутри файла,
/// инварианты `validate`.
pub fn parse_object(bytes: &[u8]) -> Result<ObjectParts, LinkError> {
    if bytes.len() < OBJECT_HEADER {
        return err("truncated QOBJ header");
    }
    if &bytes[..4] != OBJECT_MAGIC {
        return err("not a QOBJ object (bad magic)");
    }
    let reader = Reader { bytes };
    let version = reader.u16_at(4);
    if version != OBJECT_VERSION {
        return err(alloc::format!("unsupported QOBJ version {version}"));
    }
    if reader.u16_at(6) as usize != OBJECT_HEADER {
        return err("bad QOBJ header size");
    }
    if reader.u32_at(8) != 0 || reader.u32_at(60) != 0 {
        return err("QOBJ reserved fields must be zero");
    }
    let symbol_count = reader.u32_at(12) as usize;
    let reloc_count = reader.u32_at(16) as usize;
    let strtab_len = reader.u32_at(20) as u64;
    let text_len = reader.u64_at(24);
    let data_len = reader.u64_at(32);
    let bss_len = reader.u64_at(40);
    let aligns = [reader.u32_at(48), reader.u32_at(52), reader.u32_at(56)];
    if symbol_count > MAX_SYMBOLS || reloc_count > MAX_RELOCS {
        return err("QOBJ table too large");
    }
    let expected = (OBJECT_HEADER as u64)
        .checked_add(text_len)
        .and_then(|n| n.checked_add(data_len))
        .and_then(|n| n.checked_add(symbol_count as u64 * SYMBOL_ENTRY as u64))
        .and_then(|n| n.checked_add(reloc_count as u64 * RELOC_ENTRY as u64))
        .and_then(|n| n.checked_add(strtab_len));
    if expected != Some(bytes.len() as u64) {
        return err("QOBJ size does not match header (truncated or trailing bytes)");
    }
    let text_at = OBJECT_HEADER;
    let data_at = text_at + text_len as usize;
    let symtab_at = data_at + data_len as usize;
    let reltab_at = symtab_at + symbol_count * SYMBOL_ENTRY;
    let strtab_at = reltab_at + reloc_count * RELOC_ENTRY;
    let strtab = &bytes[strtab_at..];
    let mut symbols = Vec::new();
    for i in 0..symbol_count {
        let at = symtab_at + i * SYMBOL_ENTRY;
        let name_off = reader.u32_at(at) as usize;
        let section = bytes[at + 4];
        let binding = bytes[at + 5];
        if binding > 1 || reader.u16_at(at + 6) != 0 {
            return err("bad QOBJ symbol entry");
        }
        let Some(name_bytes) = strtab.get(name_off..) else {
            return err("QOBJ symbol name outside string table");
        };
        let Some(nul) = name_bytes.iter().position(|b| *b == 0) else {
            return err("QOBJ symbol name is not NUL-terminated");
        };
        let name = core::str::from_utf8(&name_bytes[..nul])
            .map_err(|_| LinkError { message: String::from("QOBJ symbol name is not UTF-8") })?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'$')
        {
            return err(alloc::format!("bad QOBJ symbol name '{name}'"));
        }
        symbols.push(ObjSymbol {
            name: String::from(name),
            global: binding == 1,
            section,
            value: reader.u64_at(at + 8),
        });
    }
    let mut relocs = Vec::new();
    for i in 0..reloc_count {
        let at = reltab_at + i * RELOC_ENTRY;
        let kind = match bytes[at + 1] {
            1 => RelocKind::Abs64,
            2 => RelocKind::Abs32,
            3 => RelocKind::Rel32,
            other => return err(alloc::format!("bad QOBJ relocation kind {other}")),
        };
        if reader.u16_at(at + 2) != 0 {
            return err("bad QOBJ relocation entry");
        }
        let symbol_raw = reader.u32_at(at + 4);
        relocs.push(ObjReloc {
            section: bytes[at],
            offset: reader.u64_at(at + 8),
            kind,
            symbol: if symbol_raw == NO_SYMBOL { None } else { Some(symbol_raw) },
            addend: reader.i64_at(at + 16),
        });
    }
    let parts = ObjectParts {
        text: bytes[text_at..data_at].to_vec(),
        data: bytes[data_at..symtab_at].to_vec(),
        bss_len,
        aligns,
        symbols,
        relocs,
    };
    validate(&parts)?;
    Ok(parts)
}

/// Имя члена архива: basename без разделителей пути.
fn check_member_name(name: &str) -> Result<(), LinkError> {
    if name.is_empty()
        || name.len() > 255
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return err(alloc::format!("bad archive member name '{name}'"));
    }
    Ok(())
}

/// Собирает архив QARC v1 из объектов (имя члена, байты QOBJ).
/// Каждый член проверяется как QOBJ; имена не повторяются.
pub fn create_archive(members: &[(String, Vec<u8>)]) -> Result<Vec<u8>, LinkError> {
    if members.is_empty() {
        return err("archive needs at least one member");
    }
    if members.len() > MAX_ARCHIVE_MEMBERS {
        return err("too many archive members");
    }
    for (index, (name, bytes)) in members.iter().enumerate() {
        check_member_name(name)?;
        if members[..index].iter().any(|(other, _)| other == name) {
            return err(alloc::format!("duplicate archive member '{name}'"));
        }
        parse_object(bytes)
            .map_err(|e| LinkError { message: alloc::format!("member '{name}': {}", e.message) })?;
    }
    let mut out = Vec::new();
    out.extend_from_slice(ARCHIVE_MAGIC);
    out.extend_from_slice(&ARCHIVE_VERSION.to_le_bytes());
    out.extend_from_slice(&(ARCHIVE_HEADER as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    debug_assert_eq!(out.len(), ARCHIVE_HEADER);
    for (name, bytes) in members {
        out.extend_from_slice(&(name.len() as u32).to_le_bytes());
        out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Читает и проверяет архив QARC v1 целиком, включая каждый член.
pub fn parse_archive(bytes: &[u8]) -> Result<Vec<(String, ObjectParts)>, LinkError> {
    if bytes.len() < ARCHIVE_HEADER {
        return err("truncated QARC header");
    }
    if &bytes[..4] != ARCHIVE_MAGIC {
        return err("not a QARC archive (bad magic)");
    }
    let reader = Reader { bytes };
    let version = reader.u16_at(4);
    if version != ARCHIVE_VERSION {
        return err(alloc::format!("unsupported QARC version {version}"));
    }
    if reader.u16_at(6) as usize != ARCHIVE_HEADER || reader.u32_at(12) != 0 {
        return err("bad QARC header");
    }
    let count = reader.u32_at(8) as usize;
    if count == 0 || count > MAX_ARCHIVE_MEMBERS {
        return err("bad QARC member count");
    }
    let mut members: Vec<(String, ObjectParts)> = Vec::new();
    let mut at = ARCHIVE_HEADER;
    for _ in 0..count {
        if at + 12 > bytes.len() {
            return err("truncated QARC member header");
        }
        let name_len = reader.u32_at(at) as usize;
        let data_len = reader.u64_at(at + 4);
        at += 12;
        let name_end = at.checked_add(name_len).filter(|end| *end <= bytes.len());
        let Some(name_end) = name_end else {
            return err("truncated QARC member name");
        };
        let name = core::str::from_utf8(&bytes[at..name_end])
            .map_err(|_| LinkError { message: String::from("QARC member name is not UTF-8") })?;
        check_member_name(name)?;
        if members.iter().any(|(other, _)| other == name) {
            return err(alloc::format!("duplicate archive member '{name}'"));
        }
        let data_end = (name_end as u64).checked_add(data_len);
        if data_end.is_none_or(|end| end > bytes.len() as u64) {
            return err(alloc::format!("truncated QARC member '{name}'"));
        }
        let data_end = data_end.unwrap_or(0) as usize;
        let parts = parse_object(&bytes[name_end..data_end]).map_err(|e| LinkError {
            message: alloc::format!("member '{name}': {}", e.message),
        })?;
        members.push((String::from(name), parts));
        at = data_end;
    }
    if at != bytes.len() {
        return err("QARC trailing bytes after last member");
    }
    Ok(members)
}

/// Включённый в линковку объект с именем для диагностик
/// (`main.qo` или `lib.qa(member.qo)`).
struct Included {
    name: String,
    parts: ObjectParts,
}

/// Глобальные определения объекта: (имя, индекс символа).
fn defined_globals(parts: &ObjectParts) -> Vec<(&str, usize)> {
    parts
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| s.global && s.section != SEC_UNDEF)
        .map(|(index, s)| (s.name.as_str(), index))
        .collect()
}

/// Включает объект, проверяя дубли глобальных определений против уже
/// включённых и внутри самого объекта.
fn include(
    included: &mut Vec<Included>,
    name: String,
    parts: ObjectParts,
) -> Result<(), LinkError> {
    let globals = defined_globals(&parts);
    for (index, (symbol, _)) in globals.iter().enumerate() {
        if globals[..index].iter().any(|(other, _)| other == symbol) {
            return err(alloc::format!(
                "duplicate symbol '{symbol}' in {name} (defined twice in the same object)"
            ));
        }
        for previous in included.iter() {
            if defined_globals(&previous.parts).iter().any(|(other, _)| other == symbol) {
                return err(alloc::format!(
                    "duplicate symbol '{symbol}' in {name} (already defined in {})",
                    previous.name
                ));
            }
        }
    }
    included.push(Included { name, parts });
    Ok(())
}

/// Имена глобальных символов, на которые есть ссылки из включённых
/// объектов, но определения среди включённых нет (порядок первого
/// использования, с именем первого ссылающегося объекта).
fn unresolved(included: &[Included]) -> Vec<(String, String)> {
    let mut missing: Vec<(String, String)> = Vec::new();
    for object in included {
        for reloc in &object.parts.relocs {
            let Some(index) = reloc.symbol else { continue };
            let symbol = &object.parts.symbols[index as usize];
            if symbol.section != SEC_UNDEF {
                continue;
            }
            let defined = included.iter().any(|other| {
                defined_globals(&other.parts).iter().any(|(name, _)| *name == symbol.name)
            });
            if !defined && !missing.iter().any(|(name, _)| name == &symbol.name) {
                missing.push((symbol.name.clone(), object.name.clone()));
            }
        }
    }
    missing
}

/// Линкует объекты и архивы (имя входа, байты) в ELF64 `ET_EXEC`.
/// Детерминированно: одинаковые входы в одинаковом порядке — байт в
/// байт одинаковый выход (и одинаковый sha256).
pub fn link(inputs: &[(String, Vec<u8>)]) -> Result<Vec<u8>, LinkError> {
    if inputs.is_empty() {
        return err("no input objects");
    }
    let mut included: Vec<Included> = Vec::new();
    let mut archives: Vec<(String, Vec<(String, ObjectParts)>)> = Vec::new();
    for (name, bytes) in inputs {
        if bytes.starts_with(OBJECT_MAGIC) {
            let parts = parse_object(bytes).map_err(|e| LinkError {
                message: alloc::format!("{name}: {}", e.message),
            })?;
            include(&mut included, name.clone(), parts)?;
        } else if bytes.starts_with(ARCHIVE_MAGIC) {
            let members = parse_archive(bytes).map_err(|e| LinkError {
                message: alloc::format!("{name}: {}", e.message),
            })?;
            archives.push((name.clone(), members));
        } else {
            return err(alloc::format!("{name}: not a QOBJ object or QARC archive"));
        }
    }
    // Подтягивание членов архивов до неподвижной точки: член нужен,
    // если определяет символ, на который уже есть неразрешённая ссылка.
    loop {
        let missing = unresolved(&included);
        if missing.is_empty() {
            break;
        }
        let mut pulled = false;
        'scan: for (archive_name, members) in &mut archives {
            for index in 0..members.len() {
                let needed = defined_globals(&members[index].1)
                    .iter()
                    .any(|(symbol, _)| missing.iter().any(|(name, _)| name == symbol));
                if needed {
                    let (member_name, parts) = members.remove(index);
                    include(
                        &mut included,
                        alloc::format!("{archive_name}({member_name})"),
                        parts,
                    )?;
                    pulled = true;
                    break 'scan;
                }
            }
        }
        if !pulled {
            break;
        }
    }
    let missing = unresolved(&included);
    if !missing.is_empty() {
        let list: Vec<String> = missing
            .iter()
            .map(|(symbol, from)| alloc::format!("'{symbol}' referenced by {from}"))
            .collect();
        if list.len() == 1 {
            return err(alloc::format!("unresolved symbol {}", list[0]));
        }
        return err(alloc::format!("unresolved symbols: {}", list.join(", ")));
    }
    layout_and_relocate(&included)
}

/// Раскладка секций по схеме 11.7.1 и применение релокаций.
fn layout_and_relocate(included: &[Included]) -> Result<Vec<u8>, LinkError> {
    // Смещения кусков каждого объекта внутри объединённых секций.
    let mut text_offsets: Vec<u64> = Vec::new();
    let mut data_offsets: Vec<u64> = Vec::new();
    let mut bss_offsets: Vec<u64> = Vec::new();
    let (mut text_len, mut data_len, mut bss_len) = (0u64, 0u64, 0u64);
    for object in included {
        text_offsets.push(align_up(text_len, u64::from(object.parts.aligns[0])));
        text_len = text_offsets.last().copied().unwrap_or(0) + object.parts.text.len() as u64;
        data_offsets.push(align_up(data_len, u64::from(object.parts.aligns[1])));
        data_len = data_offsets.last().copied().unwrap_or(0) + object.parts.data.len() as u64;
        bss_offsets.push(align_up(bss_len, u64::from(object.parts.aligns[2])));
        bss_len = bss_offsets.last().copied().unwrap_or(0) + object.parts.bss_len;
    }
    if text_len == 0 {
        return err("empty .text section: nothing to execute");
    }
    for (what, len) in [(".text", text_len), (".data", data_len), (".bss", bss_len)] {
        if len > MAX_LINKED_SECTION {
            return err(alloc::format!("linked {what} section exceeds 16 MiB limit"));
        }
    }
    let data_vaddr = align_up(TEXT_VADDR + text_len, 0x1000);
    let bss_vaddr = data_vaddr + data_len;
    // Виртуальный адрес куска секции объекта.
    let chunk_vaddr = |object_index: usize, section: u8| -> u64 {
        match section {
            SEC_TEXT => TEXT_VADDR + text_offsets[object_index],
            SEC_DATA => data_vaddr + data_offsets[object_index],
            _ => bss_vaddr + bss_offsets[object_index],
        }
    };
    // Адрес определённого глобального символа по имени.
    let global_addr = |name: &str| -> Option<u64> {
        for (object_index, object) in included.iter().enumerate() {
            for (symbol_name, symbol_index) in defined_globals(&object.parts) {
                if symbol_name == name {
                    let symbol = &object.parts.symbols[symbol_index];
                    return Some(chunk_vaddr(object_index, symbol.section) + symbol.value);
                }
            }
        }
        None
    };
    // Точка входа: глобальный _start, иначе начало .text (как 11.7.1).
    let mut entry = TEXT_VADDR;
    for (object_index, object) in included.iter().enumerate() {
        for (symbol_name, symbol_index) in defined_globals(&object.parts) {
            if symbol_name == "_start" {
                let symbol = &object.parts.symbols[symbol_index];
                if symbol.section != SEC_TEXT {
                    return err(alloc::format!(
                        "_start must be in .text section (defined in {})",
                        object.name
                    ));
                }
                entry = chunk_vaddr(object_index, SEC_TEXT) + symbol.value;
            }
        }
    }
    let mut text = alloc::vec![0x90u8; text_len as usize];
    let mut data = alloc::vec![0u8; data_len as usize];
    for (object_index, object) in included.iter().enumerate() {
        let at = text_offsets[object_index] as usize;
        text[at..at + object.parts.text.len()].copy_from_slice(&object.parts.text);
        let at = data_offsets[object_index] as usize;
        data[at..at + object.parts.data.len()].copy_from_slice(&object.parts.data);
    }
    for (object_index, object) in included.iter().enumerate() {
        for reloc in &object.parts.relocs {
            let (symbol_name, target) = match reloc.symbol {
                Some(index) => {
                    let symbol = &object.parts.symbols[index as usize];
                    let address = if symbol.section == SEC_UNDEF {
                        // Неразрешённые уже отсечены выше.
                        global_addr(&symbol.name).unwrap_or(0)
                    } else {
                        chunk_vaddr(object_index, symbol.section) + symbol.value
                    };
                    (symbol.name.clone(), address as i128)
                }
                None => (String::from("<absolute>"), 0i128),
            };
            let field_vaddr = chunk_vaddr(object_index, reloc.section) + reloc.offset;
            let value = target + i128::from(reloc.addend);
            let overflow = || LinkError {
                message: alloc::format!(
                    "relocation {} against '{symbol_name}' in {} overflows",
                    kind_name(reloc.kind),
                    object.name
                ),
            };
            let field: Vec<u8> = match reloc.kind {
                RelocKind::Abs64 => {
                    let value = u64::try_from(value).map_err(|_| overflow())?;
                    value.to_le_bytes().to_vec()
                }
                RelocKind::Abs32 => {
                    if value < i128::from(i32::MIN) || value > i128::from(u32::MAX) {
                        return Err(overflow());
                    }
                    (value as u32).to_le_bytes().to_vec()
                }
                RelocKind::Rel32 => {
                    let rel = value - i128::from(field_vaddr);
                    let rel = i32::try_from(rel).map_err(|_| overflow())?;
                    rel.to_le_bytes().to_vec()
                }
            };
            let section_bytes = if reloc.section == SEC_TEXT { &mut text } else { &mut data };
            let chunk_offset = if reloc.section == SEC_TEXT {
                text_offsets[object_index]
            } else {
                data_offsets[object_index]
            };
            let at = (chunk_offset + reloc.offset) as usize;
            section_bytes[at..at + field.len()].copy_from_slice(&field);
        }
    }
    Ok(write_elf(entry, &text, &data, bss_len, data_vaddr))
}
