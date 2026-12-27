//! WP11.7.1/11.7.2: ассемблер подмножества x86-64, ELF64 writer и
//! объектный режим (`qasm -c`).
//!
//! Первый срез self-hosting: программа на ассемблере собирается внутри
//! QAH в исполняемый `ET_EXEC` (база `0x400000`, как у остальных
//! программ ring 3) и запускается существующим `exec` без изменений
//! ядра и ABI. Второй срез добавляет объектный файл QOBJ (секции,
//! символы, релокации; формат, архив и линкер — `crate::qobj`,
//! спецификация — `docs/qasm-object-format.md`): в объектном режиме
//! каждая ссылка на метку или внешний символ становится релокацией
//! (ABS64/ABS32/REL32), а не готовым адресом, `.globl` делает символ
//! глобальным, неизвестный идентификатор — внешним символом для
//! линкера. Модуль чистый (без syscall): вход — текст исходника,
//! выход — байты ELF/объекта или ошибка с номером строки; тот же код
//! проверяют хост-тесты (`tools/wp117_qasm_test.rs`,
//! `tools/wp1172_qobj_test.rs`), а ring-3 обёртка —
//! `userland/src/bin/qasm.rs`.
//!
//! Синтаксис (Intel): комментарии `;` и `#`, метки `name:`, секции
//! `.text`/`.data`/`.bss`, директивы `.ascii`/`.asciz`, `.byte`/`.word`/
//! `.long`/`.quad`, `.zero`/`.space`, `.align`, `.equ`, `.globl`
//! (в прямом ELF-режиме без эффекта, в объектном — глобальный символ).
//! Инструкции: `mov/add/sub/xor/and/or/cmp/test/inc/dec/neg/not/shl/
//! shr/sar/lea/xchg/movzx`, `jmp/jcc/call/ret`, `push/pop`, `syscall`,
//! `int imm8` (шлюз QAH — `int 0x80`), `nop/leave/hlt/cli/sti/cld/std/
//! int3/cdqe/cqo`. Регистры 64/32/16/8 бит без `ah/bh/ch/dh`;
//! непосредственные значения — десятичные, `0x…`, `0b…`, отрицательные,
//! символьные `'a'`, константы `.equ` и адреса меток (`mov rsi, msg`);
//! память — `[reg]`, `[reg+disp]`, `[reg+reg*scale+disp]`, `[label]`,
//! `[rip+label]`, размер при необходимости словом `byte/word/dword/
//! qword` перед скобкой.
//!
//! Раскладка ELF: заголовок и два `PT_LOAD` в первой странице
//! (R+X, `0x400000`), код `.text` со второй страницы (`0x401000`),
//! `.data`+`.bss` — следующий странично выровненный `PT_LOAD` R+W
//! (`.bss` только в `memsz`). Точка входа — метка `_start`, иначе
//! начало `.text`. Секционных заголовков и символов нет: загрузчику
//! ядра они не нужны.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// База образа, как у программ ring 3 (`userland/user.ld`).
pub const BASE: u64 = 0x0040_0000;
/// Адрес первой инструкции: заголовки занимают первую страницу R+X.
pub const TEXT_VADDR: u64 = BASE + 0x1000;
/// Предел размера каждой секции; исходник больше — ошибка, не усечение.
pub const MAX_SECTION: u64 = 1024 * 1024;

/// Индексы секций в объектном формате QOBJ (`crate::qobj`).
pub const SEC_TEXT: u8 = 0;
pub const SEC_DATA: u8 = 1;
pub const SEC_BSS: u8 = 2;
/// Символ объявлен/используется, но не определён в этом объекте.
pub const SEC_UNDEF: u8 = 3;

/// Тип релокации QOBJ. Семантика (S — адрес символа, A — addend,
/// P — адрес самого поля после линковки): `Abs64`: поле u64 = S+A;
/// `Abs32`: поле u32 = S+A с проверкой диапазона i32..=u32;
/// `Rel32`: поле i32 = S+A-P с проверкой диапазона i32. Для числовой
/// цели перехода/rip-операнда в объектном режиме S = 0 (символа нет).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelocKind {
    Abs64,
    Abs32,
    Rel32,
}

impl RelocKind {
    /// Ширина поля релокации в байтах.
    pub fn field_len(self) -> u64 {
        match self {
            RelocKind::Abs64 => 8,
            RelocKind::Abs32 | RelocKind::Rel32 => 4,
        }
    }
}

/// Символ объектного файла: метка (локальная или `.globl`) либо
/// внешний неопределённый символ (`section == SEC_UNDEF`, `value == 0`,
/// всегда глобальный).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjSymbol {
    pub name: String,
    pub global: bool,
    pub section: u8,
    /// Смещение внутри секции; для `SEC_UNDEF` — 0.
    pub value: u64,
}

/// Релокация объектного файла: поле внутри секции `section` по
/// смещению `offset` пересчитывается линкером по символу `symbol`
/// (индекс в таблице символов; `None` — абсолютная цель, S = 0).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjReloc {
    pub section: u8,
    pub offset: u64,
    pub kind: RelocKind,
    pub symbol: Option<u32>,
    pub addend: i64,
}

/// Содержимое объектного файла до сериализации (`crate::qobj` пишет и
/// читает байты QOBJ, линкует несколько объектов и архивов).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectParts {
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    pub bss_len: u64,
    /// Требуемое выравнивание начала каждой секции (степень двойки,
    /// максимум `.align` в секции, минимум 1).
    pub aligns: [u32; 3],
    pub symbols: Vec<ObjSymbol>,
    pub relocs: Vec<ObjReloc>,
}

/// Релокация внутри одной инструкции/директивы: смещение от её начала,
/// символ по имени (индекс присваивается после прохода генерации;
/// `None` — абсолютная числовая цель, S = 0).
struct InsReloc {
    offset: usize,
    kind: RelocKind,
    symbol: Option<String>,
    addend: i64,
}

/// Закодированный фрагмент: байты плюс релокации объектного режима
/// (в прямом ELF-режиме список всегда пуст).
struct Enc {
    bytes: Vec<u8>,
    relocs: Vec<InsReloc>,
}

impl Enc {
    fn plain(bytes: Vec<u8>) -> Self {
        Enc { bytes, relocs: Vec::new() }
    }

    fn empty() -> Self {
        Enc { bytes: Vec::new(), relocs: Vec::new() }
    }

    /// Префикс (опкод) перед фрагментом с релокациями.
    fn prefixed(mut prefix: Vec<u8>, rest: Enc) -> Self {
        let at = prefix.len();
        prefix.extend_from_slice(&rest.bytes);
        Enc { bytes: prefix, relocs: rest.shifted(at).relocs }
    }

    /// Сдвигает смещения релокаций при встраивании фрагмента в больший.
    fn shifted(mut self, by: usize) -> Self {
        for reloc in &mut self.relocs {
            reloc.offset += by;
        }
        self
    }
}

/// Ошибка сборки: строка исходника (1-based) и причина.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsmError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for AsmError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "line {}: {}", self.line, self.message)
    }
}

fn err<T>(line: usize, message: impl Into<String>) -> Result<T, AsmError> {
    Err(AsmError { line, message: message.into() })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Section {
    Text,
    Data,
    Bss,
}

impl Section {
    fn index(self) -> u8 {
        match self {
            Section::Text => SEC_TEXT,
            Section::Data => SEC_DATA,
            Section::Bss => SEC_BSS,
        }
    }
}

/// Выражение: константная часть плюс необязательный идентификатор
/// (метка или `.equ`-константа; что именно — решает разрешение).
#[derive(Clone, Debug)]
struct Expr {
    constant: i64,
    ident: Option<String>,
}

impl Expr {
    fn num(value: i64) -> Self {
        Expr { constant: value, ident: None }
    }
}

#[derive(Clone, Debug)]
struct Mem {
    base: Option<u8>,
    index: Option<(u8, u8)>, // регистр, масштаб 1/2/4/8
    disp: Expr,
    rip: bool,
    size_hint: Option<u8>,
}

#[derive(Clone, Debug)]
enum Operand {
    Reg { code: u8, size: u8 },
    Imm(Expr),
    Mem(Mem),
}

#[derive(Clone, Debug)]
enum StmtKind {
    Label(String),
    Section(Section),
    Equ(String, Expr),
    Globl(Vec<String>),
    Bytes(Vec<u8>),          // .ascii/.asciz уже развёрнуты
    Values(u8, Vec<Expr>),   // .byte/.word/.long/.quad: размер элемента
    Zero(u64),               // .zero/.space
    Align(u64),
    Instr(String, Vec<Operand>),
}

#[derive(Clone, Debug)]
struct Stmt {
    line: usize,
    kind: StmtKind,
}

struct LabelDef {
    name: String,
    section: Section,
    offset: u64,
    line: usize,
}

/// Результат прохода 1: метки, константы, `.globl`-имена, размеры и
/// выравнивания секций.
struct Analysis {
    labels: Vec<LabelDef>,
    constants: Vec<(String, i64)>,
    /// Имена из `.globl` (имя, строка) в порядке первого объявления,
    /// без повторов.
    globals: Vec<(String, usize)>,
    sizes: [u64; 3],
    aligns: [u32; 3],
}

/// Проход 1: размеры секций, метки, константы. Кодировки с метками
/// имеют фиксированный размер (rel32/disp32/imm32), поэтому размер
/// инструкции не зависит от ещё неизвестных адресов.
fn analyze(stmts: &[Stmt]) -> Result<Analysis, AsmError> {
    let mut labels: Vec<LabelDef> = Vec::new();
    let mut constants: Vec<(String, i64)> = Vec::new();
    let mut globals: Vec<(String, usize)> = Vec::new();
    let mut sizes = [0u64; 3];
    let mut aligns = [1u32; 3];
    let mut section = Section::Text;
    for stmt in stmts {
        match &stmt.kind {
            StmtKind::Label(name) => {
                if parse_register(name).is_some() {
                    return err(stmt.line, alloc::format!("label '{name}' shadows a register"));
                }
                if labels.iter().any(|l| &l.name == name)
                    || constants.iter().any(|(n, _)| n == name)
                {
                    return err(stmt.line, alloc::format!("duplicate label '{name}'"));
                }
                labels.push(LabelDef {
                    name: name.clone(),
                    section,
                    offset: sizes[section as usize],
                    line: stmt.line,
                });
            }
            StmtKind::Section(next) => section = *next,
            StmtKind::Equ(name, expr) => {
                if labels.iter().any(|l| &l.name == name)
                    || constants.iter().any(|(n, _)| n == name)
                {
                    return err(stmt.line, alloc::format!("duplicate name '{name}'"));
                }
                let value = resolve_const(expr, &constants)
                    .ok_or_else(|| AsmError {
                        line: stmt.line,
                        message: alloc::format!(".equ '{name}': value must be a constant"),
                    })?;
                constants.push((name.clone(), value));
            }
            StmtKind::Globl(names) => {
                for name in names {
                    if parse_register(name).is_some() {
                        return err(
                            stmt.line,
                            alloc::format!(".globl '{name}' shadows a register"),
                        );
                    }
                    if !globals.iter().any(|(g, _)| g == name) {
                        globals.push((name.clone(), stmt.line));
                    }
                }
            }
            StmtKind::Align(align) => {
                let slot = &mut sizes[section as usize];
                *slot = align_up(*slot, *align);
                if *slot > MAX_SECTION {
                    return err(stmt.line, "section exceeds 1 MiB limit");
                }
                let recorded = &mut aligns[section as usize];
                *recorded = (*recorded).max(*align as u32);
            }
            kind => {
                let len = stmt_len(stmt, kind, section, &constants)?;
                let slot = &mut sizes[section as usize];
                *slot = slot.checked_add(len).ok_or_else(|| AsmError {
                    line: stmt.line,
                    message: String::from("section too large"),
                })?;
                if *slot > MAX_SECTION {
                    return err(stmt.line, "section exceeds 1 MiB limit");
                }
            }
        }
    }
    // `.globl` на `.equ`-константу бессмысленна: константа не символ.
    for (name, line) in &globals {
        if constants.iter().any(|(n, _)| n == name) {
            return err(*line, alloc::format!(".globl '{name}': name is a .equ constant"));
        }
    }
    Ok(Analysis { labels, constants, globals, sizes, aligns })
}

/// Собирает исходник в байты ELF64. При ошибке ничего не возвращает:
/// вызывающий не должен создавать выходной файл.
pub fn assemble(source: &str) -> Result<Vec<u8>, AsmError> {
    let stmts = parse(source)?;
    let analysis = analyze(&stmts)?;
    let (text_len, data_len, bss_len) =
        (analysis.sizes[0], analysis.sizes[1], analysis.sizes[2]);
    if text_len == 0 {
        return err(1, "empty .text section: nothing to execute");
    }
    let data_vaddr = align_up(TEXT_VADDR + text_len, 0x1000);
    let ctx = Ctx {
        labels: &analysis.labels,
        constants: &analysis.constants,
        data_vaddr,
        data_len,
        object: false,
    };
    let entry = match analysis.labels.iter().find(|l| l.name == "_start") {
        Some(label) if label.section == Section::Text => TEXT_VADDR + label.offset,
        Some(label) => {
            return err(label.line, "_start must be in .text section");
        }
        None => TEXT_VADDR,
    };
    let (text, data, relocs) = emit_sections(&stmts, &ctx)?;
    debug_assert!(relocs.is_empty());
    debug_assert_eq!(text.len() as u64, text_len);
    debug_assert_eq!(data.len() as u64, data_len);
    Ok(write_elf(entry, &text, &data, bss_len, data_vaddr))
}

/// WP11.7.2: собирает исходник в объектный файл QOBJ (содержимое до
/// сериализации; байты пишет `crate::qobj::write_object`). Каждая
/// ссылка на метку или внешний символ становится релокацией, метки —
/// символами (глобальными только с `.globl`), неизвестные
/// идентификаторы — неопределёнными глобальными символами для
/// линкера. Пустая `.text` допустима (объект только с данными);
/// пустой результат линковки отклонит линкер.
pub fn assemble_object_parts(source: &str) -> Result<ObjectParts, AsmError> {
    let stmts = parse(source)?;
    let analysis = analyze(&stmts)?;
    let ctx = Ctx {
        labels: &analysis.labels,
        constants: &analysis.constants,
        data_vaddr: 0,
        data_len: analysis.sizes[1],
        object: true,
    };
    let (text, data, named_relocs) = emit_sections(&stmts, &ctx)?;
    // Таблица символов детерминирована: определённые метки в порядке
    // определения, затем `.globl` без определения в порядке объявления,
    // затем внешние символы в порядке первого использования.
    let mut symbols: Vec<ObjSymbol> = Vec::new();
    for label in &analysis.labels {
        symbols.push(ObjSymbol {
            name: label.name.clone(),
            global: analysis.globals.iter().any(|(g, _)| g == &label.name),
            section: label.section.index(),
            value: label.offset,
        });
    }
    for (name, _) in &analysis.globals {
        if !symbols.iter().any(|s| &s.name == name) {
            symbols.push(ObjSymbol {
                name: name.clone(),
                global: true,
                section: SEC_UNDEF,
                value: 0,
            });
        }
    }
    let mut relocs: Vec<ObjReloc> = Vec::new();
    for (section, offset, reloc) in named_relocs {
        let symbol = match &reloc.symbol {
            Some(name) => {
                let index = match symbols.iter().position(|s| &s.name == name) {
                    Some(index) => index,
                    None => {
                        symbols.push(ObjSymbol {
                            name: name.clone(),
                            global: true,
                            section: SEC_UNDEF,
                            value: 0,
                        });
                        symbols.len() - 1
                    }
                };
                Some(index as u32)
            }
            None => None,
        };
        relocs.push(ObjReloc {
            section,
            offset: offset + reloc.offset as u64,
            kind: reloc.kind,
            symbol,
            addend: reloc.addend,
        });
    }
    debug_assert!(relocs.iter().all(|r| {
        let section_len = match r.section {
            SEC_TEXT => text.len() as u64,
            SEC_DATA => data.len() as u64,
            _ => 0,
        };
        r.offset + r.kind.field_len() <= section_len
    }));
    Ok(ObjectParts {
        text,
        data,
        bss_len: analysis.sizes[2],
        aligns: analysis.aligns,
        symbols,
        relocs,
    })
}

/// Проход 2: байты `.text`/`.data` и релокации объектного режима
/// (секция, смещение фрагмента, релокация внутри фрагмента).
fn emit_sections(
    stmts: &[Stmt],
    ctx: &Ctx<'_>,
) -> Result<(Vec<u8>, Vec<u8>, Vec<(u8, u64, InsReloc)>), AsmError> {
    let mut text: Vec<u8> = Vec::new();
    let mut data: Vec<u8> = Vec::new();
    let mut relocs: Vec<(u8, u64, InsReloc)> = Vec::new();
    let mut offsets = [0u64; 3];
    let mut section = Section::Text;
    for stmt in stmts {
        match &stmt.kind {
            StmtKind::Label(_) | StmtKind::Equ(..) | StmtKind::Globl(_) => {}
            StmtKind::Section(next) => section = *next,
            StmtKind::Align(align) => {
                let offset = offsets[section as usize];
                let pad = (align_up(offset, *align) - offset) as usize;
                offsets[section as usize] += pad as u64;
                match section {
                    // В .text дополнение — nop, в данных — нули.
                    Section::Text => text.resize(text.len() + pad, 0x90),
                    Section::Data => data.resize(data.len() + pad, 0),
                    Section::Bss => {}
                }
            }
            kind => {
                let offset = offsets[section as usize];
                let addr = ctx.section_addr(section, offset);
                let encoded = emit(stmt, kind, addr, ctx)?;
                offsets[section as usize] += encoded.bytes.len() as u64;
                for reloc in encoded.relocs {
                    relocs.push((section.index(), offset, reloc));
                }
                match section {
                    Section::Text => text.extend_from_slice(&encoded.bytes),
                    Section::Data => data.extend_from_slice(&encoded.bytes),
                    Section::Bss => {}
                }
            }
        }
    }
    Ok((text, data, relocs))
}

pub(crate) fn align_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
}

/// Контекст разрешения адресов на проходе 2 (и размеров на проходе 1,
/// где метки ещё не известны — тогда `resolve` даёт `None`).
struct Ctx<'a> {
    labels: &'a [LabelDef],
    constants: &'a [(String, i64)],
    data_vaddr: u64,
    data_len: u64,
    /// Объектный режим: ссылки на символы — релокации, а не адреса.
    object: bool,
}

impl Ctx<'_> {
    fn section_addr(&self, section: Section, offset: u64) -> u64 {
        match section {
            Section::Text => TEXT_VADDR + offset,
            Section::Data => self.data_vaddr + offset,
            Section::Bss => self.data_vaddr + self.data_len + offset,
        }
    }

    /// Значение выражения; `Err` — неизвестный идентификатор.
    fn resolve(&self, expr: &Expr) -> Result<i64, String> {
        let mut value = expr.constant;
        if let Some(name) = &expr.ident {
            if let Some((_, constant)) = self.constants.iter().find(|(n, _)| n == name) {
                value = value.wrapping_add(*constant);
            } else if let Some(label) = self.labels.iter().find(|l| &l.name == name) {
                value = value.wrapping_add(self.section_addr(label.section, label.offset) as i64);
            } else {
                return Err(alloc::format!("undefined label '{name}'"));
            }
        }
        Ok(value)
    }

    /// Имя символа, на который ссылается выражение, если в объектном
    /// режиме нужна релокация: идентификатор есть и это не
    /// `.equ`-константа (метка этого файла или внешний символ).
    fn symbol_of<'e>(&self, expr: &'e Expr) -> Option<&'e str> {
        if !self.object {
            return None;
        }
        let name = expr.ident.as_deref()?;
        if self.constants.iter().any(|(n, _)| n == name) {
            None
        } else {
            Some(name)
        }
    }
}

fn resolve_const(expr: &Expr, constants: &[(String, i64)]) -> Option<i64> {
    let mut value = expr.constant;
    if let Some(name) = &expr.ident {
        let (_, constant) = constants.iter().find(|(n, _)| n == name)?;
        value = value.wrapping_add(*constant);
    }
    Some(value)
}

/// Раскладка ELF 11.7.1; линкер `crate::qobj` использует ту же схему
/// для результата линковки нескольких объектов.
pub(crate) fn write_elf(
    entry: u64,
    text: &[u8],
    data: &[u8],
    bss_len: u64,
    data_vaddr: u64,
) -> Vec<u8> {
    let text_filesz = 0x1000 + text.len() as u64;
    let data_offset = data_vaddr - BASE;
    let mut out = Vec::new();
    // ELF64 header.
    out.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out.extend_from_slice(&entry.to_le_bytes());
    out.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    out.extend_from_slice(&0u64.to_le_bytes()); // e_shoff: секций нет
    out.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    out.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    // PT_LOAD R+X: заголовки + .text.
    push_phdr(&mut out, 5, 0, BASE, text_filesz, text_filesz);
    // PT_LOAD R+W: .data + .bss (memsz шире filesz).
    push_phdr(
        &mut out,
        6,
        data_offset,
        data_vaddr,
        data.len() as u64,
        data.len() as u64 + bss_len,
    );
    out.resize(0x1000, 0);
    out.extend_from_slice(text);
    // Файл дополняется до смещения сегмента данных даже при пустых
    // .data/.bss: p_offset обязан лежать внутри файла и быть
    // конгруэнтен p_vaddr по модулю страницы.
    out.resize(data_offset as usize, 0);
    out.extend_from_slice(data);
    out
}

fn push_phdr(out: &mut Vec<u8>, flags: u32, offset: u64, vaddr: u64, filesz: u64, memsz: u64) {
    out.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&vaddr.to_le_bytes());
    out.extend_from_slice(&vaddr.to_le_bytes()); // p_paddr
    out.extend_from_slice(&filesz.to_le_bytes());
    out.extend_from_slice(&memsz.to_le_bytes());
    out.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
}

// ─── Разбор исходника ────────────────────────────────────────────────────

fn parse(source: &str) -> Result<Vec<Stmt>, AsmError> {
    let mut stmts = Vec::new();
    for (index, raw) in source.lines().enumerate() {
        let line = index + 1;
        let mut rest = strip_comment(raw).trim();
        // Метки в начале строки, возможно несколько подряд.
        while let Some((name, after)) = split_label(rest) {
            stmts.push(Stmt { line, kind: StmtKind::Label(String::from(name)) });
            rest = after.trim_start();
        }
        if rest.is_empty() {
            continue;
        }
        if let Some(directive) = rest.strip_prefix('.') {
            parse_directive(line, directive, &mut stmts)?;
        } else {
            let (mnemonic, operands) = match rest.split_once(char::is_whitespace) {
                Some((m, ops)) => (m, ops.trim()),
                None => (rest, ""),
            };
            let mut parsed = Vec::new();
            if !operands.is_empty() {
                for part in split_operands(operands) {
                    parsed.push(parse_operand(line, part.trim())?);
                }
            }
            stmts.push(Stmt {
                line,
                kind: StmtKind::Instr(lower(mnemonic), parsed),
            });
        }
    }
    Ok(stmts)
}

fn lower(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        out.push(ch.to_ascii_lowercase());
    }
    out
}

/// Убирает комментарий `;`/`#` вне строкового литерала.
fn strip_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_string = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_string => i += 1,
            b'"' => in_string = !in_string,
            b';' | b'#' if !in_string => return &raw[..i],
            _ => {}
        }
        i += 1;
    }
    raw
}

fn is_ident_start(ch: u8) -> bool {
    ch.is_ascii_alphabetic() || ch == b'_' || ch == b'.' || ch == b'$'
}

fn is_ident_char(ch: u8) -> bool {
    ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'.' || ch == b'$'
}

/// `name:` в начале строки. Директива (`.text`) двоеточия не имеет и
/// меткой не считается; локальная метка `.L1:` — считается.
fn split_label(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !is_ident_start(bytes[0]) {
        return None;
    }
    let mut i = 1;
    while i < bytes.len() && is_ident_char(bytes[i]) {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b':' {
        Some((&text[..i], &text[i + 1..]))
    } else {
        None
    }
}

/// Делит операнды по запятым вне скобок и строк.
fn split_operands(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let (mut depth, mut in_string, mut start) = (0i32, false, 0usize);
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'"' => in_string = !in_string,
            b'[' if !in_string => depth += 1,
            b']' if !in_string => depth -= 1,
            b',' if !in_string && depth == 0 => {
                parts.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

fn parse_directive(line: usize, text: &str, stmts: &mut Vec<Stmt>) -> Result<(), AsmError> {
    let (name, arg) = match text.split_once(char::is_whitespace) {
        Some((n, a)) => (lower(n), a.trim()),
        None => (lower(text), ""),
    };
    let push = |stmts: &mut Vec<Stmt>, kind: StmtKind| stmts.push(Stmt { line, kind });
    match name.as_str() {
        "text" => push(stmts, StmtKind::Section(Section::Text)),
        "data" => push(stmts, StmtKind::Section(Section::Data)),
        "bss" => push(stmts, StmtKind::Section(Section::Bss)),
        "globl" | "global" => {
            if arg.is_empty() {
                return err(line, ".globl needs a symbol name");
            }
            let mut names = Vec::new();
            for part in split_operands(arg) {
                let symbol = part.trim();
                if symbol.is_empty()
                    || !symbol.bytes().next().is_some_and(is_ident_start)
                    || !symbol.bytes().all(is_ident_char)
                {
                    return err(line, alloc::format!("bad .globl name '{symbol}'"));
                }
                names.push(String::from(symbol));
            }
            push(stmts, StmtKind::Globl(names));
        }
        "ascii" | "asciz" | "string" => {
            let mut bytes = parse_string_literal(line, arg)?;
            if name != "ascii" {
                bytes.push(0);
            }
            push(stmts, StmtKind::Bytes(bytes));
        }
        "byte" | "word" | "long" | "int" | "quad" => {
            let size = match name.as_str() {
                "byte" => 1,
                "word" => 2,
                "quad" => 8,
                _ => 4,
            };
            if arg.is_empty() {
                return err(line, alloc::format!(".{name} needs at least one value"));
            }
            let mut values = Vec::new();
            for part in split_operands(arg) {
                values.push(parse_expr(line, part.trim())?);
            }
            push(stmts, StmtKind::Values(size, values));
        }
        "zero" | "space" => {
            let expr = parse_expr(line, arg)?;
            if expr.ident.is_some() || expr.constant < 0 {
                return err(line, ".zero needs a non-negative constant");
            }
            push(stmts, StmtKind::Zero(expr.constant as u64));
        }
        "align" => {
            let expr = parse_expr(line, arg)?;
            let value = expr.constant;
            if expr.ident.is_some() || !(1..=4096).contains(&value) || value & (value - 1) != 0 {
                return err(line, ".align needs a power of two between 1 and 4096");
            }
            push(stmts, StmtKind::Align(value as u64));
        }
        "equ" | "set" => {
            let Some((symbol, value)) = arg.split_once(',') else {
                return err(line, ".equ needs 'name, value'");
            };
            let symbol = symbol.trim();
            if symbol.is_empty() || !symbol.bytes().all(is_ident_char) {
                return err(line, alloc::format!("bad .equ name '{symbol}'"));
            }
            push(stmts, StmtKind::Equ(String::from(symbol), parse_expr(line, value.trim())?));
        }
        _ => return err(line, alloc::format!("unknown directive '.{name}'")),
    }
    Ok(())
}

fn parse_string_literal(line: usize, text: &str) -> Result<Vec<u8>, AsmError> {
    let bytes = text.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' {
        return err(line, "expected a \"...\" string literal");
    }
    let mut out = Vec::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if text[i + 1..].trim().is_empty() {
                    return Ok(out);
                }
                return err(line, "trailing characters after string literal");
            }
            b'\\' => {
                i += 1;
                let Some(&esc) = bytes.get(i) else {
                    return err(line, "unterminated escape in string literal");
                };
                out.push(match esc {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'0' => 0,
                    b'\\' => b'\\',
                    b'"' => b'"',
                    _ => return err(line, "unknown escape in string literal"),
                });
            }
            b => out.push(b),
        }
        i += 1;
    }
    err(line, "unterminated string literal")
}

/// Выражение вида `term`, `term+term`, `term-term`, `-term`, где term —
/// число, `'c'` или идентификатор. Больше одного идентификатора нельзя.
fn parse_expr(line: usize, text: &str) -> Result<Expr, AsmError> {
    let text = text.trim();
    if text.is_empty() {
        return err(line, "expected a value");
    }
    let bytes = text.as_bytes();
    let mut expr = Expr::num(0);
    let mut i = 0;
    let mut sign: i64 = 1;
    if bytes[i] == b'+' || bytes[i] == b'-' {
        sign = if bytes[i] == b'-' { -1 } else { 1 };
        i += 1;
    }
    loop {
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            return err(line, alloc::format!("bad expression '{text}'"));
        }
        if bytes[i] == b'\'' {
            // Символьный литерал 'a' или '\n'.
            let (value, next) = parse_char_literal(line, text, i)?;
            expr.constant = expr.constant.wrapping_add(sign * value);
            i = next;
        } else if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let value = parse_number(line, &text[start..i])?;
            expr.constant = expr.constant.wrapping_add(sign.wrapping_mul(value));
        } else if is_ident_start(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_ident_char(bytes[i]) {
                i += 1;
            }
            if expr.ident.is_some() || sign < 0 {
                return err(line, alloc::format!("bad expression '{text}'"));
            }
            expr.ident = Some(String::from(&text[start..i]));
        } else {
            return err(line, alloc::format!("bad expression '{text}'"));
        }
        while i < bytes.len() && bytes[i] == b' ' {
            i += 1;
        }
        if i >= bytes.len() {
            return Ok(expr);
        }
        match bytes[i] {
            b'+' => sign = 1,
            b'-' => sign = -1,
            _ => return err(line, alloc::format!("bad expression '{text}'")),
        }
        i += 1;
    }
}

fn parse_char_literal(line: usize, text: &str, start: usize) -> Result<(i64, usize), AsmError> {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    let value = match bytes.get(i) {
        Some(b'\\') => {
            i += 1;
            match bytes.get(i) {
                Some(b'n') => b'\n' as i64,
                Some(b'r') => b'\r' as i64,
                Some(b't') => b'\t' as i64,
                Some(b'0') => 0,
                Some(&b) => b as i64,
                None => return err(line, "unterminated character literal"),
            }
        }
        Some(&b) if b != b'\'' => b as i64,
        _ => return err(line, "bad character literal"),
    };
    i += 1;
    if bytes.get(i) != Some(&b'\'') {
        return err(line, "unterminated character literal");
    }
    Ok((value, i + 1))
}

fn parse_number(line: usize, text: &str) -> Result<i64, AsmError> {
    let (digits, radix) = if let Some(hex) = text.strip_prefix("0x").or(text.strip_prefix("0X")) {
        (hex, 16)
    } else if let Some(bin) = text.strip_prefix("0b").or(text.strip_prefix("0B")) {
        (bin, 2)
    } else {
        (text, 10)
    };
    i64::from_str_radix(digits, radix)
        .map_err(|_| AsmError { line, message: alloc::format!("bad number '{text}'") })
}

/// Регистр: (код 0..15, размер в байтах). `ah/bh/ch/dh` не поддержаны:
/// они конфликтуют с REX и в подмножество не входят.
fn parse_register(text: &str) -> Option<(u8, u8)> {
    const NAMES: [&str; 16] = [
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15",
    ];
    let name = lower(text);
    for (code, base) in NAMES.iter().enumerate() {
        let code = code as u8;
        if name == alloc::format!("r{base}") && code < 8 {
            return Some((code, 8));
        }
        if name == alloc::format!("e{base}") && code < 8 {
            return Some((code, 4));
        }
        if name == *base && code < 8 {
            return Some((code, 2));
        }
        if code >= 8 {
            if name == *base {
                return Some((code, 8));
            }
            if name == alloc::format!("{base}d") {
                return Some((code, 4));
            }
            if name == alloc::format!("{base}w") {
                return Some((code, 2));
            }
            if name == alloc::format!("{base}b") {
                return Some((code, 1));
            }
        }
    }
    match name.as_str() {
        "al" => Some((0, 1)),
        "cl" => Some((1, 1)),
        "dl" => Some((2, 1)),
        "bl" => Some((3, 1)),
        "spl" => Some((4, 1)),
        "bpl" => Some((5, 1)),
        "sil" => Some((6, 1)),
        "dil" => Some((7, 1)),
        _ => None,
    }
}

fn parse_operand(line: usize, text: &str) -> Result<Operand, AsmError> {
    if text.is_empty() {
        return err(line, "empty operand");
    }
    // Необязательный размер перед памятью: `qword [rax]`, `byte ptr [rax]`.
    let mut rest = text;
    let mut size_hint = None;
    for (word, size) in [("byte", 1u8), ("word", 2), ("dword", 4), ("qword", 8)] {
        if let Some(after) = strip_word(rest, word) {
            size_hint = Some(size);
            rest = after.trim_start();
            if let Some(after_ptr) = strip_word(rest, "ptr") {
                rest = after_ptr.trim_start();
            }
            break;
        }
    }
    if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ok(Operand::Mem(parse_mem(line, inner, size_hint)?));
    }
    if size_hint.is_some() {
        return err(line, alloc::format!("size keyword without memory operand: '{text}'"));
    }
    if let Some((code, size)) = parse_register(text) {
        return Ok(Operand::Reg { code, size });
    }
    if ["ah", "bh", "ch", "dh"].contains(&lower(text).as_str()) {
        return err(line, "high byte registers ah/bh/ch/dh are not supported");
    }
    Ok(Operand::Imm(parse_expr(line, text)?))
}

fn strip_word<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    if lower(head) == word
        && text[word.len()..].starts_with(|c: char| c.is_whitespace() || c == '[')
    {
        Some(&text[word.len()..])
    } else {
        None
    }
}

/// Содержимое `[...]`: слагаемые `reg`, `reg*scale`, число, метка, `rip`.
fn parse_mem(line: usize, inner: &str, size_hint: Option<u8>) -> Result<Mem, AsmError> {
    let mut mem = Mem { base: None, index: None, disp: Expr::num(0), rip: false, size_hint };
    // Делим на слагаемые со знаками, не теряя минус смещения.
    let bytes = inner.as_bytes();
    let mut terms: Vec<(i64, &str)> = Vec::new();
    let (mut start, mut sign) = (0usize, 1i64);
    for (i, &b) in bytes.iter().enumerate() {
        if (b == b'+' || b == b'-') && i > start {
            terms.push((sign, inner[start..i].trim()));
            sign = if b == b'-' { -1 } else { 1 };
            start = i + 1;
        } else if (b == b'+' || b == b'-') && i == start {
            sign = if b == b'-' { -1 } else { 1 };
            start = i + 1;
        }
    }
    terms.push((sign, inner[start..].trim()));
    for (sign, term) in terms {
        if term.is_empty() {
            return err(line, alloc::format!("bad memory operand '[{inner}]'"));
        }
        if lower(term) == "rip" {
            if sign < 0 || mem.rip {
                return err(line, "bad rip-relative operand");
            }
            mem.rip = true;
            continue;
        }
        // reg*scale или scale*reg.
        if let Some((a, b)) = term.split_once('*') {
            let (reg_text, scale_text) = if parse_register(a.trim()).is_some() {
                (a.trim(), b.trim())
            } else {
                (b.trim(), a.trim())
            };
            let Some((code, size)) = parse_register(reg_text) else {
                return err(line, alloc::format!("bad index register '{term}'"));
            };
            if size != 8 {
                return err(line, "index register must be 64-bit");
            }
            let scale = parse_number(line, scale_text)?;
            if ![1, 2, 4, 8].contains(&scale) {
                return err(line, "scale must be 1, 2, 4 or 8");
            }
            if sign < 0 {
                return err(line, "index register cannot be subtracted");
            }
            if mem.index.is_some() {
                return err(line, "two index registers in memory operand");
            }
            mem.index = Some((code, scale as u8));
            continue;
        }
        if let Some((code, size)) = parse_register(term) {
            if size != 8 {
                return err(line, "address register must be 64-bit");
            }
            if sign < 0 {
                return err(line, "address register cannot be subtracted");
            }
            if mem.base.is_none() {
                mem.base = Some(code);
            } else if mem.index.is_none() {
                mem.index = Some((code, 1));
            } else {
                return err(line, "too many registers in memory operand");
            }
            continue;
        }
        let expr = parse_expr(line, term)?;
        if let Some(name) = expr.ident {
            if mem.disp.ident.is_some() {
                return err(line, "two labels in memory operand");
            }
            if sign < 0 {
                return err(line, "label cannot be subtracted in memory operand");
            }
            mem.disp.ident = Some(name);
        }
        mem.disp.constant = mem.disp.constant.wrapping_add(sign.wrapping_mul(expr.constant));
    }
    if mem.rip && (mem.base.is_some() || mem.index.is_some()) {
        return err(line, "rip cannot combine with other registers");
    }
    if mem.index.map(|(code, _)| code) == Some(4) {
        return err(line, "rsp cannot be an index register");
    }
    Ok(mem)
}

// ─── Размеры и генерация ─────────────────────────────────────────────────

/// Длина оператора на проходе 1. Для инструкций — та же кодировка с
/// заглушками вместо адресов меток: размеры от них не зависят.
fn stmt_len(
    stmt: &Stmt,
    kind: &StmtKind,
    section: Section,
    constants: &[(String, i64)],
) -> Result<u64, AsmError> {
    match kind {
        StmtKind::Bytes(bytes) => {
            check_data_section(stmt, section, ".ascii")?;
            Ok(bytes.len() as u64)
        }
        StmtKind::Values(size, values) => {
            check_data_section(stmt, section, "data directive")?;
            Ok(*size as u64 * values.len() as u64)
        }
        StmtKind::Zero(count) => Ok(*count),
        // Выравнивание считает assemble: оно зависит от смещения.
        StmtKind::Align(_) => Ok(0),
        StmtKind::Instr(mnemonic, operands) => {
            if section != Section::Text {
                return err(stmt.line, "instruction outside .text section");
            }
            let dummy = Ctx {
                labels: &[],
                constants,
                data_vaddr: 0,
                data_len: 0,
                object: false,
            };
            let encoded = encode(stmt.line, mnemonic, operands, TEXT_VADDR, &dummy, true)?;
            Ok(encoded.bytes.len() as u64)
        }
        StmtKind::Label(_) | StmtKind::Section(_) | StmtKind::Equ(..)
        | StmtKind::Globl(_) => Ok(0),
    }
}

fn check_data_section(stmt: &Stmt, section: Section, what: &str) -> Result<(), AsmError> {
    if section == Section::Bss {
        err(stmt.line, alloc::format!("{what} in .bss: use .zero"))
    } else {
        Ok(())
    }
}

fn emit(stmt: &Stmt, kind: &StmtKind, addr: u64, ctx: &Ctx<'_>) -> Result<Enc, AsmError> {
    match kind {
        StmtKind::Bytes(bytes) => Ok(Enc::plain(bytes.clone())),
        StmtKind::Values(size, values) => {
            let mut out = Vec::new();
            let mut relocs = Vec::new();
            for expr in values {
                if let Some(name) = ctx.symbol_of(expr) {
                    // Объектный режим: .quad метка — ABS64, .long метка —
                    // ABS32; полей уже 32 бит для адреса нет.
                    let kind = match size {
                        8 => RelocKind::Abs64,
                        4 => RelocKind::Abs32,
                        _ => {
                            return err(
                                stmt.line,
                                alloc::format!(
                                    "label '{name}' in {size}-byte value: \
                                     object relocations are 32/64-bit"
                                ),
                            );
                        }
                    };
                    relocs.push(InsReloc {
                        offset: out.len(),
                        kind,
                        symbol: Some(String::from(name)),
                        addend: expr.constant,
                    });
                    out.resize(out.len() + *size as usize, 0);
                } else {
                    let value = ctx
                        .resolve(expr)
                        .map_err(|m| AsmError { line: stmt.line, message: m })?;
                    check_fits(stmt.line, value, *size)?;
                    out.extend_from_slice(&value.to_le_bytes()[..*size as usize]);
                }
            }
            Ok(Enc { bytes: out, relocs })
        }
        StmtKind::Zero(count) => Ok(Enc::plain(alloc::vec![0; *count as usize])),
        StmtKind::Align(_) => Ok(Enc::empty()), // обрабатывается в emit_sections
        StmtKind::Instr(mnemonic, operands) => {
            encode(stmt.line, mnemonic, operands, addr, ctx, false)
        }
        StmtKind::Label(_) | StmtKind::Section(_) | StmtKind::Equ(..)
        | StmtKind::Globl(_) => Ok(Enc::empty()),
    }
}

fn check_fits(line: usize, value: i64, size: u8) -> Result<(), AsmError> {
    let fits = match size {
        1 => (-128..=255).contains(&value),
        2 => (-32768..=65535).contains(&value),
        4 => value >= i64::from(i32::MIN) && value <= i64::from(u32::MAX),
        _ => true,
    };
    if fits {
        Ok(())
    } else {
        err(line, alloc::format!("value {value} does not fit in {size} byte(s)"))
    }
}

// ─── Кодирование инструкций ──────────────────────────────────────────────

/// Значение выражения, если известно на этом проходе. На проходе
/// размеров и в объектном режиме метки/внешние символы неизвестны
/// (`None`): кодировки с ними имеют фиксированный широкий размер,
/// поэтому длина не меняется, а поле заполнит линкер по релокации.
fn resolve_maybe(
    line: usize,
    expr: &Expr,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Option<i64>, AsmError> {
    if sizing || ctx.object {
        Ok(resolve_const(expr, ctx.constants))
    } else {
        ctx.resolve(expr)
            .map(Some)
            .map_err(|message| AsmError { line, message })
    }
}

enum Disp {
    None,
    Byte(i8),
    /// disp32: готовое значение либо, в объектном режиме, ABS32-релокация
    /// на символ с addend (значение поля тогда нулевое до линковки).
    Dword { value: i64, reloc: Option<(String, i64)> },
    Rip(Expr),
}

impl Disp {
    fn len(&self) -> usize {
        match self {
            Disp::None => 0,
            Disp::Byte(_) => 1,
            Disp::Dword { .. } | Disp::Rip(_) => 4,
        }
    }
}

struct RmEnc {
    rex: u8, // 0 = REX нет, иначе 0x40 | W/R/X/B
    bytes: Vec<u8>, // ModRM (+ SIB)
    disp: Disp,
}

/// Кодирует поле r/m с полем reg = `reg_code` (регистр или расширение
/// опкода). Размер операнда нужен только для принудительного REX у
/// байтовых регистров spl/bpl/sil/dil.
fn encode_rm(
    line: usize,
    reg_code: u8,
    rm: &Operand,
    size: u8,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<RmEnc, AsmError> {
    let mut rex = 0u8;
    if reg_code >= 8 {
        rex |= 0x44; // REX + R
    }
    if size == 1 && (4..8).contains(&reg_code) {
        rex |= 0x40;
    }
    let reg_field = (reg_code & 7) << 3;
    match rm {
        Operand::Reg { code, size: reg_size } => {
            if *reg_size != size {
                return err(line, "operand size mismatch");
            }
            if *code >= 8 {
                rex |= 0x41; // REX + B
            }
            if size == 1 && (4..8).contains(code) {
                rex |= 0x40;
            }
            Ok(RmEnc { rex, bytes: alloc::vec![0xC0 | reg_field | (code & 7)], disp: Disp::None })
        }
        Operand::Mem(mem) => {
            if let Some(hint) = mem.size_hint {
                if hint != size {
                    return err(line, "operand size mismatch");
                }
            }
            if mem.rip {
                return Ok(RmEnc {
                    rex,
                    bytes: alloc::vec![reg_field | 5],
                    disp: Disp::Rip(mem.disp.clone()),
                });
            }
            let (mod_bits, disp) = if mem.base.is_none() || mem.disp.ident.is_some() {
                let reloc = ctx
                    .symbol_of(&mem.disp)
                    .map(|name| (String::from(name), mem.disp.constant));
                let value = if reloc.is_some() {
                    0
                } else {
                    resolve_maybe(line, &mem.disp, ctx, sizing)?.unwrap_or(0)
                };
                // С базой disp32 — mod=2; без базы mod=0 и SIB base=101.
                (if mem.base.is_some() { 2 } else { 0 }, Disp::Dword { value, reloc })
            } else {
                let value = mem.disp.constant;
                let base = mem.base.unwrap_or(0);
                if value == 0 && base != 5 && base != 13 {
                    (0, Disp::None)
                } else if (-128..=127).contains(&value) {
                    (1, Disp::Byte(value as i8))
                } else {
                    (2, Disp::Dword { value, reloc: None })
                }
            };
            let mut bytes = Vec::new();
            let need_sib = mem.index.is_some()
                || mem.base.is_none()
                || mem.base.map(|b| b & 7) == Some(4);
            if need_sib {
                bytes.push((mod_bits << 6) | reg_field | 4);
                let (scale_bits, index_field) = match mem.index {
                    Some((code, scale)) => {
                        if code >= 8 {
                            rex |= 0x42; // REX + X
                        }
                        (scale.trailing_zeros() as u8, code & 7)
                    }
                    None => (0, 4),
                };
                let base_field = match mem.base {
                    Some(base) => {
                        if base >= 8 {
                            rex |= 0x41;
                        }
                        base & 7
                    }
                    None => 5,
                };
                bytes.push((scale_bits << 6) | (index_field << 3) | base_field);
            } else {
                let base = mem.base.unwrap_or(0);
                if base >= 8 {
                    rex |= 0x41;
                }
                bytes.push((mod_bits << 6) | reg_field | (base & 7));
            }
            Ok(RmEnc { rex, bytes, disp })
        }
        Operand::Imm(_) => err(line, "immediate cannot be a destination"),
    }
}

/// Собирает инструкцию: [66] [REX] опкод ModRM/SIB disp imm.
/// `addr` — адрес инструкции, нужен для rip-относительного смещения
/// в прямом режиме; в объектном вместо него пишется REL32-релокация
/// с addend, учитывающим байты после поля (imm), чтобы линкер считал
/// поле как S+A-P, где P — адрес поля.
#[allow(clippy::too_many_arguments)]
fn finish(
    line: usize,
    size: u8,
    rex_w: bool,
    opcode: &[u8],
    rm: Option<RmEnc>,
    imm: Enc,
    addr: u64,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    let mut rex = rm.as_ref().map(|r| r.rex).unwrap_or(0);
    if rex_w {
        rex |= 0x48;
    }
    let prefix_len = usize::from(size == 2) + usize::from(rex != 0);
    let rm_len = rm
        .as_ref()
        .map(|r| r.bytes.len() + r.disp.len())
        .unwrap_or(0);
    let total = prefix_len + opcode.len() + rm_len + imm.bytes.len();
    let mut out = Vec::with_capacity(total);
    let mut relocs: Vec<InsReloc> = Vec::new();
    if size == 2 {
        out.push(0x66);
    }
    if rex != 0 {
        out.push(rex);
    }
    out.extend_from_slice(opcode);
    if let Some(rm) = rm {
        out.extend_from_slice(&rm.bytes);
        let disp_offset = out.len();
        match &rm.disp {
            Disp::None => {}
            Disp::Byte(value) => out.push(*value as u8),
            Disp::Dword { value, reloc } => {
                if let Some((name, addend)) = reloc {
                    relocs.push(InsReloc {
                        offset: disp_offset,
                        kind: RelocKind::Abs32,
                        symbol: Some(name.clone()),
                        addend: *addend,
                    });
                    out.extend_from_slice(&[0; 4]);
                } else {
                    if !sizing && i32::try_from(*value).is_err() {
                        return err(line, "displacement does not fit in 32 bits");
                    }
                    out.extend_from_slice(&(*value as i32).to_le_bytes());
                }
            }
            Disp::Rip(expr) => {
                if ctx.object {
                    // Цель S+constant (или числовая цель при S=0);
                    // поле = цель - конец инструкции = S+A-P.
                    let (symbol, base) = match ctx.symbol_of(expr) {
                        Some(name) => (Some(String::from(name)), expr.constant),
                        None => (
                            None,
                            resolve_const(expr, ctx.constants).unwrap_or(0),
                        ),
                    };
                    relocs.push(InsReloc {
                        offset: disp_offset,
                        kind: RelocKind::Rel32,
                        symbol,
                        addend: base - (total - disp_offset) as i64,
                    });
                    out.extend_from_slice(&[0; 4]);
                } else {
                    let target = resolve_maybe(line, expr, ctx, sizing)?.unwrap_or(0);
                    let rel = target.wrapping_sub((addr + total as u64) as i64);
                    if !sizing && i32::try_from(rel).is_err() {
                        return err(line, "rip-relative target out of range");
                    }
                    out.extend_from_slice(&(rel as i32).to_le_bytes());
                }
            }
        }
    }
    let imm_offset = out.len();
    out.extend_from_slice(&imm.bytes);
    relocs.extend(imm.shifted(imm_offset).relocs);
    Ok(Enc { bytes: out, relocs })
}

/// Непосредственное значение заданной ширины в байтах (1/2/4/8).
/// Для ширины 4 при размере операнда 8 значение знаково расширяется
/// процессором, поэтому обязано влезать в i32; при размере 4 допустим
/// весь u32. В объектном режиме ссылка на символ при ширине 4/8 —
/// ABS32/ABS64-релокация (смещение 0, сдвигает вызывающий), при
/// ширине 1/2 — ошибка: таких релокаций в QOBJ нет.
fn imm_bytes(
    line: usize,
    expr: &Expr,
    width: usize,
    sign_extend: bool,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    if let Some(name) = ctx.symbol_of(expr) {
        let kind = match width {
            8 => RelocKind::Abs64,
            4 => RelocKind::Abs32,
            _ => {
                return err(
                    line,
                    alloc::format!(
                        "label '{name}' in {width}-byte immediate: \
                         object relocations are 32/64-bit"
                    ),
                );
            }
        };
        return Ok(Enc {
            bytes: alloc::vec![0; width],
            relocs: alloc::vec![InsReloc {
                offset: 0,
                kind,
                symbol: Some(String::from(name)),
                addend: expr.constant,
            }],
        });
    }
    let value = resolve_maybe(line, expr, ctx, sizing)?;
    if let Some(value) = value {
        let fits = match (width, sign_extend) {
            (1, _) => (-128..=255).contains(&value),
            (2, _) => (-32768..=65535).contains(&value),
            (4, true) => i32::try_from(value).is_ok(),
            (4, false) => value >= i64::from(i32::MIN) && value <= i64::from(u32::MAX),
            _ => true,
        };
        if !fits {
            return err(line, alloc::format!("immediate {value} out of range"));
        }
    }
    let value = value.unwrap_or(0);
    Ok(Enc::plain(value.to_le_bytes()[..width].to_vec()))
}

fn operand_size(line: usize, dst: &Operand, src: &Operand) -> Result<u8, AsmError> {
    let size_of = |op: &Operand| match op {
        Operand::Reg { size, .. } => Some(*size),
        Operand::Mem(mem) => mem.size_hint,
        Operand::Imm(_) => None,
    };
    match (size_of(dst), size_of(src)) {
        (Some(a), Some(b)) if a != b => err(line, "operand size mismatch"),
        (Some(a), _) => Ok(a),
        (_, Some(b)) => Ok(b),
        // mov qword [rax], 5 без слова размера — qword по умолчанию.
        (None, None) => Ok(8),
    }
}

fn expect_ops(line: usize, mnemonic: &str, ops: &[Operand], count: usize) -> Result<(), AsmError> {
    if ops.len() == count {
        Ok(())
    } else {
        err(line, alloc::format!("'{mnemonic}' needs {count} operand(s)"))
    }
}

/// Переход с rel32: `call`/`jmp` (опкод 1 байт) и `jcc` (2 байта).
/// В объектном режиме — REL32-релокация: цель S+constant (числовая
/// цель — S=0), addend учитывает длину инструкции, поле считает
/// линкер как S+A-P.
fn encode_branch(
    line: usize,
    opcode: &[u8],
    expr: &Expr,
    addr: u64,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    let total = opcode.len() + 4;
    if ctx.object {
        let (symbol, base) = match ctx.symbol_of(expr) {
            Some(name) => (Some(String::from(name)), expr.constant),
            None => (None, resolve_const(expr, ctx.constants).unwrap_or(0)),
        };
        let mut out = opcode.to_vec();
        out.extend_from_slice(&[0; 4]);
        return Ok(Enc {
            bytes: out,
            relocs: alloc::vec![InsReloc {
                offset: opcode.len(),
                kind: RelocKind::Rel32,
                symbol,
                // Поле — последние 4 байта: S+A-P = цель - (P+4).
                addend: base - 4,
            }],
        });
    }
    let target = resolve_maybe(line, expr, ctx, sizing)?.unwrap_or(0);
    let rel = target.wrapping_sub((addr + total as u64) as i64);
    if !sizing && i32::try_from(rel).is_err() {
        return err(line, "branch target out of range");
    }
    let mut out = opcode.to_vec();
    out.extend_from_slice(&(rel as i32).to_le_bytes());
    Ok(Enc::plain(out))
}

fn encode(
    line: usize,
    mnemonic: &str,
    ops: &[Operand],
    addr: u64,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    // Инструкции без операндов.
    let simple: &[u8] = match mnemonic {
        "nop" => &[0x90],
        "leave" => &[0xC9],
        "hlt" => &[0xF4],
        "cli" => &[0xFA],
        "sti" => &[0xFB],
        "cld" => &[0xFC],
        "std" => &[0xFD],
        "int3" => &[0xCC],
        "syscall" => &[0x0F, 0x05],
        "cdqe" => &[0x48, 0x98],
        "cqo" => &[0x48, 0x99],
        _ => &[],
    };
    if !simple.is_empty() {
        expect_ops(line, mnemonic, ops, 0)?;
        return Ok(Enc::plain(simple.to_vec()));
    }
    match mnemonic {
        "ret" => {
            if ops.is_empty() {
                return Ok(Enc::plain(alloc::vec![0xC3]));
            }
            expect_ops(line, mnemonic, ops, 1)?;
            let Operand::Imm(expr) = &ops[0] else {
                return err(line, "ret needs an immediate");
            };
            let out = alloc::vec![0xC2];
            Ok(Enc::prefixed(out, imm_bytes(line, expr, 2, false, ctx, sizing)?))
        }
        "int" => {
            expect_ops(line, mnemonic, ops, 1)?;
            let Operand::Imm(expr) = &ops[0] else {
                return err(line, "int needs an immediate vector");
            };
            let out = alloc::vec![0xCD];
            Ok(Enc::prefixed(out, imm_bytes(line, expr, 1, false, ctx, sizing)?))
        }
        "push" => {
            expect_ops(line, mnemonic, ops, 1)?;
            match &ops[0] {
                Operand::Reg { code, size } => {
                    if *size != 8 {
                        return err(line, "push needs a 64-bit register");
                    }
                    let mut out = Vec::new();
                    if *code >= 8 {
                        out.push(0x41);
                    }
                    out.push(0x50 + (code & 7));
                    Ok(Enc::plain(out))
                }
                Operand::Imm(expr) => {
                    let value = resolve_maybe(line, expr, ctx, sizing)?;
                    if expr.ident.is_none()
                        && value.map(|v| (-128..=127).contains(&v)).unwrap_or(false)
                    {
                        let out = alloc::vec![0x6A];
                        Ok(Enc::prefixed(out, imm_bytes(line, expr, 1, false, ctx, sizing)?))
                    } else {
                        let out = alloc::vec![0x68];
                        Ok(Enc::prefixed(out, imm_bytes(line, expr, 4, true, ctx, sizing)?))
                    }
                }
                Operand::Mem(_) => {
                    let rm = encode_rm(line, 6, &ops[0], 8, ctx, sizing)?;
                    finish(line, 8, false, &[0xFF], Some(rm), Enc::empty(), addr, ctx, sizing)
                }
            }
        }
        "pop" => {
            expect_ops(line, mnemonic, ops, 1)?;
            match &ops[0] {
                Operand::Reg { code, size } => {
                    if *size != 8 {
                        return err(line, "pop needs a 64-bit register");
                    }
                    let mut out = Vec::new();
                    if *code >= 8 {
                        out.push(0x41);
                    }
                    out.push(0x58 + (code & 7));
                    Ok(Enc::plain(out))
                }
                Operand::Mem(_) => {
                    let rm = encode_rm(line, 0, &ops[0], 8, ctx, sizing)?;
                    finish(line, 8, false, &[0x8F], Some(rm), Enc::empty(), addr, ctx, sizing)
                }
                Operand::Imm(_) => err(line, "pop destination cannot be immediate"),
            }
        }
        "call" | "jmp" => {
            expect_ops(line, mnemonic, ops, 1)?;
            match &ops[0] {
                Operand::Imm(expr) => {
                    let opcode: u8 = if mnemonic == "call" { 0xE8 } else { 0xE9 };
                    encode_branch(line, &[opcode], expr, addr, ctx, sizing)
                }
                Operand::Reg { size, .. } if *size != 8 => {
                    err(line, alloc::format!("{mnemonic} needs a 64-bit register"))
                }
                rm_op => {
                    let digit = if mnemonic == "call" { 2 } else { 4 };
                    let rm = encode_rm(line, digit, rm_op, 8, ctx, sizing)?;
                    finish(line, 8, false, &[0xFF], Some(rm), Enc::empty(), addr, ctx, sizing)
                }
            }
        }
        _ if mnemonic.starts_with('j') && cc_code(&mnemonic[1..]).is_some() => {
            expect_ops(line, mnemonic, ops, 1)?;
            let Operand::Imm(expr) = &ops[0] else {
                return err(line, "conditional jump needs a label");
            };
            let opcode = [0x0F, 0x80 + cc_code(&mnemonic[1..]).unwrap_or(0)];
            encode_branch(line, &opcode, expr, addr, ctx, sizing)
        }
        "mov" | "add" | "sub" | "xor" | "and" | "or" | "cmp" | "test" | "xchg" | "lea"
        | "movzx" => encode_two(line, mnemonic, ops, addr, ctx, sizing),
        "inc" | "dec" | "neg" | "not" => {
            expect_ops(line, mnemonic, ops, 1)?;
            let size = operand_size(line, &ops[0], &ops[0])?;
            let (opcode, digit): (u8, u8) = match mnemonic {
                "inc" => (if size == 1 { 0xFE } else { 0xFF }, 0),
                "dec" => (if size == 1 { 0xFE } else { 0xFF }, 1),
                "not" => (if size == 1 { 0xF6 } else { 0xF7 }, 2),
                _ => (if size == 1 { 0xF6 } else { 0xF7 }, 3),
            };
            let rm = encode_rm(line, digit, &ops[0], size, ctx, sizing)?;
            finish(line, size, size == 8, &[opcode], Some(rm), Enc::empty(), addr, ctx, sizing)
        }
        "shl" | "shr" | "sar" => {
            expect_ops(line, mnemonic, ops, 2)?;
            let size = operand_size(line, &ops[0], &ops[0])?;
            let digit = match mnemonic {
                "shl" => 4,
                "shr" => 5,
                _ => 7,
            };
            let rm = encode_rm(line, digit, &ops[0], size, ctx, sizing)?;
            match &ops[1] {
                Operand::Imm(expr) => {
                    let imm = imm_bytes(line, expr, 1, false, ctx, sizing)?;
                    let opcode = if size == 1 { 0xC0 } else { 0xC1 };
                    finish(line, size, size == 8, &[opcode], Some(rm), imm, addr, ctx, sizing)
                }
                Operand::Reg { code: 1, size: 1 } => {
                    let opcode = if size == 1 { 0xD2 } else { 0xD3 };
                    let empty = Enc::empty();
                    finish(line, size, size == 8, &[opcode], Some(rm), empty, addr, ctx, sizing)
                }
                _ => err(line, "shift count must be an immediate or cl"),
            }
        }
        _ => err(line, alloc::format!("unknown instruction '{mnemonic}'")),
    }
}

fn cc_code(name: &str) -> Option<u8> {
    Some(match name {
        "o" => 0,
        "no" => 1,
        "b" | "c" | "nae" => 2,
        "ae" | "nb" | "nc" => 3,
        "e" | "z" => 4,
        "ne" | "nz" => 5,
        "be" | "na" => 6,
        "a" | "nbe" => 7,
        "s" => 8,
        "ns" => 9,
        "p" | "pe" => 10,
        "np" | "po" => 11,
        "l" | "nge" => 12,
        "ge" | "nl" => 13,
        "le" | "ng" => 14,
        "g" | "nle" => 15,
        _ => return None,
    })
}

/// Двухоперандные инструкции: mov/ALU/test/xchg/lea/movzx.
fn encode_two(
    line: usize,
    mnemonic: &str,
    ops: &[Operand],
    addr: u64,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    expect_ops(line, mnemonic, ops, 2)?;
    let (dst, src) = (&ops[0], &ops[1]);
    if mnemonic == "lea" {
        let Operand::Reg { code, size } = dst else {
            return err(line, "lea destination must be a register");
        };
        if *size == 1 || !matches!(src, Operand::Mem(_)) {
            return err(line, "lea needs a register and a memory operand");
        }
        // Размер подсказки у памяти для lea не значим.
        let mut mem = src.clone();
        if let Operand::Mem(m) = &mut mem {
            m.size_hint = None;
        }
        let rm = encode_rm(line, *code, &mem, *size, ctx, sizing)?;
        return finish(line, *size, *size == 8, &[0x8D], Some(rm), Enc::empty(), addr, ctx, sizing);
    }
    if mnemonic == "movzx" {
        let Operand::Reg { code, size } = dst else {
            return err(line, "movzx destination must be a register");
        };
        let src_size = match src {
            Operand::Reg { size, .. } => *size,
            Operand::Mem(mem) => mem.size_hint.unwrap_or(1),
            Operand::Imm(_) => return err(line, "movzx source cannot be immediate"),
        };
        if ![1, 2].contains(&src_size) {
            return err(line, "movzx source must be byte or word");
        }
        let opcode: &[u8] = if src_size == 1 { &[0x0F, 0xB6] } else { &[0x0F, 0xB7] };
        let rm = encode_rm(line, *code, src, src_size, ctx, sizing)?;
        return finish(line, *size, *size == 8, opcode, Some(rm), Enc::empty(), addr, ctx, sizing);
    }
    let size = operand_size(line, dst, src)?;
    let rex_w = size == 8;
    // Непосредственный источник.
    if let Operand::Imm(expr) = src {
        return encode_imm(line, mnemonic, dst, expr, size, addr, ctx, sizing);
    }
    // Регистр/память с обеих сторон.
    let base: u8 = match mnemonic {
        "mov" => 0x88,
        "add" => 0x00,
        "or" => 0x08,
        "and" => 0x20,
        "sub" => 0x28,
        "xor" => 0x30,
        "cmp" => 0x38,
        "test" => 0x84,
        "xchg" => 0x86,
        _ => return err(line, alloc::format!("unknown instruction '{mnemonic}'")),
    };
    match (dst, src) {
        // dst в r/m, src в поле reg (включая reg,reg).
        (_, Operand::Reg { code, .. }) => {
            let opcode = base + u8::from(size > 1);
            let rm = encode_rm(line, *code, dst, size, ctx, sizing)?;
            finish(line, size, rex_w, &[opcode], Some(rm), Enc::empty(), addr, ctx, sizing)
        }
        // dst регистр, src память: форма reg,r/m (у test/xchg её нет —
        // операнды симметричны, кодируем наоборот).
        (Operand::Reg { code, .. }, Operand::Mem(_)) => {
            if mnemonic == "test" || mnemonic == "xchg" {
                let opcode = base + u8::from(size > 1);
                let rm = encode_rm(line, *code, src, size, ctx, sizing)?;
                finish(line, size, rex_w, &[opcode], Some(rm), Enc::empty(), addr, ctx, sizing)
            } else {
                let opcode = base + 2 + u8::from(size > 1);
                let rm = encode_rm(line, *code, src, size, ctx, sizing)?;
                finish(line, size, rex_w, &[opcode], Some(rm), Enc::empty(), addr, ctx, sizing)
            }
        }
        _ => err(line, alloc::format!("bad operands for '{mnemonic}'")),
    }
}

fn encode_imm(
    line: usize,
    mnemonic: &str,
    dst: &Operand,
    expr: &Expr,
    size: u8,
    addr: u64,
    ctx: &Ctx<'_>,
    sizing: bool,
) -> Result<Enc, AsmError> {
    match mnemonic {
        "mov" => match dst {
            Operand::Reg { code, .. } => {
                let value = resolve_maybe(line, expr, ctx, sizing)?;
                match size {
                    1 => {
                        let mut out = Vec::new();
                        if *code >= 4 {
                            out.push(if *code >= 8 { 0x41 } else { 0x40 });
                        }
                        out.push(0xB0 + (code & 7));
                        Ok(Enc::prefixed(out, imm_bytes(line, expr, 1, false, ctx, sizing)?))
                    }
                    2 => {
                        let mut out = alloc::vec![0x66];
                        if *code >= 8 {
                            out.push(0x41);
                        }
                        out.push(0xB8 + (code & 7));
                        Ok(Enc::prefixed(out, imm_bytes(line, expr, 2, false, ctx, sizing)?))
                    }
                    4 => {
                        let mut out = Vec::new();
                        if *code >= 8 {
                            out.push(0x41);
                        }
                        out.push(0xB8 + (code & 7));
                        Ok(Enc::prefixed(out, imm_bytes(line, expr, 4, false, ctx, sizing)?))
                    }
                    _ => {
                        // Метка и влезающее в i32 число — C7 /0 со знаковым
                        // расширением; широкая константа — movabs B8 imm64.
                        if value.map(|v| i32::try_from(v).is_err()).unwrap_or(false) {
                            let mut out = alloc::vec![0x48 | u8::from(*code >= 8)];
                            out.push(0xB8 + (code & 7));
                            Ok(Enc::prefixed(out, imm_bytes(line, expr, 8, true, ctx, sizing)?))
                        } else {
                            let rm = encode_rm(line, 0, dst, 8, ctx, sizing)?;
                            let imm = imm_bytes(line, expr, 4, true, ctx, sizing)?;
                            finish(line, 8, true, &[0xC7], Some(rm), imm, addr, ctx, sizing)
                        }
                    }
                }
            }
            Operand::Mem(_) => {
                let opcode = if size == 1 { 0xC6 } else { 0xC7 };
                let width = match size {
                    1 => 1,
                    2 => 2,
                    _ => 4,
                };
                let rm = encode_rm(line, 0, dst, size, ctx, sizing)?;
                let imm = imm_bytes(line, expr, width, size == 8, ctx, sizing)?;
                finish(line, size, size == 8, &[opcode], Some(rm), imm, addr, ctx, sizing)
            }
            Operand::Imm(_) => err(line, "mov destination cannot be immediate"),
        },
        "test" => {
            let opcode = if size == 1 { 0xF6 } else { 0xF7 };
            let width = match size {
                1 => 1,
                2 => 2,
                _ => 4,
            };
            let rm = encode_rm(line, 0, dst, size, ctx, sizing)?;
            let imm = imm_bytes(line, expr, width, size == 8, ctx, sizing)?;
            finish(line, size, size == 8, &[opcode], Some(rm), imm, addr, ctx, sizing)
        }
        "add" | "or" | "and" | "sub" | "xor" | "cmp" => {
            let digit = match mnemonic {
                "add" => 0,
                "or" => 1,
                "and" => 4,
                "sub" => 5,
                "xor" => 6,
                _ => 7,
            };
            let value = resolve_maybe(line, expr, ctx, sizing)?;
            // Короткая форма 83 только для числовой константы в i8:
            // с идентификатором размер фиксируем широким на обоих проходах.
            let short = size > 1
                && expr.ident.is_none()
                && value.map(|v| (-128..=127).contains(&v)).unwrap_or(false);
            let (opcode, width) = if size == 1 {
                (0x80, 1)
            } else if short {
                (0x83, 1)
            } else if size == 2 {
                (0x81, 2)
            } else {
                (0x81, 4)
            };
            let rm = encode_rm(line, digit, dst, size, ctx, sizing)?;
            let imm = imm_bytes(line, expr, width, size == 8 && width == 4, ctx, sizing)?;
            finish(line, size, size == 8, &[opcode], Some(rm), imm, addr, ctx, sizing)
        }
        _ => err(line, alloc::format!("'{mnemonic}' does not take an immediate")),
    }
}
