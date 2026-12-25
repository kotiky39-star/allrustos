//! Минимальный разбор AML (WP13.3.1): namespace из DSDT/SSDT.
//!
//! Чистый модуль без зависимостей от ядра (только `core`+`alloc`), поэтому
//! хост-тесты `tools/wp133_aml_test.rs` включают его напрямую и гоняют на
//! синтетических байтах. Разбираются структурные термы, создающие объекты
//! namespace: `Scope`, `Device`, `Processor`, `PowerResource`,
//! `ThermalZone`, `Name` (целые/строки/пакеты/буферы/ссылки), `Method`
//! (тело сохраняется диапазоном байтов, не исполняется при загрузке),
//! `OperationRegion`, `Field`/`IndexField`/`BankField`, `Mutex`, `Event`,
//! `External`, `Alias`. Всё остальное — честный отказ с позицией, а не
//! паника и не молчаливый пропуск: объекты, собранные до ошибки в этой
//! области видимости, остаются доступны, ошибка учитывается в статистике.
//!
//! Границы: одна таблица <= 1 МиБ AML, объектов <= 8192, глубина scope
//! <= 32, элементов пакета <= 1024. Кривые таблицы (обрезанные длины,
//! pkg-length за пределами родителя, невалидные имена) дают `Err`, а не
//! выход за буфер: все чтения идут через проверяемый курсор.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_TABLE_BYTES: usize = 1 << 20;
pub const MAX_OBJECTS: usize = 8192;
pub const MAX_DEPTH: usize = 32;
pub const MAX_PACKAGE_ELEMENTS: usize = 1024;

/// Значение AML-объекта / результата вычисления (подмножество WP13.3).
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Integer(u64),
    String(Vec<u8>),
    Buffer(Vec<u8>),
    Package(Vec<Value>),
    /// Ссылка на объект namespace (абсолютный путь вида `\_SB_.PCI0`).
    Reference(String),
}

impl Value {
    pub fn as_integer(&self) -> Option<u64> {
        match self {
            Value::Integer(v) => Some(*v),
            _ => None,
        }
    }
    pub fn truthy(&self) -> bool {
        match self {
            Value::Integer(v) => *v != 0,
            Value::String(s) | Value::Buffer(s) => !s.is_empty(),
            Value::Package(p) => !p.is_empty(),
            Value::Reference(_) => true,
        }
    }
}

/// Вид объекта namespace.
#[derive(Clone, Debug, PartialEq)]
pub enum ObjectKind {
    Scope,
    Device,
    Integer(u64),
    String(Vec<u8>),
    Buffer(Vec<u8>),
    Package(Vec<Value>),
    /// Метод: тело — диапазон байтов таблицы `table` (без заголовка).
    Method { table: usize, start: usize, end: usize, arg_count: u8 },
    /// OperationRegion: пространство (0=SystemMemory, 1=SystemIO,
    /// 2=PCI_Config, ...), смещение и длина в байтах.
    Region { space: u8, offset: u64, length: u64 },
    /// Поле региона: битовое смещение/ширина и тип доступа
    /// (0=Any, 1=Byte, 2=Word, 3=DWord, 4=QWord, 5=Buffer).
    Field { region: String, bit_offset: u64, bit_width: u64, access: u8 },
    /// IndexField (WP13.3.4): доступ через пару полей index/data
    /// (пути объектов Field), битовое смещение/ширина и тип доступа.
    IndexField { index: String, data: String, bit_offset: u64, bit_width: u64, access: u8 },
    /// BankField (WP13.3.4): перед доступом в регион в поле bank
    /// пишется bank_value, дальше поле региона как обычное Field.
    BankField { region: String, bank: String, bank_value: u64, bit_offset: u64, bit_width: u64, access: u8 },
    Mutex,
    Event,
    External { arg_count: u8 },
    Alias(String),
}

#[derive(Clone, Debug)]
pub struct Object {
    pub path: String,
    pub kind: ObjectKind,
}

/// Ошибка разбора: позиция в AML и причина. Не паника.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub offset: usize,
    pub reason: &'static str,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AML parse error at {:#x}: {}", self.offset, self.reason)
    }
}

/// Namespace: объекты всех загруженных таблиц и сами байты AML
/// (тела методов исполняются интерпретатором WP13.3.2 по диапазонам).
#[derive(Default)]
pub struct Namespace {
    pub objects: Vec<Object>,
    pub tables: Vec<Vec<u8>>,
    /// Сколько областей видимости не доразобрано из-за неподдерживаемых
    /// или кривых термов (объекты до ошибки сохранены).
    pub parse_errors: usize,
    pub first_error: Option<ParseError>,
}

impl Namespace {
    #[allow(dead_code)] // хост-тесты; ядро использует статический namespace
    pub fn new() -> Self {
        Self::default()
    }

    /// Загружает AML одной таблицы (DSDT или SSDT, без SDT-заголовка).
    /// Возвращает число добавленных объектов; ошибка разбора не отменяет
    /// уже собранные объекты, но возвращается вызывающему.
    pub fn load_table(&mut self, aml: &[u8]) -> Result<usize, ParseError> {
        if aml.len() > MAX_TABLE_BYTES {
            return Err(ParseError { offset: 0, reason: "table too large" });
        }
        let table = self.tables.len();
        self.tables.push(aml.to_vec());
        let before = self.objects.len();
        let mut parser = Parser { ns: self, table, pos: 0, end: aml.len() };
        let result = parser.parse_term_list(aml.len(), "\\", 0);
        if let Err(e) = result {
            self.parse_errors += 1;
            if self.first_error.is_none() {
                self.first_error = Some(e);
            }
        }
        match result {
            Ok(()) => Ok(self.objects.len() - before),
            Err(e) => Err(e),
        }
    }

    pub fn lookup(&self, path: &str) -> Option<&Object> {
        self.objects.iter().rev().find(|o| o.path == path)
    }

    pub fn lookup_mut(&mut self, path: &str) -> Option<&mut Object> {
        self.objects.iter_mut().rev().find(|o| o.path == path)
    }

    pub fn count_kind(&self, pred: impl Fn(&ObjectKind) -> bool) -> usize {
        self.objects.iter().filter(|o| pred(&o.kind)).count()
    }

    /// `\_S5_` пакет: (SLP_TYPa, SLP_TYPb) уже сдвинутые в биты PM1_CNT
    /// (биты 12:10), как ждёт `acpi::shutdown`.
    pub fn s5_sleep_types(&self) -> Option<(u16, u16)> {
        let obj = self.lookup("\\_S5_")?;
        let ObjectKind::Package(items) = &obj.kind else { return None };
        let a = items.first()?.as_integer()?;
        let b = items.get(1).and_then(Value::as_integer).unwrap_or(a);
        if a > 7 || b > 7 {
            return None;
        }
        Some(((a as u16) << 10, (b as u16) << 10))
    }

    fn upsert(&mut self, path: String, kind: ObjectKind) -> Result<(), ParseError> {
        if let Some(existing) = self.objects.iter_mut().find(|o| o.path == path) {
            // Scope/Device поверх ранее созданного placeholder-а и наоборот:
            // не затираем содержательный объект пустым scope.
            let placeholder = matches!(existing.kind, ObjectKind::Scope | ObjectKind::Device);
            let new_placeholder = matches!(kind, ObjectKind::Scope | ObjectKind::Device);
            if placeholder || !new_placeholder {
                existing.kind = kind;
            }
            return Ok(());
        }
        if self.objects.len() >= MAX_OBJECTS {
            return Err(ParseError { offset: 0, reason: "too many namespace objects" });
        }
        self.objects.push(Object { path, kind });
        Ok(())
    }
}

/// Разобранное имя AML: корень/родители + сегменты по 4 символа.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameString {
    pub root: bool,
    pub parents: usize,
    pub segments: Vec<[u8; 4]>,
}

impl NameString {
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }
}

fn valid_name_char(c: u8, first: bool) -> bool {
    c == b'_' || c.is_ascii_uppercase() || (!first && c.is_ascii_digit())
}

/// Курсор разбора одной таблицы. Все чтения проверяют границы.
pub struct Parser<'a> {
    pub ns: &'a mut Namespace,
    pub table: usize,
    pub pos: usize,
    pub end: usize,
}

impl Parser<'_> {
    fn bytes(&self) -> &[u8] {
        &self.ns.tables[self.table]
    }
    pub fn peek(&self) -> Result<u8, ParseError> {
        self.bytes().get(self.pos).copied().filter(|_| self.pos < self.end)
            .ok_or(ParseError { offset: self.pos, reason: "unexpected end of AML" })
    }
    pub fn byte(&mut self) -> Result<u8, ParseError> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }
    pub fn take(&mut self, n: usize) -> Result<&[u8], ParseError> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.end) {
            return Err(ParseError { offset: self.pos, reason: "truncated AML" });
        }
        let s = &self.ns.tables[self.table][self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn uint(&mut self, n: usize) -> Result<u64, ParseError> {
        let bytes = self.take(n)?.to_vec();
        let mut v = 0u64;
        for (i, b) in bytes.iter().enumerate() {
            v |= u64::from(*b) << (8 * i);
        }
        Ok(v)
    }

    /// PkgLength: возвращает абсолютный конец пакета (включая сам pkglen).
    pub fn pkg_end(&mut self, parent_end: usize) -> Result<usize, ParseError> {
        let start = self.pos;
        let lead = self.byte()?;
        let follow = usize::from(lead >> 6);
        let mut len = if follow == 0 {
            usize::from(lead & 0x3F)
        } else {
            let mut v = usize::from(lead & 0x0F);
            for i in 0..follow {
                v |= usize::from(self.byte()?) << (4 + 8 * i);
            }
            v
        };
        if len < 1 + follow {
            return Err(ParseError { offset: start, reason: "pkg length smaller than itself" });
        }
        len += start;
        if len > parent_end || len > self.end {
            return Err(ParseError { offset: start, reason: "pkg length past parent" });
        }
        Ok(len)
    }

    pub fn name_string(&mut self) -> Result<NameString, ParseError> {
        let mut name = NameString { root: false, parents: 0, segments: Vec::new() };
        loop {
            match self.peek()? {
                0x5C => { self.pos += 1; name.root = true; }
                0x5E => { self.pos += 1; name.parents += 1; }
                _ => break,
            }
            if name.parents > MAX_DEPTH {
                return Err(ParseError { offset: self.pos, reason: "too many parent prefixes" });
            }
        }
        match self.peek()? {
            0x00 => { self.pos += 1; }
            0x2E => {
                self.pos += 1;
                name.segments.push(self.name_seg()?);
                name.segments.push(self.name_seg()?);
            }
            0x2F => {
                self.pos += 1;
                let count = usize::from(self.byte()?);
                if count == 0 || count > MAX_DEPTH {
                    return Err(ParseError { offset: self.pos, reason: "bad multi-name count" });
                }
                for _ in 0..count {
                    name.segments.push(self.name_seg()?);
                }
            }
            _ => name.segments.push(self.name_seg()?),
        }
        Ok(name)
    }

    fn name_seg(&mut self) -> Result<[u8; 4], ParseError> {
        let at = self.pos;
        let raw = self.take(4)?.to_vec();
        if !valid_name_char(raw[0], true) || !raw[1..].iter().all(|&c| valid_name_char(c, false)) {
            return Err(ParseError { offset: at, reason: "invalid name segment" });
        }
        Ok([raw[0], raw[1], raw[2], raw[3]])
    }

    /// Абсолютный путь создаваемого объекта: scope + имя.
    pub fn create_path(&self, scope: &str, name: &NameString) -> String {
        let mut path = base_path(scope, name);
        for seg in &name.segments {
            push_seg(&mut path, seg);
        }
        path
    }

    /// Разрешение ссылки по правилам AML: первый сегмент ищется вверх
    /// по scope-цепочке, остальные добавляются как есть.
    pub fn resolve(&self, scope: &str, name: &NameString) -> String {
        if name.root || name.parents > 0 || name.segments.is_empty() {
            return self.create_path(scope, name);
        }
        let mut cur = String::from(scope);
        loop {
            let mut candidate = cur.clone();
            push_seg(&mut candidate, &name.segments[0]);
            if self.ns.lookup(&candidate).is_some() {
                for seg in &name.segments[1..] {
                    push_seg(&mut candidate, seg);
                }
                return candidate;
            }
            if cur == "\\" {
                break;
            }
            cur = parent_path(&cur);
        }
        self.create_path(scope, name)
    }

    fn ensure_parents(&mut self, path: &str) -> Result<(), ParseError> {
        // Промежуточные сегменты многосегментного имени — scope-placeholder-ы.
        let mut cur = String::from("\\");
        let segs: Vec<&str> = path.trim_start_matches('\\').split('.').collect();
        for seg in &segs[..segs.len().saturating_sub(1)] {
            if cur.len() > 1 {
                cur.push('.');
            }
            cur.push_str(seg);
            if self.ns.lookup(&cur).is_none() {
                self.ns.upsert(cur.clone(), ObjectKind::Scope)?;
            }
        }
        Ok(())
    }

    fn define(&mut self, scope: &str, name: &NameString, kind: ObjectKind) -> Result<String, ParseError> {
        if name.is_empty() {
            return Err(ParseError { offset: self.pos, reason: "empty object name" });
        }
        let path = self.create_path(scope, name);
        self.ensure_parents(&path)?;
        self.ns.upsert(path.clone(), kind)?;
        Ok(path)
    }

    /// DataObject / ссылка: значение для `Name` и элементов пакета.
    /// Метод-вызовы здесь не поддерживаются (честный отказ).
    pub fn data_object(&mut self, scope: &str, end: usize) -> Result<Value, ParseError> {
        let at = self.pos;
        match self.peek()? {
            0x00 => { self.pos += 1; Ok(Value::Integer(0)) }
            0x01 => { self.pos += 1; Ok(Value::Integer(1)) }
            0xFF => { self.pos += 1; Ok(Value::Integer(u64::MAX)) }
            0x0A => { self.pos += 1; Ok(Value::Integer(self.uint(1)?)) }
            0x0B => { self.pos += 1; Ok(Value::Integer(self.uint(2)?)) }
            0x0C => { self.pos += 1; Ok(Value::Integer(self.uint(4)?)) }
            0x0E => { self.pos += 1; Ok(Value::Integer(self.uint(8)?)) }
            0x0D => {
                self.pos += 1;
                let mut s = Vec::new();
                loop {
                    let c = self.byte()?;
                    if c == 0 {
                        break;
                    }
                    s.push(c);
                    if s.len() > 65536 {
                        return Err(ParseError { offset: at, reason: "string too long" });
                    }
                }
                Ok(Value::String(s))
            }
            0x11 => {
                self.pos += 1;
                let pkg = self.pkg_end(end)?;
                let size = self.const_integer(scope, pkg)?;
                let avail = pkg - self.pos;
                let mut buf = self.take(avail)?.to_vec();
                if let Some(size) = size {
                    if size > 65536 {
                        return Err(ParseError { offset: at, reason: "buffer too large" });
                    }
                    buf.resize(size as usize, 0);
                }
                self.pos = pkg;
                Ok(Value::Buffer(buf))
            }
            0x12 | 0x13 => {
                let var = self.byte()? == 0x13;
                let pkg = self.pkg_end(end)?;
                let count = if var {
                    self.const_integer(scope, pkg)?
                        .ok_or(ParseError { offset: at, reason: "var package count not constant" })?
                        as usize
                } else {
                    usize::from(self.byte()?)
                };
                if count > MAX_PACKAGE_ELEMENTS {
                    return Err(ParseError { offset: at, reason: "package too large" });
                }
                let mut items = Vec::new();
                for _ in 0..count {
                    if self.pos >= pkg {
                        break;
                    }
                    items.push(self.data_object(scope, pkg)?);
                }
                self.pos = pkg;
                Ok(Value::Package(items))
            }
            b if b == 0x5C || b == 0x5E || b == 0x2E || b == 0x2F || valid_name_char(b, true) => {
                let name = self.name_string()?;
                Ok(Value::Reference(self.resolve(scope, &name)))
            }
            _ => Err(ParseError { offset: at, reason: "unsupported data object" }),
        }
    }

    /// Целое-константа или ссылка на целый объект (для Region offset/len).
    fn const_integer(&mut self, scope: &str, end: usize) -> Result<Option<u64>, ParseError> {
        match self.data_object(scope, end)? {
            Value::Integer(v) => Ok(Some(v)),
            Value::Reference(path) => Ok(match self.ns.lookup(&path).map(|o| &o.kind) {
                Some(ObjectKind::Integer(v)) => Some(*v),
                _ => None,
            }),
            _ => Ok(None),
        }
    }

    pub fn parse_term_list(&mut self, end: usize, scope: &str, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError { offset: self.pos, reason: "scope nesting too deep" });
        }
        while self.pos < end {
            self.parse_term(end, scope, depth)?;
        }
        if self.pos != end {
            return Err(ParseError { offset: self.pos, reason: "term list overrun" });
        }
        Ok(())
    }

    pub fn parse_term(&mut self, end: usize, scope: &str, depth: usize) -> Result<(), ParseError> {
        let at = self.pos;
        match self.byte()? {
            // ScopeOp
            0x10 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                let path = self.resolve(scope, &name);
                self.ensure_parents(&path)?;
                if self.ns.lookup(&path).is_none() {
                    self.ns.upsert(path.clone(), ObjectKind::Scope)?;
                }
                self.parse_term_list(pkg, &path, depth + 1)
            }
            // NameOp
            0x08 => {
                let name = self.name_string()?;
                let value = self.data_object(scope, end)?;
                let kind = match value {
                    Value::Integer(v) => ObjectKind::Integer(v),
                    Value::String(s) => ObjectKind::String(s),
                    Value::Buffer(b) => ObjectKind::Buffer(b),
                    Value::Package(p) => ObjectKind::Package(p),
                    Value::Reference(p) => ObjectKind::Alias(p),
                };
                self.define(scope, &name, kind)?;
                Ok(())
            }
            // AliasOp
            0x06 => {
                let source = self.name_string()?;
                let target = self.resolve(scope, &source);
                let name = self.name_string()?;
                self.define(scope, &name, ObjectKind::Alias(target))?;
                Ok(())
            }
            // MethodOp: тело не разбираем при загрузке, только диапазон.
            0x14 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                let flags = self.byte()?;
                let kind = ObjectKind::Method {
                    table: self.table,
                    start: self.pos,
                    end: pkg,
                    arg_count: flags & 0x07,
                };
                self.define(scope, &name, kind)?;
                self.pos = pkg;
                Ok(())
            }
            // ExternalOp
            0x15 => {
                let name = self.name_string()?;
                let _obj_type = self.byte()?;
                let arg_count = self.byte()?;
                let path = self.create_path(scope, &name);
                self.ensure_parents(&path)?;
                if self.ns.lookup(&path).is_none() {
                    self.ns.upsert(path, ObjectKind::External { arg_count })?;
                }
                Ok(())
            }
            0x5B => self.parse_ext_term(end, scope, depth, at),
            // IfOp/ElseOp на уровне namespace: условная загрузка не
            // поддерживается — пропускаем пакет целиком и считаем ошибкой
            // области, но не теряем остальные объекты родителя.
            0xA0 | 0xA1 => {
                let pkg = self.pkg_end(end)?;
                self.pos = pkg;
                self.ns.parse_errors += 1;
                if self.ns.first_error.is_none() {
                    self.ns.first_error = Some(ParseError { offset: at, reason: "conditional namespace load unsupported" });
                }
                Ok(())
            }
            _ => Err(ParseError { offset: at, reason: "unsupported namespace term" }),
        }
    }

    fn parse_ext_term(&mut self, end: usize, scope: &str, depth: usize, at: usize) -> Result<(), ParseError> {
        match self.byte()? {
            // MutexOp: NameString + SyncFlags, без PkgLength.
            0x01 => {
                let name = self.name_string()?;
                let _sync_flags = self.byte()?;
                self.define(scope, &name, ObjectKind::Mutex)?;
                Ok(())
            }
            // EventOp
            0x02 => {
                let name = self.name_string()?;
                self.define(scope, &name, ObjectKind::Event)?;
                Ok(())
            }
            // OpRegionOp
            0x80 => {
                let name = self.name_string()?;
                let space = self.byte()?;
                let offset = self.const_integer(scope, end)?
                    .ok_or(ParseError { offset: at, reason: "region offset not constant" })?;
                let length = self.const_integer(scope, end)?
                    .ok_or(ParseError { offset: at, reason: "region length not constant" })?;
                self.define(scope, &name, ObjectKind::Region { space, offset, length })?;
                Ok(())
            }
            // FieldOp
            0x81 => {
                let pkg = self.pkg_end(end)?;
                let region_name = self.name_string()?;
                let region = self.resolve(scope, &region_name);
                let flags = self.byte()?;
                self.parse_field_list(pkg, scope, FieldTarget::Region(region), flags & 0x0F)
            }
            // DeviceOp
            0x82 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                let path = self.define(scope, &name, ObjectKind::Device)?;
                self.parse_term_list(pkg, &path, depth + 1)
            }
            // ProcessorOp
            0x83 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                self.take(6)?; // ProcID + PblkAddr + PblkLen
                let path = self.define(scope, &name, ObjectKind::Device)?;
                self.parse_term_list(pkg, &path, depth + 1)
            }
            // PowerResOp
            0x84 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                self.take(3)?; // SystemLevel + ResourceOrder
                let path = self.define(scope, &name, ObjectKind::Device)?;
                self.parse_term_list(pkg, &path, depth + 1)
            }
            // ThermalZoneOp
            0x85 => {
                let pkg = self.pkg_end(end)?;
                let name = self.name_string()?;
                let path = self.define(scope, &name, ObjectKind::Device)?;
                self.parse_term_list(pkg, &path, depth + 1)
            }
            // IndexFieldOp: IndexName DataName FieldFlags FieldList
            0x86 => {
                let pkg = self.pkg_end(end)?;
                let index_name = self.name_string()?;
                let index = self.resolve(scope, &index_name);
                let data_name = self.name_string()?;
                let data = self.resolve(scope, &data_name);
                let flags = self.byte()?;
                self.parse_field_list(pkg, scope, FieldTarget::Index { index, data }, flags & 0x0F)
            }
            // BankFieldOp: RegionName BankName BankValue FieldFlags FieldList
            0x87 => {
                let pkg = self.pkg_end(end)?;
                let region_name = self.name_string()?;
                let region = self.resolve(scope, &region_name);
                let bank_name = self.name_string()?;
                let bank = self.resolve(scope, &bank_name);
                let value = self.data_object(scope, pkg)?;
                let bank_value = value.as_integer()
                    .ok_or(ParseError { offset: at, reason: "bank value not constant integer" })?;
                let flags = self.byte()?;
                self.parse_field_list(
                    pkg,
                    scope,
                    FieldTarget::Bank { region, bank, bank_value },
                    flags & 0x0F,
                )
            }
            // DataRegionOp: имя + три строки-терма, объект не нужен.
            0x88 => {
                let _name = self.name_string()?;
                for _ in 0..3 {
                    let _ = self.data_object(scope, end)?;
                }
                Ok(())
            }
            _ => Err(ParseError { offset: at, reason: "unsupported extended namespace term" }),
        }
    }

    fn parse_field_list(
        &mut self,
        end: usize,
        scope: &str,
        target: FieldTarget,
        mut access: u8,
    ) -> Result<(), ParseError> {
        let mut bit_offset: u64 = 0;
        while self.pos < end {
            match self.peek()? {
                0x00 => {
                    // ReservedField: 0x00 + PkgLength = число бит.
                    self.pos += 1;
                    let bits = self.field_pkg_bits(end)?;
                    bit_offset = bit_offset.checked_add(bits)
                        .ok_or(ParseError { offset: self.pos, reason: "field offset overflow" })?;
                }
                0x01 => {
                    // AccessField: тип доступа для следующих полей.
                    self.pos += 1;
                    access = self.byte()? & 0x0F;
                    let _attrib = self.byte()?;
                }
                0x02 => {
                    // ConnectField: имя или буфер — пропускаем.
                    self.pos += 1;
                    let _ = self.data_object(scope, end)?;
                }
                0x03 => {
                    // ExtendedAccessField.
                    self.pos += 1;
                    access = self.byte()? & 0x0F;
                    let _attrib = self.byte()?;
                    let _len = self.byte()?;
                }
                _ => {
                    let name = self.name_string()?;
                    if name.segments.len() != 1 || name.root || name.parents > 0 {
                        return Err(ParseError { offset: self.pos, reason: "field name must be one segment" });
                    }
                    let bits = self.field_pkg_bits(end)?;
                    let kind = match &target {
                        FieldTarget::Region(region) => ObjectKind::Field {
                            region: region.clone(),
                            bit_offset,
                            bit_width: bits,
                            access,
                        },
                        FieldTarget::Index { index, data } => ObjectKind::IndexField {
                            index: index.clone(),
                            data: data.clone(),
                            bit_offset,
                            bit_width: bits,
                            access,
                        },
                        FieldTarget::Bank { region, bank, bank_value } => ObjectKind::BankField {
                            region: region.clone(),
                            bank: bank.clone(),
                            bank_value: *bank_value,
                            bit_offset,
                            bit_width: bits,
                            access,
                        },
                    };
                    self.define(scope, &name, kind)?;
                    bit_offset = bit_offset.checked_add(bits)
                        .ok_or(ParseError { offset: self.pos, reason: "field offset overflow" })?;
                }
            }
        }
        self.pos = end;
        Ok(())
    }

    /// PkgLength в FieldList кодирует число бит, а не длину пакета.
    fn field_pkg_bits(&mut self, end: usize) -> Result<u64, ParseError> {
        let start = self.pos;
        let lead = self.byte()?;
        let follow = usize::from(lead >> 6);
        let mut value = if follow == 0 {
            u64::from(lead & 0x3F)
        } else {
            let mut v = u64::from(lead & 0x0F);
            for i in 0..follow {
                v |= u64::from(self.byte()?) << (4 + 8 * i);
            }
            v
        };
        if self.pos > end {
            return Err(ParseError { offset: start, reason: "field length past parent" });
        }
        value = value.checked_sub(0).unwrap_or(0);
        Ok(value)
    }
}

enum FieldTarget {
    Region(String),
    Index { index: String, data: String },
    Bank { region: String, bank: String, bank_value: u64 },
}

fn push_seg(path: &mut String, seg: &[u8; 4]) {
    if path.len() > 1 {
        path.push('.');
    }
    // Сегменты проверены как ASCII при разборе.
    path.push_str(core::str::from_utf8(seg).unwrap_or("????"));
}

fn parent_path(path: &str) -> String {
    match path.rfind('.') {
        Some(i) => String::from(&path[..i]),
        None => String::from("\\"),
    }
}

fn base_path(scope: &str, name: &NameString) -> String {
    if name.root {
        return String::from("\\");
    }
    let mut path = String::from(scope);
    for _ in 0..name.parents {
        path = parent_path(&path);
    }
    path
}

// ---------------------------------------------------------------------
// WP13.3.2: интерпретатор методов — честное подмножество AML.
//
// Поддерживается то, что нужно _PTS/_GTS и GPE-методам реальной прошивки:
// Return/Store/If/Else/While/Break/Continue, арифметика и логика с
// target-операндом, Arg/Local, вызовы методов, чтение/запись полей
// OperationRegion (SystemIO/SystemMemory через callback вызывающего,
// RMW по типу доступа), Notify/Acquire/Release/Sleep/Stall как
// документированные no-op одиночного контекста выключения, Index/DerefOf/
// SizeOf/ToInteger/ToBuffer/ToString/Concat/Mid/CopyObject, CondRefOf,
// RefOf, ObjectType, FromBCD/ToBCD, FindSet*Bit. Всё остальное
// (Match, Create*Field, PCI_Config и
// прочие пространства регионов, Store через Index) — ExecError с
// позицией, а не паника и не молчаливый пропуск. Бюджет: 200k шагов,
// глубина вызовов 32 — зацикленный метод прошивки не вешает выключение.
// ---------------------------------------------------------------------

pub const MAX_STEPS: u64 = 200_000;
pub const MAX_CALL_DEPTH: usize = 32;

/// Доступ к регионам OperationRegion: ядро даёт порты/MMIO, хост-тесты —
/// mock с журналом записей.
pub trait RegionIo {
    fn read(&mut self, space: u8, address: u64, width_bits: u32) -> Result<u64, ExecError>;
    fn write(&mut self, space: u8, address: u64, width_bits: u32, value: u64) -> Result<(), ExecError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecError {
    pub offset: usize,
    pub reason: &'static str,
}

impl core::fmt::Display for ExecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AML exec error at {:#x}: {}", self.offset, self.reason)
    }
}

fn exec_err(offset: usize, reason: &'static str) -> ExecError {
    ExecError { offset, reason }
}

impl From<ParseError> for ExecError {
    fn from(e: ParseError) -> Self {
        ExecError { offset: e.offset, reason: e.reason }
    }
}

enum Flow {
    Value(Value),
    Return(Value),
    Break,
    Continue,
}

enum IndirectSource {
    Region { space: u8, offset: u64 },
    Index { index: String, data: String },
}

enum Target {
    Null,
    Local(usize),
    Arg(usize),
    Name(String),
    Debug,
}

struct Cursor {
    table: usize,
    pos: usize,
    end: usize,
    scope: String,
    args: [Value; 7],
    locals: [Value; 8],
}

struct Interp<'a> {
    io: &'a mut dyn RegionIo,
    steps: u64,
    depth: usize,
    pub notify_count: u64,
}

impl Namespace {
    /// Вызывает метод namespace по абсолютному пути.
    pub fn call_method(
        &mut self,
        path: &str,
        args: &[Value],
        io: &mut dyn RegionIo,
    ) -> Result<Value, ExecError> {
        let mut interp = Interp { io, steps: 0, depth: 0, notify_count: 0 };
        interp.call(self, path, args)
    }

    pub fn has_method(&self, path: &str) -> bool {
        matches!(self.lookup(path).map(|o| &o.kind), Some(ObjectKind::Method { .. }))
    }
}

impl Interp<'_> {
    fn step(&mut self, offset: usize) -> Result<(), ExecError> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(exec_err(offset, "AML step budget exceeded"));
        }
        Ok(())
    }

    fn call(&mut self, ns: &mut Namespace, path: &str, args: &[Value]) -> Result<Value, ExecError> {
        if self.depth >= MAX_CALL_DEPTH {
            return Err(exec_err(0, "AML call depth exceeded"));
        }
        // Alias-цепочка к методу.
        let mut path = String::from(path);
        for _ in 0..8 {
            match ns.lookup(&path).map(|o| o.kind.clone()) {
                Some(ObjectKind::Alias(target)) => path = target,
                _ => break,
            }
        }
        let (table, start, end, arg_count) = match ns.lookup(&path).map(|o| &o.kind) {
            Some(ObjectKind::Method { table, start, end, arg_count }) => {
                (*table, *start, *end, *arg_count)
            }
            Some(_) => return Err(exec_err(0, "object is not a method")),
            None => return Err(exec_err(0, "method not found")),
        };
        if args.len() < usize::from(arg_count) {
            return Err(exec_err(start, "too few method arguments"));
        }
        let mut cursor = Cursor {
            table,
            pos: start,
            end,
            scope: parent_path(&path),
            args: core::array::from_fn(|i| args.get(i).cloned().unwrap_or(Value::Integer(0))),
            locals: core::array::from_fn(|_| Value::Integer(0)),
        };
        self.depth += 1;
        let result = self.exec_block(ns, &mut cursor, end);
        self.depth -= 1;
        match result? {
            Flow::Return(v) | Flow::Value(v) => Ok(v),
            Flow::Break | Flow::Continue => Err(exec_err(start, "break/continue outside while")),
        }
    }

    fn byte(&self, ns: &Namespace, cur: &Cursor) -> Result<u8, ExecError> {
        if cur.pos >= cur.end {
            return Err(exec_err(cur.pos, "unexpected end of method"));
        }
        ns.tables[cur.table].get(cur.pos).copied()
            .ok_or_else(|| exec_err(cur.pos, "method body past table"))
    }

    fn take_byte(&self, ns: &Namespace, cur: &mut Cursor) -> Result<u8, ExecError> {
        let b = self.byte(ns, cur)?;
        cur.pos += 1;
        Ok(b)
    }

    /// PkgLength через парсер (та же проверка границ).
    fn pkg_end(&self, ns: &mut Namespace, cur: &mut Cursor, parent_end: usize) -> Result<usize, ExecError> {
        let mut parser = Parser { ns, table: cur.table, pos: cur.pos, end: cur.end };
        let end = parser.pkg_end(parent_end)?;
        cur.pos = parser.pos;
        Ok(end)
    }

    fn name_string(&self, ns: &mut Namespace, cur: &mut Cursor) -> Result<NameString, ExecError> {
        let mut parser = Parser { ns, table: cur.table, pos: cur.pos, end: cur.end };
        let name = parser.name_string()?;
        cur.pos = parser.pos;
        Ok(name)
    }

    fn resolve(&self, ns: &Namespace, cur: &Cursor, name: &NameString) -> String {
        // Та же логика, что Parser::resolve, но без &mut Namespace.
        if name.root || name.parents > 0 || name.segments.is_empty() {
            let mut path = base_path(&cur.scope, name);
            for seg in &name.segments {
                push_seg(&mut path, seg);
            }
            return path;
        }
        let mut scope = cur.scope.clone();
        loop {
            let mut candidate = scope.clone();
            push_seg(&mut candidate, &name.segments[0]);
            if ns.lookup(&candidate).is_some() {
                for seg in &name.segments[1..] {
                    push_seg(&mut candidate, seg);
                }
                return candidate;
            }
            if scope == "\\" {
                break;
            }
            scope = parent_path(&scope);
        }
        let mut path = cur.scope.clone();
        for seg in &name.segments {
            push_seg(&mut path, seg);
        }
        path
    }

    fn exec_block(&mut self, ns: &mut Namespace, cur: &mut Cursor, end: usize) -> Result<Flow, ExecError> {
        let mut last_if_taken: Option<bool> = None;
        while cur.pos < end {
            self.step(cur.pos)?;
            match self.byte(ns, cur)? {
                0xA0 => {
                    // IfOp PkgLength Predicate TermList
                    cur.pos += 1;
                    let pkg = self.pkg_end(ns, cur, end)?;
                    let pred = self.eval(ns, cur)?;
                    if pred.truthy() {
                        last_if_taken = Some(true);
                        match self.exec_block(ns, cur, pkg)? {
                            Flow::Value(_) => {}
                            flow => return Ok(flow),
                        }
                    } else {
                        last_if_taken = Some(false);
                        cur.pos = pkg;
                    }
                }
                0xA1 => {
                    // ElseOp PkgLength TermList
                    cur.pos += 1;
                    let pkg = self.pkg_end(ns, cur, end)?;
                    if last_if_taken == Some(false) {
                        match self.exec_block(ns, cur, pkg)? {
                            Flow::Value(_) => {}
                            flow => return Ok(flow),
                        }
                    } else {
                        cur.pos = pkg;
                    }
                    last_if_taken = None;
                }
                0xA2 => {
                    // WhileOp PkgLength Predicate TermList
                    cur.pos += 1;
                    let pkg = self.pkg_end(ns, cur, end)?;
                    let body_start = cur.pos;
                    loop {
                        self.step(cur.pos)?;
                        cur.pos = body_start;
                        let pred = self.eval(ns, cur)?;
                        if !pred.truthy() {
                            break;
                        }
                        match self.exec_block(ns, cur, pkg)? {
                            Flow::Value(_) | Flow::Continue => {}
                            Flow::Break => break,
                            flow => return Ok(flow),
                        }
                    }
                    cur.pos = pkg;
                    last_if_taken = None;
                }
                0xA4 => {
                    cur.pos += 1;
                    let value = if cur.pos < end { self.eval(ns, cur)? } else { Value::Integer(0) };
                    return Ok(Flow::Return(value));
                }
                0xA5 => {
                    cur.pos += 1;
                    return Ok(Flow::Break);
                }
                0x9D => {
                    cur.pos += 1;
                    return Ok(Flow::Continue);
                }
                0xA3 => { // NoopOp
                    cur.pos += 1;
                    last_if_taken = None;
                }
                _ => {
                    let _ = self.eval(ns, cur)?;
                    last_if_taken = None;
                }
            }
        }
        Ok(Flow::Value(Value::Integer(0)))
    }

    fn parse_target(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Target, ExecError> {
        let at = cur.pos;
        match self.byte(ns, cur)? {
            0x00 => { cur.pos += 1; Ok(Target::Null) }
            0x60..=0x67 => { cur.pos += 1; Ok(Target::Local(usize::from(self.byte_at(ns, cur, at)? - 0x60))) }
            0x68..=0x6E => { cur.pos += 1; Ok(Target::Arg(usize::from(self.byte_at(ns, cur, at)? - 0x68))) }
            0x5B => {
                // DebugOp как target: запись в отладочный вывод — no-op.
                if self.byte_at(ns, cur, at + 1)? == 0x31 {
                    cur.pos += 2;
                    Ok(Target::Debug)
                } else {
                    Err(exec_err(at, "unsupported store target"))
                }
            }
            0x83 => {
                // DerefOf(reference) как target.
                cur.pos += 1;
                match self.eval(ns, cur)? {
                    Value::Reference(path) => Ok(Target::Name(path)),
                    _ => Err(exec_err(at, "deref target is not a reference")),
                }
            }
            b if b == 0x5C || b == 0x5E || b == 0x2E || b == 0x2F || valid_name_char(b, true) => {
                let name = self.name_string(ns, cur)?;
                Ok(Target::Name(self.resolve(ns, cur, &name)))
            }
            _ => Err(exec_err(at, "unsupported store target")),
        }
    }

    fn byte_at(&self, ns: &Namespace, cur: &Cursor, pos: usize) -> Result<u8, ExecError> {
        if pos >= cur.end {
            return Err(exec_err(pos, "unexpected end of method"));
        }
        ns.tables[cur.table].get(pos).copied()
            .ok_or_else(|| exec_err(pos, "method body past table"))
    }

    fn store(&mut self, ns: &mut Namespace, cur: &mut Cursor, target: Target, value: Value) -> Result<(), ExecError> {
        match target {
            Target::Null | Target::Debug => Ok(()),
            Target::Local(i) => { cur.locals[i] = value; Ok(()) }
            Target::Arg(i) => { cur.args[i] = value; Ok(()) }
            Target::Name(path) => self.store_name(ns, &path, value, cur.pos),
        }
    }

    fn store_name(&mut self, ns: &mut Namespace, path: &str, value: Value, at: usize) -> Result<(), ExecError> {
        let kind = ns.lookup(path).map(|o| o.kind.clone())
            .ok_or_else(|| exec_err(at, "store to undefined name"))?;
        match kind {
            ObjectKind::Alias(target) => self.store_name(ns, &target, value, at),
            ObjectKind::Field { .. } => {
                let v = value.as_integer()
                    .ok_or_else(|| exec_err(at, "field store needs integer"))?;
                self.write_field(ns, path, v, at)
            }
            ObjectKind::IndexField { .. } | ObjectKind::BankField { .. } => {
                let v = value.as_integer()
                    .ok_or_else(|| exec_err(at, "field store needs integer"))?;
                self.write_indirect_field(ns, path, v, at)
            }
            ObjectKind::Method { .. } | ObjectKind::Device | ObjectKind::Scope
            | ObjectKind::Region { .. } | ObjectKind::Mutex | ObjectKind::Event
            | ObjectKind::External { .. } => Err(exec_err(at, "store to non-data object")),
            _ => {
                let new_kind = match value {
                    Value::Integer(v) => ObjectKind::Integer(v),
                    Value::String(s) => ObjectKind::String(s),
                    Value::Buffer(b) => ObjectKind::Buffer(b),
                    Value::Package(p) => ObjectKind::Package(p),
                    Value::Reference(p) => ObjectKind::Alias(p),
                };
                if let Some(obj) = ns.lookup_mut(path) {
                    obj.kind = new_kind;
                }
                Ok(())
            }
        }
    }

    fn read_name(&mut self, ns: &mut Namespace, path: &str, at: usize) -> Result<Value, ExecError> {
        let kind = ns.lookup(path).map(|o| o.kind.clone())
            .ok_or_else(|| exec_err(at, "undefined name"))?;
        match kind {
            ObjectKind::Integer(v) => Ok(Value::Integer(v)),
            ObjectKind::String(s) => Ok(Value::String(s)),
            ObjectKind::Buffer(b) => Ok(Value::Buffer(b)),
            ObjectKind::Package(p) => Ok(Value::Package(p)),
            ObjectKind::Alias(target) => self.read_name(ns, &target, at),
            ObjectKind::Field { .. } => Ok(Value::Integer(self.read_field(ns, path, at)?)),
            ObjectKind::IndexField { .. } | ObjectKind::BankField { .. } => {
                Ok(Value::Integer(self.read_indirect_field(ns, path, at)?))
            }
            ObjectKind::Method { arg_count: 0, .. } => self.call(ns, path, &[]),
            ObjectKind::Method { .. } => Err(exec_err(at, "method needs arguments")),
            ObjectKind::Device | ObjectKind::Scope | ObjectKind::Region { .. }
            | ObjectKind::Mutex | ObjectKind::Event => Ok(Value::Reference(String::from(path))),
            ObjectKind::External { .. } => Err(exec_err(at, "external object not defined")),
        }
    }

    fn field_params(&self, ns: &Namespace, path: &str, at: usize)
        -> Result<(u8, u64, u64, u64, u64, u8), ExecError>
    {
        // (space, region_offset, region_len, bit_offset, bit_width, access)
        let (region, bit_offset, bit_width, access) = match ns.lookup(path).map(|o| &o.kind) {
            Some(ObjectKind::Field { region, bit_offset, bit_width, access }) => {
                (region.clone(), *bit_offset, *bit_width, *access)
            }
            _ => return Err(exec_err(at, "not a field")),
        };
        if bit_width == 0 || bit_width > 64 {
            return Err(exec_err(at, "field width unsupported"));
        }
        match ns.lookup(&region).map(|o| &o.kind) {
            Some(ObjectKind::Region { space, offset, length }) => {
                if *length > 0 && bit_offset + bit_width > length * 8 {
                    return Err(exec_err(at, "field past region end"));
                }
                Ok((*space, *offset, *length, bit_offset, bit_width, access))
            }
            _ => Err(exec_err(at, "field region not found")),
        }
    }

    fn access_bits(access: u8, width: u64) -> Result<u32, ExecError> {
        Ok(match access {
            0 => if width <= 8 { 8 } else if width <= 16 { 16 } else if width <= 32 { 32 } else { 64 },
            1 => 8,
            2 => 16,
            3 => 32,
            4 => 64,
            _ => return Err(exec_err(0, "buffer access field unsupported")),
        })
    }

    fn read_field(&mut self, ns: &mut Namespace, path: &str, at: usize) -> Result<u64, ExecError> {
        let (space, offset, _len, bit_offset, bit_width, access) = self.field_params(ns, path, at)?;
        let unit = u64::from(Self::access_bits(access, bit_width)?);
        let mut result = 0u64;
        let mut done = 0u64;
        while done < bit_width {
            let pos = bit_offset + done;
            let unit_index = pos / unit;
            let shift = pos % unit;
            let take = (unit - shift).min(bit_width - done);
            let addr = offset + unit_index * (unit / 8);
            let raw = self.io.read(space, addr, unit as u32)?;
            let mask = if take == 64 { u64::MAX } else { (1u64 << take) - 1 };
            result |= ((raw >> shift) & mask) << done;
            done += take;
        }
        Ok(result)
    }

    fn write_field(&mut self, ns: &mut Namespace, path: &str, value: u64, at: usize) -> Result<(), ExecError> {
        let (space, offset, _len, bit_offset, bit_width, access) = self.field_params(ns, path, at)?;
        let unit = u64::from(Self::access_bits(access, bit_width)?);
        let mut done = 0u64;
        while done < bit_width {
            let pos = bit_offset + done;
            let unit_index = pos / unit;
            let shift = pos % unit;
            let take = (unit - shift).min(bit_width - done);
            let addr = offset + unit_index * (unit / 8);
            let mask = if take == 64 { u64::MAX } else { (1u64 << take) - 1 };
            let field_bits = (value >> done) & mask;
            if take == unit {
                self.io.write(space, addr, unit as u32, field_bits)?;
            } else {
                // Preserve: read-modify-write единицы доступа.
                let raw = self.io.read(space, addr, unit as u32)?;
                let merged = (raw & !(mask << shift)) | (field_bits << shift);
                self.io.write(space, addr, unit as u32, merged)?;
            }
            done += take;
        }
        Ok(())
    }

    /// Источник единиц доступа непрямого поля (WP13.3.4): регион
    /// напрямую (BankField после записи bank) или пара index/data
    /// (IndexField: в index пишется байтовое смещение единицы).
    fn indirect_source(
        &mut self,
        ns: &mut Namespace,
        path: &str,
        at: usize,
    ) -> Result<(IndirectSource, u64, u64, u8), ExecError> {
        match ns.lookup(path).map(|o| o.kind.clone()) {
            Some(ObjectKind::IndexField { index, data, bit_offset, bit_width, access }) => {
                if bit_width == 0 || bit_width > 64 {
                    return Err(exec_err(at, "field width unsupported"));
                }
                Ok((IndirectSource::Index { index, data }, bit_offset, bit_width, access))
            }
            Some(ObjectKind::BankField { region, bank, bank_value, bit_offset, bit_width, access }) => {
                if bit_width == 0 || bit_width > 64 {
                    return Err(exec_err(at, "field width unsupported"));
                }
                let (space, offset, length) = match ns.lookup(&region).map(|o| &o.kind) {
                    Some(ObjectKind::Region { space, offset, length }) => (*space, *offset, *length),
                    _ => return Err(exec_err(at, "bank field region not found")),
                };
                if length > 0 && bit_offset + bit_width > length * 8 {
                    return Err(exec_err(at, "field past region end"));
                }
                // Выбор банка — перед каждым доступом: другой код мог
                // переключить bank-регистр между операциями.
                self.write_field(ns, &bank, bank_value, at)?;
                Ok((IndirectSource::Region { space, offset }, bit_offset, bit_width, access))
            }
            _ => Err(exec_err(at, "not an index/bank field")),
        }
    }

    fn indirect_unit_read(
        &mut self,
        ns: &mut Namespace,
        source: &IndirectSource,
        unit_index: u64,
        unit: u64,
        at: usize,
    ) -> Result<u64, ExecError> {
        match source {
            IndirectSource::Region { space, offset } => {
                self.io.read(*space, offset + unit_index * (unit / 8), unit as u32)
            }
            IndirectSource::Index { index, data } => {
                self.index_select(ns, index, data, unit_index, unit, at)?;
                self.read_field(ns, data, at)
            }
        }
    }

    fn indirect_unit_write(
        &mut self,
        ns: &mut Namespace,
        source: &IndirectSource,
        unit_index: u64,
        unit: u64,
        value: u64,
        at: usize,
    ) -> Result<(), ExecError> {
        match source {
            IndirectSource::Region { space, offset } => {
                self.io.write(*space, offset + unit_index * (unit / 8), unit as u32, value)
            }
            IndirectSource::Index { index, data } => {
                self.index_select(ns, index, data, unit_index, unit, at)?;
                self.write_field(ns, data, value, at)
            }
        }
    }

    /// IndexField: data-поле обязано быть шириной в единицу доступа,
    /// в index-поле пишется байтовое смещение единицы (проверяется,
    /// что оно влезает в ширину index-поля, а не молча усекается).
    fn index_select(
        &mut self,
        ns: &mut Namespace,
        index: &str,
        data: &str,
        unit_index: u64,
        unit: u64,
        at: usize,
    ) -> Result<(), ExecError> {
        let data_width = match ns.lookup(data).map(|o| &o.kind) {
            Some(ObjectKind::Field { bit_width, .. }) => *bit_width,
            _ => return Err(exec_err(at, "index data is not a field")),
        };
        if data_width != unit {
            return Err(exec_err(at, "index data field width != access width"));
        }
        let index_width = match ns.lookup(index).map(|o| &o.kind) {
            Some(ObjectKind::Field { bit_width, .. }) => *bit_width,
            _ => return Err(exec_err(at, "index register is not a field")),
        };
        let byte_offset = unit_index * (unit / 8);
        if index_width < 64 && byte_offset >= (1u64 << index_width) {
            return Err(exec_err(at, "index offset past index register width"));
        }
        self.write_field(ns, index, byte_offset, at)
    }

    fn read_indirect_field(&mut self, ns: &mut Namespace, path: &str, at: usize) -> Result<u64, ExecError> {
        let (source, bit_offset, bit_width, access) = self.indirect_source(ns, path, at)?;
        let unit = u64::from(Self::access_bits(access, bit_width)?);
        let mut result = 0u64;
        let mut done = 0u64;
        while done < bit_width {
            let pos = bit_offset + done;
            let shift = pos % unit;
            let take = (unit - shift).min(bit_width - done);
            let raw = self.indirect_unit_read(ns, &source, pos / unit, unit, at)?;
            let mask = if take == 64 { u64::MAX } else { (1u64 << take) - 1 };
            result |= ((raw >> shift) & mask) << done;
            done += take;
        }
        Ok(result)
    }

    fn write_indirect_field(
        &mut self,
        ns: &mut Namespace,
        path: &str,
        value: u64,
        at: usize,
    ) -> Result<(), ExecError> {
        let (source, bit_offset, bit_width, access) = self.indirect_source(ns, path, at)?;
        let unit = u64::from(Self::access_bits(access, bit_width)?);
        let mut done = 0u64;
        while done < bit_width {
            let pos = bit_offset + done;
            let shift = pos % unit;
            let take = (unit - shift).min(bit_width - done);
            let mask = if take == 64 { u64::MAX } else { (1u64 << take) - 1 };
            let field_bits = (value >> done) & mask;
            if take == unit {
                self.indirect_unit_write(ns, &source, pos / unit, unit, field_bits, at)?;
            } else {
                // Preserve: read-modify-write единицы доступа.
                let raw = self.indirect_unit_read(ns, &source, pos / unit, unit, at)?;
                let merged = (raw & !(mask << shift)) | (field_bits << shift);
                self.indirect_unit_write(ns, &source, pos / unit, unit, merged, at)?;
            }
            done += take;
        }
        Ok(())
    }

    fn eval_int(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<u64, ExecError> {
        let at = cur.pos;
        self.eval(ns, cur)?.as_integer()
            .ok_or_else(|| exec_err(at, "integer operand expected"))
    }

    /// Бинарная операция с target: Op Operand Operand Target.
    fn binary(&mut self, ns: &mut Namespace, cur: &mut Cursor,
              f: impl Fn(u64, u64) -> Result<u64, ExecError>) -> Result<Value, ExecError> {
        let a = self.eval_int(ns, cur)?;
        let b = self.eval_int(ns, cur)?;
        let result = f(a, b)?;
        let target = self.parse_target(ns, cur)?;
        self.store(ns, cur, target, Value::Integer(result))?;
        Ok(Value::Integer(result))
    }

    fn eval(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Value, ExecError> {
        self.step(cur.pos)?;
        let at = cur.pos;
        let op = self.byte(ns, cur)?;
        match op {
            // Литералы и данные — тот же разбор, что при загрузке.
            0x00 | 0x01 | 0xFF | 0x0A | 0x0B | 0x0C | 0x0E | 0x0D | 0x11 | 0x12 | 0x13 => {
                let scope = cur.scope.clone();
                let mut parser = Parser { ns, table: cur.table, pos: cur.pos, end: cur.end };
                let value = parser.data_object(&scope, cur.end)?;
                cur.pos = parser.pos;
                Ok(value)
            }
            0x60..=0x67 => { cur.pos += 1; Ok(cur.locals[usize::from(op - 0x60)].clone()) }
            0x68..=0x6E => { cur.pos += 1; Ok(cur.args[usize::from(op - 0x68)].clone()) }
            // Структурные термы внутри метода (Name/Scope/Device/Method/
            // External/Alias): определяет объект namespace.
            0x06 | 0x08 | 0x10 | 0x14 | 0x15 => {
                let scope = cur.scope.clone();
                let mut parser = Parser { ns, table: cur.table, pos: cur.pos, end: cur.end };
                parser.parse_term(cur.end, &scope, 0)?;
                cur.pos = parser.pos;
                Ok(Value::Integer(0))
            }
            0x5B => self.eval_ext(ns, cur),
            0x70 => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, value.clone())?;
                Ok(value)
            }
            0x71 => {
                cur.pos += 1;
                match self.parse_target(ns, cur)? {
                    Target::Name(path) => Ok(Value::Reference(path)),
                    Target::Local(i) => Ok(Value::Reference(alloc::format!("Local{i}"))),
                    Target::Arg(i) => Ok(Value::Reference(alloc::format!("Arg{i}"))),
                    _ => Err(exec_err(at, "ref of null/debug unsupported")),
                }
            }
            0x72 => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a.wrapping_add(b))) }
            0x74 => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a.wrapping_sub(b))) }
            0x77 => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a.wrapping_mul(b))) }
            0x78 => {
                // Divide Dividend Divisor RemainderTarget QuotientTarget
                cur.pos += 1;
                let a = self.eval_int(ns, cur)?;
                let b = self.eval_int(ns, cur)?;
                if b == 0 {
                    return Err(exec_err(at, "divide by zero"));
                }
                let rem_target = self.parse_target(ns, cur)?;
                self.store(ns, cur, rem_target, Value::Integer(a % b))?;
                let quot_target = self.parse_target(ns, cur)?;
                self.store(ns, cur, quot_target, Value::Integer(a / b))?;
                Ok(Value::Integer(a / b))
            }
            0x79 => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(if b >= 64 { 0 } else { a << b })) }
            0x7A => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(if b >= 64 { 0 } else { a >> b })) }
            0x7B => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a & b)) }
            0x7C => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(!(a & b))) }
            0x7D => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a | b)) }
            0x7E => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(!(a | b))) }
            0x7F => { cur.pos += 1; self.binary(ns, cur, |a, b| Ok(a ^ b)) }
            0x85 => {
                cur.pos += 1;
                self.binary(ns, cur, |a, b| if b == 0 { Err(exec_err(at, "mod by zero")) } else { Ok(a % b) })
            }
            0x73 | 0x84 => {
                // Concat / ConcatRes
                cur.pos += 1;
                let a = self.eval(ns, cur)?;
                let b = self.eval(ns, cur)?;
                let result = concat_values(&a, &b, op == 0x84)
                    .ok_or_else(|| exec_err(at, "concat operands unsupported"))?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, result.clone())?;
                Ok(result)
            }
            0x75 | 0x76 => {
                cur.pos += 1;
                let target = self.parse_target(ns, cur)?;
                let current = match &target {
                    Target::Local(i) => cur.locals[*i].as_integer(),
                    Target::Arg(i) => cur.args[*i].as_integer(),
                    Target::Name(path) => {
                        let path = path.clone();
                        self.read_name(ns, &path, at)?.as_integer()
                    }
                    _ => None,
                }.ok_or_else(|| exec_err(at, "increment target not integer"))?;
                let next = if op == 0x75 { current.wrapping_add(1) } else { current.wrapping_sub(1) };
                self.store(ns, cur, target, Value::Integer(next))?;
                Ok(Value::Integer(next))
            }
            0x80 => {
                cur.pos += 1;
                let a = self.eval_int(ns, cur)?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::Integer(!a))?;
                Ok(Value::Integer(!a))
            }
            0x81 | 0x82 => {
                cur.pos += 1;
                let a = self.eval_int(ns, cur)?;
                let result = if a == 0 {
                    0
                } else if op == 0x81 {
                    u64::from(64 - a.leading_zeros())
                } else {
                    u64::from(a.trailing_zeros() + 1)
                };
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::Integer(result))?;
                Ok(Value::Integer(result))
            }
            0x83 => {
                cur.pos += 1;
                match self.eval(ns, cur)? {
                    Value::Reference(path) if path.starts_with('\\') => self.read_name(ns, &path, at),
                    Value::Reference(path) if path.starts_with("Local") => {
                        let i: usize = path[5..].parse().map_err(|_| exec_err(at, "bad local ref"))?;
                        Ok(cur.locals.get(i).cloned().unwrap_or(Value::Integer(0)))
                    }
                    Value::Reference(path) if path.starts_with("Arg") => {
                        let i: usize = path[3..].parse().map_err(|_| exec_err(at, "bad arg ref"))?;
                        Ok(cur.args.get(i).cloned().unwrap_or(Value::Integer(0)))
                    }
                    other => Ok(other),
                }
            }
            0x86 => {
                // Notify: событие устройству; в контексте выключения только считаем.
                cur.pos += 1;
                let _device = self.eval(ns, cur)?;
                let _value = self.eval(ns, cur)?;
                self.notify_count += 1;
                Ok(Value::Integer(0))
            }
            0x87 => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                Ok(Value::Integer(match value {
                    Value::Integer(_) => 8,
                    Value::String(s) | Value::Buffer(s) => s.len() as u64,
                    Value::Package(p) => p.len() as u64,
                    Value::Reference(_) => 8,
                }))
            }
            0x88 => {
                // Index Source Index Target: возвращаем копию элемента
                // (Store через Index — отказ в parse_target).
                cur.pos += 1;
                let source = self.eval(ns, cur)?;
                let index = self.eval_int(ns, cur)? as usize;
                let element = match &source {
                    Value::Package(items) => items.get(index).cloned(),
                    Value::Buffer(bytes) | Value::String(bytes) => {
                        bytes.get(index).map(|b| Value::Integer(u64::from(*b)))
                    }
                    _ => None,
                }.ok_or_else(|| exec_err(at, "index out of range"))?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, element.clone())?;
                Ok(element)
            }
            0x8E => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                Ok(Value::Integer(match value {
                    Value::Integer(_) => 1,
                    Value::String(_) => 2,
                    Value::Buffer(_) => 3,
                    Value::Package(_) => 4,
                    Value::Reference(_) => 6,
                }))
            }
            0x90 => {
                cur.pos += 1;
                let a = self.eval(ns, cur)?;
                let b = self.eval(ns, cur)?;
                Ok(Value::Integer(u64::from(a.truthy() && b.truthy()) * u64::MAX))
            }
            0x91 => {
                cur.pos += 1;
                let a = self.eval(ns, cur)?;
                let b = self.eval(ns, cur)?;
                Ok(Value::Integer(u64::from(a.truthy() || b.truthy()) * u64::MAX))
            }
            0x92 => {
                cur.pos += 1;
                let a = self.eval(ns, cur)?;
                Ok(Value::Integer(u64::from(!a.truthy()) * u64::MAX))
            }
            0x93 | 0x94 | 0x95 => {
                cur.pos += 1;
                let a = self.eval(ns, cur)?;
                let b = self.eval(ns, cur)?;
                let result = match (op, &a, &b) {
                    (0x93, _, _) => a == b,
                    (_, Value::Integer(x), Value::Integer(y)) => {
                        if op == 0x94 { x > y } else { x < y }
                    }
                    _ => return Err(exec_err(at, "comparison operands unsupported")),
                };
                Ok(Value::Integer(u64::from(result) * u64::MAX))
            }
            0x96 => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let buf = to_buffer(&value);
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::Buffer(buf.clone()))?;
                Ok(Value::Buffer(buf))
            }
            0x97 | 0x98 => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let text = match (&value, op) {
                    (Value::Integer(v), 0x97) => alloc::format!("{v}"),
                    (Value::Integer(v), _) => alloc::format!("{v:X}"),
                    (Value::String(s), _) => String::from_utf8_lossy(s).into_owned(),
                    _ => return Err(exec_err(at, "to-string operand unsupported")),
                };
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::String(text.clone().into_bytes()))?;
                Ok(Value::String(text.into_bytes()))
            }
            0x99 => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let result = to_integer(&value)
                    .ok_or_else(|| exec_err(at, "to-integer operand unsupported"))?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::Integer(result))?;
                Ok(Value::Integer(result))
            }
            0x9A => {
                // ToString Source Length Target
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let _len = self.eval(ns, cur)?;
                let text = match &value {
                    Value::String(s) => s.clone(),
                    Value::Buffer(b) => b.iter().take_while(|c| **c != 0).copied().collect(),
                    Value::Integer(v) => alloc::format!("{v}").into_bytes(),
                    _ => return Err(exec_err(at, "to-string operand unsupported")),
                };
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::String(text.clone()))?;
                Ok(Value::String(text))
            }
            0x9B => {
                cur.pos += 1;
                let value = self.eval(ns, cur)?;
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, value.clone())?;
                Ok(value)
            }
            0x9C => {
                // Mid Source Index Length Target
                cur.pos += 1;
                let source = self.eval(ns, cur)?;
                let index = self.eval_int(ns, cur)? as usize;
                let len = self.eval_int(ns, cur)? as usize;
                let result = match &source {
                    Value::String(s) | Value::Buffer(s) => {
                        let slice: Vec<u8> = s.iter().skip(index).take(len).copied().collect();
                        if matches!(source, Value::String(_)) { Value::String(slice) } else { Value::Buffer(slice) }
                    }
                    _ => return Err(exec_err(at, "mid operand unsupported")),
                };
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, result.clone())?;
                Ok(result)
            }
            b if b == 0x5C || b == 0x5E || b == 0x2E || b == 0x2F || valid_name_char(b, true) => {
                let name = self.name_string(ns, cur)?;
                let path = self.resolve(ns, cur, &name);
                match ns.lookup(&path).map(|o| o.kind.clone()) {
                    Some(ObjectKind::Method { arg_count, .. }) => {
                        let mut args = Vec::new();
                        for _ in 0..arg_count {
                            args.push(self.eval(ns, cur)?);
                        }
                        self.call(ns, &path, &args)
                    }
                    Some(ObjectKind::Alias(target)) => {
                        // Alias на метод: аргументы следуют за именем.
                        match ns.lookup(&target).map(|o| o.kind.clone()) {
                            Some(ObjectKind::Method { arg_count, .. }) => {
                                let mut args = Vec::new();
                                for _ in 0..arg_count {
                                    args.push(self.eval(ns, cur)?);
                                }
                                self.call(ns, &target, &args)
                            }
                            _ => self.read_name(ns, &path, at),
                        }
                    }
                    Some(_) => self.read_name(ns, &path, at),
                    None => Err(exec_err(at, "undefined name")),
                }
            }
            _ => Err(exec_err(at, "unsupported AML opcode")),
        }
    }

    fn eval_ext(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Value, ExecError> {
        let at = cur.pos;
        cur.pos += 1; // 0x5B
        let ext = self.take_byte(ns, cur)?;
        match ext {
            // Структурные: Mutex/Event/OpRegion/Field/Device/Processor/
            // PowerRes/ThermalZone/IndexField/BankField/DataRegion.
            0x01 | 0x02 | 0x80..=0x88 => {
                cur.pos = at;
                let scope = cur.scope.clone();
                let mut parser = Parser { ns, table: cur.table, pos: cur.pos, end: cur.end };
                parser.parse_term(cur.end, &scope, 0)?;
                cur.pos = parser.pos;
                Ok(Value::Integer(0))
            }
            0x12 => {
                // CondRefOf Source Target
                let name = self.name_string(ns, cur)?;
                let path = self.resolve(ns, cur, &name);
                let exists = ns.lookup(&path).is_some();
                let target = self.parse_target(ns, cur)?;
                if exists {
                    self.store(ns, cur, target, Value::Reference(path))?;
                }
                Ok(Value::Integer(if exists { u64::MAX } else { 0 }))
            }
            0x21 | 0x22 => {
                // Stall/Sleep: задержку не исполняем (контекст выключения,
                // SpinLock namespace держит прерывания) — честное ограничение.
                let _ = self.eval(ns, cur)?;
                Ok(Value::Integer(0))
            }
            0x23 => {
                // Acquire Mutex Timeout: один контекст, всегда успех (0).
                let _ = self.eval(ns, cur)?;
                let _ = self.eval(ns, cur)?;
                Ok(Value::Integer(0))
            }
            0x24 | 0x26 | 0x27 => {
                // Signal/Reset/Release
                let _ = self.eval(ns, cur)?;
                Ok(Value::Integer(0))
            }
            0x25 => {
                // Wait Event Timeout
                let _ = self.eval(ns, cur)?;
                let _ = self.eval(ns, cur)?;
                Ok(Value::Integer(0))
            }
            0x28 | 0x29 => {
                // FromBCD/ToBCD Source Target
                let value = self.eval_int(ns, cur)?;
                let result = if ext == 0x28 {
                    let mut out = 0u64;
                    let mut mul = 1u64;
                    let mut rest = value;
                    while rest > 0 {
                        out += (rest & 0xF) * mul;
                        mul *= 10;
                        rest >>= 4;
                    }
                    out
                } else {
                    let mut out = 0u64;
                    let mut shift = 0;
                    let mut rest = value;
                    while rest > 0 {
                        out |= (rest % 10) << shift;
                        shift += 4;
                        rest /= 10;
                    }
                    out
                };
                let target = self.parse_target(ns, cur)?;
                self.store(ns, cur, target, Value::Integer(result))?;
                Ok(Value::Integer(result))
            }
            0x30 => Ok(Value::Integer(2)), // Revision
            0x31 => Ok(Value::Reference(String::from("Debug"))),
            0x32 => Err(exec_err(at, "AML Fatal")),
            0x33 => Ok(Value::Integer(self.steps)), // Timer: монотонный суррогат
            _ => Err(exec_err(at, "unsupported extended AML opcode")),
        }
    }
}

fn concat_values(a: &Value, b: &Value, resource: bool) -> Option<Value> {
    match (a, b) {
        (Value::String(x), Value::String(y)) => {
            let mut out = x.clone();
            out.extend(y);
            Some(Value::String(out))
        }
        (Value::Buffer(x), Value::Buffer(y)) => {
            let mut out = x.clone();
            out.extend(y);
            Some(Value::Buffer(out))
        }
        (Value::Integer(x), Value::Integer(y)) if !resource => {
            Some(Value::String(alloc::format!("{x}{y}").into_bytes()))
        }
        _ => None,
    }
}

fn to_buffer(value: &Value) -> Vec<u8> {
    match value {
        Value::Integer(v) => v.to_le_bytes().to_vec(),
        Value::String(s) | Value::Buffer(s) => s.clone(),
        _ => Vec::new(),
    }
}

fn to_integer(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(v) => Some(*v),
        Value::Buffer(b) => {
            let mut out = 0u64;
            for (i, byte) in b.iter().take(8).enumerate() {
                out |= u64::from(*byte) << (8 * i);
            }
            Some(out)
        }
        Value::String(s) => {
            let text = core::str::from_utf8(s).ok()?.trim();
            if let Some(hex) = text.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                text.parse().ok()
            }
        }
        _ => None,
    }
}
