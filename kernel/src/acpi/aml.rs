//! Минимальный разбор AML (WP13.3.1): namespace из DSDT/SSDT.
//!
//! Чистый модуль без зависимостей от ядра (только `core`+`alloc`), поэтому
//! хост-тесты `tools/wp133_aml_test.rs` включают его напрямую и гоняют на
//! синтетических байтах. Разбираются структурные термы, создающие объекты
//! namespace: `Scope`, `Device`, `Processor`, `PowerResource`,
//! `ThermalZone`, `Name` (целые/строки/пакеты/буферы/ссылки), `Method`
//! (тело сохраняется диапазоном байтов, не исполняется при загрузке),
//! `OperationRegion`, `Field`/`IndexField`/`BankField`, `Mutex`, `Event`,
//! `External`, `Alias`. WP13.3.4: `If`/`Else` верхнего уровня исполняются
//! при загрузке (предикат — тем же интерпретатором, включая встроенный
//! `\_OSI` и `Store` в теле), выражения-термы уровня namespace
//! (`Store`/`Match`/`Create*Field`/вызовы) тоже исполняются. Всё остальное —
//! честный отказ с позицией, а не паника и не молчаливый пропуск: объекты,
//! собранные до ошибки в этой области видимости, остаются доступны, ошибка
//! учитывается в статистике.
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

/// Место хранения значения (WP13.3.4): куда `Store` пишет и откуда
/// `Create*Field` берёт буфер-источник, чтобы запись в поле попадала
/// обратно в исходный буфер, а не в копию. `Local`/`Arg` осмысленны
/// только внутри исполняющегося метода, создавшего поле; чтение такого
/// поля вне метода — честный `ExecError`. `Detached` — буфер из
/// выражения без места хранения (литерал, результат вызова): поле
/// живёт на собственной копии байтов.
#[derive(Clone, Debug, PartialEq)]
pub enum Place {
    Name(String),
    Local(usize),
    Arg(usize),
    Index(alloc::boxed::Box<Place>, usize),
    Detached(Vec<u8>),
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
    /// Поле буфера (WP13.3.4, `CreateField`/`CreateBitField`/
    /// `CreateByteField`/`CreateWordField`/`CreateDWordField`): битовое
    /// окно в буфере-источнике `source`; чтение/запись — RMW байтов
    /// источника, ширина 1..=64 бит.
    BufferField { source: Place, bit_offset: u64, bit_width: u64 },
    /// Встроенный метод ОС (WP13.3.4): сейчас только `\_OSI`, один
    /// строковый аргумент. Прошивка его не определяет и не переопределяет:
    /// `External(\_OSI, ...)` и `Method(_OSI)` таблицу не заменяют.
    BuiltinMethod { arg_count: u8 },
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
        let mut ns = Self::default();
        ns.ensure_osi();
        ns
    }

    /// `\_OSI` предоставляет ОС, а не прошивка (WP13.3.4): объект
    /// создаётся до разбора первой таблицы, чтобы `CondRefOf(\_OSI)` и
    /// предикаты `If` верхнего уровня видели его сразу.
    fn ensure_osi(&mut self) {
        if self.lookup("\\_OSI").is_none() {
            self.objects.push(Object {
                path: String::from("\\_OSI"),
                kind: ObjectKind::BuiltinMethod { arg_count: 1 },
            });
        }
    }

    /// Загружает AML одной таблицы (DSDT или SSDT, без SDT-заголовка).
    /// Возвращает число добавленных объектов; ошибка разбора не отменяет
    /// уже собранные объекты, но возвращается вызывающему. Доступ к
    /// регионам при загрузке запрещён: предикат `If`, читающий поле
    /// региона, получит отказ (ядро использует `load_table_with_io`).
    #[allow(dead_code)] // хост-тесты; ядро грузит через load_table_with_io
    pub fn load_table(&mut self, aml: &[u8]) -> Result<usize, ParseError> {
        let mut io = RefusingIo;
        self.load_table_with_io(aml, &mut io)
    }

    /// Как `load_table`, но предикаты `If` верхнего уровня и выражения
    /// уровня namespace могут читать/писать поля регионов через `io`
    /// (ядро даёт порты/MMIO/PCI_Config, хост-тесты — mock).
    pub fn load_table_with_io(
        &mut self,
        aml: &[u8],
        io: &mut dyn RegionIo,
    ) -> Result<usize, ParseError> {
        if aml.len() > MAX_TABLE_BYTES {
            return Err(ParseError { offset: 0, reason: "table too large" });
        }
        self.ensure_osi();
        let table = self.tables.len();
        self.tables.push(aml.to_vec());
        let before = self.objects.len();
        let mut parser = Parser {
            ns: self,
            table,
            pos: 0,
            end: aml.len(),
            io: Some(io),
            last_if_taken: None,
            data_depth: 0,
        };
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
            // \_OSI принадлежит ОС: прошивка его не переопределяет.
            if matches!(existing.kind, ObjectKind::BuiltinMethod { .. }) {
                return Ok(());
            }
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
    /// Доступ к регионам для предикатов `If` и выражений уровня
    /// namespace (WP13.3.4); `None` — отказ при доступе к полю.
    pub io: Option<&'a mut dyn RegionIo>,
    /// Результат последнего `If` текущего списка термов — для `Else`.
    pub last_if_taken: Option<bool>,
    /// Глубина вложенности `DataObject` (пакеты в пакетах): предел
    /// против переполнения стека на кривой таблице.
    pub data_depth: usize,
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
        if self.data_depth > 64 {
            return Err(ParseError { offset: self.pos, reason: "data object nesting too deep" });
        }
        self.data_depth += 1;
        let result = self.data_object_inner(scope, end);
        self.data_depth -= 1;
        result
    }

    fn data_object_inner(&mut self, scope: &str, end: usize) -> Result<Value, ParseError> {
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
        // Else паруется только с If того же списка термов: вложенный
        // scope не должен красть или подменять внешнюю пару If/Else.
        let saved_if = self.last_if_taken.take();
        let result = (|| {
            while self.pos < end {
                let op = self.peek()?;
                self.parse_term(end, scope, depth)?;
                if op != 0xA0 && op != 0xA1 {
                    self.last_if_taken = None;
                }
            }
            if self.pos != end {
                return Err(ParseError { offset: self.pos, reason: "term list overrun" });
            }
            Ok(())
        })();
        self.last_if_taken = saved_if;
        result
    }

    /// Исполняет выражение уровня namespace (WP13.3.4): предикат `If`,
    /// `Store`/`Match`/`Create*Field`/вызов метода в списке термов.
    /// Arg/Local здесь не существует (`in_method=false`).
    fn eval_expression(&mut self, end: usize, scope: &str) -> Result<Value, ParseError> {
        let mut cursor = Cursor {
            table: self.table,
            pos: self.pos,
            end,
            scope: String::from(scope),
            args: core::array::from_fn(|_| Value::Integer(0)),
            locals: core::array::from_fn(|_| Value::Integer(0)),
            in_method: false,
        };
        let result = match self.io.take() {
            Some(io) => {
                let mut interp =
                    Interp { io, steps: 0, depth: 0, expr_depth: 0, notify_count: 0 };
                let result = interp.eval(self.ns, &mut cursor);
                self.io = Some(interp.io);
                result
            }
            None => {
                let mut refusing = RefusingIo;
                let mut interp = Interp {
                    io: &mut refusing,
                    steps: 0,
                    depth: 0,
                    expr_depth: 0,
                    notify_count: 0,
                };
                interp.eval(self.ns, &mut cursor)
            }
        };
        self.pos = cursor.pos;
        result.map_err(|e| ParseError { offset: e.offset, reason: e.reason })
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
            // IfOp на уровне namespace (WP13.3.4): предикат исполняется
            // при загрузке тем же интерпретатором (_OSI, CondRefOf,
            // имена и методы, определённые раньше, поля через io).
            // Ошибка предиката — не угадываем ветку: пропускаем If и
            // парный Else, ошибку учитываем, остальные объекты родителя
            // не теряем.
            0xA0 => {
                let pkg = self.pkg_end(end)?;
                match self.eval_expression(pkg, scope) {
                    Ok(pred) if pred.truthy() => {
                        self.last_if_taken = Some(true);
                        self.parse_term_list(pkg, scope, depth + 1)
                    }
                    Ok(_) => {
                        self.last_if_taken = Some(false);
                        self.pos = pkg;
                        Ok(())
                    }
                    Err(e) => {
                        self.last_if_taken = Some(true);
                        self.pos = pkg;
                        self.ns.parse_errors += 1;
                        if self.ns.first_error.is_none() {
                            self.ns.first_error = Some(e);
                        }
                        Ok(())
                    }
                }
            }
            // ElseOp: тело — только если парный If не сработал; Else без
            // If пропускается с учётом ошибки.
            0xA1 => {
                let pkg = self.pkg_end(end)?;
                match self.last_if_taken.take() {
                    Some(false) => self.parse_term_list(pkg, scope, depth + 1),
                    Some(true) => {
                        self.pos = pkg;
                        Ok(())
                    }
                    None => {
                        self.pos = pkg;
                        self.ns.parse_errors += 1;
                        if self.ns.first_error.is_none() {
                            self.ns.first_error = Some(ParseError {
                                offset: at,
                                reason: "else without if at namespace level",
                            });
                        }
                        Ok(())
                    }
                }
            }
            // Выражение-терм уровня namespace (WP13.3.4): Store/Match/
            // Create*Field/вызов/арифметика с target и т.п. исполняется
            // при загрузке; неподдерживаемый опкод — отказ интерпретатора.
            _ => {
                self.pos = at;
                self.eval_expression(end, scope)?;
                Ok(())
            }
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
            // CreateField (0x13), CondRefOf (0x12) и прочие выражения с
            // ExtOpPrefix на уровне namespace — исполняет интерпретатор;
            // структурные опкоды выше сюда не попадают (нет рекурсии
            // parse_ext_term -> eval -> parse_term на том же терме).
            _ => {
                self.pos = at;
                self.eval_expression(end, scope)?;
                Ok(())
            }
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
// OperationRegion (SystemIO/SystemMemory/PCI_Config через callback
// вызывающего, RMW по типу доступа; PCI bus/device/function — из
// _BBN/_ADR устройства региона), Notify/Acquire/Release/Sleep/Stall как
// документированные no-op одиночного контекста выключения, Index/DerefOf/
// SizeOf/ToInteger/ToBuffer/ToString/Concat/Mid/CopyObject, CondRefOf,
// RefOf, ObjectType, FromBCD/ToBCD, FindSet*Bit. WP13.3.4 добавляет
// встроенный \_OSI, Match, CreateField/CreateBitField/CreateByteField
// (+Word/DWord) с записью обратно в буфер-источник и Store через Index.
// Всё остальное (EmbeddedControl и прочие пространства регионов,
// CreateField шире 64 бит, RefOf(Index(...))) — ExecError с позицией, а
// не паника и не молчаливый пропуск. Бюджет: 200k шагов, глубина вызовов
// 32, глубина вложенности выражений 32 — зацикленный или кривой метод
// прошивки не вешает и не роняет стек выключения.
// ---------------------------------------------------------------------

pub const MAX_STEPS: u64 = 200_000;
pub const MAX_CALL_DEPTH: usize = 32;

/// Доступ к регионам OperationRegion: ядро даёт порты/MMIO/PCI config,
/// хост-тесты — mock с журналом записей. PCI_Config (пространство 2)
/// идёт отдельным методом: интерпретатор разрешает bus/device/function
/// из `_BBN`/`_ADR` и передаёт готовый BDF, а не кодирует его в адрес.
/// По умолчанию PCI_Config — отказ: реализация без PCI не обязана его
/// поддерживать, но отказ честный, а не молчаливый.
pub trait RegionIo {
    fn read(&mut self, space: u8, address: u64, width_bits: u32) -> Result<u64, ExecError>;
    fn write(&mut self, space: u8, address: u64, width_bits: u32, value: u64) -> Result<(), ExecError>;

    /// Чтение PCI configuration space: `offset` 0..4096, ширина
    /// 8/16/32/64 по типу доступа поля (ядро на CF8/CFC поддерживает
    /// 8/16/32 и offset < 256, остальное — отказ).
    fn read_pci_config(
        &mut self,
        _bus: u8,
        _device: u8,
        _function: u8,
        _offset: u16,
        _width_bits: u32,
    ) -> Result<u64, ExecError> {
        Err(ExecError { offset: 0, reason: "PCI_Config region access unsupported" })
    }

    fn write_pci_config(
        &mut self,
        _bus: u8,
        _device: u8,
        _function: u8,
        _offset: u16,
        _width_bits: u32,
        _value: u64,
    ) -> Result<(), ExecError> {
        Err(ExecError { offset: 0, reason: "PCI_Config region access unsupported" })
    }
}

/// RegionIo без доступа к железу: загрузка таблицы без io и предикаты,
/// которым доступ к полю не положен.
struct RefusingIo;

impl RegionIo for RefusingIo {
    fn read(&mut self, _space: u8, _address: u64, _width_bits: u32) -> Result<u64, ExecError> {
        Err(ExecError { offset: 0, reason: "region access not available during table load" })
    }
    fn write(&mut self, _space: u8, _address: u64, _width_bits: u32, _value: u64) -> Result<(), ExecError> {
        Err(ExecError { offset: 0, reason: "region access not available during table load" })
    }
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

/// Строки, на которые `\_OSI` отвечает Ones (WP13.3.4). QAH не Windows,
/// но прошивка гейтит устройства и EC/thermal-пути проверками
/// `_OSI("Windows ....")`, и без положительного ответа часть железа
/// просто не описывается; так же поступает Linux, заявляя совместимость
/// с Windows для прошивки. Потолок — "Windows 2015" (Windows 10):
/// более новые строки включают пути, требующие возможностей, которых у
/// QAH пока нет (современный EC-протокол, _OSC и т.п.), поэтому честно
/// отвечаем Zero и прошивка выбирает путь уровня 2015. "Linux"/"Darwin"
/// не заявляем: проверки на них в прошивках исторически включают
/// сломанные обходные пути. Feature-строки ("Module Device" и т.п.) не
/// заявляем, пока соответствующая поддержка не реализована.
const OSI_SUPPORTED: &[&[u8]] = &[
    b"Windows 2000",
    b"Windows 2001",
    b"Windows 2001 SP1",
    b"Windows 2001 SP2",
    b"Windows 2001.1",
    b"Windows 2006",
    b"Windows 2006 SP1",
    b"Windows 2006.1",
    b"Windows 2009",
    b"Windows 2012",
    b"Windows 2013",
    b"Windows 2015",
];

/// `\_OSI(String)`: Ones, если интерфейс поддерживается, иначе Zero.
/// Аргумент-буфер принимается (байты до первого NUL), прочие типы —
/// отказ, а не молчаливый Zero.
fn osi_query(arg: &Value) -> Result<Value, ExecError> {
    let bytes: &[u8] = match arg {
        Value::String(s) => s,
        Value::Buffer(b) => match b.iter().position(|c| *c == 0) {
            Some(n) => &b[..n],
            None => b,
        },
        _ => return Err(exec_err(0, "_OSI argument is not a string")),
    };
    let supported = OSI_SUPPORTED.contains(&bytes);
    Ok(Value::Integer(if supported { u64::MAX } else { 0 }))
}

enum Flow {
    Value(Value),
    Return(Value),
    Break,
    Continue,
}

enum IndirectSource {
    Region { space: u8, offset: u64, region: String },
    Index { index: String, data: String },
}

enum Target {
    Null,
    Debug,
    Place(Place),
}

struct Cursor {
    table: usize,
    pos: usize,
    end: usize,
    scope: String,
    args: [Value; 7],
    locals: [Value; 8],
    /// `false` — выражение уровня namespace при загрузке таблицы:
    /// Arg/Local не существует, обращение к ним — отказ.
    in_method: bool,
}

struct Interp<'a> {
    io: &'a mut dyn RegionIo,
    steps: u64,
    depth: usize,
    expr_depth: usize,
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
        self.ensure_osi();
        let mut interp = Interp { io, steps: 0, depth: 0, expr_depth: 0, notify_count: 0 };
        interp.call(self, path, args)
    }

    pub fn has_method(&self, path: &str) -> bool {
        matches!(
            self.lookup(path).map(|o| &o.kind),
            Some(ObjectKind::Method { .. } | ObjectKind::BuiltinMethod { .. })
        )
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
        // Встроенный метод ОС: сейчас только \_OSI (WP13.3.4).
        if matches!(ns.lookup(&path).map(|o| &o.kind), Some(ObjectKind::BuiltinMethod { .. })) {
            if path != "\\_OSI" {
                return Err(exec_err(0, "unknown builtin method"));
            }
            let arg = args.first().ok_or_else(|| exec_err(0, "too few method arguments"))?;
            return osi_query(arg);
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
            in_method: true,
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
        let mut parser = Parser {
            ns, table: cur.table, pos: cur.pos, end: cur.end,
            io: None, last_if_taken: None, data_depth: 0,
        };
        let end = parser.pkg_end(parent_end)?;
        cur.pos = parser.pos;
        Ok(end)
    }

    fn name_string(&self, ns: &mut Namespace, cur: &mut Cursor) -> Result<NameString, ExecError> {
        let mut parser = Parser {
            ns, table: cur.table, pos: cur.pos, end: cur.end,
            io: None, last_if_taken: None, data_depth: 0,
        };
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

    /// SuperName: Null/Debug/Local/Arg/Name/DerefOf/Index (WP13.3.4:
    /// `Store(value, Index(pkg, i))` — Index в позиции target имеет два
    /// операнда, без собственного target).
    fn parse_target(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Target, ExecError> {
        let at = cur.pos;
        match self.byte(ns, cur)? {
            0x00 => { cur.pos += 1; Ok(Target::Null) }
            0x5B => {
                // DebugOp как target: запись в отладочный вывод — no-op.
                if self.byte_at(ns, cur, at + 1)? == 0x31 {
                    cur.pos += 2;
                    Ok(Target::Debug)
                } else {
                    Err(exec_err(at, "unsupported store target"))
                }
            }
            _ => Ok(Target::Place(self.parse_place(ns, cur)?)),
        }
    }

    /// Место хранения из терма: Local/Arg/Name/DerefOf/Index. Вызов
    /// метода и литерал местом не являются — отказ, а не запись в копию.
    fn parse_place(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Place, ExecError> {
        let at = cur.pos;
        match self.byte(ns, cur)? {
            0x60..=0x67 => {
                if !cur.in_method {
                    return Err(exec_err(at, "local outside method"));
                }
                cur.pos += 1;
                Ok(Place::Local(usize::from(self.byte_at(ns, cur, at)? - 0x60)))
            }
            0x68..=0x6E => {
                if !cur.in_method {
                    return Err(exec_err(at, "arg outside method"));
                }
                cur.pos += 1;
                Ok(Place::Arg(usize::from(self.byte_at(ns, cur, at)? - 0x68)))
            }
            0x83 => {
                // DerefOf(reference) как место.
                cur.pos += 1;
                match self.eval(ns, cur)? {
                    Value::Reference(path) if path.starts_with('\\') => Ok(Place::Name(path)),
                    Value::Reference(path) if path.starts_with("Local") => {
                        let i: usize = path[5..].parse()
                            .map_err(|_| exec_err(at, "bad local ref"))?;
                        if i >= 8 || !cur.in_method {
                            return Err(exec_err(at, "local ref outside method"));
                        }
                        Ok(Place::Local(i))
                    }
                    Value::Reference(path) if path.starts_with("Arg") => {
                        let i: usize = path[3..].parse()
                            .map_err(|_| exec_err(at, "bad arg ref"))?;
                        if i >= 7 || !cur.in_method {
                            return Err(exec_err(at, "arg ref outside method"));
                        }
                        Ok(Place::Arg(i))
                    }
                    _ => Err(exec_err(at, "deref target is not a reference")),
                }
            }
            0x88 => {
                // Index Source Index — элемент пакета/буфера/строки.
                cur.pos += 1;
                let base = self.parse_place(ns, cur)?;
                let index = self.eval_int(ns, cur)?;
                let index = usize::try_from(index)
                    .map_err(|_| exec_err(at, "index too large"))?;
                Ok(Place::Index(alloc::boxed::Box::new(base), index))
            }
            b if b == 0x5C || b == 0x5E || b == 0x2E || b == 0x2F || valid_name_char(b, true) => {
                let name = self.name_string(ns, cur)?;
                let path = self.resolve(ns, cur, &name);
                // Имя метода здесь — начало вызова, а не место хранения:
                // аргументы вызова следуют за именем, парсить их как
                // продолжение target нельзя.
                let resolved = Self::resolve_alias(ns, &path);
                if matches!(
                    ns.lookup(&resolved).map(|o| &o.kind),
                    Some(ObjectKind::Method { .. } | ObjectKind::BuiltinMethod { .. })
                ) {
                    return Err(exec_err(at, "method call is not a store target"));
                }
                Ok(Place::Name(path))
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

    /// Alias-цепочка до конечного объекта (предел — защита от цикла).
    fn resolve_alias(ns: &Namespace, path: &str) -> String {
        let mut path = String::from(path);
        for _ in 0..8 {
            match ns.lookup(&path).map(|o| &o.kind) {
                Some(ObjectKind::Alias(target)) => path = target.clone(),
                _ => break,
            }
        }
        path
    }

    fn store(&mut self, ns: &mut Namespace, cur: &mut Cursor, target: Target, value: Value) -> Result<(), ExecError> {
        match target {
            Target::Null | Target::Debug => Ok(()),
            Target::Place(place) => {
                let at = cur.pos;
                self.set_place(ns, cur, &place, value, at)
            }
        }
    }

    /// Чтение значения из места хранения (WP13.3.4).
    fn get_place(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        place: &Place,
        at: usize,
    ) -> Result<Value, ExecError> {
        match place {
            Place::Name(path) => self.read_name_cur(ns, cur, path, at),
            Place::Local(i) => {
                if !cur.in_method {
                    return Err(exec_err(at, "local outside method"));
                }
                Ok(cur.locals[*i].clone())
            }
            Place::Arg(i) => {
                if !cur.in_method {
                    return Err(exec_err(at, "arg outside method"));
                }
                Ok(cur.args[*i].clone())
            }
            Place::Index(base, index) => {
                let base_value = self.get_place(ns, cur, base, at)?;
                match &base_value {
                    Value::Package(items) => items.get(*index).cloned()
                        .ok_or_else(|| exec_err(at, "index out of range")),
                    Value::Buffer(bytes) | Value::String(bytes) => bytes.get(*index)
                        .map(|b| Value::Integer(u64::from(*b)))
                        .ok_or_else(|| exec_err(at, "index out of range")),
                    _ => Err(exec_err(at, "index source is not package/buffer/string")),
                }
            }
            Place::Detached(bytes) => Ok(Value::Buffer(bytes.clone())),
        }
    }

    /// Запись значения в место хранения (WP13.3.4): элемент пакета
    /// заменяется целиком, элемент буфера/строки — байт целого
    /// (усечение до 8 бит, как в ACPI для buffer index).
    fn set_place(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        place: &Place,
        value: Value,
        at: usize,
    ) -> Result<(), ExecError> {
        match place {
            Place::Name(path) => self.store_name_cur(ns, cur, path, value, at),
            Place::Local(i) => {
                if !cur.in_method {
                    return Err(exec_err(at, "local outside method"));
                }
                cur.locals[*i] = value;
                Ok(())
            }
            Place::Arg(i) => {
                if !cur.in_method {
                    return Err(exec_err(at, "arg outside method"));
                }
                cur.args[*i] = value;
                Ok(())
            }
            Place::Index(base, index) => {
                let mut base_value = self.get_place(ns, cur, base, at)?;
                match &mut base_value {
                    Value::Package(items) => {
                        let slot = items.get_mut(*index)
                            .ok_or_else(|| exec_err(at, "index out of range"))?;
                        *slot = value;
                    }
                    Value::Buffer(bytes) | Value::String(bytes) => {
                        let byte = value.as_integer()
                            .ok_or_else(|| exec_err(at, "buffer index store needs integer"))?;
                        let slot = bytes.get_mut(*index)
                            .ok_or_else(|| exec_err(at, "index out of range"))?;
                        *slot = byte as u8;
                    }
                    _ => return Err(exec_err(at, "index source is not package/buffer/string")),
                }
                self.set_place(ns, cur, base, base_value, at)
            }
            Place::Detached(_) => Err(exec_err(at, "store to detached buffer")),
        }
    }

    fn store_name_cur(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        path: &str,
        value: Value,
        at: usize,
    ) -> Result<(), ExecError> {
        let resolved = Self::resolve_alias(ns, path);
        if matches!(ns.lookup(&resolved).map(|o| &o.kind), Some(ObjectKind::BufferField { .. })) {
            let v = value.as_integer()
                .ok_or_else(|| exec_err(at, "field store needs integer"))?;
            return self.write_buffer_field(ns, Some(cur), &resolved, v, at);
        }
        self.store_name(ns, path, value, at)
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
            ObjectKind::BufferField { .. } => {
                let v = value.as_integer()
                    .ok_or_else(|| exec_err(at, "field store needs integer"))?;
                self.write_buffer_field(ns, None, path, v, at)
            }
            ObjectKind::Method { .. } | ObjectKind::BuiltinMethod { .. }
            | ObjectKind::Device | ObjectKind::Scope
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

    /// Чтение имени в контексте метода: поле буфера, привязанное к
    /// Local/Arg/Index, читается из живого слота, а не из копии.
    fn read_name_cur(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        path: &str,
        at: usize,
    ) -> Result<Value, ExecError> {
        let resolved = Self::resolve_alias(ns, path);
        if matches!(ns.lookup(&resolved).map(|o| &o.kind), Some(ObjectKind::BufferField { .. })) {
            return Ok(Value::Integer(self.read_buffer_field(ns, Some(cur), &resolved, at)?));
        }
        self.read_name(ns, path, at)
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
            ObjectKind::BufferField { .. } => {
                Ok(Value::Integer(self.read_buffer_field(ns, None, path, at)?))
            }
            ObjectKind::Method { arg_count: 0, .. } => self.call(ns, path, &[]),
            ObjectKind::Method { .. } | ObjectKind::BuiltinMethod { .. } => {
                Err(exec_err(at, "method needs arguments"))
            }
            ObjectKind::Device | ObjectKind::Scope | ObjectKind::Region { .. }
            | ObjectKind::Mutex | ObjectKind::Event => Ok(Value::Reference(String::from(path))),
            ObjectKind::External { .. } => Err(exec_err(at, "external object not defined")),
        }
    }

    /// Место хранения без кадра метода: Name/Index/Detached доступны,
    /// Local/Arg — честный отказ (поле привязано к чужому вызову).
    fn get_place_no_frame(
        &mut self,
        ns: &mut Namespace,
        place: &Place,
        at: usize,
    ) -> Result<Value, ExecError> {
        match place {
            Place::Name(path) => self.read_name(ns, path, at),
            Place::Index(base, index) => {
                let base_value = self.get_place_no_frame(ns, base, at)?;
                match &base_value {
                    Value::Package(items) => items.get(*index).cloned()
                        .ok_or_else(|| exec_err(at, "index out of range")),
                    Value::Buffer(bytes) | Value::String(bytes) => bytes.get(*index)
                        .map(|b| Value::Integer(u64::from(*b)))
                        .ok_or_else(|| exec_err(at, "index out of range")),
                    _ => Err(exec_err(at, "index source is not package/buffer/string")),
                }
            }
            Place::Detached(bytes) => Ok(Value::Buffer(bytes.clone())),
            Place::Local(_) | Place::Arg(_) => {
                Err(exec_err(at, "buffer field bound to method local"))
            }
        }
    }

    fn set_place_no_frame(
        &mut self,
        ns: &mut Namespace,
        place: &Place,
        value: Value,
        at: usize,
    ) -> Result<(), ExecError> {
        match place {
            Place::Name(path) => self.store_name(ns, path, value, at),
            Place::Index(base, index) => {
                let mut base_value = self.get_place_no_frame(ns, base, at)?;
                match &mut base_value {
                    Value::Package(items) => {
                        let slot = items.get_mut(*index)
                            .ok_or_else(|| exec_err(at, "index out of range"))?;
                        *slot = value;
                    }
                    Value::Buffer(bytes) | Value::String(bytes) => {
                        let byte = value.as_integer()
                            .ok_or_else(|| exec_err(at, "buffer index store needs integer"))?;
                        let slot = bytes.get_mut(*index)
                            .ok_or_else(|| exec_err(at, "index out of range"))?;
                        *slot = byte as u8;
                    }
                    _ => return Err(exec_err(at, "index source is not package/buffer/string")),
                }
                self.set_place_no_frame(ns, base, base_value, at)
            }
            Place::Local(_) | Place::Arg(_) => {
                Err(exec_err(at, "buffer field bound to method local"))
            }
            Place::Detached(_) => Err(exec_err(at, "store to detached buffer")),
        }
    }

    /// Байты буфера-источника поля и способ записать их обратно.
    /// `cur=None` допустим только для источника-имени и detached-копии.
    fn buffer_field_bytes(
        &mut self,
        ns: &mut Namespace,
        cur: Option<&mut Cursor>,
        source: &Place,
        at: usize,
    ) -> Result<Vec<u8>, ExecError> {
        let value = match (source, cur) {
            (Place::Detached(bytes), _) => return Ok(bytes.clone()),
            (place, Some(cur)) => self.get_place(ns, cur, place, at)?,
            (place, None) => self.get_place_no_frame(ns, place, at)?,
        };
        match value {
            Value::Buffer(bytes) | Value::String(bytes) => Ok(bytes),
            _ => Err(exec_err(at, "buffer field source is not a buffer")),
        }
    }

    fn read_buffer_field(
        &mut self,
        ns: &mut Namespace,
        cur: Option<&mut Cursor>,
        path: &str,
        at: usize,
    ) -> Result<u64, ExecError> {
        let (source, bit_offset, bit_width) = match ns.lookup(path).map(|o| &o.kind) {
            Some(ObjectKind::BufferField { source, bit_offset, bit_width }) => {
                (source.clone(), *bit_offset, *bit_width)
            }
            _ => return Err(exec_err(at, "not a buffer field")),
        };
        let bytes = self.buffer_field_bytes(ns, cur, &source, at)?;
        read_bits(&bytes, bit_offset, bit_width)
            .ok_or_else(|| exec_err(at, "buffer field past buffer end"))
    }

    fn write_buffer_field(
        &mut self,
        ns: &mut Namespace,
        mut cur: Option<&mut Cursor>,
        path: &str,
        value: u64,
        at: usize,
    ) -> Result<(), ExecError> {
        let (source, bit_offset, bit_width) = match ns.lookup(path).map(|o| &o.kind) {
            Some(ObjectKind::BufferField { source, bit_offset, bit_width }) => {
                (source.clone(), *bit_offset, *bit_width)
            }
            _ => return Err(exec_err(at, "not a buffer field")),
        };
        // Detached-источник живёт в самом объекте поля: пишем на месте,
        // соседние биты сохраняются.
        if let Place::Detached(_) = source {
            let obj = ns.lookup_mut(path)
                .ok_or_else(|| exec_err(at, "buffer field vanished"))?;
            if let ObjectKind::BufferField { source: Place::Detached(bytes), .. } = &mut obj.kind {
                if !write_bits(bytes, bit_offset, bit_width, value) {
                    return Err(exec_err(at, "buffer field past buffer end"));
                }
                return Ok(());
            }
            return Err(exec_err(at, "buffer field source changed"));
        }
        let mut bytes = self.buffer_field_bytes(ns, cur.as_deref_mut(), &source, at)?;
        if !write_bits(&mut bytes, bit_offset, bit_width, value) {
            return Err(exec_err(at, "buffer field past buffer end"));
        }
        // Тип источника сохраняем: String остаётся String, Buffer — Buffer.
        match (source, cur) {
            (place, Some(cur)) => {
                let current = self.get_place(ns, cur, &place, at)?;
                let new_value = if matches!(current, Value::String(_)) {
                    Value::String(bytes)
                } else {
                    Value::Buffer(bytes)
                };
                self.set_place(ns, cur, &place, new_value, at)
            }
            (place, None) => {
                let current = self.get_place_no_frame(ns, &place, at)?;
                let new_value = if matches!(current, Value::String(_)) {
                    Value::String(bytes)
                } else {
                    Value::Buffer(bytes)
                };
                self.set_place_no_frame(ns, &place, new_value, at)
            }
        }
    }

    fn field_params(&self, ns: &Namespace, path: &str, at: usize)
        -> Result<(u8, u64, u64, u64, u8, String), ExecError>
    {
        // (space, region_offset, bit_offset, bit_width, access, region_path)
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
                if *length > 0 && bit_offset + bit_width > length.checked_mul(8).unwrap_or(u64::MAX) {
                    return Err(exec_err(at, "field past region end"));
                }
                Ok((*space, *offset, bit_offset, bit_width, access, region))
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

    /// Целое из объекта `_BBN`/`_ADR`: Name-целое или метод без
    /// аргументов (read_name вызывает метод). `None` — объекта нет.
    fn scope_integer(
        &mut self,
        ns: &mut Namespace,
        scope: &str,
        name: &str,
        at: usize,
    ) -> Result<Option<u64>, ExecError> {
        let mut path = String::from(scope);
        if path.len() > 1 {
            path.push('.');
        }
        path.push_str(name);
        if ns.lookup(&path).is_none() {
            return Ok(None);
        }
        let value = self.read_name(ns, &path, at)?;
        value.as_integer().map(Some)
            .ok_or_else(|| exec_err(at, "_BBN/_ADR is not an integer"))
    }

    /// Bus/device/function для PCI_Config-региона (WP13.3.4):
    /// `_ADR` — у устройства региона (подъём только через Scope-
    /// placeholder-ы, не через чужое Device), `_BBN` — ближайший вверх
    /// по предкам, отсутствие `_BBN` означает шину 0. Регион прямо в
    /// scope хост-моста (`_BBN` в том же scope, `_ADR` нет) — само
    /// устройство моста 0.0. Без `_ADR` в остальных случаях — отказ,
    /// а не угаданное устройство.
    fn pci_bdf(
        &mut self,
        ns: &mut Namespace,
        region_path: &str,
        at: usize,
    ) -> Result<(u8, u8, u8), ExecError> {
        let device_scope = parent_path(region_path);
        // _ADR: scope региона и вверх через не-Device предков.
        let mut adr = None;
        let mut scope = device_scope.clone();
        loop {
            if let Some(value) = self.scope_integer(ns, &scope, "_ADR", at)? {
                adr = Some(value);
                break;
            }
            if scope == "\\" {
                break;
            }
            // Поднимаемся дальше, только если текущий scope — не Device:
            // у Device без _ADR регион не принадлежит предку-мосту.
            if matches!(ns.lookup(&scope).map(|o| &o.kind), Some(ObjectKind::Device)) {
                break;
            }
            scope = parent_path(&scope);
        }
        // _BBN: ближайший вверх от scope региона; нет — шина 0.
        let mut bbn = None;
        let mut bbn_scope = device_scope.clone();
        loop {
            if let Some(value) = self.scope_integer(ns, &bbn_scope, "_BBN", at)? {
                bbn = Some(value);
                break;
            }
            if bbn_scope == "\\" {
                break;
            }
            bbn_scope = parent_path(&bbn_scope);
        }
        let bus = bbn.unwrap_or(0);
        if bus > 0xFF {
            return Err(exec_err(at, "_BBN past 255"));
        }
        let (device, function) = match adr {
            Some(adr) => {
                let device = (adr >> 16) & 0xFFFF;
                let function = adr & 0xFFFF;
                if device > 31 || function > 7 {
                    return Err(exec_err(at, "_ADR device/function out of range"));
                }
                (device as u8, function as u8)
            }
            None if bbn.is_some() && bbn_scope == device_scope => (0, 0),
            None => return Err(exec_err(at, "PCI_Config region device has no _ADR")),
        };
        Ok((bus as u8, device, function))
    }

    /// Одна единица доступа поля: PCI_Config (space 2) — через
    /// `read_pci_config` с BDF региона, остальные пространства —
    /// обычный `read` (EmbeddedControl и пр. отказывает реализация io).
    fn unit_read(
        &mut self,
        ns: &mut Namespace,
        space: u8,
        region_path: &str,
        address: u64,
        width_bits: u32,
        at: usize,
    ) -> Result<u64, ExecError> {
        if space == 2 {
            let (bus, device, function) = self.pci_bdf(ns, region_path, at)?;
            let offset = pci_config_offset(address, width_bits, at)?;
            self.io.read_pci_config(bus, device, function, offset, width_bits)
        } else {
            self.io.read(space, address, width_bits)
        }
    }

    fn unit_write(
        &mut self,
        ns: &mut Namespace,
        space: u8,
        region_path: &str,
        address: u64,
        width_bits: u32,
        value: u64,
        at: usize,
    ) -> Result<(), ExecError> {
        if space == 2 {
            let (bus, device, function) = self.pci_bdf(ns, region_path, at)?;
            let offset = pci_config_offset(address, width_bits, at)?;
            self.io.write_pci_config(bus, device, function, offset, width_bits, value)
        } else {
            self.io.write(space, address, width_bits, value)
        }
    }

    fn read_field(&mut self, ns: &mut Namespace, path: &str, at: usize) -> Result<u64, ExecError> {
        let (space, offset, bit_offset, bit_width, access, region) =
            self.field_params(ns, path, at)?;
        let unit = u64::from(Self::access_bits(access, bit_width)?);
        let mut result = 0u64;
        let mut done = 0u64;
        while done < bit_width {
            let pos = bit_offset + done;
            let unit_index = pos / unit;
            let shift = pos % unit;
            let take = (unit - shift).min(bit_width - done);
            let addr = offset + unit_index * (unit / 8);
            let raw = self.unit_read(ns, space, &region, addr, unit as u32, at)?;
            let mask = if take == 64 { u64::MAX } else { (1u64 << take) - 1 };
            result |= ((raw >> shift) & mask) << done;
            done += take;
        }
        Ok(result)
    }

    fn write_field(&mut self, ns: &mut Namespace, path: &str, value: u64, at: usize) -> Result<(), ExecError> {
        let (space, offset, bit_offset, bit_width, access, region) =
            self.field_params(ns, path, at)?;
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
                self.unit_write(ns, space, &region, addr, unit as u32, field_bits, at)?;
            } else {
                // Preserve: read-modify-write единицы доступа.
                let raw = self.unit_read(ns, space, &region, addr, unit as u32, at)?;
                let merged = (raw & !(mask << shift)) | (field_bits << shift);
                self.unit_write(ns, space, &region, addr, unit as u32, merged, at)?;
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
                if length > 0 && bit_offset + bit_width > length.checked_mul(8).unwrap_or(u64::MAX) {
                    return Err(exec_err(at, "field past region end"));
                }
                // Выбор банка — перед каждым доступом: другой код мог
                // переключить bank-регистр между операциями.
                self.write_field(ns, &bank, bank_value, at)?;
                Ok((IndirectSource::Region { space, offset, region }, bit_offset, bit_width, access))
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
            IndirectSource::Region { space, offset, region } => {
                self.unit_read(ns, *space, region, offset + unit_index * (unit / 8), unit as u32, at)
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
            IndirectSource::Region { space, offset, region } => {
                self.unit_write(ns, *space, region, offset + unit_index * (unit / 8), unit as u32, value, at)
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

    /// Match (WP13.3.4): индекс первого элемента пакета от StartIndex,
    /// удовлетворяющего обоим условиям, или Ones, если такого нет.
    /// MatchOpcode: 0=MTR (всегда истина), 1=MEQ, 2=MLE, 3=MLT,
    /// 4=MGE, 5=MGT. Сравниваются целые численно, строки/буферы —
    /// лексикографически по байтам; разные типы не равны и не
    /// упорядочены (кроме MTR). Элемент-ссылка разыменовывается.
    fn eval_match(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        at: usize,
    ) -> Result<Value, ExecError> {
        let search = self.eval(ns, cur)?;
        let items = match search {
            Value::Package(items) => items,
            _ => return Err(exec_err(at, "match search object is not a package")),
        };
        let opcode1 = self.take_byte(ns, cur)?;
        let operand1 = self.eval(ns, cur)?;
        let opcode2 = self.take_byte(ns, cur)?;
        let operand2 = self.eval(ns, cur)?;
        if opcode1 > 5 || opcode2 > 5 {
            return Err(exec_err(at, "match opcode out of range"));
        }
        let start = self.eval_int(ns, cur)?;
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        for (index, item) in items.iter().enumerate().skip(start) {
            let item = match item {
                Value::Reference(path) if path.starts_with('\\') => {
                    self.read_name_cur(ns, cur, path, at)?
                }
                other => other.clone(),
            };
            if match_condition(opcode1, &item, &operand1)
                && match_condition(opcode2, &item, &operand2)
            {
                return Ok(Value::Integer(index as u64));
            }
        }
        Ok(Value::Integer(u64::MAX))
    }

    /// Источник буфера для Create*Field: место хранения, если терм его
    /// задаёт (Name/Local/Arg/DerefOf/Index), иначе detached-копия
    /// значения выражения. Имя метода — вызов, а не место.
    fn parse_buffer_source(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        at: usize,
    ) -> Result<Place, ExecError> {
        match self.byte(ns, cur)? {
            0x60..=0x6E | 0x83 | 0x88 => self.parse_place(ns, cur),
            b if b == 0x5C || b == 0x5E || b == 0x2E || b == 0x2F || valid_name_char(b, true) => {
                let saved = cur.pos;
                let name = self.name_string(ns, cur)?;
                let path = self.resolve(ns, cur, &name);
                let resolved = Self::resolve_alias(ns, &path);
                if matches!(
                    ns.lookup(&resolved).map(|o| &o.kind),
                    Some(ObjectKind::Method { .. } | ObjectKind::BuiltinMethod { .. })
                ) {
                    cur.pos = saved;
                    let value = self.eval(ns, cur)?;
                    detached_buffer(value, at)
                } else {
                    Ok(Place::Name(path))
                }
            }
            _ => {
                let value = self.eval(ns, cur)?;
                detached_buffer(value, at)
            }
        }
    }

    /// CreateField/CreateBitField/CreateByteField/CreateWordField/
    /// CreateDWordField (WP13.3.4): определяет объект BufferField в
    /// текущем scope. `variable_width` — CreateField (NumBits операндом
    /// после BitIndex), иначе ширина задана опкодом, а индекс байтовый
    /// (`byte_index`) или битовый (CreateBitField). Источник обязан
    /// быть буфером/строкой, поле обязано влезать в него целиком и
    /// быть шириной 1..=64 бит — иначе отказ, а не усечённое поле.
    /// Повторное создание того же имени перепривязывает поле (метод,
    /// вызываемый многократно, создаёт поле заново каждый раз).
    fn create_buffer_field(
        &mut self,
        ns: &mut Namespace,
        cur: &mut Cursor,
        at: usize,
        fixed_width: u64,
        byte_index: bool,
        variable_width: bool,
    ) -> Result<Value, ExecError> {
        let source = self.parse_buffer_source(ns, cur, at)?;
        let index = self.eval_int(ns, cur)?;
        let bit_width = if variable_width {
            self.eval_int(ns, cur)?
        } else {
            fixed_width
        };
        let bit_offset = if byte_index {
            index.checked_mul(8)
                .ok_or_else(|| exec_err(at, "buffer field offset overflow"))?
        } else {
            index
        };
        if bit_width == 0 || bit_width > 64 {
            return Err(exec_err(at, "buffer field width unsupported"));
        }
        let bytes = self.buffer_field_bytes(ns, Some(cur), &source, at)?;
        let total_bits = (bytes.len() as u64).checked_mul(8)
            .ok_or_else(|| exec_err(at, "buffer too large"))?;
        if bit_offset.checked_add(bit_width).is_none_or(|end| end > total_bits) {
            return Err(exec_err(at, "buffer field past buffer end"));
        }
        let name = self.name_string(ns, cur)?;
        if name.is_empty() {
            return Err(exec_err(at, "empty buffer field name"));
        }
        let scope = cur.scope.clone();
        let mut parser = Parser {
            ns,
            table: cur.table,
            pos: cur.pos,
            end: cur.end,
            io: None,
            last_if_taken: None,
            data_depth: 0,
        };
        parser.define(
            &scope,
            &name,
            ObjectKind::BufferField { source, bit_offset, bit_width },
        )?;
        Ok(Value::Integer(0))
    }

    fn eval(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Value, ExecError> {
        // Вложенность выражений ограничена: кривая таблица с тысячей
        // вложенных Add не должна переполнять стек ядра.
        if self.expr_depth > 32 {
            return Err(exec_err(cur.pos, "AML expression nesting too deep"));
        }
        self.expr_depth += 1;
        let result = self.eval_inner(ns, cur);
        self.expr_depth -= 1;
        result
    }

    fn eval_inner(&mut self, ns: &mut Namespace, cur: &mut Cursor) -> Result<Value, ExecError> {
        self.step(cur.pos)?;
        let at = cur.pos;
        let op = self.byte(ns, cur)?;
        match op {
            // Литералы и данные — тот же разбор, что при загрузке.
            0x00 | 0x01 | 0xFF | 0x0A | 0x0B | 0x0C | 0x0E | 0x0D | 0x11 | 0x12 | 0x13 => {
                let scope = cur.scope.clone();
                let mut parser = Parser {
                    ns, table: cur.table, pos: cur.pos, end: cur.end,
                    io: None, last_if_taken: None, data_depth: 0,
                };
                let value = parser.data_object(&scope, cur.end)?;
                cur.pos = parser.pos;
                Ok(value)
            }
            0x60..=0x67 => {
                if !cur.in_method {
                    return Err(exec_err(at, "local outside method"));
                }
                cur.pos += 1;
                Ok(cur.locals[usize::from(op - 0x60)].clone())
            }
            0x68..=0x6E => {
                if !cur.in_method {
                    return Err(exec_err(at, "arg outside method"));
                }
                cur.pos += 1;
                Ok(cur.args[usize::from(op - 0x68)].clone())
            }
            // Структурные термы внутри метода (Name/Scope/Device/Method/
            // External/Alias): определяет объект namespace.
            0x06 | 0x08 | 0x10 | 0x14 | 0x15 => {
                let scope = cur.scope.clone();
                let mut parser = Parser {
                    ns, table: cur.table, pos: cur.pos, end: cur.end,
                    io: Some(&mut *self.io), last_if_taken: None, data_depth: 0,
                };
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
                    Target::Place(Place::Name(path)) => Ok(Value::Reference(path)),
                    Target::Place(Place::Local(i)) => {
                        Ok(Value::Reference(alloc::format!("Local{i}")))
                    }
                    Target::Place(Place::Arg(i)) => {
                        Ok(Value::Reference(alloc::format!("Arg{i}")))
                    }
                    Target::Place(Place::Index(..)) => {
                        Err(exec_err(at, "ref of index unsupported"))
                    }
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
                    Target::Place(place) => {
                        let place = place.clone();
                        self.get_place(ns, cur, &place, at)?.as_integer()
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
                    Value::Reference(path) if path.starts_with('\\') => {
                        self.read_name_cur(ns, cur, &path, at)
                    }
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
                // (запись через Index — Target::Place(Index) в Store).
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
            0x89 => {
                // Match SearchPkg MatchOpcode Operand MatchOpcode
                // Operand StartIndex (WP13.3.4).
                cur.pos += 1;
                self.eval_match(ns, cur, at)
            }
            // CreateDWordField/CreateWordField/CreateByteField/
            // CreateBitField SourceBuffer Index Name (WP13.3.4):
            // Index — байтовый, кроме CreateBitField (битовый).
            0x8A | 0x8B | 0x8C | 0x8D => {
                cur.pos += 1;
                let (bit_width, byte_index) = match op {
                    0x8A => (32, true),
                    0x8B => (16, true),
                    0x8C => (8, true),
                    _ => (1, false),
                };
                self.create_buffer_field(ns, cur, at, bit_width, byte_index, false)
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
                    Some(
                        ObjectKind::Method { arg_count, .. }
                        | ObjectKind::BuiltinMethod { arg_count },
                    ) => {
                        let mut args = Vec::new();
                        for _ in 0..arg_count {
                            args.push(self.eval(ns, cur)?);
                        }
                        self.call(ns, &path, &args)
                    }
                    Some(ObjectKind::Alias(target)) => {
                        // Alias на метод: аргументы следуют за именем.
                        match ns.lookup(&target).map(|o| o.kind.clone()) {
                            Some(
                                ObjectKind::Method { arg_count, .. }
                                | ObjectKind::BuiltinMethod { arg_count },
                            ) => {
                                let mut args = Vec::new();
                                for _ in 0..arg_count {
                                    args.push(self.eval(ns, cur)?);
                                }
                                self.call(ns, &target, &args)
                            }
                            _ => self.read_name_cur(ns, cur, &path, at),
                        }
                    }
                    Some(_) => self.read_name_cur(ns, cur, &path, at),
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
                let mut parser = Parser {
                    ns, table: cur.table, pos: cur.pos, end: cur.end,
                    io: Some(&mut *self.io), last_if_taken: None, data_depth: 0,
                };
                parser.parse_term(cur.end, &scope, 0)?;
                cur.pos = parser.pos;
                Ok(Value::Integer(0))
            }
            0x13 => {
                // CreateField SourceBuffer BitIndex NumBits Name
                // (WP13.3.4): ширина — операнд, а не константа опкода.
                self.create_buffer_field(ns, cur, at, 0, false, true)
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

/// Читает `width` бит (1..=64) с битового смещения, little-endian по
/// байтам буфера. `None` — поле выходит за конец буфера.
fn read_bits(bytes: &[u8], bit_offset: u64, width: u64) -> Option<u64> {
    if width == 0 || width > 64 {
        return None;
    }
    let end = bit_offset.checked_add(width)?;
    if end > (bytes.len() as u64).checked_mul(8)? {
        return None;
    }
    let mut result = 0u64;
    for i in 0..width {
        let pos = bit_offset + i;
        let bit = (bytes[(pos / 8) as usize] >> (pos % 8)) & 1;
        result |= u64::from(bit) << i;
    }
    Some(result)
}

/// Пишет младшие `width` бит значения в буфер, соседние биты сохраняет.
/// `false` — поле выходит за конец буфера (буфер не тронут: проверка
/// границ до записи).
fn write_bits(bytes: &mut [u8], bit_offset: u64, width: u64, value: u64) -> bool {
    if width == 0 || width > 64 {
        return false;
    }
    let Some(end) = bit_offset.checked_add(width) else { return false };
    if end > (bytes.len() as u64).saturating_mul(8) {
        return false;
    }
    for i in 0..width {
        let pos = bit_offset + i;
        let byte = &mut bytes[(pos / 8) as usize];
        let mask = 1u8 << (pos % 8);
        if (value >> i) & 1 == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
    true
}

/// Условие Match: элемент пакета против операнда (WP13.3.4).
fn match_condition(opcode: u8, item: &Value, operand: &Value) -> bool {
    use core::cmp::Ordering;
    if opcode == 0 {
        return true; // MTR
    }
    let ordering = match (item, operand) {
        (Value::Integer(a), Value::Integer(b)) => a.cmp(b),
        (Value::String(a), Value::String(b)) => a.cmp(b),
        (Value::Buffer(a), Value::Buffer(b)) => a.cmp(b),
        _ => return false,
    };
    match opcode {
        1 => ordering == Ordering::Equal,   // MEQ
        2 => ordering != Ordering::Greater, // MLE
        3 => ordering == Ordering::Less,    // MLT
        4 => ordering != Ordering::Less,    // MGE
        5 => ordering == Ordering::Greater, // MGT
        _ => false,
    }
}

/// Буфер из выражения без места хранения — detached-источник поля.
fn detached_buffer(value: Value, at: usize) -> Result<Place, ExecError> {
    match value {
        Value::Buffer(bytes) | Value::String(bytes) => Ok(Place::Detached(bytes)),
        _ => Err(exec_err(at, "buffer field source is not a buffer")),
    }
}

/// Смещение единицы доступа в PCI config space: целиком внутри
/// 4096 байт PCIe-конфигурации (ядро на CF8/CFC дополнительно
/// отказывает за пределами 256).
fn pci_config_offset(address: u64, width_bits: u32, at: usize) -> Result<u16, ExecError> {
    let bytes = u64::from(width_bits / 8);
    if width_bits % 8 != 0 || address.checked_add(bytes).is_none_or(|end| end > 4096) {
        return Err(exec_err(at, "PCI_Config offset past config space"));
    }
    Ok(address as u16)
}
