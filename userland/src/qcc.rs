//! WP11.7.3: мини-компилятор `qcc` — маленький язык уровня «C без
//! препроцессора» в ассемблер для `qasm` (текст `.s` — проверяемый
//! промежуточный результат цепочки qcc → qasm → ELF внутри QAH).
//!
//! Честно: это не C и не Rust, совместимость с чужим кодом не
//! обещается. Цель — писать приложения QAH внутри QAH. Язык: функции
//! (до 6 параметров, рекурсия, прототипы), типы `i64`/`u64`/`u8`/
//! `void`, указатели любого уровня, массивы (глобальные и локальные,
//! инициализация списком и строкой), `if`/`while`/`do`/`for`,
//! `break`/`continue`, тернарный оператор, строковые и символьные
//! литералы, `sizeof`, приведения типов. Препроцессора нет (`#` —
//! ошибка), структур, вещественных чисел, указателей на функции и
//! вариативных функций нет.
//!
//! Runtime на ассемблере дописывается в каждый выходной `.s`:
//! `print_str`/`eprint_str`/`print_i64`/`print_u64`/`print_char`,
//! `strlen`, `read_file`, `open_read`/`read_fd`/`write_fd`/`close_fd`,
//! `memcpy`/`memset`, `exit`; `main` получает `argc`/`argv` в
//! `rdi`/`rsi` по соглашению entry QAH. Умножение и деление в
//! подмножестве `qasm` отсутствуют как инструкции, поэтому runtime
//! считает их программно (сдвиги и вычитание); деление на ноль —
//! определённая ошибка: сообщение в stderr и exit 101, а не UB.
//!
//! Модуль чистый (без syscall): вход — текст исходника, выход —
//! текст `.s` или ошибка с номером строки; тот же код проверяют
//! хост-тесты (`tools/wp1173_qcc_test.rs`), а ring-3 обёртка —
//! `userland/src/bin/qcc.rs`. Спецификация языка —
//! `docs/qcc-language.md`, пример в образе — `/docs/qcc-wc.qc`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Пределы компилятора: превышение — честная ошибка со строкой, а не
/// усечение и не переполнение стека самого компилятора в ring 3.
pub const MAX_PARAMS: usize = 6;
const MAX_DEPTH: usize = 128;
const MAX_CHAIN: usize = 128;
const MAX_IDENT: usize = 64;
const MAX_STRING: usize = 64 * 1024;
const MAX_ARRAY_BYTES: u64 = 512 * 1024;
const MAX_LOCAL_ARRAY_BYTES: u64 = 128 * 1024;
const MAX_FRAME: i64 = 256 * 1024;
const MAX_SECTION_BYTES: u64 = 1_000_000;

/// Ошибка компиляции с номером строки исходника (1-based).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Error {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

fn err<T>(line: usize, message: impl Into<String>) -> Result<T, Error> {
    Err(Error {
        line,
        message: message.into(),
    })
}

/// Тип языка. Массив — не отдельный тип значения: переменная-массив
/// хранит тип элемента и длину рядом (см. `GlobalInfo`/`LocalInfo`),
/// в выражении массив распадается (decay) в указатель на элемент.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Type {
    Void,
    I64,
    U64,
    U8,
    Ptr(Box<Type>),
}

impl Type {
    fn ptr(inner: Type) -> Type {
        Type::Ptr(Box::new(inner))
    }
    fn is_numeric(&self) -> bool {
        matches!(self, Type::I64 | Type::U64 | Type::U8)
    }
    fn is_pointer(&self) -> bool {
        matches!(self, Type::Ptr(_))
    }
    fn pointee(&self) -> Option<&Type> {
        match self {
            Type::Ptr(inner) => Some(inner),
            _ => None,
        }
    }
    /// Размер значения в памяти: `u8` — 1 байт, остальное — 8.
    /// `void` размера не имеет (0; `sizeof(void)` — ошибка выше).
    fn size(&self) -> u64 {
        match self {
            Type::Void => 0,
            Type::U8 => 1,
            _ => 8,
        }
    }
    /// Размер элемента при адресной арифметике: `void*` шагает по
    /// байтам, остальные указатели — по размеру указываемого типа.
    fn elem_size(&self) -> u64 {
        match self.pointee() {
            Some(Type::Void) | None => 1,
            Some(inner) => inner.size(),
        }
    }
    fn name(&self) -> String {
        match self {
            Type::Void => String::from("void"),
            Type::I64 => String::from("i64"),
            Type::U64 => String::from("u64"),
            Type::U8 => String::from("u8"),
            Type::Ptr(inner) => format!("{}*", inner.name()),
        }
    }
    /// Числовой тип после обычных продвижений: `u8` становится `i64`.
    fn promoted(&self) -> Type {
        if *self == Type::U8 {
            Type::I64
        } else {
            self.clone()
        }
    }
}

fn common_numeric(a: &Type, b: &Type) -> Type {
    if *a == Type::U64 || *b == Type::U64 {
        Type::U64
    } else {
        Type::I64
    }
}

fn u8_ptr() -> Type {
    Type::ptr(Type::U8)
}

// ─── Лексер ────────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Int(u64),
    Str(Vec<u8>),
    Sym(&'static str),
    Eof,
}

#[derive(Clone, Debug)]
struct Token {
    tok: Tok,
    line: usize,
}

const KEYWORDS: &[&str] = &[
    "i64", "u64", "u8", "void", "if", "else", "while", "for", "do", "return", "break",
    "continue", "sizeof",
];

fn is_keyword(name: &str) -> bool {
    KEYWORDS.contains(&name)
}

fn escape_byte(src: &[u8], i: &mut usize, line: usize) -> Result<u8, Error> {
    // src[*i] — символ после обратного слэша.
    let Some(&c) = src.get(*i) else {
        return err(line, "unterminated escape sequence");
    };
    *i += 1;
    Ok(match c {
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'0' => 0,
        b'\\' => b'\\',
        b'"' => b'"',
        b'\'' => b'\'',
        b'x' => {
            let mut value: u32 = 0;
            for _ in 0..2 {
                let Some(&h) = src.get(*i) else {
                    return err(line, "bad \\x escape: two hex digits expected");
                };
                let Some(digit) = (h as char).to_digit(16) else {
                    return err(line, "bad \\x escape: two hex digits expected");
                };
                value = value * 16 + digit;
                *i += 1;
            }
            value as u8
        }
        _ => return err(line, format!("unknown escape '\\{}'", c as char)),
    })
}

fn lex(src: &str) -> Result<Vec<Token>, Error> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'#' => {
                return err(
                    line,
                    "preprocessor directives are not supported (qcc has no preprocessor)",
                );
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let start_line = line;
                i += 2;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        line += 1;
                        i += 1;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        i += 2;
                        closed = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return err(start_line, "unterminated block comment");
                }
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let mut out = Vec::new();
                loop {
                    let Some(&b) = bytes.get(i) else {
                        return err(start_line, "unterminated string literal");
                    };
                    match b {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\n' => return err(start_line, "unterminated string literal"),
                        b'\\' => {
                            i += 1;
                            out.push(escape_byte(bytes, &mut i, start_line)?);
                        }
                        _ => {
                            out.push(b);
                            i += 1;
                        }
                    }
                    if out.len() > MAX_STRING {
                        return err(start_line, "string literal too long");
                    }
                }
                tokens.push(Token {
                    tok: Tok::Str(out),
                    line: start_line,
                });
            }
            b'\'' => {
                let start_line = line;
                i += 1;
                let value = match bytes.get(i) {
                    Some(b'\\') => {
                        i += 1;
                        escape_byte(bytes, &mut i, start_line)?
                    }
                    Some(&b) if b != b'\'' && b != b'\n' && b < 0x80 => {
                        i += 1;
                        b
                    }
                    _ => return err(start_line, "bad character literal"),
                };
                if bytes.get(i) != Some(&b'\'') {
                    return err(
                        start_line,
                        "character literal must be a single byte, e.g. 'a'",
                    );
                }
                i += 1;
                tokens.push(Token {
                    tok: Tok::Int(u64::from(value)),
                    line: start_line,
                });
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                    i += 1;
                }
                let text = &src[start..i];
                let (digits, radix) = if let Some(hex) = text
                    .strip_prefix("0x")
                    .or_else(|| text.strip_prefix("0X"))
                {
                    (hex, 16)
                } else if let Some(bin) = text
                    .strip_prefix("0b")
                    .or_else(|| text.strip_prefix("0B"))
                {
                    (bin, 2)
                } else {
                    (text, 10)
                };
                if digits.is_empty() {
                    return err(line, format!("bad integer literal '{text}'"));
                }
                match u64::from_str_radix(digits, radix) {
                    Ok(value) => tokens.push(Token {
                        tok: Tok::Int(value),
                        line,
                    }),
                    Err(_) => {
                        return err(
                            line,
                            format!("integer literal '{text}' is out of range"),
                        );
                    }
                }
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let name = &src[start..i];
                if name.len() > MAX_IDENT {
                    return err(line, "identifier too long");
                }
                tokens.push(Token {
                    tok: Tok::Ident(String::from(name)),
                    line,
                });
            }
            _ => {
                const SYMBOLS: &[&str] = &[
                    "<<=", ">>=", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
                    "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "+", "-", "*", "/", "%",
                    "&", "|", "^", "~", "!", "<", ">", "=", "(", ")", "{", "}", "[", "]", ";",
                    ",", "?", ":",
                ];
                let rest = &src[i..];
                match SYMBOLS.iter().find(|sym| rest.starts_with(**sym)) {
                    Some(sym) => {
                        tokens.push(Token {
                            tok: Tok::Sym(sym),
                            line,
                        });
                        i += sym.len();
                    }
                    None => {
                        return err(
                            line,
                            format!("unexpected character '{}'", c as char),
                        );
                    }
                }
            }
        }
    }
    tokens.push(Token {
        tok: Tok::Eof,
        line,
    });
    Ok(tokens)
}

// ─── AST ───────────────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
enum Init {
    Expr(Expr),
    List(Vec<Expr>),
}

#[derive(Clone, Debug)]
struct Declarator {
    name: String,
    ty: Type,
    /// `Some(len)` — массив из `len` элементов типа `ty`.
    array: Option<u64>,
    init: Option<Init>,
    /// Смещение локальной переменной от `rbp` (назначает проход
    /// перед кодогенерацией; для глобальных не используется).
    offset: i64,
    line: usize,
}

#[derive(Clone, Debug)]
struct Function {
    name: String,
    ret: Type,
    params: Vec<(Type, Option<String>, usize)>,
    body: Option<Vec<Stmt>>,
    line: usize,
}

#[derive(Clone, Debug, Default)]
struct Program {
    globals: Vec<Declarator>,
    functions: Vec<Function>,
}

#[derive(Clone, Debug)]
struct Stmt {
    line: usize,
    kind: StmtKind,
}

#[derive(Clone, Debug)]
enum StmtKind {
    Block(Vec<Stmt>),
    Decl(Vec<Declarator>),
    If {
        cond: Expr,
        then: Box<Stmt>,
        els: Option<Box<Stmt>>,
    },
    While {
        cond: Expr,
        body: Box<Stmt>,
    },
    DoWhile {
        body: Box<Stmt>,
        cond: Expr,
    },
    For {
        init: Option<Box<Stmt>>,
        cond: Option<Expr>,
        step: Option<Expr>,
        body: Box<Stmt>,
    },
    Return(Option<Expr>),
    Break,
    Continue,
    Expr(Expr),
    Empty,
}

#[derive(Clone, Debug)]
struct Expr {
    line: usize,
    kind: ExprKind,
}

#[derive(Clone, Debug)]
enum ExprKind {
    Int(u64),
    Str(Vec<u8>),
    Ident(String),
    Call(Box<Expr>, Vec<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Unary(&'static str, Box<Expr>),
    Postfix(&'static str, Box<Expr>),
    Binary(&'static str, Box<Expr>, Box<Expr>),
    Assign(&'static str, Box<Expr>, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Cast(Type, Box<Expr>),
    SizeofType(Type, Option<u64>),
    SizeofExpr(Box<Expr>),
}

// ─── Парсер ────────────────────────────────────────────────────────────────

enum ArraySpec {
    None,
    Sized(Expr),
    Unsized,
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }
    fn line(&self) -> usize {
        self.peek().line
    }
    fn bump(&mut self) -> Token {
        let token = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        token
    }
    fn at_sym(&self, sym: &str) -> bool {
        matches!(&self.peek().tok, Tok::Sym(s) if *s == sym)
    }
    fn accept_sym(&mut self, sym: &str) -> bool {
        if self.at_sym(sym) {
            self.bump();
            true
        } else {
            false
        }
    }
    fn expect_sym(&mut self, sym: &str) -> Result<(), Error> {
        if self.accept_sym(sym) {
            Ok(())
        } else {
            err(self.line(), format!("expected '{sym}'"))
        }
    }
    fn at_ident(&self, name: &str) -> bool {
        matches!(&self.peek().tok, Tok::Ident(n) if n == name)
    }
    fn at_type_start(&self) -> bool {
        matches!(&self.peek().tok, Tok::Ident(n)
            if matches!(n.as_str(), "i64" | "u64" | "u8" | "void"))
    }
    fn expect_name(&mut self, what: &str) -> Result<String, Error> {
        match self.bump().tok {
            Tok::Ident(name) if !is_keyword(&name) => Ok(name),
            Tok::Ident(name) => err(self.line(), format!("'{name}' is a keyword, not a {what} name")),
            _ => err(self.line(), format!("expected a {what} name")),
        }
    }
    fn enter(&mut self, line: usize) -> Result<(), Error> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err(line, "nesting too deep");
        }
        Ok(())
    }
    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn parse_base_type(&mut self) -> Result<Type, Error> {
        let line = self.line();
        match self.bump().tok {
            Tok::Ident(name) => match name.as_str() {
                "i64" => Ok(Type::I64),
                "u64" => Ok(Type::U64),
                "u8" => Ok(Type::U8),
                "void" => Ok(Type::Void),
                "int" | "char" | "long" | "short" | "float" | "double" | "unsigned"
                | "signed" | "const" | "static" | "struct" | "bool" => err(
                    line,
                    format!(
                        "type '{name}' is not supported in qcc; use i64, u64, u8 or void"
                    ),
                ),
                _ => err(line, format!("expected a type, got '{name}'")),
            },
            _ => err(line, "expected a type (i64, u64, u8 or void)"),
        }
    }

    /// Звёздочки указателя после базового типа.
    fn parse_stars(&mut self, mut ty: Type) -> Result<Type, Error> {
        let mut stars = 0;
        while self.accept_sym("*") {
            stars += 1;
            if stars > 8 {
                return err(self.line(), "pointer nesting too deep");
            }
            ty = Type::ptr(ty);
        }
        Ok(ty)
    }

    fn parse_type(&mut self) -> Result<Type, Error> {
        let base = self.parse_base_type()?;
        self.parse_stars(base)
    }

    /// Один декларатор после базового типа: `*name`, `name[N]`,
    /// `name = init`, `name[N] = { ... }`, `name[] = "..."`.
    fn parse_declarator(&mut self, base: Type) -> Result<Declarator, Error> {
        let line = self.line();
        let ty = self.parse_stars(base)?;
        let name = self.expect_name("variable")?;
        let mut array = ArraySpec::None;
        if self.accept_sym("[") {
            if self.accept_sym("]") {
                array = ArraySpec::Unsized;
            } else {
                let size = self.parse_expr()?;
                self.expect_sym("]")?;
                array = ArraySpec::Sized(size);
            }
        }
        let mut init = None;
        if self.accept_sym("=") {
            if self.accept_sym("{") {
                let mut items = Vec::new();
                if !self.at_sym("}") {
                    loop {
                        items.push(self.parse_assign()?);
                        if !self.accept_sym(",") {
                            break;
                        }
                        if self.at_sym("}") {
                            break;
                        }
                    }
                }
                self.expect_sym("}")?;
                init = Some(Init::List(items));
            } else {
                init = Some(Init::Expr(self.parse_assign()?));
            }
        }
        let array = resolve_array(array, &init, line)?;
        if let Some(len) = array {
            if len * ty.size().max(1) > MAX_ARRAY_BYTES {
                return err(line, "array too large");
            }
        }
        if ty == Type::Void && array.is_none() {
            return err(line, format!("variable '{name}' cannot have type void"));
        }
        if array.is_some() && ty == Type::Void {
            return err(line, format!("array '{name}' cannot have element type void"));
        }
        Ok(Declarator {
            name,
            ty,
            array,
            init,
            offset: 0,
            line,
        })
    }

    /// Список деклараторов одного базового типа до `;` (точку с
    /// запятой съедает вызывающий).
    fn parse_declarators(&mut self, base: Type) -> Result<Vec<Declarator>, Error> {
        let mut out = vec![self.parse_declarator(base.clone())?];
        while self.accept_sym(",") {
            out.push(self.parse_declarator(base.clone())?);
        }
        Ok(out)
    }

    fn parse_params(&mut self) -> Result<Vec<(Type, Option<String>, usize)>, Error> {
        self.expect_sym("(")?;
        let mut params = Vec::new();
        if self.accept_sym(")") {
            return Ok(params);
        }
        if self.at_ident("void") {
            // `void` один — пустой список; `void*` — параметр.
            let save = self.pos;
            self.bump();
            if self.accept_sym(")") {
                return Ok(params);
            }
            self.pos = save;
        }
        loop {
            let line = self.line();
            let ty = self.parse_type()?;
            if ty == Type::Void {
                return err(line, "parameter cannot have type void");
            }
            let name = match &self.peek().tok {
                Tok::Ident(n) if !is_keyword(n) => Some(self.expect_name("parameter")?),
                _ => None,
            };
            if self.at_sym("[") {
                return err(
                    line,
                    "array parameters are not supported; pass a pointer instead",
                );
            }
            params.push((ty, name, line));
            if params.len() > MAX_PARAMS {
                return err(line, format!("too many parameters (max {MAX_PARAMS})"));
            }
            if !self.accept_sym(",") {
                break;
            }
        }
        self.expect_sym(")")?;
        Ok(params)
    }

    fn parse_program(&mut self) -> Result<Program, Error> {
        let mut program = Program::default();
        while !matches!(self.peek().tok, Tok::Eof) {
            let line = self.line();
            let base = self.parse_base_type()?;
            // Первый декларатор может оказаться функцией: тип, имя, '('.
            let save = self.pos;
            let ty = self.parse_stars(base.clone())?;
            let name = self.expect_name("function or variable")?;
            if self.at_sym("(") {
                let params = self.parse_params()?;
                if self.accept_sym(";") {
                    program.functions.push(Function {
                        name,
                        ret: ty,
                        params,
                        body: None,
                        line,
                    });
                } else {
                    let body = self.parse_block()?;
                    program.functions.push(Function {
                        name,
                        ret: ty,
                        params,
                        body: Some(body),
                        line,
                    });
                }
                continue;
            }
            // Не функция: откатываемся и разбираем деклараторы целиком.
            self.pos = save;
            let decls = self.parse_declarators(base)?;
            self.expect_sym(";")?;
            program.globals.extend(decls);
        }
        Ok(program)
    }

    /// `{ stmt* }` — тело функции или блок; возвращает операторы.
    fn parse_block(&mut self) -> Result<Vec<Stmt>, Error> {
        let line = self.line();
        self.enter(line)?;
        self.expect_sym("{")?;
        let mut stmts = Vec::new();
        while !self.at_sym("}") {
            if matches!(self.peek().tok, Tok::Eof) {
                return err(line, "unterminated block: expected '}'");
            }
            stmts.push(self.parse_stmt()?);
        }
        self.expect_sym("}")?;
        self.leave();
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, Error> {
        let line = self.line();
        self.enter(line)?;
        let stmt = self.parse_stmt_inner(line)?;
        self.leave();
        Ok(stmt)
    }

    fn parse_stmt_inner(&mut self, line: usize) -> Result<Stmt, Error> {
        if self.at_sym("{") {
            let stmts = self.parse_block()?;
            return Ok(Stmt {
                line,
                kind: StmtKind::Block(stmts),
            });
        }
        if self.accept_sym(";") {
            return Ok(Stmt {
                line,
                kind: StmtKind::Empty,
            });
        }
        if self.at_type_start() {
            let base = self.parse_base_type()?;
            let decls = self.parse_declarators(base)?;
            self.expect_sym(";")?;
            return Ok(Stmt {
                line,
                kind: StmtKind::Decl(decls),
            });
        }
        if self.at_ident("if") {
            self.bump();
            self.expect_sym("(")?;
            let cond = self.parse_expr()?;
            self.expect_sym(")")?;
            let then = Box::new(self.parse_stmt()?);
            let els = if self.at_ident("else") {
                self.bump();
                Some(Box::new(self.parse_stmt()?))
            } else {
                None
            };
            return Ok(Stmt {
                line,
                kind: StmtKind::If { cond, then, els },
            });
        }
        if self.at_ident("while") {
            self.bump();
            self.expect_sym("(")?;
            let cond = self.parse_expr()?;
            self.expect_sym(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt {
                line,
                kind: StmtKind::While { cond, body },
            });
        }
        if self.at_ident("do") {
            self.bump();
            let body = Box::new(self.parse_stmt()?);
            if !self.at_ident("while") {
                return err(self.line(), "expected 'while' after do-block");
            }
            self.bump();
            self.expect_sym("(")?;
            let cond = self.parse_expr()?;
            self.expect_sym(")")?;
            self.expect_sym(";")?;
            return Ok(Stmt {
                line,
                kind: StmtKind::DoWhile { body, cond },
            });
        }
        if self.at_ident("for") {
            self.bump();
            self.expect_sym("(")?;
            let init = if self.accept_sym(";") {
                None
            } else if self.at_type_start() {
                let base = self.parse_base_type()?;
                let decls = self.parse_declarators(base)?;
                self.expect_sym(";")?;
                Some(Box::new(Stmt {
                    line,
                    kind: StmtKind::Decl(decls),
                }))
            } else {
                let expr = self.parse_expr()?;
                self.expect_sym(";")?;
                Some(Box::new(Stmt {
                    line,
                    kind: StmtKind::Expr(expr),
                }))
            };
            let cond = if self.at_sym(";") {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect_sym(";")?;
            let step = if self.at_sym(")") {
                None
            } else {
                Some(self.parse_expr()?)
            };
            self.expect_sym(")")?;
            let body = Box::new(self.parse_stmt()?);
            return Ok(Stmt {
                line,
                kind: StmtKind::For {
                    init,
                    cond,
                    step,
                    body,
                },
            });
        }
        if self.at_ident("return") {
            self.bump();
            if self.accept_sym(";") {
                return Ok(Stmt {
                    line,
                    kind: StmtKind::Return(None),
                });
            }
            let expr = self.parse_expr()?;
            self.expect_sym(";")?;
            return Ok(Stmt {
                line,
                kind: StmtKind::Return(Some(expr)),
            });
        }
        if self.at_ident("break") {
            self.bump();
            self.expect_sym(";")?;
            return Ok(Stmt {
                line,
                kind: StmtKind::Break,
            });
        }
        if self.at_ident("continue") {
            self.bump();
            self.expect_sym(";")?;
            return Ok(Stmt {
                line,
                kind: StmtKind::Continue,
            });
        }
        let expr = self.parse_expr()?;
        self.expect_sym(";")?;
        Ok(Stmt {
            line,
            kind: StmtKind::Expr(expr),
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, Error> {
        self.parse_assign()
    }

    fn parse_assign(&mut self) -> Result<Expr, Error> {
        let line = self.line();
        self.enter(line)?;
        let expr = self.parse_assign_inner()?;
        self.leave();
        Ok(expr)
    }

    fn parse_assign_inner(&mut self) -> Result<Expr, Error> {
        let lhs = self.parse_ternary()?;
        let line = self.line();
        for op in ["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="] {
            if self.at_sym(op) {
                self.bump();
                let rhs = self.parse_assign()?;
                return Ok(Expr {
                    line,
                    kind: ExprKind::Assign(op, Box::new(lhs), Box::new(rhs)),
                });
            }
        }
        Ok(lhs)
    }

    fn parse_ternary(&mut self) -> Result<Expr, Error> {
        let line = self.line();
        self.enter(line)?;
        let expr = self.parse_ternary_inner()?;
        self.leave();
        Ok(expr)
    }

    fn parse_ternary_inner(&mut self) -> Result<Expr, Error> {
        let cond = self.parse_binary(0)?;
        if self.accept_sym("?") {
            let line = cond.line;
            let then = self.parse_assign()?;
            self.expect_sym(":")?;
            let els = self.parse_ternary()?;
            return Ok(Expr {
                line,
                kind: ExprKind::Ternary(Box::new(cond), Box::new(then), Box::new(els)),
            });
        }
        Ok(cond)
    }

    fn parse_binary(&mut self, level: usize) -> Result<Expr, Error> {
        const LEVELS: &[&[&str]] = &[
            &["||"],
            &["&&"],
            &["|"],
            &["^"],
            &["&"],
            &["==", "!="],
            &["<", "<=", ">", ">="],
            &["<<", ">>"],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if level >= LEVELS.len() {
            return self.parse_unary();
        }
        let mut lhs = self.parse_binary(level + 1)?;
        let mut chain = 0;
        loop {
            let op = LEVELS[level].iter().find(|op| self.at_sym(op));
            let Some(&op) = op else { break };
            chain += 1;
            if chain > MAX_CHAIN {
                return err(lhs.line, "expression too long; split it into statements");
            }
            let line = self.line();
            self.bump();
            let rhs = self.parse_binary(level + 1)?;
            lhs = Expr {
                line,
                kind: ExprKind::Binary(op, Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, Error> {
        let line = self.line();
        self.enter(line)?;
        let expr = self.parse_unary_inner(line)?;
        self.leave();
        Ok(expr)
    }

    fn parse_unary_inner(&mut self, line: usize) -> Result<Expr, Error> {
        for op in ["++", "--", "-", "!", "~", "*", "&"] {
            if self.at_sym(op) {
                self.bump();
                let operand = self.parse_unary()?;
                return Ok(Expr {
                    line,
                    kind: ExprKind::Unary(op, Box::new(operand)),
                });
            }
        }
        if self.at_ident("sizeof") {
            self.bump();
            if self.at_sym("(") {
                // sizeof(type) / sizeof(type[N]) против sizeof(expr).
                let save = self.pos;
                self.bump();
                if self.at_type_start() {
                    let ty = self.parse_type()?;
                    let mut array = None;
                    if self.accept_sym("[") {
                        let size = self.parse_expr()?;
                        self.expect_sym("]")?;
                        array = Some(const_array_len(&size)?);
                    }
                    self.expect_sym(")")?;
                    return Ok(Expr {
                        line,
                        kind: ExprKind::SizeofType(ty, array),
                    });
                }
                self.pos = save;
            }
            let operand = self.parse_unary()?;
            return Ok(Expr {
                line,
                kind: ExprKind::SizeofExpr(Box::new(operand)),
            });
        }
        if self.at_sym("(") {
            // Приведение типа: '(' тип ')' операнд.
            let save = self.pos;
            self.bump();
            if self.at_type_start() {
                let ty = self.parse_type()?;
                self.expect_sym(")")?;
                let operand = self.parse_unary()?;
                return Ok(Expr {
                    line,
                    kind: ExprKind::Cast(ty, Box::new(operand)),
                });
            }
            self.pos = save;
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr, Error> {
        let mut expr = self.parse_primary()?;
        let mut chain = 0;
        loop {
            chain += 1;
            if chain > MAX_CHAIN {
                return err(expr.line, "expression too long; split it into statements");
            }
            let line = self.line();
            if self.accept_sym("[") {
                let index = self.parse_expr()?;
                self.expect_sym("]")?;
                expr = Expr {
                    line,
                    kind: ExprKind::Index(Box::new(expr), Box::new(index)),
                };
            } else if self.at_sym("(") {
                self.bump();
                let mut args = Vec::new();
                if !self.at_sym(")") {
                    loop {
                        args.push(self.parse_assign()?);
                        if !self.accept_sym(",") {
                            break;
                        }
                    }
                }
                self.expect_sym(")")?;
                expr = Expr {
                    line,
                    kind: ExprKind::Call(Box::new(expr), args),
                };
            } else if self.at_sym("++") || self.at_sym("--") {
                let op = if self.at_sym("++") { "++" } else { "--" };
                self.bump();
                expr = Expr {
                    line,
                    kind: ExprKind::Postfix(op, Box::new(expr)),
                };
            } else {
                break;
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, Error> {
        let token = self.bump();
        match token.tok {
            Tok::Int(value) => Ok(Expr {
                line: token.line,
                kind: ExprKind::Int(value),
            }),
            Tok::Str(bytes) => Ok(Expr {
                line: token.line,
                kind: ExprKind::Str(bytes),
            }),
            Tok::Ident(name) => {
                if is_keyword(&name) {
                    err(token.line, format!("unexpected keyword '{name}'"))
                } else {
                    Ok(Expr {
                        line: token.line,
                        kind: ExprKind::Ident(name),
                    })
                }
            }
            Tok::Sym("(") => {
                let expr = self.parse_expr()?;
                self.expect_sym(")")?;
                Ok(expr)
            }
            Tok::Eof => err(token.line, "unexpected end of file"),
            _ => err(token.line, "expected an expression"),
        }
    }
}

/// Размер массива из константного выражения.
fn const_array_len(expr: &Expr) -> Result<u64, Error> {
    match eval_const(expr)? {
        Some(value) if value.bits >= 1 && value.bits <= MAX_ARRAY_BYTES => Ok(value.bits),
        Some(_) => err(
            expr.line,
            format!("array size must be between 1 and {MAX_ARRAY_BYTES}"),
        ),
        None => err(expr.line, "array size must be a constant expression"),
    }
}

fn resolve_array(
    spec: ArraySpec,
    init: &Option<Init>,
    line: usize,
) -> Result<Option<u64>, Error> {
    match spec {
        ArraySpec::None => Ok(None),
        ArraySpec::Sized(expr) => Ok(Some(const_array_len(&expr)?)),
        ArraySpec::Unsized => match init {
            Some(Init::Expr(Expr {
                kind: ExprKind::Str(bytes),
                ..
            })) => Ok(Some(bytes.len() as u64 + 1)),
            Some(Init::List(items)) if !items.is_empty() => Ok(Some(items.len() as u64)),
            _ => err(
                line,
                "array size can be omitted only with a string or { ... } initializer",
            ),
        },
    }
}

// ─── Константные выражения ─────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct ConstVal {
    bits: u64,
    unsigned: bool,
}

/// Константное выражение (инициализаторы глобальных, размеры
/// массивов): литералы, `sizeof`, унарные/бинарные операции,
/// приведения. `None` — не константа; деление на ноль в константе —
/// ошибка, а не молчаливый ноль.
fn eval_const(expr: &Expr) -> Result<Option<ConstVal>, Error> {
    let value = |bits: u64, unsigned: bool| Some(ConstVal { bits, unsigned });
    match &expr.kind {
        ExprKind::Int(v) => Ok(value(*v, *v > i64::MAX as u64)),
        ExprKind::SizeofType(ty, array) => {
            if *ty == Type::Void && array.is_none() {
                return err(expr.line, "sizeof(void) is not allowed");
            }
            let size = ty.size() * array.unwrap_or(1);
            Ok(value(size, false))
        }
        ExprKind::Cast(ty, inner) => match eval_const(inner)? {
            Some(v) => {
                let bits = if *ty == Type::U8 { v.bits & 0xff } else { v.bits };
                Ok(value(bits, *ty == Type::U64 || ty.is_pointer()))
            }
            None => Ok(None),
        },
        ExprKind::Unary(op, inner) => match eval_const(inner)? {
            Some(v) => Ok(match *op {
                "-" => value(v.bits.wrapping_neg(), v.unsigned),
                "~" => value(!v.bits, v.unsigned),
                "!" => value(u64::from(v.bits == 0), false),
                _ => None,
            }),
            None => Ok(None),
        },
        ExprKind::Binary(op, lhs, rhs) => {
            let (Some(a), Some(b)) = (eval_const(lhs)?, eval_const(rhs)?) else {
                return Ok(None);
            };
            let unsigned = a.unsigned || b.unsigned;
            let bits = match *op {
                "+" => a.bits.wrapping_add(b.bits),
                "-" => a.bits.wrapping_sub(b.bits),
                "*" => a.bits.wrapping_mul(b.bits),
                "/" | "%" => {
                    if b.bits == 0 {
                        return err(expr.line, "division by zero in constant expression");
                    }
                    if unsigned {
                        if *op == "/" {
                            a.bits / b.bits
                        } else {
                            a.bits % b.bits
                        }
                    } else {
                        let (x, y) = (a.bits as i64, b.bits as i64);
                        if *op == "/" {
                            x.wrapping_div(y) as u64
                        } else {
                            x.wrapping_rem(y) as u64
                        }
                    }
                }
                "<<" => a.bits << (b.bits & 63),
                ">>" => {
                    if a.unsigned {
                        a.bits >> (b.bits & 63)
                    } else {
                        ((a.bits as i64) >> (b.bits & 63)) as u64
                    }
                }
                "&" => a.bits & b.bits,
                "|" => a.bits | b.bits,
                "^" => a.bits ^ b.bits,
                "==" => u64::from(a.bits == b.bits),
                "!=" => u64::from(a.bits != b.bits),
                "<" | "<=" | ">" | ">=" => {
                    let ord = if unsigned {
                        a.bits.cmp(&b.bits)
                    } else {
                        (a.bits as i64).cmp(&(b.bits as i64))
                    };
                    let result = match *op {
                        "<" => ord.is_lt(),
                        "<=" => ord.is_le(),
                        ">" => ord.is_gt(),
                        _ => ord.is_ge(),
                    };
                    return Ok(value(u64::from(result), false));
                }
                "&&" => return Ok(value(u64::from(a.bits != 0 && b.bits != 0), false)),
                "||" => return Ok(value(u64::from(a.bits != 0 || b.bits != 0), false)),
                _ => return Ok(None),
            };
            Ok(value(bits, unsigned))
        }
        ExprKind::Ternary(cond, then, els) => match eval_const(cond)? {
            Some(c) => eval_const(if c.bits != 0 { then } else { els }),
            None => Ok(None),
        },
        _ => Ok(None),
    }
}

fn is_const_zero(expr: &Expr) -> bool {
    matches!(eval_const(expr), Ok(Some(v)) if v.bits == 0)
}

// ─── Таблицы символов и runtime ────────────────────────────────────────────

#[derive(Clone)]
struct GlobalInfo {
    name: String,
    ty: Type,
    array: Option<u64>,
}

#[derive(Clone)]
struct FnInfo {
    name: String,
    ret: Type,
    params: Vec<Type>,
    defined: bool,
    builtin: bool,
    line: usize,
}

#[derive(Clone)]
struct LocalInfo {
    name: String,
    ty: Type,
    array: Option<u64>,
    offset: i64,
}

/// Сигнатуры runtime-библиотеки: тела на ассемблере в `RUNTIME_ASM`
/// дописываются в каждый выходной `.s`. Имена зарезервированы.
fn runtime_functions() -> Vec<FnInfo> {
    let sig = |name: &str, ret: Type, params: Vec<Type>| FnInfo {
        name: String::from(name),
        ret,
        params,
        defined: true,
        builtin: true,
        line: 0,
    };
    vec![
        sig("exit", Type::Void, vec![Type::I64]),
        sig("print_str", Type::I64, vec![u8_ptr()]),
        sig("eprint_str", Type::I64, vec![u8_ptr()]),
        sig("print_i64", Type::I64, vec![Type::I64]),
        sig("print_u64", Type::I64, vec![Type::U64]),
        sig("print_char", Type::I64, vec![Type::U8]),
        sig("strlen", Type::I64, vec![u8_ptr()]),
        sig(
            "read_file",
            Type::I64,
            vec![u8_ptr(), u8_ptr(), Type::I64],
        ),
        sig("open_read", Type::I64, vec![u8_ptr()]),
        sig("read_fd", Type::I64, vec![Type::I64, u8_ptr(), Type::I64]),
        sig("write_fd", Type::I64, vec![Type::I64, u8_ptr(), Type::I64]),
        sig("close_fd", Type::I64, vec![Type::I64]),
        sig(
            "memcpy",
            Type::ptr(Type::Void),
            vec![Type::ptr(Type::Void), Type::ptr(Type::Void), Type::I64],
        ),
        sig(
            "memset",
            Type::ptr(Type::Void),
            vec![Type::ptr(Type::Void), Type::U8, Type::I64],
        ),
    ]
}

fn check_reserved(name: &str, line: usize, runtime: &[FnInfo]) -> Result<(), Error> {
    if name == "_start" || name.starts_with("__q") {
        return err(line, format!("name '{name}' is reserved by qcc"));
    }
    if runtime.iter().any(|f| f.name == name) {
        return err(
            line,
            format!("'{name}' is a qcc runtime function and cannot be redefined"),
        );
    }
    Ok(())
}

// ─── Кодогенерация (проверка типов идёт вместе с ней) ──────────────────────
//
// Стековая машина: каждое выражение оставляет значение в rax,
// бинарная операция кладёт левый операнд на стек. Аргументы вызова —
// rdi/rsi/rdx/rcx/r8/r9, результат — rax, вызываемый сохраняет
// только rbp (кадр) и rsp. Все скаляры занимают 8-байтный слот
// (локальный u8 тоже; загрузка u8 — movzx байта, запись — младший
// байт), элементы массивов упакованы по размеру типа.

struct Compiler {
    globals: Vec<GlobalInfo>,
    functions: Vec<FnInfo>,
    strings: Vec<Vec<u8>>,
    out: String,
    /// `false` внутри `sizeof(expr)`: проверяем типы, но код не пишем.
    emit: bool,
    label: usize,
    scopes: Vec<Vec<LocalInfo>>,
    loops: Vec<(String, String)>,
    ret_type: Type,
    ret_label: String,
    fn_name: String,
}

const ARG_REGS: [&str; MAX_PARAMS] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

impl Compiler {
    fn line(&mut self, text: &str) {
        if self.emit {
            self.out.push_str(text);
            self.out.push('\n');
        }
    }
    fn insn(&mut self, text: String) {
        if self.emit {
            self.out.push_str("    ");
            self.out.push_str(&text);
            self.out.push('\n');
        }
    }
    fn fresh_label(&mut self) -> String {
        self.label += 1;
        format!("__q_L{}", self.label)
    }
    fn intern_string(&mut self, bytes: &[u8]) -> String {
        if let Some(index) = self.strings.iter().position(|s| s == bytes) {
            return format!("__q_str_{index}");
        }
        self.strings.push(bytes.to_vec());
        format!("__q_str_{}", self.strings.len() - 1)
    }
    fn lookup_local(&self, name: &str) -> Option<LocalInfo> {
        self.scopes
            .iter()
            .rev()
            .flat_map(|scope| scope.iter().rev())
            .find(|local| local.name == name)
            .cloned()
    }
    fn lookup_global(&self, name: &str) -> Option<GlobalInfo> {
        self.globals.iter().find(|g| g.name == name).cloned()
    }
    fn lookup_function(&self, name: &str) -> Option<FnInfo> {
        self.functions.iter().find(|f| f.name == name).cloned()
    }

    fn require_value(&self, ty: &Type, line: usize, what: &str) -> Result<(), Error> {
        if *ty == Type::Void {
            err(line, format!("void value used {what}"))
        } else {
            Ok(())
        }
    }

    /// Неявное преобразование при присваивании/аргументе/return:
    /// числа между собой, массив уже распался в указатель, указатель
    /// в тот же тип или `void*`, константный ноль в любой указатель.
    fn check_assignable(
        &self,
        dst: &Type,
        src: &Type,
        src_is_zero: bool,
        line: usize,
        what: &str,
    ) -> Result<(), Error> {
        let ok = match (dst, src) {
            _ if dst.is_numeric() && src.is_numeric() => true,
            (Type::Ptr(a), Type::Ptr(b)) => a == b || **a == Type::Void || **b == Type::Void,
            (Type::Ptr(_), _) if src_is_zero && src.is_numeric() => true,
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            err(
                line,
                format!(
                    "type mismatch {what}: cannot use {} as {}",
                    src.name(),
                    dst.name()
                ),
            )
        }
    }

    fn gen_function(&mut self, function: &Function, frame: i64) -> Result<(), Error> {
        let Some(body) = &function.body else {
            return Ok(());
        };
        self.ret_type = function.ret.clone();
        self.fn_name = function.name.clone();
        self.ret_label = self.fresh_label();
        let params: Vec<String> = function
            .params
            .iter()
            .map(|(ty, name, _)| format!("{} {}", ty.name(), name.as_deref().unwrap_or("")))
            .collect();
        self.line(&format!(
            "# fn {}({}) -> {}",
            function.name,
            params.join(", "),
            function.ret.name()
        ));
        self.line(&format!("{}:", function.name));
        self.insn(String::from("push rbp"));
        self.insn(String::from("mov rbp, rsp"));
        if frame > 0 {
            self.insn(format!("sub rsp, {frame}"));
        }
        let mut scope = Vec::new();
        for (index, (ty, name, line)) in function.params.iter().enumerate() {
            let Some(name) = name else {
                return err(*line, "parameter of a defined function needs a name");
            };
            if scope.iter().any(|local: &LocalInfo| local.name == *name) {
                return err(*line, format!("duplicate parameter '{name}'"));
            }
            let offset = (index as i64 + 1) * 8;
            self.insn(format!("mov [rbp-{offset}], {}", ARG_REGS[index]));
            scope.push(LocalInfo {
                name: name.clone(),
                ty: ty.clone(),
                array: None,
                offset,
            });
        }
        self.scopes.push(scope);
        for stmt in body {
            self.gen_stmt(stmt)?;
        }
        self.scopes.pop();
        // Провал за конец функции возвращает 0 (для void безразлично).
        self.insn(String::from("xor eax, eax"));
        let ret_label = self.ret_label.clone();
        self.line(&format!("{ret_label}:"));
        self.insn(String::from("leave"));
        self.insn(String::from("ret"));
        Ok(())
    }

    fn gen_block(&mut self, stmts: &[Stmt]) -> Result<(), Error> {
        self.scopes.push(Vec::new());
        for stmt in stmts {
            self.gen_stmt(stmt)?;
        }
        self.scopes.pop();
        Ok(())
    }

    fn gen_cond_jump(&mut self, cond: &Expr, jump_if_true: bool, label: &str) -> Result<(), Error> {
        let ty = self.gen_expr(cond)?;
        self.require_value(&ty, cond.line, "as a condition")?;
        self.insn(String::from("test rax, rax"));
        let cc = if jump_if_true { "jne" } else { "je" };
        self.insn(format!("{cc} {label}"));
        Ok(())
    }

    fn gen_stmt(&mut self, stmt: &Stmt) -> Result<(), Error> {
        match &stmt.kind {
            StmtKind::Block(stmts) => self.gen_block(stmts),
            StmtKind::Empty => Ok(()),
            StmtKind::Decl(decls) => {
                self.line(&format!("    # line {}", stmt.line));
                for decl in decls {
                    self.gen_local_decl(decl)?;
                }
                Ok(())
            }
            StmtKind::Expr(expr) => {
                self.line(&format!("    # line {}", stmt.line));
                self.gen_expr(expr)?;
                Ok(())
            }
            StmtKind::If { cond, then, els } => {
                self.line(&format!("    # line {}", stmt.line));
                let else_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.gen_cond_jump(cond, false, &else_label)?;
                self.gen_stmt(then)?;
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{else_label}:"));
                if let Some(els) = els {
                    self.gen_stmt(els)?;
                }
                self.line(&format!("{end_label}:"));
                Ok(())
            }
            StmtKind::While { cond, body } => {
                self.line(&format!("    # line {}", stmt.line));
                let cond_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.line(&format!("{cond_label}:"));
                self.gen_cond_jump(cond, false, &end_label)?;
                self.loops.push((end_label.clone(), cond_label.clone()));
                let result = self.gen_stmt(body);
                self.loops.pop();
                result?;
                self.insn(format!("jmp {cond_label}"));
                self.line(&format!("{end_label}:"));
                Ok(())
            }
            StmtKind::DoWhile { body, cond } => {
                self.line(&format!("    # line {}", stmt.line));
                let start_label = self.fresh_label();
                let cond_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.line(&format!("{start_label}:"));
                self.loops.push((end_label.clone(), cond_label.clone()));
                let result = self.gen_stmt(body);
                self.loops.pop();
                result?;
                self.line(&format!("{cond_label}:"));
                self.gen_cond_jump(cond, true, &start_label)?;
                self.line(&format!("{end_label}:"));
                Ok(())
            }
            StmtKind::For {
                init,
                cond,
                step,
                body,
            } => {
                self.line(&format!("    # line {}", stmt.line));
                self.scopes.push(Vec::new());
                let result = self.gen_for(init, cond, step, body);
                self.scopes.pop();
                result
            }
            StmtKind::Return(expr) => {
                self.line(&format!("    # line {}", stmt.line));
                match (&self.ret_type.clone(), expr) {
                    (Type::Void, Some(_)) => {
                        return err(
                            stmt.line,
                            format!("void function '{}' cannot return a value", self.fn_name),
                        );
                    }
                    (Type::Void, None) => {}
                    (_, None) => {
                        return err(
                            stmt.line,
                            format!(
                                "function '{}' must return a value of type {}",
                                self.fn_name,
                                self.ret_type.name()
                            ),
                        );
                    }
                    (ret, Some(expr)) => {
                        let ty = self.gen_expr(expr)?;
                        let ret = ret.clone();
                        self.check_assignable(
                            &ret,
                            &ty,
                            is_const_zero(expr),
                            stmt.line,
                            "in return",
                        )?;
                        if ret == Type::U8 {
                            self.insn(String::from("and rax, 255"));
                        }
                    }
                }
                let ret_label = self.ret_label.clone();
                self.insn(format!("jmp {ret_label}"));
                Ok(())
            }
            StmtKind::Break => match self.loops.last() {
                Some((break_label, _)) => {
                    let label = break_label.clone();
                    self.insn(format!("jmp {label}"));
                    Ok(())
                }
                None => err(stmt.line, "'break' outside a loop"),
            },
            StmtKind::Continue => match self.loops.last() {
                Some((_, continue_label)) => {
                    let label = continue_label.clone();
                    self.insn(format!("jmp {label}"));
                    Ok(())
                }
                None => err(stmt.line, "'continue' outside a loop"),
            },
        }
    }

    fn gen_for(
        &mut self,
        init: &Option<Box<Stmt>>,
        cond: &Option<Expr>,
        step: &Option<Expr>,
        body: &Stmt,
    ) -> Result<(), Error> {
        if let Some(init) = init {
            self.gen_stmt(init)?;
        }
        let cond_label = self.fresh_label();
        let step_label = self.fresh_label();
        let end_label = self.fresh_label();
        self.line(&format!("{cond_label}:"));
        if let Some(cond) = cond {
            self.gen_cond_jump(cond, false, &end_label)?;
        }
        self.loops.push((end_label.clone(), step_label.clone()));
        let result = self.gen_stmt(body);
        self.loops.pop();
        result?;
        self.line(&format!("{step_label}:"));
        if let Some(step) = step {
            self.gen_expr(step)?;
        }
        self.insn(format!("jmp {cond_label}"));
        self.line(&format!("{end_label}:"));
        Ok(())
    }

    fn gen_local_decl(&mut self, decl: &Declarator) -> Result<(), Error> {
        if let Some(scope) = self.scopes.last() {
            if scope.iter().any(|local| local.name == decl.name) {
                return err(
                    decl.line,
                    format!("duplicate declaration of '{}' in this scope", decl.name),
                );
            }
        }
        self.scopes.last_mut().expect("scope").push(LocalInfo {
            name: decl.name.clone(),
            ty: decl.ty.clone(),
            array: decl.array,
            offset: decl.offset,
        });
        let Some(init) = &decl.init else {
            return Ok(());
        };
        match (decl.array, init) {
            (None, Init::List(_)) => err(
                decl.line,
                "brace initializer { ... } is only for arrays",
            ),
            (None, Init::Expr(expr)) => {
                let ty = self.gen_expr(expr)?;
                self.check_assignable(
                    &decl.ty,
                    &ty,
                    is_const_zero(expr),
                    decl.line,
                    "in initializer",
                )?;
                self.insn(format!("mov [rbp-{}], rax", decl.offset));
                Ok(())
            }
            (Some(len), Init::Expr(expr)) => {
                let ExprKind::Str(bytes) = &expr.kind else {
                    return err(
                        decl.line,
                        "array initializer must be a string or { ... } list",
                    );
                };
                if decl.ty != Type::U8 {
                    return err(decl.line, "string initializer needs a u8 array");
                }
                if bytes.len() as u64 > len {
                    return err(decl.line, "string initializer is longer than the array");
                }
                let label = self.intern_string(bytes);
                let copy = (bytes.len() as u64 + 1).min(len);
                // Сначала нули по всему массиву, затем байты строки.
                self.insn(format!("lea rdi, [rbp-{}]", decl.offset));
                self.insn(String::from("xor esi, esi"));
                self.insn(format!("mov rdx, {len}"));
                self.insn(String::from("call memset"));
                self.insn(format!("lea rdi, [rbp-{}]", decl.offset));
                self.insn(format!("lea rsi, [rip+{label}]"));
                self.insn(format!("mov rdx, {copy}"));
                self.insn(String::from("call memcpy"));
                Ok(())
            }
            (Some(len), Init::List(items)) => {
                if items.len() as u64 > len {
                    return err(decl.line, "too many elements in array initializer");
                }
                let bytes = len * decl.ty.size();
                self.insn(format!("lea rdi, [rbp-{}]", decl.offset));
                self.insn(String::from("xor esi, esi"));
                self.insn(format!("mov rdx, {bytes}"));
                self.insn(String::from("call memset"));
                for (index, item) in items.iter().enumerate() {
                    let ty = self.gen_expr(item)?;
                    self.check_assignable(
                        &decl.ty,
                        &ty,
                        is_const_zero(item),
                        item.line,
                        "in array initializer",
                    )?;
                    let disp = decl.offset - (index as i64) * (decl.ty.size() as i64);
                    if decl.ty == Type::U8 {
                        self.insn(format!("mov [rbp-{disp}], al"));
                    } else {
                        self.insn(format!("mov [rbp-{disp}], rax"));
                    }
                }
                Ok(())
            }
        }
    }
}

struct LValue {
    ty: Type,
    is_array: bool,
}

impl Compiler {
    /// Адрес переменной в rax (локальная — от rbp, глобальная —
    /// rip-относительно).
    fn gen_var_addr(&mut self, name: &str, line: usize) -> Result<LValue, Error> {
        if let Some(local) = self.lookup_local(name) {
            self.insn(format!("lea rax, [rbp-{}]", local.offset));
            return Ok(LValue {
                ty: local.ty,
                is_array: local.array.is_some(),
            });
        }
        if let Some(global) = self.lookup_global(name) {
            self.insn(format!("lea rax, [rip+{name}]"));
            return Ok(LValue {
                ty: global.ty,
                is_array: global.array.is_some(),
            });
        }
        if self.lookup_function(name).is_some() {
            return err(line, format!("function '{name}' used as a value"));
        }
        err(line, format!("unknown identifier '{name}'"))
    }

    /// Загрузка значения типа `ty` по адресу в rax.
    fn emit_load(&mut self, ty: &Type) {
        if *ty == Type::U8 {
            self.insn(String::from("movzx eax, byte [rax]"));
        } else {
            self.insn(String::from("mov rax, [rax]"));
        }
    }

    /// Запись rax по адресу в rcx.
    fn emit_store(&mut self, ty: &Type) {
        if *ty == Type::U8 {
            self.insn(String::from("mov [rcx], al"));
        } else {
            self.insn(String::from("mov [rcx], rax"));
        }
    }

    fn scale_reg(&mut self, reg: &str, size: u64) {
        if size == 8 {
            self.insn(format!("shl {reg}, 3"));
        }
    }

    /// Адрес lvalue в rax; `what` — контекст для сообщения об ошибке.
    fn gen_addr(&mut self, expr: &Expr, what: &str) -> Result<LValue, Error> {
        match &expr.kind {
            ExprKind::Ident(name) => self.gen_var_addr(name, expr.line),
            ExprKind::Unary("*", inner) => {
                let ty = self.gen_expr(inner)?;
                match ty.pointee() {
                    Some(Type::Void) => err(expr.line, "cannot dereference void*"),
                    Some(inner_ty) => Ok(LValue {
                        ty: inner_ty.clone(),
                        is_array: false,
                    }),
                    None => err(
                        expr.line,
                        format!("cannot dereference {}: not a pointer", ty.name()),
                    ),
                }
            }
            ExprKind::Index(base, index) => {
                let base_ty = self.gen_expr(base)?;
                let Some(elem) = base_ty.pointee().cloned() else {
                    return err(
                        expr.line,
                        format!("cannot index {}: not a pointer or array", base_ty.name()),
                    );
                };
                if elem == Type::Void {
                    return err(expr.line, "cannot index void*");
                }
                self.insn(String::from("push rax"));
                let index_ty = self.gen_expr(index)?;
                if !index_ty.is_numeric() {
                    return err(
                        index.line,
                        format!("array index must be a number, got {}", index_ty.name()),
                    );
                }
                self.scale_reg("rax", elem.size());
                self.insn(String::from("pop rcx"));
                self.insn(String::from("add rax, rcx"));
                Ok(LValue {
                    ty: elem,
                    is_array: false,
                })
            }
            _ => err(expr.line, format!("{what} is not assignable")),
        }
    }

    fn gen_inc_dec(&mut self, operand: &Expr, op: &str, prefix: bool) -> Result<Type, Error> {
        let lvalue = self.gen_addr(operand, "operand of ++/--")?;
        if lvalue.is_array {
            return err(operand.line, "cannot apply ++/-- to an array");
        }
        if !lvalue.ty.is_numeric() && !lvalue.ty.is_pointer() {
            return err(operand.line, format!("cannot apply {op} to {}", lvalue.ty.name()));
        }
        let step = if lvalue.ty.is_pointer() {
            lvalue.ty.elem_size()
        } else {
            1
        };
        self.insn(String::from("push rax"));
        self.insn(String::from("mov rcx, [rsp]"));
        // Загрузка текущего значения по адресу из rcx.
        if lvalue.ty == Type::U8 {
            self.insn(String::from("movzx eax, byte [rcx]"));
        } else {
            self.insn(String::from("mov rax, [rcx]"));
        }
        if !prefix {
            self.insn(String::from("push rax"));
        }
        let verb = if op == "++" { "add" } else { "sub" };
        self.insn(format!("{verb} rax, {step}"));
        let addr_slot = if prefix { "[rsp]" } else { "[rsp+8]" };
        self.insn(format!("mov rcx, {addr_slot}"));
        self.emit_store(&lvalue.ty);
        if prefix {
            if lvalue.ty == Type::U8 {
                self.insn(String::from("and rax, 255"));
            }
            self.insn(String::from("pop rcx"));
        } else {
            self.insn(String::from("pop rax"));
            self.insn(String::from("pop rcx"));
        }
        Ok(lvalue.ty)
    }

    fn gen_call(&mut self, callee: &Expr, args: &[Expr], line: usize) -> Result<Type, Error> {
        let ExprKind::Ident(name) = &callee.kind else {
            return err(
                line,
                "only named functions can be called (no function pointers in qcc)",
            );
        };
        if self.lookup_local(name).is_some() || self.lookup_global(name).is_some() {
            return err(line, format!("'{name}' is not a function"));
        }
        let Some(function) = self.lookup_function(name) else {
            return err(line, format!("unknown function '{name}'"));
        };
        if !function.defined && self.emit {
            return err(
                line,
                format!("function '{name}' is declared but not defined"),
            );
        }
        if args.len() != function.params.len() {
            return err(
                line,
                format!(
                    "function '{name}' expects {} argument(s), got {}",
                    function.params.len(),
                    args.len()
                ),
            );
        }
        for (arg, param_ty) in args.iter().zip(function.params.iter()) {
            let ty = self.gen_expr(arg)?;
            self.check_assignable(param_ty, &ty, is_const_zero(arg), arg.line, "in argument")?;
            self.insn(String::from("push rax"));
        }
        for index in (0..args.len()).rev() {
            self.insn(format!("pop {}", ARG_REGS[index]));
        }
        self.insn(format!("call {name}"));
        Ok(function.ret)
    }

    /// Бинарная операция: rax — левый операнд, rcx — правый.
    /// Возвращает тип результата; проверка типов здесь же.
    fn combine(
        &mut self,
        op: &str,
        lhs: &Type,
        rhs: &Type,
        lhs_zero: bool,
        rhs_zero: bool,
        line: usize,
    ) -> Result<Type, Error> {
        let bad = |_: &Self| -> Result<Type, Error> {
            err(
                line,
                format!(
                    "invalid operands to '{op}': {} and {}",
                    lhs.name(),
                    rhs.name()
                ),
            )
        };
        match op {
            "+" => {
                if lhs.is_pointer() && rhs.is_numeric() {
                    self.scale_reg("rcx", lhs.elem_size());
                    self.insn(String::from("add rax, rcx"));
                    Ok(lhs.clone())
                } else if lhs.is_numeric() && rhs.is_pointer() {
                    self.scale_reg("rax", rhs.elem_size());
                    self.insn(String::from("add rax, rcx"));
                    Ok(rhs.clone())
                } else if lhs.is_numeric() && rhs.is_numeric() {
                    self.insn(String::from("add rax, rcx"));
                    Ok(common_numeric(lhs, rhs))
                } else {
                    bad(self)
                }
            }
            "-" => {
                if lhs.is_pointer() && rhs.is_numeric() {
                    self.scale_reg("rcx", lhs.elem_size());
                    self.insn(String::from("sub rax, rcx"));
                    Ok(lhs.clone())
                } else if lhs.is_pointer() && rhs.is_pointer() {
                    let (a, b) = (lhs.pointee().expect("ptr"), rhs.pointee().expect("ptr"));
                    if a != b && *a != Type::Void && *b != Type::Void {
                        return bad(self);
                    }
                    self.insn(String::from("sub rax, rcx"));
                    if lhs.elem_size() == 8 {
                        self.insn(String::from("sar rax, 3"));
                    }
                    Ok(Type::I64)
                } else if lhs.is_numeric() && rhs.is_numeric() {
                    self.insn(String::from("sub rax, rcx"));
                    Ok(common_numeric(lhs, rhs))
                } else {
                    bad(self)
                }
            }
            "*" | "/" | "%" => {
                if !lhs.is_numeric() || !rhs.is_numeric() {
                    return bad(self);
                }
                let unsigned = *lhs == Type::U64 || *rhs == Type::U64;
                let helper = match (op, unsigned) {
                    ("*", _) => "__q_mul",
                    ("/", true) => "__q_udiv",
                    ("/", false) => "__q_idiv",
                    ("%", true) => "__q_umod",
                    _ => "__q_imod",
                };
                self.insn(String::from("mov rdi, rax"));
                self.insn(String::from("mov rsi, rcx"));
                self.insn(format!("call {helper}"));
                Ok(common_numeric(lhs, rhs))
            }
            "<<" | ">>" => {
                if !lhs.is_numeric() || !rhs.is_numeric() {
                    return bad(self);
                }
                let verb = match (op, *lhs == Type::U64) {
                    ("<<", _) => "shl",
                    (">>", true) => "shr",
                    _ => "sar",
                };
                self.insn(format!("{verb} rax, cl"));
                Ok(lhs.promoted())
            }
            "&" | "|" | "^" => {
                if !lhs.is_numeric() || !rhs.is_numeric() {
                    return bad(self);
                }
                let verb = match op {
                    "&" => "and",
                    "|" => "or",
                    _ => "xor",
                };
                self.insn(format!("{verb} rax, rcx"));
                Ok(common_numeric(lhs, rhs))
            }
            "==" | "!=" | "<" | "<=" | ">" | ">=" => {
                let comparable = (lhs.is_numeric() && rhs.is_numeric())
                    || (lhs.is_pointer() && rhs.is_pointer() && {
                        let (a, b) = (lhs.pointee().expect("ptr"), rhs.pointee().expect("ptr"));
                        a == b || *a == Type::Void || *b == Type::Void
                    })
                    || (lhs.is_pointer() && rhs.is_numeric() && rhs_zero)
                    || (rhs.is_pointer() && lhs.is_numeric() && lhs_zero);
                if !comparable {
                    return bad(self);
                }
                let unsigned =
                    lhs.is_pointer() || rhs.is_pointer() || *lhs == Type::U64 || *rhs == Type::U64;
                let cc = match (op, unsigned) {
                    ("==", _) => "je",
                    ("!=", _) => "jne",
                    ("<", true) => "jb",
                    ("<", false) => "jl",
                    ("<=", true) => "jbe",
                    ("<=", false) => "jle",
                    (">", true) => "ja",
                    (">", false) => "jg",
                    (">=", true) => "jae",
                    _ => "jge",
                };
                let true_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.insn(String::from("cmp rax, rcx"));
                self.insn(format!("{cc} {true_label}"));
                self.insn(String::from("xor eax, eax"));
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{true_label}:"));
                self.insn(String::from("mov rax, 1"));
                self.line(&format!("{end_label}:"));
                Ok(Type::I64)
            }
            _ => bad(self),
        }
    }

    fn gen_expr(&mut self, expr: &Expr) -> Result<Type, Error> {
        match &expr.kind {
            ExprKind::Int(value) => {
                // qasm parses the digits of -9223372036854775808 as a
                // positive i64 and rejects it; emit MAX then increment.
                if *value == i64::MIN as u64 {
                    self.insn(format!("mov rax, {}", i64::MAX));
                    self.insn(String::from("inc rax"));
                } else {
                    self.insn(format!("mov rax, {}", *value as i64));
                }
                Ok(if *value > i64::MAX as u64 {
                    Type::U64
                } else {
                    Type::I64
                })
            }
            ExprKind::Str(bytes) => {
                let label = self.intern_string(bytes);
                self.insn(format!("lea rax, [rip+{label}]"));
                Ok(u8_ptr())
            }
            ExprKind::Ident(name) => {
                let lvalue = self.gen_var_addr(name, expr.line)?;
                if lvalue.is_array {
                    Ok(Type::ptr(lvalue.ty))
                } else {
                    self.emit_load(&lvalue.ty);
                    Ok(lvalue.ty)
                }
            }
            ExprKind::Call(callee, args) => self.gen_call(callee, args, expr.line),
            ExprKind::Index(..) => {
                let lvalue = self.gen_addr(expr, "index result")?;
                self.emit_load(&lvalue.ty);
                Ok(lvalue.ty)
            }
            ExprKind::Unary(op, inner) => self.gen_unary(op, inner, expr.line),
            ExprKind::Postfix(op, inner) => self.gen_inc_dec(inner, op, false),
            ExprKind::Binary("&&", lhs, rhs) => {
                let false_label = self.fresh_label();
                let end_label = self.fresh_label();
                let lhs_ty = self.gen_expr(lhs)?;
                self.require_value(&lhs_ty, lhs.line, "as an operand of '&&'")?;
                self.insn(String::from("test rax, rax"));
                self.insn(format!("je {false_label}"));
                let rhs_ty = self.gen_expr(rhs)?;
                self.require_value(&rhs_ty, rhs.line, "as an operand of '&&'")?;
                self.insn(String::from("test rax, rax"));
                self.insn(format!("je {false_label}"));
                self.insn(String::from("mov rax, 1"));
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{false_label}:"));
                self.insn(String::from("xor eax, eax"));
                self.line(&format!("{end_label}:"));
                Ok(Type::I64)
            }
            ExprKind::Binary("||", lhs, rhs) => {
                let true_label = self.fresh_label();
                let end_label = self.fresh_label();
                let lhs_ty = self.gen_expr(lhs)?;
                self.require_value(&lhs_ty, lhs.line, "as an operand of '||'")?;
                self.insn(String::from("test rax, rax"));
                self.insn(format!("jne {true_label}"));
                let rhs_ty = self.gen_expr(rhs)?;
                self.require_value(&rhs_ty, rhs.line, "as an operand of '||'")?;
                self.insn(String::from("test rax, rax"));
                self.insn(format!("jne {true_label}"));
                self.insn(String::from("xor eax, eax"));
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{true_label}:"));
                self.insn(String::from("mov rax, 1"));
                self.line(&format!("{end_label}:"));
                Ok(Type::I64)
            }
            ExprKind::Binary(op, lhs, rhs) => {
                let lhs_ty = self.gen_expr(lhs)?;
                self.require_value(&lhs_ty, lhs.line, "as a binary operand")?;
                self.insn(String::from("push rax"));
                let rhs_ty = self.gen_expr(rhs)?;
                self.require_value(&rhs_ty, rhs.line, "as a binary operand")?;
                self.insn(String::from("mov rcx, rax"));
                self.insn(String::from("pop rax"));
                self.combine(
                    op,
                    &lhs_ty,
                    &rhs_ty,
                    is_const_zero(lhs),
                    is_const_zero(rhs),
                    expr.line,
                )
            }
            ExprKind::Assign(op, lhs, rhs) => self.gen_assign(op, lhs, rhs, expr.line),
            ExprKind::Ternary(cond, then, els) => {
                let cond_ty = self.gen_expr(cond)?;
                self.require_value(&cond_ty, cond.line, "as a condition")?;
                let else_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.insn(String::from("test rax, rax"));
                self.insn(format!("je {else_label}"));
                let then_ty = self.gen_expr(then)?;
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{else_label}:"));
                let else_ty = self.gen_expr(els)?;
                self.line(&format!("{end_label}:"));
                self.require_value(&then_ty, then.line, "in a ternary branch")?;
                self.require_value(&else_ty, els.line, "in a ternary branch")?;
                if then_ty.is_numeric() && else_ty.is_numeric() {
                    Ok(common_numeric(&then_ty, &else_ty))
                } else if then_ty.is_pointer()
                    && else_ty.is_pointer()
                    && {
                        let (a, b) = (
                            then_ty.pointee().expect("ptr"),
                            else_ty.pointee().expect("ptr"),
                        );
                        a == b || *a == Type::Void || *b == Type::Void
                    }
                {
                    Ok(if then_ty.pointee() == Some(&Type::Void) {
                        else_ty
                    } else {
                        then_ty
                    })
                } else if then_ty.is_pointer() && else_ty.is_numeric() && is_const_zero(els) {
                    Ok(then_ty)
                } else if else_ty.is_pointer() && then_ty.is_numeric() && is_const_zero(then) {
                    Ok(else_ty)
                } else {
                    err(
                        expr.line,
                        format!(
                            "ternary branches have incompatible types {} and {}",
                            then_ty.name(),
                            else_ty.name()
                        ),
                    )
                }
            }
            ExprKind::Cast(ty, inner) => {
                let inner_ty = self.gen_expr(inner)?;
                if *ty == Type::Void {
                    return Ok(Type::Void);
                }
                self.require_value(&inner_ty, inner.line, "in a cast")?;
                if *ty == Type::U8 {
                    self.insn(String::from("and rax, 255"));
                }
                Ok(ty.clone())
            }
            ExprKind::SizeofType(ty, array) => {
                if *ty == Type::Void && array.is_none() {
                    return err(expr.line, "sizeof(void) is not allowed");
                }
                let size = ty.size() * array.unwrap_or(1);
                self.insn(format!("mov rax, {size}"));
                Ok(Type::I64)
            }
            ExprKind::SizeofExpr(inner) => {
                let size = match &inner.kind {
                    ExprKind::Str(bytes) => bytes.len() as u64 + 1,
                    ExprKind::Ident(name) => {
                        if let Some(local) = self.lookup_local(name) {
                            match local.array {
                                Some(len) => len * local.ty.size(),
                                None => local.ty.size(),
                            }
                        } else if let Some(global) = self.lookup_global(name) {
                            match global.array {
                                Some(len) => len * global.ty.size(),
                                None => global.ty.size(),
                            }
                        } else if self.lookup_function(name).is_some() {
                            return err(inner.line, format!("sizeof function '{name}'"));
                        } else {
                            return err(inner.line, format!("unknown identifier '{name}'"));
                        }
                    }
                    _ => {
                        let saved = self.emit;
                        self.emit = false;
                        let result = self.gen_expr(inner);
                        self.emit = saved;
                        let ty = result?;
                        if ty == Type::Void {
                            return err(expr.line, "sizeof(void) is not allowed");
                        }
                        ty.size()
                    }
                };
                self.insn(format!("mov rax, {size}"));
                Ok(Type::I64)
            }
        }
    }

    fn gen_unary(&mut self, op: &str, inner: &Expr, line: usize) -> Result<Type, Error> {
        match op {
            "++" | "--" => self.gen_inc_dec(inner, op, true),
            "&" => {
                let lvalue = self.gen_addr(inner, "operand of '&'")?;
                Ok(Type::ptr(lvalue.ty))
            }
            "*" => {
                let lvalue = self.gen_addr(
                    &Expr {
                        line,
                        kind: ExprKind::Unary("*", Box::new(inner.clone())),
                    },
                    "operand of '*'",
                )?;
                self.emit_load(&lvalue.ty);
                Ok(lvalue.ty)
            }
            "-" | "~" => {
                let ty = self.gen_expr(inner)?;
                if !ty.is_numeric() {
                    return err(
                        line,
                        format!("invalid operand to '{op}': {}", ty.name()),
                    );
                }
                self.insn(String::from(if op == "-" { "neg rax" } else { "not rax" }));
                Ok(ty.promoted())
            }
            "!" => {
                let ty = self.gen_expr(inner)?;
                self.require_value(&ty, inner.line, "as an operand of '!'")?;
                let true_label = self.fresh_label();
                let end_label = self.fresh_label();
                self.insn(String::from("test rax, rax"));
                self.insn(format!("je {true_label}"));
                self.insn(String::from("xor eax, eax"));
                self.insn(format!("jmp {end_label}"));
                self.line(&format!("{true_label}:"));
                self.insn(String::from("mov rax, 1"));
                self.line(&format!("{end_label}:"));
                Ok(Type::I64)
            }
            _ => err(line, format!("unknown unary operator '{op}'")),
        }
    }

    fn gen_assign(
        &mut self,
        op: &str,
        lhs: &Expr,
        rhs: &Expr,
        line: usize,
    ) -> Result<Type, Error> {
        let lvalue = self.gen_addr(lhs, "assignment target")?;
        if lvalue.is_array {
            return err(line, "cannot assign to an array");
        }
        self.insn(String::from("push rax"));
        if op == "=" {
            let rhs_ty = self.gen_expr(rhs)?;
            self.check_assignable(
                &lvalue.ty,
                &rhs_ty,
                is_const_zero(rhs),
                line,
                "in assignment",
            )?;
        } else {
            // Текущее значение, затем правая часть, затем операция.
            self.insn(String::from("mov rcx, [rsp]"));
            if lvalue.ty == Type::U8 {
                self.insn(String::from("movzx eax, byte [rcx]"));
            } else {
                self.insn(String::from("mov rax, [rcx]"));
            }
            self.insn(String::from("push rax"));
            let rhs_ty = self.gen_expr(rhs)?;
            self.require_value(&rhs_ty, rhs.line, "as a binary operand")?;
            self.insn(String::from("mov rcx, rax"));
            self.insn(String::from("pop rax"));
            let base_op = &op[..op.len() - 1];
            let result_ty = self.combine(
                base_op,
                &lvalue.ty,
                &rhs_ty,
                false,
                is_const_zero(rhs),
                line,
            )?;
            self.check_assignable(&lvalue.ty, &result_ty, false, line, "in assignment")?;
        }
        self.insn(String::from("pop rcx"));
        self.emit_store(&lvalue.ty);
        if lvalue.ty == Type::U8 {
            self.insn(String::from("and rax, 255"));
        }
        Ok(lvalue.ty)
    }
}

// ─── Глобальные данные ─────────────────────────────────────────────────────

enum GlobalInit {
    /// Числовая константа (биты) и её тип.
    Number(u64, Type),
    /// Адрес: метка + смещение в байтах, тип указателя.
    Address(String, i64, Type),
}

impl Compiler {
    /// Адресная константа: строка, `&global`, имя массива,
    /// `&arr[const]`, адрес ± константа, приведение указателя.
    fn eval_address(&mut self, expr: &Expr) -> Result<Option<GlobalInit>, Error> {
        match &expr.kind {
            ExprKind::Str(bytes) => {
                let label = self.intern_string(bytes);
                Ok(Some(GlobalInit::Address(label, 0, u8_ptr())))
            }
            ExprKind::Ident(name) => match self.lookup_global(name) {
                Some(global) if global.array.is_some() => Ok(Some(GlobalInit::Address(
                    name.clone(),
                    0,
                    Type::ptr(global.ty),
                ))),
                _ => Ok(None),
            },
            ExprKind::Unary("&", inner) => match &inner.kind {
                ExprKind::Ident(name) => match self.lookup_global(name) {
                    Some(global) => Ok(Some(GlobalInit::Address(
                        name.clone(),
                        0,
                        Type::ptr(global.ty),
                    ))),
                    None => Ok(None),
                },
                ExprKind::Index(base, index) => {
                    if let (ExprKind::Ident(name), Some(at)) = (&base.kind, eval_const(index)?) {
                        if let Some(global) = self.lookup_global(name) {
                            if global.array.is_some() {
                                let offset = (at.bits as i64)
                                    .wrapping_mul(global.ty.size() as i64);
                                return Ok(Some(GlobalInit::Address(
                                    name.clone(),
                                    offset,
                                    Type::ptr(global.ty),
                                )));
                            }
                        }
                    }
                    Ok(None)
                }
                _ => Ok(None),
            },
            ExprKind::Binary(op @ ("+" | "-"), lhs, rhs) => {
                if let (Some(GlobalInit::Address(label, offset, ty)), Some(delta)) =
                    (self.eval_address(lhs)?, eval_const(rhs)?)
                {
                    let scaled = (delta.bits as i64).wrapping_mul(ty.elem_size() as i64);
                    let offset = if *op == "+" {
                        offset.wrapping_add(scaled)
                    } else {
                        offset.wrapping_sub(scaled)
                    };
                    return Ok(Some(GlobalInit::Address(label, offset, ty)));
                }
                Ok(None)
            }
            ExprKind::Cast(ty, inner) if ty.is_pointer() => {
                match self.eval_address(inner)? {
                    Some(GlobalInit::Address(label, offset, _)) => {
                        Ok(Some(GlobalInit::Address(label, offset, ty.clone())))
                    }
                    _ => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    fn classify_global_init(&mut self, expr: &Expr) -> Result<GlobalInit, Error> {
        if let Some(address) = self.eval_address(expr)? {
            return Ok(address);
        }
        match eval_const(expr)? {
            Some(value) => {
                let ty = match &expr.kind {
                    ExprKind::Cast(ty, _) => ty.clone(),
                    _ if value.unsigned => Type::U64,
                    _ => Type::I64,
                };
                Ok(GlobalInit::Number(value.bits, ty))
            }
            None => err(
                expr.line,
                "global initializer must be a constant, a string or &global",
            ),
        }
    }

    /// Одна директива значения для `.data` (скаляр или элемент).
    fn data_value(&mut self, decl_ty: &Type, expr: &Expr, out: &mut String) -> Result<(), Error> {
        match self.classify_global_init(expr)? {
            GlobalInit::Number(bits, ty) => {
                self.check_assignable(decl_ty, &ty, bits == 0, expr.line, "in initializer")?;
                if *decl_ty == Type::U8 {
                    if bits > 0xff && bits < u64::MAX - 0x7f {
                        return err(expr.line, "initializer out of range for u8");
                    }
                    out.push_str(&format!("    .byte {}\n", bits & 0xff));
                } else if bits == i64::MIN as u64 {
                    // Same qasm number-parsing edge as in mov immediate.
                    out.push_str(&format!("    .quad -{}-1\n", i64::MAX));
                } else {
                    out.push_str(&format!("    .quad {}\n", bits as i64));
                }
                Ok(())
            }
            GlobalInit::Address(label, offset, ty) => {
                self.check_assignable(decl_ty, &ty, false, expr.line, "in initializer")?;
                if offset == 0 {
                    out.push_str(&format!("    .quad {label}\n"));
                } else if offset > 0 {
                    out.push_str(&format!("    .quad {label}+{offset}\n"));
                } else {
                    out.push_str(&format!("    .quad {label}{offset}\n"));
                }
                Ok(())
            }
        }
    }

    fn gen_globals(&mut self, program: &Program) -> Result<(String, String), Error> {
        let mut data = String::new();
        let mut bss = String::new();
        let mut data_bytes: u64 = 0;
        let mut bss_bytes: u64 = 0;
        for decl in &program.globals {
            let elem = decl.ty.size();
            let total = elem * decl.array.unwrap_or(1);
            let align = if elem == 8 { "    .align 8\n" } else { "" };
            match &decl.init {
                None => {
                    bss.push_str(align);
                    bss.push_str(&format!("{}:\n    .zero {total}\n", decl.name));
                    bss_bytes += total;
                }
                Some(Init::Expr(expr)) => match decl.array {
                    None => {
                        data.push_str(align);
                        data.push_str(&format!("{}:\n", decl.name));
                        self.data_value(&decl.ty, expr, &mut data)?;
                        data_bytes += total;
                    }
                    Some(len) => {
                        let ExprKind::Str(bytes) = &expr.kind else {
                            return err(
                                decl.line,
                                "array initializer must be a string or { ... } list",
                            );
                        };
                        if decl.ty != Type::U8 {
                            return err(decl.line, "string initializer needs a u8 array");
                        }
                        if bytes.len() as u64 > len {
                            return err(
                                decl.line,
                                "string initializer is longer than the array",
                            );
                        }
                        data.push_str(&format!("{}:\n", decl.name));
                        data.push_str(&byte_directives(bytes));
                        if (bytes.len() as u64) < len {
                            data.push_str(&format!(
                                "    .zero {}\n",
                                len - bytes.len() as u64
                            ));
                        }
                        data_bytes += total;
                    }
                },
                Some(Init::List(items)) => {
                    let Some(len) = decl.array else {
                        return err(
                            decl.line,
                            "brace initializer { ... } is only for arrays",
                        );
                    };
                    if items.len() as u64 > len {
                        return err(decl.line, "too many elements in array initializer");
                    }
                    data.push_str(align);
                    data.push_str(&format!("{}:\n", decl.name));
                    for item in items {
                        self.data_value(&decl.ty, item, &mut data)?;
                    }
                    let written = items.len() as u64 * elem;
                    if written < total {
                        data.push_str(&format!("    .zero {}\n", total - written));
                    }
                    data_bytes += total;
                }
            }
        }
        if data_bytes > MAX_SECTION_BYTES || bss_bytes > MAX_SECTION_BYTES {
            return err(1, "global data exceeds the qasm section limit (1 MiB)");
        }
        Ok((data, bss))
    }
}

/// Байты для `.data`: читаемая `.ascii`, если все байты печатные или
/// известные escape, иначе честный список `.byte`.
fn byte_directives(bytes: &[u8]) -> String {
    let ascii_safe = bytes.iter().all(|&b| {
        (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\' || matches!(b, b'\n' | b'\r' | b'\t')
    });
    let mut out = String::new();
    if ascii_safe && !bytes.is_empty() {
        out.push_str("    .ascii \"");
        for &b in bytes {
            match b {
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                _ => out.push(b as char),
            }
        }
        out.push_str("\"\n");
        return out;
    }
    for chunk in bytes.chunks(16) {
        let list: Vec<String> = chunk.iter().map(|b| format!("{b}")).collect();
        out.push_str(&format!("    .byte {}\n", list.join(", ")));
    }
    out
}

fn string_directives(strings: &[Vec<u8>]) -> String {
    let mut out = String::new();
    for (index, bytes) in strings.iter().enumerate() {
        out.push_str(&format!("__q_str_{index}:\n"));
        out.push_str(&byte_directives(bytes));
        out.push_str("    .byte 0\n");
    }
    out
}

// ─── Сборка программы ──────────────────────────────────────────────────────

/// Назначает смещения локальных переменных в теле функции и
/// возвращает размер кадра (выровнен на 16). Слоты не переиспользуются
/// между вложенными блоками: кадр — сумма всех объявлений.
fn assign_offsets(stmts: &mut [Stmt], next: &mut i64) -> Result<(), Error> {
    for stmt in stmts {
        match &mut stmt.kind {
            StmtKind::Decl(decls) => {
                for decl in decls {
                    let size = match decl.array {
                        Some(len) => {
                            let bytes = len * decl.ty.size();
                            if bytes > MAX_LOCAL_ARRAY_BYTES {
                                return err(
                                    decl.line,
                                    "local array too large; make it global",
                                );
                            }
                            (bytes as i64 + 7) & !7
                        }
                        None => 8,
                    };
                    *next += size;
                    if *next > MAX_FRAME {
                        return err(decl.line, "local frame too large");
                    }
                    decl.offset = *next;
                }
            }
            StmtKind::Block(inner) => assign_offsets(inner, next)?,
            StmtKind::If { then, els, .. } => {
                assign_offsets(core::slice::from_mut(then.as_mut()), next)?;
                if let Some(els) = els {
                    assign_offsets(core::slice::from_mut(els.as_mut()), next)?;
                }
            }
            StmtKind::While { body, .. } | StmtKind::DoWhile { body, .. } => {
                assign_offsets(core::slice::from_mut(body.as_mut()), next)?;
            }
            StmtKind::For { init, body, .. } => {
                if let Some(init) = init {
                    assign_offsets(core::slice::from_mut(init.as_mut()), next)?;
                }
                assign_offsets(core::slice::from_mut(body.as_mut()), next)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Компилирует исходник qcc в текст ассемблера для `qasm`.
/// Ошибка — с номером строки; частичный выход не возвращается.
pub fn compile(source: &str) -> Result<String, Error> {
    let tokens = lex(source)?;
    let mut parser = Parser {
        toks: tokens,
        pos: 0,
        depth: 0,
    };
    let mut program = parser.parse_program()?;
    let runtime = runtime_functions();

    // Глобальные переменные: дубли и столкновения с функциями.
    let mut globals: Vec<GlobalInfo> = Vec::new();
    for decl in &program.globals {
        check_reserved(&decl.name, decl.line, &runtime)?;
        if globals.iter().any(|g| g.name == decl.name) {
            return err(decl.line, format!("duplicate global '{}'", decl.name));
        }
        if decl.array.is_some() && decl.ty.size() * decl.array.unwrap_or(1) > MAX_ARRAY_BYTES {
            return err(decl.line, "global array too large");
        }
        globals.push(GlobalInfo {
            name: decl.name.clone(),
            ty: decl.ty.clone(),
            array: decl.array,
        });
    }

    // Функции: прототипы сливаются с определениями, сигнатуры сверяются.
    let mut functions = runtime.clone();
    for function in &program.functions {
        check_reserved(&function.name, function.line, &runtime)?;
        if globals.iter().any(|g| g.name == function.name) {
            return err(
                function.line,
                format!("'{}' is already a global variable", function.name),
            );
        }
        let params: Vec<Type> = function.params.iter().map(|(ty, _, _)| ty.clone()).collect();
        match functions.iter_mut().find(|f| f.name == function.name) {
            Some(existing) => {
                if existing.ret != function.ret || existing.params != params {
                    return err(
                        function.line,
                        format!(
                            "function '{}' declared with a different signature",
                            function.name
                        ),
                    );
                }
                if function.body.is_some() {
                    if existing.defined {
                        return err(
                            function.line,
                            format!("duplicate definition of function '{}'", function.name),
                        );
                    }
                    existing.defined = true;
                }
            }
            None => functions.push(FnInfo {
                name: function.name.clone(),
                ret: function.ret.clone(),
                params,
                defined: function.body.is_some(),
                builtin: false,
                line: function.line,
            }),
        }
    }

    // main: i64 main() или i64 main(i64 argc, u8** argv).
    let Some(main) = functions.iter().find(|f| f.name == "main" && !f.builtin) else {
        return err(1, "program has no main function");
    };
    if !main.defined {
        return err(main.line, "main is declared but not defined");
    }
    let argv_ty = Type::ptr(u8_ptr());
    let main_ok = main.ret == Type::I64
        && (main.params.is_empty()
            || (main.params.len() == 2
                && main.params[0] == Type::I64
                && main.params[1] == argv_ty));
    if !main_ok {
        return err(
            main.line,
            "main must be 'i64 main()' or 'i64 main(i64 argc, u8** argv)'",
        );
    }

    let mut compiler = Compiler {
        globals,
        functions,
        strings: Vec::new(),
        out: String::new(),
        emit: true,
        label: 0,
        scopes: Vec::new(),
        loops: Vec::new(),
        ret_type: Type::Void,
        ret_label: String::new(),
        fn_name: String::new(),
    };
    compiler.line("# Generated by qcc (WP11.7.3) from qcc source; assemble with qasm.");
    compiler.line("# qcc is a small C-like language, not C: see docs/qcc-language.md.");
    compiler.line(".text");
    compiler.line(".globl _start");
    compiler.line("_start:");
    compiler.insn(String::from("call main"));
    compiler.insn(String::from("mov rdi, rax"));
    compiler.insn(String::from("mov rax, 0"));
    compiler.insn(String::from("int 0x80"));
    compiler.line("__q_start_hang:");
    compiler.insn(String::from("jmp __q_start_hang"));

    for function in program.functions.iter_mut() {
        if function.body.is_none() {
            continue;
        }
        let mut next = function.params.len() as i64 * 8;
        if let Some(body) = &mut function.body {
            assign_offsets(body, &mut next)?;
        }
        let frame = (next + 15) & !15;
        compiler.gen_function(function, frame)?;
    }

    let (data, bss) = compiler.gen_globals(&program)?;
    let strings_bytes: u64 = compiler
        .strings
        .iter()
        .map(|bytes| bytes.len() as u64 + 1)
        .sum();
    if strings_bytes > MAX_SECTION_BYTES {
        return err(1, "string literals exceed the qasm section limit (1 MiB)");
    }
    let mut out = compiler.out;
    out.push_str(RUNTIME_ASM);
    out.push_str(".data\n");
    out.push_str(&string_directives(&compiler.strings));
    out.push_str("__q_divzero_msg:\n    .ascii \"qcc: division by zero\\n\"\n");
    out.push_str(&data);
    out.push_str(".bss\n");
    out.push_str(&bss);
    Ok(out)
}

/// Runtime на ассемблере qasm: дописывается в каждый выходной `.s`.
/// Системные вызовы QAH — `int 0x80`, номер в rax, аргументы
/// rdi/rsi/rdx (exit=0, write=1, read=2, open=3, close=4); ядро
/// сохраняет все регистры, кроме rax. Соглашение вызовов то же, что
/// у сгенерированного кода: аргументы rdi/rsi/rdx, результат rax,
/// сохраняется rbp.
const RUNTIME_ASM: &str = r#"# --- qcc runtime (assembler, int 0x80 syscalls) ---
    .equ __q_divzero_len, 22
exit:
    mov rax, 0
    int 0x80
__q_exit_hang:
    jmp __q_exit_hang
strlen:
    xor eax, eax
__q_strlen_loop:
    cmp byte [rdi+rax], 0
    je __q_strlen_done
    inc rax
    jmp __q_strlen_loop
__q_strlen_done:
    ret
print_str:
    mov r8, 1
    jmp __q_print_str
eprint_str:
    mov r8, 2
__q_print_str:
    call strlen
    mov rdx, rax
    mov rsi, rdi
    mov rdi, r8
    mov rax, 1
    int 0x80
    ret
print_char:
    sub rsp, 8
    mov rax, rdi
    mov [rsp], al
    mov rax, 1
    mov rdi, 1
    lea rsi, [rsp]
    mov rdx, 1
    int 0x80
    add rsp, 8
    ret
print_u64:
    push rbx
    push r12
    sub rsp, 32
    lea rbx, [rsp+32]
    mov r12, rbx
    mov rax, rdi
    test rax, rax
    jne __q_print_u64_loop
    dec r12
    mov byte [r12], 48
    jmp __q_print_u64_write
__q_print_u64_loop:
    test rax, rax
    je __q_print_u64_write
    mov rdi, rax
    mov rsi, 10
    xor r8, r8
    call __q_udivmod
    add rcx, 48
    dec r12
    mov [r12], cl
    jmp __q_print_u64_loop
__q_print_u64_write:
    mov rax, 1
    mov rdi, 1
    mov rsi, r12
    mov rdx, rbx
    sub rdx, r12
    int 0x80
    add rsp, 32
    pop r12
    pop rbx
    ret
print_i64:
    test rdi, rdi
    jns print_u64
    push rdi
    sub rsp, 8
    mov byte [rsp], 45
    mov rax, 1
    mov rdi, 1
    lea rsi, [rsp]
    mov rdx, 1
    int 0x80
    add rsp, 8
    pop rdi
    neg rdi
    jmp print_u64
open_read:
    call strlen
    mov rsi, rax
    xor edx, edx
    mov rax, 3
    int 0x80
    ret
read_fd:
    mov rax, 2
    int 0x80
    ret
write_fd:
    mov rax, 1
    int 0x80
    ret
close_fd:
    mov rax, 4
    int 0x80
    ret
read_file:
    test rdx, rdx
    jle __q_read_file_zero
    push rbx
    push r12
    push r13
    push r14
    mov rbx, rsi
    mov r12, rdx
    xor r13, r13
    call open_read
    test rax, rax
    js __q_read_file_done
    mov r14, rax
__q_read_file_loop:
    cmp r13, r12
    jae __q_read_file_eof
    mov rdi, r14
    lea rsi, [rbx+r13]
    mov rdx, r12
    sub rdx, r13
    call read_fd
    test rax, rax
    je __q_read_file_eof
    js __q_read_file_err
    add r13, rax
    jmp __q_read_file_loop
__q_read_file_err:
    mov r13, rax
    mov rdi, r14
    call close_fd
    mov rax, r13
    jmp __q_read_file_done
__q_read_file_eof:
    mov rdi, r14
    call close_fd
    mov rax, r13
__q_read_file_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
__q_read_file_zero:
    xor eax, eax
    ret
memcpy:
    mov rax, rdi
    xor ecx, ecx
__q_memcpy_loop:
    cmp rcx, rdx
    jae __q_memcpy_done
    movzx r10d, byte [rsi+rcx]
    mov [rdi+rcx], r10b
    inc rcx
    jmp __q_memcpy_loop
__q_memcpy_done:
    ret
memset:
    mov rax, rdi
    xor ecx, ecx
__q_memset_loop:
    cmp rcx, rdx
    jae __q_memset_done
    mov [rdi+rcx], sil
    inc rcx
    jmp __q_memset_loop
__q_memset_done:
    ret
# Software multiply/divide: qasm has no mul/div instructions.
__q_mul:
    xor eax, eax
    mov rcx, rsi
__q_mul_loop:
    test rcx, rcx
    je __q_mul_done
    test rcx, 1
    je __q_mul_skip
    add rax, rdi
__q_mul_skip:
    shl rdi, 1
    shr rcx, 1
    jmp __q_mul_loop
__q_mul_done:
    ret
__q_udiv:
    xor r8, r8
    jmp __q_udivmod
__q_umod:
    mov r8, 1
__q_udivmod:
    test rsi, rsi
    je __q_divzero
    xor eax, eax
    xor ecx, ecx
    mov r9, 64
__q_udiv_loop:
    mov r10, rcx
    shr r10, 63
    shl rcx, 1
    mov r11, rdi
    shr r11, 63
    or rcx, r11
    shl rdi, 1
    shl rax, 1
    test r10, r10
    jne __q_udiv_sub
    cmp rcx, rsi
    jb __q_udiv_next
__q_udiv_sub:
    sub rcx, rsi
    inc rax
__q_udiv_next:
    dec r9
    jne __q_udiv_loop
    test r8, r8
    je __q_udiv_done
    mov rax, rcx
__q_udiv_done:
    ret
__q_idiv:
    xor r8, r8
    jmp __q_idivmod
__q_imod:
    mov r8, 1
__q_idivmod:
    push rbx
    push r12
    mov r12, r8
    xor ebx, ebx
    test rdi, rdi
    jns __q_idiv_a
    neg rdi
    xor rbx, 1
__q_idiv_a:
    test rsi, rsi
    jns __q_idiv_b
    neg rsi
    test r12, r12
    jne __q_idiv_b
    xor rbx, 1
__q_idiv_b:
    call __q_udivmod
    test rbx, rbx
    je __q_idiv_done
    neg rax
__q_idiv_done:
    pop r12
    pop rbx
    ret
__q_divzero:
    mov rax, 1
    mov rdi, 2
    lea rsi, [rip+__q_divzero_msg]
    mov rdx, __q_divzero_len
    int 0x80
    mov rax, 0
    mov rdi, 101
    int 0x80
__q_divzero_hang:
    jmp __q_divzero_hang
"#;
