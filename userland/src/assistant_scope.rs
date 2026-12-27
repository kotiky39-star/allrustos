//! WP16.7 (PARTIAL): правка проекта только в изолированной копии.
//!
//! Модель: пользователь явно выбирает папку проекта; помощник копирует её в
//! отдельную рабочую копию с маркером и отпечатком базы, применяет
//! предложенные правки только в копии, показывает diff, отзыв удаляет копию
//! целиком. Применение в оригинал — отдельная явная команда с повторной
//! проверкой, что оригинал не изменился с момента копирования (смена базы —
//! отказ). Выход за папку запрещён на уровне путей: абсолютные пути, `..`,
//! `.`, пустые компоненты, обратные слэши и управляющие символы в относительных
//! путях правок отвергаются до любой записи; системные папки не могут быть
//! ни проектом, ни копией. FAT симлинков не имеет, поэтому симлинк-выход в
//! этой ФС неприменим; имена из READDIR дополнительно валидируются.
//!
//! Честные ограничения среза: посредник с раздельными правами (отдельный uid,
//! запуск разрешённых сборок/тестов) — не здесь; это тот же процесс
//! пользователя, изоляция держится на проверках путей/маркера/базы, а не на
//! правах ядра. Отпечаток базы — FNV-1a для обнаружения изменений, не
//! криптографическая подпись.

use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

pub const MAX_FILES: usize = 64;
pub const MAX_FILE_BYTES: usize = 32 * 1024;
pub const MAX_TOTAL_BYTES: usize = 256 * 1024;
pub const MAX_DEPTH: usize = 8;
pub const MAX_REL_PATH: usize = 256;
pub const MAX_DIFF_BYTES: usize = 32 * 1024;
pub const MARKER_NAME: &str = ".qah-assistant";
pub const JOURNAL_NAME: &str = ".qah-journal";
const MARKER_MAGIC: &str = "qah-assistant-copy v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScopeError {
    /// Путь выходит за выбранную папку или не является чистым относительным.
    Escape,
    /// Системная папка не может быть проектом/копией/целью записи.
    SystemPath,
    /// Копия внутри проекта или проект внутри копии.
    Nested,
    /// Цель уже существует (копия не перезаписывает чужое).
    Exists,
    /// Нет маркера копии: чужие папки не трогаем (отзыв/применение).
    NotACopy,
    /// База изменилась с момента копирования.
    BaseChanged,
    /// Превышен лимит файлов/размера/глубины.
    TooLarge,
    /// Зарезервированное имя маркера/журнала в проекте.
    ReservedName,
    /// Файловая операция не удалась.
    Io,
    /// Не найдено.
    NotFound,
}

impl ScopeError {
    pub fn label(self) -> &'static str {
        match self {
            Self::Escape => "path escapes the selected folder; refused, nothing changed",
            Self::SystemPath => "system folder is not allowed; refused, nothing changed",
            Self::Nested => "copy and project must not contain each other; refused",
            Self::Exists => "destination already exists; refused, nothing overwritten",
            Self::NotACopy => "no assistant copy marker; refusing to touch a foreign folder",
            Self::BaseChanged => "base changed since the copy was made; refused, re-copy first",
            Self::TooLarge => "project exceeds assistant copy limits; refused",
            Self::ReservedName => "reserved assistant marker name in project; refused",
            Self::Io => "filesystem operation failed",
            Self::NotFound => "not found",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FsError {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    Permission,
    Io,
}

/// Минимальная ФС для изолированной копии. Гость реализует поверх
/// userland io/directory + SYS_MKDIR; хост-тесты — в памяти.
pub trait ScopeFs {
    /// (имя, is_dir, размер) одного уровня; имена — одиночные компоненты.
    fn read_dir(&mut self, path: &str) -> Result<Vec<(String, bool, u32)>, FsError>;
    /// Файл целиком; больше cap — ошибка, не усечение.
    fn read_file(&mut self, path: &str, cap: usize) -> Result<Vec<u8>, FsError>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), FsError>;
    fn mkdir(&mut self, path: &str) -> Result<(), FsError>;
    /// Файл или пустой каталог.
    fn remove(&mut self, path: &str) -> Result<(), FsError>;
    fn exists(&mut self, path: &str) -> bool;
}

fn io_err(e: FsError) -> ScopeError {
    match e {
        FsError::NotFound => ScopeError::NotFound,
        FsError::Exists => ScopeError::Exists,
        _ => ScopeError::Io,
    }
}

/// Чистый относительный путь внутри папки: компоненты без `.`/`..`/пустых,
/// без обратных слэшей, NUL и управляющих символов, глубина и длина в
/// пределах. Это главный барьер выхода за папку для правок.
pub fn validate_rel(path: &str) -> Result<(), ScopeError> {
    if path.is_empty() || path.len() > MAX_REL_PATH || path.starts_with('/') {
        return Err(ScopeError::Escape);
    }
    let mut depth = 0;
    for comp in path.split('/') {
        depth += 1;
        if depth > MAX_DEPTH
            || comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.len() > 64
            || comp.chars().any(|c| c < ' ' || c == '\\' || c == '\0' || c == ':')
        {
            return Err(ScopeError::Escape);
        }
    }
    Ok(())
}

/// Абсолютный корень проекта/копии: нормализованный, не системный.
pub fn validate_root(path: &str) -> Result<String, ScopeError> {
    if !path.starts_with('/') || path.len() > MAX_REL_PATH {
        return Err(ScopeError::Escape);
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ScopeError::SystemPath); // корень "/" — система
    }
    for comp in trimmed[1..].split('/') {
        if comp.is_empty()
            || comp == "."
            || comp == ".."
            || comp.chars().any(|c| c < ' ' || c == '\\' || c == '\0')
        {
            return Err(ScopeError::Escape);
        }
    }
    let first = trimmed[1..].split('/').next().unwrap_or("");
    if matches!(first, "bin" | "etc" | "proc" | "dev" | "sys") {
        return Err(ScopeError::SystemPath);
    }
    Ok(trimmed.to_string())
}

fn is_within(parent: &str, child: &str) -> bool {
    child.len() > parent.len()
        && child.starts_with(parent)
        && child.as_bytes()[parent.len()] == b'/'
}

fn join(root: &str, rel: &str) -> String {
    format!("{root}/{rel}")
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileEntry {
    pub rel: String,
    pub data: Vec<u8>,
}

/// Снимок дерева проекта в памяти в пределах лимитов. Маркер/журнал в корне
/// копии в снимок не входят; в исходном проекте эти имена зарезервированы.
pub fn read_tree<F: ScopeFs>(
    fs: &mut F,
    root: &str,
    skip_marker: bool,
) -> Result<Vec<FileEntry>, ScopeError> {
    let root = validate_root(root)?;
    let mut out = Vec::new();
    let mut total = 0usize;
    read_level(fs, &root, "", 0, skip_marker, &mut out, &mut total)?;
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

fn read_level<F: ScopeFs>(
    fs: &mut F,
    root: &str,
    prefix: &str,
    depth: usize,
    skip_marker: bool,
    out: &mut Vec<FileEntry>,
    total: &mut usize,
) -> Result<(), ScopeError> {
    if depth > MAX_DEPTH {
        return Err(ScopeError::TooLarge);
    }
    let dir_path = if prefix.is_empty() {
        root.to_string()
    } else {
        join(root, prefix)
    };
    let mut entries = fs.read_dir(&dir_path).map_err(io_err)?;
    entries.sort();
    for (name, is_dir, _size) in entries {
        // Имена из ФС не доверяем: только одиночный чистый компонент.
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.chars().any(|c| c < ' ')
        {
            return Err(ScopeError::Escape);
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if prefix.is_empty() && (name == MARKER_NAME || name == JOURNAL_NAME) {
            if skip_marker {
                continue;
            }
            return Err(ScopeError::ReservedName);
        }
        validate_rel(&rel)?;
        if is_dir {
            read_level(fs, root, &rel, depth + 1, skip_marker, out, total)?;
        } else {
            if out.len() >= MAX_FILES {
                return Err(ScopeError::TooLarge);
            }
            let data = fs
                .read_file(&join(root, &rel), MAX_FILE_BYTES)
                .map_err(|e| match e {
                    FsError::Io => ScopeError::TooLarge,
                    other => io_err(other),
                })?;
            *total = total.checked_add(data.len()).ok_or(ScopeError::TooLarge)?;
            if *total > MAX_TOTAL_BYTES {
                return Err(ScopeError::TooLarge);
            }
            out.push(FileEntry { rel, data });
        }
    }
    Ok(())
}

/// Отпечаток базы: FNV-1a по отсортированным (путь, длина, содержимое).
/// Обнаружение изменений, не подпись.
pub fn fingerprint(tree: &[FileEntry]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for f in tree {
        mix(f.rel.as_bytes());
        mix(&[0]);
        mix(&(f.data.len() as u64).to_le_bytes());
        mix(&f.data);
        mix(&[0xff]);
    }
    h
}

fn write_tree<F: ScopeFs>(fs: &mut F, root: &str, tree: &[FileEntry]) -> Result<(), ScopeError> {
    for f in tree {
        ensure_parents(fs, root, &f.rel)?;
        fs.write_file(&join(root, &f.rel), &f.data).map_err(io_err)?;
    }
    Ok(())
}

fn ensure_parents<F: ScopeFs>(fs: &mut F, root: &str, rel: &str) -> Result<(), ScopeError> {
    let mut at = root.to_string();
    let parts: Vec<&str> = rel.split('/').collect();
    for comp in &parts[..parts.len().saturating_sub(1)] {
        at = format!("{at}/{comp}");
        match fs.mkdir(&at) {
            Ok(()) | Err(FsError::Exists) => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    Ok(())
}

fn journal<F: ScopeFs>(fs: &mut F, copy_root: &str, line: &str) {
    // Журнал без секретов и без содержимого файлов: только операции и пути.
    let path = join(copy_root, JOURNAL_NAME);
    let mut data = fs.read_file(&path, MAX_FILE_BYTES).unwrap_or_default();
    if data.len() + line.len() + 1 <= MAX_FILE_BYTES {
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let _ = fs.write_file(&path, &data);
    }
}

fn marker_text(base: u64, source: &str) -> String {
    format!("{MARKER_MAGIC}\nbase={base:016x}\nsource={source}\n")
}

fn read_marker<F: ScopeFs>(fs: &mut F, copy_root: &str) -> Result<(u64, String), ScopeError> {
    let raw = fs
        .read_file(&join(copy_root, MARKER_NAME), 1024)
        .map_err(|_| ScopeError::NotACopy)?;
    let text = core::str::from_utf8(&raw).map_err(|_| ScopeError::NotACopy)?;
    let mut lines = text.lines();
    if lines.next() != Some(MARKER_MAGIC) {
        return Err(ScopeError::NotACopy);
    }
    let base = lines
        .next()
        .and_then(|l| l.strip_prefix("base="))
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .ok_or(ScopeError::NotACopy)?;
    let source = lines
        .next()
        .and_then(|l| l.strip_prefix("source="))
        .ok_or(ScopeError::NotACopy)?
        .to_string();
    Ok((base, source))
}

/// Копирование проекта в изолированную рабочую копию. Цель не должна
/// существовать; при сбое записи частичная копия убирается.
pub fn copy_project<F: ScopeFs>(
    fs: &mut F,
    source: &str,
    copy_root: &str,
) -> Result<(usize, u64), ScopeError> {
    let source = validate_root(source)?;
    let copy_root = validate_root(copy_root)?;
    if source == copy_root || is_within(&source, &copy_root) || is_within(&copy_root, &source) {
        return Err(ScopeError::Nested);
    }
    if fs.exists(&copy_root) {
        return Err(ScopeError::Exists);
    }
    let tree = read_tree(fs, &source, false)?;
    let base = fingerprint(&tree);
    fs.mkdir(&copy_root).map_err(io_err)?;
    let result = (|| {
        write_tree(fs, &copy_root, &tree)?;
        fs.write_file(
            &join(&copy_root, MARKER_NAME),
            marker_text(base, &source).as_bytes(),
        )
        .map_err(io_err)?;
        Ok::<(), ScopeError>(())
    })();
    if let Err(e) = result {
        let _ = delete_tree(fs, &copy_root);
        return Err(e);
    }
    journal(fs, &copy_root, &format!("copy from {source} base={base:016x}"));
    Ok((tree.len(), base))
}

/// Предложенная правка: новое содержимое или удаление (None).
pub struct Edit {
    pub rel: String,
    pub data: Option<Vec<u8>>,
}

/// Применение правок только в копии. Все пути валидируются до первой
/// записи: одна плохая правка — ни одной записи. Если задан ожидаемый
/// отпечаток текущего состояния копии и он не совпал — отказ (база уехала).
pub fn apply_edits<F: ScopeFs>(
    fs: &mut F,
    copy_root: &str,
    edits: &[Edit],
    expected_copy_fingerprint: Option<u64>,
) -> Result<usize, ScopeError> {
    let copy_root = validate_root(copy_root)?;
    let _ = read_marker(fs, &copy_root)?;
    for edit in edits {
        validate_rel(&edit.rel)?;
        if edit.rel == MARKER_NAME || edit.rel == JOURNAL_NAME {
            return Err(ScopeError::ReservedName);
        }
        if let Some(data) = &edit.data {
            if data.len() > MAX_FILE_BYTES {
                return Err(ScopeError::TooLarge);
            }
        }
    }
    if let Some(expected) = expected_copy_fingerprint {
        let current = fingerprint(&read_tree(fs, &copy_root, true)?);
        if current != expected {
            return Err(ScopeError::BaseChanged);
        }
    }
    for edit in edits {
        match &edit.data {
            Some(data) => {
                ensure_parents(fs, &copy_root, &edit.rel)?;
                fs.write_file(&join(&copy_root, &edit.rel), data)
                    .map_err(io_err)?;
                journal(fs, &copy_root, &format!("edit {}", edit.rel));
            }
            None => {
                fs.remove(&join(&copy_root, &edit.rel)).map_err(io_err)?;
                journal(fs, &copy_root, &format!("delete {}", edit.rel));
            }
        }
    }
    Ok(edits.len())
}

/// Diff оригинал -> копия (unified-подобный, построчный LCS с лимитами).
/// Возвращает текст и число изменённых файлов.
pub fn diff<F: ScopeFs>(
    fs: &mut F,
    source: &str,
    copy_root: &str,
) -> Result<(String, usize), ScopeError> {
    let copy_root = validate_root(copy_root)?;
    let _ = read_marker(fs, &copy_root)?;
    let orig = read_tree(fs, source, false)?;
    let copy = read_tree(fs, &copy_root, true)?;
    Ok(diff_trees(&orig, &copy))
}

pub fn diff_trees(orig: &[FileEntry], copy: &[FileEntry]) -> (String, usize) {
    let mut out = String::new();
    let mut changed = 0usize;
    let push = |out: &mut String, s: &str| {
        if out.len() + s.len() <= MAX_DIFF_BYTES {
            out.push_str(s);
        }
    };
    for f in copy {
        match orig.iter().find(|o| o.rel == f.rel) {
            None => {
                changed += 1;
                push(&mut out, &format!("--- /dev/null\n+++ b/{}\n", f.rel));
                for line in lines_of(&f.data) {
                    push(&mut out, &format!("+{line}\n"));
                }
            }
            Some(o) if o.data != f.data => {
                changed += 1;
                push(&mut out, &format!("--- a/{}\n+++ b/{}\n", f.rel, f.rel));
                push(&mut out, &line_diff(&o.data, &f.data));
            }
            _ => {}
        }
    }
    for o in orig {
        if !copy.iter().any(|f| f.rel == o.rel) {
            changed += 1;
            push(&mut out, &format!("--- a/{}\n+++ /dev/null\n", o.rel));
            for line in lines_of(&o.data) {
                push(&mut out, &format!("-{line}\n"));
            }
        }
    }
    if changed == 0 {
        push(&mut out, "no changes\n");
    }
    (out, changed)
}

fn lines_of(data: &[u8]) -> Vec<String> {
    // Не-UTF8/бинарь показываем честной заглушкой, не мусором в терминал.
    match core::str::from_utf8(data) {
        Ok(text) => text
            .lines()
            .map(|l| l.chars().filter(|c| !c.is_control() || *c == '\t').collect())
            .collect(),
        Err(_) => alloc::vec![format!("<binary {} bytes>", data.len())],
    }
}

/// Построчный diff через LCS; при слишком больших файлах — сводка вместо
/// квадратичной таблицы.
fn line_diff(old: &[u8], new: &[u8]) -> String {
    let a = lines_of(old);
    let b = lines_of(new);
    if a.len() > 400 || b.len() > 400 {
        return format!(
            "@@ lines {} -> {} (too many for line diff) @@\n",
            a.len(),
            b.len()
        );
    }
    // dp[i][j] = LCS длины a[i..], b[j..]
    let mut dp = alloc::vec![alloc::vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            dp[i][j] = if a[i] == b[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut out = String::new();
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] {
            out.push_str(&format!(" {}\n", a[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push_str(&format!("-{}\n", a[i]));
            i += 1;
        } else {
            out.push_str(&format!("+{}\n", b[j]));
            j += 1;
        }
    }
    while i < a.len() {
        out.push_str(&format!("-{}\n", a[i]));
        i += 1;
    }
    while j < b.len() {
        out.push_str(&format!("+{}\n", b[j]));
        j += 1;
    }
    out
}

fn delete_tree<F: ScopeFs>(fs: &mut F, root: &str) -> Result<(), ScopeError> {
    // Сначала файлы (включая маркер/журнал), потом каталоги снизу вверх.
    let mut dirs = Vec::new();
    collect_dirs(fs, root, "", &mut dirs)?;
    let tree = read_tree_including_marker(fs, root)?;
    for f in &tree {
        fs.remove(&join(root, &f.rel)).map_err(io_err)?;
    }
    dirs.sort_by(|a, b| b.len().cmp(&a.len()));
    for d in dirs {
        fs.remove(&join(root, &d)).map_err(io_err)?;
    }
    fs.remove(root).map_err(io_err)?;
    Ok(())
}

fn read_tree_including_marker<F: ScopeFs>(
    fs: &mut F,
    root: &str,
) -> Result<Vec<FileEntry>, ScopeError> {
    // Как read_tree(skip_marker=true), плюс сами маркер/журнал, если есть.
    let mut tree = read_tree(fs, root, true)?;
    for name in [MARKER_NAME, JOURNAL_NAME] {
        if let Ok(data) = fs.read_file(&join(root, name), MAX_FILE_BYTES) {
            tree.push(FileEntry {
                rel: name.to_string(),
                data,
            });
        }
    }
    Ok(tree)
}

fn collect_dirs<F: ScopeFs>(
    fs: &mut F,
    root: &str,
    prefix: &str,
    dirs: &mut Vec<String>,
) -> Result<(), ScopeError> {
    let dir_path = if prefix.is_empty() {
        root.to_string()
    } else {
        join(root, prefix)
    };
    for (name, is_dir, _) in fs.read_dir(&dir_path).map_err(io_err)? {
        if is_dir {
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            validate_rel(&rel)?;
            collect_dirs(fs, root, &rel, dirs)?;
            dirs.push(rel);
        }
    }
    Ok(())
}

/// Отзыв: копия удаляется целиком. Без маркера — отказ: чужие папки не
/// удаляем, даже если пользователь ошибся путём.
pub fn revoke<F: ScopeFs>(fs: &mut F, copy_root: &str) -> Result<(), ScopeError> {
    let copy_root = validate_root(copy_root)?;
    let _ = read_marker(fs, &copy_root)?;
    delete_tree(fs, &copy_root)
}

/// Применение копии в оригинал — только явной отдельной командой
/// (вызывающий обязан получить подтверждение пользователя) и только если
/// оригинал не изменился с момента копирования. После применения база
/// маркера обновляется на новое состояние.
pub fn apply_to_original<F: ScopeFs>(
    fs: &mut F,
    source: &str,
    copy_root: &str,
) -> Result<usize, ScopeError> {
    let source = validate_root(source)?;
    let copy_root = validate_root(copy_root)?;
    if source == copy_root || is_within(&source, &copy_root) || is_within(&copy_root, &source) {
        return Err(ScopeError::Nested);
    }
    let (base, marker_source) = read_marker(fs, &copy_root)?;
    if marker_source != source {
        return Err(ScopeError::BaseChanged);
    }
    let orig = read_tree(fs, &source, false)?;
    if fingerprint(&orig) != base {
        return Err(ScopeError::BaseChanged);
    }
    let copy = read_tree(fs, &copy_root, true)?;
    let mut changed = 0usize;
    for f in &copy {
        let same = orig
            .iter()
            .find(|o| o.rel == f.rel)
            .is_some_and(|o| o.data == f.data);
        if !same {
            ensure_parents(fs, &source, &f.rel)?;
            fs.write_file(&join(&source, &f.rel), &f.data)
                .map_err(io_err)?;
            changed += 1;
        }
    }
    for o in &orig {
        if !copy.iter().any(|f| f.rel == o.rel) {
            fs.remove(&join(&source, &o.rel)).map_err(io_err)?;
            changed += 1;
        }
    }
    let new_base = fingerprint(&copy);
    fs.write_file(
        &join(&copy_root, MARKER_NAME),
        marker_text(new_base, &source).as_bytes(),
    )
    .map_err(io_err)?;
    journal(
        fs,
        &copy_root,
        &format!("applied to {source} changed={changed} base={new_base:016x}"),
    );
    Ok(changed)
}
