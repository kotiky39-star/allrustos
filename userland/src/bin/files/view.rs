//! Состояние списка. По экранному индексу выбирается полная запись каталога.
//! Обрезка длинной подписи влияет только на отображение.

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use userland::{
    directory::{Entry, read_dir},
    errno, io,
};

// Первые 40 пикселей отданы системному заголовку окна.
pub const HEADER: usize = 28;
pub const TOP_Y: usize = 40;
pub const ROW: usize = 18;
pub const PAD: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum Hit {
    Item(usize),
}

/// Отрисовка и обработка клика используют одну геометрию даже после resize.
pub struct Layout {
    pub rows: usize,
    pub right: usize,
}

impl Layout {
    pub fn new(w: usize, h: usize, count: usize) -> Self {
        let rows = (h.saturating_sub(TOP_Y + PAD) / ROW).max(1);
        let right = if count > rows { w.saturating_sub(8) } else { w };
        Self { rows, right }
    }

    pub fn hit(&self, view: &View, x: i32, y: i32) -> Option<Hit> {
        let x = usize::try_from(x).ok()?;
        let y = usize::try_from(y).ok()?;
        let row = y.checked_sub(TOP_Y)? / ROW;
        let index = view.top + row;
        (x < self.right && row < self.rows && index < view.entries.len())
            .then_some(Hit::Item(index))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Directory(String),
    Notes(String),
    Program(String),
}

pub struct View {
    pub cwd: String,
    pub entries: Vec<Entry>,
    /// A valid row index, or entries.len() when there is no selection.
    pub selected: usize,
    pub top: usize,
    stale: bool,
}

impl View {
    pub fn load(path: &str) -> io::Result<Self> {
        if !path.starts_with('/') || path.contains('\0') {
            return Err(io::Error::Os(errno::EINVAL));
        }
        if path.len() > abi::sys::MAX_PATH_BYTES {
            return Err(io::Error::Os(errno::ENAMETOOLONG));
        }
        let mut cwd = String::new();
        cwd.try_reserve_exact(path.len())
            .map_err(|_| io::Error::Os(errno::ENOMEM))?;
        for part in path.split('/') {
            match part {
                "" | "." => {}
                ".." => cwd.truncate(cwd.rfind('/').unwrap_or(0)),
                name => {
                    cwd.push('/');
                    cwd.push_str(name);
                }
            }
        }
        if cwd.is_empty() {
            cwd.push('/');
        }
        let entries = read_dir(&cwd)?;
        Ok(Self {
            cwd,
            entries,
            selected: 0,
            top: 0,
            stale: false,
        })
    }

    /// Возвращаемся к каталогу, из которого вышли. При ошибке чтения
    /// оставляем старый снимок и позицию на месте.
    pub fn up(&mut self, rows: usize) -> io::Result<()> {
        if self.cwd == "/" {
            return Ok(());
        }
        let (parent, name) = self.cwd.rsplit_once('/').ok_or(io::Error::InvalidResult)?;
        let mut next = Self::load(if parent.is_empty() { "/" } else { parent })?;
        let index = next
            .entries
            .iter()
            .position(|e| e.is_dir && e.name == name)
            .unwrap_or(0);
        next.select(index, rows);
        *self = next;
        Ok(())
    }

    pub fn refresh(&mut self, rows: usize) -> io::Result<()> {
        let fresh = match read_dir(&self.cwd) {
            Ok(fresh) => fresh,
            Err(error) => {
                self.stale = true;
                return Err(error);
            }
        };
        // Full READDIR component and type are identity; neither displayed
        // abbreviation nor the old screen row authorizes an action.
        let restored = self.entries.get(self.selected).and_then(|current| {
            let mut matching = fresh.iter().enumerate().filter(|(_, row)| {
                row.is_dir == current.is_dir && row.name.as_bytes() == current.name.as_bytes()
            });
            let (index, _) = matching.next()?;
            matching.next().is_none().then_some(index)
        });
        self.selected = restored.unwrap_or(fresh.len());
        self.entries = fresh;
        self.stale = false;
        self.reflow(rows);
        Ok(())
    }

    pub fn is_stale(&self) -> bool {
        self.stale
    }

    /// Keep a real selection visible without selecting a replacement row.
    pub fn reflow(&mut self, rows: usize) {
        let rows = rows.max(1);
        self.top = self.top.min(self.entries.len().saturating_sub(rows));
        if self.selected < self.entries.len() {
            self.top = self
                .top
                .min(self.selected)
                .max((self.selected + 1).saturating_sub(rows));
        }
    }

    pub fn select(&mut self, index: usize, rows: usize) {
        if self.stale {
            return;
        }
        self.selected = index.min(self.entries.len().saturating_sub(1));
        self.reflow(rows);
    }

    pub fn move_selection(&mut self, delta: isize, rows: usize) {
        let index = if self.selected < self.entries.len() {
            self.selected.saturating_add_signed(delta)
        } else {
            self.top
        };
        self.select(index, rows);
    }

    pub fn scroll(&mut self, delta: i8, rows: usize) {
        if self.stale {
            return;
        }
        let rows = rows.max(1);
        self.top = self
            .top
            .saturating_add_signed(-3 * isize::from(delta))
            .min(self.entries.len().saturating_sub(rows));
        if self.selected < self.entries.len() {
            self.selected = self.selected.clamp(self.top, self.top + rows - 1);
        }
    }

    pub fn target(&self) -> io::Result<Option<Target>> {
        if self.stale {
            return Ok(None);
        }
        let Some(entry) = self.entries.get(self.selected) else {
            return Ok(None);
        };
        let path = entry.path(&self.cwd)?;
        if entry.is_dir {
            return Ok(Some(Target::Directory(path)));
        }
        let ext = entry.name.rsplit_once('.').map_or("", |(_, ext)| ext);
        Ok(if ext.eq_ignore_ascii_case("txt") {
            Some(Target::Notes(path))
        } else if ext.eq_ignore_ascii_case("elf") {
            Some(Target::Program(path))
        } else {
            None
        })
    }
}

/// В узкой строке сохраняем и начало имени, и расширение.
pub fn label(name: &str, cols: usize) -> Cow<'_, str> {
    let Some((end, _)) = name.char_indices().nth(cols) else {
        return Cow::Borrowed(name);
    };
    if cols < 6 {
        return Cow::Borrowed(&name[..end]);
    }
    let right = (cols - 2) / 2;
    let left = cols - 2 - right;
    let end = name.char_indices().nth(left).unwrap().0;
    let start = name.char_indices().rev().nth(right - 1).unwrap().0;
    Cow::Owned(format!("{}..{}", &name[..end], &name[start..]))
}
