//! F7: иконки рабочего стола — содержимое «/» сеткой 64px поверх обоев.
//!
//! Список читает задача `deskd` (VOLUME — Mutex, поэтому не в композиторе и не
//! в inputd). Компоновщик перерисовывает обои+иконки только при смене
//! [`generation`], поэтому лишних пересборок нет.
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use crate::gfx::Surface;
use crate::sync::SpinLock;
use crate::{gfx, icons, theme, vfs, window};

/// Шаг сетки по горизонтали (иконка 64 + зазор 8).
pub const CELL: usize = 72;
/// Высота слота (иконка+подпись 44 + зазор 12).
const ROW: usize = 56;
const BOX_W: usize = 64;
const BOX_H: usize = 44;
pub const ICON_X0: usize = 8;
pub const ICON_Y0: usize = 32;
const MAX_ICONS: usize = 60;
/// Sentinel контекстного меню иконки (отличается от меню пустого стола).
pub const ICON_CTX: window::WindowId = u32::MAX - 1;

/// 0 = файл, 1 = каталог, 2 = .elf, 3 = .txt
#[derive(Clone)]
pub struct Entry { pub name: String, pub kind: u8 }

static LIST: SpinLock<Vec<Entry>> = SpinLock::new("deskicons", Vec::new());
static GEN: AtomicU64 = AtomicU64::new(0);
static SEL: AtomicUsize = AtomicUsize::new(usize::MAX);
static PEND_NAME: SpinLock<Option<String>> = SpinLock::new("deskicons-pend", None);

pub fn generation() -> u64 { GEN.load(Ordering::Relaxed) }
pub fn selected() -> usize { SEL.load(Ordering::Relaxed) }

/// The same viewport gates rendering and hit-testing. A clipped slot is
/// not actionable (notably in the reserved island/taskbar strip).
struct Grid {
    cols: usize,
    rows: usize,
}

impl Grid {
    fn new(w: usize, h: usize) -> Self {
        let cols = (w.saturating_sub(ICON_X0) / CELL).max(1);
        let bottom = h.saturating_sub(crate::desktop::TASKBAR_HEIGHT);
        let rows = if w < ICON_X0 + BOX_W || bottom < ICON_Y0 + BOX_H {
            0
        } else {
            (bottom - ICON_Y0 - BOX_H) / ROW + 1
        };
        Self { cols, rows }
    }

    fn pos_of(&self, i: usize) -> Option<(usize, usize)> {
        let row = i / self.cols;
        if row >= self.rows { return None; }
        Some((ICON_X0 + (i % self.cols) * CELL, ICON_Y0 + row * ROW))
    }

    fn index_at(&self, x: i32, y: i32) -> Option<usize> {
        let dx = usize::try_from(x).ok()?.checked_sub(ICON_X0)?;
        let dy = usize::try_from(y).ok()?.checked_sub(ICON_Y0)?;
        let (col, row) = (dx / CELL, dy / ROW);
        if col >= self.cols || row >= self.rows || dx % CELL >= BOX_W || dy % ROW >= BOX_H {
            return None;
        }
        row.checked_mul(self.cols)?.checked_add(col)
    }
}

/// Перечитать корень. Вызывают deskd и задачи файловых операций.
pub fn refresh() {
    let entries = match vfs::list("/", "/") { Ok(v) => v, Err(_) => return };
    let mut v: Vec<Entry> = Vec::new();
    for e in entries {
        if v.len() >= MAX_ICONS { break; }
        let low = e.name.to_ascii_lowercase();
        let kind = if e.is_dir() { 1 } else if low.ends_with(".elf") { 2 } else if low.ends_with(".txt") { 3 } else { 0 };
        v.push(Entry { name: e.name, kind });
    }
    let same = {
        let l = LIST.lock();
        l.len() == v.len() && l.iter().zip(v.iter()).all(|(a, b)| a.name == b.name && a.kind == b.kind)
    };
    if same { return; }
    *LIST.lock() = v;
    GEN.fetch_add(1, Ordering::Relaxed);
    window::bump();
}

/// Рисует иконки поверх обоев (компоновщик — при смене generation).
pub fn draw(s: &mut Surface) {
    let grid = Grid::new(s.width(), s.height());
    let list = LIST.lock();
    let sel = SEL.load(Ordering::Relaxed);
    for (i, e) in list.iter().enumerate() {
        let Some((cx, cy)) = grid.pos_of(i) else { break };
        let ic = match e.kind { 1 => &icons::FOLDER, 3 => &icons::NOTE, _ => &icons::FILE };
        icons::draw(s, cx + (BOX_W - 16) / 2, cy + 4, ic, theme::text());
        for (j, b) in e.name.bytes().take(8).enumerate() {
            s.draw_char(cx + j * 8, cy + 24, b, theme::text_dim(), theme::bg());
        }
        if i == sel { gfx::rect_rounded_outline(s, cx, cy, BOX_W, BOX_H, theme::radius::MD, theme::accent()); }
    }
}

/// Индекс иконки под курсором (экранные координаты).
pub fn hit(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<usize> {
    let i = Grid::new(screen_w, screen_h).index_at(mx, my)?;
    (i < LIST.lock().len()).then_some(i)
}

pub fn select(i: Option<usize>) {
    let v = i.unwrap_or(usize::MAX);
    if SEL.load(Ordering::Relaxed) != v {
        SEL.store(v, Ordering::Relaxed);
        GEN.fetch_add(1, Ordering::Relaxed);
        window::bump();
    }
}

/// Двойной клик / Open: каталог -> files, .txt -> notes, .elf -> spawn.
pub fn open(i: usize) {
    let (name, kind) = {
        let l = LIST.lock();
        match l.get(i) { Some(e) => (e.name.clone(), e.kind), None => return }
    };
    let path = alloc::format!("/{}", name);
    match kind {
        1 => { let _ = crate::process::spawn("/bin/files.elf", &[String::from("files")], "/"); }
        3 => { let _ = crate::process::spawn("/bin/notes.elf", &[path], "/"); }
        2 => { let _ = crate::process::spawn(&path, &[name], "/"); }
        _ => {}
    }
}

extern "C" fn rm_task(_arg: u64) {
    let name = PEND_NAME.lock().take();
    if let Some(n) = name {
        let path = alloc::format!("/{}", n);
        let _ = vfs::unlink("/", &path);
        refresh();
    }
}

/// Delete из контекстного меню: unlink в отдельной задаче (диск вне inputd).
pub fn request_delete(i: usize) {
    let n = { let l = LIST.lock(); l.get(i).map(|e| e.name.clone()) };
    if let Some(n) = n {
        *PEND_NAME.lock() = Some(n);
        let _ = crate::scheduler::spawn_kernel("deskrm", rm_task, 0);
    }
}

extern "C" fn deskd(_arg: u64) {
    loop {
        if crate::scheduler::current_killed() { return; }
        refresh();
        crate::time::sleep_ms(2000);
    }
}

pub fn start() { let _ = crate::scheduler::spawn_kernel("deskd", deskd, 0); }
