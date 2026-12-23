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
use crate::{gfx, theme, vfs, window};
use theme::adaptive::{Cache, Rect as ContrastRect, Revision, Role};

#[path = "desktop/pixel_glyphs.rs"]
mod pixel_glyphs;
pub use pixel_glyphs::{Glyph, glyph_alpha20_inner, glyph_for_title};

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

// A fresh VFS listing can arrive between painting and a click. Pin snapshots
// what the user actually clicked; regular desktop hit/open stays unchanged.
struct Painted {
    width: usize,
    height: usize,
    entries: Vec<Entry>,
}
struct Frames {
    staged: Option<Painted>,
    shown: Option<Painted>,
}
static FRAMES: SpinLock<Frames> = SpinLock::new("deskicons-frames", Frames {
    staged: None,
    shown: None,
});
static GEN: AtomicU64 = AtomicU64::new(0);
static SEL: AtomicUsize = AtomicUsize::new(usize::MAX);
static PEND_NAME: SpinLock<Option<String>> = SpinLock::new("deskicons-pend", None);

pub fn generation() -> u64 { GEN.load(Ordering::Relaxed) }
pub fn selected() -> usize { SEL.load(Ordering::Relaxed) }

fn cols_for(w: usize) -> usize { (w.saturating_sub(ICON_X0) / CELL).max(1) }
fn pos_of(i: usize, cols: usize) -> (usize, usize) {
    (ICON_X0 + (i % cols) * CELL, ICON_Y0 + (i / cols) * ROW)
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
    let (width, height) = (s.width(), s.height());
    let cols = cols_for(width);
    let bottom = height.saturating_sub(crate::desktop::TASKBAR_HEIGHT);
    let mut painted = LIST.lock().clone();
    let visible = painted.iter().enumerate().take_while(|(i, _)| {
        let (cx, cy) = pos_of(*i, cols);
        cx < width && cy + BOX_H <= bottom
    }).count();
    painted.truncate(visible);
    let sel = SEL.load(Ordering::Relaxed);
    // Each card is painted once into the cached backdrop. Probe the actual
    // wallpaper, and don't keep a cache of regions that cannot be revisited.
    let mut ink = Cache::<0>::new();
    let revision = Revision::new(s.generation(), theme::generation(), generation());
    for (i, e) in painted.iter().enumerate() {
        let (cx, cy) = pos_of(i, cols);
        let icon = match e.kind {
            1 => Glyph::Folder,
            2 => Glyph::Executable,
            _ => Glyph::Document,
        };
        let card = ContrastRect::new(cx as i32, cy as i32, BOX_W, BOX_H);
        let icon_box = ContrastRect::new((cx + (BOX_W - 20) / 2 + 2) as i32, (cy + 5) as i32, 16, 16);
        let _ = ink.alpha_mask(s, icon_box, glyph_alpha20_inner(icon), card, Role::Icon, revision);
        let count = e.name.chars().take(8).count();
        let tx = cx + (BOX_W - count * 8) / 2;
        for (j, ch) in e.name.chars().take(count).enumerate() {
            let _ = ink.glyph8(s, (tx + j * 8) as i32, (cy + 24) as i32, crate::font::glyph_char(ch), card, revision);
        }
        if i == sel { gfx::rect_rounded_outline(s, cx, cy, BOX_W, BOX_H, theme::radius::MD, theme::accent()); }
    }
    let old = FRAMES.lock().staged.replace(Painted { width, height, entries: painted });
    drop(old);
}

/// Commit card identities after the exact composed frame reaches the framebuffer,
/// not when a throttled compositor prepares its offscreen wallpaper.
pub fn publish_drawn() {
    let old = {
        let mut frames = FRAMES.lock();
        if let Some(frame) = frames.staged.take() {
            frames.shown.replace(frame)
        } else {
            None
        }
    };
    drop(old);
}

/// Path for Pin only. Capture identity while the last displayed card is the
/// target. Stale screen sizes, blank cells and unsupported kinds yield None.
pub fn painted_hit_path(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<String> {
    let x = usize::try_from(mx).ok()?;
    let y = usize::try_from(my).ok()?;
    if x < ICON_X0 || y < ICON_Y0 || x >= screen_w || y >= screen_h {
        return None;
    }
    let frames = FRAMES.lock();
    let snapshot = frames.shown.as_ref()?;
    if snapshot.width != screen_w || snapshot.height != screen_h {
        return None;
    }
    let cols = cols_for(snapshot.width);
    let x = x - ICON_X0;
    let y = y - ICON_Y0;
    let col = x / CELL;
    if col >= cols || x % CELL >= BOX_W || y % ROW >= BOX_H {
        return None;
    }
    let index = (y / ROW).checked_mul(cols)?.checked_add(col)?;
    let entry = snapshot.entries.get(index)?;
    let basename = entry.name.as_str();
    // Same text suffix as Shelf, without changing ordinary desktop Open.
    // A real directory named *.md remains a directory.
    let markdown = entry.kind == 0
        && basename.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("md"));
    if !matches!(entry.kind, 1 | 3) && !markdown {
        return None;
    }
    if basename.is_empty() || matches!(basename, "." | "..")
        || basename.chars().any(|c| matches!(c, '/' | '\\') || c.is_control())
    {
        return None;
    }
    let mut path = String::with_capacity(basename.len() + 1);
    path.push('/');
    path.push_str(basename);
    Some(path)
}

/// Индекс иконки под курсором (экранные координаты).
pub fn hit(mx: i32, my: i32, screen_w: usize) -> Option<usize> {
    if mx < 0 || my < 0 { return None; }
    let cols = cols_for(screen_w);
    let list = LIST.lock();
    for i in 0..list.len() {
        let (cx, cy) = pos_of(i, cols);
        let (mx, my) = (mx as usize, my as usize);
        if mx >= cx && mx < cx + BOX_W && my >= cy && my < cy + BOX_H { return Some(i); }
    }
    None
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
        1 => { let _ = crate::process::spawn_gui("/bin/files.elf", &[String::from("files")], "/", "icon"); }
        3 => { let _ = crate::process::spawn_gui("/bin/notes.elf", &[path], "/", "icon"); }
        2 => { let _ = crate::process::spawn_gui(&path, &[name], "/", "icon"); }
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
