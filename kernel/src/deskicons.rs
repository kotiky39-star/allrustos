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
    let cols = cols_for(s.width());
    let bottom = s.height().saturating_sub(crate::desktop::TASKBAR_HEIGHT);
    let list = LIST.lock();
    let sel = SEL.load(Ordering::Relaxed);
    for (i, e) in list.iter().enumerate() {
        let (cx, cy) = pos_of(i, cols);
        if cy + BOX_H > bottom { break; }
        let ic = match e.kind { 1 => &icons::FOLDER, 3 => &icons::NOTE, _ => &icons::FILE };
        icons::draw(s, cx + (BOX_W - 16) / 2, cy + 4, ic, theme::text());
        for (j, ch) in e.name.chars().take(8).enumerate() {
            s.draw_glyph(cx + j * 8, cy + 24, crate::font::glyph_char(ch), theme::text_dim(), theme::bg());
        }
        if i == sel { gfx::rect_rounded_outline(s, cx, cy, BOX_W, BOX_H, theme::radius::MD, theme::accent()); }
    }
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
        1 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, "/bin/files.elf", &[String::from("files"), path], "/"); }
        3 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, "/bin/notes.elf", &[String::from("notes"), path], "/"); }
        2 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, &path, &[name], "/"); }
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
