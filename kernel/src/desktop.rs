//! Рабочий стол: процедурные обои + панель задач.
use crate::gfx::{self, Surface};
use crate::theme;
use crate::window;
use crate::sync::SpinLock;

#[path = "fonts/onest_title.rs"]
mod onest_title;


pub const TASKBAR_HEIGHT: usize = 80;
pub const ISLAND_Y: usize = 16; // 16 px от нижнего края панели (высота панели 80, острова на 16..64)
pub const ISLAND_H: usize = 48;
pub const CORE_W: usize = 48;
pub const GAP: usize = 12;
pub const REGULATOR_SIZE: usize = 56;
pub const REGULATOR_MARGIN: usize = 16;

mod heliosphere;

fn render_wallpaper(surface: &mut Surface, light: bool, accent: u32) {
    let (w, h, format) = (surface.width(), surface.height(), surface.format());
    let mut scene = heliosphere::Scene { pixels: surface.pixels_mut_full_write(), w, h, light, accent };
    scene.render(|rgb| format.encode(rgb));
}

pub fn draw_wallpaper(surface: &mut Surface) {
    render_wallpaper(surface, theme::is_light(), theme::accent());
}

/// WP15.9: Same production renderer, explicitly independent of current theme
/// and initial Surface content. The checksums cover every pixel, not a crop.
pub fn wallpaper_self_test() -> Result<&'static str, &'static str> {
    let mut surface = Surface::new(320, 240, gfx::PixelFormat::from_device_bgr(true))
        .ok_or("wallpaper test allocation")?;
    for (light, accent, expected) in [
        (false, 0x4fd1b5, 0x30e8ac1208391196u64),
        (true, 0x0b8570, 0xf8bb3555c860581eu64),
    ] {
        for fill in [0x00ff00, 0xff00ff] {
            surface.pixels_mut().fill(fill);
            render_wallpaper(&mut surface, light, accent);
            if heliosphere::checksum(surface.pixels()) != expected {
                return Err("wallpaper frame checksum mismatch");
            }
        }
    }
    Ok("wallpaper frame checksums passed")
}

pub const CORE_X: usize = 16;
pub const TASK_TILE_W: usize = 44;
pub const TASK_TILE_H: usize = 40;
pub const TASK_TILE_GAP: usize = 4;
pub const TASKS_X: usize = CORE_X + CORE_W + GAP; // 76

pub fn taskbar_button_rect(i: usize) -> (usize, usize, usize, usize) {
    // Внутри острова задач (внутренний отступ 4 px)
    let bx = TASKS_X + 4 + i * (TASK_TILE_W + TASK_TILE_GAP);
    let by = ISLAND_Y + 4;
    (bx, by, TASK_TILE_W, TASK_TILE_H)
}

pub fn taskbar_capacity(screen_w: usize) -> usize {
    let tray_w = 160; // ширина трея
    let available = screen_w.saturating_sub(TASKS_X).saturating_sub(tray_w).saturating_sub(REGULATOR_SIZE + REGULATOR_MARGIN + GAP);
    available / (TASK_TILE_W + TASK_TILE_GAP)
}

pub fn taskbar_hit(mx: i32, my: i32, screen_w: usize, screen_h: usize, count: usize) -> Option<usize> {
    if mx < 0 || my < 0 {
        return None;
    }
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT) as i32;
    let ly = my - bar_top;
    if ly < ISLAND_Y as i32 || ly >= (ISLAND_Y + ISLAND_H) as i32 {
        return None;
    }
    let (lx, _ly) = (mx as usize, (ly - ISLAND_Y as i32) as usize);
    for i in 0..count.min(taskbar_capacity(screen_w)) {
        let (x, _y, w, h) = taskbar_button_rect(i);
        if lx >= x && lx < x + w && _ly >= 4 && _ly < 4 + h {
            return Some(i);
        }
    }
    None
}

pub fn draw_taskbar(surface: &mut Surface) {
    let w = surface.width();
    let bar_top = surface.height().saturating_sub(TASKBAR_HEIGHT);
    
    // Эта offscreen-полоса переиспользуется. Сглаживание углов смешивает
    // новый цвет с текущим пикселем, поэтому начинаем с фона новой Surface,
    // а не со старых пикселей панели (в том числе предыдущей темы).
    surface.clear(0);
    // Остров 1: «Ядро» (Core)
    let core_x = CORE_X;
    let island_y = bar_top + ISLAND_Y;
    gfx::rect_rounded_fill(surface, core_x, island_y, CORE_W, ISLAND_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, core_x, island_y, CORE_W, ISLAND_H, theme::radius::LG, theme::border());
    // Center the 16px ink region of the approved 20px navigation icon.
    crate::icons::draw(surface, core_x + (CORE_W - 16) / 2, island_y + (ISLAND_H - 16) / 2, &crate::icons::LAUNCHER, theme::accent());

    // Остров 2: «Задачи» (Tasks island)
    let items = window::list();
    let cap = taskbar_capacity(w);
    let tasks_w = if items.is_empty() { 52 } else { 8 + items.len().min(cap) * (TASK_TILE_W + TASK_TILE_GAP) };
    let tasks_x = TASKS_X;
    gfx::rect_rounded_fill(surface, tasks_x, island_y, tasks_w, ISLAND_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, tasks_x, island_y, tasks_w, ISLAND_H, theme::radius::LG, theme::border());

    let (cmx, cmy) = crate::mouse::position();
    let sh = crate::framebuffer::get().map(|f| f.height()).unwrap_or(0);
    let hover_idx = taskbar_hit(cmx, cmy, w, sh, items.len());

    for (i, (_id, title, focused, minimized)) in items.iter().take(cap).enumerate() {
        let (bx, by, bw, bh) = taskbar_button_rect(i);
        let by = bar_top + by;
        let active = *focused && !*minimized;
        let hover = hover_idx == Some(i);

        let fill = if active { theme::raised() } else if hover { theme::border() } else { theme::elevated() };
        let fg = if *minimized { theme::text_dim() } else { theme::text() };

        gfx::rect_rounded_fill(surface, bx, by, bw, bh, theme::radius::MD, fill);
        if active {
            // «Луч» на активной задаче (18×3 вверху плитки)
            gfx::rect_filled(surface, bx + (bw - 18) / 2, by + 2, 18, 3, theme::accent());
        }
        // Иконка приложения (24×24)
        crate::icons::draw(surface, bx + (bw - 24) / 2, by + 8, crate::icons::for_title(title), fg);
    }

    // Остров 3: «Трей» (Tray) + Регулятор справа
    let tray_w = 140;
    let reg_size = REGULATOR_SIZE;
    let tray_x = w.saturating_sub(reg_size + REGULATOR_MARGIN + GAP + tray_w);
    
    gfx::rect_rounded_fill(surface, tray_x, island_y, tray_w, ISLAND_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, tray_x, island_y, tray_w, ISLAND_H, theme::radius::LG, theme::border());

    // Сеть и диск в трее
    let tray_icons_y = island_y + 12;
    crate::icons::draw(surface, tray_x + 12, tray_icons_y, &crate::icons::DISK, theme::text_dim());
    crate::icons::draw(surface, tray_x + 36, tray_icons_y, &crate::icons::SPEAKER, theme::text_dim());
    gfx::vline(surface, tray_x + 64, island_y + 10, 28, theme::border());

    // Часы в трее
    update_clock(surface, tray_x + 72, island_y + 16);

    // Регулятор (Regulator) 56 px в правом нижнем углу
    let reg_x = w.saturating_sub(reg_size + REGULATOR_MARGIN);
    let reg_y = bar_top + (TASKBAR_HEIGHT - reg_size) / 2;
    gfx::circle_filled(surface, (reg_x + reg_size / 2) as i32, (reg_y + reg_size / 2) as i32, (reg_size / 2) as i32, theme::elevated());
    gfx::circle_outline(surface, (reg_x + reg_size / 2) as i32, (reg_y + reg_size / 2) as i32, (reg_size / 2) as i32, theme::accent());
    // Иконка динамика / звук на регуляторе
    crate::icons::draw(surface, reg_x + 16, reg_y + 16, &crate::icons::SPEAKER, theme::accent());
}

pub fn update_clock(surface: &mut Surface, start_x: usize, start_y: usize) {
    let now = crate::rtc::now();
    let mut buf = [b' '; 5];
    buf[0] = b'0' + (now.hour / 10);
    buf[1] = b'0' + (now.hour % 10);
    buf[2] = b':';
    buf[3] = b'0' + (now.minute / 10);
    buf[4] = b'0' + (now.minute % 10);
    
    for (i, &ch) in buf.iter().enumerate() {
        surface.draw_char(start_x + i * 8, start_y, ch, theme::text(), theme::elevated());
    }
}


/// Полоса заголовка окна, рисуется композитором ПОВЕРХ поверхности окна
/// (в backbuffer, абсолютные координаты экрана), поэтому приложение не может
/// её затереть. C1d-2a: фон + название, без кнопок (кнопки — 2b).

pub fn draw_titlebar(bb: &mut Surface, x: i32, y: i32, w: usize, title: &str, focused: bool) {
    let bx = x.max(0) as usize;
    let by = y.max(0) as usize;
    let title_h = crate::window::TITLE_H;
    let title_fg = if focused { theme::text() } else { theme::text_dim() };
    let btn = crate::window::BTN;

    // Фон заголовка.
    bb.fill_rect(bx, by, w, title_h, theme::surface());

    // «Луч» активного окна (DESIGN.md §5.1, §4.4).
    if focused {
        let ray_x = bx + (w.saturating_sub(theme::size::RAY_W)) / 2;
        gfx::rect_filled(bb, ray_x, by, theme::size::RAY_W, theme::size::RAY_H, theme::accent());
    }

    // Разделитель под заголовком.
    gfx::hline(bb, bx, by + title_h - 1, w, theme::border());

    // Значок приложения: чип 24×24 со скруглением 6, иконка 16×16 внутри.
    let chip_x = bx + 16;
    let chip_y = by + (title_h.saturating_sub(24)) / 2;
    gfx::rect_rounded_fill(bb, chip_x, chip_y, 24, 24, 6, theme::raised());
    crate::icons::draw(bb, chip_x + 4, chip_y + 4, crate::icons::for_title(title), title_fg);

    // Onest title, shared 16 px raster cell, semibold when focused.
    let tx = bx + 16 + 24 + 10;
    let ty = by + (title_h - onest_title::HEIGHT) / 2;
    let text_limit = bx + w.saturating_sub(98); // no overlap with caption buttons
    onest_title::draw(bb, tx, ty, text_limit.saturating_sub(tx), title, title_fg, focused);

    // Капсула кнопок (DESIGN.md §4.4): высота 28, отступ 6 от правого края,
    // внутренний отступ 3, промежуток 2, кнопки 24×24.
    let (group_x, group_y, group_w, btn_y) = crate::window::caption_group(w);
    let group_h = 28usize;
    gfx::rect_rounded_fill(
        bb,
        bx + group_x,
        by + group_y,
        group_w,
        group_h,
        group_h / 2,
        theme::raised(),
    );
    gfx::rect_rounded_outline(
        bb,
        bx + group_x,
        by + group_y,
        group_w,
        group_h,
        group_h / 2,
        theme::border(),
    );

    // Кнопки внутри капсулы: minimize, maximize, close.
    let hover_btn: Option<usize> = (|| {
        let (cmx, cmy) = crate::mouse::position();
        let rx = cmx - bx as i32;
        let ry = cmy - by as i32;
        if rx >= 0 && ry >= 0 && (rx as usize) < w && (ry as usize) < title_h {
            let rx = rx as usize;
            let ry = ry as usize;
            if ry >= group_y && ry < group_y + group_h {
                for i in 0..3usize {
                    let bx_ = crate::window::caption_btn_x(w, i);
                    if rx >= bx_ && rx < bx_ + btn && ry >= btn_y && ry < btn_y + btn {
                        return Some(i);
                    }
                }
            }
        }
        None
    })();
    let ky = by + btn_y;

    for i in 0..3usize {
        let btn_x = bx + crate::window::caption_btn_x(w, i);
        let cx = btn_x as i32 + (btn as i32) / 2;
        let cy = ky as i32 + (btn as i32) / 2;
        let is_hover = hover_btn == Some(i);
        let is_close = i == 2;

        // Подложка кнопки при наведении.
        if is_hover {
            let fill = if is_close { theme::danger() } else { theme::border_strong() };
            gfx::circle_filled(bb, cx, cy, (btn / 2) as i32, fill);
        }
        // Обводка кнопки.
        gfx::circle_outline(bb, cx, cy, (btn / 2) as i32, theme::border());

        // Глиф (12 px, толщина 2).
        let glyph = if is_hover { theme::text() } else { theme::text_faint() };
        let gx = btn_x + 6;
        let gy = ky + btn / 2;
        match i {
            0 => {
                // minimize: горизонтальная черта.
                gfx::hline(bb, gx, gy, 12, glyph);
                gfx::hline(bb, gx, gy.saturating_add(1), 12, glyph);
            }
            1 => {
                // maximize: вложенный квадрат.
                gfx::rect_outline(bb, btn_x + 4, ky + 4, btn - 8, btn - 8, glyph);
                gfx::rect_outline(bb, btn_x + 6, ky + 6, btn - 12, btn - 12, glyph);
            }
            2 => {
                // close: крестик. Наведённая кнопка «закрыть» — заливка danger,
                // глиф #2A0A0A (DESIGN.md §5.1).
                if is_hover && is_close {
                    gfx::line(bb, (btn_x + 4) as i32, (ky + 4) as i32,
                              (btn_x + btn - 5) as i32, (ky + btn - 5) as i32, 0x2A0A0A);
                    gfx::line(bb, (btn_x + btn - 5) as i32, (ky + 4) as i32,
                              (btn_x + 4) as i32, (ky + btn - 5) as i32, 0x2A0A0A);
                } else {
                    gfx::line(bb, (btn_x + 4) as i32, (ky + 4) as i32,
                              (btn_x + btn - 5) as i32, (ky + btn - 5) as i32, theme::error());
                    gfx::line(bb, (btn_x + btn - 5) as i32, (ky + 4) as i32,
                              (btn_x + 4) as i32, (ky + btn - 5) as i32, theme::error());
                }
            }
            _ => {}
        }
    }
}







// =============================================================================
// F3: контекстное меню правого клика. Листовой замок CTX (внутри него WINDOWS
// не берётся), поэтому порядок блокировок не нарушается. Открытие/закрытие
// бампит генерацию — композитор пересоберёт кадр.
// =============================================================================

/// (x, y, окно-цель) в экранных координатах; None — меню закрыто.
static CTX: SpinLock<Option<(i32, i32, window::WindowId)>> = SpinLock::new("ctx_menu", None);
const CTX_W: usize = 160;
const CTX_ITEM_H: usize = 28;
const CTX_ITEMS: &[&str] = &["Minimize", "Maximize", "Close"];
/// F3: пункты меню на пустом рабочем столе (Paste — disabled).
const DESK_ITEMS: &[&str] = &["New Folder", "Paste", "Settings", "Sysinfo"];
/// F7: пункты контекстного меню иконки рабочего стола.
const ICON_ITEMS: &[&str] = &["Open", "Delete"];
/// F3: sentinel вместо id окна = меню рабочего стола.
pub const DESKTOP_CTX: window::WindowId = u32::MAX;
fn ctx_items(id: window::WindowId) -> &'static [&'static str] {
    if id == DESKTOP_CTX { DESK_ITEMS } else if id == crate::deskicons::ICON_CTX { ICON_ITEMS } else { CTX_ITEMS }
}

pub fn ctx_open(x: i32, y: i32, id: window::WindowId) {
    *CTX.lock() = Some((x, y, id));
    window::bump();
}

pub fn ctx_close() {
    let had = CTX.lock().take().is_some();
    if had {
        window::bump();
    }
}

pub fn ctx_is_open() -> bool {
    CTX.lock().is_some()
}

pub fn ctx_target() -> Option<window::WindowId> {
    CTX.lock().map(|(_, _, id)| id)
}

/// Прямоугольник меню с прижимом к краям экрана.
fn ctx_rect(screen_w: usize, screen_h: usize) -> Option<(usize, usize, usize, usize)> {
    let (x, y, cid) = (*CTX.lock())?;
    let h = ctx_items(cid).len() * CTX_ITEM_H;
    let x = (x.max(0) as usize).min(screen_w.saturating_sub(CTX_W));
    let y = (y.max(0) as usize).min(screen_h.saturating_sub(h));
    Some((x, y, CTX_W, h))
}

/// Индекс пункта под курсором либо None (мимо меню).
pub fn ctx_hit(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<usize> {
    let (x, y, w, h) = ctx_rect(screen_w, screen_h)?;
    if mx < x as i32 || mx >= (x + w) as i32 || my < y as i32 || my >= (y + h) as i32 {
        return None;
    }
    let k = ((my - y as i32) as usize) / CTX_ITEM_H;
    if k < ctx_items(ctx_target().unwrap_or(0)).len() { Some(k) } else { None }
}

pub fn draw_ctx(bb: &mut Surface, screen_w: usize, screen_h: usize) {
    let Some((x, y, w, h)) = ctx_rect(screen_w, screen_h) else { return };
    gfx::rect_rounded_fill(bb, x, y, w, h, theme::radius::LG, theme::panel());
    gfx::rect_rounded_outline(bb, x, y, w, h, theme::radius::LG, theme::border());
    let desk = ctx_target() == Some(DESKTOP_CTX);
    let items = ctx_items(ctx_target().unwrap_or(0));
    for (k, title) in items.iter().enumerate() {
        let iy = y + k * CTX_ITEM_H;
        let (mx, my) = crate::mouse::position();
        let hover = mx >= x as i32 && mx < (x + w) as i32 && my >= iy as i32
            && my < (iy + CTX_ITEM_H) as i32 && !(desk && k == 1);
        let fill = if hover { theme::accent_hover() } else { theme::panel() };
        if hover {
            let rr = theme::radius::SM;
            let ry = if k == 0 { rr } else { 0 };
            let rh = if k + 1 == items.len() { CTX_ITEM_H.saturating_sub(rr) } else { CTX_ITEM_H };
            gfx::rect_rounded_fill(bb, x, iy + ry, w, rh, rr, fill);
        }
        for (j, ch) in title.bytes().take((w - 16) / 8).enumerate() {
            let cfg = if desk && k == 1 { theme::border() } else { theme::text() };
            bb.draw_char(x + 8 + j * 8, iy + 6, ch, cfg, fill);
        }
    }
}

/// C3: сигнатура наведения на хром. Композитор сравнивает её между кадрами и
/// бампает генерацию: без этого движение мыши не вызывало бы пересборку и hover
/// не обновлялся. Замки берутся последовательно, без вложения.
pub fn hover_signature(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> u64 {
    let mut sig = 0u64;
    let items = window::list();
    if let Some(i) = taskbar_hit(mx, my, screen_w, screen_h, items.len()) {
        sig |= ((i as u64) + 1) << 8;
    }
    if is_launcher_open() {
        sig |= 1;
    }
    sig
}

/// Лаунчер «Ядро» (WP15.6)
static LAUNCHER_OPEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn is_launcher_open() -> bool {
    LAUNCHER_OPEN.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn toggle_launcher() {
    let cur = is_launcher_open();
    LAUNCHER_OPEN.store(!cur, core::sync::atomic::Ordering::Relaxed);
}

pub fn close_launcher() {
    LAUNCHER_OPEN.store(false, core::sync::atomic::Ordering::Relaxed);
}

pub const LAUNCHER_W: usize = 240;
pub const LAUNCHER_H: usize = 220;

pub fn draw_launcher(surface: &mut Surface) {
    if !is_launcher_open() {
        return;
    }
    let screen_h = surface.height();
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT);
    let lx = CORE_X;
    let ly = bar_top.saturating_sub(LAUNCHER_H + 8);

    gfx::rect_rounded_fill(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::border());

    let title = b"QAH";
    for (i, &ch) in title.iter().enumerate() {
        surface.draw_char(lx + 16 + i * 8, ly + 16, ch, theme::accent(), theme::elevated());
    }
    gfx::hline(surface, lx + 12, ly + 36, LAUNCHER_W - 24, theme::border());

    let items = [
        ("Notes", &crate::icons::NOTE),
        ("Paint", &crate::icons::BRUSH),
        ("Files", &crate::icons::FILE),
        ("Sysinfo", &crate::icons::GAUGE),
    ];

    let (cmx, cmy) = crate::mouse::position();
    let item_y_start = ly + 46;
    let item_h = 34;

    for (i, (name, icon)) in items.iter().enumerate() {
        let iy = item_y_start + i * item_h;
        let hover = cmx >= (lx as i32 + 12) && cmx < (lx as i32 + LAUNCHER_W as i32 - 12) &&
                    cmy >= (iy as i32) && cmy < (iy as i32 + item_h as i32);
        
        if hover {
            gfx::rect_rounded_fill(surface, lx + 12, iy, LAUNCHER_W - 24, item_h, theme::radius::MD, theme::raised());
        }

        crate::icons::draw(surface, lx + 20, iy + 5, icon, theme::accent());
        for (j, ch) in name.bytes().enumerate() {
            surface.draw_char(lx + 52 + j * 8, iy + 9, ch, theme::text(), if hover { theme::raised() } else { theme::elevated() });
        }
    }
}

pub fn launcher_hit(mx: i32, my: i32, screen_h: usize) -> Option<usize> {
    if !is_launcher_open() {
        return None;
    }
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT);
    let lx = CORE_X as i32;
    let ly = bar_top.saturating_sub(LAUNCHER_H + 8) as i32;

    if mx < lx || mx >= lx + LAUNCHER_W as i32 || my < ly || my >= ly + LAUNCHER_H as i32 {
        return None;
    }

    let item_y_start = ly + 46;
    let item_h = 34;
    if my < item_y_start {
        return None;
    }
    let idx = ((my - item_y_start) / item_h as i32) as usize;
    if idx < 4 {
        Some(idx)
    } else {
        None
    }
}



/// Пульт / Панель быстрых настроек (WP15.7)
static PULSER_OPEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn is_pulser_open() -> bool {
    PULSER_OPEN.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn toggle_pulser() {
    let cur = is_pulser_open();
    PULSER_OPEN.store(!cur, core::sync::atomic::Ordering::Relaxed);
}

pub fn close_pulser() {
    PULSER_OPEN.store(false, core::sync::atomic::Ordering::Relaxed);
}

pub fn title_font_self_test() -> Result<(), &'static str> {
    onest_title::self_test()
}

pub const PULSER_W: usize = 240;
pub const PULSER_H: usize = 200;

pub fn draw_pulser(surface: &mut Surface) {
    if !is_pulser_open() {
        return;
    }
    let w = surface.width();
    let screen_h = surface.height();
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT);
    let px = w.saturating_sub(PULSER_W + REGULATOR_MARGIN);
    let py = bar_top.saturating_sub(PULSER_H + 8);

    gfx::rect_rounded_fill(surface, px, py, PULSER_W, PULSER_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, px, py, PULSER_W, PULSER_H, theme::radius::LG, theme::border());

    onest_title::draw(surface, px + 16, py + 16, PULSER_W - 32, "Пульт", theme::accent(), true);
    gfx::hline(surface, px + 12, py + 36, PULSER_W - 24, theme::border());

    let items = [
        "Toggle Dark / Light Theme",
        "Accent: Aurora",
        "Accent: Ochre",
        "System Stats",
    ];

    let (cmx, cmy) = crate::mouse::position();
    let item_y_start = py + 46;
    let item_h = 34;

    for (i, name) in items.iter().enumerate() {
        let iy = item_y_start + i * item_h;
        let hover = cmx >= (px as i32 + 12) && cmx < (px as i32 + PULSER_W as i32 - 12) &&
                    cmy >= (iy as i32) && cmy < (iy as i32 + item_h as i32);
        
        if hover {
            gfx::rect_rounded_fill(surface, px + 12, iy, PULSER_W - 24, item_h, theme::radius::MD, theme::raised());
        }

        for (j, ch) in name.bytes().enumerate() {
            surface.draw_char(px + 20 + j * 8, iy + 9, ch, theme::text(), if hover { theme::raised() } else { theme::elevated() });
        }
    }
}

pub fn pulser_hit(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<usize> {
    if !is_pulser_open() {
        return None;
    }
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT);
    let px = screen_w.saturating_sub(PULSER_W + REGULATOR_MARGIN) as i32;
    let py = bar_top.saturating_sub(PULSER_H + 8) as i32;

    if mx < px || mx >= px + PULSER_W as i32 || my < py || my >= py + PULSER_H as i32 {
        return None;
    }

    let item_y_start = py + 46;
    let item_h = 34;
    if my < item_y_start {
        return None;
    }
    let idx = ((my - item_y_start) / item_h as i32) as usize;
    if idx < 4 {
        Some(idx)
    } else {
        None
    }
}

/// Уведомления-капсулы (WP15.8, философия Zero-Nagging)
#[derive(Clone, Copy)]
pub struct Notification {
    pub text: [u8; 32],
    pub len: usize,
    pub expires_at: u64,
}

static NOTIFICATIONS: crate::sync::SpinLock<[Option<Notification>; 3]> = crate::sync::SpinLock::new("notifications", [None, None, None]);

pub fn push_notification(msg: &str) {
    let mut guard = NOTIFICATIONS.lock();
    let now = crate::time::uptime_ms();
    let expires = now + 4000;
    
    let mut buf = [0u8; 32];
    let bytes = msg.as_bytes();
    let len = bytes.len().min(32);
    buf[..len].copy_from_slice(&bytes[..len]);

    let mut placed = false;
    for slot in guard.iter_mut() {
        if slot.is_none() {
            *slot = Some(Notification { text: buf, len, expires_at: expires });
            placed = true;
            break;
        }
    }
    if !placed {
        guard[0] = guard[1];
        guard[1] = guard[2];
        guard[2] = Some(Notification { text: buf, len, expires_at: expires });
    }
    // Строка в журнале — есть на что опереться в смоук-тесте (капсула появилась).
    crate::log_info!("notification: {}", core::str::from_utf8(&buf[..len]).unwrap_or("<bad utf8>"));
}

pub fn draw_notifications(surface: &mut Surface) {
    let mut guard = NOTIFICATIONS.lock();
    let now = crate::time::uptime_ms();
    let w = surface.width();
    
    let cap_w = 260;
    let cap_h = 36;
    let right_margin = 16;
    let top_margin = 16;
    let mut active_count = 0;

    for item in guard.iter_mut() {
        if let Some(n) = item {
            if now > n.expires_at {
                *item = None;
                continue;
            }
            let cx = w.saturating_sub(cap_w + right_margin);
            let cy = top_margin + active_count * (cap_h + 8);

            gfx::rect_rounded_fill(surface, cx, cy, cap_w, cap_h, theme::radius::LG, theme::elevated());
            gfx::rect_rounded_outline(surface, cx, cy, cap_w, cap_h, theme::radius::LG, theme::border());

            gfx::circle_filled(surface, (cx + 18) as i32, (cy + cap_h / 2) as i32, 4, theme::accent());

            for (j, &ch) in n.text[..n.len].iter().enumerate() {
                surface.draw_char(cx + 32 + j * 8, cy + 10, ch, theme::text(), theme::elevated());
            }

            active_count += 1;
        }
    }
}

