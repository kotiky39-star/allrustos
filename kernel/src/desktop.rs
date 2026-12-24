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

// WP15.7/WP14.3 «верх стола» (docs/DESIGN.md): сплошной панели сверху нет,
// часы стоят по центру экрана, рядом — компактная кнопка «Пульт». Полоса
// между строкой состояния (16 px) и окном консоли (y=40): часы 20..36,
// кнопка 17..39. Геометрия — единственный источник для отрисовки, hit-test
// в input.rs и hover-сигнатуры композитора.
pub const CLOCK_W: usize = 40; // «ЧЧ:ММ», 5 глифов 8×16
pub const CLOCK_Y: usize = 20;
pub const PULSER_BTN_W: usize = 76;
pub const PULSER_BTN_H: usize = 22;
pub const PULSER_BTN_Y: usize = 17;

/// Левый край часов: центр часов совпадает с центром экрана.
pub fn clock_x(screen_w: usize) -> usize {
    screen_w.saturating_sub(CLOCK_W) / 2
}

/// Кнопка «Пульт» справа от часов, с зазором GAP.
pub fn pulser_button_rect(screen_w: usize) -> (usize, usize, usize, usize) {
    (clock_x(screen_w) + CLOCK_W + GAP, PULSER_BTN_Y, PULSER_BTN_W, PULSER_BTN_H)
}

pub fn pulser_button_hit(mx: i32, my: i32, screen_w: usize) -> bool {
    let (x, y, w, h) = pulser_button_rect(screen_w);
    mx >= x as i32 && mx < (x + w) as i32 && my >= y as i32 && my < (y + h) as i32
}

mod heliosphere;
pub(crate) mod ink;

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

// WP15.5: остров закреплённых между «Ядром» и островом задач. Без
// закреплений острова нет и геометрия панели байт-в-байт прежняя
// (эталонные кадры WP15.12 не сдвигаются); с закреплениями остров задач
// уезжает вправо на ширину острова закреплённых плюс зазор.
pub const PINS_X: usize = TASKS_X;

pub fn pins_island_w(pin_count: usize) -> usize {
    if pin_count == 0 {
        0
    } else {
        8 + pin_count.min(crate::pins::MAX_PINS) * (TASK_TILE_W + TASK_TILE_GAP)
    }
}

pub fn tasks_x(pin_count: usize) -> usize {
    PINS_X + pins_island_w(pin_count) + if pin_count == 0 { 0 } else { GAP }
}

pub fn pin_tile_rect(i: usize) -> (usize, usize, usize, usize) {
    let bx = PINS_X + 4 + i * (TASK_TILE_W + TASK_TILE_GAP);
    (bx, ISLAND_Y + 4, TASK_TILE_W, TASK_TILE_H)
}

pub fn taskbar_button_rect(i: usize, pin_count: usize) -> (usize, usize, usize, usize) {
    // Внутри острова задач (внутренний отступ 4 px)
    let bx = tasks_x(pin_count) + 4 + i * (TASK_TILE_W + TASK_TILE_GAP);
    let by = ISLAND_Y + 4;
    (bx, by, TASK_TILE_W, TASK_TILE_H)
}

pub fn taskbar_capacity(screen_w: usize, pin_count: usize) -> usize {
    // WP15.7: трея и фейкового регулятора-динамика справа больше нет
    // (docs/DESIGN.md: неработающие регуляторы не рисуем), часы ушли наверх.
    // Остров задач может занимать панель до правого поля 16 px.
    let available = screen_w.saturating_sub(tasks_x(pin_count)).saturating_sub(16);
    available / (TASK_TILE_W + TASK_TILE_GAP)
}

fn island_tile_hit(
    mx: i32,
    my: i32,
    screen_h: usize,
    count: usize,
    rect: impl Fn(usize) -> (usize, usize, usize, usize),
) -> Option<usize> {
    if mx < 0 || my < 0 {
        return None;
    }
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT) as i32;
    let ly = my - bar_top;
    if ly < ISLAND_Y as i32 || ly >= (ISLAND_Y + ISLAND_H) as i32 {
        return None;
    }
    let (lx, ly) = (mx as usize, (ly - ISLAND_Y as i32) as usize);
    for i in 0..count {
        let (x, _y, w, h) = rect(i);
        if lx >= x && lx < x + w && ly >= 4 && ly < 4 + h {
            return Some(i);
        }
    }
    None
}

pub fn taskbar_hit(
    mx: i32,
    my: i32,
    screen_w: usize,
    screen_h: usize,
    count: usize,
    pin_count: usize,
) -> Option<usize> {
    let count = count.min(taskbar_capacity(screen_w, pin_count));
    island_tile_hit(mx, my, screen_h, count, |i| taskbar_button_rect(i, pin_count))
}

/// WP15.5: плитка закреплённого под курсором.
pub fn pins_hit(mx: i32, my: i32, screen_h: usize, pin_count: usize) -> Option<usize> {
    island_tile_hit(mx, my, screen_h, pin_count.min(crate::pins::MAX_PINS), pin_tile_rect)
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

    let (cmx, cmy) = crate::mouse::position();
    let sh = crate::framebuffer::get().map(|f| f.height()).unwrap_or(0);

    // WP15.5: остров закреплённых (приложения/файлы/папки). Плитка —
    // значок и короткая подпись имени; клик запускает, ПКМ — Open/Unpin.
    // Неработающих регуляторов здесь нет (docs/DESIGN.md).
    let pins = crate::pins::list();
    let pin_count = pins.len();
    if pin_count > 0 {
        let pins_w = pins_island_w(pin_count);
        gfx::rect_rounded_fill(surface, PINS_X, island_y, pins_w, ISLAND_H, theme::radius::LG, theme::elevated());
        gfx::rect_rounded_outline(surface, PINS_X, island_y, pins_w, ISLAND_H, theme::radius::LG, theme::border());
        let pin_hover = pins_hit(cmx, cmy, sh, pin_count);
        for (i, pin) in pins.iter().enumerate() {
            let (bx, by, bw, bh) = pin_tile_rect(i);
            let by = bar_top + by;
            let fill = if pin_hover == Some(i) { theme::border() } else { theme::elevated() };
            gfx::rect_rounded_fill(surface, bx, by, bw, bh, theme::radius::MD, fill);
            crate::icons::draw(surface, bx + (bw - 16) / 2, by + 3, crate::pins::icon(pin), theme::text());
            // Подпись — первые 5 знаков имени по центру плитки; полное
            // имя видно в хранилище и при запуске, плитка узкая.
            let label: alloc::vec::Vec<char> =
                crate::pins::basename(&pin.path).chars().take(5).collect();
            let label_w = label.len() * 8;
            let lx = bx + bw.saturating_sub(label_w) / 2;
            for (j, ch) in label.iter().enumerate() {
                let byte = if ch.is_ascii() { *ch as u8 } else { b'?' };
                surface.draw_char(lx + j * 8, by + 21, byte, theme::text_dim(), fill);
            }
        }
    }

    // Остров задач (Tasks island), правее закреплённых.
    let items = window::list();
    let cap = taskbar_capacity(w, pin_count);
    let tasks_w = if items.is_empty() { 52 } else { 8 + items.len().min(cap) * (TASK_TILE_W + TASK_TILE_GAP) };
    let tasks_x = tasks_x(pin_count);
    gfx::rect_rounded_fill(surface, tasks_x, island_y, tasks_w, ISLAND_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, tasks_x, island_y, tasks_w, ISLAND_H, theme::radius::LG, theme::border());

    let hover_idx = taskbar_hit(cmx, cmy, w, sh, items.len(), pin_count);

    for (i, (_id, title, focused, minimized)) in items.iter().take(cap).enumerate() {
        let (bx, by, bw, bh) = taskbar_button_rect(i, pin_count);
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

    // WP15.7: острова трея и регулятора-динамика справа нет — часы и
    // «Пульт» живут сверху по центру (draw_top), панель снизу остаётся
    // точкой запуска и переключения окон.
}

/// WP15.7/WP14.3: верх рабочего стола поверх окон (как лаунчер и Пульт):
/// часы по центру экрана и компактная кнопка «Пульт» рядом. Часы рисуются
/// ink-штрихом по уже готовому фону, поэтому читаются и на обоях, и на
/// окне под ними; плашки за часами нет (docs/DESIGN.md).
pub fn draw_top(surface: &mut Surface) {
    let w = surface.width();
    let now = crate::rtc::now();
    let mut buf = [b' '; 5];
    buf[0] = b'0' + (now.hour / 10);
    buf[1] = b'0' + (now.hour % 10);
    buf[2] = b':';
    buf[3] = b'0' + (now.minute / 10);
    buf[4] = b'0' + (now.minute % 10);
    ink::draw(surface, clock_x(w), CLOCK_Y, buf.into_iter().map(char::from));

    let (bx, by, bw, bh) = pulser_button_rect(w);
    let (cmx, cmy) = crate::mouse::position();
    let hover = pulser_button_hit(cmx, cmy, w);
    let fill = if hover { theme::raised() } else { theme::elevated() };
    let outline = if is_pulser_open() { theme::accent() } else { theme::border() };
    gfx::rect_rounded_fill(surface, bx, by, bw, bh, bh / 2, fill);
    gfx::rect_rounded_outline(surface, bx, by, bw, bh, bh / 2, outline);
    let label = "Пульт";
    let text_w = onest_title::text_width(label, true);
    let tx = bx + bw.saturating_sub(text_w) / 2;
    let ty = by + (bh - onest_title::HEIGHT) / 2;
    onest_title::draw(surface, tx, ty, bw, label, theme::text(), true);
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
/// F7 + WP15.5: пункты контекстного меню иконки рабочего стола. Средний
/// пункт рисуется как «Unpin», если объект уже закреплён (draw_ctx).
const ICON_ITEMS: &[&str] = &["Open", "Pin to panel", "Delete"];
/// WP15.5: пункты контекстного меню плитки закреплённого.
const PIN_ITEMS: &[&str] = &["Open", "Unpin"];
/// F3: sentinel вместо id окна = меню рабочего стола.
pub const DESKTOP_CTX: window::WindowId = u32::MAX;
/// WP15.5: sentinel меню плитки закреплённого; индекс плитки — CTX_PIN.
pub const PIN_CTX: window::WindowId = u32::MAX - 2;
static CTX_PIN: SpinLock<Option<usize>> = SpinLock::new("ctx_pin", None);
fn ctx_items(id: window::WindowId) -> &'static [&'static str] {
    if id == DESKTOP_CTX {
        DESK_ITEMS
    } else if id == crate::deskicons::ICON_CTX {
        ICON_ITEMS
    } else if id == PIN_CTX {
        PIN_ITEMS
    } else {
        CTX_ITEMS
    }
}

pub fn ctx_open(x: i32, y: i32, id: window::WindowId) {
    *CTX_PIN.lock() = None;
    *CTX.lock() = Some((x, y, id));
    window::bump();
}

/// WP15.5: меню плитки закреплённого с её индексом.
pub fn ctx_open_pin(x: i32, y: i32, pin_index: usize) {
    *CTX_PIN.lock() = Some(pin_index);
    *CTX.lock() = Some((x, y, PIN_CTX));
    window::bump();
}

pub fn ctx_pin_index() -> Option<usize> {
    *CTX_PIN.lock()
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
        // WP15.5: пункт закрепления иконки честно называет действие.
        let title = if ctx_target() == Some(crate::deskicons::ICON_CTX) && k == 1 {
            match crate::deskicons::pin_target(crate::deskicons::selected()) {
                Some((_, path)) if crate::pins::is_pinned(&path) => "Unpin",
                _ => title,
            }
        } else {
            title
        };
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
    let pin_count = crate::pins::count();
    if let Some(i) = taskbar_hit(mx, my, screen_w, screen_h, items.len(), pin_count) {
        sig |= ((i as u64) + 1) << 8;
    }
    // WP15.5: наведение на плитку закреплённого и само число плиток
    // пересобирают кадр (pin/unpin из меню виден сразу).
    if let Some(i) = pins_hit(mx, my, screen_h, pin_count) {
        sig |= ((i as u64) + 1) << 24;
    }
    sig |= (pin_count as u64) << 40;
    if is_launcher_open() {
        sig |= 1;
        // WP15.6: наведение на пункт лаунчера пересобирает кадр сразу,
        // как у Пульта, а не по секундному тику часов.
        if let Some(i) = launcher_item_at(mx, my, screen_h) {
            sig |= ((i as u64) + 1) << 24;
        }
    }
    if launcher_button_hit(mx, my, screen_h) {
        sig |= 1 << 3;
    }
    // WP15.7: открытие/закрытие Пульта и наведение на его кнопку и пункты
    // обязаны пересобирать кадр сразу, а не по секундному тику часов.
    if is_pulser_open() {
        sig |= 1 << 1;
        if let Some(i) = pulser_item_at(mx, my, screen_w) {
            sig |= ((i as u64) + 1) << 16;
        }
    }
    if pulser_button_hit(mx, my, screen_w) {
        sig |= 1 << 2;
    }
    sig
}

/// WP15.6: состояние оверлеев поверх окон (лаунчер, Пульт, контекстное
/// меню, число живых уведомлений). Композитор сравнивает его между
/// кадрами: частичная пересборка не восстанавливает фон под закрывшимся
/// оверлеем, поэтому смена состояния требует полной пересборки, иначе в
/// backbuffer остаётся призрак панели.
pub fn overlay_state() -> u64 {
    let mut bits = 0u64;
    if is_launcher_open() {
        bits |= 1;
    }
    if is_pulser_open() {
        bits |= 1 << 1;
    }
    if ctx_is_open() {
        bits |= 1 << 2;
    }
    let now = crate::time::uptime_ms();
    let live = NOTIFICATIONS
        .lock()
        .iter()
        .filter(|n| n.map(|n| now <= n.expires_at).unwrap_or(false))
        .count() as u64;
    bits | (live << 3)
}

/// Лаунчер «Ядро» (WP15.6): компактная панель над кнопкой панели задач.
/// Полноэкранное меню не утверждено владельцем и здесь не делается;
/// функциональный объём — русские подписи, запуск четырёх приложений
/// кликом, закрытие кликом мимо, повторным кликом по кнопке и по Esc.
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
pub const LAUNCHER_ITEM_H: usize = 34;
pub const LAUNCHER_ITEMS_Y: usize = 46; // заголовок + разделитель, как в Пульте
pub const LAUNCHER_ITEM_COUNT: usize = 4;
/// Русские подписи пунктов (char-путь Onest, кириллица; байтовый
/// `draw_char` здесь больше не используется). Порядок совпадает с
/// запуском в input.rs: notes, paint, files, sysinfo.
pub const LAUNCHER_LABELS: [&str; LAUNCHER_ITEM_COUNT] =
    ["Заметки", "Рисование", "Файлы", "Сведения"];

/// Панель лаунчера: над островом «Ядро», зазор 8 px от панели задач.
/// Геометрия — единственный источник для отрисовки, hit-test в input.rs
/// и hover-сигнатуры композитора.
pub fn launcher_rect(screen_h: usize) -> (usize, usize, usize, usize) {
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT);
    (CORE_X, bar_top.saturating_sub(LAUNCHER_H + 8), LAUNCHER_W, LAUNCHER_H)
}

/// Кнопка «Ядро» на нижней панели (остров CORE_X..CORE_X+CORE_W).
pub fn launcher_button_hit(mx: i32, my: i32, screen_h: usize) -> bool {
    let bar_top = screen_h.saturating_sub(TASKBAR_HEIGHT) as i32;
    let ly = my - bar_top;
    ly >= ISLAND_Y as i32
        && ly < (ISLAND_Y + ISLAND_H) as i32
        && mx >= CORE_X as i32
        && mx < (CORE_X + CORE_W) as i32
}

/// Приложения лаунчера: имя argv (= ключ `icons::for_title`, WP14.2) и
/// путь запуска/закрепления. Один источник для отрисовки, запуска и pin
/// по ПКМ (WP15.5); русская подпись пункта — `LAUNCHER_LABELS` (WP15.6),
/// порядок совпадает.
pub const LAUNCHER_APPS: [(&str, &str); LAUNCHER_ITEM_COUNT] = [
    ("notes", "/bin/notes.elf"),
    ("paint", "/bin/paint.elf"),
    ("files", "/bin/files.elf"),
    ("sysinfo", "/bin/sysinfo.elf"),
];

pub fn launcher_app(i: usize) -> Option<(&'static str, &'static str)> {
    LAUNCHER_APPS.get(i).copied()
}

pub fn draw_launcher(surface: &mut Surface) {
    if !is_launcher_open() {
        return;
    }
    let (lx, ly, _, _) = launcher_rect(surface.height());

    gfx::rect_rounded_fill(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::border());

    onest_title::draw(surface, lx + 16, ly + 16, LAUNCHER_W - 32, "QAH", theme::accent(), true);
    gfx::hline(surface, lx + 12, ly + 36, LAUNCHER_W - 24, theme::border());

    // WP14.2: значок пункта — тот же, что у окна приложения
    // (icons::for_title по имени argv): Files — папка, а не лист файла.
    // Подпись — русская (WP15.6, LAUNCHER_LABELS), путь запуска и
    // закрепления — из LAUNCHER_APPS (WP15.5); порядок всех трёх один.
    let (cmx, cmy) = crate::mouse::position();
    for (i, ((name, path), label)) in
        LAUNCHER_APPS.iter().zip(LAUNCHER_LABELS.iter()).enumerate()
    {
        let iy = ly + LAUNCHER_ITEMS_Y + i * LAUNCHER_ITEM_H;
        let hover = cmx >= (lx as i32 + 12) && cmx < (lx as i32 + LAUNCHER_W as i32 - 12) &&
                    cmy >= (iy as i32) && cmy < (iy as i32 + LAUNCHER_ITEM_H as i32);

        if hover {
            gfx::rect_rounded_fill(surface, lx + 12, iy, LAUNCHER_W - 24, LAUNCHER_ITEM_H, theme::radius::MD, theme::raised());
        }

        crate::icons::draw(surface, lx + 20, iy + 9, crate::icons::for_title(name), theme::accent());
        onest_title::draw(surface, lx + 52, iy + 9, LAUNCHER_W - 64, label, theme::text(), false);
        // WP15.5: закреплённое приложение отмечено точкой; ПКМ по пункту
        // закрепляет/снимает (input.rs), ЛКМ по-прежнему запускает.
        if crate::pins::is_pinned(path) {
            gfx::rect_filled(surface, lx + LAUNCHER_W - 28, iy + 13, 8, 8, theme::accent());
        }
    }
}

/// Индекс пункта лаунчера под курсором по чистой геометрии (без проверки,
/// открыт ли лаунчер) — для hover-сигнатуры и самотеста.
pub fn launcher_item_at(mx: i32, my: i32, screen_h: usize) -> Option<usize> {
    let (lx, ly, lw, lh) = launcher_rect(screen_h);
    let (lx, ly) = (lx as i32, ly as i32);
    if mx < lx || mx >= lx + lw as i32 || my < ly || my >= ly + lh as i32 {
        return None;
    }
    let item_y_start = ly + LAUNCHER_ITEMS_Y as i32;
    if my < item_y_start {
        return None;
    }
    let idx = ((my - item_y_start) / LAUNCHER_ITEM_H as i32) as usize;
    if idx < LAUNCHER_ITEM_COUNT {
        Some(idx)
    } else {
        None
    }
}

pub fn launcher_hit(mx: i32, my: i32, screen_h: usize) -> Option<usize> {
    if !is_launcher_open() {
        return None;
    }
    launcher_item_at(mx, my, screen_h)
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
pub const PULSER_ITEM_H: usize = 34;
pub const PULSER_ITEMS_Y: usize = 46; // заголовок + разделитель, как в лаунчере
/// Действующие пункты Пульта (docs/DESIGN.md): только «Настройки» и
/// «Сведения». Мёртвых пунктов-акцентов и фейковых регуляторов нет.
pub const PULSER_ITEM_COUNT: usize = 2;
pub const PULSER_H: usize = PULSER_ITEMS_Y + PULSER_ITEM_COUNT * PULSER_ITEM_H + 12;

/// Панель Пульта раскрывается вниз от кнопки у часов; правый край панели
/// совпадает с правым краем кнопки.
pub fn pulser_rect(screen_w: usize) -> (usize, usize, usize, usize) {
    let (bx, by, bw, bh) = pulser_button_rect(screen_w);
    let px = (bx + bw).saturating_sub(PULSER_W);
    (px, by + bh + 8, PULSER_W, PULSER_H)
}

pub fn draw_pulser(surface: &mut Surface) {
    if !is_pulser_open() {
        return;
    }
    let (px, py, _, _) = pulser_rect(surface.width());

    gfx::rect_rounded_fill(surface, px, py, PULSER_W, PULSER_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, px, py, PULSER_W, PULSER_H, theme::radius::LG, theme::border());

    onest_title::draw(surface, px + 16, py + 16, PULSER_W - 32, "Пульт", theme::accent(), true);
    gfx::hline(surface, px + 12, py + 36, PULSER_W - 24, theme::border());

    let items = [
        ("Настройки", &crate::icons::GEAR),
        ("Сведения", &crate::icons::GAUGE),
    ];

    let (cmx, cmy) = crate::mouse::position();
    for (i, (name, icon)) in items.iter().enumerate() {
        let iy = py + PULSER_ITEMS_Y + i * PULSER_ITEM_H;
        let hover = cmx >= (px as i32 + 12) && cmx < (px as i32 + PULSER_W as i32 - 12) &&
                    cmy >= (iy as i32) && cmy < (iy as i32 + PULSER_ITEM_H as i32);

        if hover {
            gfx::rect_rounded_fill(surface, px + 12, iy, PULSER_W - 24, PULSER_ITEM_H, theme::radius::MD, theme::raised());
        }

        crate::icons::draw(surface, px + 20, iy + 9, icon, theme::accent());
        onest_title::draw(surface, px + 52, iy + 9, PULSER_W - 64, name, theme::text(), false);
    }
}

/// Индекс пункта Пульта под курсором по чистой геометрии (без проверки,
/// открыт ли Пульт) — для hover-сигнатуры и самотеста.
pub fn pulser_item_at(mx: i32, my: i32, screen_w: usize) -> Option<usize> {
    let (px, py, pw, ph) = pulser_rect(screen_w);
    let (px, py) = (px as i32, py as i32);
    if mx < px || mx >= px + pw as i32 || my < py || my >= py + ph as i32 {
        return None;
    }
    let item_y_start = py + PULSER_ITEMS_Y as i32;
    if my < item_y_start {
        return None;
    }
    let idx = ((my - item_y_start) / PULSER_ITEM_H as i32) as usize;
    if idx < PULSER_ITEM_COUNT {
        Some(idx)
    } else {
        None
    }
}

pub fn pulser_hit(mx: i32, my: i32, screen_w: usize) -> Option<usize> {
    if !is_pulser_open() {
        return None;
    }
    pulser_item_at(mx, my, screen_w)
}

/// WP15.7/WP14.3: самотест геометрии верха стола и подписей значков.
/// Чистая арифметика, состояние Пульта и реестр окон не трогает.
pub fn self_test() -> Result<&'static str, &'static str> {
    // Часы по центру: центр часов = центр экрана на чётной и нечётной ширине.
    for w in [1024usize, 800, 641] {
        let cx = clock_x(w);
        if cx + CLOCK_W / 2 != w / 2 && cx + CLOCK_W / 2 + 1 != w / 2 {
            return Err("clock not centered");
        }
        // Кнопка «Пульт» справа от часов, без перекрытия и внутри экрана.
        let (bx, by, bw, bh) = pulser_button_rect(w);
        if bx < cx + CLOCK_W || bx + bw > w || by + bh > 40 {
            return Err("pulser button geometry");
        }
        if !pulser_button_hit((bx + bw / 2) as i32, (by + bh / 2) as i32, w) {
            return Err("pulser button hit");
        }
        if pulser_button_hit((cx + CLOCK_W / 2) as i32, CLOCK_Y as i32 + 8, w) {
            return Err("clock must not hit pulser button");
        }
        // Панель — под кнопкой, правые края совпадают; пункты 0 и 1
        // кликабельны, заголовок и область под пунктами — нет.
        let (px, py, pw, ph) = pulser_rect(w);
        if px + pw != bx + bw || py < by + bh {
            return Err("pulser panel geometry");
        }
        for i in 0..PULSER_ITEM_COUNT {
            let iy = py + PULSER_ITEMS_Y + i * PULSER_ITEM_H + PULSER_ITEM_H / 2;
            if pulser_item_at((px + pw / 2) as i32, iy as i32, w) != Some(i) {
                return Err("pulser item hit");
            }
        }
        if pulser_item_at((px + pw / 2) as i32, (py + 8) as i32, w).is_some() {
            return Err("pulser title must not be an item");
        }
        if pulser_item_at((px + pw / 2) as i32, (py + ph - 2) as i32, w).is_some() {
            return Err("pulser padding must not be an item");
        }
    }
    // WP15.6: лаунчер — пункты кликабельны по центрам, заголовок и
    // область под пунктами не пункты, кнопка «Ядро» попадает в остров,
    // русские подписи целиком кириллические и влезают в панель.
    for h in [768usize, 600] {
        let (lx, ly, lw, lh) = launcher_rect(h);
        if lx + lw > 1024 || ly + lh > h.saturating_sub(TASKBAR_HEIGHT) {
            return Err("launcher panel geometry");
        }
        for i in 0..LAUNCHER_ITEM_COUNT {
            let iy = ly + LAUNCHER_ITEMS_Y + i * LAUNCHER_ITEM_H + LAUNCHER_ITEM_H / 2;
            if launcher_item_at((lx + lw / 2) as i32, iy as i32, h) != Some(i) {
                return Err("launcher item hit");
            }
        }
        if launcher_item_at((lx + lw / 2) as i32, (ly + 8) as i32, h).is_some() {
            return Err("launcher title must not be an item");
        }
        if launcher_item_at((lx + lw / 2) as i32, (ly + lh - 2) as i32, h).is_some() {
            return Err("launcher padding must not be an item");
        }
        let btn_y = (h - TASKBAR_HEIGHT + ISLAND_Y + ISLAND_H / 2) as i32;
        if !launcher_button_hit((CORE_X + CORE_W / 2) as i32, btn_y, h) {
            return Err("launcher button hit");
        }
        if launcher_button_hit((CORE_X + CORE_W + GAP) as i32, btn_y, h) {
            return Err("tasks island must not hit launcher button");
        }
    }
    for label in LAUNCHER_LABELS {
        if label.is_empty()
            || !label.chars().all(|c| ('А'..='я').contains(&c) || c == 'Ё' || c == 'ё')
            || onest_title::text_width(label, false) > LAUNCHER_W - 64
        {
            return Err("launcher label must be cyrillic and fit");
        }
    }
    // Подписи значков: не режутся на 8 знаках, длинные переносятся на
    // вторую строку по разделителю, строки центрируются под значком.
    crate::deskicons::label_self_test()?;
    // WP14.2: используемые битмапы непусты и попарно различны, стол и
    // заголовки/лаунчер подключены на ожидаемые силуэты.
    crate::icons::self_test()?;
    // WP15.5: без закреплений панель прежняя (задачи с TASKS_X), с тремя
    // плитками остров задач сдвигается ровно на остров закреплённых.
    crate::pins::self_test()?;
    if tasks_x(0) != TASKS_X || pins_island_w(0) != 0 {
        return Err("pins empty geometry must match old panel");
    }
    if tasks_x(3) != TASKS_X + (8 + 3 * (TASK_TILE_W + TASK_TILE_GAP)) + GAP {
        return Err("pins island shifts tasks");
    }
    let (px, py, pw, ph) = pin_tile_rect(2);
    let pin_cy = (768 - TASKBAR_HEIGHT + py + ph / 2) as i32;
    if pins_hit((px + pw / 2) as i32, pin_cy, 768, 3) != Some(2) {
        return Err("pin tile hit");
    }
    if pins_hit((px + pw / 2) as i32, pin_cy, 768, 2).is_some() {
        return Err("pin tile hit beyond count");
    }
    let (tx, _ty, tw, _th) = taskbar_button_rect(0, 3);
    if taskbar_hit((tx + tw / 2) as i32, pin_cy, 1024, 768, 1, 3) != Some(0)
        || pins_hit((tx + tw / 2) as i32, pin_cy, 768, 3).is_some()
    {
        return Err("task tile after pins island");
    }
    Ok("desktop top, launcher geometry, icon labels, icon bitmaps and pins passed")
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

