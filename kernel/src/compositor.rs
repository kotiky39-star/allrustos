//! Композитор: единственный владелец фреймбуфера после хэндовера.
//!
//! Архитектура C1b:
//!   * `backbuffer`/`wallpaper`/`frame`/патч курсора — **локальные** переменные
//!     задачи: их больше никто не трогает, поэтому static-замки не нужны и
//!     класс deadlock с вложенными SpinLock исчезает.
//!   * Единственное разделяемое состояние — реестр окон [`crate::window`].
//!   * Порядок блокировок: композитор в цикле берёт только `WINDOWS` (через
//!     `window::with_window`); консоль рисует `CONSOLE -> WINDOWS`. Никто не
//!     берёт `WINDOWS -> CONSOLE`, циклов нет.
//!   * Инвариант корректности: при **любом** изменении генерации реестра
//!     (вывод в консоль, создание/перемещение/raise/фокус окна) или тике часов
//!     кадр пересобирается целиком: обои -> окна по z -> панель задач, затем
//!     blit всего backbuffer во фреймбуфер. Это реализует правило «верхний слой
//!     перерисовывается, когда изменился любой нижний» и исключает мигание
//!     таскбара, которое было при условных blit-ах в B4.
//!   * Курсор — overlay поверх финального кадра (save/restore патча во
//!     фреймбуфер): его движение без изменения слоёв не вызывает пересборку.
//!   * F1: частичная пересборка — раскладка окна сравнивается с прошлым кадром
//!     ([`same_layout`]), обои и окна ниже изменившегося не перерисовываются.
//!     Это сокращает blit под `WINDOWS` (спинлок гасит IRQ) и спасает PS/2.
//!   * Dirty-rect внутри окна (по `Surface`) — следующий шаг, F2.

use alloc::vec::Vec;

use crate::console::{self, status_row};
use crate::desktop;
use crate::framebuffer::Framebuffer;
use crate::gfx::{self, PixelFormat, Surface, SurfaceStamp};
use crate::mouse;
use crate::theme;
use crate::theme::adaptive::{Cache as InkCache, Rect as InkRect, Revision as InkRevision};
use crate::window;

#[path = "compositor/imprints.rs"]
mod imprints;

pub(crate) fn imprint_hit(x: i32, y: i32) -> Option<(window::WindowId, window::ImprintKey)> {
    imprints::hit(x, y)
}

const QUICK_SIZE: usize = 24;
const QUICK_COMPACT_H: usize = 16;

#[derive(Clone, Copy)]
struct QuickSettings {
    screen: (usize, usize),
    area: gfx::Rect,
}

// Как у отпечатков: координаты ввода принадлежат предъявленному кадру,
// а не рассчитанной на этот момент (но ещё не показанной) раскладке.
#[derive(Clone, Copy)]
struct PresentedControls {
    quick: Option<QuickSettings>,
    pulser: Option<desktop::PulserLayout>,
}

static CONTROLS_PRESENTED: crate::sync::SpinLock<PresentedControls> =
    crate::sync::SpinLock::new("quick_settings_presented", PresentedControls { quick: None, pulser: None });

fn caption_covers_quick(area: gfx::Rect, win: &WinSnap) -> bool {
    let (gx, gy, gw, by) = window::caption_group(win.w);
    // Включаем всю капсулу и 24px цели; y+group_h охватывает нижнее
    // кольцо кнопки. Проверяем и clipped origin paint, и оригинальный hit.
    let gh = (by - gy + window::BTN + 1).max(28);
    [(win.x, win.y), (win.x.max(0), win.y.max(0))].into_iter().any(|(x, y)| {
        let qx = area.x as i64;
        let qy = area.y as i64;
        let cx = i64::from(x) + gx as i64;
        let cy = i64::from(y) + gy as i64;
        qx < cx + gw as i64 && cx < qx + area.w as i64
            && qy < cy + gh as i64 && cy < qy + area.h as i64
    })
}

fn window_occludes_status(area: gfx::Rect, win: &WinSnap) -> bool {
    let overlaps = |x: i32, y: i32, h: usize| {
        let qx = area.x as i64;
        let qy = area.y as i64;
        let (x, y) = (i64::from(x), i64::from(y));
        qx < x + win.w as i64 && x < qx + area.w as i64
            && qy < y + h as i64 && y < qy + area.h as i64
    };
    // Учитываем тело окна и фактическую (clipped) позицию отрисовки его шапки.
    overlaps(win.x, win.y, win.h) || overlaps(win.x.max(0), win.y.max(0), window::TITLE_H)
}

fn quick_settings_layout(w: usize, h: usize, windows: &[WinSnap]) -> Option<QuickSettings> {
    if w < 200 || h < 150 { return None; }
    let right = w / 2 + status_row::WIDTH / 2 + 8;
    let left = w / 2 - status_row::WIDTH / 2 - 8 - QUICK_SIZE;
    let find_near = |y, under_windows| {
        for offset in 0..=96 {
            for x in [Some(right + offset), left.checked_sub(offset)].into_iter().flatten() {
                if x < 4 || x + QUICK_SIZE > w - 4 { continue; }
                let area = gfx::Rect { x, y, w: QUICK_SIZE, h: QUICK_COMPACT_H };
                if !desktop::PulserLayout::fits_below(area, w, h) { return None; }
                let covered = windows.iter().any(|win| {
                    if under_windows { window_occludes_status(area, win) }
                    else { caption_covers_quick(area, win) }
                });
                if !covered { return Some(QuickSettings { screen: (w, h), area }); }
            }
        }
        None
    };
    // Сначала ближайший свободный сосед часов в верхней полосе. Если
    // она закрыта целиком, редкий fallback ищет по тем же смещениям ниже,
    // сохраняя капсулы окон и отдельное место под модальный Пульт.
    find_near(0, true).or_else(|| find_near(56, false)).or_else(|| find_near(96, false))
}

pub(crate) fn pulser_modal(w: usize, h: usize) -> bool {
    let shown = CONTROLS_PRESENTED.lock();
    desktop::is_pulser_open() || shown.pulser.is_some_and(|p| p.screen == (w, h))
}

pub(crate) fn pulser_presented_hit(x: i32, y: i32, w: usize, h: usize) -> Option<desktop::PulserAction> {
    let shown = CONTROLS_PRESENTED.lock().pulser?;
    if shown.screen != (w, h) || desktop::pulser_epoch() != Some(shown.epoch) { return None; }
    shown.hit(x, y)
}

/// Единственная область верхней видимой кнопки «Пульт».
pub(crate) fn quick_settings_hit(x: i32, y: i32, w: usize, h: usize) -> bool {
    let shown = CONTROLS_PRESENTED.lock().quick;
    let Some(target) = shown.filter(|s| s.screen == (w, h)) else { return false };
    let (Ok(x0), Ok(y0)) = (usize::try_from(x), usize::try_from(y)) else { return false };
    let r = target.area;
    if !(r.x <= x0 && x0 < r.x + r.w && r.y <= y0 && y0 < r.y + r.h) {
        return false;
    }
    // Между кадрами новое окно могло уже подойти к прежней кнопке Пульта.
    // Не забираем ни одну уже существующую цель заголовка.
    !matches!(window::top_at(x, y), Some((_, window::HitRegion::Minimize
        | window::HitRegion::Maximize | window::HitRegion::Close)))
}

fn draw_quick_settings(surface: &mut Surface, rect: Option<QuickSettings>, open: bool, ink: &mut InkCache<4>, rev: InkRevision) {
    let Some(gfx::Rect { x, y, w, h }) = rect.map(|r| r.area) else { return };
    let fill = desktop::neutral_caption(if open { theme::raised() } else { theme::surface() });
    gfx::rect_rounded_fill(surface, x, y, w, h, 5, fill);
    // Three 16px sliders, sampled through this exact silhouette after the fill.
    const SLIDERS: [u16; 16] = [
        0, 0x1800, 0x7ffe, 0x1800,
        0, 0, 0x0180, 0x7ffe,
        0x0180, 0, 0, 0x0300,
        0x7ffe, 0x0300, 0, 0,
    ];
    let clip = InkRect::new(x as i32, y as i32, w, h);
    let _ = ink.icon16(surface, (x + (w - 16) / 2) as i32, (y + (h - 16) / 2) as i32, &SLIDERS, clip, rev);
}

const CURSOR_W: usize = 12;
const CURSOR_H: usize = 19;

/// Стрелка курсора: 0 — прозрачно, 2 — контур, 3 — заливка.
#[rustfmt::skip]
static CURSOR_SPRITE: [u8; CURSOR_W * CURSOR_H] = [
    2,0,0,0,0,0,0,0,0,0,0,0,
    2,3,2,0,0,0,0,0,0,0,0,0,
    2,3,3,2,0,0,0,0,0,0,0,0,
    2,3,3,3,2,0,0,0,0,0,0,0,
    2,3,3,3,3,2,0,0,0,0,0,0,
    2,3,3,3,3,3,2,0,0,0,0,0,
    2,3,3,3,3,3,3,2,0,0,0,0,
    2,3,3,3,3,3,3,3,2,0,0,0,
    2,3,3,3,3,3,3,3,3,2,0,0,
    2,3,3,3,3,3,3,3,3,3,2,0,
    2,3,3,3,3,3,3,3,3,3,3,2,
    2,3,3,3,3,3,3,3,3,3,3,2,
    2,3,3,3,3,3,3,3,3,3,3,2,
    2,3,3,3,3,3,3,3,3,3,3,2,
    2,2,3,3,3,3,3,3,3,2,2,0,
    0,0,2,3,3,3,3,3,2,0,0,0,
    0,0,2,3,3,3,3,3,2,0,0,0,
    0,0,0,2,3,3,3,3,3,2,0,0,
    0,0,0,2,2,2,2,2,2,2,0,0,
];

/// Курсор resize: диагональная двойная стрелка (0 прозрачно, 2 контур, 3 заливка).
#[rustfmt::skip]
static CURSOR_RESIZE_SPRITE: [u8; CURSOR_W * CURSOR_H] = [
    2,2,2,2,2,2,0,0,0,0,0,0,
    2,3,3,3,3,2,0,0,0,0,0,0,
    2,3,3,2,2,0,0,0,0,0,0,0,
    2,3,2,3,2,0,0,0,0,0,0,0,
    2,2,0,2,3,2,0,0,0,0,0,0,
    0,0,0,0,2,3,2,0,0,0,0,0,
    0,0,0,0,0,2,3,2,0,0,0,0,
    0,0,0,0,0,0,2,3,2,0,0,0,
    0,0,0,0,0,0,0,2,3,2,2,2,
    0,0,0,0,0,0,0,0,2,3,3,2,
    0,0,0,0,0,0,0,0,2,3,3,2,
    0,0,0,0,0,0,0,0,2,2,2,2,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,
];

/// Заплатка пикселей под курсором (overlay-механика, локальная задаче).
struct Patch {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    pixels: [u32; CURSOR_W * CURSOR_H],
    valid: bool,
}

impl Patch {
    const fn new() -> Self {
        Patch { x: 0, y: 0, w: 0, h: 0, pixels: [0; CURSOR_W * CURSOR_H], valid: false }
    }
}

fn read_pixel(fb: &Framebuffer, x: usize, y: usize) -> u32 {
    // SAFETY: координаты проверены вызывающим против width/height фреймбуфера;
    // base + y*stride + x лежит внутри отображённой области устройства.
    unsafe { crate::volatile::read(fb.base().add(y * fb.stride() + x)) }
}

fn write_pixel(fb: &Framebuffer, x: usize, y: usize, value: u32) {
    // SAFETY: аналогично `read_pixel`.
    unsafe { crate::volatile::write(fb.base().add(y * fb.stride() + x), value) };
}

/// F1: снимок раскладки одного видимого окна. Surface сюда не копируется —
/// только то, что нужно для решения «полная пересборка или частичная».
#[derive(Clone, Copy)]
struct WinSnap {
    id: window::WindowId,
    x: i32,
    y: i32,
    w: usize,
    h: usize,
    focused: bool,
    /// true iff w.state == WindowState::Normal (WindowState не Copy).
    normal: bool,
    chrome_hot: Option<window::HitRegion>,
    /// В снимке — запрошенный растр; в кэше — фактически скопированный.
    surface_stamp: SurfaceStamp,
}

/// Снимок видимых окон в порядке возрастания z. Замок берётся и отпускается
/// на каждое окно; тяжёлых копирований нет (в отличие от blit).
fn snapshot_windows(mx: i32, my: i32) -> Vec<WinSnap> {
    let caption = window::top_at(mx, my).filter(|(_, area)| {
        matches!(area, window::HitRegion::Minimize | window::HitRegion::Maximize | window::HitRegion::Close)
    });
    window::visible_zordered()
        .into_iter()
        .filter_map(|id| {
            window::with_window(id, |w| WinSnap {
                id,
                x: w.x,
                y: w.y,
                w: w.w,
                h: w.h,
                focused: w.focused,
                normal: w.state == window::WindowState::Normal,
                chrome_hot: caption.filter(|(target, _)| *target == id).map(|(_, area)| area),
                surface_stamp: w.surface.stamp(),
            })
        })
        .collect()
}

/// Совпадает ли раскладка кадра: тот же набор окон, тот же z-порядок,
/// та же геометрия и фокус. Если да — обои и нижние окна можно не трогать.
fn same_layout(prev: &[WinSnap], cur: &[WinSnap]) -> bool {
    prev.len() == cur.len()
        && prev.iter().zip(cur.iter()).all(|(a, b)| {
            a.id == b.id
                && a.x == b.x
                && a.y == b.y
                && a.w == b.w
                && a.h == b.h
                && a.focused == b.focused
                && a.normal == b.normal
        })
}

/// Окна непрозрачны, без внешнего halo; окклюзия по их реальным границам.
fn overlaps(a: &WinSnap, b: &WinSnap) -> bool {
    let (ax, ay, bx, by) = (a.x as i64, a.y as i64, b.x as i64, b.y as i64);
    ax < bx + b.w as i64 && bx < ax + a.w as i64
        && ay < by + b.h as i64 && by < ay + a.h as i64
}

/// Одно окно копируется под прежним замком WINDOWS. Приложение могло
/// заменить backing между snapshot и blit: запоминаем только то, что
/// действительно скопировали, и сбрасываем только damage этого буфера.
fn blit_window(bb: &mut Surface, s: &mut WinSnap, full_rebuild: bool) -> bool {
    window::with_window_mut(s.id, |w| {
        if w.state == window::WindowState::Minimized
            || (s.x, s.y, s.w, s.h, s.focused, s.normal)
                != (w.x, w.y, w.w, w.h, w.focused, w.state == window::WindowState::Normal)
        {
            // Снимок z/перекрытий теперь не подходит; следующая композиция
            // восстановит сцену из обоев, вместо фиксации устаревшей геометрии.
            return false;
        }
        let stamp = w.surface.stamp();
        let live_dirty = w.surface.peek_dirty();
        let width = w.w.min(w.surface.width());
        let height = w.h.min(w.surface.height());
        let r = if full_rebuild || stamp.instance != s.surface_stamp.instance || live_dirty.is_empty() {
            gfx::Rect { x: 0, y: 0, w: width, h: height }
        } else {
            // Старый больший backing не должен торчать из окна после restore.
            gfx::Rect {
                x: live_dirty.x, y: live_dirty.y,
                w: live_dirty.w.min(width.saturating_sub(live_dirty.x)),
                h: live_dirty.h.min(height.saturating_sub(live_dirty.y)),
            }
        };
        if !r.is_empty() {
            bb.blit_from(&w.surface, w.x + r.x as i32, w.y + r.y as i32, r.x, r.y, r.w, r.h);
        }
        desktop::draw_titlebar(
            bb, w.x, w.y, w.w, &w.title, w.focused,
            w.state == window::WindowState::Maximized,
        );
        w.surface.reset_dirty();
        s.surface_stamp = stamp;
        true
    }).unwrap_or(false)
}

/// Пересобрать чистую сцену: обои с иконками и отпечатками -> окна по z.
///
/// F1: если раскладка кадра не изменилась ([`same_layout`]), обои НЕ
/// перерисовываются, а окна blit'ятся начиная с первого изменившегося и ВСЕ
/// выше него по z (иначе верхнее окно было бы затёрто нижним). Всё, что ниже,
/// в backbuffer ещё корректно — он живёт между кадрами.
///
/// Смысл: blit идёт под `WINDOWS` (а SpinLock гасит IRQ через irq_save),
/// поэтому полное окно консоли ~2.3 МиБ под замком роняло пакеты PS/2.
/// При рисовании в одном окне теперь blit'ится только оно.
///
fn rebuild(
    bb: &mut Surface,
    wallpaper: &Surface,
    cur: &mut [WinSnap],
    cache: &mut Vec<WinSnap>,
    force_full: bool,
) -> bool {
    let mut coherent = true;
    if !force_full && same_layout(cache, cur) {
        // Частичная пересборка с окклюзией (F2-fix3):
        //  * mark — изменившиеся окна И все верхние, перекрывающие их;
        //  * force — верхнее помеченное окно, перекрывающее помеченное нижнее,
        //    восстанавливается ПОЛНЫМ blit: нижнее перерисовало свою шапку во
        //    всю ширину, и dirty-blit верхнего её не накрыл бы (баг «шапка
        //    console поверх maximized paint во время рисования»).
        let n = cur.len();
        let mut mark: Vec<bool> = Vec::new();
        mark.resize(n, false);
        let mut force: Vec<bool> = Vec::new();
        force.resize(n, false);
        for i in 0..n {
            if cur[i].surface_stamp != cache[i].surface_stamp || cur[i].chrome_hot != cache[i].chrome_hot {
                mark[i] = true;
            }
        }
        for i in 0..n {
            if !mark[i] {
                continue;
            }
            for j in (i + 1)..n {
                if overlaps(&cur[j], &cur[i]) {
                    mark[j] = true;
                }
            }
        }
        for i in 0..n {
            if !mark[i] {
                continue;
            }
            for j in 0..i {
                if mark[j] && overlaps(&cur[i], &cur[j]) {
                    force[i] = true;
                    break;
                }
            }
        }
        for i in 0..n {
            if !mark[i] {
                continue;
            }
            let replaced = cur[i].surface_stamp.instance != cache[i].surface_stamp.instance;
            coherent &= blit_window(bb, &mut cur[i], force[i] || replaced);
        }
    } else {
        // Полная: раскладка изменилась (окно создано/закрыто/сдвинуто/
        // сменился фокус или z) — под окнами могли открыться обои.
        bb.blit_all(wallpaper, 0, 0);
        for s in cur.iter_mut() {
            coherent &= blit_window(bb, s, true);
        }
    }
    if coherent {
        *cache = cur.to_vec();
    }
    coherent
}

/// Запоминаем загрязнённую область каждого слоя отдельно: верхняя строка и
/// нижняя полка не заставляют каждый раз копировать прямоугольник во весь экран.
fn paint_layer(frame: &mut Surface, rect: &mut gfx::Rect, draw: impl FnOnce(&mut Surface)) {
    frame.reset_dirty();
    draw(frame);
    *rect = frame.peek_dirty();
}

fn copy_damage(dst: &mut Surface, src: &Surface, r: gfx::Rect) {
    if !r.is_empty() {
        dst.blit_from(src, r.x as i32, r.y as i32, r.x, r.y, r.w, r.h);
    }
}

struct OutputLayers {
    previous: [gfx::Rect; 8],
    status_previous: gfx::Rect,
    status_ink: InkCache<8>,
    status_scene_revision: u64,
    shelf_ink: InkCache<64>,
    upper_ink: InkCache<4>,
    shelf_scene_revision: u64,
}

impl OutputLayers {
    const fn new() -> Self {
        Self {
            previous: [gfx::Rect::empty(); 8],
            status_previous: gfx::Rect::empty(),
            status_ink: InkCache::new(),
            status_scene_revision: 0,
            shelf_ink: InkCache::new(),
            upper_ink: InkCache::new(),
            shelf_scene_revision: 0,
        }
    }
}

fn compose_output(
    clean: &mut Surface,
    frame: &mut Surface,
    layers: &mut OutputLayers,
    wallpaper_revision: u64,
    wallpaper_changed: bool,
    controls: PresentedControls,
    windows: &[WinSnap],
) {
    // Предыдущие меню, метки и полка жили только в frame. Сейчас под ними
    // восстанавливаются настоящие пиксели сцены, включая окна, а не обои наугад.
    let damage = clean.peek_dirty();
    let shelf_top = clean.height().saturating_sub(desktop::SHELF_OVERLAY_HEIGHT);
    if !damage.is_empty() && damage.y.saturating_add(damage.h) > shelf_top {
        layers.shelf_scene_revision = layers.shelf_scene_revision.wrapping_add(1);
    }
    if !damage.is_empty() && damage.y < status_row::HEIGHT {
        layers.status_scene_revision = layers.status_scene_revision.wrapping_add(1);
    }
    if wallpaper_changed {
        layers.shelf_ink.clear();
        layers.upper_ink.clear();
        layers.status_ink.clear();
    }
    let old = &mut layers.previous;
    for rect in *old {
        copy_damage(frame, clean, rect);
    }
    copy_damage(frame, clean, layers.status_previous);
    copy_damage(frame, clean, damage);
    clean.reset_dirty();

    let status_revision = InkRevision::new(wallpaper_revision, theme::generation(), layers.status_scene_revision);
    let status_ink = &mut layers.status_ink;
    paint_layer(frame, &mut layers.status_previous, |f| {
        if let Some(clock) = console::status_snapshot()
            && let Some(area) = clock.bounds(f.width(), f.height())
            && !windows.iter().any(|win| window_occludes_status(area, win))
        {
            // Окно поверх часов: убираем целое время, а не оставляем
            // обрывки глифов. При освобождении области центр неизменен.
            clock.draw(area, f, status_ink, status_revision);
        }
    });
    let upper_ink = &mut layers.upper_ink;
    let open = controls.pulser.is_some();
    let upper_revision = InkRevision::new(wallpaper_revision, theme::generation(), u64::from(open));
    paint_layer(frame, &mut old[0], |f| draw_quick_settings(f, controls.quick, open, upper_ink, upper_revision));
    let shelf_ink = &mut layers.shelf_ink;
    let shelf_revision = InkRevision::new(wallpaper_revision, theme::generation(), layers.shelf_scene_revision);
    paint_layer(frame, &mut old[1], |f| desktop::draw_shelf_cached(f, shelf_ink, shelf_revision));
    paint_layer(frame, &mut old[2], |f| {
        // Это временный контур намерения при resize, не обводка окна.
        if let Some((x, y, w, h)) = window::resize_hint() {
            gfx::rect_outline(f, x.max(0) as usize, y.max(0) as usize, w, h, theme::accent());
        }
    });
    paint_layer(frame, &mut old[3], desktop::draw_launcher);
    paint_layer(frame, &mut old[4], |f| {
        if let Some(pulser) = controls.pulser { desktop::draw_pulser(f, pulser); }
    });
    paint_layer(frame, &mut old[5], desktop::draw_notifications);
    paint_layer(frame, &mut old[6], desktop::draw_shelf_menu);
    paint_layer(frame, &mut old[7], |f| {
        let (w, h) = (f.width(), f.height());
        desktop::draw_ctx(f, w, h);
    });
}

/// Сохраняет фон под курсором и рисует спрайт (overlay во фреймбуфер).
fn draw_cursor(fb: &Framebuffer, patch: &mut Patch, x: i32, y: i32, resize: bool) {
    let x0 = x.max(0) as usize;
    let y0 = y.max(0) as usize;
    let x1 = (x + CURSOR_W as i32) as usize;
    let y1 = (y + CURSOR_H as i32) as usize;
    let x1 = x1.min(fb.width());
    let y1 = y1.min(fb.height());

    if x1 <= x0 || y1 <= y0 {
        patch.valid = false;
        return;
    }
    let w = (x1 - x0).min(CURSOR_W);
    let h = (y1 - y0).min(CURSOR_H);

    patch.x = x0;
    patch.y = y0;
    patch.w = w;
    patch.h = h;
    for row in 0..h {
        for col in 0..w {
            patch.pixels[row * CURSOR_W + col] = read_pixel(fb, x0 + col, y0 + row);
        }
    }
    patch.valid = true;

    let sprite = if resize { &CURSOR_RESIZE_SPRITE } else { &CURSOR_SPRITE };
    for row in 0..h {
        for col in 0..w {
            let idx = sprite[row * CURSOR_W + col] as usize;
            if idx != 0 {
                write_pixel(fb, x0 + col, y0 + row, theme::cursor_color(idx));
            }
        }
    }
}

/// Восстанавливает сохранённую заплатку (стирает курсор).
fn erase_cursor(fb: &Framebuffer, patch: &Patch) {
    if !patch.valid {
        return;
    }
    for row in 0..patch.h {
        for col in 0..patch.w {
            write_pixel(fb, patch.x + col, patch.y + row, patch.pixels[row * CURSOR_W + col]);
        }
    }
}

/// Тело задачи композитора.
extern "C" fn compositor_main(_arg: u64) {
    let Some(fb) = crate::framebuffer::get() else {
        crate::println!("\x1b[33m[warn]\x1b[0m compositor: no framebuffer");
        return;
    };
    let w = fb.width();
    let h = fb.height();
    let fmt = PixelFormat::from_device_bgr(fb.is_bgr());

    // Локальные поверхности: при OOM композитор не стартует, консоль остаётся
    // писать напрямую в фреймбуфер (зеркало не выключен) — деградация, не крах.
    let Some(mut backbuffer) = Surface::new(w, h, fmt) else {
        crate::println!("\x1b[33m[warn]\x1b[0m compositor: out of memory for backbuffer");
        return;
    };
    let Some(mut wallpaper) = Surface::new(w, h, fmt) else {
        crate::println!("\x1b[33m[warn]\x1b[0m compositor: out of memory for wallpaper");
        return;
    };
    let Some(mut frame) = Surface::new(w, h, fmt) else {
        crate::println!("\x1b[33m[warn]\x1b[0m compositor: out of memory for output");
        return;
    };

    desktop::draw_wallpaper(&mut wallpaper);
    crate::deskicons::draw(&mut wallpaper);
    let mut deck = imprints::paint(&mut wallpaper);
    let mut backdrop_changed = true;
    // Пустой валидный кадр не равен недостроенному. После гонки с закрытием
    // последнего окна нужно очистить прежний растр, даже при cur.is_empty().
    let mut scene_invalidated = false;
    let mut output_layers = OutputLayers::new();

    let mut patch = Patch::new();

    // С этого момента фреймбуфер пишем только мы.
    console::handoff_to_compositor();

    let mut last_wgen = u64::MAX;
    let mut last_theme_gen = theme::generation();
    let mut last_icons_gen = crate::deskicons::generation();
    // F1: раскладка прошлого кадра (для частичной пересборки).
    let mut cache: Vec<WinSnap> = Vec::new();
    let mut last_clock = 0u64;
    let mut prev_cursor: Option<(i32, i32)> = None;
    let mut last_hint = None;
    let mut prev_resize_cursor = false;
    // C3: прошлая сигнатура hover — триггер пересборки при наведении.
    let mut last_hover_sig = (u64::MAX, u64::MAX, None);

    loop {
        if crate::scheduler::current_killed() {
            return;
        }
        let (mx, my) = mouse::position();
        let cursor_moved = prev_cursor != Some((mx, my));
        prev_cursor = Some((mx, my));
        let caption_hover = match window::top_at(mx, my) {
            Some((id, window::HitRegion::Minimize)) => (u64::from(id) << 2) | 1,
            Some((id, window::HitRegion::Maximize)) => (u64::from(id) << 2) | 2,
            Some((id, window::HitRegion::Close)) => (u64::from(id) << 2) | 3,
            _ => 0,
        };
        let hsig = (desktop::hover_signature(mx, my, w, h), caption_hover, pulser_presented_hit(mx, my, w, h));
        if hsig != last_hover_sig {
            last_hover_sig = hsig;
            window::bump();
        }

        let wgen = window::generation();
        let tgen = theme::generation();
        let igen = crate::deskicons::generation();
        let live_deck = imprints::visible_keys(w, h);
        if tgen != last_theme_gen || igen != last_icons_gen || live_deck != imprints::deck_keys(&deck) {
            last_theme_gen = tgen;
            last_icons_gen = igen;
            desktop::draw_wallpaper(&mut wallpaper);
            crate::deskicons::draw(&mut wallpaper);
            deck = imprints::paint(&mut wallpaper);
            backdrop_changed = true;
        }
        let now = crate::time::uptime_ms();
        let clock_ticked = now.saturating_sub(last_clock) >= 1000;

        // C5c: контур resize — отдельный триггер пересборки (wgen при outline
        // не меняется). Курсор-resize над грипом или во время тяги.
        let hint = window::resize_hint();
        let hint_changed = hint != last_hint;
        let over_grip = match window::top_at(mx, my) {
            Some((id, window::HitRegion::Border)) => window::with_window(id, |w| {
                w.state == window::WindowState::Normal
            }).unwrap_or(false),
            _ => false,
        };
        let resize_cursor = over_grip || hint.is_some();
        let shape_changed = resize_cursor != prev_resize_cursor;
        prev_resize_cursor = resize_cursor;

        let wgen_changed = wgen != last_wgen;
        let mut rebuilt = false;
        if wgen_changed || clock_ticked || hint_changed || backdrop_changed || scene_invalidated {
            let mut cur = snapshot_windows(mx, my);
            let force_full = backdrop_changed || scene_invalidated;
            let same = !force_full && same_layout(&cache, &cur);
            let due = now
                .saturating_sub(LAST_REBUILD_MS.load(core::sync::atomic::Ordering::Relaxed))
                >= REBUILD_MIN_MS;
            // Полная пересборка дорога (blit всех окон под замком с закрытыми
            // IRQ), поэтому ограничена REBUILD_MIN_MS. Частичная дешёвая —
            // её не ограничиваем: иначе рисование в окне lag'ало бы на 30 мс.
            if same || due {
                LAST_REBUILD_MS.store(now, core::sync::atomic::Ordering::Relaxed);
                scene_invalidated = !rebuild(&mut backbuffer, &wallpaper, &mut cur, &mut cache, force_full);
                if !scene_invalidated {
                    // Сдвигаем часы только при предъявленном тике. Частый
                    // blink консоли не должен сбрасывать их секундный период.
                    if clock_ticked {
                        last_clock = now;
                    }
                    let quick = quick_settings_layout(w, h, &cur);
                    let offered = desktop::pulser_epoch();
                    let pulser = quick.and_then(|q| {
                        desktop::PulserLayout::anchored(q.area, w, h, offered?)
                    });
                    let controls = PresentedControls { quick, pulser };
                    compose_output(
                        &mut backbuffer, &mut frame, &mut output_layers,
                        wallpaper.generation(), backdrop_changed, controls, &cur,
                    );
                    fb.blit_surface_all(&frame, 0, 0);
                    // Интерактивные цели относятся к только что показанным
                    // пикселям, а не к уже подготовленному будущему кадру.
                    {
                        let mut shown = CONTROLS_PRESENTED.lock();
                        *shown = controls;
                        if controls.pulser.is_none() && let Some(epoch) = offered {
                            // Невидимый Пульт больше не забирает следующий
                            // Close. Более новый запрос не закрываем.
                            desktop::retire_pulser(epoch);
                        }
                    }
                    imprints::publish(deck);
                    desktop::publish_shelf();
                    crate::deskicons::publish_drawn();
                    backdrop_changed = false;
                    last_wgen = wgen;
                    last_hint = hint;
                    rebuilt = true;
                    // Полный blit затёр старый курсор (в backbuffer его нет).
                    patch.valid = false;
                }
                // Неполный backbuffer не показываем; явная инвалидность
                // запросит одну полную пересборку в штатном бюджете 30мс.
            }
        }

        if (cursor_moved || shape_changed) && !rebuilt {
            erase_cursor(fb, &patch);
        }
        if cursor_moved || rebuilt || shape_changed {
            draw_cursor(fb, &mut patch, mx, my, resize_cursor);
        }

        // Период кадра = ровно 1 тик таймера (HZ=100 -> 10 мс, 100 к/с).
        // ms_to_ticks округляет ВВЕРХ, поэтому sleep_ms(16) давал 2 тика =
        // 20 мс = 50 к/с. 50 Гц било с частотой пакетов мыши (80/200 Гц),
        // и курсор шагал неравномерно: то 1, то 2 пакета на кадр.
        crate::time::sleep_ms(10);
    }
}

/// Запускает задачу композитора (после инициализации планировщика).
pub fn start() {
    let _ = crate::scheduler::spawn_kernel("compositor", compositor_main, 0);
}


/// E2c: минимальный интервал ПОЛНОЙ пересборки кадра, мс (~33 Гц).
/// Курсор при этом остаётся на 100 Гц: он рисуется отдельной веткой
/// erase_cursor/draw_cursor. Без этого любое рисование в окне (каждый
/// window_fill бампает generation) заставляло композитор пересобирать
/// весь экран 100 раз в секунду: несколько МиБ blit под спинлоком с
/// закрытыми IRQ -> переполнение i8042 -> драйвер выбрасывает пакеты мыши.
const REBUILD_MIN_MS: u64 = 30;
static LAST_REBUILD_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
