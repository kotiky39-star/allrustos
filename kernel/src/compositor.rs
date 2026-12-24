//! Композитор: единственный владелец фреймбуфера после хэндовера.
//!
//! Архитектура C1b:
//!   * `backbuffer`/`wallpaper`/`taskbar`/патч курсора — **локальные** переменные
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

use crate::console;
use crate::desktop;
use crate::framebuffer::Framebuffer;
use crate::gfx::{self, PixelFormat, ShadowLevel, ShadowParams, Surface};
use crate::mouse;
use crate::theme;
use crate::window;

const CURSOR_W: usize = 12;
const CURSOR_H: usize = 19;

// =============================================================================
// WP15.3: тени окон (DESIGN.md §4.5)
//
// Маска — размытая альфа-подложка скруглённого прямоугольника, считается ОДИН
// раз и кэшируется по (ширина, высота, радиус, уровень, тема). Композитор
// владеет кэшем как локальной переменной задачи — замки не нужны.
// =============================================================================

/// Отступ маски вокруг фигуры: 3 прохода blur по `blur` отсчётов в каждую
/// сторону дают суммарный разлёт 3*blur (DESIGN.md §4.5) + 1 px запас.
fn shadow_pad(params: ShadowParams) -> usize {
    params.blur * 3 + 1
}

/// Максимальный отступ маски для расширения зон перекрытия (`overlaps`).
/// Покрывает lg-тень, самую большую; тени остальных уровней меньше.
const SHADOW_MARK_PAD: usize = 3 * 8 + 1; // lg: blur=8

/// Кэшированная маска тени.
struct ShadowMask {
    w: usize,
    h: usize,
    r: usize,
    level: ShadowLevel,
    light: bool,
    pad: usize,
    surface: Surface,
}

/// Найти или построить маску для окна w×h радиуса r уровня level.
/// Возвращает индекс в кэше; при OOM — None (кадр строится без тени).
/// Маска строится только при совпадении всех ключей, включая уровень темы:
/// смена темы очищает кэш вместе с обоями (см. main.rs).
fn shadow_mask(
    cache: &mut Vec<ShadowMask>,
    fmt: PixelFormat,
    w: usize,
    h: usize,
    r: usize,
    level: ShadowLevel,
) -> Option<usize> {
    let params = gfx::shadow_params(level);
    let pad = shadow_pad(params);
    let light = theme::is_light();
    if let Some(i) = cache
        .iter()
        .position(|m| m.w == w && m.h == h && m.r == r && m.level == level && m.light == light)
    {
        return Some(i);
    }
    let surface = gfx::build_shadow_mask(fmt, w, h, r, params)?;
    let idx = cache.len();
    cache.push(ShadowMask { w, h, r, level, light, pad, surface });
    Some(idx)
}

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
    /// Поколение поверхности окна: растёт на каждой записи в неё.
    surf_gen: u64,
    /// F2: dirty-прямоугольник поверхности (peek, без сброса).
    dirty: gfx::Rect,
}

/// Снимок видимых окон в порядке возрастания z. Замок берётся и отпускается
/// на каждое окно; тяжёлых копирований нет (в отличие от blit).
fn snapshot_windows() -> Vec<WinSnap> {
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
                surf_gen: w.surface.generation(),
                dirty: w.surface.peek_dirty(),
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

/// Перекрываются ли прямоугольники двух окон (экраннные координаты).
/// Для WP15.3 прямоугольники расширены на отступ тени: пересборка обязана
/// задевать и область под маской, иначе тень верхнего окна останется
/// «висящей» поверх изменённого нижнего (или будет съедена его blit'ом).
fn overlaps(a: &WinSnap, b: &WinSnap) -> bool {
    let pad = SHADOW_MARK_PAD as i32;
    a.x - pad < b.x + b.w as i32 + pad
        && b.x - pad < a.x + a.w as i32 + pad
        && a.y - pad < b.y + b.h as i32 + pad
        && b.y - pad < a.y + a.h as i32 + pad
}

/// Уровень тени окна: активное — lg, неактивное — md (DESIGN.md §4.5:
/// shadow-lg «активное окно, лаунчер, меню…», shadow-md «неактивные окна»).
/// Развёрнутое (maximized) окно тени не имеет: оно занимает экран целиком,
/// тень не видна, а маска размером с экран стоила бы дорого.
fn window_shadow(s: &WinSnap) -> Option<gfx::ShadowLevel> {
    if !s.normal {
        return None;
    }
    Some(if s.focused { gfx::ShadowLevel::Lg } else { gfx::ShadowLevel::Md })
}

/// WP15.3: нарисовать тень окна на backbuffer. При полной пересборке —
/// непосредственно ПЕРЕД blit'ом окна: слой тени под телом корректен (тело
/// непрозрачно и перекрывает собственную тень). Маска берётся из кэша
/// (строится один раз на (w, h, r, level, light)); тень уровня lg — у
/// активного окна, md — у неактивных. При OOM кадр строится без тени.
///
/// `clip` — при частичной пересборке: область, затёртая dirty-blit'ом
/// нижележащих окон. Тень восстанавливается ТОЛЬКО в ней, иначе повторное
/// наложение всей маски затемнило бы нетронутые участки вдвое.
fn draw_window_shadow(
    bb: &mut Surface,
    shadows: &mut Vec<ShadowMask>,
    s: &WinSnap,
    clip: Option<(i32, i32, usize, usize)>,
) {
    let Some(level) = window_shadow(s) else {
        return;
    };
    let params = gfx::shadow_params(level);
    let fmt = bb.format();
    let Some(idx) = shadow_mask(shadows, fmt, s.w, s.h, theme::radius::LG, level) else {
        return;
    };
    let m = &shadows[idx];
    let pad = m.pad as i32;
    // Зона возможной тени окна: маска (с разлётом) вокруг тела.
    let zone_x = s.x - pad;
    let zone_y = s.y - pad;
    let (zone_w, zone_h) = (m.surface.width() as i32, m.surface.height() as i32);
    if let Some((cx, cy, cw, ch)) = clip {
        // Ранний выход: clip не пересекает зону — тень перерисовывать нечего.
        if cx >= zone_x + zone_w || cx + cw as i32 <= zone_x || cy >= zone_y + zone_h || cy + ch as i32 <= zone_y {
            return;
        }
    }
    // Маска позиционируется так, чтобы фигура (окно) попала точно в окно,
    // а разлёт тени остался снаружи; под телом окна тень не рисуем (skip).
    gfx::draw_shadow_on(
        bb,
        &m.surface,
        s.x - pad,
        s.y - pad,
        params,
        Some((s.x, s.y, s.w, s.h)),
        clip,
    );
}

/// Blit окна. F2-fix2: раннего return больше нет — вызывающий (rebuild) сам
/// решает, кого blit'ить. Пустой dirty при частичной пересборке означает
/// «помечен как окклюдер»: восстанавливаем полным blit_all, иначе нижнее окно
/// проступит сквозь нас. Заголовок и грип рисуем при любом blit, dirty
/// сбрасываем в обеих ветках.
fn blit_window(bb: &mut Surface, s: &WinSnap, full_rebuild: bool) {
    let _ = window::with_window_mut(s.id, |w| {
        if full_rebuild || s.dirty.is_empty() {
            bb.blit_all(&w.surface, w.x, w.y);
        } else {
            let sx = s.dirty.x;
            let sy = s.dirty.y;
            bb.blit_from(&w.surface, w.x + sx as i32, w.y + sy as i32, sx, sy, s.dirty.w, s.dirty.h);
        }
        // C1d-2a: заголовок поверх поверхности — всегда.
        desktop::draw_titlebar(bb, w.x, w.y, w.w, &w.title, w.focused);
        // Окно «Орбиты»: скруглённая рамка 1 px вокруг всего окна (DESIGN.md §5.1).
        // Активное — `accent` 45% поверх `border`, неактивное — `border`. Тень
        // окна уже нарисована через `draw_window_shadow` (WP15.3).
        let frame = if w.focused { theme::active_border() } else { theme::border() };
        gfx::rect_rounded_outline(
            bb,
            w.x.max(0) as usize,
            w.y.max(0) as usize,
            w.w,
            w.h,
            theme::radius::LG,
            frame,
        );
        w.surface.reset_dirty();
    });
}

/// Прямоугольник, который реально затёрт blit'ом окна (полный или dirty).
/// Нужен частичной пересборке: восстановление тени в затёртой области.
fn blit_rect(s: &WinSnap, full: bool) -> (i32, i32, usize, usize) {
    if full || s.dirty.is_empty() {
        (s.x, s.y, s.w, s.h)
    } else {
        (s.x + s.dirty.x as i32, s.y + s.dirty.y as i32, s.dirty.w, s.dirty.h)
    }
}

/// Пересобрать backbuffer: обои -> видимые окна по z -> панель задач.
///
/// F1: если и обои, и раскладка кадра прежние, обои НЕ
/// перерисовываются, а окна blit'ятся начиная с первого изменившегося и ВСЕ
/// выше него по z (иначе верхнее окно было бы затёрто нижним). Всё, что ниже,
/// в backbuffer ещё корректно — он живёт между кадрами.
///
/// Смысл: blit идёт под `WINDOWS` (а SpinLock гасит IRQ через irq_save),
/// поэтому полное окно консоли ~2.3 МиБ под замком роняло пакеты PS/2.
/// При рисовании в одном окне теперь blit'ится только оно.
///
/// WP15.3: тени рисуются ТОЛЬКО при полной пересборке, сразу перед blit'ом
/// окна. При частичной раскладка не менялась — тень в backbuffer уже лежит,
/// повторное смешивание затемнило бы её вдвое (а dirty-blit окна поверх неё
/// корректен: тело окна непрозрачно и перекрывает собственную тень).
/// Развёрнутые окна тени не имеют — [`window_shadow`] возвращает None.
fn rebuild(
    bb: &mut Surface,
    wallpaper: &Surface,
    taskbar: &Surface,
    screen_h: usize,
    cur: &[WinSnap],
    cache: &mut Vec<WinSnap>,
    shadows: &mut Vec<ShadowMask>,
    partial: bool,
) {
    if partial {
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
            if cur[i].surf_gen != cache[i].surf_gen {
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
            blit_window(bb, &cur[i], force[i]);
            // WP15.3: blit нижнего окна затёр часть теней вышележащих
            // (в зоне разлёта вокруг их тел). Восстанавливаем тень каждого
            // помеченного верхнего окна ровно в затёртой области (clip):
            // повторное наложение всей маски затемнило бы нетронутое вдвое.
            // Окна, чьи тени мог затронуть blit, гарантированно помечены:
            // overlaps() расширен на отступ тени (SHADOW_MARK_PAD).
            let rect = blit_rect(&cur[i], force[i]);
            for j in (i + 1)..n {
                if mark[j] {
                    draw_window_shadow(bb, shadows, &cur[j], Some(rect));
                }
            }
        }
    } else {
        // Полная: изменились обои, значки или раскладка окон.
        bb.blit_all(wallpaper, 0, 0);
        for s in cur {
            // WP15.3: тень окна под его телом (см. draw_window_shadow).
            draw_window_shadow(bb, shadows, s, None);
            blit_window(bb, s, true);
        }
    }
    *cache = cur.to_vec();

    // Глобальная строка состояния поверх окон (C1d-1): не ездит при drag.
    console::with_status_surface(|s| bb.blit_all(s, 0, 0));
    let ty = screen_h - desktop::TASKBAR_HEIGHT;
    bb.blit_all(taskbar, 0, ty as i32);
    // C5c: контур будущего размера поверх всего (курсор рисуется отдельно).
    if let Some((x, y, rw, rh)) = window::resize_hint() {
        gfx::rect_outline(bb, x.max(0) as usize, y.max(0) as usize, rw, rh, theme::accent());
    }
    // WP15.6: Лаунчер «Ядро» поверх всего.
    desktop::draw_launcher(bb);
    // WP15.7: Пульт / Панель быстрых настроек поверх всего.
    desktop::draw_pulser(bb);
    // WP15.8: Уведомления-капсулы поверх всего.
    desktop::draw_notifications(bb);
    // F3: контекстное меню правого клика — поверх всех слоёв.
    let ctx_w = bb.width();
    desktop::draw_ctx(bb, ctx_w, screen_h);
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
    let Some(mut taskbar) = Surface::new(w, desktop::TASKBAR_HEIGHT, fmt) else {
        crate::println!("\x1b[33m[warn]\x1b[0m compositor: out of memory for taskbar");
        return;
    };

    desktop::draw_wallpaper(&mut wallpaper);
    crate::deskicons::draw(&mut wallpaper);
    desktop::draw_taskbar(&mut taskbar);

    let mut patch = Patch::new();

    // С этого момента фреймбуфер пишем только мы.
    console::handoff_to_compositor();

    let mut last_wgen = u64::MAX;
    let mut last_theme_gen = theme::generation();
    let mut last_icons_gen = crate::deskicons::generation();
    // Пустой список окон — тоже допустимая раскладка. Отдельно помним,
    // какой слой обоев с подписями уже попал в backbuffer.
    let mut shown_wallpaper = None;
    // F1: раскладка прошлого кадра (для частичной пересборки).
    let mut cache: Vec<WinSnap> = Vec::new();
    // WP15.3: кэш размытых теневых масок (см. ShadowMask). Живёт в задаче
    // композитора; при смене темы сбрасывается вместе с кэшем раскладки.
    let mut shadows: Vec<ShadowMask> = Vec::new();
    let mut last_clock = 0u64;
    let mut prev_cursor: Option<(i32, i32)> = None;
    let mut last_hint = None;
    let mut prev_resize_cursor = false;
    // C3: прошлая сигнатура hover — триггер пересборки при наведении.
    let mut last_hover_sig = u64::MAX;

    loop {
        if crate::scheduler::current_killed() {
            return;
        }
        let (mx, my) = mouse::position();
        let cursor_moved = prev_cursor != Some((mx, my));
        prev_cursor = Some((mx, my));
        let hsig = desktop::hover_signature(mx, my, w, h);
        if hsig != last_hover_sig {
            last_hover_sig = hsig;
            window::bump();
        }

        let wgen = window::generation();
        let tgen = theme::generation();
        if tgen != last_theme_gen {
            last_theme_gen = tgen;
            desktop::draw_wallpaper(&mut wallpaper);
            crate::deskicons::draw(&mut wallpaper);
            shadows.clear();
        }
        let igen = crate::deskicons::generation();
        if igen != last_icons_gen {
            last_icons_gen = igen;
            desktop::draw_wallpaper(&mut wallpaper);
            crate::deskicons::draw(&mut wallpaper);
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
        let wallpaper_changed = shown_wallpaper != Some(wallpaper.generation());
        let mut rebuilt = false;
        if wgen_changed || clock_ticked || hint_changed || wallpaper_changed {
            let cur = snapshot_windows();
            let partial = !wallpaper_changed && same_layout(&cache, &cur);
            let due = now
                .saturating_sub(LAST_REBUILD_MS.load(core::sync::atomic::Ordering::Relaxed))
                >= REBUILD_MIN_MS;
            // Полная пересборка дорога (blit всех окон под замком с закрытыми
            // IRQ), поэтому ограничена REBUILD_MIN_MS. Частичная дешёвая —
            // её не ограничиваем: иначе рисование в окне lag'ало бы на 30 мс.
            if partial || due {
                // C2b: на панели кнопки окон (focus/minimized), поэтому
                // перерисовываем её при любой пересборке кадра.
                desktop::draw_taskbar(&mut taskbar);
                // last_clock сдвигаем ТОЛЬКО при тике: иначе blink консоли
                // (каждые 500 мс, wgen растёт) не даст дойти до 1000, и часы
                // замрут.
                if clock_ticked {
                    last_clock = now;
                }
                LAST_REBUILD_MS.store(now, core::sync::atomic::Ordering::Relaxed);
                rebuild(&mut backbuffer, &wallpaper, &taskbar, h, &cur, &mut cache, &mut shadows, partial);
                shown_wallpaper = Some(wallpaper.generation());
                fb.blit_surface_all(&backbuffer, 0, 0);
                last_wgen = wgen;
                last_hint = hint;
                rebuilt = true;
                // Полный blit затёр старый курсор (в backbuffer его нет).
                patch.valid = false;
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
