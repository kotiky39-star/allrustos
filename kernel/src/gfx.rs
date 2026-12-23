//! Offscreen-поверхности и графические примитивы.
//!
//! [`Surface`] — прямоугольный буфер пикселей в памяти ядра. Слово пикселя
//! хранится в том же виде, в каком его ожидает GOP-фреймбуфер, поэтому
//! композитор может копировать строки Surface во фреймбуфер без перекодировки.
//! Публичные API принимают цвета как 0xRRGGBB; преобразование делает
//! [`PixelFormat`] тем же выражением, что и `framebuffer::encode`.
//!
//! Все примитивы рисуют в Surface, а не во фреймбуфер: прокрутка консоли или
//! перерисовка окна не задевают другие слои, артефактов нет по построению.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::theme;

/// Порядок каналов устройства, совпадающий с `framebuffer::encode`.
///
/// У BGR-устройства (QEMU GOP) байты слова в памяти идут B, G, R, поэтому
/// слово равно 0x00RRGGBB без перестановок; у RGB-устройства байты идут
/// R, G, B, и слово получается перестановкой 0x00BBGGRR.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    r_shift: u8,
    g_shift: u8,
    b_shift: u8,
}

impl PixelFormat {
    /// Формат по флагу `bgr` фреймбуфера.
    pub const fn from_device_bgr(bgr: bool) -> Self {
        if bgr {
            PixelFormat { r_shift: 16, g_shift: 8, b_shift: 0 }
        } else {
            PixelFormat { r_shift: 0, g_shift: 8, b_shift: 16 }
        }
    }

    /// Кодирует 0xRRGGBB в слово устройства.
    #[inline]
    pub fn encode(self, rgb: u32) -> u32 {
        let r = (rgb >> 16) & 0xFF;
        let g = (rgb >> 8) & 0xFF;
        let b = rgb & 0xFF;
        (r << self.r_shift) | (g << self.g_shift) | (b << self.b_shift)
    }
}

/// Счётчик рисования уникален только внутри одного буфера. Instance
/// идентифицирует сам Surface даже после освобождения его адреса.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SurfaceStamp {
    pub(crate) instance: u64,
    generation: u64,
}

static NEXT_SURFACE_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Прямоугольная offscreen-поверхность (stride == width).
pub struct Surface {
    pixels: Vec<u32>,
    width: usize,
    height: usize,
    format: PixelFormat,
    instance: u64,
    /// Счётчик записей: растёт при любой модификации поверхности.
    generation: u64,
    /// F2: bounding box всех записей с прошлого reset_dirty().
    pub dirty: Rect,
}

/// F2: прямоугольник грязной области (координаты поверхности).
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Rect {
    pub const fn empty() -> Self { Rect { x: 0, y: 0, w: 0, h: 0 } }
    pub const fn is_empty(&self) -> bool { self.w == 0 || self.h == 0 }
    pub fn union(self, other: Rect) -> Rect {
        if self.is_empty() { return other; }
        if other.is_empty() { return self; }
        let x0 = self.x.min(other.x);
        let y0 = self.y.min(other.y);
        let x1 = (self.x + self.w).max(other.x + other.w);
        let y1 = (self.y + self.h).max(other.y + other.h);
        Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 }
    }
}

impl Surface {
    /// Поверхность w×h, заполненная нулями; `None` при нехватке памяти
    /// (в ядре паниковать на OOM нельзя).
    pub fn new(width: usize, height: usize, format: PixelFormat) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        let len = width.checked_mul(height)?;
        let mut pixels = Vec::new();
        if pixels.try_reserve(len).is_err() {
            return None;
        }
        pixels.resize(len, 0);
        // Только в момент создания; в draw/blit нет общей атомарной записи.
        let instance = NEXT_SURFACE_INSTANCE
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)).ok()?;
        Some(Surface { pixels, width, height, format, instance, generation: 0, dirty: Rect::empty() })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn height(&self) -> usize {
        self.height
    }

    /// Формат устройства поверхности (нужен для аллокации совместимых масок).
    pub fn format(&self) -> PixelFormat {
        self.format
    }



    /// Номер поколения: композитор сравнивает его, чтобы не копировать
    /// неизменившуюся поверхность.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn stamp(&self) -> SurfaceStamp {
        SurfaceStamp { instance: self.instance, generation: self.generation }
    }

    /// F2: прочитать dirty БЕЗ сброса (snapshot не имеет права его терять).
    pub fn peek_dirty(&self) -> Rect {
        self.dirty
    }

    /// F2: сброс dirty — вызывает ТОЛЬКО композитор после фактического blit.
    pub fn reset_dirty(&mut self) {
        self.dirty = Rect::empty();
    }

    /// Прямой доступ к пикселям без dirty/generation — для служебных
    /// поверхностей композитора (маски теней), где dirty-трекинг не нужен.
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        &mut self.pixels
    }

    /// Полная замена растрового содержимого: одно новое поколение,
    /// весь прямоугольник помечен изменённым.
    pub fn pixels_mut_full_write(&mut self) -> &mut [u32] {
        self.generation = self.generation.wrapping_add(1);
        self.dirty = Rect { x: 0, y: 0, w: self.width, h: self.height };
        &mut self.pixels
    }

    /// Пиксели в нативном формате (для копирования во фреймбуфер).
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Пиксель в нативном формате; вне границ — 0.
    #[inline]
    pub fn get_pixel(&self, x: usize, y: usize) -> u32 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        let idx = y * self.width + x;
        self.pixels[idx]
    }

    /// Пиксель в нативном формате (без перекодировки).
    #[inline]
    pub fn set_pixel_raw(&mut self, x: usize, y: usize, value: u32) {        self.dirty = self.dirty.union(Rect { x, y, w: 1, h: 1 });

        if x >= self.width || y >= self.height {
            return;
        }
        let idx = y * self.width + x;
        self.generation += 1;
        self.pixels[idx] = value;
    }

    /// Пиксель цветом 0xRRGGBB.
    #[inline]
    pub fn set_pixel(&mut self, x: usize, y: usize, rgb: u32) {        self.dirty = self.dirty.union(Rect { x, y, w: 1, h: 1 });

        let v = self.format.encode(rgb);
        self.set_pixel_raw(x, y, v);
    }

    /// Заливка прямоугольника 0xRRGGBB с отсечением по краям.
    pub fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {        self.dirty = self.dirty.union(Rect { x, y, w, h });

        if x >= self.width || y >= self.height || w == 0 || h == 0 {
            return;
        }
        let w = w.min(self.width - x);
        let h = h.min(self.height - y);
        let color = self.format.encode(rgb);
        self.generation += 1;
        for row in y..y + h {
            let base = row * self.width + x;
            for col in 0..w {
                self.pixels[base + col] = color;
            }
        }
    }

    /// Полная заливка цветом 0xRRGGBB.
    pub fn clear(&mut self, rgb: u32) {        self.dirty = self.dirty.union(Rect { x: 0, y: 0, w: self.width, h: self.height });

        let color = self.format.encode(rgb);
        self.generation += 1;
        for p in &mut self.pixels {
            *p = color;
        }
    }

    /// Заливка сырым словом (без перекодировки формата) — для альфа-масок,
    /// где в слове хранится покрытие 0..255 в младшем байте.
    pub fn fill_rect_raw(&mut self, x: usize, y: usize, w: usize, h: usize, val: u32) {
        self.dirty = self.dirty.union(Rect { x, y, w, h });
        if x >= self.width || y >= self.height || w == 0 || h == 0 {
            return;
        }
        let w = w.min(self.width - x);
        let h = h.min(self.height - y);
        self.generation += 1;
        for row in y..y + h {
            let base = row * self.width + x;
            for col in 0..w {
                self.pixels[base + col] = val;
            }
        }
    }

    /// Глиф 8×16 (цвета 0xRRGGBB), с отсечением.
    pub fn draw_glyph(&mut self, x: usize, y: usize, glyph: &[u8; GLYPH_HEIGHT], fg: u32, bg: u32) {
        if self.width.saturating_sub(x) < GLYPH_WIDTH || self.height.saturating_sub(y) < GLYPH_HEIGHT {
            return;
        }
        self.dirty = self.dirty.union(Rect { x, y, w: GLYPH_WIDTH, h: GLYPH_HEIGHT });
        let fg = self.format.encode(fg);
        let bg = self.format.encode(bg);
        self.generation += 1;
        for (row, &bits) in glyph.iter().enumerate() {
            let base = (y + row) * self.width + x;
            for col in 0..GLYPH_WIDTH {
                self.pixels[base + col] = if bits & (0x80 >> col) != 0 { fg } else { bg };
            }
        }
    }

    /// Blend one complete title glyph into the existing opaque surface.
    /// No damage is recorded for clipped, empty, or unchanged masks.
    pub(crate) fn draw_title_coverage(&mut self, x: usize, y: usize, w: usize, h: usize, mask: &[u8], rgb: u32) {
        if w == 0 || h == 0 || self.width.saturating_sub(x) < w || self.height.saturating_sub(y) < h
            || w.checked_mul(h) != Some(mask.len()) { return; }
        let color = self.format.encode(rgb);
        let mut changed = false;
        for dy in 0..h {
            let at = (y + dy) * self.width + x;
            for dx in 0..w {
                let alpha = mask[dy * w + dx];
                if alpha == 0 { continue; }
                let pixel = &mut self.pixels[at + dx];
                let value = alpha_blend(*pixel, color, u32::from(alpha));
                if *pixel != value {
                    *pixel = value;
                    changed = true;
                }
            }
        }
        if changed {
            self.dirty = self.dirty.union(Rect { x, y, w, h });
            self.generation += 1;
        }
    }

    /// ASCII-символ встроенным шрифтом 8×16.
    pub fn draw_char(&mut self, x: usize, y: usize, c: u8, fg: u32, bg: u32) {
        let glyph = crate::font::glyph(c);
        self.draw_glyph(x, y, glyph, fg, bg);
    }

    /// Native app line: one scalar advances 8 px, unsupported scalars use
    /// one fallback cell. Clip whole cells without marking unpainted damage.
    pub(crate) fn draw_window_text(&mut self, x: usize, y: usize, s: &str, fg: u32, bg: u32) {
        if self.height.saturating_sub(y) < GLYPH_HEIGHT {
            return;
        }
        let cells = self.width.saturating_sub(x) / GLYPH_WIDTH;
        for (i, ch) in s.chars().take(cells).enumerate() {
            self.draw_glyph(x + i * GLYPH_WIDTH, y, crate::font::glyph_char(ch), fg, bg);
        }
    }

    /// Копирование прямоугольника из `src` с отсечением по обеим поверхностям.
    pub fn blit_from(
        &mut self,
        src: &Surface,
        dst_x: i32,
        dst_y: i32,
        src_x: usize,
        src_y: usize,
        w: usize,
        h: usize,
    ) {        self.dirty = self.dirty.union(Rect { x: dst_x.max(0) as usize, y: dst_y.max(0) as usize, w, h });

        self.generation += 1;
        for row in 0..h {
            let sy = src_y + row;
            if sy >= src.height {
                break;
            }
            let dy = dst_y + row as i32;
            if dy < 0 {
                continue;
            }
            if dy as usize >= self.height {
                break;
            }
            let src_base = sy * src.width;
            let dst_base = dy as usize * self.width;
            for col in 0..w {
                let sx = src_x + col;
                if sx >= src.width {
                    break;
                }
                let dx = dst_x + col as i32;
                if dx < 0 {
                    continue;
                }
                if dx as usize >= self.width {
                    break;
                }
                self.pixels[dst_base + dx as usize] = src.pixels[src_base + sx];
            }
        }
    }

    /// Копирование всей поверхности `src` в (dst_x, dst_y).
    pub fn blit_all(&mut self, src: &Surface, dst_x: i32, dst_y: i32) {
        let (w, h) = (src.width, src.height);
        self.blit_from(src, dst_x, dst_y, 0, 0, w, h);
    }



    /// Сдвиг строк региона [top, top+height) вверх на `lines` (memmove).
    pub fn scroll_up(&mut self, top: usize, height: usize, lines: usize) {        self.dirty = self.dirty.union(Rect { x: 0, y: top, w: self.width, h: height });

        if lines == 0 || lines >= height || top + height > self.height {
            return;
        }
        let count = (height - lines) * self.width;
        let src_start = (top + lines) * self.width;
        let dst_start = top * self.width;
        self.generation += 1;
        // copy_within — безопасный memmove внутри одного среза.
        self.pixels.copy_within(src_start..src_start + count, dst_start);
    }
}

// =============================================================================
// Примитивы
// =============================================================================

/// Горизонтальная линия.
pub fn hline(s: &mut Surface, x: usize, y: usize, w: usize, rgb: u32) {
    s.fill_rect(x, y, w, 1, rgb);
}

/// Вертикальная линия.
pub fn vline(s: &mut Surface, x: usize, y: usize, h: usize, rgb: u32) {
    s.fill_rect(x, y, 1, h, rgb);
}

/// Контур прямоугольника толщиной 1 пиксель.
pub fn rect_outline(s: &mut Surface, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
    if w == 0 || h == 0 {
        return;
    }
    hline(s, x, y, w, rgb);
    hline(s, x, y + h.saturating_sub(1), w, rgb);
    if h > 2 {
        vline(s, x, y + 1, h - 2, rgb);
        vline(s, x + w.saturating_sub(1), y + 1, h - 2, rgb);
    }
}

/// Залитый прямоугольник.
pub fn rect_filled(s: &mut Surface, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
    s.fill_rect(x, y, w, h, rgb);
}

/// Отрезок по Брезенхэму (целочисленный, без деления).
pub fn line(s: &mut Surface, x0: i32, y0: i32, x1: i32, y1: i32, rgb: u32) {
    let mut x = x0;
    let mut y = y0;
    let dx = (x1 - x0).abs();
    let dy = -(y1 - y0).abs();
    let sx: i32 = if x0 < x1 { 1 } else { -1 };
    let sy: i32 = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        if x >= 0 && y >= 0 {
            s.set_pixel(x as usize, y as usize, rgb);
        }
        if x == x1 && y == y1 {
            break;
        }
        let e2 = 2 * err;
        if e2 >= dy {
            err += dy;
            x += sx;
        }
        if e2 <= dx {
            err += dx;
            y += sy;
        }
    }
}

/// Контур окружности (алгоритм средней точки, 8-сторонняя симметрия).
pub fn circle_outline(s: &mut Surface, cx: i32, cy: i32, radius: i32, rgb: u32) {
    if radius < 0 {
        return;
    }
    let mut x = 0i32;
    let mut y = radius;
    let mut d = 3 - 2 * radius;
    while x <= y {
        let points = [
            (cx + x, cy + y), (cx - x, cy + y), (cx + x, cy - y), (cx - x, cy - y),
            (cx + y, cy + x), (cx - y, cy + x), (cx + y, cy - x), (cx - y, cy - x),
        ];
        for (px, py) in points {
            if px >= 0 && py >= 0 {
                s.set_pixel(px as usize, py as usize, rgb);
            }
        }
        if d < 0 {
            d += 4 * x + 6;
        } else {
            d += 4 * (x - y) + 10;
            y -= 1;
        }
        x += 1;
    }
}

/// Целочисленный квадратный корень (Ньютон); цели soft-float без libm.
fn isqrt(n: i64) -> i64 {
    if n < 1 {
        return 0;
    }
    let mut x = n;
    let mut y = (x + 1) / 2;
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

/// Залитый прямоугольник со скруглёнными углами радиуса `r`.
/// Цвет `rgb` непрозрачный; углы сглаживаются по покрытию corner_coverage.
/// Фон под углами не читается — покрытие работает как маска над заливкой.
pub fn rect_rounded_fill(
    s: &mut Surface,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    r: usize,
    rgb: u32,
) {
    if w == 0 || h == 0 {
        return;
    }
    let r = r.min(w / 2).min(h / 2);
    if r == 0 {
        s.fill_rect(x, y, w, h, rgb);
        return;
    }
    let encoded = s.format.encode(rgb);

    let inner_w = w.saturating_sub(2 * r);
    if inner_w > 0 {
        s.fill_rect(x + r, y, inner_w, r, rgb);
        s.fill_rect(x + r, y + h.saturating_sub(r), inner_w, r, rgb);
    }
    let inner_h = h.saturating_sub(2 * r);
    if inner_h > 0 {
        s.fill_rect(x, y + r, r, inner_h, rgb);
        s.fill_rect(x + w.saturating_sub(r), y + r, r, inner_h, rgb);
    }
    if inner_w > 0 && inner_h > 0 {
        s.fill_rect(x + r, y + r, inner_w, inner_h, rgb);
    }

    // Углы. corner_coverage(r, a, b) считает покрытие пикселя, отстоящего от
    // центра дуги на (r-a-0.5, r-b-0.5). Центр дуги угла лежит на r ниже/правее
    // его внешней вершины, поэтому для левых углов a = px, для правых a = r-1-px
    // (пиксели правого угла растут ОТ центра, а покрытие считает К центру).
    // Раньше здесь стояло cx - (px-1): это зеркалило и сдвигало область угла —
    // скругление вырезало не квадрат [x, x+r), а смещённую полосу. Баг всплыл,
    // когда примитив впервые задействовали в UI (WP15.2) и self-test завёл
    // проверку на (10,10).
    let corners = [
        (x, y, false, false),
        (x + w.saturating_sub(r), y, true, false),
        (x, y + h.saturating_sub(r), false, true),
        (x + w.saturating_sub(r), y + h.saturating_sub(r), true, true),
    ];
    for (ox, oy, inv_x, inv_y) in corners {
        for py in 0..r {
            for px in 0..r {
                let a = if inv_x { r - 1 - px } else { px };
                let b = if inv_y { r - 1 - py } else { py };
                let cov = corner_coverage(r, a, b) as u32;
                if cov == 0 { continue; }
                let lx = ox + px;
                let ly = oy + py;
                if lx >= s.width() || ly >= s.height() { continue; }
                let cur = s.get_pixel(lx, ly);
                let blended = alpha_blend(cur, encoded, cov * 255 / 16);
                s.set_pixel_raw(lx, ly, blended);
            }
        }
    }
}

/// Контур прямоугольника со скруглёнными углами, толщиной 1 px.
pub fn rect_rounded_outline(
    s: &mut Surface,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    r: usize,
    rgb: u32,
) {
    if w == 0 || h == 0 || r == 0 {
        rect_outline(s, x, y, w, h, rgb);
        return;
    }
    let r = r.min(w / 2).min(h / 2);
    if r == 0 {
        rect_outline(s, x, y, w, h, rgb);
        return;
    }
    let encoded = s.format.encode(rgb);

    let top_y = y;
    let bottom_y = y + h.saturating_sub(1);
    let inner_w = w.saturating_sub(2 * r);
    if inner_w > 0 {
        hline(s, x + r, top_y, inner_w, rgb);
        hline(s, x + r, bottom_y, inner_w, rgb);
    }
    let inner_h = h.saturating_sub(2 * r);
    if inner_h > 0 {
        vline(s, x, y + r, inner_h, rgb);
        vline(s, x + w.saturating_sub(1), y + r, inner_h, rgb);
    }

    // Углы — та же схема, что в rect_rounded_fill (см. комментарий там).
    let corners = [
        (x, y, false, false),
        (x + w.saturating_sub(r), y, true, false),
        (x, y + h.saturating_sub(r), false, true),
        (x + w.saturating_sub(r), y + h.saturating_sub(r), true, true),
    ];
    for (ox, oy, inv_x, inv_y) in corners {
        for py in 0..r {
            for px in 0..r {
                let a = if inv_x { r - 1 - px } else { px };
                let b = if inv_y { r - 1 - py } else { py };
                let cov = corner_coverage(r, a, b) as u32;
                if cov == 0 || cov == 16 { continue; }
                let lx = ox + px;
                let ly = oy + py;
                if lx >= s.width() || ly >= s.height() { continue; }
                let cur = s.get_pixel(lx, ly);
                let blended = alpha_blend(cur, encoded, cov * 255 / 16);
                s.set_pixel_raw(lx, ly, blended);
            }
        }
    }
}

/// Залитая капсула (скругление = высота/2) с антиалиасингом углов.
/// Вызывается из rounded_self_test; в UI — капсулы кнопок заголовка (WP15.4).
pub fn capsule_fill(s: &mut Surface, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
    let r = h / 2;
    rect_rounded_fill(s, x, y, w, h, r, rgb);
}

/// Залитая окружность: для каждой строки — горизонтальный отрезок.
pub fn circle_filled(s: &mut Surface, cx: i32, cy: i32, radius: i32, rgb: u32) {
    if radius < 0 {
        return;
    }
    let r2 = i64::from(radius) * i64::from(radius);
    for dy in -radius..=radius {
        let py = cy + dy;
        if py < 0 || py as usize >= s.height() {
            continue;
        }
        let rem = r2 - i64::from(dy) * i64::from(dy);
        if rem < 0 {
            continue;
        }
        let dx = isqrt(rem) as i32;
        let x0 = (cx - dx).max(0) as usize;
        let x1 = ((cx + dx) as usize).min(s.width().saturating_sub(1));
        if x1 >= x0 {
            s.fill_rect(x0, py as usize, x1 - x0 + 1, 1, rgb);
        }
    }
}

/// Проверяет corner_coverage, alpha_blend, rect_rounded_fill, capsule_fill.
/// Вызывается при загрузке ядра (main.rs).
pub fn rounded_self_test() -> Result<&'static str, &'static str> {
    if corner_coverage(8, 0, 0) != 0 { return Err("corner 0,0"); }
    if corner_coverage(8, 7, 7) != 16 { return Err("corner 7,7"); }
    if corner_coverage(8, 4, 4) == 0 { return Err("corner 4,4 zero"); }

    let dst = 0x10_20_30;
    let src = 0xFF_00_00;
    if alpha_blend(dst, src, 0) != dst { return Err("blend 0"); }
    if alpha_blend(dst, src, 255) != src { return Err("blend 255"); }
    let mid = alpha_blend(dst, src, 128);
    if mid <= dst || mid >= src { return Err("blend mid"); }

    let fmt = PixelFormat::from_device_bgr(true);
    let mut s = Surface::new(64, 64, fmt).ok_or("alloc")?;
    rect_rounded_fill(&mut s, 8, 8, 32, 24, 8, 0xFF_00_00);
    if s.get_pixel(20, 20) != s.format.encode(0xFF_00_00) { return Err("rounded fill body"); }
    // Угловой пиксель (8,8) целиком вне дуги радиуса 8 (cov = 0): фон не тронут.
    if s.get_pixel(8, 8) != 0 { return Err("rounded corner outside"); }
    // (10,10) лежит в дуге частично: 0 < cov < 16 -> промежуточный цвет
    // (ни фон 0, ни полный цвет). Собственно и есть антиалиасинг угла.
    let mid = s.get_pixel(10, 10);
    if mid == 0 || mid == s.format.encode(0xFF_00_00) { return Err("rounded corner partial"); }

    capsule_fill(&mut s, 8, 40, 32, 16, 0x00_FF_00);
    if s.get_pixel(20, 48) != s.format.encode(0x00_FF_00) { return Err("capsule body"); }

    Ok("Rounded self-test passed (coverage, blend, rect_rounded, capsule)")
}

// =============================================================================
// Рантайм-самотест (стиль проекта: как self-test кучи при загрузке)
// =============================================================================

/// Проверяет encode/fill/clip/blit/scroll/line/circle на маленькой поверхности.
/// Вызывается один раз при загрузке (после инициализации кучи).
pub fn self_test() -> Result<&'static str, &'static str> {
    let bgr = PixelFormat::from_device_bgr(true);
    let rgb = PixelFormat::from_device_bgr(false);
    // BGR-устройство хранит слово как 0x00RRGGBB, RGB — как 0x00BBGGRR.
    if bgr.encode(0x12_34_56) != 0x12_34_56 {
        return Err("encode(bgr)");
    }
    if rgb.encode(0x12_34_56) != 0x56_34_12 {
        return Err("encode(rgb)");
    }

    let mut s = Surface::new(64, 64, bgr).ok_or("alloc surface")?;
    s.fill_rect(8, 8, 16, 16, 0xFF_00_00);
    if s.get_pixel(8, 8) != bgr.encode(0xFF_00_00) {
        return Err("fill");
    }
    if s.get_pixel(24, 24) != 0 {
        return Err("fill bounds");
    }

    // Отсечение: прямоугольник уходит за правый нижний край.
    s.fill_rect(60, 60, 32, 32, 0x00_FF_00);
    if s.get_pixel(63, 63) != bgr.encode(0x00_FF_00) {
        return Err("clip");
    }

    let mut src = Surface::new(8, 8, bgr).ok_or("alloc src")?;
    src.clear(0x00_00_FF);
    s.blit_all(&src, 0, 0);
    if s.get_pixel(7, 7) != bgr.encode(0x00_00_FF) {
        return Err("blit");
    }
    if s.get_pixel(8, 8) != bgr.encode(0xFF_00_00) {
        return Err("blit bounds");
    }

    // Прокрутка: белая строка 40 в регионе [32..48) уезжает на строку 36.
    s.fill_rect(0, 40, 64, 1, 0xFF_FF_FF);
    s.scroll_up(32, 16, 4);
    if s.get_pixel(0, 36) != bgr.encode(0xFF_FF_FF) {
        return Err("scroll");
    }

    line(&mut s, 0, 0, 63, 63, 0xAB_CD_EF);
    if s.get_pixel(0, 0) != bgr.encode(0xAB_CD_EF) || s.get_pixel(63, 63) != bgr.encode(0xAB_CD_EF) {
        return Err("line");
    }

    circle_outline(&mut s, 32, 32, 10, 0x11_11_11);
    if s.get_pixel(32, 22) != bgr.encode(0x11_11_11) {
        return Err("circle outline");
    }
    circle_filled(&mut s, 16, 16, 3, 0x22_22_22);
    if s.get_pixel(16, 16) != bgr.encode(0x22_22_22) {
        return Err("circle filled");
    }

    Ok("Surface self-test passed (encode, fill, clip, blit, scroll, line, circle)")
}

// =============================================================================
// Скругления, капсулы и антиалиасинг (docs/DESIGN.md §4.3, §6)
// =============================================================================

/// Покрытие угла скругления: для пикселя (px, py) в квадрате r×r (0 ≤ px, py < r)
/// возвращает число 4×4 субпикселей (0..16), попавших внутрь четверти окружности
/// радиуса r с центром в (r, r). Целые числа, без деления.
pub const fn corner_coverage(r: usize, px: usize, py: usize) -> u8 {
    if px >= r || py >= r {
        return 0;
    }
    let r_i = r as i64;
    let mut count: u32 = 0;
    let mut sx: usize = 0;
    while sx < 4 {
        let mut sy: usize = 0;
        while sy < 4 {
            let dx = (px as i64) * 8 + (sx as i64) * 2 + 1 - r_i * 8;
            let dy = (py as i64) * 8 + (sy as i64) * 2 + 1 - r_i * 8;
            if dx * dx + dy * dy <= r_i * r_i * 64 {
                count += 1;
            }
            sy += 1;
        }
        sx += 1;
    }
    count as u8
}

/// Alpha-смешивание одного пикселя: (a·src + (255−a)·dst) / 255, целые числа.
pub fn alpha_blend(dst: u32, src: u32, a: u32) -> u32 {
    if a == 0 { return dst; }
    if a == 255 { return src; }
    let sr = (src >> 16) & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sb = src & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let db = dst & 0xFF;
    let r = (a * sr + (255 - a) * dr) / 255;
    let g = (a * sg + (255 - a) * dg) / 255;
    let b = (a * sb + (255 - a) * db) / 255;
    (r << 16) | (g << 8) | b
}

/// Параметры тени уровня (§4.5 DESIGN.md).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShadowParams {
    /// Смещение тени вниз относительно окна, px.
    pub offset_y: usize,
    /// Радиус ОДНОГО прохода box-blur; тень размывается тремя полными
    /// проходами (h+v), суммарный разлёт — 3*blur px в каждую сторону.
    pub blur: usize,
    /// Альфа тени 0..255 (смешивание цвета theme::shadow()).
    pub alpha: u32,
}

// Альфа — из таблицы §4.5 (30/42/55 % тёмная тема, 10/13/17 % светлая).
// blur подобран так, чтобы 3*blur давало разлёт 8/24/48 px:
//   sm: blur=1 -> 3 px,  md: blur=4 -> 12 px,  lg: blur=8 -> 24 px.
pub const SHADOW_SM_DARK: ShadowParams = ShadowParams { offset_y: 2, blur: 1, alpha: 76 };
pub const SHADOW_SM_LIGHT: ShadowParams = ShadowParams { offset_y: 2, blur: 1, alpha: 25 };
pub const SHADOW_MD_DARK: ShadowParams = ShadowParams { offset_y: 8, blur: 4, alpha: 107 };
pub const SHADOW_MD_LIGHT: ShadowParams = ShadowParams { offset_y: 8, blur: 4, alpha: 33 };
pub const SHADOW_LG_DARK: ShadowParams = ShadowParams { offset_y: 18, blur: 8, alpha: 140 };
pub const SHADOW_LG_LIGHT: ShadowParams = ShadowParams { offset_y: 18, blur: 8, alpha: 43 };

/// Уровень тени.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShadowLevel {
    Sm,
    Md,
    Lg,
}

/// Выбрать параметры тени по текущей теме (учитывает dark/light).
pub fn shadow_params(level: ShadowLevel) -> ShadowParams {
    if theme::is_light() {
        match level {
            ShadowLevel::Sm => SHADOW_SM_LIGHT,
            ShadowLevel::Md => SHADOW_MD_LIGHT,
            ShadowLevel::Lg => SHADOW_LG_LIGHT,
        }
    } else {
        match level {
            ShadowLevel::Sm => SHADOW_SM_DARK,
            ShadowLevel::Md => SHADOW_MD_DARK,
            ShadowLevel::Lg => SHADOW_LG_DARK,
        }
    }
}

/// Сепарабельный box-blur по горизонтали, скользящее окно (O(1) на пиксель).
/// Работает по СЫРЫМ покрытиям 0..255 (младший байт слова), не по цвету:
/// маска тени хранит непрозрачность числом, а не закодированным RGB.
/// Отсчёты за краем поверхности считаются нулём, поэтому край тени гаснет,
/// а не растягивается.
fn box_blur_h(src: &Surface, dst: &mut Surface, radius: usize) {
    let w = src.width();
    let h = src.height();
    let win = (2 * radius + 1) as u32;
    let s = src.pixels();
    let d = dst.pixels_mut();
    for y in 0..h {
        let row = y * w;
        let mut acc: u32 = 0;
        // Окно под x=0: отсчёты [-radius..radius]; индексы < 0 — нули.
        for k in 0..=radius.min(w - 1) {
            acc += s[row + k] & 0xFF;
        }
        for x in 0..w {
            d[row + x] = acc / win;
            let add = if x + radius + 1 < w { s[row + x + radius + 1] & 0xFF } else { 0 };
            let sub = if x >= radius { s[row + x - radius] & 0xFF } else { 0 };
            acc = acc + add - sub;
        }
    }
}

/// Сепарабельный box-blur по вертикали, скользящее окно.
fn box_blur_v(src: &Surface, dst: &mut Surface, radius: usize) {
    let w = src.width();
    let h = src.height();
    let win = (2 * radius + 1) as u32;
    let s = src.pixels();
    let d = dst.pixels_mut();
    for x in 0..w {
        let mut acc: u32 = 0;
        for k in 0..=radius.min(h - 1) {
            acc += s[k * w + x] & 0xFF;
        }
        for y in 0..h {
            d[y * w + x] = acc / win;
            let add = if y + radius + 1 < h { s[(y + radius + 1) * w + x] & 0xFF } else { 0 };
            let sub = if y >= radius { s[(y - radius) * w + x] & 0xFF } else { 0 };
            acc = acc + add - sub;
        }
    }
}

/// Три ПОЛНЫХ прохода сепарабельного box-blur (§4.5 DESIGN.md): каждый проход
/// — горизонталь + вертикаль, иначе размытие было бы только по X. Нечётное
/// число обменов не нужно: после трёх пар результат снова в `src`.
fn box_blur_3pass(src: &mut Surface, tmp: &mut Surface, radius: usize) {
    for _ in 0..3 {
        box_blur_h(src, tmp, radius);
        box_blur_v(tmp, src, radius);
    }
}

/// Заполнить скруглённый прямоугольник СЫРЫМ покрытием (255 внутри,
/// антиалиасинг по углу через corner_coverage). Фон поверхности — 0.
/// Это маска тени: значение в младшем байте = непрозрачность 0..255.
fn rounded_mask_fill(s: &mut Surface, x: usize, y: usize, w: usize, h: usize, r: usize) {
    if w == 0 || h == 0 {
        return;
    }
    let r = r.min(w / 2).min(h / 2);
    if r == 0 {
        s.fill_rect_raw(x, y, w, h, 255);
        return;
    }
    let inner_w = w.saturating_sub(2 * r);
    let inner_h = h.saturating_sub(2 * r);
    if inner_w > 0 {
        s.fill_rect_raw(x + r, y, inner_w, r, 255);
        s.fill_rect_raw(x + r, y + h.saturating_sub(r), inner_w, r, 255);
    }
    if inner_h > 0 {
        s.fill_rect_raw(x, y + r, r, inner_h, 255);
        s.fill_rect_raw(x + w.saturating_sub(r), y + r, r, inner_h, 255);
    }
    if inner_w > 0 && inner_h > 0 {
        s.fill_rect_raw(x + r, y + r, inner_w, inner_h, 255);
    }
    let corners = [
        (x, y, false, false),
        (x + w.saturating_sub(r), y, true, false),
        (x, y + h.saturating_sub(r), false, true),
        (x + w.saturating_sub(r), y + h.saturating_sub(r), true, true),
    ];
    for (ox, oy, inv_x, inv_y) in corners {
        for py in 0..r {
            for px in 0..r {
                let a = if inv_x { r - 1 - px } else { px };
                let b = if inv_y { r - 1 - py } else { py };
                let cov = corner_coverage(r, a, b) as u32 * 255 / 16;
                let lx = ox + px;
                let ly = oy + py;
                if lx >= s.width() || ly >= s.height() {
                    continue;
                }
                s.set_pixel_raw(lx, ly, cov);
            }
        }
    }
}

/// Отступ маски вокруг фигуры: три полных прохода blur дают разлёт 3*blur
/// в каждую сторону, +1 px — на случай округления целочисленного деления.
pub fn shadow_pad(params: ShadowParams) -> usize {
    params.blur * 3 + 1
}

/// Габарит маски тени для фигуры w×h (с учётом offset_y).
pub fn shadow_mask_size(w: usize, h: usize, params: ShadowParams) -> (usize, usize) {
    let pad = shadow_pad(params);
    (w + 2 * pad, h + 2 * pad + params.offset_y)
}

/// Построить маску тени: скруглённый прямоугольник w×h радиуса r, размытый
/// тремя полными проходами box-blur. В младшем байте пикселя — покрытие
/// 0..255. Вызывающий кэширует результат по (w, h, r, blur).
pub fn build_shadow_mask(
    fmt: PixelFormat,
    w: usize,
    h: usize,
    r: usize,
    params: ShadowParams,
) -> Option<Surface> {
    if w == 0 || h == 0 {
        return None;
    }
    let (mw, mh) = shadow_mask_size(w, h, params);
    let mut mask = Surface::new(mw, mh, fmt)?;
    let pad = shadow_pad(params);
    rounded_mask_fill(&mut mask, pad, pad + params.offset_y, w, h, r);
    if params.blur > 0 {
        if let Some(mut tmp) = Surface::new(mw, mh, fmt) {
            box_blur_3pass(&mut mask, &mut tmp, params.blur);
        }
    }
    Some(mask)
}

/// Смешать участок строки маски [c0, c1) с соответствующей строкой dst.
fn blend_span(
    dst: &mut [u32],
    mask: &[u32],
    mrow: usize,
    dbase: usize,
    dx0: i32,
    dw: usize,
    c0: usize,
    c1: usize,
    alpha: u32,
    color: u32,
) {
    if c0 >= c1 {
        return;
    }
    for col in c0..c1.min(dw) {
        let coverage = mask[mrow + col] & 0xFF;
        if coverage == 0 {
            continue;
        }
        let idx = dbase + (dx0 + col as i32) as usize;
        dst[idx] = alpha_blend(dst[idx], color, coverage * alpha / 255);
    }
}

/// Наложить маску тени на `dst` цветом theme::shadow() и альфой params.alpha.
///
/// (sx, sy) — левый верхний угол маски в координатах dst; для окна (x, y)
/// это (x - pad, y - pad), тогда фигура маски попадает в (x, y + offset_y).
///
/// `skip` — прямоугольник тела окна: под ним тень НЕ рисуется. Его всё
/// равно перекроет blit поверхности, а при частичной пересборке это
/// принципиально: dirty-blit возвращает на экран только изменившуюся часть
/// окна, и однократное затемнение под его краями осталось бы навсегда.
///
/// `clip` — если задан, тень накладывается только внутри него. Частичная
/// пересборка ограничивает им область, затёртую перерисованным нижним
/// окном: наложить тень повторно на весь кадр означало бы затемнить уже
/// затемнённое (тень темнела бы с каждым кадром).
pub fn draw_shadow_on(
    dst: &mut Surface,
    mask: &Surface,
    sx: i32,
    sy: i32,
    params: ShadowParams,
    skip: Option<(i32, i32, usize, usize)>,
    clip: Option<(i32, i32, usize, usize)>,
) {
    if params.alpha == 0 {
        return;
    }
    let (mw, mh) = (mask.width(), mask.height());
    let (dw, dh) = (dst.width(), dst.height());
    let color = dst.format().encode(theme::shadow());
    let src = mask.pixels();
    let d = dst.pixels_mut();
    let row0 = (-sy).max(0) as usize;
    let row1 = (dh as i32 - sy).min(mh as i32).max(0) as usize;
    for row in row0..row1 {
        let dy = sy + row as i32;
        let mut c0 = (-sx).max(0) as usize;
        let mut c1 = (dw as i32 - sx).min(mw as i32).max(0) as usize;
        if let Some((cx, cy, cw, ch)) = clip {
            if dy < cy || dy >= cy + ch as i32 {
                continue;
            }
            c0 = c0.max((cx - sx).max(0) as usize);
            c1 = c1.min((cx + cw as i32 - sx).max(0) as usize);
        }
        if c0 >= c1 {
            continue;
        }
        let mrow = row * mw;
        let dbase = dy as usize * dw;
        match skip {
            Some((kx, ky, kw, kh)) if dy >= ky && dy < ky + kh as i32 => {
                let ka = c0.max((kx - sx).max(0) as usize);
                let kb = c1.max(ka).min((kx + kw as i32 - sx).max(0) as usize);
                blend_span(d, src, mrow, dbase, sx, dw, c0, ka, params.alpha, color);
                blend_span(d, src, mrow, dbase, sx, dw, kb, c1, params.alpha, color);
            }
            _ => blend_span(d, src, mrow, dbase, sx, dw, c0, c1, params.alpha, color),
        }
    }
}

/// Самотест теневого блока: вызывается при загрузке (main.rs).
pub fn shadow_self_test() -> Result<&'static str, &'static str> {
    // 1. Blur сохраняет константу (масса не теряется): залитая область
    //    200 остаётся 200 после трёх полных проходов.
    let fmt = PixelFormat::from_device_bgr(true);
    let (mw, mh) = (32_usize, 40_usize);
    let mut m = Surface::new(mw, mh, fmt).ok_or("alloc")?;
    m.fill_rect_raw(2, 2, 28, 36, 200);
    let mut tmp = Surface::new(mw, mh, fmt).ok_or("alloc")?;
    box_blur_3pass(&mut m, &mut tmp, 4);
    if m.get_pixel(16, 20) & 0xFF != 200 {
        return Err("blur const fail");
    }
    // 2. Маска тени: центр полный (маска скруглённого прямоугольника),
    //    угол поверхности — 0 (вне фигуры).
    let params = ShadowParams { offset_y: 8, blur: 4, alpha: 107 };
    let mask = build_shadow_mask(fmt, 16, 16, 4, params).ok_or("mask alloc")?;
    let pad = shadow_pad(params);
    let (cx, cy) = (pad + 8, pad + 8 + params.offset_y);
    if mask.get_pixel(cx, cy) & 0xFF < 200 {
        return Err("mask center too dim");
    }
    if mask.get_pixel(0, 0) & 0xFF != 0 {
        return Err("mask corner not zero");
    }
    // Общие примитивы остаются доступны. На окна новый композитор
    // их больше не наносит, а этот тест рисует лишь в памяти.
    let params_sm = shadow_params(ShadowLevel::Sm);
    let params_md = shadow_params(ShadowLevel::Md);
    let params_lg = shadow_params(ShadowLevel::Lg);
    if !(shadow_pad(params_sm) + 1 < shadow_pad(params_md)
        && shadow_pad(params_md) < shadow_pad(params_lg))
    {
        return Err("shadow levels order");
    }
    let sm = build_shadow_mask(fmt, 12, 12, 2, params_sm).ok_or("sm mask alloc")?;
    let _ = sm;
    // 3. Край маски — промежуточное покрытие (между 0 и центром): точка на
    //    расстоянии blur от края фигуры (внутри разлёта, но не в центре).
    let ec = pad.saturating_sub(params.blur);
    let edge = mask.get_pixel(ec, cy) & 0xFF;
    if edge == 0 || edge >= 200 {
        return Err("mask edge not partial");
    }
    // 4. Смешивание: eff_alpha растёт с покрытием; alpha 0 не меняет пиксель.
    if alpha_blend(0x10_20_30, 0x00_00_00, 0) != 0x10_20_30 {
        return Err("blend 0");
    }
    // Clip и skip сохраняют внешние и исключённые пиксели на offscreen Surface.
    let mut dst = Surface::new(mask.width(), mask.height(), fmt).ok_or("shadow test output")?;
    let probe = if theme::shadow() == 0xFF_FF_FF { 0x00_00_00 } else { 0xFF_FF_FF };
    let (dw, dh) = (dst.width(), dst.height());
    dst.fill_rect(0, 0, dw, dh, probe);
    let original = dst.get_pixel(cx, cy);
    draw_shadow_on(
        &mut dst, &mask, 0, 0, params,
        Some((cx as i32, cy as i32, 1, 1)),
        Some((cx as i32 - 1, cy as i32 - 1, 3, 3)),
    );
    if dst.get_pixel(cx, cy) != original || dst.get_pixel(cx + 1, cy) == original
        || dst.get_pixel(0, 0) != original
    {
        return Err("shadow offscreen clip/skip");
    }
    Ok("Shadow self-test passed (blur const, mask falloff, blend)")
}
