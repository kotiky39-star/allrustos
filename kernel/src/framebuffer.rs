//! Линейный фреймбуфер GOP (32 бита на пиксель), доступ через HHDM.

use abi::boot::{FramebufferInfo, HHDM_BASE, PIXEL_FORMAT_BGR};

use crate::font::{GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::sync::Once;
use crate::volatile;

/// Фреймбуфер.
pub struct Framebuffer {
    base: *mut u32,
    width: usize,
    height: usize,
    stride: usize,
    bgr: bool,
}

// SAFETY: фреймбуфер — память устройства, доступная из любого контекста ядра;
// согласованность рисования обеспечивает замок консоли.
unsafe impl Send for Framebuffer {}
// SAFETY: см. выше.
unsafe impl Sync for Framebuffer {}

static FRAMEBUFFER: Once<Framebuffer> = Once::new();

/// Проверяет и запоминает параметры фреймбуфера.
pub fn init(info: &FramebufferInfo) -> bool {
    let (w, h, s) = (info.width as usize, info.height as usize, info.stride as usize);
    if info.base == 0 || w == 0 || h == 0 || s < w || (s * h * 4) as u64 > info.size {
        return false;
    }
    FRAMEBUFFER.call_once(|| Framebuffer {
        base: (HHDM_BASE + info.base) as *mut u32,
        width: w,
        height: h,
        stride: s,
        bgr: info.pixel_format == PIXEL_FORMAT_BGR,
    });
    true
}

/// Фреймбуфер, если он есть.
pub fn get() -> Option<&'static Framebuffer> {
    FRAMEBUFFER.get()
}

impl Framebuffer {
    pub fn width(&self) -> usize {
        self.width
    }
    pub fn height(&self) -> usize {
        self.height
    }

    /// Физический адрес фреймбуфера через HHDM (для прямого доступа).
    pub fn base(&self) -> *mut u32 {
        self.base
    }

    /// Stride в пикселях (может быть больше width для выравнивания).
    pub fn stride(&self) -> usize {
        self.stride
    }

    /// Порядок каналов устройства (BGR или RGB).
    pub fn is_bgr(&self) -> bool {
        self.bgr
    }

    /// 0xRRGGBB -> слово пикселя в формате устройства.
    #[inline]
    fn encode(&self, rgb: u32) -> u32 {
        if self.bgr { rgb & 0x00FF_FFFF } else { ((rgb & 0xFF) << 16) | (rgb & 0xFF00) | ((rgb >> 16) & 0xFF) }
    }

    #[inline]
    fn pixel_ptr(&self, x: usize, y: usize) -> *mut u32 {
        self.base.wrapping_add(y * self.stride + x)
    }

    /// Заливает прямоугольник (с отсечением по краям).
    pub fn fill_rect(&self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let w = w.min(self.width - x);
        let h = h.min(self.height - y);
        let color = self.encode(rgb);
        for row in y..y + h {
            let line = self.pixel_ptr(x, row);
            for col in 0..w {
                // SAFETY: (x + col, row) внутри видимой области после отсечения.
                unsafe { volatile::write(line.add(col), color) };
            }
        }
    }

    /// Рисует глиф 8x16 цветами `fg`/`bg`.
    pub fn draw_glyph(&self, x: usize, y: usize, glyph: &[u8; 16], fg: u32, bg: u32) {
        if x + GLYPH_WIDTH > self.width || y + GLYPH_HEIGHT > self.height {
            return;
        }
        let fg = self.encode(fg);
        let bg = self.encode(bg);
        for (row, &bits) in glyph.iter().enumerate() {
            let line = self.pixel_ptr(x, y + row);
            for col in 0..GLYPH_WIDTH {
                let color = if bits & (0x80 >> col) != 0 { fg } else { bg };
                // SAFETY: глиф целиком внутри экрана (проверено выше).
                unsafe { volatile::write(line.add(col), color) };
            }
        }
    }

    /// Копирует прямоугольник из [`crate::gfx::Surface`] во фреймбуфер одним
    /// memmove на строку. `Surface` должен иметь тот же формат пикселей,
    /// что и фреймбуфер (проверка `is_bgr() == surface.format().is_bgr()`);
    /// иначе цвета будут неверными — вызывающий гарантирует совпадение.
    ///
    /// Отсечение выполняется по обеим поверхностям; координаты могут быть
    /// отрицательными (сдвиг за левый/верхний край).
    pub fn blit_surface(
        &self,
        surface: &crate::gfx::Surface,
        dst_x: i32,
        dst_y: i32,
        src_x: usize,
        src_y: usize,
        w: usize,
        h: usize,
    ) {
        let src_pixels = surface.pixels();
        let src_w = surface.width();
        let src_h = surface.height();
        for row in 0..h {
            let sy = src_y + row;
            if sy >= src_h {
                break;
            }
            let dy = dst_y + row as i32;
            if dy < 0 {
                continue;
            }
            if dy as usize >= self.height {
                break;
            }
            // Определяем общий горизонтальный диапазон с учётом отсечения.
            let sx_start = src_x;
            let dx_start = dst_x;
            // Пропускаем столбцы слева, уходящие за левый край.
            let left_clip = if dx_start < 0 { (-dx_start) as usize } else { 0 };
            if left_clip >= w {
                continue;
            }
            let sx = sx_start + left_clip;
            let dx = (dx_start + left_clip as i32) as usize;
            let remaining_w = w - left_clip;
            let clipped_w = remaining_w
                .min(src_w.saturating_sub(sx))
                .min(self.width.saturating_sub(dx));
            if clipped_w == 0 {
                continue;
            }
            // SAFETY: src_pixels живёт всё время вызова; dst — валидный
            // диапазон фреймбуфера (clipped_w ограничивает справа).
            unsafe {
                let src_ptr = src_pixels.as_ptr().add(sy * src_w + sx);
                let dst_ptr = self.pixel_ptr(dx, dy as usize);
                core::ptr::copy_nonoverlapping(src_ptr, dst_ptr, clipped_w);
            }
        }
    }

    /// Копирует всю поверхность `surface` в позицию (dst_x, dst_y).
    pub fn blit_surface_all(&self, surface: &crate::gfx::Surface, dst_x: i32, dst_y: i32) {
        let (w, h) = (surface.width(), surface.height());
        self.blit_surface(surface, dst_x, dst_y, 0, 0, w, h);
    }

        /// Сдвигает строки пикселей [top + lines, top + height) вверх на `lines`.
    pub fn scroll_up(&self, top: usize, height: usize, lines: usize) {
        if lines == 0 || lines >= height || top + height > self.height {
            return;
        }
        let src = self.pixel_ptr(0, top + lines);
        let dst = self.pixel_ptr(0, top);
        let count = (height - lines) * self.stride;
        // SAFETY: обе области внутри фреймбуфера (top + height <= высота);
        // ptr::copy корректно обрабатывает перекрытие (memmove).
        unsafe { core::ptr::copy(src, dst, count) };
    }
}
