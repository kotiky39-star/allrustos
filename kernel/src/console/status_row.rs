//! Короткие часы рабочего стола; шрифт и реальное время прежние.

use crate::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::gfx::{self, Surface};
use crate::theme::adaptive::{Cache, Rect, Revision};

pub const HEIGHT: usize = GLYPH_HEIGHT;
pub const WIDTH: usize = 5 * GLYPH_WIDTH;

#[derive(Clone, Copy)]
pub struct Clock {
    bytes: [u8; 5],
}

impl Clock {
    /// Берём одно HH:MM из прежней строки RTC «date HH:MM:SS up …».
    /// Источники диагностики и shell-команды не зависят от оформления.
    pub fn from_status(right: &str) -> Option<Self> {
        let mut words = right.split_ascii_whitespace();
        words.next()?;
        let [h0, h1, b':', m0, m1, b':', s0, s1] = *words.next()?.as_bytes() else { return None };
        fn decimal(a: u8, b: u8) -> Option<u8> {
            (a.is_ascii_digit() && b.is_ascii_digit()).then(|| (a - b'0') * 10 + b - b'0')
        }
        if decimal(h0, h1)? > 23 || decimal(m0, m1)? > 59 || decimal(s0, s1)? > 59 {
            return None;
        }
        Some(Self { bytes: [h0, h1, b':', m0, m1] })
    }

    /// Центрируем видимые пиксели, а не ячейки (у «1» и «4» разный край).
    pub fn bounds(self, w: usize, h: usize) -> Option<gfx::Rect> {
        if w < WIDTH + 2 || h < HEIGHT {
            return None;
        }
        let mut left = WIDTH;
        let mut right = 0;
        for (i, ch) in self.bytes.into_iter().enumerate() {
            let mask = font::glyph(ch).iter().fold(0, |a, b| a | *b);
            if mask == 0 { continue; }
            left = left.min(i * GLYPH_WIDTH + mask.leading_zeros() as usize);
            right = right.max((i + 1) * GLYPH_WIDTH - mask.trailing_zeros() as usize);
        }
        let ink = right.checked_sub(left)?;
        let x = (w.saturating_sub(ink) / 2).checked_sub(left)?;
        (x + WIDTH <= w).then_some(gfx::Rect { x, y: 0, w: WIDTH, h: HEIGHT })
    }

    pub fn draw<const N: usize>(self, area: gfx::Rect, s: &mut Surface, ink: &mut Cache<N>, rev: Revision) {
        let clip = Rect::new(area.x as i32, area.y as i32, area.w, area.h);
        for (i, ch) in self.bytes.into_iter().enumerate() {
            let x = (area.x + i * GLYPH_WIDTH) as i32;
            let _ = ink.glyph8(s, x, area.y as i32, font::glyph(ch), clip, rev);
        }
    }
}
