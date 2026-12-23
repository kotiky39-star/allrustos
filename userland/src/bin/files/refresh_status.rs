//! Persistent READDIR warning in Files' existing client-area bottom padding.
use super::view::{Layout, ROW, TOP_Y, label};
use userland::{window_fill, window_text};

const X: usize = 16;
const CELL_W: usize = 8;
const CELL_H: usize = 16;
const RETRY: &str = "F5 retry: ";
const SMALL_W: usize = 5;
const SMALL_H: usize = 7;
const ADVANCE: usize = SMALL_W + 1;

// Fixed bitmap for the short-height label "F5: READ FAILED". Only complete,
// opaque native pixels: no clipped 8×16 glyphs, horizontal scaling or new font
// dependency. Bit 4 is the leftmost column; each letter has one column of air.
type Glyph = [u8; SMALL_H];
const F: Glyph = [31, 16, 16, 30, 16, 16, 16];
const FIVE: Glyph = [31, 16, 16, 30, 1, 1, 30];
const COLON: Glyph = [0, 4, 4, 0, 4, 4, 0];
const SPACE: Glyph = [0; SMALL_H];
const R: Glyph = [30, 17, 17, 30, 20, 18, 17];
const E: Glyph = [31, 16, 16, 30, 16, 16, 31];
const A: Glyph = [14, 17, 17, 31, 17, 17, 17];
const D: Glyph = [30, 17, 17, 17, 17, 17, 30];
const I: Glyph = [31, 4, 4, 4, 4, 4, 31];
const L: Glyph = [16, 16, 16, 16, 16, 16, 31];
const SMALL: [Glyph; 15] = [F, FIVE, COLON, SPACE, R, E, A, D, SPACE, F, A, I, L, E, D];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Line {
    Detailed { y: usize, cols: usize },
    Compact { y: usize },
}

pub(super) fn placement(w: usize, h: usize, layout: &Layout) -> Option<Line> {
    let end = TOP_Y.checked_add(layout.rows.checked_mul(ROW)?)?;
    let tail = h.checked_sub(end)?;
    let width = layout.right.min(w.checked_sub(X)?).checked_sub(X)?;
    let cols = width / CELL_W;
    // Leave the bottom border intact. Normal window sizes leave PAD..PAD+ROW-1
    // pixels after the full row capacity. A 7-pixel fallback fits even at PAD.
    if tail > CELL_H && cols > RETRY.len() {
        Some(Line::Detailed {
            y: end + (tail - CELL_H) / 2,
            cols,
        })
    } else if tail > SMALL_H && width >= SMALL.len() * ADVANCE - 1 {
        Some(Line::Compact {
            y: end + (tail - SMALL_H) / 2,
        })
    } else {
        None
    }
}

pub(super) fn draw(win: u64, w: usize, h: usize, layout: &Layout, reason: &str, ink: u32) {
    match placement(w, h, layout) {
        Some(Line::Detailed { y, cols }) => {
            window_text(win, X as u32, y as u32, RETRY.as_bytes(), ink);
            let detail = label(reason, cols - RETRY.len());
            window_text(
                win,
                (X + RETRY.len() * CELL_W) as u32,
                y as u32,
                detail.as_bytes(),
                ink,
            );
        }
        Some(Line::Compact { y }) => {
            for (i, glyph) in SMALL.iter().enumerate() {
                for (dy, &mask) in glyph.iter().enumerate() {
                    let is_ink = |x: usize| mask & (1 << (SMALL_W - 1 - x)) != 0;
                    let mut x = 0;
                    while x < SMALL_W {
                        if !is_ink(x) {
                            x += 1;
                            continue;
                        }
                        let start = x;
                        x += 1;
                        while x < SMALL_W && is_ink(x) {
                            x += 1;
                        }
                        window_fill(
                            win,
                            (X + i * ADVANCE + start) as u32,
                            (y + dy) as u32,
                            (x - start) as u32,
                            1,
                            ink,
                        );
                    }
                }
            }
        }
        None => {} // Unsupported bounds: never overlap readable rows or frame edges.
    }
}
