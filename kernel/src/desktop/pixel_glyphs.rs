//! Small monochrome launcher, shelf, desktop and caption glyphs.
//! The 10×10 silhouettes follow QAH PixelContrast's approved pixel-tone grid.
//! All painting stays on the integer device-pixel grid.

#[cfg(test)]
use crate::gfx::Surface;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Glyph {
    Launcher,
    Files,
    Notes,
    Paint,
    Sysinfo,
    Folder,
    Gallery,
    Document,
    Executable,
    #[cfg(test)]
    Disk,
    #[cfg(test)]
    Speaker,
    Minimize = 11,
    Maximize,
    Restore,
    Close,
}

// Launcher, Files (window), Notes (binding), Paint, Sysinfo (meter),
// Folder (tab), Gallery, Document (fold), Executable (prompt), Disk,
// Speaker, Minimize, Maximize, Restore, Close.
const GRIDS: [[&[u8; 10]; 10]; 15] = [
    [
        b"0000000000", b"0111011100", b"0111011100", b"0111011100", b"0000000000",
        b"0111011100", b"0111011100", b"0111011100", b"0000000000", b"0000000000",
    ],
    [
        b"0000000000", b"0111111110", b"0100000010", b"0111011110", b"0100000010",
        b"0100000010", b"0100000010", b"0100000010", b"0111111110", b"0000000000",
    ],
    [
        b"0000000000", b"0011111110", b"0110000010", b"0010111010", b"0110000010",
        b"0010111010", b"0110000010", b"0010000010", b"0011111110", b"0000000000",
    ],
    [
        b"0000000000", b"0000000110", b"0000001110", b"0000011100", b"0000111000",
        b"0011110000", b"0111100000", b"0111000000", b"0110000000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0001111000", b"0010000100", b"0100010010",
        b"0100100010", b"0101100010", b"0010000100", b"0001111000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0111100000", b"0100111110", b"0100000010",
        b"0100000010", b"0100000010", b"0100000010", b"0111111110", b"0000000000",
    ],
    [
        b"0000000000", b"0111111110", b"0100000010", b"0100001010", b"0100000010",
        b"0100100010", b"0101010110", b"0110001010", b"0111111110", b"0000000000",
    ],
    [
        b"0000000000", b"0011110000", b"0010011000", b"0010011100", b"0010000100",
        b"0010110100", b"0010000100", b"0010100100", b"0011111100", b"0000000000",
    ],
    [
        b"0000000000", b"0111111110", b"0100000010", b"0101000010", b"0100100010",
        b"0101000010", b"0100011010", b"0100000010", b"0111111110", b"0000000000",
    ],
    [
        b"0000000000", b"0001111000", b"0010000100", b"0100000010", b"0101111010",
        b"0100000010", b"0111111110", b"0100010010", b"0111111110", b"0000000000",
    ],
    [
        b"0000000000", b"0000100100", b"0001100010", b"0110101010", b"0100101010",
        b"0110101010", b"0001100010", b"0000100100", b"0000000000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0000000000", b"0000000000", b"0000000000",
        b"0000000000", b"0011111100", b"0000000000", b"0000000000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0011111100", b"0010000100", b"0010000100",
        b"0010000100", b"0010000100", b"0011111100", b"0000000000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0001111110", b"0001000010", b"0111111010",
        b"0100001010", b"0100001110", b"0100001000", b"0111111000", b"0000000000",
    ],
    [
        b"0000000000", b"0000000000", b"0010000100", b"0001001000", b"0000110000",
        b"0000110000", b"0001001000", b"0010000100", b"0000000000", b"0000000000",
    ],
];

#[cfg(test)]
const fn coordinate(c: usize, edge: usize) -> usize {
    (2 * c + 1) * 10 / (2 * edge)
}

#[cfg(test)]
const fn mask16s() -> [[u16; 16]; GRIDS.len()] {
    let mut masks = [[0u16; 16]; GRIDS.len()];
    let mut i = 0;
    while i < GRIDS.len() {
        let mut y = 0;
        while y < 16 {
            let mut x = 0;
            while x < 16 {
                if GRIDS[i][coordinate(y, 16)][coordinate(x, 16)] == b'1' {
                    masks[i][y] |= 0x8000 >> x;
                }
                x += 1;
            }
            y += 1;
        }
        i += 1;
    }
    masks
}

#[cfg(test)]
static MASKS: [[u16; 16]; GRIDS.len()] = mask16s();

const fn inner_alpha20s() -> [[u8; 256]; GRIDS.len()] {
    let mut sprites = [[0u8; 256]; GRIDS.len()];
    let mut i = 0;
    while i < GRIDS.len() {
        let mut y = 0;
        while y < 16 {
            let mut x = 0;
            while x < 16 {
                if GRIDS[i][1 + y / 2][1 + x / 2] == b'1' {
                    sprites[i][y * 16 + x] = 255;
                }
                x += 1;
            }
            y += 1;
        }
        i += 1;
    }
    sprites
}

static ALPHA20_INNER: [[u8; 256]; GRIDS.len()] = inner_alpha20s();

/// Exact nonempty region of the 20px sprite, at +2,+2 in its 20px box.
/// The surrounding two pixels are transparent, so the adaptive renderer
/// can probe all 256 positions and still leave room for a glyph-shaped halo.
pub fn glyph_alpha20_inner(glyph: Glyph) -> &'static [u8; 256] {
    &ALPHA20_INNER[glyph as usize]
}


/// Reference contact-sheet stencil. MSB is left.
#[cfg(test)]
pub fn glyph_mask16(glyph: Glyph) -> &'static [u16; 16] {
    &MASKS[glyph as usize]
}

/// Reference geometry for comparing the production adaptive opacity masks
/// against 16px and 20px contact sheets without a compositor.
#[cfg(test)]
pub fn draw_glyph(s: &mut Surface, x: usize, y: usize, size: usize, glyph: Glyph, fg: u32) {
    if size == 0 {
        return;
    }
    let size = size.min(64);
    let grid = &GRIDS[glyph as usize];
    let mask = glyph_mask16(glyph);
    let rows = size.min(s.height().saturating_sub(y));
    let cols = size.min(s.width().saturating_sub(x));
    for iy in 0..rows {
        for ix in 0..cols {
            let visible = if size == 16 {
                mask[iy] & (0x8000 >> ix) != 0
            } else {
                grid[coordinate(iy, size)][coordinate(ix, size)] == b'1'
            };
            if visible {
                s.set_pixel(x + ix, y + iy, fg);
            }
        }
    }
}

pub fn glyph_for_title(title: &str) -> Glyph {
    let choices = [
        ("files", "Файлы", Glyph::Files),
        ("notes", "Заметки", Glyph::Notes),
        ("paint", "Рисование", Glyph::Paint),
        ("sysinfo", "Система", Glyph::Sysinfo),
        ("gallery", "Галерея", Glyph::Gallery),
        ("console", "Консоль", Glyph::Executable),
    ];
    choices
        .into_iter()
        .find(|(en, ru, _)| title.eq_ignore_ascii_case(en) || title == *ru)
        .map_or(Glyph::Document, |(_, _, glyph)| glyph)
}

