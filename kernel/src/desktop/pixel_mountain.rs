//! PixelContrast relief from a baked 8-bit density field, not a desktop image.
//! The live compositor builds the wallpaper Surface once per invalidation.

use crate::gfx::Surface;

const FIELD_W: usize = 240;
const FIELD_H: usize = 135;
static DENSITY: &[u8; FIELD_W * FIELD_H] = include_bytes!("pixel_mountain_levels.u8");

const ASCII: [[u8; 5]; 5] = [
    [0b000, 0b000, 0b000, 0b000, 0b010], // .
    [0b000, 0b010, 0b000, 0b010, 0b000], // :
    [0b000, 0b010, 0b111, 0b010, 0b000], // +
    [0b101, 0b111, 0b101, 0b111, 0b101], // #
    [0b101, 0b010, 0b111, 0b010, 0b101], // *
];

#[inline]
fn grain(x: usize, y: usize, salt: u32) -> u32 {
    let mut value = (x as u32).wrapping_mul(0x9e3779b1) ^ (y as u32).wrapping_mul(0x85ebca77) ^ salt;
    value ^= value >> 16;
    value = value.wrapping_mul(0x7feb352d);
    value ^= value >> 15;
    value = value.wrapping_mul(0x846ca68b);
    value ^ (value >> 16)
}

/// Soften only sparse ink around the relief. Neighbor support is measured in
/// the fixed normalized field, not in screen pixels. Sharp bright ridge points
/// remain supported even when they are next to sky.
#[inline]
fn edge_gain(x: usize, y: usize, tone: u32) -> u32 {
    let density = |x, y| u32::from(DENSITY[y * FIELD_W + x]);
    let support = (2 * tone
        + density(x.saturating_sub(1), y) + density((x + 1).min(FIELD_W - 1), y)
        + density(x, y.saturating_sub(1)) + density(x, (y + 1).min(FIELD_H - 1))) / 6;
    let u = (support.max(tone.saturating_sub(12)).saturating_sub(6) * 256 / 66).min(256);
    // Integer smoothstep in Q8, ranging from 72/256 to full original ink.
    let eased = (u * u * (768 - 2 * u)) >> 16;
    72 + 184 * eased / 256
}

#[inline]
fn gray(intensity: u32, light: bool) -> u32 {
    let value = if light { 255 - intensity } else { intensity };
    value * 0x01_01_01
}

fn spot(pixels: &mut [u32], w: usize, h: usize, x: usize, y: usize, color: u32) {
    if x < w && y < h {
        pixels[y * w + x] = color;
    }
}

pub(super) fn render(surface: &mut Surface, light: bool) {
    let (w, h, format) = (surface.width(), surface.height(), surface.format());
    draw(surface.pixels_mut_full_write(), w, h, light, |rgb| format.encode(rgb));
}

fn draw(pixels: &mut [u32], w: usize, h: usize, light: bool, encode: impl Fn(u32) -> u32) {
    if w == 0 || h == 0 || w.checked_mul(h) != Some(pixels.len()) {
        return;
    }

    // Maintain the art's 16:9 sampling plane at any resolution. Right-align
    // it and keep the empty margins rather than stretching a screenshot.
    let vw = w.min(h.saturating_mul(16) / 9).max(1);
    let vh = h.min(vw.saturating_mul(9) / 16).max(1);
    let ox = w - vw;
    let oy = (h - vh) / 2;
    for (y, row) in pixels.chunks_exact_mut(w).enumerate() {
        let center = y.min(h - y - 1);
        let shade = 9 + (center * 5 / h) as u32;
        row.fill(encode(gray(shade, light)));
    }

    let pitch = ((vw.saturating_mul(3).saturating_add(960)) / 1920).max(1);
    let start_x = ox + vw * 3 / 10;
    let start_y = oy + vh / 10;
    let end_y = oy + vh * 9 / 10;
    for y in (start_y..end_y).step_by(pitch) {
        let ly = (y - oy) * FIELD_H / vh;
        let row = &DENSITY[ly * FIELD_W..(ly + 1) * FIELD_W];
        for x in (start_x..w).step_by(pitch) {
            let lx = (x - ox) * FIELD_W / vw;
            let tone = u32::from(row[lx]);
            let random = grain(x, y, 0x499c_821d);
            let coverage = (tone * 315 / 256).min(250);
            if random & 0xFF >= coverage {
                continue;
            }
            // Use the same threshold: easing removes peripheral dots without
            // moving the remaining pattern or introducing any brighter pixels.
            let gain = edge_gain(lx, ly, tone);
            if random & 0xFF >= coverage * gain / 256 {
                continue;
            }
            let shade = 68 + tone * 170 / 255 + (random >> 8) % 18;
            let rgb = encode(gray(shade, light));
            spot(pixels, w, h, x, y, rgb);
            if pitch >= 3 && tone > 59 && gain >= 216 && random & 0x3000 != 0 {
                spot(pixels, w, h, x + 1, y, rgb);
                spot(pixels, w, h, x, y + 1, rgb);
                spot(pixels, w, h, x + 1, y + 1, rgb);
            }
        }
    }

    // Sparse punctuation carries the paper-print tone, never a repeated
    // caption, and stays unscaled so it remains actual device pixels.
    let spacing = (pitch * 5).max(7);
    for y in (oy + vh / 5..end_y).step_by(spacing) {
        for x in (ox + vw * 46 / 100..w).step_by(spacing) {
            let tone = DENSITY[(y - oy) * FIELD_H / vh * FIELD_W + (x - ox) * FIELD_W / vw] as u32;
            let random = grain(x, y, 0xa581_3501);
            if tone < 26 || random & 0xFF >= 9 + tone / 10 {
                continue;
            }
            let rgb = encode(gray(59 + tone * 114 / 255 + (random >> 16) % 17, light));
            for (dy, bits) in ASCII[(random >> 8) as usize % ASCII.len()].iter().enumerate() {
                for dx in 0..3 {
                    if bits & (0b100 >> dx) != 0 {
                        spot(pixels, w, h, x + dx, y + dy, rgb);
                    }
                }
            }
        }
    }

    // A few very quiet suspended grains near the right ridge, not stars.
    for i in 0..(vw / 5).min(140) {
        let random = grain(i, vh, 0xc07e_c8a5);
        let x = ox + vw * 42 / 100 + random as usize % ((vw * 58 / 100).max(1));
        let y = oy + vh / 16 + (random >> 12) as usize % ((vh * 7 / 10).max(1));
        let rgb = encode(gray(17 + (random >> 23) % 33, light));
        if x < w && y < h && pixels[y * w + x] == encode(gray(9 + ((y.min(h - y - 1) * 5) / h) as u32, light)) {
            spot(pixels, w, h, x, y, rgb);
        }
    }
}

/// WP15.9: Guard the exact production frames against incomplete writes or
/// grayscale inversion regressions in both supported framebuffer formats.
pub(super) fn self_test() -> Result<&'static str, &'static str> {
    for device_bgr in [true, false] {
        let mut surface = Surface::new(320, 240, crate::gfx::PixelFormat::from_device_bgr(device_bgr))
            .ok_or("wallpaper test allocation")?;
        for (light, expected) in [(false, 0x1a2bcff08a84425fu64), (true, 0x1223f120d67cd43fu64)] {
            for fill in [0x00ff00, 0xff00ff] {
                surface.pixels_mut().fill(fill);
                render(&mut surface, light);
                let actual = surface.pixels().iter().fold(0xcbf29ce484222325u64, |h, &pixel| {
                    (h ^ u64::from(pixel)).wrapping_mul(0x100000001b3)
                });
                if actual != expected {
                    return Err("wallpaper frame checksum mismatch");
                }
            }
        }
    }
    Ok("wallpaper frame checksums passed")
}
