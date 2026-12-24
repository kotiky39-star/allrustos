//! QAH title bank derived from Onest under OFL-1.1; see Onest-OFL.txt.
use crate::gfx::Surface;

pub(crate) const HEIGHT: usize = 16;
const REGULAR: &[u8] = include_bytes!("qah_onest_400.bin");
const SEMIBOLD: &[u8] = include_bytes!("qah_onest_600.bin");
const HEADER: [u8; 8] = [b'Q', b'F', b'1', b'6', 1, HEIGHT as u8, 11, 12];
const COUNT: usize = 162;
const INDEX_SIZE: usize = 6;

struct Glyph {
    left: i32,
    width: usize,
    advance_64: i32,
    mask: &'static [u8],
}

fn glyph(bank: &'static [u8], ch: char) -> Glyph {
    let n = match ch {
        ' '..='~' => ch as usize - 32,
        'А'..='я' => 95 + (ch as usize - 'А' as usize),
        'Ё' => 159,
        'ё' => 160,
        '№' => 161,
        _ => '?' as usize - 32,
    };
    let i = HEADER.len() + n * INDEX_SIZE;
    let width = usize::from(bank[i+1]);
    let offset = usize::from(u16::from_le_bytes([bank[i+4], bank[i+5]]));
    Glyph {
        left: i32::from(bank[i] as i8),
        width,
        advance_64: i32::from(u16::from_le_bytes([bank[i+2], bank[i+3]])),
        mask: &bank[offset..offset+HEIGHT*width],
    }
}

// Prove every embedded index is valid before it can be used in the compositor.
const fn valid(bank: &[u8]) -> bool {
    if bank.len() < HEADER.len() + COUNT * INDEX_SIZE { return false; }
    let mut i = 0;
    while i < HEADER.len() {
        if bank[i] != HEADER[i] { return false; }
        i += 1;
    }
    let mut n = 0;
    let mut next = HEADER.len() + COUNT * INDEX_SIZE;
    while n < COUNT {
        let i = HEADER.len() + n*INDEX_SIZE;
        let width = bank[i+1] as usize;
        let advance = u16::from_le_bytes([bank[i+2],bank[i+3]]);
        let offset = u16::from_le_bytes([bank[i+4],bank[i+5]]) as usize;
        if offset != next || width > 22 || advance == 0 || (width == 0 && n != 0) { return false; }
        next += width * HEIGHT;
        n += 1;
    }
    next == bank.len()
}
const _: () = assert!(valid(REGULAR) && valid(SEMIBOLD));

/// Draw the longest complete prefix that fits. Account for side bearing and ink
/// as well as pen advance; never paint half a character into a caption button.
pub(crate) fn draw(surface: &mut Surface, x: usize, y: usize, max_width: usize,
                   text: &str, rgb: u32, focused: bool) {
    if surface.height().saturating_sub(y) < HEIGHT { return; }
    let limit = max_width.min(surface.width().saturating_sub(x)).min((i32::MAX / 64 - 1024) as usize) as i32;
    if limit <= 0 { return; }
    let bank = if focused { SEMIBOLD } else { REGULAR };
    let mut chars = text.chars().peekable();
    let Some(&first) = chars.peek() else { return; };
    let origin = -glyph(bank, first).left.min(0);
    let mut pen = 0;
    for ch in chars {
        let g = glyph(bank, ch);
        let at = origin + (pen + 32) / 64 + g.left;
        let advanced = pen + g.advance_64;
        if at < 0 || at + g.width as i32 > limit || origin + (advanced + 32) / 64 > limit {
            break;
        }
        if g.width != 0 {
            surface.draw_title_coverage(x + at as usize, y, g.width, HEIGHT, g.mask, rgb);
        }
        pen = advanced;
    }
}

/// Ширина строки в пикселях ровно так, как её нарисует [`draw`]: та же
/// поправка на левый вынос первого глифа и то же округление пера.
pub(crate) fn text_width(text: &str, semibold: bool) -> usize {
    let bank = if semibold { SEMIBOLD } else { REGULAR };
    let mut chars = text.chars().peekable();
    let Some(&first) = chars.peek() else { return 0 };
    let origin = -glyph(bank, first).left.min(0);
    let mut pen = 0;
    let mut ink_end = 0;
    for ch in chars {
        let g = glyph(bank, ch);
        let at = origin + (pen + 32) / 64 + g.left;
        ink_end = ink_end.max(at + g.width as i32);
        pen += g.advance_64;
    }
    let advance_end = origin + (pen + 32) / 64;
    ink_end.max(advance_end).max(0) as usize
}

/// Verify both bitmap payloads and Cyrillic/proportional lookup, separate from
/// the compile-time bounds proof and the native render check.
pub(crate) fn self_test() -> Result<(), &'static str> {
    for (bank, expected) in [(REGULAR, 0x386886217fa04e72u64), (SEMIBOLD, 0x47d9f08314a9ce98u64)] {
        let actual = bank.iter().copied().fold(0xcbf29ce484222325u64, |h, byte| {
            (h ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        });
        if actual != expected || glyph(bank, 'Ё').mask == glyph(bank, '?').mask
            || glyph(bank, 'ё').mask == glyph(bank, '?').mask
            || glyph(bank, 'W').advance_64 <= glyph(bank, 'i').advance_64
        {
            return Err("Onest font bank or glyph mapping");
        }
    }
    Ok(())
}
