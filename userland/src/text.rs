//! UTF-8 cell geometry for the 8x16 native text grid.
//! Offsets are bytes, visual columns are Unicode scalars (not graphemes).
//! A malformed byte gets one replacement cell; the file bytes remain intact.

fn first(src: &[u8]) -> Option<(usize, Option<char>)> {
    let a = *src.first()?;
    if a < 0x80 {
        return Some((1, Some(a as char)));
    }
    let n = match a {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return Some((1, None)),
    };
    let ch = src.get(..n)
        .and_then(|b| core::str::from_utf8(b).ok())
        .and_then(|b| b.chars().next());
    Some(match ch { Some(_) => (n, ch), None => (1, None) })
}

/// Decode one cell at a time; invalid bytes are surfaced separately, never
/// accidentally forwarded to the UTF-8 validating drawing syscall.
pub fn scalars(mut src: &[u8]) -> impl Iterator<Item = (&[u8], Option<char>)> {
    core::iter::from_fn(move || {
        let (n, ch) = first(src)?;
        let (bytes, remainder) = src.split_at(n);
        src = remainder;
        Some((bytes, ch))
    })
}

/// Bytes occupied by up to `cols` cells.
pub fn advance(src: &[u8], cols: usize) -> usize {
    if src.is_ascii() { return src.len().min(cols); }
    scalars(src).take(cols).map(|(bytes, _)| bytes.len()).sum()
}

pub fn cells(src: &[u8]) -> usize {
    if src.is_ascii() { src.len() } else { scalars(src).count() }
}

/// Snap after an edit, since adjoining formerly malformed bytes may have
/// formed a valid scalar. Check at most three preceding bytes.
pub fn floor(src: &[u8], pos: usize) -> usize {
    let pos = pos.min(src.len());
    for i in pos.saturating_sub(3)..pos {
        if first(&src[i..]).is_some_and(|(n, _)| i + n > pos) {
            return i;
        }
    }
    pos
}

pub fn previous(src: &[u8], pos: usize) -> usize {
    let pos = pos.min(src.len());
    floor(src, pos.saturating_sub(1))
}

/// Batch adjacent cells with the same selection state, but never mix in an
/// invalid source byte. Replacement is presentation-only.
pub fn runs(
    src: &[u8], start: usize, end: usize, sel: (usize, usize),
    mut draw: impl FnMut(&[u8], usize, bool),
) {
    let Some(row) = src.get(start..end) else { return };
    let mut at = start;
    let mut from = start;
    let mut count = 0;
    let mut selected = false;
    for (bytes, ch) in scalars(row) {
        let next_selected = sel.0 <= at && at < sel.1;
        if count != 0 && (ch.is_none() || selected != next_selected) {
            draw(&src[from..at], count, selected);
            count = 0;
        }
        if ch.is_none() {
            draw("\u{fffd}".as_bytes(), 1, next_selected);
        } else {
            if count == 0 { from = at; }
            selected = next_selected;
            count += 1;
        }
        at += bytes.len();
    }
    if count != 0 { draw(&src[from..at], count, selected); }
}
