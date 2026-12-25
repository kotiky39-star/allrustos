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

/// Byte ranges of successive visual rows in the native Notes grid. LF is
/// a row delimiter, not a cell. A full-width last row is followed by an
/// empty caret row even when LF or EOF immediately follows. No index
/// allocation and no rescanning the prefix when advancing to the next row.
pub fn visual_rows(src: &[u8], columns: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
    let width = columns.max(1);
    let mut at = 0;
    let mut finished = false;
    core::iter::from_fn(move || {
        if finished { return None; }
        let start = at;
        for _ in 0..width {
            match src.get(at).copied() {
                None => { finished = true; break; }
                Some(b'\n') => {
                    let end = at;
                    at += 1;
                    return Some((start, end));
                }
                Some(b) if b < 0x80 => at += 1,
                Some(_) => at += first(&src[at..]).unwrap().0,
            }
        }
        Some((start, at))
    })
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

// WP11.4: strict decimal arguments, independent of UTF-8 geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecimalError {
    Missing,
    Empty,
    InvalidDigit,
    InvalidUtf8,
    Overflow,
}

/// Не допускает знак, пробелы или подстановку при переполнении.
pub fn parse_decimal_u64(text: &str) -> Result<u64, DecimalError> {
    if text.is_empty() {
        return Err(DecimalError::Empty);
    }
    let mut value = 0u64;
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return Err(DecimalError::InvalidDigit);
        }
        value = value
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(byte - b'0')))
            .ok_or(DecimalError::Overflow)?;
    }
    Ok(value)
}

/// Отличает отсутствующий аргумент от пустого или недопустимого.
pub fn parse_optional_decimal_u64(arg: Option<&str>) -> Result<u64, DecimalError> {
    parse_decimal_u64(arg.ok_or(DecimalError::Missing)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::{vec, vec::Vec};

    #[test]
    fn cyrillic_and_invalid_bytes_geometry() {
        // 15.5 строка 5: кириллица — одна ячейка на букву (2 байта),
        // невалидный байт — одна ячейка замены, байты файла не трогаем.
        let doc = "Привет".as_bytes();
        assert_eq!(cells(doc), 6);
        assert_eq!(advance(doc, 3), 6);
        assert_eq!(previous(doc, doc.len()), doc.len() - 2);
        assert_eq!(floor(doc, 3), 2, "inside a scalar snaps to its start");
        let bad: &[u8] = b"a\xff\xd0\x28b\xe2\x82";
        let got: Vec<Option<char>> = scalars(bad).map(|(_, c)| c).collect();
        assert_eq!(got, vec![Some('a'), None, None, Some('('), Some('b'), None, None]);
        assert_eq!(cells(bad), 7);
        // Runs: invalid bytes become U+FFFD for drawing only, valid
        // cyrillic runs pass through as the original bytes.
        let mut drawn: Vec<(Vec<u8>, usize)> = Vec::new();
        let mixed: &[u8] = b"\xd0\x9f\xff\xd1\x80";
        runs(mixed, 0, mixed.len(), (0, 0), |bytes, count, _| {
            drawn.push((bytes.to_vec(), count));
        });
        assert_eq!(
            drawn,
            vec![
                ("П".as_bytes().to_vec(), 1),
                ("\u{fffd}".as_bytes().to_vec(), 1),
                ("р".as_bytes().to_vec(), 1),
            ]
        );
        // Visual rows wrap by cells, not bytes: 4 cyrillic letters at
        // width 3 = rows of 3 + 1 letters (6 + 2 bytes).
        let rows: Vec<(usize, usize)> = visual_rows("абвг".as_bytes(), 3).collect();
        assert_eq!(rows, vec![(0, 6), (6, 8)]);
    }
    #[test]
    fn decimal_boundaries_and_bad_input() {
        assert_eq!(parse_optional_decimal_u64(None), Err(DecimalError::Missing));
        assert_eq!(
            parse_optional_decimal_u64(Some("")),
            Err(DecimalError::Empty)
        );
        assert_eq!(parse_decimal_u64("000"), Ok(0));
        assert_eq!(parse_decimal_u64("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(
            parse_decimal_u64("18446744073709551616"),
            Err(DecimalError::Overflow)
        );
        assert_eq!(parse_decimal_u64(""), Err(DecimalError::Empty));
        for bad in ["12x", "-1", "+1", " 1", "1\n", "١"] {
            assert_eq!(parse_decimal_u64(bad), Err(DecimalError::InvalidDigit));
        }
    }
}
