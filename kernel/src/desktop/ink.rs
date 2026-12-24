//! Штрихи ярлыков и часов на уже отрисованном фоне. Только сетка 8×16.
use crate::font::{GLYPH_HEIGHT as H, GLYPH_WIDTH as W, glyph_char};
use crate::gfx::Surface;

// Линейная интенсивность sRGB × 10 000. Ядро работает без FPU.
#[rustfmt::skip]
const LINEAR: [u16; 256] = [
    0, 3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 37, 40, 44, 48,
    52, 56, 60, 65, 70, 75, 80, 86, 91, 97, 103, 110, 116, 123, 130, 137,
    144, 152, 160, 168, 176, 185, 194, 203, 212, 222, 232, 242, 252, 262, 273, 284,
    296, 307, 319, 331, 343, 356, 369, 382, 395, 409, 423, 437, 452, 467, 482, 497,
    513, 529, 545, 561, 578, 595, 612, 630, 648, 666, 685, 704, 723, 742, 762, 782,
    802, 823, 844, 865, 887, 908, 931, 953, 976, 999, 1022, 1046, 1070, 1095, 1119, 1144,
    1170, 1195, 1221, 1248, 1274, 1301, 1329, 1356, 1384, 1413, 1441, 1470, 1500, 1529, 1559, 1590,
    1620, 1651, 1683, 1714, 1746, 1779, 1812, 1845, 1878, 1912, 1946, 1981, 2016, 2051, 2086, 2122,
    2159, 2195, 2232, 2270, 2307, 2346, 2384, 2423, 2462, 2502, 2542, 2582, 2623, 2664, 2705, 2747,
    2789, 2831, 2874, 2918, 2961, 3005, 3050, 3095, 3140, 3185, 3231, 3278, 3325, 3372, 3419, 3467,
    3515, 3564, 3613, 3663, 3712, 3763, 3813, 3864, 3916, 3968, 4020, 4072, 4125, 4179, 4233, 4287,
    4342, 4397, 4452, 4508, 4564, 4621, 4678, 4735, 4793, 4851, 4910, 4969, 5029, 5089, 5149, 5210,
    5271, 5333, 5395, 5457, 5520, 5583, 5647, 5711, 5776, 5841, 5906, 5972, 6038, 6105, 6172, 6240,
    6308, 6376, 6445, 6514, 6584, 6654, 6724, 6795, 6867, 6939, 7011, 7084, 7157, 7231, 7305, 7379,
    7454, 7529, 7605, 7682, 7758, 7835, 7913, 7991, 8070, 8148, 8228, 8308, 8388, 8469, 8550, 8632,
    8714, 8796, 8879, 8963, 9047, 9131, 9216, 9301, 9387, 9473, 9560, 9647, 9734, 9823, 9911, 10000,
];

fn luminance(s: &Surface, x: usize, y: usize) -> u32 {
    // Перестановка R/B для RGB обратна самой себе. На BGR слово уже 0xRRGGBB.
    let [b, g, r, _] = s.format().encode(s.get_pixel(x, y)).to_le_bytes();
    let linear = |c: u8| u32::from(LINEAR[c as usize]);
    2126 * linear(r) + 7152 * linear(g) + 722 * linear(b)
}

// WP14.3: раньше строка резалась на 8 знаках. Предел теперь задаёт только
// u128-строка штрихов (1 + 15*8 = 121 бит с соседями); длину подписи
// значка ограничивает deskicons (9 знаков в строке, две строки).
const MAX_CHARS: usize = 15;
const WHITE: u32 = 0xff_ffff;
const BLACK: u32 = 0;
const GRAY: u32 = 0x75_7575;
// Y × 10⁸. У чёрного и белого равный контраст при Y ≈ 0.17913.
// Пороги 4.5:1 с запасом на округление таблицы (0.00005).
const MID: u32 = 17_913_000;
const MIN_FOR_BLACK: u32 = 17_505_000;
const MAX_FOR_WHITE: u32 = 18_328_000;

/// Сначала выбираем цвет целого знака, затем пишем штрихи. Одиночная
/// точка обоев не должна инвертировать всю букву. На пёстром фоне гасим
/// только мешающие точки, касающиеся штриха по стороне. У #757575
/// контраст с обоими цветами выше 4.5:1, в том числе в общем просвете.
pub(crate) fn draw(s: &mut Surface, x: usize, y: usize, chars: impl Iterator<Item = char>) {
    if s.height().saturating_sub(y) < H { return; }
    let cells = (s.width().saturating_sub(x) / W).min(MAX_CHARS);
    // В строке бит 0 — сосед слева. По одной запасной строке сверху и снизу.
    let mut rows = [0u128; H + 2];
    let mut n = 0;
    for ch in chars.take(cells) {
        for (dy, bits) in glyph_char(ch).iter().enumerate() {
            rows[1 + dy] |= u128::from(bits.reverse_bits()) << (1 + n * W);
        }
        n += 1;
    }
    let adjacent = |row: usize, cells: u128| {
        let ink = rows[row] & cells;
        let above = rows[row.saturating_sub(1)];
        let below = rows[(row + 1).min(H + 1)];
        ((ink << 1) | (ink >> 1) | ((above | below) & cells)) & !rows[row]
    };
    let (width, height) = (s.width(), s.height());
    let point = |col: usize, row: usize| {
        let px = x.checked_add(col)?.checked_sub(1)?;
        let py = y.checked_add(row)?.checked_sub(1)?;
        (px < width && py < height).then_some((px, py))
    };
    let mut white = 0;
    for i in 0..n {
        let cell = 0xffu128 << (1 + i * W);
        let mut bright = 0;
        let mut total = 0;
        for (row, &ink) in rows.iter().enumerate() {
            let mut bits = (ink & cell) | adjacent(row, cell);
            while bits != 0 {
                let col = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                if let Some((px, py)) = point(col, row) {
                    bright += usize::from(luminance(s, px, py) >= MID);
                    total += 1;
                }
            }
        }
        // На плотной смеси нужен один цвет штриха. Отдельные точки
        // затемняем, чтобы не обводить каждую букву белым.
        if 3 * bright < 2 * total { white |= cell; }
    }
    for (row, &ink) in rows.iter().enumerate() {
        let near_white = adjacent(row, white);
        let near_black = adjacent(row, !white);
        let mut bits = ink | near_white | near_black;
        while bits != 0 {
            let col = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let Some((px, py)) = point(col, row) else { continue };
            let bit = 1u128 << col;
            let color = if ink & bit != 0 {
                if white & bit != 0 { WHITE } else { BLACK }
            } else {
                let luma = luminance(s, px, py);
                if near_white & bit != 0 && luma > MAX_FOR_WHITE {
                    if near_black & bit == 0 { 0x10_1010 } else { GRAY }
                } else if near_black & bit != 0 && luma < MIN_FOR_BLACK {
                    GRAY
                } else {
                    continue;
                }
            };
            if s.get_pixel(px, py) != color { s.set_pixel_raw(px, py, color); }
        }
    }
}
