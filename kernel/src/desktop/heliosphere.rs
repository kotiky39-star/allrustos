//! WP15.9. Целочисленная «Гелиосфера». Ядро и хост используют одну растеризацию.
//! Поверхность уже выделена композитором. Временных масок и фонового таймера нет.
pub struct Scene<'a> {
    pub pixels: &'a mut [u32],
    pub w: usize,
    pub h: usize,
    pub light: bool,
    pub accent: u32,
}
fn blend(base: u32, ink: u32, a: u32) -> u32 {
    let c =
        |shift: u32| (((base >> shift) & 255) * (255 - a) + ((ink >> shift) & 255) * a + 127) / 255;
    (c(16) << 16) | (c(8) << 8) | c(0)
}
impl Scene<'_> {
    fn dot(&mut self, x: i64, y: i64, a: u32, color: u32) {
        if a != 0 && (x as usize) < self.w && (y as usize) < self.h {
            let p = &mut self.pixels[y as usize * self.w + x as usize];
            *p = blend(*p, color, a);
        }
    }
    // Сглаживание диска: сетка 8×8. Все аргументы в шестнадцатых долях пикселя.
    fn disc(&mut self, x: i64, y: i64, r: i64, opacity: u32, color: u32) {
        for j in (y - r) >> 4..=(y + r) >> 4 {
            for i in (x - r) >> 4..=(x + r) >> 4 {
                let mut hits = 0;
                for v in 0..8 {
                    for u in 0..8 {
                        let dx = i * 16 + 2 * u + 1 - x;
                        let dy = j * 16 + 2 * v + 1 - y;
                        if dx * dx + dy * dy <= r * r {
                            hits += 1
                        }
                    }
                }
                self.dot(i, j, (hits * opacity + 32) / 64, color);
            }
        }
    }
    // Полуоткрытая грань с покрытием двух соседних пикселей. Координаты Q8.
    fn line(&mut self, (mut x, mut y): (i64, i64), (mut u, mut v): (i64, i64), a: u32) {
        let flip = (v - y).abs() > (u - x).abs();
        if flip {
            core::mem::swap(&mut x, &mut y);
            core::mem::swap(&mut u, &mut v)
        }
        if x > u {
            core::mem::swap(&mut x, &mut u);
            core::mem::swap(&mut y, &mut v)
        }
        for j in ((x + 255) >> 8)..((u + 255) >> 8) {
            let z = y + (j * 256 - x) * (v - y) / (u - x);
            let f = (z & 255) as u32;
            for (k, c) in [(z >> 8, 256 - f), ((z >> 8) + 1, f)] {
                let (px, py) = if flip { (k, j) } else { (j, k) };
                self.dot(px, py, (a * c + 128) / 256, self.accent);
            }
        }
    }
    fn orbits(&mut self) {
        let (w, h) = (self.w as i64, self.h as i64);
        let (cx, cy) = (w * 156, h * 129);
        for (rx, ry, alpha) in [
            (w * 77, h * 38, 20),
            (w * 115, h * 58, 41),
            (w * 155, h * 84, 24),
        ] {
            // Поворот −16°, Q16. Параметр окружности — 1024 шага Q30.
            let point = |cos: i64, sin: i64| {
                let (x, y) = (rx * cos >> 30, ry * sin >> 30);
                (
                    cx + ((x * 62997 + y * 18064) >> 16),
                    cy + ((y * 62997 - x * 18064) >> 16),
                )
            };
            let mut cos = 1i64 << 30;
            let mut sin = 0;
            let first = point(cos, sin);
            let mut last = first;
            for i in 1..=1024 {
                (cos, sin) = (
                    (cos * 1073721611 - sin * 6588356 + (1 << 29)) >> 30,
                    (sin * 1073721611 + cos * 6588356 + (1 << 29)) >> 30,
                );
                let next = if i == 1024 { first } else { point(cos, sin) };
                self.line(last, next, alpha);
                if alpha == 41 && i == if w < h { 196 } else { 125 } {
                    self.disc((next.0 >> 4) + 8, (next.1 >> 4) + 8, 56, 255, self.accent)
                }
                last = next;
            }
        }
    }
    pub fn render(&mut self, encode: impl Fn(u32) -> u32) {
        let (w, h) = (self.w, self.h);
        let (outer, middle, bloom, peak) = if self.light {
            (0xf7f9fd, 0xe3e9f5, 0x0b8570, 41)
        } else {
            (0x0b0d14, 0x141a2c, self.accent, 26)
        };
        let (outer, middle, bloom) = (encode(outer), encode(middle), encode(bloom));
        for y in 0..h {
            let distance = y.min(h - 1 - y);
            let base = blend(
                outer,
                middle,
                (255 * distance / ((h - 1) / 2).max(1)) as u32,
            );
            let row = &mut self.pixels[y * w..(y + 1) * w];
            row.fill(base);
            let dy = (if self.light { y } else { h - 1 - y }) * 1024 / h;
            if dy >= 640 {
                continue;
            }
            for dx in 0..(w * 640).div_ceil(1024) {
                let u = dx * 1024 / w;
                let r = u * u + dy * dy;
                if r >= 640 * 640 {
                    break;
                }
                let rem = (640 * 640 - r) * 1024 / (640 * 640);
                let a = (peak * rem * rem + (1 << 19)) >> 20;
                if a == 0 {
                    break;
                }
                row[if self.light { dx } else { w - 1 - dx }] = blend(base, bloom, a as u32);
            }
        }
        let original = self.accent;
        self.accent = encode(original);
        self.orbits();
        self.accent = original;
        if !self.light {
            let mut seed = (w as u32).wrapping_mul(0x9e3779b9) ^ (h as u32).rotate_left(17);
            let mut next = || {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                seed
            };
            for _ in 0..(10 + next() % 11) {
                let x = (next() as usize % w) as i64 * 16 + 8;
                let y = (next() as usize % h) as i64 * 16 + 8;
                self.disc(
                    x,
                    y,
                    13 + (next() % 9) as i64,
                    64 + next() % 112,
                    encode(0xdce9fa),
                );
            }
        }
    }
}

/// FNV-1a-style rolling hash over entire device-format pixel words.
pub fn checksum(pixels: &[u32]) -> u64 {
    pixels.iter().fold(0xcbf29ce484222325, |h, p| {
        (h ^ u64::from(*p)).wrapping_mul(0x100000001b3)
    })
}
