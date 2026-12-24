//! paint — рисование мышью (A4: палитра 1..9, [/] размер, Ctrl+S BMP).
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_resize, destroy_window, println, entry,
    Args, get_event, sleep_ms, error_text};
use userland::open_flags::{O_WRONLY, O_CREAT, O_TRUNC};
entry!(main);
const TITLE_H: i32 = 40;
const BG: u32 = 0x202830;
const MAXW: usize = 1024; const MAXH: usize = 768;
const PALETTE: [u32; 9] = [0xE0C040, 0xE94560, 0x23D18B, 0x4FA3D9, 0xFFFFFF, 0x000000, 0xF5F543, 0xD670D6, 0xFF8040];
static mut CUR_W: i32 = 400; static mut CUR_H: i32 = 300;
static mut INK: u32 = 0xE0C040; static mut BRUSH: i32 = 6;
static mut CANVAS: [u32; MAXW * MAXH] = [0; MAXW * MAXH];
static mut BMP: [u8; 54 + (MAXW * 3 + 3) * MAXH] = [0; 54 + (MAXW * 3 + 3) * MAXH];
fn cv() -> *mut u32 { core::ptr::addr_of_mut!(CANVAS) as *mut u32 }
// SAFETY: CUR_W/CUR_H — статические i32, читаются одним потоком, значение Copy.
fn dims() -> (i32, i32) { unsafe { (*core::ptr::addr_of!(CUR_W), *core::ptr::addr_of!(CUR_H)) } }
fn canvas_clear() {
    // B9: заполняем ВЕСЬ холст — рост окна открывает фон, а не нули.
    // SAFETY: i < MAXW*MAXH, а CANVAS содержит ровно MAXW*MAXH элементов.
    for i in 0..MAXW * MAXH { unsafe { *cv().add(i) = BG; } }
}
/// B9: перенос зеркального холста в поверхность окна (run-length по строкам).
fn repaint(win: u64) {
    let (w, h) = dims();
    let (w, h) = (w.max(0) as usize, h.max(0) as usize);
    for y in 0..h {
        let mut x = 0usize;
        while x < w {
            // SAFETY: y < h <= MAXH, x < w <= MAXW, значит индекс < MAXW*MAXH.
            let c = unsafe { *cv().add(y * MAXW + x) };
            let mut x2 = x + 1;
            // SAFETY: x2 < w <= MAXW, индекс y*MAXW+x2 остаётся внутри CANVAS.
            while x2 < w && unsafe { *cv().add(y * MAXW + x2) } == c { x2 += 1; }
            window_fill(win, x as u32, y as u32, (x2 - x) as u32, 1, c);
            x = x2;
        }
    }
}
fn brush(win: u64, x: i32, y: i32) {
    let (w, h) = dims();
    // SAFETY: BRUSH — статический usize, изменяется только из этого же потока.
    let b = unsafe { *core::ptr::addr_of!(BRUSH) };
    // SAFETY: INK — статический u32, изменяется только из этого же потока.
    let ink = unsafe { *core::ptr::addr_of!(INK) };
    let half = b / 2;
    let mut bx = x - half; let mut by = y - half;
    if bx < 0 { bx = 0; } if by < TITLE_H { by = TITLE_H; }
    if bx > w - b { bx = w - b; } if by > h - b { by = h - b; }
    if bx < 0 || by < 0 { return; }
    for yy in 0..b { for xx in 0..b {
        let px = bx + xx; let py = by + yy;
        if px >= 0 && py >= 0 && (px as usize) < MAXW && (py as usize) < MAXH {
            // SAFETY: px < MAXW и py < MAXH проверены выше, индекс внутри CANVAS.
            unsafe { *cv().add(py as usize * MAXW + px as usize) = ink; }
        }
    } }
    window_fill(win, bx as u32, by as u32, b as u32, b as u32, ink);
}
fn save_bmp() {
    let (w, h) = dims();
    if w <= 0 || h <= 0 { return; }
    let (w, h) = (w as usize, h as usize);
    let row_bytes = w * 3; let pad = (4 - (row_bytes % 4)) % 4;
    let pixels = (row_bytes + pad) * h; let total = 54 + pixels;
    let b = core::ptr::addr_of_mut!(BMP) as *mut u8;
    let mut hdr = [0u8; 54];
    hdr[0] = b'B'; hdr[1] = b'M';
    hdr[2..6].copy_from_slice(&(total as u32).to_le_bytes());
    hdr[10..14].copy_from_slice(&54u32.to_le_bytes());
    hdr[14..18].copy_from_slice(&40u32.to_le_bytes());
    hdr[18..22].copy_from_slice(&(w as i32).to_le_bytes());
    hdr[22..26].copy_from_slice(&(h as i32).to_le_bytes());
    hdr[26..28].copy_from_slice(&1u16.to_le_bytes());
    hdr[28..30].copy_from_slice(&24u16.to_le_bytes());
    hdr[34..38].copy_from_slice(&(pixels as u32).to_le_bytes());
    hdr[38..42].copy_from_slice(&2835u32.to_le_bytes());
    hdr[42..46].copy_from_slice(&2835u32.to_le_bytes());
    // SAFETY: b — статический BMP (>= 54 байт), hdr ровно 54 байта.
    unsafe { core::ptr::copy_nonoverlapping(hdr.as_ptr(), b, 54); }
    let mut off = 54usize;
    for row in (0..h).rev() {
        for x in 0..w {
            // SAFETY: row < h <= MAXH, x < w <= MAXW, индекс внутри CANVAS.
            let px = unsafe { *cv().add(row * MAXW + x) };
            // SAFETY: off+2 < 54+pixels <= size_of(BMP) при w<=MAXW, h<=MAXH.
            unsafe { *b.add(off) = (px & 0xFF) as u8; *b.add(off + 1) = ((px >> 8) & 0xFF) as u8; *b.add(off + 2) = ((px >> 16) & 0xFF) as u8; }
            off += 3;
        }
        // SAFETY: off < 54+pixels, байты выравнивания внутри BMP.
        for _ in 0..pad { unsafe { *b.add(off) = 0; } off += 1; }
    }
    // SAFETY: b — статический BMP, total = 54 + пиксели + выравнивание <= size_of(BMP).
    let slice = unsafe { core::slice::from_raw_parts(b, total) };
    // WP11.4: io::File — полная запись и проверяемое закрытие вместо
    // игнорируемых кодов write/close.
    let saved = userland::io::File::open("/paint.bmp", O_WRONLY | O_CREAT | O_TRUNC)
        .and_then(|mut file| file.write_all(slice).and_then(|()| file.close()));
    if saved.is_err() { println!("paint: save failed"); return; }
    println!("paint: saved /paint.bmp ({} bytes)", total);
}
fn main(_args: Args) -> i32 {
    println!("paint: creating window...");
    let id = create_window("paint", 140, 90, 400, 300);
    if id < 0 { println!("paint: {}", error_text(id)); return 1; }
    let win = id as u64;
    canvas_clear();
    repaint(win);
    println!("paint: drag to draw; 1-9 color, [/] size, C clear, Ctrl+S save, Q/Esc quit");
    let mut last: (i32, i32) = (-1, -1);
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        let kind = ev >> 56;
        if kind == 0 { sleep_ms(16); continue; }
        if kind == 4 { break; }
        if kind == 3 {
            let w = ((ev >> 32) & 0xFFFF) as i32; let h = ((ev >> 16) & 0xFFFF) as i32;
            if w > 0 && h > 0 && window_resize(win, w as u32, h as u32) == 0 {
                // SAFETY: CUR_W/CUR_H — статические i32, значения ограничены MAXW/MAXH.
                unsafe { *core::ptr::addr_of_mut!(CUR_W) = w.min(MAXW as i32); *core::ptr::addr_of_mut!(CUR_H) = h.min(MAXH as i32); }
                // B9: рисунок переживает resize — холст не очищаем, а переносим.
                repaint(win);
            }
            continue;
        }
        if kind == 1 {
            let x = ((ev >> 32) & 0xFFFF) as u16 as i16 as i32;
            let y = ((ev >> 16) & 0xFFFF) as u16 as i16 as i32;
            last = (x, y);
            if ev & 1 != 0 { brush(win, x, y); }
        } else if kind == 2 {
            if ev & 1 != 0 && last.0 >= 0 { brush(win, last.0, last.1); }
        } else if kind == 5 {
            if (ev >> 8) & 1 != 0 {
                let ch = (ev & 0xFF) as u8;
                let ctrl = (ev >> 9) & 1 != 0;
                if ctrl && ch == 19 { save_bmp(); continue; }
                // SAFETY: INK — статический u32, индекс в PALETTE ограничен 0..9.
                if (b'1'..=b'9').contains(&ch) { unsafe { *core::ptr::addr_of_mut!(INK) = PALETTE[(ch - b'1') as usize]; } }
                // SAFETY: BRUSH — статический usize, значение держится в 1..=32.
                else if ch == b'[' { unsafe { let b = *core::ptr::addr_of!(BRUSH); *core::ptr::addr_of_mut!(BRUSH) = (b - 2).max(1); } }
                // SAFETY: BRUSH — статический usize, значение держится в 1..=32.
                else if ch == b']' { unsafe { let b = *core::ptr::addr_of!(BRUSH); *core::ptr::addr_of_mut!(BRUSH) = (b + 2).min(32); } }
                else if ch == b'c' || ch == b'C' {
                    canvas_clear(); let (w, h) = dims(); window_fill(win, 0, 0, w as u32, h as u32, BG);
                } else if ch == b'q' || ch == b'Q' || ch == 27 { break; }
            }
        }
    }
    destroy_window(win);
    println!("paint: done");
    0
}
