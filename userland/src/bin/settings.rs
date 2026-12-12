//! settings — мышь, колесо, палитра темы (A6).
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_text, window_resize, destroy_window,
    println, entry, Args, get_event, sleep_ms, error_text, settings_get, settings_set};
entry!(main);

const TOP_Y: usize = 44;
const ROW: usize = 30;
const NPRESET: usize = 6;

// bg, panel, accent, accent_hover, text, text_dim, error, border
const PRESETS: [[u32; 8]; NPRESET] = [
    [0x0f1115,0x161a20,0x3b82f6,0x60a5fa,0xe6e8eb,0x8b93a1,0xef4444,0x232833],
    [0x202428,0x2a2f36,0x3a6ea5,0x4a8ec5,0xf0f0f0,0x9aa0a6,0xe06060,0x3a3f46],
    [0x10201a,0x16302a,0x1f6f4a,0x2a9a6a,0xe8f0e8,0x8aa08a,0xe0a040,0x2a4a3a],
    [0x2e2a1a,0x3e3621,0x60500f,0x7a6a1a,0xf0ead0,0xa09880,0xe06040,0x4a422a],
    [0xf0f0f0,0xd8dce0,0x3a6ea5,0x5a8ec5,0x101010,0x606060,0xc03030,0xa0a4a8],
    [0xff00ff,0x00ffff,0xffff00,0xff8000,0x000000,0x404040,0xff0000,0x00ff00],
];

static mut CUR_W: u32 = 460;
static mut CUR_H: u32 = 340;
static mut SELROW: usize = 0;
static mut PRESET: usize = 0;
static mut MX: i32 = 0;
static mut MY: i32 = 0;

// SAFETY: статические CUR_W/CUR_H/SELROW/PRESET меняются только из главного потока
// (no_std, однопоточный userland); геттеры лишь копируют Copy-значение.
fn cw() -> usize { unsafe { *core::ptr::addr_of!(CUR_W) as usize } }
// SAFETY: CUR_H — статический usize, читается только из главного потока.
fn chh() -> usize { unsafe { *core::ptr::addr_of!(CUR_H) as usize } }
// SAFETY: SELROW — статический usize, читается только из главного потока.
fn row() -> usize { unsafe { *core::ptr::addr_of!(SELROW) } }
// SAFETY: SELROW — статический usize, пишется только из главного потока; v ограничен 2.
fn set_row(v: usize) { unsafe { *core::ptr::addr_of_mut!(SELROW) = v.min(2); } }
// SAFETY: PRESET — статический usize, читается только из главного потока.
fn preset() -> usize { unsafe { *core::ptr::addr_of!(PRESET) } }

/// Живой цвет палитры из ядра (0=bg,1=panel,2=accent,4=text,5=dim,7=border).
fn pal(i: u64) -> u32 {
    let v = settings_get(10 + i);
    if v < 0 { 0 } else { v as u32 }
}

fn utoa(mut v: u32, out: &mut [u8]) -> usize {
    if v == 0 { out[0] = b'0'; return 1; }
    let mut tmp = [0u8; 10];
    let mut n = 0;
    while v > 0 { tmp[n] = b'0' + (v % 10) as u8; v /= 10; n += 1; }
    for i in 0..n { out[i] = tmp[n - 1 - i]; }
    n
}

fn set_preset(k: usize) {
    let k = k.min(NPRESET - 1);
    for i in 0..8 { settings_set(10 + i as u64, PRESETS[k][i] as u64); }
    // SAFETY: PRESET — статический usize, единственный поток; k ограничен NPRESET-1.
    unsafe { *core::ptr::addr_of_mut!(PRESET) = k; }
    println!("settings: preset {} applied", k + 1);
}

/// Left/Right (и клик по [-]/[+], и колесо) для выбранной строки.
fn adjust(delta: i32) {
    match row() {
        0 => {
            let v = settings_get(0).max(0) as i32;
            settings_set(0, (v + delta * 25).clamp(50, 400) as u64);
        }
        1 => {
            let v = settings_get(1).max(0) as i32;
            settings_set(1, (v + delta).clamp(1, 8) as u64);
        }
        _ => {
            let n = (preset() as i32 + delta).rem_euclid(NPRESET as i32) as usize;
            set_preset(n);
        }
    }
}

fn redraw(win: u64) {
    let (w, h) = (cw(), chh());
    let bg = pal(0);
    let accent = pal(2);
    let text = pal(4);
    let dim = pal(5);
    let border = pal(7);
    window_fill(win, 0, 0, w as u32, h as u32, bg);
    window_text(win, 12, 28, b"SETTINGS   Up/Down row   Left/Right change   1-6 theme", dim);

    let labels: [&[u8]; 3] = [b"mouse sensitivity", b"wheel speed", b"theme preset"];
    let mut vals = [[0u8; 16]; 3];
    let mut vl = [0usize; 3];
    vl[0] = utoa(settings_get(0).max(0) as u32, &mut vals[0]);
    vl[1] = utoa(settings_get(1).max(0) as u32, &mut vals[1]);
    vl[2] = utoa((preset() + 1) as u32, &mut vals[2]);

    for r in 0..3 {
        let y = TOP_Y + r * ROW;
        if r == row() {
            window_fill(win, 8, y as u32, 4, (ROW - 8) as u32, accent);
        }
        window_text(win, 20, (y + 4) as u32, labels[r], text);
        window_text(win, (w - 160) as u32, (y + 4) as u32, &vals[r][..vl[r]], text);
        window_text(win, (w - 92) as u32, (y + 2) as u32, b"-", text);
        window_fill(win, (w - 98) as u32, (y + 18) as u32, 20, 2, border);
        window_text(win, (w - 62) as u32, (y + 2) as u32, b"+", text);
        window_fill(win, (w - 68) as u32, (y + 18) as u32, 20, 2, border);
    }

    let sy = TOP_Y + 3 * ROW + 8;
    for k in 0..NPRESET {
        let x = 12 + k * 30;
        window_fill(win, x as u32, sy as u32, 26, 20, PRESETS[k][0]);
        if k == preset() {
            window_fill(win, x as u32, sy as u32, 26, 2, text);
            window_fill(win, x as u32, (sy + 18) as u32, 26, 2, text);
            window_fill(win, x as u32, sy as u32, 2, 20, text);
            window_fill(win, (x + 24) as u32, sy as u32, 2, 20, text);
        }
    }
    window_text(win, 12, (sy + 28) as u32, b"click swatch / [-] [+];  Q or Esc quits", dim);
}

fn click() {
    // SAFETY: MX/MY — статические i32, пишутся и читаются в одном потоке.
    let (mx, my) = unsafe { (*core::ptr::addr_of!(MX), *core::ptr::addr_of!(MY)) };
    let w = cw() as i32;
    let sy = (TOP_Y + 3 * ROW + 8) as i32;
    if my >= sy && my < sy + 20 {
        for k in 0..NPRESET {
            let x = 12 + k as i32 * 30;
            if mx >= x && mx < x + 26 {
                set_row(2);
                set_preset(k);
                return;
            }
        }
    }
    for r in 0..3 {
        let y = (TOP_Y + r * ROW) as i32;
        if my >= y && my < y + ROW as i32 - 4 {
            set_row(r);
            if mx >= w - 100 && mx < w - 76 { adjust(-1); }
            else if mx >= w - 70 && mx < w - 46 { adjust(1); }
            return;
        }
    }
}

fn main(_args: Args) -> i32 {
    println!("settings: opening");
    let id = create_window("settings", 500, 120, 460, 340);
    if id < 0 { println!("settings: {}", error_text(id)); return 1; }
    let win = id as u64;
    redraw(win);
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        let kind = ev >> 56;
        if kind == 0 { sleep_ms(20); continue; }
        if kind == 4 { break; }
        if kind == 3 {
            let w = ((ev >> 32) & 0xFFFF) as u32;
            let h = ((ev >> 16) & 0xFFFF) as u32;
            if w > 0 && h > 0 && window_resize(win, w, h) == 0 {
                // SAFETY: CUR_W/CUR_H — статические usize, единственный поток; w/h проверены > 0.
                unsafe { *core::ptr::addr_of_mut!(CUR_W) = w; *core::ptr::addr_of_mut!(CUR_H) = h; }
                redraw(win);
            }
            continue;
        }
        if kind == 1 {
            // SAFETY: MX/MY — статические i32, единственный поток; значения из младших 16 бит события.
            unsafe {
                *core::ptr::addr_of_mut!(MX) = ((ev >> 32) & 0xFFFF) as u16 as i16 as i32;
                *core::ptr::addr_of_mut!(MY) = ((ev >> 16) & 0xFFFF) as u16 as i16 as i32;
            }
            continue;
        }
        if kind == 6 {
            let d = ((ev & 0xFF) as u8) as i8;
            adjust(if d > 0 { 1 } else { -1 });
            redraw(win);
            continue;
        }
        if kind == 2 && ev & 1 != 0 { click(); redraw(win); continue; }
        if kind == 5 && (ev >> 8) & 1 != 0 {
            let c = (ev & 0xFF) as u8;
            let sc = (((ev >> 16) & 0xFF) as u8) & 0x7F;
            if c == 27 || c == b'q' || c == b'Q' { break; }
            let mut dirty = true;
            if c == 0 && sc == 0x48 { set_row(row().saturating_sub(1)); }
            else if c == 0 && sc == 0x50 { set_row(row() + 1); }
            else if c == 0 && sc == 0x4B { adjust(-1); }
            else if c == 0 && sc == 0x4D { adjust(1); }
            else if (b'1'..=b'6').contains(&c) { set_row(2); set_preset((c - b'1') as usize); }
            else { dirty = false; }
            if dirty { redraw(win); }
        }
    }
    destroy_window(win);
    println!("settings: done");
    0
}
