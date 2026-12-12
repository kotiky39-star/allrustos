//! sysinfo — снимок системы в окне из ring 3 (E3 + resize).
#![no_std]
#![no_main]

use userland::{create_window, window_fill, window_text, window_resize, destroy_window,
               println, entry, Args, get_event, sleep_ms, error_text, sysinfo_text};

entry!(main);


static mut CUR_W: u32 = 440;
static mut CUR_H: u32 = 400;

fn render(win: u64) {
    let mut buf = [0u8; 4096];
    let n = sysinfo_text(&mut buf);
    if n < 0 { return; }
    // SAFETY: однопоточный процесс.
    let (w, h) = unsafe { (CUR_W, CUR_H) };
    let bg = userland::theme_color(0);
    let text = userland::theme_color(4);
    let head = userland::theme_color(3);
    window_fill(win, 0, 0, w, h, bg);
    let mut y = 40u32;
    let mut first = true;
    for line in buf[..n as usize].split(|b| *b == b'\n') {
        if y + 16 > h { break; }
        let fg = if first { head } else { text };
        first = false;
        window_text(win, 8, y, line, fg);
        y += 16;
    }
}

fn main(_args: Args) -> i32 {
    println!("sysinfo: creating window...");
    let id = create_window("sysinfo", 544, 300, 440, 400);
    if id < 0 { println!("sysinfo: create_window failed: {}", error_text(id)); return 1; }
    let win = id as u64;
    render(win);
    println!("sysinfo: window opened; Q/Esc/close quits");
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        let kind = ev >> 56;
        if kind == 0 { sleep_ms(50); continue; }
        if kind == 4 { break; }
        if kind == 3 {
            let w = ((ev >> 32) & 0xFFFF) as u32;
            let h = ((ev >> 16) & 0xFFFF) as u32;
            if w > 0 && h > 0 && window_resize(win, w, h) == 0 {
                // SAFETY: однопоточный процесс.
                unsafe { CUR_W = w; CUR_H = h; }
                render(win);
            }
            continue;
        }
        if kind == 5 && (ev >> 8) & 1 != 0 {
            let ch = (ev & 0xFF) as u8;
            if ch == b'q' || ch == b'Q' || ch == 27 { break; }
        }
    }
    destroy_window(win);
    println!("sysinfo: done");
    0
}
