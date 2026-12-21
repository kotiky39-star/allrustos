//! files — файловый менеджер (A5). readdir + spawn + двойной клик.
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_text, destroy_window, println, entry,
    Args, get_event, sleep_ms, error_text, readdir, spawn, spawn_arg, uptime_ms};
entry!(main);
#[path = "files_icons/mod.rs"]
mod row_icons;

const TOP_Y: usize = 40; const ROW: usize = 18; const PAD: usize = 8;
const MAXE: usize = 128;
const DIR_CAP: usize = 8192;
const PATH_CAP: usize = 1024; // kernel syscall::user_string: bytes, not scalars.
static mut DIR_DATA: [u8; DIR_CAP] = [0; DIR_CAP];
// Byte ranges in the current complete readdir response, never display prefixes.
static mut NAME_SPANS: [(u16, u16); MAXE] = [(0, 0); MAXE];
static mut ISDIR: [bool; MAXE] = [false; MAXE];
static mut COUNT: usize = 0;
static mut CWD: [u8; PATH_CAP] = [0; PATH_CAP];
static mut CWDLEN: usize = 0;
static mut SEL_I: usize = 0; static mut TOP: usize = 0;
static mut CUR_W: u32 = 480; static mut CUR_H: u32 = 420;
static mut MX: i32 = 0; static mut MY: i32 = 0;
static mut LAST_I: usize = usize::MAX; static mut LAST_T: u64 = 0;
fn cwd_ptr() -> *mut u8 { core::ptr::addr_of_mut!(CWD) as *mut u8 }
fn dir_ptr() -> *mut u8 { core::ptr::addr_of_mut!(DIR_DATA) as *mut u8 }
// SAFETY: files — один поток (без fork и потоков); addr_of!(CWDLEN) не создаёт ссылку, поле Copy.
fn cwd_len() -> usize { unsafe { *core::ptr::addr_of!(CWDLEN) } }
// SAFETY: один поток; COUNT — usize-статик, читается через addr_of! без образования ссылки.
fn count() -> usize { unsafe { *core::ptr::addr_of!(COUNT) } }
// SAFETY: один поток; CUR_W — u32-статик, addr_of! даёт адрес, заимствования нет.
fn cw() -> usize { unsafe { *core::ptr::addr_of!(CUR_W) as usize } }
// SAFETY: один поток; CUR_H — u32-статик, addr_of! даёт адрес, заимствования нет.
fn chh() -> usize { unsafe { *core::ptr::addr_of!(CUR_H) as usize } }
fn rows() -> usize { ((chh().saturating_sub(TOP_Y + 8)) / ROW).max(1) }
fn set_cwd(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > PATH_CAP || core::str::from_utf8(s).is_err() { return false; }
    // SAFETY: single thread; s is the literal root or the caller's separate path buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(s.as_ptr(), cwd_ptr(), s.len());
        *core::ptr::addr_of_mut!(CWDLEN) = s.len();
    }
    true
}
fn cwd_str() -> &'static str {
    // SAFETY: CWD storage is static and CWDLEN is set only to valid UTF-8 prefix lengths.
    unsafe { core::str::from_utf8(core::slice::from_raw_parts(cwd_ptr(), cwd_len())).unwrap_or("/") }
}
fn go_up() {
    let len = cwd_str().rfind('/').unwrap_or(0).max(1);
    // SAFETY: single thread; this shortens the UTF-8 view at an ASCII slash, without copying.
    unsafe { *core::ptr::addr_of_mut!(CWDLEN) = len; }
}
fn name_str(i: usize) -> &'static str {
    // SAFETY: callers check i < count(); load_dir records only complete validated ranges.
    // The returned view is consumed before any later reload changes DIR_DATA.
    unsafe {
        let (start, len) = *core::ptr::addr_of!(NAME_SPANS[i]);
        core::str::from_utf8(core::slice::from_raw_parts(dir_ptr().add(usize::from(start)), usize::from(len))).unwrap_or("?")
    }
}
// SAFETY: single thread; caller checks i < count().
fn is_dir(i: usize) -> bool { unsafe { *core::ptr::addr_of!(ISDIR[i]) } }
fn load_dir() {
    // SAFETY: один поток; индексы клика из предыдущего списка недействительны после чтения.
    unsafe {
        *core::ptr::addr_of_mut!(LAST_I) = usize::MAX;
        *core::ptr::addr_of_mut!(LAST_T) = 0;
    }
    // SAFETY: single thread; no previous NAME_SPANS view survives this reload.
    let n = unsafe { readdir(cwd_str(), core::slice::from_raw_parts_mut(dir_ptr(), DIR_CAP)) };
    // SAFETY: single thread; reset logical rows before admitting new ranges.
    unsafe { *core::ptr::addr_of_mut!(COUNT) = 0; *core::ptr::addr_of_mut!(SEL_I) = 0; *core::ptr::addr_of_mut!(TOP) = 0; }
    if n <= 0 || n as usize > DIR_CAP { return; }
    // SAFETY: readdir wrote exactly the checked prefix of the static byte buffer.
    let data = unsafe { core::slice::from_raw_parts(dir_ptr(), n as usize) };
    let mut c = 0usize;
    let mut offset = 0usize;
    for raw in data.split_inclusive(|&b| b == b'\n') {
        if c >= MAXE { break; }
        let base = offset;
        offset += raw.len();
        let Some(line) = raw.strip_suffix(b"\n") else { continue; };
        let mut parts = line.splitn(3, |&b| b == b'\t');
        let folder = match parts.next() { Some(b"D") => true, Some(b"F") => false, _ => continue };
        let _size = parts.next();
        let Some(name) = parts.next() else { continue; };
        if name.is_empty() || name.contains(&b'/') || name.iter().any(|&b| b < 0x20)
            || core::str::from_utf8(name).is_err() { continue; }
        let start = base + line.len() - name.len();
        row_icons::remember(c, name, folder);
        // SAFETY: c < MAXE; both byte indices belong to DIR_DATA (8192), so fit in u16.
        unsafe {
            *core::ptr::addr_of_mut!(NAME_SPANS[c]) = (start as u16, name.len() as u16);
            *core::ptr::addr_of_mut!(ISDIR[c]) = folder;
        }
        c += 1;
    }
    // SAFETY: single thread; the loop admits at most MAXE complete rows.
    unsafe { *core::ptr::addr_of_mut!(COUNT) = c; }
}
fn build_path<'a>(cwd: &str, name: &str, out: &'a mut [u8]) -> Option<&'a str> {
    let split = cwd.len();
    let slash = usize::from(!cwd.ends_with('/'));
    let start = split.checked_add(slash)?;
    let len = start.checked_add(name.len())?;
    let out = out.get_mut(..len)?;
    out[..split].copy_from_slice(cwd.as_bytes());
    if slash != 0 { out[split] = b'/'; }
    out[start..].copy_from_slice(name.as_bytes());
    core::str::from_utf8(out).ok()
}
fn open_item(i: usize) {
    if i >= count() { return; }
    let name = name_str(i);
    if is_dir(i) && name == ".." {
        go_up();
        load_dir();
        return;
    }
    let mut path = [0u8; PATH_CAP];
    let Some(p) = build_path(cwd_str(), name, &mut path) else {
        println!("files: path exceeds the syscall limit");
        return;
    };
    if is_dir(i) {
        if set_cwd(p.as_bytes()) { load_dir(); }
    } else if name.ends_with(".txt") || name.ends_with(".TXT") {
        let _ = spawn_arg("/bin/notes.elf", p);
    } else if name.ends_with(".elf") || name.ends_with(".ELF") {
        spawn(p, "");
    }
}
fn redraw(win: u64) {
    let (w, h) = (cw(), chh());
    let bg = userland::theme_color(0);
    let text = userland::theme_color(4);
    let dim = userland::theme_color(5);
    let dir_color = userland::theme_color(3);
    let selc = dir_color; // Strong accent variant pairs with theme background ink.
    const INVERT_TEXT: u32 = 0x8000_0000;
    let right = if count() > rows() { w.saturating_sub(8) } else { w };
    let text_x = PAD + row_icons::SIZE + 6;

    window_fill(win, 0, 0, w as u32, h as u32, bg);
    window_text(win, PAD as u32, 28, cwd_str().as_bytes(), dim);
    // SAFETY: один поток; TOP — usize-статик, чтение через addr_of! без создания ссылки.
    let top = unsafe { *core::ptr::addr_of!(TOP) };
    // SAFETY: один поток; SEL_I — usize-статик, всегда < count() (следит redraw/обработчик клавиш).
    let sel = unsafe { *core::ptr::addr_of!(SEL_I) };
    let mut y = TOP_Y;
    for r in 0..rows() {
        let i = top + r;
        if i >= count() { break; }
        if i == sel { window_fill(win, 0, y as u32, w as u32, ROW as u32, selc); }
        let fg = if is_dir(i) { dir_color } else { text };
        row_icons::paint(win, i, PAD, y + 1, right, h, if i == sel { bg } else { fg });
        let nm = name_str(i);
        // A rendered cell occupies 8px; clipping never changes the action name.
        let cols = right.saturating_sub(text_x) / 8;
        let len = nm.char_indices().nth(cols).map_or(nm.len(), |(at, _)| at);
        if len != 0 {
            // ABI WINDOW_TEXT inverse mode fills the selected cell with accent
            // and uses the same theme background ink as its glyph.
            let ink = if i == sel { selc | INVERT_TEXT } else { fg };
            window_text(win, text_x as u32, (y + 1) as u32, &nm.as_bytes()[..len], ink);
        }
        y += ROW;
    }
    // D2: scrollbar списка (целочисленно, как в notes).
    let total = count();
    let vis = rows();
    if total > vis {
        let sb_w = 6usize;
        let sb_x = w.saturating_sub(sb_w + 2);
        let sb_h = h.saturating_sub(TOP_Y + 8);
        if sb_h > 0 {
            let mut th = sb_h * vis / total;
            if th < 8 { th = 8; }
            if th > sb_h { th = sb_h; }
            let span = sb_h - th;
            let denom = total - vis;
            let ty = if denom > 0 { span * top / denom } else { 0 };
            window_fill(win, sb_x as u32, TOP_Y as u32, sb_w as u32, sb_h as u32, userland::theme_color(7));
            window_fill(win, sb_x as u32, (TOP_Y + ty) as u32, sb_w as u32, th as u32, userland::theme_color(3));
        }
    }
}
fn item_at(my: i32) -> Option<usize> {
    if my < TOP_Y as i32 { return None; }
    // SAFETY: один поток; TOP читается через addr_of!, результат всё равно ограничен count().
    let top = unsafe { *core::ptr::addr_of!(TOP) };
    let i = top + ((my - TOP_Y as i32) as usize) / ROW;
    if i < count() { Some(i) } else { None }
}
fn main(_args: Args) -> i32 {
    println!("files: opening /");
    let id = create_window("files", 160, 80, 480, 420);
    if id < 0 { println!("files: {}", error_text(id)); return 1; }
    let win = id as u64;
    set_cwd(b"/");
    load_dir();
    redraw(win);
    println!("files: dbl-click open, Enter open, Backspace up, wheel scroll, Q/Esc quit");
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        let kind = ev >> 56;
        if kind == 0 { sleep_ms(20); continue; }
        if kind == 4 { break; }
        if kind == 3 {
            let w = ((ev >> 32) & 0xFFFF) as u32; let h = ((ev >> 16) & 0xFFFF) as u32;
            if w > 0 && h > 0 && userland::window_resize(win, w, h) == 0 {
                // SAFETY: один поток; размеры подтверждены window_resize, пишутся Copy-статики.
                unsafe { *core::ptr::addr_of_mut!(CUR_W) = w; *core::ptr::addr_of_mut!(CUR_H) = h; }
                redraw(win);
            }
            continue;
        }
        if kind == 1 {
            // SAFETY: один поток; MX/MY — i32-статики, пишутся из события мыши, ссылок нет.
            unsafe { MX = ((ev >> 32) & 0xFFFF) as u16 as i16 as i32; MY = ((ev >> 16) & 0xFFFF) as u16 as i16 as i32; }
            continue;
        }
        if kind == 6 {
            let d = ((ev & 0xFF) as u8) as i8;
            // SAFETY: один поток; TOP читается/пишется через addr_of!, значение clamp(0, max) <= count().
            unsafe {
                let max = count().saturating_sub(rows()) as i32;
                let t = *core::ptr::addr_of!(TOP) as i32;
                *core::ptr::addr_of_mut!(TOP) = (t - i32::from(d) * 3).clamp(0, max) as usize;
            }
            redraw(win); continue;
        }
        if kind == 2 && ev & 1 != 0 {
            // SAFETY: один поток; MY — i32-статик, чтение без образования ссылки.
            let my = unsafe { MY };
            if let Some(i) = item_at(my) {
                // SAFETY: один поток; i подтверждён item_at() (i < count()), запись в Copy-статик.
                unsafe { *core::ptr::addr_of_mut!(SEL_I) = i; }
                let now = uptime_ms();
                // SAFETY: один поток; LAST_I/LAST_T — Copy-статики дедупликации двойного клика.
                let (li, lt) = unsafe { (*core::ptr::addr_of!(LAST_I), *core::ptr::addr_of!(LAST_T)) };
                // SAFETY: один поток; сброс LAST_I по тому же Copy-статику, i < count().
                if li == i && now.saturating_sub(lt) < 500 { open_item(i); unsafe { *core::ptr::addr_of_mut!(LAST_I) = usize::MAX; } }
                // SAFETY: один поток; те же LAST_I/LAST_T: сброс метки клика на текущий элемент.
                else { unsafe { *core::ptr::addr_of_mut!(LAST_I) = i; *core::ptr::addr_of_mut!(LAST_T) = now; } }
                redraw(win);
            }
            continue;
        }
        if kind == 5 && (ev >> 8) & 1 != 0 {
            let c = (ev & 0xFF) as u8; let sc = (((ev >> 16) & 0xFF) as u8) & 0x7F;
            if c == 27 || c == b'q' || c == b'Q' { break; }
            let mut dirty = true;
            // SAFETY: один поток; блок читает/пишет Copy-статики SEL_I/TOP, границы
            // проверяются по count()/rows(), ссылки на статики не образуются.
            unsafe {
                let sel = *core::ptr::addr_of!(SEL_I);
                if c == 13 { open_item(sel); }
                else if c == 8 {
                    go_up(); load_dir();
                }
                else if c == 0 && sc == 0x48 { if sel > 0 { *core::ptr::addr_of_mut!(SEL_I) = sel - 1; } }
                else if c == 0 && sc == 0x50 { if sel + 1 < count() { *core::ptr::addr_of_mut!(SEL_I) = sel + 1; } }
                else { dirty = false; }
                let s = *core::ptr::addr_of!(SEL_I); let t = *core::ptr::addr_of!(TOP);
                if s < t { *core::ptr::addr_of_mut!(TOP) = s; }
                if s >= t + rows() { *core::ptr::addr_of_mut!(TOP) = s + 1 - rows(); }
            }
            if dirty { redraw(win); }
        }
    }
    destroy_window(win);
    println!("files: done");
    0
}
