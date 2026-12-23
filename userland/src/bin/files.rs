//! files — файловый менеджер (A5). readdir + spawn + двойной клик.
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_text, destroy_window, println, entry,
    Args, get_event, sleep_ms, error_text, readdir, spawn, uptime_ms};
entry!(main);
#[path = "files_icons/mod.rs"]
mod row_icons;

const TOP_Y: usize = 40; const ROW: usize = 18; const PAD: usize = 8;
const MAXE: usize = 128; const NAMEL: usize = 64;
static mut NAMES: [[u8; NAMEL]; MAXE] = [[0; NAMEL]; MAXE];
static mut NLEN: [usize; MAXE] = [0; MAXE];
static mut ISDIR: [bool; MAXE] = [false; MAXE];
static mut COUNT: usize = 0;
static mut CWD: [u8; 256] = [0; 256];
static mut CWDLEN: usize = 0;
static mut SEL_I: usize = 0; static mut TOP: usize = 0;
static mut CUR_W: u32 = 480; static mut CUR_H: u32 = 420;
static mut MX: i32 = 0; static mut MY: i32 = 0;
static mut LAST_I: usize = usize::MAX; static mut LAST_T: u64 = 0;
fn cwd_ptr() -> *mut u8 { core::ptr::addr_of_mut!(CWD) as *mut u8 }
// SAFETY: files — один поток (без fork и потоков); addr_of!(CWDLEN) не создаёт ссылку, поле Copy.
fn cwd_len() -> usize { unsafe { *core::ptr::addr_of!(CWDLEN) } }
// SAFETY: один поток; COUNT — usize-статик, читается через addr_of! без образования ссылки.
fn count() -> usize { unsafe { *core::ptr::addr_of!(COUNT) } }
// SAFETY: один поток; CUR_W — u32-статик, addr_of! даёт адрес, заимствования нет.
fn cw() -> usize { unsafe { *core::ptr::addr_of!(CUR_W) as usize } }
// SAFETY: один поток; CUR_H — u32-статик, addr_of! даёт адрес, заимствования нет.
fn chh() -> usize { unsafe { *core::ptr::addr_of!(CUR_H) as usize } }
fn rows() -> usize { ((chh().saturating_sub(TOP_Y + 8)) / ROW).max(1) }
fn set_cwd(s: &[u8]) {
    let n = s.len().min(255);
    // SAFETY: один поток; n <= 255 < sizeof(CWD) = 256, области copy_nonoverlapping не
    // пересекаются (источник — аргумент, приёмник — статический CWD).
    unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), cwd_ptr(), n); *core::ptr::addr_of_mut!(CWDLEN) = n; }
}
fn cwd_str() -> &'static str {
    // SAFETY: cwd_ptr() — начало статического CWD[256], CWDLEN пишется только в set_cwd (<= 255).
    unsafe { core::str::from_utf8(core::slice::from_raw_parts(cwd_ptr(), cwd_len())).unwrap_or("/") }
}
fn name_str(i: usize) -> &'static str {
    // SAFETY: i всегда < count() <= MAXE (проверка у вызывающих); NLEN[i] <= NAMEL (см. load_dir),
    // поэтому срез NAMES[i][..NLEN[i]] целиком внутри статического элемента.
    unsafe { core::str::from_utf8(core::slice::from_raw_parts(core::ptr::addr_of!(NAMES[i]) as *const u8,
        *core::ptr::addr_of!(NLEN[i]))).unwrap_or("?") }
}
// SAFETY: один поток; вызывается с i < count() <= MAXE, ISDIR — статический массив [bool; MAXE].
fn is_dir(i: usize) -> bool { unsafe { *core::ptr::addr_of!(ISDIR[i]) } }
fn load_dir() -> i64 {
    let mut buf = [0u8; 8192];
    let n = readdir(cwd_str(), &mut buf);
    // SAFETY: один поток; сброс счётников списка перед загрузкой, все три поля — Copy-статики.
    unsafe { *core::ptr::addr_of_mut!(COUNT) = 0; *core::ptr::addr_of_mut!(SEL_I) = 0; *core::ptr::addr_of_mut!(TOP) = 0; }
    if n <= 0 { return n; }
    let mut c = 0usize;
    for line in buf[..n as usize].split(|b| *b == b'\n') {
        if line.len() < 3 || c >= MAXE { continue; }
        let mut parts = line.split(|b| *b == b'\t');
        let kind = parts.next().unwrap_or(b"");
        let _size = parts.next().unwrap_or(b"");
        let name = parts.next().unwrap_or(b"");
        if name.is_empty() { continue; }
        // The icon uses the full directory record, not the truncated display buffer.
        row_icons::remember(c, name, kind == b"D");
        let nl = name.len().min(NAMEL);
        // SAFETY: один поток; цикл выше отбрасывает c >= MAXE, поэтому NAMES[c]/NLEN[c]/ISDIR[c]
        // — существующие элементы статических массивов [_; MAXE], а nl <= NAMEL — размер элемента.
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), core::ptr::addr_of_mut!(NAMES[c]) as *mut u8, nl);
            *core::ptr::addr_of_mut!(NLEN[c]) = nl;
            *core::ptr::addr_of_mut!(ISDIR[c]) = kind == b"D";
            c += 1;
        }
    }
    // SAFETY: один поток; c <= MAXE (ограничение цикла), COUNT — usize-статик этого процесса.
    unsafe { *core::ptr::addr_of_mut!(COUNT) = c; }
    n
}
fn build_path(i: usize, out: &mut [u8]) -> usize {
    let cw = cwd_str().as_bytes(); let nm = name_str(i).as_bytes();
    let mut n = 0;
    for &b in cw { if n < out.len() { out[n] = b; n += 1; } }
    if n > 0 && out[n - 1] != b'/' && n < out.len() { out[n] = b'/'; n += 1; }
    for &b in nm { if n < out.len() { out[n] = b; n += 1; } }
    n
}
fn open_item(i: usize) {
    if i >= count() { return; }
    let mut path = [0u8; 320];
    let n = build_path(i, &mut path);
    let p = core::str::from_utf8(&path[..n]).unwrap_or("/");
    if is_dir(i) {
        if name_str(i) == ".." {
            let c = cwd_str();
            let cut = c.rfind('/').unwrap_or(0);
            let np = if cut == 0 { "/" } else { &c[..cut] };
            set_cwd(np.as_bytes());
        } else { set_cwd(p.as_bytes()); }
        load_dir();
        return;
    }
    let low = name_str(i);
    if low.ends_with(".txt") || low.ends_with(".TXT") {
        let mut args = [0u8; 320];
        let mut an = 0;
        for &b in p.as_bytes() { if an < args.len() { args[an] = b; an += 1; } }
        let a = core::str::from_utf8(&args[..an]).unwrap_or("");
        spawn("/bin/notes.elf", a);
    } else if low.ends_with(".elf") || low.ends_with(".ELF") {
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
        let mut len = nm.len().min(right.saturating_sub(text_x) / 8);
        while !nm.is_char_boundary(len) { len -= 1; }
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
fn valid_start_dir(path: &str) -> bool {
    if path == "/" { return true; }
    path.len() <= 255 && path.strip_prefix('/').is_some_and(|tail|
        tail.split('/').all(|c| !c.is_empty() && c != "." && c != ".."
            && !c.chars().any(|ch| ch.is_control() || matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))))
}

fn show_start_failure(win: u64, message: &str) -> i32 {
    let bg = userland::theme_color(0);
    let fg = userland::theme_color(4);
    window_fill(win, 0, 0, cw() as u32, chh() as u32, bg);
    window_text(win, 10, 25, b"Cannot open requested folder", fg);
    window_text(win, 10, 47, message.as_bytes(), fg);
    loop {
        let ev=get_event(win);
        let kind=ev>>56;
        if (ev as i64)<0 || kind==4 ||
            (kind==5 && (ev>>8)&1!=0 && matches!(ev as u8, 27 | b'q' | b'Q')) { break; }
        if kind==0 {sleep_ms(20);}
    }
    destroy_window(win);
    1
}

fn main(args: Args) -> i32 {
    let requested = args.get(1);
    let start = requested.unwrap_or("/");
    let valid = valid_start_dir(start);
    if valid { println!("files: opening {}", start); }
    else { println!("files: invalid initial directory"); }
    let id = create_window("files", 160, 80, 480, 420);
    if id < 0 { println!("files: {}", error_text(id)); return 1; }
    let win = id as u64;
    if !valid { return show_start_failure(win,"Use an absolute directory path"); }
    set_cwd(start.as_bytes());
    let read = load_dir();
    if requested.is_some() && read < 0 {
        println!("files: requested directory failed: {}", error_text(read));
        return show_start_failure(win,error_text(read));
    }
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
                    let cwv = cwd_str(); let cut = cwv.rfind('/').unwrap_or(0);
                    let np = if cut == 0 { "/" } else { &cwv[..cut] };
                    set_cwd(np.as_bytes()); load_dir();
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
