//! notes — A1 clipboard + A2 выделение + A3 файлы + B8 soft-wrap + B10 мышь + B11 тема.
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_text, window_resize, destroy_window,
    println, entry, Args, get_event, sleep_ms, error_text, clipboard_set, clipboard_get,
    create_new_file, io, theme_color};
use userland::text as utf8;
use userland::open_flags::O_RDONLY;
entry!(main);

const REV: u32 = 0x8000_0000;
const CAP: usize = 2048;
const TOP_Y: usize = 40; // Высота заголовка window::TITLE_H, он рисуется поверх клиентской области.
const LINE_H: usize = 16;
const PAD_X: usize = 8;
// Create-only accepts a byte count and publishes no descriptor; it is not a barrier.
const WRITTEN_UNCONFIRMED: &[u8] = b"written; flush unconfirmed";
const SAVE_EXISTS: &[u8] = b"name exists; pick new";
const SAVE_FULL: &[u8] = b"disk full";
const SAVE_FULL_PARTIAL: &[u8] = b"disk full; partial file";
const SAVE_UNCERTAIN: &[u8] = b"check new file; may be incomplete";
const SAVE_MISSING: &[u8] = b"safe save unavailable";
const SAVE_FOLDER: &[u8] = b"folder not found";
const SAVE_PATH: &[u8] = b"use a name or absolute path";
const SAVE_BUSY: &[u8] = b"filesystem busy";
const SAVE_NAME_LONG: &[u8] = b"name too long; not saved";
const SAVE_NAME_EMPTY: &[u8] = b"enter a filename";
const SAVE_FAILED: &[u8] = b"save failed";
/// F2: гьютер с нумерацией строк; текст правее разделителя.
const GUT_W: usize = 24;
const TEXT_X: usize = 36;
const NAMEL: usize = 128;

static mut BUF: [u8; CAP] = [0; CAP];
static mut LEN: usize = 0;
static mut POS: usize = 0;
static mut TOP: usize = 0;
static mut CUR_W: u32 = 400;
static mut CUR_H: u32 = 300;
static mut SEL_A: usize = 0;
static mut SEL_B: usize = 0;
static mut HAS_SEL: bool = false;
static mut MODE: u8 = 0;
static mut NAME: [u8; NAMEL] = [0; NAMEL];
static mut NAME_LEN: usize = 0;
static mut MSG: [u8; 64] = [0; 64];
static mut MSG_LEN: usize = 0;
static mut MX: i32 = 0;
static mut MY: i32 = 0;
static mut DRAG: bool = false;
static mut ANCHOR: usize = 0;

fn bp() -> *mut u8 { core::ptr::addr_of_mut!(BUF) as *mut u8 }
// SAFETY: notes — один поток (без fork и потоков); addr_of!(LEN) не создаёт ссылку, LEN — Copy.
fn len() -> usize { unsafe { *core::ptr::addr_of!(LEN) } }
// SAFETY: один поток; запись в статический LEN через addr_of_mut!, конкурентных читателей нет.
fn set_len(v: usize) { unsafe { *core::ptr::addr_of_mut!(LEN) = v; } }
// SAFETY: один поток; addr_of!(POS) не создаёт ссылку, POS — Copy-статик этой же программы.
fn pos() -> usize { unsafe { *core::ptr::addr_of!(POS) } }
fn set_pos(v: usize) {
    let v = utf8::floor(bytes(), v);
    // SAFETY: один поток; после нормализации v <= len() и не внутри UTF-8 скаляра.
    unsafe { *core::ptr::addr_of_mut!(POS) = v; }
}
// SAFETY: один поток; CUR_W читается как Copy-статик, addr_of! ссылку не образует.
fn cw() -> usize { unsafe { *core::ptr::addr_of!(CUR_W) as usize } }
// SAFETY: один поток; CUR_H читается как Copy-статик, addr_of! ссылку не образует.
fn chh() -> usize { unsafe { *core::ptr::addr_of!(CUR_H) as usize } }
// SAFETY: один поток; addr_of!(TOP) не создаёт ссылку, TOP — Copy-статик.
fn topv() -> usize { unsafe { *core::ptr::addr_of!(TOP) } }
// SAFETY: один поток; вызывающие передают top, ограниченное total_rows() (см. redraw, kind == 6).
fn set_top(v: usize) { unsafe { *core::ptr::addr_of_mut!(TOP) = v; } }
// SAFETY: один поток; HAS_SEL — bool-статик, чтение через addr_of! без создания ссылки.
fn has_sel() -> bool { unsafe { *core::ptr::addr_of!(HAS_SEL) } }
// SAFETY: один поток; ANCHOR — Copy-статик, устанавливается только при нажатии кнопки мыши.
fn anchor() -> usize { unsafe { *core::ptr::addr_of!(ANCHOR) } }
// SAFETY: один поток; запись в ANCHOR через addr_of_mut!, ссылок на статик нет.
fn set_anchor(v: usize) { unsafe { *core::ptr::addr_of_mut!(ANCHOR) = v; } }
// SAFETY: один поток; DRAG — bool-статик, читается без образования ссылки.
fn dragging() -> bool { unsafe { *core::ptr::addr_of!(DRAG) } }
// SAFETY: один поток; запись в DRAG через addr_of_mut!, конкурентного доступа нет.
fn set_drag(v: bool) { unsafe { *core::ptr::addr_of_mut!(DRAG) = v; } }
fn sel() -> (usize, usize) {
    // SAFETY: один поток; SEL_A/SEL_B — Copy-статики, читаются через addr_of! без ссылок.
    unsafe { let a = *core::ptr::addr_of!(SEL_A); let b = *core::ptr::addr_of!(SEL_B); (a.min(b), a.max(b)) }
}
// SAFETY: один поток; сброс флага HAS_SEL через addr_of_mut! — единственный владелец статика.
fn clear_sel() { unsafe { *core::ptr::addr_of_mut!(HAS_SEL) = false; } }
fn set_sel(a: usize, b: usize) {
    // SAFETY: один поток; все три поля — Copy-статики, пишутся через addr_of_mut! (без ссылок),
    // индексы a/b приходят от pos()/index_at(), т.е. всегда <= len().
    unsafe {
        *core::ptr::addr_of_mut!(SEL_A) = a;
        *core::ptr::addr_of_mut!(SEL_B) = b;
        *core::ptr::addr_of_mut!(HAS_SEL) = a != b;
    }
}
fn bytes() -> &'static [u8] {
    // SAFETY: один поток, len() <= CAP. Временный срез используется только
    // для чтения и не сохраняется при удалении/вставке в статический буфер.
    unsafe { core::slice::from_raw_parts(bp(), len()) }
}
fn vis_rows() -> usize { ((chh().saturating_sub(TOP_Y + 24)) / LINE_H).max(1) }

/// B8: ширина визуальной строки в ячейках, индексы буфера остаются байтовыми.
fn mc() -> usize { (cw().saturating_sub(TEXT_X + 8) / 8).max(1) }
fn line_end_from(s: usize) -> usize {
    let doc = bytes();
    doc[s..].iter().position(|&b| b == b'\n').map_or(doc.len(), |i| s + i)
}
/// Пустая следующая строка ещё нужна для каретки после точно заполненной.
fn rows_in(s: usize, e: usize) -> usize { utf8::cells(&bytes()[s..e]) / mc() + 1 }
fn row_of(p: usize) -> usize {
    let m = mc(); let mut r = 0; let mut s = 0; let n = len();
    loop {
        let e = line_end_from(s);
        if p <= e { return r + utf8::cells(&bytes()[s..p]) / m; }
        r += rows_in(s, e);
        if e >= n { return r; }
        s = e + 1;
    }
}
fn start_of_row(v: usize) -> usize {
    let m = mc(); let mut r = 0; let mut s = 0; let n = len();
    loop {
        let e = line_end_from(s);
        let rows = rows_in(s, e);
        if v < r + rows { return s + utf8::advance(&bytes()[s..e], (v - r) * m); }
        r += rows;
        if e >= n { return n; }
        s = e + 1;
    }
}
fn row_end(s: usize) -> usize {
    s + utf8::advance(&bytes()[s..line_end_from(s)], mc())
}
fn total_rows() -> usize {
    let mut r = 0; let mut s = 0; let n = len();
    loop { let e = line_end_from(s); r += rows_in(s, e); if e >= n { return r; } s = e + 1; }
}
fn byte_at_column(s: usize, e: usize, col: usize) -> usize {
    s + utf8::advance(&bytes()[s..e], col)
}
fn insert_at(p: usize, added: &[u8]) -> bool {
    let n = len();
    if p > n || added.len() > CAP - n { return false; }
    // SAFETY: p <= n and n + added.len() <= CAP; copy() supports overlapping
    // document ranges. Added bytes come from a key or the separate clipboard buffer.
    unsafe {
        core::ptr::copy(bp().add(p), bp().add(p + added.len()), n - p);
        core::ptr::copy_nonoverlapping(added.as_ptr(), bp().add(p), added.len());
    }
    set_len(n + added.len());
    true
}
fn delete_range(a: usize, b: usize) {
    let n = len(); if a >= b || b > n { return; }
    // SAFETY: проверено a < b <= n <= CAP; i и j не выходят за границы BUF[CAP].
    unsafe { let mut i = a; let mut j = b; while j < n { *bp().add(i) = *bp().add(j); i += 1; j += 1; } }
    set_len(n - (b - a));
}
fn delete_sel_if_any() -> bool {
    if !has_sel() { return false; }
    let (a, b) = sel(); delete_range(a, b); set_pos(a); clear_sel(); true
}
fn set_msg(s: &[u8]) {
    let n = s.len().min(64);
    // SAFETY: один поток; n = min(s.len(), 64) <= sizeof(MSG), области не пересекаются
    // (источник — аргумент вызывающего, приёмник — статический MSG).
    unsafe {
        core::ptr::copy_nonoverlapping(s.as_ptr(), core::ptr::addr_of_mut!(MSG) as *mut u8, n);
        *core::ptr::addr_of_mut!(MSG_LEN) = n;
    }
}
fn msg_str() -> &'static str {
    // SAFETY: MSG — статический буфер на 64 байта, MSG_LEN пишется только в set_msg (<= 64);
    // addr_of! даёт начало массива, длина ограничена размером статика.
    unsafe { core::str::from_utf8(core::slice::from_raw_parts(core::ptr::addr_of!(MSG) as *const u8,
        *core::ptr::addr_of!(MSG_LEN))).unwrap_or("") }
}
fn name_str() -> &'static str {
    // SAFETY: NAME — статический буфер NAMEL (128) байт, NAME_LEN инкрементится в name_push
    // только при n < NAMEL, поэтому срез целиком внутри статика.
    unsafe { core::str::from_utf8(core::slice::from_raw_parts(core::ptr::addr_of!(NAME) as *const u8,
        *core::ptr::addr_of!(NAME_LEN))).unwrap_or("") }
}
fn name_push(b: u8) -> bool {
    // SAFETY: один поток; запись в NAME[n] выполняется только после проверки n < NAMEL.
    unsafe { let n = *core::ptr::addr_of!(NAME_LEN);
        if n == NAMEL { return false; }
        *(core::ptr::addr_of_mut!(NAME) as *mut u8).add(n) = b;
        *core::ptr::addr_of_mut!(NAME_LEN) = n + 1;
    }
    true
}
// SAFETY: один поток; NAME_LEN — Copy-статик, уменьшаем только при n > 0 (указатель не образуется).
fn name_pop() { unsafe { let n = *core::ptr::addr_of!(NAME_LEN); if n > 0 { *core::ptr::addr_of_mut!(NAME_LEN) = n - 1; } } }
// SAFETY: один поток; обнуление Copy-статика NAME_LEN через addr_of_mut!, ссылок нет.
fn name_clear() { unsafe { *core::ptr::addr_of_mut!(NAME_LEN) = 0; } }
fn build_path(out: &mut [u8]) -> usize {
    let nm = name_str().as_bytes(); let mut n = 0;
    if !nm.contains(&b'/') { for &b in b"/docs/" { if n < out.len() { out[n] = b; n += 1; } } }
    for &b in nm { if n < out.len() { out[n] = b; n += 1; } }
    n
}
fn save_error(err: abi::sys::create_new_file::Error) -> &'static [u8] {
    use userland::errno::*;
    if err.new_name_may_exist {
        return if err.cause == ENOSPC { SAVE_FULL_PARTIAL } else { SAVE_UNCERTAIN };
    }
    match err.cause {
        EEXIST => SAVE_EXISTS,
        ENOSPC => SAVE_FULL,
        ENOSYS => SAVE_MISSING,
        ENOENT => SAVE_FOLDER,
        ENOTDIR | EINVAL | EPERM => SAVE_PATH,
        EBUSY => SAVE_BUSY,
        ENAMETOOLONG => SAVE_NAME_LONG,
        _ => SAVE_FAILED,
    }
}

fn do_save(smoke_save: bool, excess: usize) {
    // Refuse the whole edit rather than creating a silently truncated name.
    let outcome = if excess != 0 {
        Err(SAVE_NAME_LONG)
    } else if name_str().is_empty() {
        Err(SAVE_NAME_EMPTY)
    } else {
        let mut path = [0u8; 200];
        let pn = build_path(&mut path);
        match core::str::from_utf8(&path[..pn]) {
            Ok(p) => match create_new_file(p, bytes()) {
                Ok(n) if n == len() => Ok(n),
                Ok(_) => Err(SAVE_UNCERTAIN),
                Err(err) => Err(save_error(err)),
            },
            Err(_) => Err(SAVE_PATH),
        }
    };
    match outcome {
        Ok(n) => {
            set_msg(WRITTEN_UNCONFIRMED);
            if smoke_save { println!("notes: smoke save complete ({} bytes)", n); }
        }
        Err(msg) => {
            set_msg(msg);
            if smoke_save {
                println!("notes: smoke save failed ({})", core::str::from_utf8(msg).unwrap_or("save failed"));
            }
        }
    }
}
fn load_file(p: &str) {
    let mut file = match io::File::open(p, O_RDONLY) {
        Ok(f) => f,
        Err(_) => { set_msg(b"open failed"); return; }
    };
    let mut incoming = [0u8; CAP];
    let loaded = file.read_bounded(&mut incoming);
    let closed = file.close();
    let n = match loaded {
        Ok(n) => n,
        Err(io::Error::Os(userland::errno::EFBIG)) => { set_msg(b"file too large"); return; }
        Err(_) => { set_msg(b"read failed"); return; }
    };
    if closed.is_err() { set_msg(b"close failed"); return; }
    // SAFETY: n <= CAP checked by read_bounded, `incoming` is separate stack
    // memory, and the single Notes thread owns the document buffer.
    unsafe { core::ptr::copy_nonoverlapping(incoming.as_ptr(), bp(), n); }
    set_len(n);
    set_pos(0); set_top(0); clear_sel(); set_drag(false); set_anchor(0);
    set_msg(b"opened");
}
fn do_open() {
    let mut path = [0u8; 200]; let pn = build_path(&mut path);
    let p = core::str::from_utf8(&path[..pn]).unwrap_or("");
    load_file(p);
}
fn copy_sel_or_all() {
    let n = len();
    let (a, b) = if has_sel() { sel() } else { (0, n) };
    // SAFETY: (a,b) — это sel() либо (0, len()); в обоих случаях 0 <= a < b <= len() <= CAP,
    // поэтому bp().add(a) и длина b - a не выходят за пределы статического BUF[CAP].
    if b > a { let s = unsafe { core::slice::from_raw_parts(bp().add(a), b - a) }; clipboard_set(s); }
    else { clipboard_set(b""); }
}
/// B10: индекс в буфере под точкой (локальные координаты окна).
fn index_at(x: i32, y: i32) -> usize {
    if y < TOP_Y as i32 { return pos(); }
    let r = ((y - TOP_Y as i32) as usize) / LINE_H;
    if r >= vis_rows() { return pos(); }
    let v = topv() + r;
    if v >= total_rows() { return len(); }
    let s = start_of_row(v);
    let e = row_end(s);
    let col = if x < TEXT_X as i32 { 0 } else { ((x - TEXT_X as i32) as usize) / 8 };
    byte_at_column(s, e, col)
}
fn redraw(win: u64, follow: bool) {
    let (w, h) = (cw(), chh());
    let bg = theme_color(0);
    let text = theme_color(4);
    let dim = theme_color(5);
    let caret = theme_color(6);
    window_fill(win, 0, 0, w as u32, h as u32, bg);
    let p = pos();
    let m = mc();
    let rows = vis_rows();
    let doc = bytes();
    let mut total = 0;
    let mut cr = 0;
    let mut caret_start = 0;
    for (s, _) in utf8::visual_rows(doc, m) {
        if s <= p { cr = total; caret_start = s; }
        total += 1;
    }
    let caret_col = utf8::cells(&doc[caret_start..p]);
    let mut top = topv();
    if follow {
        if cr < top { top = cr; }
        if cr >= top + rows { top = cr + 1 - rows; }
    }
    let max_top = total.saturating_sub(rows);
    set_top(top.min(max_top));
    let top = topv();
    let (sa, sb) = if has_sel() { sel() } else { (0, 0) };
    // F2: номера визуальных строк в гьютере + 1px разделитель.
    let mut gy = TOP_Y;
    for r in 0..rows {
        let v = top + r;
        if v >= total { break; }
        let mut nb = [0u8; 4];
        let nn = utoa(v + 1, &mut nb);
        window_text(win, GUT_W.saturating_sub(nn * 8) as u32, gy as u32, &nb[..nn], dim);
        gy += LINE_H;
    }
    window_fill(win, (GUT_W + 4) as u32, TOP_Y as u32, 1, (rows * LINE_H) as u32, theme_color(7));
    let mut y = TOP_Y;
    for (v, (s, e)) in utf8::visual_rows(doc, m).enumerate().skip(top).take(rows) {
        let mut x = TEXT_X;
        utf8::runs(doc, s, e, (sa, sb), |line, cells, selected| {
            let fg = if selected { text | REV } else { text };
            window_text(win, x as u32, y as u32, line, fg);
            x += cells * 8;
        });
        if cr == v {
            let col = caret_col.min(m);
            window_fill(win, (TEXT_X + col * 8) as u32, (y + LINE_H - 2) as u32, 8, 2, caret);
        }
        y += LINE_H;
    }
    // SAFETY: один поток; MODE — u8-статик, чтение через addr_of! без создания ссылки.
    let mode = unsafe { *core::ptr::addr_of!(MODE) };
    // C4: scrollbar справа (целочисленная математика, без FPU).
    if total > rows {
        let sb_w = 6usize;
        let sb_x = w.saturating_sub(sb_w + 2);
        let sb_h = h.saturating_sub(TOP_Y + 24);
        if sb_h > 0 {
            let mut thumb_h = sb_h * rows / total;
            if thumb_h < 8 { thumb_h = 8; }
            if thumb_h > sb_h { thumb_h = sb_h; }
            let span = sb_h - thumb_h;
            let denom = total - rows;
            let thumb_y = if denom > 0 { span * top / denom } else { 0 };
            window_fill(win, sb_x as u32, TOP_Y as u32, sb_w as u32, sb_h as u32, theme_color(7));
            window_fill(win, sb_x as u32, (TOP_Y + thumb_y) as u32, sb_w as u32, thumb_h as u32, theme_color(3));
        }
    }
    let by = h.saturating_sub(20);
    if mode == 1 {
        window_text(win, PAD_X as u32, by as u32, b"save as:", dim);
        window_text(win, (PAD_X + 72) as u32, by as u32, name_str().as_bytes(), text);
    } else if mode == 2 {
        window_text(win, PAD_X as u32, by as u32, b"open:", dim);
        window_text(win, (PAD_X + 48) as u32, by as u32, name_str().as_bytes(), text);
    } else {
        draw_status_line(win, w, by, cr, caret_col, dim);
    }
}
fn draw_status_line(win: u64, w: usize, by: usize, cr: usize, caret_col: usize, dim: u32) {
    // D3: позиция каретки справа в статус-строке.
    let mut lb = [0u8; 32];
    let mut k = 0usize;
    for &b in b"Ln " { lb[k] = b; k += 1; }
    k += utoa(cr + 1, &mut lb[k..]);
    for &b in b"  Col " { lb[k] = b; k += 1; }
    k += utoa(caret_col + 1, &mut lb[k..]);
    let lx = w.saturating_sub(k * 8 + 16);
    let status = msg_str().as_bytes();
    let compact: Option<&[u8]> = if status == WRITTEN_UNCONFIRMED { Some(b"sync?") }
        else if status == SAVE_UNCERTAIN || status == SAVE_FULL_PARTIAL { Some(b"check file") }
        else if status == SAVE_EXISTS { Some(b"exists") }
        else if status == SAVE_NAME_LONG || status == SAVE_NAME_EMPTY || status == SAVE_PATH { Some(b"name?") }
        else if status == SAVE_MISSING || status == SAVE_FOLDER || status == SAVE_BUSY { Some(b"not saved") }
        else { None };
    if let Some(short) = compact {
        let cols = lx.saturating_sub(PAD_X + 8) / 8;
        let label: &[u8] = if cols >= status.len() { status }
            else if status == WRITTEN_UNCONFIRMED && cols >= b"sync unknown".len() { b"sync unknown" }
            else if cols >= short.len() { short }
            else { b"" };
        if !label.is_empty() {
            window_text(win, PAD_X as u32, by as u32, label, dim);
        }
    } else {
        window_text(win, PAD_X as u32, by as u32, status, dim);
    }
    window_text(win, lx as u32, by as u32, &lb[..k], dim);
}

fn main(args: Args) -> i32 {
    println!("notes: creating window...");
    let id = create_window("notes", 200, 100, 400, 300);
    if id < 0 { println!("notes: {}", error_text(id)); return 1; }
    let win = id as u64;
    let smoke_save = args.get(1) == Some("--smoke-save");
    if let Some(p) = args.get(1).filter(|_| !smoke_save) { load_file(p); }
    redraw(win, true);
    println!("notes: drag=select, Ctrl+A/C/V/X, Ctrl+S/O, wheel, Esc quits");
    let mut excess_save_name = 0usize;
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
                // SAFETY: один поток; w/h подтверждены window_resize, запись в Copy-статики.
                unsafe { *core::ptr::addr_of_mut!(CUR_W) = w; *core::ptr::addr_of_mut!(CUR_H) = h; }
                redraw(win, true);
            }
            continue;
        }
        if kind == 1 {
            let x = ((ev >> 32) & 0xFFFF) as u16 as i16 as i32;
            let y = ((ev >> 16) & 0xFFFF) as u16 as i16 as i32;
            // SAFETY: один поток; координаты из события пишутся в i32-статики без ссылок.
            unsafe { *core::ptr::addr_of_mut!(MX) = x; *core::ptr::addr_of_mut!(MY) = y; }
            // C5: кнопка отпущена вне окна — снимаем drag по движению.
            if ev & 1 == 0 { set_drag(false); }
            if ev & 1 != 0 && dragging() {
                let idx = index_at(x, y);
                set_sel(anchor(), idx);
                set_pos(idx);
                redraw(win, true);
            }
            continue;
        }
        if kind == 2 {
            let buttons = (ev >> 8) & 0xFF;
            if buttons & 1 != 0 {
                if ev & 1 != 0 {
                    // SAFETY: один поток; MX/MY — i32-статики, читаются через addr_of! без ссылок.
                    let (x, y) = unsafe { (*core::ptr::addr_of!(MX), *core::ptr::addr_of!(MY)) };
                    let idx = index_at(x, y);
                    set_anchor(idx); set_pos(idx); clear_sel(); set_drag(true);
                    redraw(win, true);
                }
            } else { set_drag(false); }
            continue;
        }
        if kind == 6 {
            let d = ((ev & 0xFF) as u8) as i8;
            let max = total_rows().saturating_sub(vis_rows()) as i32;
            let t = topv() as i32;
            set_top((t - i32::from(d) * 3).clamp(0, max) as usize);
            redraw(win, false);
            continue;
        }
        if kind == 5 && (ev >> 8) & 1 != 0 {
            let c = (ev & 0xFF) as u8;
            let sc = (((ev >> 16) & 0xFF) as u8) & 0x7F;
            let ctrl = (ev >> 9) & 1 != 0;
            let shift = (ev >> 10) & 1 != 0;
            // SAFETY: один поток; MODE — u8-статик, чтение через addr_of! без образования ссылки.
            let mode = unsafe { *core::ptr::addr_of!(MODE) };
            if mode != 0 {
                // SAFETY: один поток; MODE = 0 (обычный режим) — единственное значение besides 1/2.
                if c == 27 { unsafe { *core::ptr::addr_of_mut!(MODE) = 0; } redraw(win, true); continue; }
                if c == 13 {
                    if mode == 1 { do_save(smoke_save, excess_save_name); } else { do_open(); }
                    // SAFETY: один поток; выход из диалога — MODE = 0, других читателей нет.
                    unsafe { *core::ptr::addr_of_mut!(MODE) = 0; }
                    redraw(win, true); continue;
                }
                if c == 8 {
                    if mode == 1 && excess_save_name != 0 { excess_save_name -= 1; }
                    else { name_pop(); }
                    redraw(win, true); continue;
                }
                if (0x20..0x7F).contains(&c) {
                    if !name_push(c) && mode == 1 { excess_save_name = excess_save_name.saturating_add(1); }
                    redraw(win, true); continue;
                }
                continue;
            }
            if c == 27 { break; }
            if ctrl && (c == 3 || c == 22 || c == 24) {
                if c == 22 {
                    let mut tmp = [0u8; CAP];
                    let r = clipboard_get(&mut tmp);
                    if r > 0 {
                        delete_sel_if_any();
                        let mut p = pos();
                        for (raw, scalar) in utf8::scalars(&tmp[..(r as usize).min(CAP)]) {
                            if scalar.is_some_and(|c| c == '\n' || c == '\t' || !c.is_control()) {
                                if !insert_at(p, raw) { break; }
                                p += raw.len();
                            }
                        }
                        set_pos(p);
                    }
                } else {
                    copy_sel_or_all();
                    if c == 24 && !delete_sel_if_any() { set_len(0); set_pos(0); }
                }
                redraw(win, true); continue;
            }
            if ctrl && c == 1 { set_sel(0, len()); set_pos(len()); redraw(win, true); continue; }
            if ctrl && c == 19 {
                // SAFETY: один поток; MODE = 1 — переход в диалог «save as», конкурентов нет.
                unsafe { *core::ptr::addr_of_mut!(MODE) = 1; }
                excess_save_name = 0;
                name_clear(); redraw(win, true);
                if smoke_save { println!("notes: smoke save dialog ready"); }
                continue;
            }
            // SAFETY: один поток; MODE = 2 — переход в диалог «open», других владельцев нет.
            if ctrl && c == 15 { unsafe { *core::ptr::addr_of_mut!(MODE) = 2; } name_clear(); redraw(win, true); continue; }
            let n = len();
            let mut p = pos();
            let mut dirty = true;
            if c == 8 {
                if delete_sel_if_any() { p = pos(); }
                else if p > 0 {
                    let before = utf8::previous(bytes(), p);
                    delete_range(before, p);
                    p = before;
                }
            } else if c == 13 {
                delete_sel_if_any(); p = pos();
                if insert_at(p, b"\n") { p += 1; }
            } else if (0x20..0x7F).contains(&c) {
                delete_sel_if_any(); p = pos();
                if insert_at(p, &[c]) { p += 1; }
            } else if c == 0 {
                // SAFETY: один поток; SEL_A читается только при has_sel(), адрес через addr_of!.
                let a = if has_sel() { unsafe { *core::ptr::addr_of!(SEL_A) } } else { p };
                match sc {
                    0x4B => { p = utf8::previous(bytes(), p); }
                    0x4D => { if p < n { p += utf8::advance(&bytes()[p..], 1); } }
                    0x47 => { p = start_of_row(row_of(p)); }
                    0x4F => { p = row_end(start_of_row(row_of(p))); }
                    0x48 => {
                        let v = row_of(p);
                        if v > 0 { let s = start_of_row(v - 1); let e = row_end(s); let col = utf8::cells(&bytes()[start_of_row(v)..p]); p = byte_at_column(s, e, col); }
                    }
                    0x50 => {
                        let v = row_of(p);
                        if v + 1 < total_rows() { let s = start_of_row(v + 1); let e = row_end(s); let col = utf8::cells(&bytes()[start_of_row(v)..p]); p = byte_at_column(s, e, col); }
                    }
                    0x53 => {
                        if !delete_sel_if_any() {
                            let after = p + utf8::advance(&bytes()[p..], 1);
                            delete_range(p, after);
                        }
                        p = pos();
                    }
                    _ => { dirty = false; }
                }
                if matches!(sc, 0x4B | 0x4D | 0x47 | 0x4F | 0x48 | 0x50) {
                    if shift { set_sel(a, p); } else { clear_sel(); }
                }
            } else { dirty = false; }
            set_pos(p.min(len()));
            if dirty { redraw(win, true); }
        }
    }
    destroy_window(win);
    println!("notes: done");
    0
}

/// D3: десятичное число в буфер; возвращает число записанных байт.
fn utoa(mut v: usize, out: &mut [u8]) -> usize {
    if out.is_empty() { return 0; }
    if v == 0 { out[0] = b'0'; return 1; }
    let mut tmp = [0u8; 20];
    let mut n = 0;
    while v > 0 && n < tmp.len() { tmp[n] = b'0' + (v % 10) as u8; v /= 10; n += 1; }
    let take = n.min(out.len());
    for i in 0..take { out[i] = tmp[n - 1 - i]; }
    take
}
