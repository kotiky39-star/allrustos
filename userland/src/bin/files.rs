//! files — файловый менеджер (A5). readdir + spawn + двойной клик.
#![no_std]
#![no_main]
use userland::{create_window, window_fill, window_text, destroy_window, println, entry,
    Args, get_event, sleep_ms, error_text, readdir, spawn, uptime_ms};
entry!(main);
#[path = "files_icons/mod.rs"]
mod row_icons;

const TOP_Y: usize = 40; const ROW: usize = 18; const PAD: usize = 8;
const MAXE: usize = 128;
const NO_ITEM: usize = usize::MAX;
const F5_SCAN: u8 = 0x3f;
const F5_TIMEOUT_MS: u64 = 2_000;
// Existing syscall limits (kernel/src/syscall.rs), in UTF-8 bytes.
const DIRECTORY_BYTES: usize = 64 * 1024;
const PATH_CAP: usize = 1024;
// Read into an inactive slot: even a partially written EIO buffer cannot
// corrupt the names (or icon classifications) of the displayed snapshot.
static mut DIR_BYTES: [[u8; DIRECTORY_BYTES]; 2] = [[0; DIRECTORY_BYTES]; 2];
static mut ACTIVE_DIR: usize = 0;
static mut READ_FAILED: bool = false;
#[derive(Clone, Copy)]
struct Entry { start: usize, end: usize, directory: bool }
const EMPTY: Entry = Entry { start: 0, end: 0, directory: false };
static mut ENTRIES: [Entry; MAXE] = [EMPTY; MAXE];
static mut COUNT: usize = 0;
static mut CWD: [u8; PATH_CAP] = [0; PATH_CAP];
static mut CWDLEN: usize = 0;
static mut SEL_I: usize = 0; static mut TOP: usize = 0;
static mut CUR_W: u32 = 480; static mut CUR_H: u32 = 420;
static mut MX: i32 = 0; static mut MY: i32 = 0;
static mut LAST_I: usize = usize::MAX; static mut LAST_T: u64 = 0;
static mut NOTICE: Option<&'static str> = None;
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
fn set_cwd(path: &str) -> bool {
    if path.len() > PATH_CAP || !path.starts_with('/') { return false; }
    // SAFETY: single thread, the source is independent of CWD, and its length was checked.
    unsafe {
        core::ptr::copy_nonoverlapping(path.as_ptr(), cwd_ptr(), path.len());
        *core::ptr::addr_of_mut!(CWDLEN) = path.len();
    }
    true
}
fn cwd_str() -> &'static str {
    // SAFETY: set_cwd writes an entire UTF-8 path and length; callers do not keep this borrow across mutation.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(cwd_ptr(), cwd_len())) }
}
fn entry(i: usize) -> Entry {
    // SAFETY: callers check i < count() <= MAXE.
    unsafe { *core::ptr::addr_of!(ENTRIES[i]) }
}
// SAFETY: the single event thread only publishes slot 0 or 1.
fn active_dir() -> usize { unsafe { *core::ptr::addr_of!(ACTIVE_DIR) } }
// SAFETY: the single event thread reads and writes this Copy state.
fn read_failed() -> bool { unsafe { *core::ptr::addr_of!(READ_FAILED) } }
// No reference is formed: callers validate the slot before dereferencing.
fn dir_ptr(slot: usize) -> *mut [u8; DIRECTORY_BYTES] {
    core::ptr::addr_of_mut!(DIR_BYTES).cast::<[u8; DIRECTORY_BYTES]>().wrapping_add(slot)
}
fn with_name<R>(i: usize, f: impl FnOnce(&str, bool) -> R) -> Option<R> {
    if i >= count() { return None; }
    let Entry { start, end, directory } = entry(i);
    // SAFETY: active slot and span were published from one validated read;
    // callers consume the borrow before the published listing can change.
    let data = unsafe {
        core::slice::from_raw_parts(dir_ptr(active_dir()).cast::<u8>().add(start), end - start)
    };
    core::str::from_utf8(data).ok().map(|name| f(name, directory))
}
fn notice(message: Option<&'static str>) {
    // SAFETY: access is single-threaded; Option<&str> is copied, never borrowed.
    unsafe { *core::ptr::addr_of_mut!(NOTICE) = message; }
    if let Some(message) = message { println!("files: {}", message); }
}
fn directory_rows(bytes: &[u8]) -> impl Iterator<Item = (Entry, &str)> {
    let mut pos = 0;
    bytes.split_inclusive(|&byte| byte == b'\n').filter_map(move |line| {
        let start = pos;
        pos += line.len();
        let row = line.strip_suffix(b"\n")?;
        let mut parts = row.splitn(3, |&byte| byte == b'\t');
        let kind @ (b"D" | b"F") = parts.next()? else { return None };
        let size = parts.next()?;
        if size.is_empty() || !size.iter().all(u8::is_ascii_digit) { return None; }
        let name = core::str::from_utf8(parts.next()?).ok()?;
        if name.is_empty() || name == "." || name == ".." ||
            name.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\')) { return None; }
        let end = start + row.len();
        Some((Entry { start: end - name.len(), end, directory: kind == b"D" }, name))
    })
}
fn load_dir() { read_directory(false); }
fn read_directory(refresh: bool) {
    // No pending double click can carry across an attempted list update.
    // SAFETY: these Copy fields are owned by the single event thread.
    let (old_sel, old_top) = unsafe {
        LAST_I = NO_ITEM;
        LAST_T = 0;
        (SEL_I, TOP)
    };
    let slot = active_dir() ^ 1;
    // SAFETY: slot is the inactive member of a two-slot static. No other
    // borrow of that slot exists on this thread. Reading the active slot is OK.
    let staging = unsafe { &mut *dir_ptr(slot) };
    let n = readdir(cwd_str(), staging);
    let Some(bytes) = usize::try_from(n).ok().and_then(|n| staging.get(..n)) else {
        // Refresh shows the prior snapshot, locked against activation. Failed
        // navigation cannot show rows from the other directory.
        // SAFETY: these Copy fields are owned by the single event thread.
        unsafe {
            READ_FAILED = true;
            if !refresh { COUNT = 0; SEL_I = 0; TOP = 0; }
        }
        notice(Some(if count() > 0 { "List stale - F5 retry" } else { "Read failed - F5 retry" }));
        return;
    };
    let restored = if refresh {
        with_name(old_sel, |old, dir| {
            let mut matching = directory_rows(bytes).take(MAXE).enumerate()
                .filter(|(_, (e, name))| *name == old && e.directory == dir);
            let first = matching.next().map(|(i, _)| i);
            if matching.next().is_none() { first } else { None }
        }).flatten()
    } else { None };
    let mut c = 0;
    for (e, name) in directory_rows(bytes).take(MAXE) {
        // SAFETY: c < MAXE and e describes a checked span inside the new slot.
        unsafe { *core::ptr::addr_of_mut!(ENTRIES[c]) = e; }
        row_icons::remember(c, name.as_bytes(), e.directory);
        c += 1;
    }
    let sel = if refresh { restored.unwrap_or(NO_ITEM) } else { 0 };
    let vis = rows();
    let mut top = if refresh { old_top.min(c.saturating_sub(vis)) } else { 0 };
    if sel < c {
        if sel < top { top = sel; }
        if sel - top >= vis { top = sel + 1 - vis; }
    }
    // SAFETY: publish the single-thread-owned listing only after all spans
    // and icon kinds are updated. No staging access follows publication.
    unsafe { ACTIVE_DIR = slot; COUNT = c; SEL_I = sel; TOP = top; READ_FAILED = false; }
    notice(None);
}
fn build_path<'a>(name: &str, out: &'a mut [u8]) -> Option<&'a str> {
    let dir = cwd_str();
    let sep = usize::from(dir != "/");
    let start = dir.len() + sep;
    let n = start + name.len();
    if n > out.len() { return None; }
    out[..dir.len()].copy_from_slice(dir.as_bytes());
    if sep != 0 { out[dir.len()] = b'/'; }
    out[start..n].copy_from_slice(name.as_bytes());
    core::str::from_utf8(&out[..n]).ok()
}
fn up() {
    let mut path = [0u8; PATH_CAP];
    let dir = cwd_str();
    let cut = dir.rfind('/').unwrap_or(0).max(1);
    path[..cut].copy_from_slice(&dir.as_bytes()[..cut]);
    // Source is on the stack, not a slice into the CWD destination.
    if let Ok(path) = core::str::from_utf8(&path[..cut]) { set_cwd(path); }
    load_dir();
}
fn open_item(i: usize) {
    if read_failed() { return; }
    let mut buf = [0u8; PATH_CAP];
    let Some(path_parts) = with_name(i, |name, directory| {
        let ext = name.rsplit_once('.').map(|(_, ext)| ext);
        let text = ext.is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
        let elf = ext.is_some_and(|ext| ext.eq_ignore_ascii_case("elf"));
        build_path(name, &mut buf).map(|path| (path.len(), directory, text, elf))
    }) else { return; };
    notice(None);
    let Some((n, directory, text, executable)) = path_parts else {
        notice(Some("Path too long to open")); return;
    };
    let Ok(path) = core::str::from_utf8(&buf[..n]) else { return };
    if directory {
        set_cwd(path);
        load_dir();
        return;
    }
    let result = if text {
        // SPAWN splits argv on Unicode whitespace. Never hand Notes a partial path.
        if path.chars().any(char::is_whitespace) {
            notice(Some("Notes cannot open paths containing whitespace")); return;
        }
        spawn("/bin/notes.elf", path)
    } else if executable {
        // Executable paths use the separate pathname argument, not the argv string.
        spawn(path, "")
    } else { return };
    if result < 0 { notice(Some("Unable to open file")); }
}
fn clipped_label<'a>(label: &'a str, out: &'a mut [u8]) -> &'a [u8] {
    if label.len() <= out.len() { return label.as_bytes(); }
    let max = out.len();
    if max <= 3 {
        return &b"..."[..max];
    }
    let mut left = (max - 3) / 2;
    while !label.is_char_boundary(left) { left -= 1; }
    let mut right = label.len() - (max - 3 - left);
    while !label.is_char_boundary(right) { right += 1; }
    out[..left].copy_from_slice(&label.as_bytes()[..left]);
    out[left..left + 3].copy_from_slice(b"...");
    let tail = &label.as_bytes()[right..];
    out[left + 3..left + 3 + tail.len()].copy_from_slice(tail);
    &out[..left + 3 + tail.len()]
}
fn redraw(win: u64) {
    let (w, h) = (cw(), chh());
    let bg = userland::theme_color(0);
    let text = userland::theme_color(4);
    let dim = userland::theme_color(5);
    let folder_color = userland::theme_color(3);
    let selc = folder_color;
    const INVERT_TEXT: u32 = 0x8000_0000;
    let right = if count() > rows() { w.saturating_sub(8) } else { w };
    let text_x = PAD + row_icons::SIZE + 6;
    window_fill(win, 0, 0, w as u32, h as u32, bg);
    let mut label = [0u8; PATH_CAP];
    let label_limit = (w.saturating_sub(PAD + 16) / 8).min(label.len());
    // SAFETY: single thread, loads a Copy field; message points to a literal.
    let message = unsafe { *core::ptr::addr_of!(NOTICE) };
    let heading = message.unwrap_or_else(cwd_str);
    let heading_color = if read_failed() { userland::theme_color(6) } else { dim };
    window_text(win, PAD as u32, 28, clipped_label(heading, &mut label[..label_limit]), heading_color);
    // SAFETY: один поток; TOP — usize-статик, чтение через addr_of! без создания ссылки.
    let top = unsafe { *core::ptr::addr_of!(TOP) };
    // SAFETY: один поток; SEL_I — usize-статик, всегда < count() (следит redraw/обработчик клавиш).
    let sel = unsafe { *core::ptr::addr_of!(SEL_I) };
    let mut y = TOP_Y;
    for r in 0..rows() {
        let i = top + r;
        if i >= count() { break; }
        if i == sel { window_fill(win, 0, y as u32, w as u32, ROW as u32, selc); }
        let _ = with_name(i, |name, directory| {
            let fg = if directory { folder_color } else { text };
            row_icons::paint(win, i, PAD, y + 1, right, h, if i == sel { bg } else { fg });
            let limit = (right.saturating_sub(text_x) / 8).min(label.len());
            if limit != 0 {
                let ink = if i == sel { selc | INVERT_TEXT } else { fg };
                window_text(win, text_x as u32, (y + 1) as u32, clipped_label(name, &mut label[..limit]), ink);
            }
        });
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
            let ty = if denom > 0 { span * top.min(denom) / denom } else { 0 };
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
    set_cwd("/");
    load_dir();
    redraw(win);
    println!("files: dbl-click open, Enter open, Backspace up, wheel scroll, F5 refresh, Q/Esc quit");
    let mut f5_down = None;
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        let kind = ev >> 56;
        if kind == 0 { sleep_ms(20); continue; }
        if kind == 4 { break; }
        if kind == 3 {
            f5_down = None;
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
            f5_down = None;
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
            f5_down = None;
            if read_failed() { continue; }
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
        if kind == 5 {
            let c = ev as u8;
            let raw = (ev >> 16) as u8;
            let sc = raw & 0x7f;
            let pressed = ev & (1 << 8) != 0;
            let modified = ev & (7 << 9) != 0;
            if c == 0 && sc == F5_SCAN {
                // Match the PS/2 make/break flags and require both phases.
                // Auto-repeat starts no reads; a lost release ages out.
                if (raw & 0x80 == 0) != pressed { f5_down = None; continue; }
                if pressed {
                    f5_down = (!modified).then(uptime_ms);
                } else if let Some(started) = f5_down.take() {
                    if !modified && uptime_ms().saturating_sub(started) <= F5_TIMEOUT_MS {
                        read_directory(true);
                        redraw(win);
                    }
                }
                continue;
            }
            if !pressed { continue; }
            f5_down = None;
            if c == 27 || c == b'q' || c == b'Q' { break; }
            let mut dirty = true;
            // SAFETY: один поток; блок читает/пишет Copy-статики SEL_I/TOP, границы
            // проверяются по count()/rows(), ссылки на статики не образуются.
            unsafe {
                let sel = *core::ptr::addr_of!(SEL_I);
                if c == 13 { open_item(sel); }
                else if c == 8 {
                    up();
                }
                else if c == 0 && (sc == 0x48 || sc == 0x50) && !read_failed() {
                    let n = count();
                    if sel == NO_ITEM && n > 0 { SEL_I = TOP.min(n - 1); }
                    else if sel < n {
                        if sc == 0x48 && sel > 0 { SEL_I = sel - 1; }
                        if sc == 0x50 && sel + 1 < n { SEL_I = sel + 1; }
                    }
                }
                else { dirty = false; }
                let s = *core::ptr::addr_of!(SEL_I); let t = *core::ptr::addr_of!(TOP);
                if s < count() {
                    if s < t { *core::ptr::addr_of_mut!(TOP) = s; }
                    if s >= t + rows() { *core::ptr::addr_of_mut!(TOP) = s + 1 - rows(); }
                }
            }
            if dirty { redraw(win); }
        }
    }
    destroy_window(win);
    println!("files: done");
    0
}
