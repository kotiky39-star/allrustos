//! Files — полный снимок каталога, открытие по Enter или двойному клику.
#![no_std]
#![no_main]

extern crate alloc;

use abi::sys::{EV_BUTTON, EV_CLOSED, EV_KEY, EV_MOTION, EV_RESIZED, EV_SCROLL};
use alloc::{format, string::String};
use userland::{
    Args, create_window, destroy_window, entry, error_text, get_event, io, println, sleep_ms,
    theme_color, uptime_ms, window_fill, window_text,
};

#[path = "files_icons/mod.rs"]
mod row_icons;
#[path = "files/view.rs"]
mod view;
#[path = "files/refresh_status.rs"]
mod refresh_status;
use view::{HEADER, Hit, Layout, PAD, ROW, TOP_Y, Target, View, label};

entry!(main);

const TEXT_X: usize = PAD + row_icons::SIZE + 6;
const INVERT_TEXT: u32 = 0x8000_0000;

struct Files {
    view: View,
    w: usize,
    h: usize,
    message: Option<String>,
}

impl Files {
    fn layout(&self) -> Layout {
        Layout::new(self.w, self.h, self.view.entries.len())
    }

    fn open(&mut self) -> io::Result<()> {
        match self.view.target()? {
            Some(Target::Directory(path)) => self.view = View::load(&path)?,
            Some(Target::Notes(path)) => {
                userland::spawn_arg("/bin/notes.elf", &path)?;
            }
            Some(Target::Program(path)) => {
                let pid = userland::spawn(&path, "");
                if pid < 0 {
                    return Err(io::Error::Os(-pid));
                }
            }
            None => {}
        }
        Ok(())
    }

    fn show(&mut self, result: io::Result<()>) {
        // Ignored actions on a stale snapshot must not hide the read error.
        if result.is_ok() && self.view.is_stale() {
            return;
        }
        self.message = result.err().map(|error| {
            println!("files: {}", error);
            if error == io::Error::Os(userland::errno::EFBIG) {
                String::from("directory too large")
            } else {
                format!("{}", error)
            }
        });
    }

    fn redraw(&self, win: u64) {
        let bg = theme_color(0);
        let text = theme_color(4);
        let accent = theme_color(3);
        let layout = self.layout();
        let rows = layout.rows;
        let right = layout.right;
        let total = self.view.entries.len();
        window_fill(win, 0, 0, self.w as u32, self.h as u32, bg);
        // The compositor covers the first 40 px. Keep the existing cwd
        // draw on failed refresh too, so no error descenders leak into row 1.
        let stale = self.view.is_stale();
        let (title, ink) = match (&self.message, stale) {
            (Some(message), false) => (message.as_str(), theme_color(6)),
            _ => (self.view.cwd.as_str(), theme_color(5)),
        };
        let header = label(title, self.w.saturating_sub(2 * PAD) / 8);
        window_text(win, PAD as u32, HEADER as u32, header.as_bytes(), ink);
        let cols = right.saturating_sub(TEXT_X) / 8;
        for (row, entry) in self
            .view
            .entries
            .iter()
            .skip(self.view.top)
            .take(rows)
            .enumerate()
        {
            let y = TOP_Y + row * ROW;
            let selected = self.view.top + row == self.view.selected;
            if selected {
                window_fill(win, 0, y as u32, self.w as u32, ROW as u32, accent);
            }
            let fg = if entry.is_dir { accent } else { text };
            row_icons::paint(
                win,
                entry.name.as_bytes(),
                entry.is_dir,
                PAD,
                y + 1,
                right,
                self.h,
                if selected { bg } else { fg },
            );
            let name = label(&entry.name, cols);
            let ink = if selected { accent | INVERT_TEXT } else { fg };
            if !name.is_empty() {
                window_text(win, TEXT_X as u32, (y + 1) as u32, name.as_bytes(), ink);
            }
        }
        let height = self.h.saturating_sub(TOP_Y + PAD);
        if total > rows && height != 0 {
            let thumb = (height * rows / total).max(8).min(height);
            let offset = (height - thumb) * self.view.top / (total - rows);
            window_fill(win, right as u32, TOP_Y as u32, 6, height as u32, theme_color(7));
            window_fill(win, right as u32, (TOP_Y + offset) as u32, 6, thumb as u32, accent);
        }
        if stale {
            let reason = self.message.as_deref().unwrap_or("directory read failed");
            refresh_status::draw(win, self.w, self.h, &layout, reason, theme_color(6));
        }
    }
}

fn valid_start_dir(path: &str) -> bool {
    if path == "/" { return true; }
    path.len() <= abi::sys::MAX_PATH_BYTES && path.strip_prefix('/').is_some_and(|tail|
        tail.split('/').all(|c| !c.is_empty() && c != "." && c != ".."
            && !c.chars().any(|ch| ch.is_control() || matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))))
}

fn show_start_failure(win: u64, message: &str) -> i32 {
    // Первые 40 px отданы системному заголовку. Ошибка остаётся видимой
    // при запуске Files по устаревшему пути с полки; подмена на «/» запрещена.
    let mut size = (480u32, 420u32);
    let paint = |(w,h): (u32,u32)| {
        let bg = theme_color(0);
        let fg = theme_color(4);
        window_fill(win, 0, 0, w, h, bg);
        let cols = (w as usize).saturating_sub(20) / 8;
        window_text(win, 10, 56, label("Cannot open requested folder", cols).as_bytes(), fg);
        window_text(win, 10, 78, label(message, cols).as_bytes(), theme_color(6));
    };
    paint(size);
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 { break; }
        match ev >> 56 {
            EV_CLOSED => break,
            EV_KEY if ev & (1 << 8) != 0 && matches!(ev as u8, 27 | b'q' | b'Q') => break,
            EV_RESIZED => {
                let w = ((ev >> 32) & 0xFFFF) as u32;
                let h = ((ev >> 16) & 0xFFFF) as u32;
                if w != 0 && h != 0 && userland::window_resize(win, w, h) == 0 {
                    size = (w,h);
                    paint(size);
                }
            }
            0 => sleep_ms(20),
            _ => {}
        }
    }
    destroy_window(win);
    1
}

fn main(args: Args) -> i32 {
    let path = match args.operand() {
        Ok(None) => Some("/"),
        Ok(Some(path)) if valid_start_dir(path) => Some(path),
        _ => None,
    };
    let id = create_window("files", 160, 80, 480, 420);
    if id < 0 {
        println!("files: {}", error_text(id));
        return 1;
    }
    let win = id as u64;
    let Some(path) = path else {
        println!("files: invalid initial directory");
        return show_start_failure(win, "Use an absolute directory path");
    };
    let view = match View::load(path) {
        Ok(v) => v,
        Err(error) => {
            println!("files: requested directory failed: {}", error);
            return show_start_failure(win, &format!("{}", error));
        }
    };
    let mut files = Files {
        view,
        w: 480,
        h: 420,
        message: None,
    };
    let mut mouse = (-1, -1);
    let mut last_click: Option<(usize, u64)> = None;
    files.redraw(win);
    println!("files: opening {}", files.view.cwd);
    println!(
        "files: dbl-click open, Enter open, Backspace up, wheel scroll, F5 refresh, Q/Esc quit"
    );
    loop {
        let ev = get_event(win);
        if (ev as i64) < 0 {
            break;
        }
        let layout = files.layout();
        let rows = layout.rows;
        match ev >> 56 {
            0 => {
                sleep_ms(20);
                continue;
            }
            EV_CLOSED => break,
            EV_RESIZED => {
                let w = ((ev >> 32) & 0xFFFF) as u32;
                let h = ((ev >> 16) & 0xFFFF) as u32;
                if w == 0 || h == 0 || userland::window_resize(win, w, h) != 0 {
                    continue;
                }
                files.w = w as usize;
                files.h = h as usize;
                files.view.reflow(files.layout().rows);
                last_click = None;
            }
            EV_MOTION => {
                mouse = ((ev >> 32) as i16 as i32, (ev >> 16) as i16 as i32);
                continue;
            }
            EV_SCROLL if !files.view.is_stale() => {
                files.view.scroll(ev as i8, rows);
                files.message = None;
                last_click = None;
            }
            EV_BUTTON if ev & 0x101 == 0x101 && !files.view.is_stale() => match layout.hit(&files.view, mouse.0, mouse.1) {
                Some(Hit::Item(i)) => {
                    files.view.select(i, rows);
                    files.message = None;
                    let now = uptime_ms();
                    if last_click
                        .is_some_and(|(prev, time)| i == prev && now.saturating_sub(time) < 500)
                    {
                        let result = files.open();
                        files.show(result);
                        last_click = None;
                    } else {
                        last_click = Some((i, now));
                    }
                }
                None => {
                    last_click = None;
                    continue;
                }
            },
            EV_KEY if ev & (1 << 8) != 0 => {
                last_click = None;
                let result = match (ev as u8, (ev >> 16) as u8) {
                    (27 | b'q' | b'Q', _) => break,
                    (13, _) => files.open(),
                    (8, _) => files.view.up(rows),
                    (0, 0x3f) => files.view.refresh(rows),
                    (0, 0x48) => {
                        files.view.move_selection(-1, rows);
                        Ok(())
                    }
                    (0, 0x50) => {
                        files.view.move_selection(1, rows);
                        Ok(())
                    }
                    (0, 0x47) => {
                        files.view.select(0, rows);
                        Ok(())
                    }
                    (0, 0x4f) => {
                        files.view.select(usize::MAX, rows);
                        Ok(())
                    }
                    _ => continue,
                };
                files.show(result);
            }
            _ => continue,
        }
        files.redraw(win);
    }
    destroy_window(win);
    println!("files: done");
    0
}
