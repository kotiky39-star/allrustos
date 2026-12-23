//! Explicitly open one local file and inspect the nominal JSON body.
//! No request can be sent by this application.
#![no_std]
#![no_main]

#[path = "../assistant_preview.rs"]
mod preview;

use abi::sys::{EV_CLOSED, EV_KEY, EV_RESIZED, open_flags::O_RDONLY};
use core::fmt::{self, Write as _};
use preview::{Body, DESTINATION, MARGIN, MAX_TEXT, Refusal, TEXT_TOP, Viewport};
use userland::{Args, entry, println};

entry!(main);

const WINDOW_X: i32 = 170;
const WINDOW_Y: i32 = 130;
const WIDTH: u32 = 544;
const HEIGHT: u32 = 344;

struct Banner {
    bytes: [u8; 96],
    n: usize,
}
impl fmt::Write for Banner {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let dest = self
            .bytes
            .get_mut(self.n..self.n + s.len())
            .ok_or(fmt::Error)?;
        dest.copy_from_slice(s.as_bytes());
        self.n += s.len();
        Ok(())
    }
}
impl Banner {
    fn empty() -> Self {
        Self {
            bytes: [0; 96],
            n: 0,
        }
    }
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.n]
    }
}

fn local_body(path: &str) -> Result<Body, Refusal> {
    let fd = userland::open(path, O_RDONLY);
    if fd < 0 {
        return Err(Refusal::File);
    }
    let mut bytes = [0u8; MAX_TEXT];
    let input = preview::load(&mut bytes, |out| {
        usize::try_from(userland::read(fd as u64, out)).map_err(|_| Refusal::File)
    });
    let closed = userland::close(fd as u64);
    if closed != 0 {
        return Err(Refusal::File);
    }
    preview::prepare(input?)
}

fn text(win: u64, x: u32, y: u32, line: &[u8], fg: u32) -> Result<(), ()> {
    if userland::window_text(win, x, y, line, fg) == 0 {
        Ok(())
    } else {
        Err(())
    }
}

fn draw(win: u64, w: u32, h: u32, body: &Body, index: usize) -> Result<Option<(usize, usize)>, ()> {
    let bg = userland::theme_color(0);
    let soft = userland::theme_color(1);
    let accent = userland::theme_color(2);
    let fg = userland::theme_color(4);
    let dim = userland::theme_color(5);
    if userland::window_fill(win, 0, 0, w, h, bg) != 0 {
        return Err(());
    }
    let Some(port) = Viewport::from_window(w, h) else {
        text(win, 12, 56, b"Enlarge window. Esc closes.", fg)?;
        return Ok(None);
    };
    let page = port.page_at(body, index).ok_or(())?;
    if userland::window_fill(win, 12, 49, 3, 26, accent) != 0
        || userland::window_fill(win, 16, TEXT_TOP - 8, w - 32, h - TEXT_TOP - 18, soft) != 0
    {
        return Err(());
    }
    text(win, MARGIN, 54, b"REQUEST PREVIEW / OFFLINE", fg)?;
    text(win, MARGIN, 81, DESTINATION, dim)?;
    let mut heading = Banner::empty();
    write!(
        &mut heading,
        "{} / {}  |  bytes {}..{}",
        index + 1,
        port.pages(body),
        page.start,
        page.end
    )
    .map_err(|_| ())?;
    text(win, MARGIN, 105, heading.bytes(), accent)?;
    for (i, line) in page.lines.enumerate() {
        text(win, MARGIN, TEXT_TOP + 16 * i as u32, line, fg)?;
    }
    text(
        win,
        MARGIN,
        h - 25,
        b"P/N: pages   Esc: close   Nothing sent",
        dim,
    )?;
    Ok(Some((page.start, page.end)))
}

fn run(body: &Body) -> i32 {
    let id = userland::create_window(
        "Assistant Request Preview",
        WINDOW_X,
        WINDOW_Y,
        WIDTH,
        HEIGHT,
    );
    if id < 0 {
        println!("assistant-preview: window unavailable; nothing sent");
        return 2;
    }
    let win = id as u64;
    let (mut w, mut h) = (WIDTH, HEIGHT);
    let mut index = 0;
    let mut offset = 0;
    let mut repaint = true;
    let mut externally_closed = false;
    let mut failed = false;
    while !failed {
        let view = Viewport::from_window(w, h);
        if repaint {
            match draw(win, w, h, body, index) {
                Ok(Some((first, end))) => {
                    let pages = view.expect("same viewport").pages(body);
                    offset = first;
                    // Deliberately only non-content debug result. Neither
                    // the source path nor JSON/model input enters serial.
                    println!(
                        "assistant-preview: page {}/{} bytes {}..{}; offline",
                        index + 1,
                        pages,
                        first,
                        end
                    );
                }
                Ok(None) => println!("assistant-preview: window too small; offline"),
                Err(()) => {
                    failed = true;
                    continue;
                }
            }
            repaint = false;
        }
        let event = userland::get_event(win);
        if (event as i64) < 0 {
            failed = true;
            continue;
        }
        match event >> 56 {
            0 => userland::sleep_ms(18),
            EV_CLOSED => {
                externally_closed = true;
                break;
            }
            EV_RESIZED => {
                let new_w = ((event >> 32) & 0xffff) as u32;
                let new_h = ((event >> 16) & 0xffff) as u32;
                if new_w == 0 || new_h == 0 || userland::window_resize(win, new_w, new_h) != 0 {
                    failed = true;
                    continue;
                }
                w = new_w;
                h = new_h;
                if let Some(new_view) = Viewport::from_window(w, h) {
                    index = new_view.index_at(body, offset);
                }
                repaint = true;
            }
            EV_KEY if event & (1 << 8) != 0 && event & (7 << 9) == 0 => {
                let ch = (event as u8).to_ascii_lowercase();
                if matches!(ch, b'q' | 27) {
                    break;
                }
                if let Some(view) = view {
                    let next = match ch {
                        b'n' => index.saturating_add(1).min(view.pages(body) - 1),
                        b'p' => index.saturating_sub(1),
                        _ => index,
                    };
                    if next != index {
                        index = next;
                        repaint = true;
                    }
                }
            }
            _ => {}
        }
    }
    if !externally_closed && userland::destroy_window(win) != 0 {
        failed = true;
    }
    if failed {
        println!("assistant-preview: display unavailable; nothing sent");
        2
    } else {
        println!("assistant-preview: closed; nothing sent");
        0
    }
}

fn main(args: Args) -> i32 {
    if args.count() != 2 {
        println!("usage: assistant-preview TEXT-FILE; offline, no credential input");
        return 2;
    }
    let Some(path) = args.get(1) else {
        println!("assistant-preview: invalid file argument; nothing sent");
        return 2;
    };
    // Compile-time example model is part of the preview, not account access.

    match local_body(path) {
        Ok(body) => run(&body),
        Err(error) => {
            println!("assistant-preview: refused {}; nothing sent", error.label());
            2
        }
    }
}
