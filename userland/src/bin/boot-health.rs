//! Native root/read and GUI/input diagnostic. Never changes the boot state.
#![no_std]
#![no_main]

#[path = "../boot_health.rs"]
mod health;

use abi::sys::{EV_CLOSED, EV_RESIZED, open_flags::O_RDONLY};
use health::{DEFAULT_TIMEOUT, Failure, Probe, Update};
use userland::{Args, entry, println};

entry!(main);

const WINDOW_X: i32 = 120;
const WINDOW_Y: i32 = 120;
const WIDTH: u32 = 416;
const HEIGHT: u32 = 226;

fn read_root() -> Result<(), Failure> {
    let fd = userland::open("/readme.txt", O_RDONLY);
    if fd < 0 {
        return Err(Failure::RootOpen);
    }
    let compared = health::verify_root(|buf| {
        usize::try_from(userland::read(fd as u64, buf)).map_err(|_| Failure::RootIo)
    });
    let closed = userland::close(fd as u64);
    compared?;
    if closed != 0 {
        return Err(Failure::RootIo);
    }
    Ok(())
}

fn draw(win: u64, mouse_observed: bool) -> Result<(), Failure> {
    let bg = userland::theme_color(0);
    let aside = userland::theme_color(1);
    let accent = userland::theme_color(2);
    let text = userland::theme_color(4);
    let dim = userland::theme_color(5);
    let fields = [
        (24, 57, b"CURRENT BOOT / DIAGNOSTIC".as_slice(), text),
        (24, 90, b"01  Root-file read matched", dim),
        (
            24,
            115,
            if mouse_observed {
                b"02  Mouse input observed"
            } else {
                b"02  Click in this window "
            },
            text,
        ),
        (
            24,
            137,
            if mouse_observed {
                b"03  Press and release K"
            } else {
                b"03  Keyboard waits     "
            },
            text,
        ),
        (24, 183, b"Esc cancels. No boot changes.", dim),
    ];
    if userland::window_fill(win, 0, 0, WIDTH, HEIGHT, bg) != 0
        || userland::window_fill(win, 12, 49, 3, 25, accent) != 0
        || userland::window_fill(win, 17, 107, WIDTH - 34, 55, aside) != 0
    {
        return Err(Failure::Surface);
    }
    for (x, y, msg, fg) in fields {
        if userland::window_text(win, x, y, msg, fg) != 0 {
            return Err(Failure::Surface);
        }
    }
    Ok(())
}

fn observe(win: u64, milliseconds: u64) -> Result<(), Failure> {
    draw(win, false)?;
    // The kernel queue holds at most 256 records. Require a seen-empty
    // boundary after first paint before accepting any input.
    let mut drained = false;
    for _ in 0..=256 {
        let raw = userland::get_event(win);
        if (raw as i64) < 0 {
            return Err(Failure::EventIo);
        }
        if raw >> 56 == EV_CLOSED {
            return Err(Failure::Closed);
        }
        if raw >> 56 == EV_RESIZED {
            return Err(Failure::Resized);
        }
        if raw == 0 {
            drained = true;
            break;
        }
    }
    if !drained {
        return Err(Failure::Queue);
    }
    let mut gate = Probe::new(userland::uptime_ms(), milliseconds);
    println!("boot-health: window drawn; click, then press K");
    loop {
        let event = userland::get_event(win);
        match gate.observe(userland::uptime_ms(), event)? {
            Update::Wait => {
                if event == 0 {
                    userland::sleep_ms(12);
                }
            }
            Update::MouseObserved => {
                draw(win, true)?;
                println!("boot-health: mouse press and release observed; press K");
            }
            Update::Observed => {
                println!("boot-health: keyboard press and release observed");
                return Ok(());
            }
        }
    }
}

fn run(milliseconds: u64) -> Result<(), Failure> {
    read_root()?;
    println!("boot-health: root file bytes and EOF match");
    let id = userland::create_window("Boot Health", WINDOW_X, WINDOW_Y, WIDTH, HEIGHT);
    if id < 0 {
        return Err(Failure::Window);
    }
    let observed = observe(id as u64, milliseconds);
    if observed == Err(Failure::Closed) {
        return observed;
    }
    let closed = userland::destroy_window(id as u64);
    observed?;
    if closed != 0 {
        return Err(Failure::Cleanup);
    }
    Ok(())
}

fn main(args: Args) -> i32 {
    let milliseconds = match args.count() {
        1 => Some(DEFAULT_TIMEOUT),
        3 if args.get(1) == Some("--timeout-ms") => args.get(2).and_then(health::timeout),
        _ => None,
    };
    let Some(milliseconds) = milliseconds else {
        println!("usage: boot-health [--timeout-ms 1000..60000]; no boot state changed");
        return 2;
    };
    match run(milliseconds) {
        Ok(()) => {
            println!("boot-health: current session observed; no boot state changed");
            0
        }
        Err(e) => {
            println!(
                "boot-health: incomplete {}; no boot state changed",
                e.label()
            );
            3
        }
    }
}
