//! Хостовые проверки рабочего кода userland: вместо int 0x80 — контролируемые ответы ABI.
#![allow(dead_code)]
extern crate alloc;
extern crate self as userland;
pub use abi::sys::errno;
#[path = "../../userland/src/args.rs"]
mod args;
#[path = "../../userland/src/directory.rs"]
mod directory;
#[path = "../../kernel/src/syscall/user_files.rs"]
mod user_files;
#[path = "../../userland/src/bin/files/view.rs"]
mod view;
#[path = "../../userland/src/io.rs"]
mod io;
#[path = "../../userland/src/text.rs"]
mod text;

use std::cell::RefCell;
#[derive(Default)]
struct State {
    close_rc: i64,
    events: Vec<u64>,
    flags: Vec<u64>,
    input: std::collections::VecDeque<u8>,
    output: Vec<u8>,
    write_rc: Option<i64>,
    dirs: std::collections::BTreeMap<String, Vec<(bool, u32, String)>>,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
fn read(fd: u64, dest: &mut [u8]) -> i64 {
    match fd {
        1 => { dest[..3].copy_from_slice(b"ok\n"); 3 }
        2 => { dest[0] = 0xff; 1 }
        3 => 0,
        4 => -errno::EINTR,
        8 => STATE.with_borrow_mut(|s| {
            let n = 2.min(dest.len()).min(s.input.len());
            for b in &mut dest[..n] {
                *b = s.input.pop_front().unwrap();
            }
            n as i64
        }),
        _ => -errno::ENOSYS,
    }
}
fn unlink(path: &str) -> i64 {
    match path {
        "file" => 0,
        "bad-status" => 1,
        _ => -errno::ENOENT,
    }
}
fn write(fd: u64, data: &[u8]) -> i64 {
    if fd != 8 { return -errno::ENOSYS; }
    STATE.with_borrow_mut(|s| {
        if let Some(rc) = s.write_rc { return rc; }
        let n = 2.min(data.len());
        s.output.extend_from_slice(&data[..n]);
        n as i64
    })
}
fn seek(_: u64, _: i64, _: u64) -> i64 { -errno::ENOSYS }
fn open(path: &str, flags: u64) -> i64 {
    match path {
        "file" => 7,
        "document" => STATE.with_borrow_mut(|s| { s.flags.push(flags); 8 }),
        _ => -errno::ENOENT,
    }
}
fn readdir_complete(path: &str, buf: &mut [u8]) -> i64 {
    STATE.with_borrow(|s| {
        let Some(entries) = s.dirs.get(path) else { return -errno::ENOENT };
        let rows = entries.iter().map(|(dir, size, name)| (*dir, *size, name.as_str()));
        user_files::listing(rows, buf, true).map_or_else(|e| -e, |n| n as i64)
    })
}
fn close(fd: u64) -> i64 {
    STATE.with_borrow_mut(|s| {
        s.events.push(fd);
        s.close_rc
    })
}
#[test]
fn owns_only_successful_opens_and_closes_on_early_error() {
    assert_eq!(io::File::open("missing", 0).unwrap_err(), io::Error::Os(errno::ENOENT));
    STATE.with_borrow(|s| assert!(s.events.is_empty()));
    {
        let mut f = io::File::open("file", 0).unwrap();
        assert_eq!(f.read(&mut [0]), Err(io::Error::Os(errno::ENOSYS)));
    }
    STATE.with_borrow(|s| assert_eq!(s.events, [7]));
}
#[test]
fn explicit_close_reports_error_without_double_close() {
    STATE.with_borrow_mut(|s| s.close_rc = -errno::EIO);
    let f = io::File::open("file", 0).unwrap();
    assert_eq!(f.close(), Err(io::Error::Os(errno::EIO)));
    STATE.with_borrow(|s| assert_eq!(s.events, [7]));
}

#[test]
fn text_input_and_removal_report_exact_outcomes() {
    let mut buf = [0; 8];
    assert_eq!(io::read_text_fd(1, &mut buf), Ok("ok\n"));
    assert_eq!(io::read_text_fd(2, &mut buf), Err(io::Error::InvalidUtf8));
    assert_eq!(io::read_text_fd(3, &mut buf), Ok(""));
    assert_eq!(io::read_text_fd(4, &mut buf), Err(io::Error::Os(errno::EINTR)));
    assert_eq!(io::remove_file("file"), Ok(()));
    assert_eq!(io::remove_file("missing"), Err(io::Error::Os(errno::ENOENT)));
    assert_eq!(io::remove_file("bad-status"), Err(io::Error::InvalidResult));
}


#[test]
fn positive_close_status_is_invalid_and_never_retried() {
    STATE.with_borrow_mut(|s| s.close_rc = 1);
    let f = io::File::open("file", 0).unwrap();
    assert_eq!(f.close(), Err(io::Error::InvalidResult));
    STATE.with_borrow(|s| assert_eq!(s.events, [7]));
}


#[test]
fn full_document_handles_short_io_and_closes_once() {
    use abi::sys::open_flags::*;
    let text = "Привет, Ёж!".as_bytes();
    STATE.with_borrow_mut(|s| s.input.extend(text));
    let mut buffer = [0; 64];
    let n = io::read_file_into("document", &mut buffer).unwrap();
    assert_eq!(&buffer[..n], text);
    io::write_file("document", text).unwrap();
    io::write_file("document", b"").unwrap();
    STATE.with_borrow(|s| {
        assert_eq!(s.output, text);
        assert_eq!(s.flags, [O_RDONLY, O_WRONLY | O_CREAT | O_TRUNC, O_WRONLY | O_CREAT | O_TRUNC]);
        assert_eq!(s.events, [8, 8, 8]);
    });
}

#[test]
fn document_errors_never_report_success_or_retry_close() {
    use io::Error;
    STATE.with_borrow_mut(|s| {
        s.input.extend(b"abcd");
        s.close_rc = -errno::EIO;
    });
    let mut b = [0; 3];
    assert_eq!(io::read_file_into("document", &mut b), Err(Error::Os(errno::EFBIG)));
    assert_eq!(io::read_file_into("document", &mut b), Err(Error::Os(errno::EIO)));
    assert_eq!(io::write_file("document", b"hi"), Err(Error::Os(errno::EIO)));
    STATE.with_borrow_mut(|s| s.write_rc = Some(0));
    assert_eq!(io::write_file("document", b"x"), Err(Error::WriteZero));
    STATE.with_borrow_mut(|s| s.write_rc = Some(-errno::EINTR));
    assert_eq!(io::write_file("document", b"x"), Err(Error::Os(errno::EINTR)));
    assert_eq!(io::write_file("missing", b"x"), Err(Error::Os(errno::ENOENT)));
    STATE.with_borrow(|s| {
        assert_eq!(s.events, [8; 5]);
        assert_eq!(s.output, b"hi");
    });
}

#[path = "fixtures/files.rs"]
mod files;
