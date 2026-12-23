//! Хостовые проверки рабочего кода userland: вместо int 0x80 — контролируемые ответы ABI.
#![allow(dead_code)]
pub use abi::sys::errno;
#[path = "../../userland/src/io.rs"]
mod io;
#[path = "../../userland/src/text.rs"]
mod text;

use std::cell::RefCell;
#[derive(Default)]
struct State { close_rc: i64, events: Vec<u64> }
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
fn read(fd: u64, dest: &mut [u8]) -> i64 {
    match fd {
        1 => { dest[..3].copy_from_slice(b"ok\n"); 3 }
        2 => { dest[0] = 0xff; 1 }
        3 => 0,
        4 => -errno::EINTR,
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
fn write(_: u64, _: &[u8]) -> i64 { -errno::ENOSYS }
fn seek(_: u64, _: i64, _: u64) -> i64 { -errno::ENOSYS }
fn open(path: &str, _: u64) -> i64 { if path == "file" { 7 } else { -errno::ENOENT } }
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
