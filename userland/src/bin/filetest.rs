//! filetest — работа с FAT из ring 3: создание, запись, дозапись, seek, чтение, удаление.
#![no_std]
#![no_main]

use userland::open_flags::*;
use userland::{Args, entry, println};

entry!(main);

const PATH: &str = "/tmp_user.txt";

fn check(what: &str, r: i64) -> Result<i64, i32> {
    if r < 0 {
        println!("  {} failed: {}", what, userland::error_text(r));
        Err(1)
    } else {
        Ok(r)
    }
}

fn run() -> Result<(), i32> {
    let fd = check("open(O_CREAT|O_TRUNC)", userland::open(PATH, O_WRONLY | O_CREAT | O_TRUNC))? as u64;
    let n = check("write", userland::write(fd, b"first line written from ring 3\n"))?;
    println!("  wrote {} bytes to {}", n, PATH);
    userland::close(fd);

    let fd = check("open(O_APPEND)", userland::open(PATH, O_WRONLY | O_APPEND))? as u64;
    check("write", userland::write(fd, b"second line appended\n"))?;
    userland::close(fd);

    let fd = check("open(O_RDONLY)", userland::open(PATH, O_RDONLY))? as u64;
    let mut buf = [0u8; 128];
    let n = check("read", userland::read(fd, &mut buf))? as usize;
    println!("  read back {} bytes:", n);
    for line in core::str::from_utf8(&buf[..n]).unwrap_or("").lines() {
        println!("    | {}", line);
    }
    let pos = check("seek", userland::seek(fd, 6, userland::seek::SEEK_SET))?;
    let n = check("read", userland::read(fd, &mut buf[..4]))? as usize;
    println!("  after seek({}): \"{}\"", pos, core::str::from_utf8(&buf[..n]).unwrap_or("?"));
    userland::close(fd);

    Ok(())
}

// Host qualification sends an unpredictable suffix through physical PS/2
// input. This probe knows the scratch pathname, not the expected content.
fn tty_roundtrip(path: &str) -> Result<(), i32> {
    let Some(token) = path.strip_prefix("/wp122-").and_then(|s| s.strip_suffix(".txt")) else {
        return Err(1);
    };
    if token.len() != 8 || !token.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(1); }
    let existing = userland::open(path, O_RDONLY);
    if existing >= 0 { userland::close(existing as u64); }
    if existing != -abi::sys::errno::ENOENT {
        println!("filetest tty: refusing an existing or inaccessible scratch path");
        return Err(1);
    }
    println!("filetest tty: ready for PS/2 input");
    let mut input = [0u8; 128];
    let n = check("read keyboard stdin", userland::read(abi::sys::STDIN, &mut input))? as usize;
    let Some(bytes) = input.get(..n) else { return Err(1); };
    if bytes.last() != Some(&b'\n') || core::str::from_utf8(bytes).is_err() {
        println!("filetest tty: invalid UTF-8 input or incomplete line");
        return Err(1);
    }
    let fd = check("create tty scratch file", userland::open(path, O_WRONLY | O_CREAT))? as u64;
    let wrote = userland::write(fd, bytes);
    let closed = userland::close(fd);
    check("close tty writer", closed)?;
    if check("write tty bytes", wrote)? != n as i64 { return Err(1); }
    let fd = check("reopen tty scratch file", userland::open(path, O_RDONLY))? as u64;
    let mut got = [0u8; 128];
    let mut at = 0;
    let result = loop {
        if at == n { break Ok(()); }
        let count = userland::read(fd, &mut got[at..n]);
        if count <= 0 || count as usize > n - at { break Err(1); }
        at += count as usize;
    };
    let eof = userland::read(fd, &mut [0u8; 1]);
    check("close tty reader", userland::close(fd))?;
    result?;
    if &got[..n] != bytes || eof != 0 { return Err(1); }
    // Leave the test file for independent host-side FAT inspection.
    println!("filetest tty: persisted {} bytes plus EOF in {}", n, path);
    Ok(())
}

fn main(args: Args) -> i32 {
    if args.get(1) == Some("tty") {
        return args.get(2).map_or(1, |path| tty_roundtrip(path).err().unwrap_or(0));
    }
    println!("filetest: FAT file operations from user mode");
    if let Err(code) = run() {
        return code;
    }
    if args.get(1) == Some("keep") {
        println!("  keeping {} (use 'cat {}')", PATH, PATH);
    } else {
        let r = userland::unlink(PATH);
        println!("  unlink: {}", if r == 0 { "ok" } else { userland::error_text(r) });
    }
    println!("filetest: OK");
    0
}
