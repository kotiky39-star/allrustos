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

// A distinct scratch file; do not truncate a path that already exists.
const TTY_PATH: &str = "/wp122-in.txt";
const TTY_EXPECTED: &[u8] = "ПриветЁ OK\n".as_bytes();

fn tty_roundtrip() -> Result<(), i32> {
    println!("filetest tty: ready for PS/2 input");
    let mut input = [0u8; 64];
    let n = check("read keyboard stdin", userland::read(abi::sys::STDIN, &mut input))? as usize;
    if input.get(..n) != Some(TTY_EXPECTED) {
        println!("filetest tty: unexpected stdin bytes: {:?}", input.get(..n));
        return Err(1);
    }
    let existing = userland::open(TTY_PATH, O_RDONLY);
    if existing >= 0 {
        userland::close(existing as u64);
    }
    if existing != -abi::sys::errno::ENOENT {
        println!("filetest tty: refusing to write an existing or inaccessible scratch path");
        return Err(1);
    }
    let fd = check("create tty scratch file", userland::open(TTY_PATH, O_WRONLY | O_CREAT))? as u64;
    let write = userland::write(fd, &input[..n]);
    let close = userland::close(fd);
    let readback = (|| {
        if check("write tty bytes", write)? != n as i64 {
            println!("filetest tty: short write");
            return Err(1);
        }
        check("close tty writer", close)?;
        let fd = check("reopen tty scratch file", userland::open(TTY_PATH, O_RDONLY))? as u64;
        let mut bytes = [0u8; 64];
        let count = userland::read(fd, &mut bytes);
        let mut trailing = [0];
        let eof = userland::read(fd, &mut trailing);
        let close = userland::close(fd);
        let count = check("read tty file", count)? as usize;
        check("close tty reader", close)?;
        if bytes.get(..count) != Some(TTY_EXPECTED) || eof != 0 {
            println!("filetest tty: incorrect file bytes or EOF");
            return Err(1);
        }
        Ok(())
    })();
    let unlink = userland::unlink(TTY_PATH);
    readback?;
    check("unlink tty scratch file", unlink)?;
    println!("filetest tty: exact UTF-8 read-back OK ({} bytes plus EOF)", n);
    Ok(())
}

fn main(args: Args) -> i32 {
    if args.get(1) == Some("tty") {
        return tty_roundtrip().err().unwrap_or(0);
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
