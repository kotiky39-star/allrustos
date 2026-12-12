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

fn main(args: Args) -> i32 {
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
