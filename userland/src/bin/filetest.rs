//! filetest — работа с FAT из ring 3: создание, запись, дозапись, seek, чтение, удаление.
#![no_std]
#![no_main]

use userland::open_flags::*;
use userland::{Args, entry, println};

entry!(main);

const PATH: &str = "/tmp_user.txt";
// Пробелы здесь значимы. Старое разбиение строки аргументов даст другой argc.
const CHILD: &str = "--wp114-child /docs/Ёж  тест.txt";

const FIRST: &[u8] = b"first line written from ring 3\n";
const SECOND: &[u8] = b"second line appended\n";

fn run() -> userland::io::Result<()> {
    use userland::io::{Error, File};

    userland::io::write_file(PATH, FIRST)?;
    println!("  wrote {} bytes to {}", FIRST.len(), PATH);

    let mut file = File::open(PATH, O_WRONLY | O_APPEND)?;
    file.write_all(SECOND)?;
    file.close()?;

    let mut file = File::open(PATH, O_RDONLY)?;
    let mut buf = [0u8; FIRST.len() + SECOND.len()];
    file.read_exact(&mut buf)?;
    if !buf.starts_with(FIRST) || !buf.ends_with(SECOND) || file.read(&mut [0])? != 0 {
        return Err(Error::Os(userland::errno::EIO));
    }
    let text = core::str::from_utf8(&buf).map_err(|_| Error::Os(userland::errno::EIO))?;
    println!("  read back {} bytes:", buf.len());
    for line in text.lines() {
        println!("    | {}", line);
    }
    let pos = file.seek(6, userland::seek::SEEK_SET)?;
    let mut sample = [0; 4];
    file.read_exact(&mut sample)?;
    if pos != 6 || sample != FIRST[6..10] {
        return Err(Error::Os(userland::errno::EIO));
    }
    let text = core::str::from_utf8(&sample).map_err(|_| Error::Os(userland::errno::EIO))?;
    println!("  after seek({}): \"{}\"", pos, text);
    file.close()?;

    let mut check = [0; FIRST.len() + SECOND.len()];
    let n = userland::io::read_file_into(PATH, &mut check)?;
    if n != buf.len()
        || check != buf
        || userland::io::read_file_into(PATH, &mut check[..n - 1])
            != Err(Error::Os(userland::errno::EFBIG))
    {
        return Err(Error::InvalidResult);
    }
    let entries = userland::directory::read_dir("/")?;
    if !entries
        .iter()
        .any(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&PATH[1..]) && e.size as usize == n)
    {
        return Err(Error::InvalidResult);
    }
    let pid = userland::spawn_arg("/bin/filetest.elf", CHILD)? as i64;
    if pid <= 0 || userland::wait(pid) != Ok((pid, 0)) {
        return Err(Error::InvalidResult);
    }
    println!("  full reads, directory and single UTF-8 argument: ok");
    Ok(())
}

fn main(args: Args) -> i32 {
    let keep = match args.operand() {
        Ok(Some(CHILD)) => return 0,
        Ok(Some("keep")) => true,
        Ok(None) => false,
        _ => {
            println!("usage: filetest [keep]");
            return 2;
        }
    };
    println!("filetest: FAT file operations from user mode");
    if let Err(error) = run() {
        println!("filetest: FAIL ({})", error);
        return 1;
    }
    if keep {
        println!("  keeping {} (use 'cat {}')", PATH, PATH);
    } else {
        if let Err(error) = userland::io::remove_file(PATH) {
            println!("  unlink: {}", error);
            return 1;
        }
        println!("  unlink: ok");
    }
    println!("filetest: OK");
    0
}
