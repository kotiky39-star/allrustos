//! greet — чтение строки со стандартного ввода (клавиатура через tty ядра).
#![no_std]
#![no_main]

use userland::{Args, entry, print, println};

entry!(main);

fn main(_args: Args) -> i32 {
    print!("What is your name? ");
    let mut buf = [0u8; 128];
    let n = userland::read(abi::sys::STDIN, &mut buf);
    if n <= 0 {
        println!();
        println!("(no input)");
        return 1;
    }
    let name = core::str::from_utf8(&buf[..n as usize]).unwrap_or("stranger").trim();
    if name.is_empty() {
        println!("Nice to meet you, stranger!");
    } else {
        println!("Nice to meet you, \x1b[1;33m{}\x1b[0m! (read {} bytes via sys_read)", name, n);
    }
    0
}
