//! greet — чтение строки со стандартного ввода (клавиатура через tty ядра).
#![no_std]
#![no_main]

use userland::{Args, entry, print, println};

entry!(main);

fn main(_args: Args) -> i32 {
    print!("What is your name? ");
    let mut buf = [0u8; 128];
    let text = match userland::io::read_text_fd(abi::sys::STDIN, &mut buf) {
        Ok("") => {
            println!();
            println!("(no input)");
            return 1;
        }
        Ok(text) => text,
        Err(error) => {
            println!();
            println!("greet: input failed: {}", error);
            return 1;
        }
    };
    let n = text.len();
    let name = text.trim();
    if name.is_empty() {
        println!("Nice to meet you, stranger!");
    } else {
        println!("Nice to meet you, \x1b[1;33m{}\x1b[0m! (read {} bytes via sys_read)", name, n);
    }
    0
}
