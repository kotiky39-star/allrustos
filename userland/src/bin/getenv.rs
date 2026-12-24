#![no_std]
#![no_main]

extern crate alloc;

use userland::{Args, entry, eprintln, println};

entry!(main);

fn value() -> bool {
    let mut full = [0; 32];
    let mut tiny = [0xa5; 2];
    let name = "WP113_ENV";
    let expected = "QAH with spaces&".as_bytes();
    userland::getenv(name, &mut []) == expected.len() as i64
        && userland::getenv(name, &mut tiny) == -userland::errno::ENOSPC
        && tiny == [0xa5; 2]
        && userland::getenv(name, &mut full) == expected.len() as i64
        && &full[..expected.len()] == expected
        && userland::getenv("WP113_EMPTY", &mut full) == 0
}

fn main(args: Args) -> i32 {
    if args.count() != 2 {
        eprintln!("usage: getenv NAME");
        return 2;
    }
    let arg = args.get(1).unwrap_or("");
    match arg {
        "--wp113-child" | "--wp113-exec" => {
            if value() { 0 } else { 2 }
        }
        "--wp113-check" => {
            if !value() { return 2; }
            if !userland::process::spawn_wait("/bin/getenv.elf", "--wp113-child")
                .is_ok_and(|(_, status)| status.success()) { return 2; }
            let fork = userland::fork();
            if fork == 0 {
                if value() { let _ = userland::exec("/bin/getenv.elf", "--wp113-exec"); }
                return 2;
            }
            if fork <= 0 || !userland::process::wait_status(fork).is_ok_and(|(_, status)| status.success()) { return 2; }
            println!("WP113 ENV: INHERITED");
            0
        }
        name => match userland::env::var(name) {
            Ok(Some(value)) => { println!("{}", value); 0 }
            Ok(None) => { eprintln!("getenv: {} is not set", name); 1 }
            // Не-UTF-8 раньше молча давал код 2 — вывод не меняем.
            Err(userland::io::Error::InvalidUtf8) => 2,
            Err(error) => { eprintln!("getenv: {}", error); 2 }
        }
    }
}
