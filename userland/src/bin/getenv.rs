#![no_std]
#![no_main]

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
            let child = userland::spawn("/bin/getenv.elf", "--wp113-child");
            if child <= 0 || !userland::wait(child).is_ok_and(|(_, code)| code == 0) { return 2; }
            let fork = userland::fork();
            if fork == 0 {
                if value() { let _ = userland::exec("/bin/getenv.elf", "--wp113-exec"); }
                return 2;
            }
            if fork <= 0 || !userland::wait(fork).is_ok_and(|(_, code)| code == 0) { return 2; }
            println!("WP113 ENV: INHERITED");
            0
        }
        name => {
            let mut out = [0; 1024];
            let n = userland::getenv(name, &mut out);
            if n < 0 {
                if n == -userland::errno::ENOENT { eprintln!("getenv: {} is not set", name); return 1; }
                eprintln!("getenv: {}", userland::error_text(n));
                return 2;
            }
            match core::str::from_utf8(&out[..n as usize]) {
                Ok(value) => { println!("{}", value); 0 }
                Err(_) => 2,
            }
        }
    }
}
