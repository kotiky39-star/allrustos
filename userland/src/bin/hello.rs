//! hello — демонстрация ring 3: CPL, аргументы, файловый ввод через syscalls,
//! fork + wait, локальное хранилище потока (FS base), uptime.
#![no_std]
#![no_main]

extern crate alloc;

use userland::{Args, entry, println};

entry!(main);

/// Блок «локального хранилища потока»: первое слово — указатель на себя (как в ELF TLS).
#[repr(C, align(16))]
struct TlsBlock {
    self_ptr: u64,
    value: u64,
}

static mut TLS: TlsBlock = TlsBlock { self_ptr: 0, value: 0 };

fn main(args: Args) -> i32 {
    println!("\x1b[1;32mHello from user space!\x1b[0m");
    // Отдельный режим для проверки ABI. При успешном exec мы попадаем
    // в новый образ с тем же PID и новым списком аргументов.
    if args.get(1) == Some("abi") {
        userland::yield_now();
        if userland::kill(i64::from(u32::MAX)) != -userland::errno::ESRCH
            || userland::connect(0, 0) != -userland::errno::EBADF
        {
            println!("ABI: FAIL (errno)");
            return 1;
        }
        let pid = alloc::format!("after-exec {}", userland::getpid());
        let err = userland::exec("/bin/hello.elf", &pid);
        println!("ABI: FAIL (exec: {})", err);
        return 1;
    }
    if args.get(1) == Some("after-exec") {
        if args.decimal_u64(2) != Ok(userland::getpid() as u64)
            || userland::notify("ABI: ALL OK") != 0
        {
            println!("ABI: FAIL (pid/notify)");
            return 1;
        }
        return 0;
    }
    let cs: u16;
    // SAFETY: чтение селектора CS разрешено в ring 3.
    unsafe { core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags)) };
    println!("  pid {} (parent {}), CS = {:#x} -> CPL {}", userland::getpid(), userland::getppid(), cs, cs & 3);
    print_args(args);

    // Файл с диска через open/read/close.
    match userland::io::File::open("/hello.txt", userland::open_flags::O_RDONLY) {
        Ok(mut file) => {
            let mut buf = [0; 256];
            match file.read(&mut buf) {
                Ok(0) => {}
                Ok(n) => {
                    let text = core::str::from_utf8(&buf[..n]).unwrap_or("<binary>");
                    println!("  /hello.txt ({} bytes): {}", n, text.trim_end());
                }
                Err(error) => println!("  read(/hello.txt) failed: {}", error),
            }
            if let Err(error) = file.close() {
                println!("  close(/hello.txt) failed: {}", error);
            }
        }
        Err(error) => println!("  open(/hello.txt) failed: {}", error),
    }

    // TLS: база FS указывает на собственный блок процесса.
    let tls = &raw mut TLS;
    // SAFETY: однопоточная программа; блок статический и живёт всё время работы.
    unsafe {
        (*tls).self_ptr = tls as u64;
        (*tls).value = 42;
    }
    userland::set_tls(tls as u64);
    println!("  TLS: fs:[0] = {:#x} (block at {:#x})", userland::tls_self(), tls as u64);

    // fork: потомок получает копию адресного пространства.
    let pid = userland::fork();
    if pid == 0 {
        // SAFETY: в потомке своя копия статической памяти.
        unsafe { (*tls).value = 7 };
        println!("  [child] pid {}: my TLS value is 7, sleeping 100 ms...", userland::getpid());
        userland::sleep_ms(100);
        userland::exit(7);
    } else if pid > 0 {
        match userland::wait(pid) {
            Ok((child, status)) => {
                // SAFETY: чтение собственной статической памяти.
                let value = unsafe { (*tls).value };
                println!("  [parent] child {} exited with {}, my TLS value is still {}", child, status, value);
            }
            Err(e) => println!("  wait failed: {}", userland::error_text(e)),
        }
    } else {
        println!("  fork failed: {}", userland::error_text(pid));
    }
    println!("  uptime: {} ms. Bye!", userland::uptime_ms());
    0
}

fn print_args(args: Args) {
    userland::print!("  argc = {}, argv =", args.count());
    for arg in args {
        userland::print!(" \"{}\"", arg);
    }
    println!();
}
