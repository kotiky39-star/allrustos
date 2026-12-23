//! WP11.6 first slice: ring-3 owner of kernel-launched desktop applications.
#![no_std]
#![no_main]

use core::fmt::{self, Write};
use userland::{Args, entry, errno};

entry!(main);

// Each short lifetime event is one write, with no allocation in the wait loop.
struct Line {
    buf: [u8; 112],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let dst = self
            .buf
            .get_mut(self.len..self.len + text.len())
            .ok_or(fmt::Error)?;
        dst.copy_from_slice(text.as_bytes());
        self.len += text.len();
        Ok(())
    }
}

fn log(args: fmt::Arguments<'_>) {
    let mut line = Line {
        buf: [0; 112],
        len: 0,
    };
    if line.write_fmt(args).is_ok() {
        let _ = userland::write(1, &line.buf[..line.len]);
    }
}

fn main(args: Args) -> i32 {
    // This is a usage check, not authority to become a reaper. Only the
    // kernel boot path can publish the owner under the scheduler lock.
    if args.count() != 2 || args.get(1) != Some("--desktop-reaper") {
        log(format_args!("init: desktop reaper is a boot task\n"));
        return 2;
    }
    let pid = userland::getpid();
    log(format_args!(
        "\nwp116-init: ready pid={} ppid={}\n",
        pid,
        userland::getppid()
    ));
    loop {
        match userland::wait(-1) {
            Ok((child, status)) => {
                log(format_args!(
                    "\nwp116-init: reaped init={} pid={} status={}\n",
                    pid, child, status
                ));
            }
            // Only the registered boot init can wait(-1) with zero
            // children. Running this ELF from the shell must not create
            // an idle polling loop or a second reaper.
            Err(e) if e == -errno::ECHILD => {
                log(format_args!(
                    "wp116-init: not the registered desktop reaper\n"
                ));
                return 1;
            }
            Err(e) if e == -errno::EINTR => userland::yield_now(),
            Err(e) => {
                log(format_args!("wp116-init: wait failed errno={}\n", e));
                return 1;
            }
        }
    }
}
