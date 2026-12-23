//! WP13.1 profile: firmware-loaded console shell without native devices/storage.
pub const ENABLED: bool = cfg!(feature = "wp131-diskless");

/// Immutable build policy: nothing at runtime can enable excluded I/O.
pub const fn devices_allowed() -> bool {
    !ENABLED
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    Blank,
    Help,
    Status,
    Pwd,
    Echo(&'a str),
    Denied,
}

/// Fail closed before the ordinary shell can parse pipelines, redirection or ELF.
pub fn command(line: &str) -> Command<'_> {
    let line = line.trim_ascii();
    if line.is_empty() {
        return Command::Blank;
    }
    if !line.bytes().all(|c| {
        (c.is_ascii_graphic() || c == b' ')
            && !matches!(
                c,
                b'<' | b'>' | b'&' | b'|' | b';' | b'`' | b'\\' | b'"' | b'\''
            )
    }) {
        return Command::Denied;
    }
    match line {
        "help" | "?" => Command::Help,
        "status" => Command::Status,
        "pwd" => Command::Pwd,
        "echo" => Command::Echo(""),
        _ => line
            .strip_prefix("echo ")
            .map(|s| Command::Echo(s.trim_ascii_start()))
            .unwrap_or(Command::Denied),
    }
}

/// Uses the existing console's pre-compositor GOP mirror and existing keyboard/COM.
/// Does not create desktop tasks, discover PCI devices, or start APs.
pub fn run(graphics: bool) -> ! {
    crate::println!(
        "[WP13.1] DISKLESS SHELL policy: storage=off network=off raw-dump=off modules=off ring3=off AP=off"
    );
    let uart = crate::serial::present();
    crate::println!(
        "[WP13.1] GOP console={} UART scratch-probe={}",
        graphics,
        uart
    );
    if !graphics && !uart {
        crate::arch::cpu::halt_forever();
    }
    crate::scheduler::init();
    let shell = crate::scheduler::spawn_kernel("shell", crate::shell::shell_main, 0)
        .expect("cannot start diskless shell");
    crate::process::set_shell_pid(shell);
    crate::arch::cpu::enable_interrupts();
    loop {
        crate::scheduler::schedule();
        crate::arch::cpu::enable_and_hlt();
    }
}
