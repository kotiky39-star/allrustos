//! Оболочка COS — задача ядра с PID 1.
//!
//! * редактор строки: ←/→, Home/End, Backspace/Delete, история ↑/↓,
//!   автодополнение Tab (команды, программы из /bin, пути), Ctrl+C/L/U/A/E;
//! * разбор: кавычки "..." и '...', экранирование `\`, фоновый запуск `&`,
//!   перенаправление вывода встроенных команд `>` и `>>` в файл;
//! * встроенные команды (help — полный список) и запуск ELF-программ в ring 3
//!   из текущего каталога и /bin (расширение .elf можно не писать);
//! * программа переднего плана получает клавиатуру, Ctrl+C и Ctrl+Z
//!   (WP11.3.3: SIGTSTP, остановленная программа становится заданием
//!   `jobs`/`fg`/`bg`; 15.5 строка 6: каждое задание — собственная группа
//!   процессов, конвейер — одна группа, Ctrl+C/Z и fg/bg действуют на всю
//!   группу, у приглашения передний план — сама оболочка), оболочка ждёт
//!   её через `waitpid(WUNTRACED)`;
//!   коды фоновых процессов собираются перед каждым приглашением.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::Ordering;

use abi::sys::errno;

use crate::arch::{cpu, percpu};
use crate::keyboard::{self, Key, line::{ShellLine, common_prefix}};
use crate::scheduler::{self, Pid, TaskKind};
use crate::shell_jobs::{Jobs, StartError, State as JobState};
use crate::{acpi, console, desktop, interrupts, memory, process, rtc, time, tty, vfs};

const HISTORY_MAX: usize = 32;

/// Встроенные команды и их описание (для help и автодополнения).
const COMMANDS: &[(&str, &str)] = &[
    ("help", "show this help"),
    ("echo", "echo <text...>: print text"),
    ("ls", "ls [path...]: list a directory"),
    ("cat", "cat <file...>: print files"),
    ("write", "write <file> <text...>: create/overwrite a file"),
    ("append", "append <file> <text...>: append a line to a file"),
    ("touch", "touch <file...>: create empty files"),
    ("rm", "rm <path...>: remove files or empty directories"),
    ("mkdir", "mkdir <dir...>: create directories"),
    ("cd", "cd [dir]: change directory"),
    ("pwd", "print the current directory"),
    ("export", "export NAME=VALUE to new processes"),
    ("unset", "remove variable from future children"),
    ("env", "list exported variables"),
    ("hexdump", "hexdump <file> [bytes]: hex view of a file"),
    ("df", "file system usage"),
    ("sync", "flush cached writes to disk"),
    ("fsck", "fsck [mountpoint]: check and repair the root or a mounted volume"),
    ("mount", "mount [ram <dir>]: list mounts or mount a fresh RAM FAT16 volume"),
    ("umount", "umount <dir>: safely unmount a mounted volume (EBUSY while open)"),
    ("clear", "clear the screen"),
    ("uptime", "time since boot and CPU load"),
    ("date", "current date and time (RTC)"),
    ("meminfo", "physical memory and kernel heap"),
    ("kaslr", "kaslr: kernel base, slide and KASLR plan (WP10.3.1 measurement)"),
    ("sysinfo", "system snapshot in a window"),
    ("screenshot", "save the screen to a BMP file"),
    ("mouse", "mouse <50..400>: pointer sensitivity in percent"),
    ("theme", "theme <dark|light>: switch Orbita theme (diagnostic)"),
    ("accent", "accent <aurora|ochre|indigo|magenta>: switch Orbita accent"),
    ("notes", "open notes window (text editor demo)"),
    ("ps", "list tasks and processes"),
    ("id", "show uid/gid of the shell (WP10.6.1)"),
    ("whoami", "show the current user name (WP10.6.1)"),
    ("permstat", "permstat [path]: stored file owner/mode from the perm db (WP10.6.3)"),
    ("jobs", "list shell background jobs; jobs -c clears completed"),
    ("fg", "fg [%n]: continue a job in the foreground and wait for it"),
    ("bg", "bg [%n]: continue a stopped job in the background"),
    ("kill", "kill [-SIG] <pid|-pgid|%n...>: send a signal (default KILL; STOP/CONT/TSTP/TTIN/TTOU/TERM/INT/USR1/USR2)"),
    ("run", "run <program> [args]: start an ELF program"),
    ("sleep", "sleep <ms>: pause the shell"),
    #[cfg(feature="wp87-witness")]
    ("pmsleepcheck", "pmsleepcheck <slot> <ticket>: measure SYS_SLEEP"),
    #[cfg(feature="wp87-witness")]
    ("idleirqcheck", "idleirqcheck <slot> <ticket>: inspect idle AP"),
    ("cpuinfo", "CPU, APIC, timer and interrupt counters"),
    ("colors", "ANSI color test"),
    ("wp86check", "verify a real pinned task on every online CPU"),
    ("demo", "one kernel thread per online CPU (at least three): yield, sleep, preemption"),
    ("history", "command history"),
    ("net", "net [stop|start|restart]: network MAC, IP, gateway, counters; stop/start builtin e1000 (WP9.6.2)"),
    ("ping", "ping [ip]: ICMP echo (default gateway)"),
    ("ping6", "ping6 [addr]: ICMPv6 echo (default gateway fec0::2)"),
    ("affinity", "affinity [pid [mask]]: show/set allowed CPUs"),
    ("lockbench", "lockbench: MCS vs ticket lock under load"),
    ("irq", "irq [set <ahci|e1000|xhci|irqN> <cpu>|balance]: IRQ routing, retarget, balance"),
    ("usb", "usb [ls [path]|cat <path>]: xHCI status; read-only FAT on USB mass storage (WP13.2)"),
    ("liveram", "liveram: Live/RAM zero-write barrier status (WP13.1)"),
    ("boot-status", "boot-status: A/B boot control state (WP16.4)"),
    ("trust-status", "trust-status: TLS trust roots/time/entropy state, no secrets (WP16.5.4)"),
    ("boot-stage", "boot-stage <A|B> [tries]: arm candidate for trial boots (WP16.4)"),
    ("boot-confirm", "boot-confirm: confirm pending slot after health checks (WP16.4)"),
    ("boot-rollback", "boot-rollback: return to last known-good slot (WP16.4)"),
    ("acpi", "acpi: AML namespace, _S5/_PTS, SCI and power button (WP13.3)"),
    ("nslookup", "nslookup [-6] <name> [server [port]]: resolve A/AAAA via DNS (default: DHCP servers, fallback+cache)"),
    ("insmod", "insmod <file.ko>: load a kernel module"),
    ("rmmod", "rmmod <name>: unload a kernel module (frees pages and tables)"),
    ("lsmod", "list loaded kernel modules"),
    ("modcall", "modcall <module> <symbol>: call a u64 fn() exported by a module"),
    ("modabi", "modabi: supported kernel-module ABI version and symbol set (docs/module-abi.md)"),
    ("modsig", "modsig [keys|journal|mode warn|enforce]: module signature policy, trusted keys, decision journal (WP10.4)"),
    ("modsym", "modsym <module> <symbol>: address of a module export and its symbolized form"),
    ("livepatch", "livepatch [status|test|apply <module>|apply <fn> <mod>:<sym>|revert <fn>|stacks <fn|module>|sleep-spawn|sleep-call|sleep-wake|sleep-kill]: hot-swap kernel code (ABI-checked, WP9.2; sleeper bench WP9.3.1; stack scanner WP9.3.2; drain WP9.3.3; hardening WP9.3.4)"),
    ("kexec", "kexec --check <path>: validate a kernel image; kexec --stage <path>: build transition staging and roll it back, no transition (WP9.7.1/9.7.2)"),
    ("crash", "crash <bp|ud|pf|df|panic|hang-ap|stack-smash|marker>: exception/panic; hang-ap arms an IF=0 test; marker arms a heap page for dumpcat mem"),
    ("dumpcat", "dumpcat [clear|mem <phys> [len]]: show (or clear) the crash dump; mem reads saved RAM by physical address"),
    ("diskbench", "read 512 KiB with multi-sector commands and 64 KiB sector by sector"),
    ("storage", "storage [test|check]: diag/counters; test = 1 MiB file, flush, cold raw read, out-of-range errors; check after cold reboot (15.5 row12)"),
    ("ktest", "ktest [name|all]: run kernel self-tests"),
    ("uname", "system information"),
    ("reboot", "restart the machine"),
    ("shutdown", "power off (ACPI S5)"),
];

/// Состояние оболочки.
struct Shell {
    cwd: String,
    history: Vec<String>,
    capture: Option<String>,
    jobs: Jobs,
}

macro_rules! out {
    ($sh:expr, $($arg:tt)*) => { $sh.emit(format_args!($($arg)*)) };
}

macro_rules! outln {
    ($sh:expr) => { $sh.emit(format_args!("\n")) };
    ($sh:expr, $($arg:tt)*) => { $sh.emit(format_args!("{}\n", format_args!($($arg)*))) };
}

fn err(args: fmt::Arguments) {
    console::print_fmt(format_args!("\x1b[31m{}\x1b[0m\n", args));
}

macro_rules! errln {
    ($($arg:tt)*) => { err(format_args!($($arg)*)) };
}

// Only a confirmed close can announce or execute a terminal action.
fn power_transition(label: &str, announced: &str, action: fn() -> !) {
    match vfs::shutdown() {
        Ok(()) => {
            crate::println!("{}", announced);
            action();
        }
        Err(error) => errln!("{label} cancelled: {error}"),
    }
}

fn parse_number(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn format_duration(ms: u64) -> String {
    let s = ms / 1000;
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// Бесконечная рекурсия с большим кадром: упирается в guard-страницу стека.
/// Рекурсия намеренная — это тест double fault на IST-стеке.
#[allow(unconditional_recursion)]
#[inline(never)]
fn overflow_stack(depth: u64) -> u64 {
    let mut frame = [0u8; 512];
    frame[0] = depth as u8;
    core::hint::black_box(&mut frame);
    overflow_stack(depth + 1) + u64::from(core::hint::black_box(frame[0]))
}

extern "C" fn overflow_thread(_arg: u64) {
    core::hint::black_box(overflow_stack(0));
}

/// После Z используем порядковые номера, чтобы не печатать знаки пунктуации.
fn demo_label(index: u64) -> String {
    if index < 26 {
        format!("{}", (b'A' + index as u8) as char)
    } else {
        format!("{}", index + 1)
    }
}

/// Тело демо-потока ядра: A уступает добровольно, B спит, остальные вытесняются таймером.
extern "C" fn demo_thread(arg: u64) {
    let label = demo_label(arg);
    for step in 1..=4 {
        crate::println!(
            "  [thread {} pid {} cpu {}] step {} at tick {}",
            label,
            scheduler::current_pid(),
            percpu::current().cpu_id,
            step,
            time::ticks()
        );
        match arg {
            0 => scheduler::yield_now(),
            1 => time::sleep_ms(40),
            _ => {
                let until = time::ticks() + 4;
                while time::ticks() < until {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

/// Mix enough independent input to exercise a real scheduled kernel task, not
/// just a per-CPU boot marker. Host oracle reproduces both rounds.
fn wp86_round(mut v: u64, round: u64) -> u64 {
    for k in 0..128u64 {
        v = (v ^ k.wrapping_add(round * 131)).rotate_left(17);
        v = v.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(0xd1b5_4a32_d192_ed03);
    }
    v
}

extern "C" fn wp86_worker(arg: u64) {
    let slot = arg as u32;
    let seed = (arg >> 32) as u32;
    let first = percpu::current().cpu_id;
    let hw1 = crate::interrupts::apic::id();
    let pid = scheduler::current_pid();
    let value = wp86_round(core::hint::black_box(arg), 0);
    scheduler::yield_now();
    let second = percpu::current().cpu_id;
    let hw2 = crate::interrupts::apic::id();
    let result = wp86_round(core::hint::black_box(value), 1);
    crate::serial_println!(
        "WP86 WORK seed={} slot={} before={} after={} hw_before={} hw_after={} pid={} result={:016x}",
        seed, slot, first, second, hw1, hw2, pid, result
    );
}

/// WP8.3: нагрузочный замер MCS-замка против ticket-замка (`lockbench`).
static BENCH_MCS: crate::sync::SpinLock<u64> = crate::sync::SpinLock::new("bench-mcs", 0);
static BENCH_TICKET: crate::sync::TicketLock = crate::sync::TicketLock::new();
static BENCH_TICKET_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Критических секций на поток.
const BENCH_ITERS: u64 = 50_000;

extern "C" fn bench_mcs_thread(_arg: u64) {
    for _ in 0..BENCH_ITERS {
        let mut g = BENCH_MCS.lock();
        *g += 1;
    }
}

extern "C" fn bench_ticket_thread(_arg: u64) {
    for _ in 0..BENCH_ITERS {
        // Прерывания запрещены так же, как их запрещает SpinLock.
        let irq = cpu::irq_save();
        BENCH_TICKET.lock();
        BENCH_TICKET_COUNT.fetch_add(1, Ordering::Relaxed);
        BENCH_TICKET.unlock();
        cpu::irq_restore(irq);
    }
}

impl Shell {
    fn new() -> Self {
        Shell { cwd: String::from("/"), history: Vec::new(), capture: None, jobs: Jobs::new() }
    }

    /// Вывод команды: в консоль или в буфер перенаправления.
    fn emit(&mut self, args: fmt::Arguments) {
        match self.capture.as_mut() {
            Some(buf) => {
                let _ = buf.write_fmt(args);
            }
            None => console::print_fmt(args),
        }
    }

    /// ANSI-цвет только при выводе на экран.
    fn color(&self, code: &'static str) -> &'static str {
        if self.capture.is_some() { "" } else { code }
    }

    fn prompt(&self) {
        crate::print!("\x1b[1;32mqah\x1b[0m:\x1b[1;34m{}\x1b[0m$ ", self.cwd);
    }

    // ------------------------------------------------------------------
    // Редактор строки.
    // ------------------------------------------------------------------

    /// Читает строку; None — ввод отменён Ctrl+C.
    fn read_line(&mut self) -> Option<String> {
        let mut line = ShellLine::default();
        let mut hist = self.history.len();
        let mut draft = String::new();
        loop {
            match keyboard::read_key().key {
                Key::Enter => {
                    crate::print!("\n");
                    break;
                }
                Key::Char('\x03') => {
                    crate::print!("^C\n");
                    return None;
                }
                Key::Char('\x0c') => {
                    console::clear();
                    self.prompt();
                    line.redraw(console::print_fmt);
                }
                Key::Up if hist > 0 => {
                    if hist == self.history.len() {
                        draft = String::from(line.text());
                    }
                    hist -= 1;
                    line.replace(&self.history[hist], console::print_fmt);
                }
                Key::Down if hist < self.history.len() => {
                    hist += 1;
                    line.replace(self.history.get(hist).unwrap_or(&draft), console::print_fmt);
                }
                Key::Tab => self.complete(&mut line),
                key => line.edit(key, console::print_fmt),
            }
        }
        let line = line.finish();
        let trimmed = line.trim();
        if !trimmed.is_empty() && self.history.last().map(|s| s.as_str()) != Some(trimmed) {
            if self.history.len() == HISTORY_MAX {
                self.history.remove(0);
            }
            self.history.push(String::from(trimmed));
        }
        Some(line)
    }

    /// Автодополнение слова под курсором.
    fn complete(&mut self, line: &mut ShellLine) {
        let prefix = line.before();
        let start = prefix.rfind(' ').map_or(0, |p| p + 1);
        let word = &prefix[start..];
        let first_word = prefix[..start].trim().is_empty();
        let mut candidates: Vec<String> = Vec::new();
        let (dir_part, name_part) = match word.rfind('/') {
            Some(p) => (String::from(&word[..=p]), String::from(&word[p + 1..])),
            None => (String::new(), String::from(word)),
        };
        if first_word && dir_part.is_empty() {
            for (name, _) in COMMANDS {
                if name.starts_with(name_part.as_str()) {
                    candidates.push(format!("{} ", name));
                }
            }
            if let Ok(entries) = vfs::list("/", "/bin") {
                for e in entries {
                    let name = process::program_name(&e.name);
                    if !e.is_dir() && name.starts_with(name_part.as_str()) && !candidates.iter().any(|c| c.trim_end() == name) {
                        candidates.push(format!("{} ", name));
                    }
                }
            }
        }
        let dir = if dir_part.is_empty() { String::from(".") } else { dir_part.clone() };
        if let Ok(entries) = vfs::list(&self.cwd, &dir) {
            for e in entries {
                if e.name.starts_with(name_part.as_str()) {
                    candidates.push(if e.is_dir() { format!("{}/", e.name) } else { format!("{} ", e.name) });
                }
            }
        }
        if candidates.is_empty() {
            return;
        }
        let mut common = candidates[0].as_str();
        for candidate in &candidates[1..] {
            common = common_prefix(common, candidate);
        }
        if candidates.len() > 1 {
            common = common.trim_end_matches([' ', '/']);
        }
        if common.len() > name_part.len() {
            line.insert(&common[name_part.len()..], console::print_fmt);
        } else if candidates.len() > 1 {
            crate::print!("\n");
            for c in &candidates {
                crate::print!("{}  ", c.trim_end());
            }
            crate::print!("\n");
            self.prompt();
            line.redraw(console::print_fmt);
        }
    }

    // ------------------------------------------------------------------
    // Выполнение.
    // ------------------------------------------------------------------

    fn reap_background(&mut self) {
        while let Some((pid, code)) = process::try_wait() {
            self.jobs.reaped(pid, code);
            crate::println!("\x1b[2m[{}] done, exit code {}\x1b[0m", pid, code);
        }
    }

    fn execute(&mut self, line: &str) {
        use crate::shell_syntax::Command;
        // Hold one immutable environment snapshot, never the scheduler lock,
        // while expanding both standalone commands and every pipeline stage.
        let env = scheduler::with_current(|task| task.env.clone());
        let (tokens, redirect, background) = match crate::shell_syntax::parse(line, &env) {
            Ok(Command::Empty) => return,
            Ok(Command::Pipeline(stages)) => return self.run_pipeline(stages),
            Ok(Command::Simple { argv, redirect, background }) => (argv, redirect, background),
            Err(e) => return errln!("shell: {}", e),
        };
        let cmd = tokens[0].as_str();
        let args: Vec<&str> = tokens[1..].iter().map(String::as_str).collect();
        if cmd == "run" {
            if redirect.is_some() {
                return errln!("shell: output redirection works for built-in commands only");
            }
            match args.split_first() {
                Some((prog, rest)) => self.run_program(prog, rest, background),
                None => errln!("usage: run <program> [args]"),
            }
            return;
        }
        if redirect.is_some() {
            self.capture = Some(String::new());
        }
        let builtin = self.builtin(cmd, &args);
        let captured = self.capture.take();
        if let (Some(output), Some(text)) = (redirect, captured) {
            if !builtin {
                errln!("shell: output redirection works for built-in commands only");
            } else if let Err(e) = vfs::write_file(&self.cwd, &output.filename, text.as_bytes(), output.append) {
                errln!("shell: {}: {}", output.filename, errno::describe(e));
            }
        } else if !builtin {
            self.run_program(cmd, &args, background);
        }
    }

    /// Ищет программу: путь как есть, с `.elf`, затем в /bin.
    fn find_program(&self, name: &str) -> Option<String> {
        let mut candidates = vec![vfs::resolve(&self.cwd, name), vfs::resolve(&self.cwd, &format!("{}.elf", name))];
        if !name.contains('/') {
            candidates.push(format!("/bin/{}", name));
            candidates.push(format!("/bin/{}.elf", name));
        }
        candidates.into_iter().find(|p| vfs::stat("/", p).is_ok_and(|e| !e.is_dir()))
    }

    fn run_pipeline(&mut self, stages: Vec<Vec<String>>) {
        // Resolve every stage before any stage may start. Pipeline commands are ring-3
        // executables; an ordinary standalone ls still uses the existing builtin.
        let mut commands = Vec::with_capacity(stages.len());
        for mut args in stages {
            let Some(path) = self.find_program(&args[0]) else {
                return errln!("{}: executable not found for pipeline", args[0]);
            };
            args[0] = process::program_name(&path);
            commands.push((path, args));
        }
        let mut output = None;
        let mut pids = Vec::with_capacity(commands.len());
        // WP11.3.3: место в таблице заданий резервируем до запуска: Ctrl+Z
        // остановит всю группу конвейера (15.5 строка 6), и shell
        // зарегистрирует первую стадию как stopped job вместо зависания
        // в wait; fg продолжит группу целиком.
        let can_register = self.jobs.reserve_start().is_ok();
        tty::flush();
        // 15.5 строка 6: весь конвейер — одна группа процессов. Потребители
        // стартуют первыми, поэтому группу создаёт последняя стадия
        // (Some(0) — собственная), остальные присоединяются к ней;
        // представитель переднего плана — первая стадия.
        let mut job_pgid: Option<Pid> = None;
        // Start consumers first. Each endpoint moves straight into its owner's
        // descriptor table: the shell never retains a spare writer that hides EOF.
        for (index, (path, args)) in commands.into_iter().enumerate().rev() {
            let mut files = vfs::FileTable::new_std();
            if let Some(end) = output.take() {
                files.set(1, vfs::Handle::Pipe(end)).expect("stdout slot");
            }
            if index != 0 {
                let (read, write) = crate::pipe::create();
                files.set(0, vfs::Handle::Pipe(read)).expect("stdin slot");
                output = Some(write);
            }
            let pgid = match job_pgid { None => Some(0), Some(g) => Some(g) };
            match process::spawn_with_files(&path, &args, &self.cwd, files, index == 0, pgid) {
                Ok(pid) => {
                    if job_pgid.is_none() {
                        job_pgid = Some(pid);
                    }
                    pids.push((pid, args[0].clone()));
                }
                Err(e) => {
                    drop(output);
                    for &(pid, _) in &pids {
                        let _ = process::kill(pid);
                    }
                    for (pid, _) in pids {
                        let _ = process::wait(Some(pid));
                    }
                    return errln!("{}: {}", args[0], errno::describe(e));
                }
            }
        }
        for (pid, name) in pids.into_iter().rev() {
            if self.wait_foreground(pid, &name, can_register) {
                // Стадия остановлена и зарегистрирована заданием: приглашение
                // возвращается, остальные стадии доживут в фоне.
                return;
            }
        }
    }

    /// WP11.3.3: ожидание foreground-задачи через `waitpid(WUNTRACED)`.
    /// Выход печатается как раньше; остановка (Ctrl+Z → SIGTSTP или внешний
    /// SIGSTOP) регистрирует задачу заданием `jobs` и возвращает `true` —
    /// shell снова показывает приглашение, `fg`/`bg` продолжают задачу.
    /// `can_register` — место в таблице заданий зарезервировано до запуска
    /// (`reserve_start`); без места задача всё равно останавливается, но
    /// продолжить её можно только `kill -CONT <pid>`, о чём печатается.
    /// Продолжение извне (WCONTINUED) ожидание не прерывает.
    fn wait_foreground(&mut self, pid: Pid, name: &str, can_register: bool) -> bool {
        let result = loop {
            match process::waitpid(scheduler::WaitFilter::Pid(pid),
                abi::sys::wait::WUNTRACED | abi::sys::wait::WCONTINUED) {
                Ok(Some((_, status))) if abi::sys::wait::wifcontinued(status) => continue,
                other => break other,
            }
        };
        // У приглашения передний план — сама оболочка (15.5 строка 6):
        // фоновое чтение tty получит SIGTTIN, а не ввод shell.
        scheduler::set_foreground(scheduler::current_pid());
        match result {
            Ok(Some((_, status))) if abi::sys::wait::wifstopped(status) => {
                let sig = abi::sys::wait::wstopsig(status);
                if can_register {
                    let id = self.jobs.started(pid, String::from(name));
                    crate::println!("[%{}] {} stopped (signal {})", id, name, sig);
                } else {
                    crate::println!("[{}] {} stopped (signal {}); jobs table full, resume with 'kill -CONT {}'",
                        pid, name, sig, pid);
                }
                true
            }
            Ok(Some((_, status))) => {
                match abi::sys::wait::wexitstatus(status) {
                    0 | abi::sys::EXIT_INTERRUPTED => {}
                    code => crate::println!("\x1b[2m[exit code {}]\x1b[0m", code),
                }
                false
            }
            Ok(None) => {
                errln!("wait: no wait event");
                false
            }
            Err(e) => {
                errln!("wait: {}", errno::describe(e));
                false
            }
        }
    }

    fn run_program(&mut self, name: &str, args: &[&str], background: bool) {
        let Some(path) = self.find_program(name) else {
            return errln!("{}: command not found (try 'help' or 'ls /bin')", name);
        };
        // WP11.3.3: место в таблице заданий нужно и foreground-программе —
        // Ctrl+Z превратит её в stopped job. Резерв до запуска; если таблица
        // полна, программа всё равно работает (остановка честно скажет, что
        // продолжить можно только kill -CONT), фон при полной таблице, как
        // раньше, не запускается.
        let can_register = if background {
            // Children may exit while read_line waits at the prompt.
            self.reap_background();
            match self.jobs.reserve_start() {
                Ok(()) => true,
                Err(StartError::Limit) => return errln!("jobs: background job limit or ID limit reached"),
                Err(StartError::NoMemory) => return errln!("jobs: cannot reserve a background job"),
            }
        } else {
            self.jobs.reserve_start().is_ok()
        };
        let mut argv = vec![process::program_name(&path)];
        argv.extend(args.iter().map(|a| String::from(*a)));
        // Foreground PID ставится при вставке задачи, до её первого запуска:
        // Ctrl+Z/Ctrl+C и tty-ввод с самого начала адресованы программе, а не
        // теряются в окне между spawn и set_foreground.
        // 15.5 строка 6: задание — собственная группа процессов и в фоне,
        // и на переднем плане (иначе Ctrl+C адресовался бы группе shell).
        let spawned = if background {
            process::spawn_with_files(&path, &argv, &self.cwd, vfs::FileTable::new_std(), false, Some(0))
        } else {
            tty::flush();
            process::spawn_with_files(&path, &argv, &self.cwd, vfs::FileTable::new_std(), true, Some(0))
        };
        let pid = match spawned {
            Ok(pid) => pid,
            Err(e) => return errln!("{}: {}", name, errno::describe(e)),
        };
        if background {
            crate::println!("[{}] {} started in background", pid, argv[0]);
            self.jobs.started(pid, argv.remove(0));
            return;
        }
        let prog = argv.remove(0);
        self.wait_foreground(pid, &prog, can_register);
    }

    fn change_env(&self, name: &str, value: Option<&str>) {
        let current = scheduler::with_current(|task| task.env.clone());
        match crate::environment::updated(current, name, value) {
            Ok(next) => {
                // Release the prior snapshot outside SCHED.
                let old = scheduler::with_current(|task| core::mem::replace(&mut task.env, next));
                drop(old);
            }
            Err(e) => errln!("environment: {}", errno::describe(e)),
        }
    }

    /// WP10.6.2: привилегированная команда — только root. Shell пока
    /// задача ядра с uid 0 и не затронут; проверка — подготовка к
    /// не-root shell (WP10.6.6). Возвращает true, если можно выполнять.
    fn require_root(&mut self, cmd: &str) -> bool {
        if scheduler::with_current(|t| t.uid) == 0 {
            return true;
        }
        errln!("{}: {} (root only)", cmd, errno::describe(errno::EPERM));
        false
    }

    fn builtin(&mut self, cmd: &str, args: &[&str]) -> bool {
        // WP10.6.2: root-only по факту кода — код ядра и модули
        // (insmod/rmmod/modcall/livepatch/kexec), сырая память и диск
        // (dumpcat mem, diskbench), точная база ядра (kaslr; в /proc она
        // отредактирована), снимок всего экрана, ремонт тома (fsck
        // освобождает кластеры), намеренные аварии и ядерные стенды
        // (crash/ktest/wp86check/demo/lockbench/pmsleepcheck/
        // idleirqcheck), питание машины. Файловые команды не гейтятся:
        // права на файлы — WP10.6.4. Смешанные команды (mouse/theme/
        // accent/net/affinity) проверяют root в точке мутации, чтение
        // у них открыто; kill идёт через проверку владельца в process.
        const ROOT_ONLY: &[&str] = &[
            "fsck", "mount", "umount", "kaslr", "screenshot", "crash", "dumpcat", "diskbench",
            "insmod", "rmmod", "modcall", "livepatch", "kexec", "ktest",
            "wp86check", "demo", "lockbench", "pmsleepcheck",
            "idleirqcheck", "reboot", "shutdown", "poweroff", "halt",
            "boot-stage", "boot-confirm", "boot-rollback",
        ];
        if ROOT_ONLY.contains(&cmd) && !self.require_root(cmd) {
            return true;
        }
        match cmd {
            "help" | "?" => self.cmd_help(),
            "echo" => outln!(self, "{}", args.join(" ")),
            "ls" | "dir" => self.cmd_ls(args),
            "cat" => self.cmd_cat(args),
            "write" => self.cmd_write(args, false),
            "append" => self.cmd_write(args, true),
            "touch" => self.cmd_touch(args),
            "rm" => self.for_each_path("rm", args, vfs::unlink),
            "mkdir" => self.for_each_path("mkdir", args, vfs::mkdir),
            "cd" => self.cmd_cd(args),
            "pwd" => outln!(self, "{}", self.cwd.clone()),
            "export" => match args {
                [assignment] => match assignment.split_once('=') {
                    Some((name, value)) => self.change_env(name, Some(value)),
                    None => errln!("usage: export NAME=VALUE"),
                },
                _ => errln!("usage: export NAME=VALUE"),
            },
            "unset" => match args {
                [name] => self.change_env(name, None),
                _ => errln!("usage: unset NAME"),
            },
            "env" => {
                if !args.is_empty() { errln!("usage: env"); }
                else if let Some(vars) = scheduler::with_current(|task| task.env.clone()) {
                    for (name, value) in vars.iter() {
                        outln!(self, "{}={}", name, value);
                    }
                }
            },
            "hexdump" | "xxd" => self.cmd_hexdump(args),
            "df" => self.cmd_df(),
            "sync" => self.cmd_sync(),
            "fsck" => self.cmd_fsck(args),
            "mount" => self.cmd_mount(args),
            "umount" => self.cmd_umount(args),
            "clear" | "cls" => console::clear(),
            "uptime" => self.cmd_uptime(),
            "date" => {
                let t = rtc::now();
                outln!(self, "{:04}-{:02}-{:02} {:02}:{:02}:{:02} (RTC)", t.year, t.month, t.day, t.hour, t.minute, t.second);
            }
            "meminfo" | "free" => self.cmd_meminfo(),
            "kaslr" => outln!(self, "{}", crate::kaslr::shell_line()),
            "notes" => self.cmd_notes(),
            "sysinfo" => self.cmd_sysinfo(),
            "screenshot" => self.cmd_screenshot(args),
            "mouse" => self.cmd_mouse(args),
            "theme" => self.cmd_theme(args),
            "accent" => self.cmd_accent(args),
            "ps" => self.cmd_ps(),
            "id" => self.cmd_id(),
            "permstat" => match vfs::perm_stat(&self.cwd, args.first().copied()) {
                Ok(line) => outln!(self, "{}", line),
                Err(e) => errln!("permstat: {}", abi::sys::errno::describe(e)),
            },
            "whoami" => {
                let uid = scheduler::with_current(|t| t.uid);
                if uid == 0 { outln!(self, "root"); } else { outln!(self, "{}", uid); }
            }
            "jobs" => self.cmd_jobs(args),
            "fg" => self.cmd_fg_bg(args, true),
            "bg" => self.cmd_fg_bg(args, false),
            "kill" => self.cmd_kill(args),
            "sleep" => match args.first().and_then(|a| parse_number(a)) {
                Some(ms) => time::sleep_ms(ms),
                None => errln!("usage: sleep <milliseconds>"),
            },
            #[cfg(feature="wp87-witness")]
            "pmsleepcheck"|"idleirqcheck" => {
                let result = match args {
                    [slot,ticket] => match (slot.parse::<u32>(),ticket.parse::<u32>()) {
                        (Ok(s), Ok(t)) => crate::time::audit::run(s,t,cmd=="idleirqcheck"),
                        _ => Err("invalid argument"),
                    },
                    _ => Err("expected slot and ticket"),
                };
                if let Err(why)=result {crate::serial_println!("wp87: UNOBSERVED {}",why);}
            }
            "cpuinfo" => self.cmd_cpuinfo(),
            "colors" => self.cmd_colors(),
            "wp86check" => self.cmd_wp86check(args),
            "demo" => self.cmd_demo(),
            "crash" => self.cmd_crash(args),
            "dumpcat" => self.cmd_dumpcat(args),
            "diskbench" => self.cmd_diskbench(),
            "storage" => self.cmd_storage(args),
            "net" => self.cmd_net(args),
            "insmod" => self.cmd_insmod(args),
            "rmmod" => self.cmd_rmmod(args),
            "lsmod" => self.cmd_lsmod(),
            "modcall" => self.cmd_modcall(args),
            "modabi" => self.cmd_modabi(),
            "modsig" => self.cmd_modsig(args),
            "modsym" => self.cmd_modsym(args),
            "livepatch" => self.cmd_livepatch(args),
            "kexec" => self.cmd_kexec(args),
            "ktest" => self.cmd_ktest(args),
            "ping" => self.cmd_ping(args),
            "ping6" => self.cmd_ping6(args),
            "affinity" => self.cmd_affinity(args),
            "lockbench" => self.cmd_lockbench(),
            "irq" => self.cmd_irq(args),
            "usb" => self.cmd_usb(args),
            "liveram" => self.cmd_liveram(),
            "trust-status" => self.cmd_trust_status(),
            "boot-status" => outln!(self, "{}", crate::boot_control::status_line()),
            "boot-stage" => self.cmd_boot_stage(args),
            "boot-confirm" => match crate::boot_control::confirm() {
                Ok(msg) => outln!(self, "{}", msg),
                Err(e) => errln!("boot-confirm: {}", e),
            },
            "boot-rollback" => match crate::boot_control::rollback() {
                Ok(msg) => outln!(self, "{}", msg),
                Err(e) => errln!("boot-rollback: {}", e),
            },
            "acpi" => self.cmd_acpi(args),
            "nslookup" => self.cmd_nslookup(args),
            "history" => {
                let history = self.history.clone();
                for (i, line) in history.iter().enumerate() {
                    outln!(self, "{:4}  {}", i + 1, line);
                }
            }
            "uname" | "about" => outln!(
                self,
                "QAH {} x86_64 - UEFI loader, higher-half kernel, preemptive scheduler, FAT, ELF ring 3 (Rust, no crates)",
                env!("CARGO_PKG_VERSION")
            ),
            "reboot" => power_transition("reboot", "Rebooting...", acpi::reboot),
            "shutdown" | "poweroff" | "halt" => power_transition("shutdown", "Powering off...", acpi::shutdown),
            "exit" | "logout" => errln!("the shell is PID 1 and cannot exit; use 'shutdown' or 'reboot'"),
            _ => return false,
        }
        true
    }

    // ------------------------------------------------------------------
    // Встроенные команды.
    // ------------------------------------------------------------------

    fn cmd_help(&mut self) {
        let (bold, reset) = (self.color("\x1b[1m"), self.color("\x1b[0m"));
        outln!(self, "{}Built-in commands:{}", bold, reset);
        for (name, text) in COMMANDS {
            outln!(self, "  {:<10} {}", name, text);
        }
        let programs: Vec<String> = vfs::list("/", "/bin")
            .map(|v| v.iter().filter(|e| !e.is_dir()).map(|e| process::program_name(&e.name)).collect())
            .unwrap_or_default();
        outln!(self, "{}Programs in /bin (ring 3):{} {}", bold, reset, programs.join(" "));
        outln!(self, "Run a program by name; append '&' to run it in the background.");
        outln!(self, "Keys: Tab completes, Up/Down history, Ctrl+C interrupts, Ctrl+Z stops the foreground job (fg/bg resumes), Ctrl+L clears. Alt+Shift: EN/RU.");
        outln!(self, "Redirect built-in output with '> file' or '>> file'.");
        outln!(self, "Use $NAME for an exported value. Single quotes and backslash preserve literals.");
    }

    fn cmd_ls(&mut self, args: &[&str]) {
        let targets: Vec<&str> = if args.is_empty() { vec!["."] } else { args.to_vec() };
        for target in targets.iter() {
            let entry = match vfs::stat(&self.cwd, target) {
                Ok(e) => e,
                Err(e) => {
                    errln!("ls: {}: {}", target, errno::describe(e));
                    continue;
                }
            };
            if targets.len() > 1 {
                outln!(self, "{}:", target);
            }
            let mut entries = if entry.is_dir() {
                match vfs::list(&self.cwd, target) {
                    Ok(v) => v,
                    Err(e) => {
                        errln!("ls: {}: {}", target, errno::describe(e));
                        continue;
                    }
                }
            } else {
                vec![entry]
            };
            entries.sort_by(|a, b| b.is_dir().cmp(&a.is_dir()).then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())));
            let (mut files, mut bytes) = (0usize, 0u64);
            for e in &entries {
                let m = e.modified;
                let (color, suffix) = if e.is_dir() {
                    (self.color("\x1b[1;34m"), "/")
                } else if e.name.to_ascii_lowercase().ends_with(".elf") {
                    (self.color("\x1b[1;32m"), "")
                } else {
                    ("", "")
                };
                let reset = self.color("\x1b[0m");
                outln!(
                    self,
                    "{} {:>9}  {:04}-{:02}-{:02} {:02}:{:02}  {}{}{}{}",
                    if e.is_dir() { 'd' } else { '-' },
                    e.size,
                    m.year(),
                    m.month(),
                    m.day(),
                    m.hour(),
                    m.minute(),
                    color,
                    e.name,
                    suffix,
                    reset
                );
                if !e.is_dir() {
                    files += 1;
                    bytes += u64::from(e.size);
                }
            }
            outln!(self, "{} entries, {} files, {} bytes", entries.len(), files, bytes);
        }
    }

    fn cmd_cat(&mut self, args: &[&str]) {
        if args.is_empty() {
            return errln!("usage: cat <file...>");
        }
        for path in args {
            match vfs::read_all(&self.cwd, path) {
                Ok(data) => {
                    let text = String::from_utf8_lossy(&data).into_owned();
                    out!(self, "{}", text);
                    if !text.is_empty() && !text.ends_with('\n') {
                        outln!(self);
                    }
                }
                Err(e) => errln!("cat: {}: {}", path, errno::describe(e)),
            }
        }
    }

    fn cmd_write(&mut self, args: &[&str], append: bool) {
        let name = if append { "append" } else { "write" };
        let Some((file, words)) = args.split_first() else {
            return errln!("usage: {} <file> <text...>", name);
        };
        let mut text = words.join(" ");
        text.push('\n');
        match vfs::write_file(&self.cwd, file, text.as_bytes(), append) {
            Ok(()) => outln!(self, "{}: {} bytes -> {}", name, text.len(), vfs::resolve(&self.cwd, file)),
            Err(e) => errln!("{}: {}: {}", name, file, errno::describe(e)),
        }
    }

    fn cmd_touch(&mut self, args: &[&str]) {
        if args.is_empty() {
            return errln!("usage: touch <file...>");
        }
        for path in args {
            let flags = abi::sys::open_flags::O_WRONLY | abi::sys::open_flags::O_CREAT;
            if let Err(e) = vfs::open(&self.cwd, path, flags) {
                errln!("touch: {}: {}", path, errno::describe(e));
            }
        }
    }

    fn for_each_path(&mut self, name: &str, args: &[&str], op: fn(&str, &str) -> Result<(), i64>) {
        if args.is_empty() {
            return errln!("usage: {} <path...>", name);
        }
        for path in args {
            if let Err(e) = op(&self.cwd, path) {
                errln!("{}: {}: {}", name, path, errno::describe(e));
            }
        }
    }

    fn cmd_cd(&mut self, args: &[&str]) {
        let target = args.first().copied().unwrap_or("/");
        let path = vfs::resolve(&self.cwd, target);
        match vfs::stat("/", &path) {
            Ok(e) if e.is_dir() => {
                self.cwd = path.clone();
                scheduler::with_current(|t| t.cwd = path);
            }
            Ok(_) => errln!("cd: {}: not a directory", target),
            Err(e) => errln!("cd: {}: {}", target, errno::describe(e)),
        }
    }

    fn cmd_hexdump(&mut self, args: &[&str]) {
        let Some(path) = args.first() else { return errln!("usage: hexdump <file> [bytes]") };
        let limit = args.get(1).and_then(|a| parse_number(a)).unwrap_or(256) as usize;
        let data = match vfs::read_all(&self.cwd, path) {
            Ok(d) => d,
            Err(e) => return errln!("hexdump: {}: {}", path, errno::describe(e)),
        };
        let shown = &data[..data.len().min(limit)];
        for (row, chunk) in shown.chunks(16).enumerate() {
            let mut hex = String::new();
            let mut ascii = String::new();
            for (i, b) in chunk.iter().enumerate() {
                let _ = write!(hex, "{:02x} {}", b, if i == 7 { " " } else { "" });
                ascii.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
            }
            outln!(self, "{:08x}  {:<49} |{}|", row * 16, hex, ascii);
        }
        if data.len() > shown.len() {
            outln!(self, "... {} more bytes", data.len() - shown.len());
        }
    }

    fn cmd_df(&mut self) {
        match vfs::volume_info() {
            Ok((stats, label, (hits, misses), (data_hits, data_misses))) => {
                let cs = u64::from(stats.cluster_size);
                let total = u64::from(stats.total_clusters) * cs;
                let free = u64::from(stats.free_clusters) * cs;
                outln!(
                    self,
                    "{} '{}': {} KiB used, {} KiB free of {} KiB ({} B clusters, partition at LBA {})",
                    if stats.fat_type == fat::FatType::Fat32 { "FAT32" } else { "FAT16" },
                    label,
                    (total - free) / 1024,
                    free / 1024,
                    total / 1024,
                    cs,
                    stats.partition_start
                );
                for (point, source, label) in vfs::mount_list() {
                    outln!(self, "{} '{}' on {} (fat16)", source, label, point);
                }
                outln!(self, "metadata cache: {} hits, {} misses", hits, misses);
                outln!(self, "data cache: {} hits, {} misses", data_hits, data_misses);
                for i in 0..4 {
                    if let Some((model, sectors, lba48)) = crate::ata::describe(i) {
                        outln!(self, "ata{}: {} ({} MiB, {})", i, model, sectors / 2048, if lba48 { "LBA48" } else { "LBA28" });
                    }
                }
            }
            Err(e) => errln!("df: {}", errno::describe(e)),
        }
    }

    /// Явный барьер записи на устройстве после сброса кэша FAT.
    fn cmd_sync(&mut self) {
        match vfs::sync() {
            Ok(()) => outln!(self, "sync: done (device flush)"),
            Err(errno::ENOSYS) => errln!("sync: device flush unsupported; durability unconfirmed"),
            Err(e) => errln!("sync: {}", errno::describe(e)),
        }
    }

    /// WP6.7 + строка 13: проверка и ремонт корня или смонтированного тома.
    fn cmd_fsck(&mut self, args: &[&str]) {
        let result = match args {
            [] => vfs::fsck(),
            [point] => vfs::fsck_at(&self.cwd, point),
            _ => return errln!("usage: fsck [mountpoint]"),
        };
        match result {
            Ok(report) => outln!(
                self,
                "fsck: {} lost cluster(s) freed, {} cross-link(s) repaired, {} directory repair(s)",
                report.lost_freed, report.cross_links, report.dir_repairs
            ),
            Err(e) => errln!("fsck: {}", errno::describe(e)),
        }
    }

    /// Строка 13: таблица монтирования; `mount ram <dir>` — второй том.
    fn cmd_mount(&mut self, args: &[&str]) {
        match args {
            [] => {
                for line in vfs::proc_mounts().lines() {
                    outln!(self, "{}", line);
                }
            }
            [source, point] => match vfs::mount(&self.cwd, source, point) {
                Ok(line) => outln!(self, "{}", line),
                Err(e) => errln!("mount: {}: {}", point, errno::describe(e)),
            },
            _ => errln!("usage: mount [ram <dir>]"),
        }
    }

    /// Строка 13: безопасное размонтирование; cwd внутри тома — EBUSY.
    fn cmd_umount(&mut self, args: &[&str]) {
        let [point] = args else {
            return errln!("usage: umount <dir>");
        };
        let abs = vfs::resolve(&self.cwd, point);
        if self.cwd == abs || self.cwd.starts_with(&format!("{abs}/")) {
            return errln!("umount: {}: {}", point, errno::describe(errno::EBUSY));
        }
        match vfs::unmount(&self.cwd, point) {
            Ok(()) => outln!(self, "umount: {} unmounted (synced, clean)", abs),
            Err(e) => errln!("umount: {}: {}", point, errno::describe(e)),
        }
    }

    /// WP16.5.4 + 16.5.8a: состояние доверия TLS без секретов.
    /// Энтропия закрыта срезом 16.5.8a (CSPRNG ядра + getrandom,
    /// seed только RDSEED/RDRAND), но бандла корней нет и RTC
    /// недостоверен, поэтому гейт честно закрыт и ничего не
    /// отправляется: корни/время не имитируются.
    fn cmd_trust_status(&mut self) {
        let entropy = crate::random::status();
        let status = abi::trust::TrustStatus::assess(
            None,
            &abi::trust::NoTrustedClock,
            entropy.quality(),
            &abi::trust::TimePolicy::default(),
        );
        outln!(self, "trust: roots=none configured={} count={} (WP16.5.4 source pending)", status.roots_configured, status.root_count);
        let t = rtc::now();
        outln!(self, "trust: time=rtc-unverified {:04}-{:02}-{:02} {:02}:{:02}:{:02} (not trusted for TLS)", t.year, t.month, t.day, t.hour, t.minute, t.second);
        if entropy.seeded {
            outln!(
                self,
                "trust: entropy=os-csprng source={} getrandom=present seeded=yes reseeds={} rdrand={} rdseed={} virtio-rng=absent",
                entropy.source.label(),
                entropy.reseeds,
                if crate::stack_protector::has_rdrand() { "yes" } else { "no" },
                if crate::stack_protector::has_rdseed() { "yes" } else { "no" },
            );
        } else {
            outln!(
                self,
                "trust: entropy=none source=none getrandom=present seeded=no rdrand={} rdseed={} virtio-rng=absent (no hardware entropy; getrandom refuses EAGAIN)",
                if crate::stack_protector::has_rdrand() { "yes" } else { "no" },
                if crate::stack_protector::has_rdseed() { "yes" } else { "no" },
            );
        }
        outln!(self, "trust: tls-gate={} (nothing sent)", if status.gate_open { "open" } else { "refused" });
    }

    fn cmd_uptime(&mut self) {
        let ticks = time::ticks().max(1);
        // WP1.1f-d: idle-задач теперь несколько (по одной на CPU). busy% считаем
        // как (1 - idle_ticks / n_cpus / total_ticks), где idle_ticks — сумма по
        // всем idle-задачам, а total_ticks нормирован на число процессоров.
        let snaps = scheduler::snapshot();
        let n_cpus = crate::smp::online_cpus().max(1);
        let idle_total: u64 = snaps.iter().filter(|t| t.is_idle).map(|t| t.cpu_ticks).sum();
        let busy = 100 - ((idle_total * 100 / n_cpus as u64) / ticks).min(100);
        outln!(
            self,
            "up {} ({} ticks at {} Hz), {} tasks on {} CPU(s), CPU busy {}% since boot",
            format_duration(time::uptime_ms()),
            ticks,
            time::HZ,
            scheduler::task_count(),
            n_cpus,
            busy
        );
    }

    /// C3c: открыть окно notes (записная книжка, принимает ввод с клавиатуры).
    fn cmd_notes(&mut self) {
        self.run_program("notes", &[], true);
    }

    /// C3a: снимок системы в отдельном окне (read-only, без своей задачи).
    fn cmd_sysinfo(&mut self) {
        self.run_program("sysinfo", &[], true);
    }

    /// Кадр фреймбуфера в BMP (24 bpp, bottom-up). Читает память напрямую,
    /// поэтому возможен тиринг, если композитор рисует в этот момент.
    /// Чувствительность мыши: без аргумента — показать, с числом — задать.
    fn cmd_mouse(&mut self, args: &[&str]) {
        match args.first().and_then(|a| parse_number(a)) {
            Some(v) => {
                // WP10.6.2: чувствительность мыши глобальна — запись root-only,
                // как SYS_SETTINGS_SET; показ текущего значения открыт.
                if !self.require_root("mouse") { return; }
                crate::mouse::set_sensitivity(v as u32);
                outln!(self, "mouse sensitivity: {}%", crate::mouse::sensitivity());
            }
            None => outln!(
                self,
                "mouse sensitivity: {}% (usage: mouse <50..400>)",
                crate::mouse::sensitivity()
            ),
        }
    }

    /// WP15.1: переключение темы «Орбиты» по имени (docs/DESIGN.md §4.1).
    /// Прежние пресеты `theme 1..6` (8 полей Palette) — в архиве: см. git-историю
    /// этого места; интерфейс точечной правки палитры сохранён только для
    /// window-программы settings через SYS_SETTINGS_SET (theme::set_palette).
    fn cmd_theme(&mut self, args: &[&str]) {
        let name = args.first().copied().unwrap_or("");
        let Some(idx) = crate::theme::theme_by_name(name) else {
            outln!(
                self,
                "usage: theme <dark|light> (current: {}, palette generation {})",
                if crate::theme::is_light() { "light" } else { "dark" },
                crate::theme::generation()
            );
            return;
        };
        // WP10.6.2: тема глобальна — смена root-only (чтение выше открыто).
        if !self.require_root("theme") { return; }
        crate::theme::set_theme(idx);
        outln!(
            self,
            "theme {} applied, palette generation {}",
            if crate::theme::is_light() { "light" } else { "dark" },
            crate::theme::generation()
        );
    }

    /// WP15.1: переключение акцента из четырёх (docs/DESIGN.md §4.2).
    fn cmd_accent(&mut self, args: &[&str]) {
        let name = args.first().copied().unwrap_or("");
        let Some(idx) = crate::theme::accent_by_name(name) else {
            let cur = crate::theme::ACCENTS[crate::theme::accent_index()].name;
            outln!(
                self,
                "usage: accent <aurora|ochre|indigo|magenta> (current: {}, palette generation {})",
                cur,
                crate::theme::generation()
            );
            return;
        };
        // WP10.6.2: акцент глобален — смена root-only (чтение выше открыто).
        if !self.require_root("accent") { return; }
        crate::theme::set_accent(idx);
        outln!(
            self,
            "accent {} applied, palette generation {}",
            crate::theme::ACCENTS[idx].name,
            crate::theme::generation()
        );
    }
    fn cmd_screenshot(&mut self, args: &[&str]) {
        let name = args.first().copied().unwrap_or("screen.bmp");
        let Some(fb) = crate::framebuffer::get() else {
            return errln!("screenshot: no framebuffer");
        };
        let (w, h, stride, bgr) = (fb.width(), fb.height(), fb.stride(), fb.is_bgr());
        let row_bytes = w * 3;
        let pad = (4 - (row_bytes % 4)) % 4;
        let pixels = (row_bytes + pad) * h;
        let total = 54 + pixels;

        let mut out: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        if out.try_reserve(total).is_err() {
            return errln!("screenshot: out of memory ({} bytes)", total);
        }
        // BITMAPFILEHEADER (14) + BITMAPINFOHEADER (40)
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&(w as i32).to_le_bytes());
        out.extend_from_slice(&(h as i32).to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&24u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(pixels as u32).to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&2835u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());

        for row in (0..h).rev() {
            for x in 0..w {
                // SAFETY: base + row*stride + x лежит внутри отображённого
                // фреймбуфера (row < height, x < width <= stride).
                let px = unsafe { core::ptr::read_volatile(fb.base().add(row * stride + x)) };
                // to_le_bytes даёт байты в порядке памяти: BGR либо RGB.
                let b = px.to_le_bytes();
                if bgr {
                    out.extend_from_slice(&[b[0], b[1], b[2]]);
                } else {
                    out.extend_from_slice(&[b[2], b[1], b[0]]);
                }
            }
            for _ in 0..pad { out.push(0); }
        }

        let bytes = out.len();
        match vfs::write_file(&self.cwd, name, &out, false) {
            Ok(_) => outln!(self, "screenshot: {} bytes -> {}", bytes, vfs::resolve(&self.cwd, name)),
            Err(e) => errln!("screenshot: {}", errno::describe(e)),
        }
    }

    fn cmd_meminfo(&mut self) {
        let f = memory::frame::stats();
        let h = memory::heap::stats();
        outln!(
            self,
            "physical: {} KiB total, {} KiB used, {} KiB free ({} frames of 4 KiB)",
            f.usable * 4,
            (f.usable - f.free) * 4,
            f.free * 4,
            f.usable
        );
        outln!(
            self,
            "kernel heap: {} KiB mapped at {:#x}, {} KiB in use, {} free blocks (largest {} KiB)",
            h.mapped / 1024,
            memory::heap::HEAP_START,
            h.used / 1024,
            h.free_blocks,
            h.largest_free / 1024
        );
        outln!(
            self,
            "heap ops: {} allocs, {} frees, {} in-place reallocs; bump arena {} of {} KiB",
            h.allocs,
            h.frees,
            h.reallocs_in_place,
            h.bump_used / 1024,
            h.bump_size / 1024
        );
        // WP5.8: память процессов (RSS, пик, лимит).
        let tasks = scheduler::snapshot();
        let mut total_rss = 0usize;
        for t in &tasks {
            total_rss += t.user_pages;
        }
        outln!(
            self,
            "processes: {} tasks, {} KiB RSS total (peak per process capped at {} MiB)",
            tasks.len(),
            total_rss * 4,
            scheduler::DEFAULT_MEM_LIMIT_PAGES * 4 / 1024
        );
        for t in &tasks {
            if t.user_pages == 0 && t.rss_peak == 0 {
                continue;
            }
            outln!(
                self,
                "  {:<16} pid {:>3}  RSS {} KiB  peak {} KiB  limit {} KiB",
                t.name,
                t.pid,
                t.user_pages * 4,
                t.rss_peak * 4,
                t.mem_limit * 4
            );
        }
    }

    fn cmd_jobs(&mut self, args: &[&str]) {
        if !matches!(args, [] | ["-c"]) {
            return errln!("usage: jobs [-c]");
        }
        self.reap_background();
        if args == ["-c"] {
            let removed = self.jobs.clear_completed();
            outln!(self, "jobs: cleared {} completed", removed);
            return;
        }
        if self.jobs.rows().is_empty() {
            outln!(self, "jobs: no background jobs");
            return;
        }
        // Format without subscribing to scheduler state and before borrowing
        // the shell emitter (which can collect a redirected listing).
        // WP11.3.1: остановленное задание видно в jobs. PID ещё не забран
        // wait (state Running), поэтому смотреть его в таблице задач можно;
        // после reap запись историческая и туда не заглядываем.
        let stopped: alloc::vec::Vec<u32> = scheduler::snapshot()
            .iter().filter(|t| t.stopped).map(|t| t.pid).collect();
        let mut listing = String::new();
        for job in self.jobs.rows() {
            let _ = match job.state {
                JobState::Running if stopped.contains(&job.pid) =>
                    writeln!(listing, "%{} pid={} stopped {}", job.id, job.pid, job.name),
                JobState::Running => writeln!(listing, "%{} pid={} running {}", job.id, job.pid, job.name),
                JobState::Done(code) => writeln!(listing, "%{} pid={} done({}) {}", job.id, job.pid, code, job.name),
            };
        }
        out!(self, "{}", listing);
    }

    /// WP10.6.1: идентичность shell; имён пользователей ещё нет (10.6.6),
    /// поэтому имя есть только у root, остальные — числом.
    fn cmd_id(&mut self) {
        let (uid, gid) = scheduler::with_current(|t| (t.uid, t.gid));
        if uid == 0 && gid == 0 {
            outln!(self, "uid=0(root) gid=0(root) groups=0(root)");
        } else {
            outln!(self, "uid={} gid={} groups={}", uid, gid, gid);
        }
    }

    fn cmd_ps(&mut self) {
        let ticks = time::ticks().max(1);
        let tasks = scheduler::snapshot();
        let fg = scheduler::foreground();
        outln!(self, "{:>4} {:>4} {:>5} {:>5} {:>5}  {:<6} {:<7} {:>5} {:>9} {:>7} {:>7} {:>4}  NAME", "PID", "PPID", "UID", "GID", "PGID", "TYPE", "STATE", "CPU%", "TIME", "RSS", "PEAK", "HOME");
        for t in tasks {
            let life = ticks.saturating_sub(t.start_tick).max(1);
            outln!(
                self,
                "{:>4} {:>4} {:>5} {:>5} {:>5}  {:<6} {:<7} {:>5} {:>9} {:>5}K {:>5}K {:>4}  {}{}",
                t.pid,
                t.parent,
                t.uid,
                t.gid,
                t.pgid,
                if t.kind == TaskKind::User { "user" } else { "kernel" },
                if t.stopped { "stopped" } else { t.state.label() },
                (t.cpu_ticks * 100 / life).min(100),
                format_duration(t.cpu_ticks * 1000 / time::HZ),
                t.user_pages * 4,
                t.rss_peak * 4,
                t.home_cpu,
                t.name,
                if fg != 0 && t.pid == fg { " (fg)" } else { "" }
            );
        }
    }

    /// WP11.3.2: разрешает спецификацию задания: `%n`, `%+`/`%%` (текущее)
    /// или голый номер. Возвращает (id, pid, name) живого задания; ошибки
    /// печатает сам с именем команды `cmd`.
    fn resolve_job(&mut self, cmd: &str, spec: Option<&str>) -> Option<(u64, Pid, String)> {
        self.reap_background();
        let job = match spec {
            None | Some("%+") | Some("%%") => match self.jobs.current() {
                Some(job) => job,
                None => {
                    errln!("{}: no current job", cmd);
                    return None;
                }
            },
            Some(spec) => {
                let digits = spec.strip_prefix('%').unwrap_or(spec);
                match digits.parse::<u64>().ok().and_then(|id| self.jobs.by_id(id)) {
                    Some(job) => job,
                    None => {
                        errln!("{}: {}: no such job", cmd, spec);
                        return None;
                    }
                }
            }
        };
        if let JobState::Done(code) = job.state {
            errln!("{}: %{}: job has terminated (exit code {})", cmd, job.id, code);
            return None;
        }
        Some((job.id, job.pid, job.name.clone()))
    }

    /// WP11.3.2: `fg [%n]` — SIGCONT и ожидание на переднем плане (статус
    /// выхода печатается, повторная остановка возвращает управление shell);
    /// `bg [%n]` — SIGCONT без ожидания. Без аргумента — текущее задание.
    fn cmd_fg_bg(&mut self, args: &[&str], foreground: bool) {
        let cmd = if foreground { "fg" } else { "bg" };
        if args.len() > 1 {
            return errln!("usage: {} [%n]", cmd);
        }
        let Some((id, pid, name)) = self.resolve_job(cmd, args.first().copied()) else {
            return;
        };
        // Незабранные stop/continued-события прошлого фона не должны
        // приниматься за новую остановку после нашего SIGCONT. Выход,
        // случившийся прямо сейчас, не теряем: задание помечается done.
        loop {
            match process::waitpid(scheduler::WaitFilter::Pid(pid), abi::sys::wait::WNOHANG
                | abi::sys::wait::WUNTRACED | abi::sys::wait::WCONTINUED) {
                Ok(Some((_, status))) if abi::sys::wait::wifexited(status) => {
                    let code = abi::sys::wait::wexitstatus(status);
                    self.jobs.reaped(pid, code);
                    outln!(self, "[%{}] {} done, exit code {}", id, name, code);
                    return;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        // 15.5 строка 6: SIGCONT всей группе задания; при fg сначала
        // передний план, потом SIGCONT — иначе проснувшееся задание,
        // читающее tty, остановит себя SIGTTIN.
        let pgid = scheduler::task_pgid(pid).unwrap_or(pid);
        if foreground {
            outln!(self, "fg: %{} {}", id, name);
            tty::flush();
            scheduler::set_foreground(pid);
        }
        if let Err(e) = process::signal_target(-(pgid as i64), abi::sys::signals::SIGCONT) {
            if foreground {
                scheduler::set_foreground(scheduler::current_pid());
            }
            return errln!("{}: %{}: {}", cmd, id, errno::describe(e));
        }
        if !foreground {
            outln!(self, "bg: %{} {} running in background", id, name);
            return;
        }
        let result = loop {
            match process::waitpid(scheduler::WaitFilter::Pid(pid), abi::sys::wait::WUNTRACED | abi::sys::wait::WCONTINUED) {
                // Продолжение от нашего SIGCONT — ждём дальше.
                Ok(Some((_, status))) if abi::sys::wait::wifcontinued(status) => continue,
                other => break other,
            }
        };
        scheduler::set_foreground(scheduler::current_pid());
        match result {
            Ok(Some((_, status))) if abi::sys::wait::wifstopped(status) => {
                outln!(self, "[%{}] {} stopped (signal {})", id, name, abi::sys::wait::wstopsig(status));
            }
            Ok(Some((_, status))) => {
                let code = abi::sys::wait::wexitstatus(status);
                self.jobs.reaped(pid, code);
                outln!(self, "[%{}] {} done, exit code {}", id, name, code);
            }
            Ok(None) => errln!("fg: %{}: no wait event", id),
            Err(e) => errln!("fg: %{}: {}", id, errno::describe(e)),
        }
    }

    fn cmd_kill(&mut self, args: &[&str]) {
        // WP11.3.2: kill [-SIG] <pid|%n...>; без сигнала — прежний KILL.
        let (sig, targets) = match args.split_first() {
            Some((first, rest)) if first.starts_with('-') && first.len() > 1 => {
                let name = first[1..].strip_prefix("SIG").unwrap_or(&first[1..]);
                let sig = match name {
                    "KILL" => abi::sys::signals::SIGKILL,
                    "STOP" => abi::sys::signals::SIGSTOP,
                    "CONT" => abi::sys::signals::SIGCONT,
                    "TSTP" => abi::sys::signals::SIGTSTP,
                    "TTIN" => abi::sys::signals::SIGTTIN,
                    "TTOU" => abi::sys::signals::SIGTTOU,
                    "TERM" => abi::sys::signals::SIGTERM,
                    "INT" => abi::sys::signals::SIGINT,
                    "USR1" => abi::sys::signals::SIGUSR1,
                    "USR2" => abi::sys::signals::SIGUSR2,
                    other => match other.parse::<u32>() {
                        Ok(n) if (1..23).contains(&n) => n,
                        _ => return errln!("kill: {}: unknown signal", first),
                    },
                };
                (sig, rest)
            }
            _ => (abi::sys::signals::SIGKILL, args),
        };
        if targets.is_empty() {
            return errln!("usage: kill [-SIG] <pid|-pgid|%n...>");
        }
        for arg in targets {
            // 15.5 строка 6: отрицательная цель — группа процессов -pgid.
            let target: i64 = if arg.starts_with('%') {
                match self.resolve_job("kill", Some(arg)) {
                    Some((_, pid, _)) => i64::from(pid),
                    None => continue,
                }
            } else {
                match arg.parse::<i64>() {
                    Ok(target) if target != 0 => target,
                    _ => {
                        errln!("kill: {}: not a pid", arg);
                        continue;
                    }
                }
            };
            let sent = process::signal_target(target, sig);
            match sent {
                Ok(()) if sig == abi::sys::signals::SIGKILL => outln!(self, "kill: sent to {}", target),
                Ok(()) => outln!(self, "kill: signal {} sent to {}", sig, target),
                Err(e) => errln!("kill: {}: {}", target, errno::describe(e)),
            }
        }
    }

    fn cmd_cpuinfo(&mut self) {
        let vendor = cpu::vendor();
        let brand = cpu::brand().unwrap_or([b' '; 48]);
        let brand = core::str::from_utf8(&brand).unwrap_or("?").trim_matches(|c: char| c == '\0' || c == ' ');
        outln!(self, "cpu: {} {}", core::str::from_utf8(&vendor).unwrap_or("?"), brand);
        outln!(
            self,
            "features: NX {}  SMEP {}  PGE {}  APIC {}  TSC {}",
            cpu::has(cpu::Feature::Nx),
            cpu::has(cpu::Feature::Smep),
            cpu::has(cpu::Feature::Pge),
            cpu::has(cpu::Feature::Apic),
            cpu::has(cpu::Feature::Tsc)
        );
        // WP13.4: режим простоя и счётчики входов — доказательство ветки.
        let (mwait_entries, hlt_entries) = cpu::idle_entries();
        match cpu::idle_mode() {
            cpu::IdleMode::Mwait { line_bytes } => outln!(
                self,
                "idle: mwait (monitor line {}B, C1) entries mwait={} hlt={}",
                line_bytes, mwait_entries, hlt_entries
            ),
            cpu::IdleMode::HltUnsupported => outln!(
                self,
                "idle: hlt (mwait unsupported) entries mwait={} hlt={}",
                mwait_entries, hlt_entries
            ),
        }
        let cpus = acpi::info().map(|a| a.cpus.as_slice().len()).unwrap_or(1);
        if let Some(a) = acpi::info() {
            let ids: Vec<String> = a.cpus.as_slice().iter().map(|id| alloc::format!("{}", id)).collect();
            outln!(self, "MADT APIC IDs: {}{}", ids.join(", "), if a.cpus.truncated { " (truncated)" } else { "" });
        }
        if time::tickless() {
            outln!(self, "local APIC id {} (ACPI reports {} CPU(s), {} online), timer: TSC-deadline, tickless",
                    interrupts::apic::id(), cpus, crate::smp::online_cpus());
        } else {
            outln!(
                self,
                "local APIC id {} (ACPI reports {} CPU(s), {} online), timer: {:?} at {} Hz",
                interrupts::apic::id(),
                cpus,
                crate::smp::online_cpus(),
                interrupts::timer_source(),
                time::HZ
            );
        }
        let pc = percpu::current();
        outln!(
            self,
            "interrupts {}, syscalls {}, context switches {}",
            pc.interrupts.load(Ordering::Relaxed),
            pc.syscalls.load(Ordering::Relaxed),
            pc.context_switches.load(Ordering::Relaxed)
        );
        let (scancodes, events, dropped) = keyboard::stats();
        outln!(self, "keyboard: {} scancodes, {} events, {} dropped", scancodes, events, dropped);
        let (req, inv, syn) = crate::tlb::stats();
        outln!(self, "tlb shootdown: {} requests, {} AP flushes, {} lazy syncs", req, inv, syn);
        if inv > 0 { outln!(self, "tlb: AP shootdown active"); }
        outln!(self, "ahci msi: vector {:#x}, {} interrupts", interrupts::VECTOR_AHCI, crate::ahci::irq_count());
        match crate::net::backend_irq_line() {
            Some(line) => outln!(self, "e1000 irq: IOAPIC GSI {}, {} interrupts", line, crate::net::irq_count()),
            None => outln!(self, "e1000 msi: vector {:#x}, {} interrupts", interrupts::VECTOR_E1000, crate::net::irq_count()),
        }
        outln!(self, "tlb epoch: {}", crate::tlb::epoch());
        // 15.5 строка 17: масштаб штатного профиля и честные пределы
        // адресации рядом, чтобы 256 слотов не читались как обещание
        // 256 адресатов внешних IRQ без interrupt remapping.
        outln!(
            self,
            "scale: cpu slots {}, apic mode {}, unremapped irq dest limit 254 (ioapic/msi 8-bit), online {}",
            percpu::CPU_SLOTS,
            interrupts::apic::mode_name(),
            crate::smp::online_cpus()
        );
        percpu::for_each_cpu(|pc| {
            outln!(
                self,
                "cpu {}: apic {} timer-ap {} irqs {} ipi {} switches {}",
                pc.cpu_id,
                pc.apic_id(),
                pc.timer_ap_received.load(Ordering::Relaxed),
                pc.irqs.load(Ordering::Relaxed),
                pc.ipi_received.load(Ordering::Relaxed),
                pc.context_switches.load(Ordering::Relaxed)
            );
        });
    }

    fn cmd_colors(&mut self) {
        let names = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"];
        for (i, name) in names.iter().enumerate() {
            outln!(self, "\x1b[3{}m{:<8}\x1b[0m \x1b[9{}m{:<8}\x1b[0m \x1b[4{}m      \x1b[10{}m      \x1b[0m", i, name, i, name, i, i);
        }
        let mut cube = String::new();
        for i in 16..232 {
            let _ = write!(cube, "\x1b[48;5;{}m ", i);
            if (i - 16) % 72 == 71 {
                cube.push_str("\x1b[0m\n");
            }
        }
        out!(self, "{}\x1b[0m", cube);
        let mut ramp = String::new();
        for i in 0..64u32 {
            let _ = write!(ramp, "\x1b[48;2;{};{};{}m ", i * 4, 255 - i * 4, 128);
        }
        outln!(self, "{}\x1b[0m  24-bit", ramp);
        outln!(self, "\x1b[1mbold\x1b[0m \x1b[7mreverse\x1b[0m \x1b[1;33mbold yellow\x1b[0m");
    }

    fn cmd_crash(&mut self, args: &[&str]) {
        match args.first().copied() {
            // SAFETY: int3 обрабатывается обработчиком #BP и возвращает управление.
            Some("bp") => unsafe { core::arch::asm!("int3") },
            // SAFETY: намеренное #UD в ядре — обработчик печатает дамп и останавливает систему.
            Some("ud") => unsafe { core::arch::asm!("ud2") },
            // WP3.3: паника ядра — проверка пути дампа (panic.rs -> crashdump).
            Some("panic") => panic!("deliberate panic from the shell (crash panic)"),
            // WP10.5: переполнение буфера портит канарейку; эпилог обязан
            // уйти в __stack_chk_fail -> паника "stack smashing detected".
            Some("stack-smash") => {
                crate::println!("smashing a kernel stack canary (stack protector must panic)");
                core::hint::black_box(crate::stack_protector::deliberate_smash());
            }
            Some("marker") => match crate::crashdump::arm_marker() {
                Ok(phys) => outln!(self, "crash marker: heap page phys {:#x} magic {} (after reboot: dumpcat mem {:#x} 64)", phys, crate::crashdump::MARKER_MAGIC, phys),
                Err(e) => errln!("crash marker: {}", e),
            },
            Some("hang-ap") => {
                crate::smp::arm_crash_sample();
                outln!(self, "crash NMI: IF=0 test armed for next fatal stop");
            }
            Some("pf") => {
                // SAFETY: намеренное чтение неотображённого адреса ядра — #PF с CR2 и остановка.
                let v = unsafe { core::ptr::read_volatile(0xFFFF_9000_DEAD_0000 as *const u64) };
                core::hint::black_box(v);
            }
            Some("df") => {
                crate::println!("overflowing a kernel thread stack: #PF on the guard page -> #DF on IST1");
                if let Err(e) = scheduler::spawn_kernel("overflow", overflow_thread, 0) {
                    errln!("crash: {}", errno::describe(e));
                }
                time::sleep_ms(1000);
            }
            _ => errln!("usage: crash <bp|ud|pf|df|panic|hang-ap|stack-smash|marker>"),
        }
    }

    /// One pinned kernel task at a time; each is reaped before advancing, so
    /// the task table is not the bound on how many CPU slots can be checked.
    fn cmd_wp86check(&mut self, args: &[&str]) {
        let [seed] = args else { errln!("usage: wp86check <nonzero decimal u32>"); return; };
        let Ok(seed) = seed.parse::<u32>() else { errln!("wp86check: bad seed"); return; };
        if seed == 0 { errln!("wp86check: zero seed rejected"); return; }
        let slots = scheduler::online_mask();
        crate::serial_println!("WP86 WORK BEGIN seed={} slots={}", seed, slots.iter().count());
        for slot in slots.iter() {
            let arg = (u64::from(seed) << 32) | u64::from(slot);
            let pid = match scheduler::spawn_kernel_pinned(slot, "wp86-proof", wp86_worker, arg) {
                Ok(pid) => pid,
                Err(e) => { errln!("wp86check: slot {} spawn: {}", slot, errno::describe(e)); return; }
            };
            match process::wait(Some(pid)) {
                Ok((reaped, 0)) if pid == reaped =>
                    crate::serial_println!("WP86 REAP seed={} slot={} pid={} status=0", seed, slot, pid),
                _ => { errln!("wp86check: slot {} did not exit cleanly", slot); return; }
            }
        }
        crate::serial_println!("WP86 WORK END seed={} slots={}", seed, slots.iter().count());
    }

    fn cmd_demo(&mut self) {
        // WP8.8: по потоку на каждый онлайн CPU, но не меньше трёх разных режимов.
        let threads = u64::from(crate::smp::online_cpus().max(3));
        outln!(self, "spawning {} kernel threads: A yields, B sleeps, C.. busy-loop (preempted by the timer)", threads);
        let mut finished = 0;
        let mut pids = Vec::with_capacity(threads as usize);
        while finished < threads {
            let mut failed = false;
            for i in finished..threads {
                // WP8.2: привязку не задаём, работу распределяет балансировщик.
                let name = format!("demo-{}", demo_label(i));
                match scheduler::spawn_kernel(&name, demo_thread, i) {
                    Ok(pid) => pids.push(pid),
                    // При заполнении таблицы задач освобождаем свои слоты через wait.
                    // Если не запустили ни одного потока, повторять попытку бессмысленно.
                    Err(errno::EAGAIN) if !pids.is_empty() => break,
                    Err(e) => {
                        errln!("demo: {}: {}", name, errno::describe(e));
                        failed = true;
                        break;
                    }
                }
            }
            // Даже после ошибки собираем всех уже созданных потомков.
            for pid in pids.drain(..) {
                match process::wait(Some(pid)) {
                    Ok((_, 0)) => {
                        finished += 1;
                        continue;
                    }
                    Ok((_, code)) => errln!("demo: pid {} exited with code {}", pid, code),
                    Err(e) => errln!("demo: wait for pid {}: {}", pid, errno::describe(e)),
                }
                failed = true;
            }
            if failed {
                return;
            }
        }
        outln!(self, "all demo threads finished: {}", finished);
    }

    /// WP1.4: состояние сети.
    // ---- WP3.1: модули ядра ----

    fn lkm_error(cmd: &str, what: &str, e: &crate::lkm::LkmError) {
        if e.detail.is_empty() {
            errln!("{}: {}: {}", cmd, what, errno::describe(e.code));
        } else {
            errln!("{}: {}: {} ({})", cmd, what, errno::describe(e.code), e.detail);
        }
    }

    fn cmd_insmod(&mut self, args: &[&str]) {
        let Some(path) = args.first() else {
            errln!("usage: insmod <file.ko>");
            return;
        };
        match crate::lkm::load(&self.cwd, path) {
            Ok(m) => {
                desktop::push_notification(&format!("lkm: {} loaded", m.name));
                outln!(
                    self,
                    "lkm: {} loaded at {:#x}-{:#x} (slot {}): {} pages, {} relocations, {} imported symbols, {} RELRO page(s); dependencies: {}; {} exported symbol(s) in symbolization snapshot; journal #{}",
                    m.name,
                    m.start,
                    m.end,
                    m.slot,
                    m.pages,
                    m.relocs,
                    m.imports,
                    m.relro_pages,
                    if m.deps.is_empty() { String::from("none") } else { m.deps.join(", ") },
                    m.symbols,
                    m.journal_seq
                );
            }
            Err(e) => {
                Self::lkm_error("insmod", path, &e);
                #[cfg(feature = "wp94-module-heap")]
                if e.slot_retained {
                    errln!("insmod: slot retained, module frames in use: {}", crate::lkm::frames_in_use());
                    return;
                }
                errln!("insmod: rolled back, module frames in use: {}", crate::lkm::frames_in_use());
            }
        }
    }

    fn cmd_rmmod(&mut self, args: &[&str]) {
        let Some(name) = args.first() else {
            errln!("usage: rmmod <name>");
            return;
        };
        match crate::lkm::unload(name) {
            Ok(u) => {
                outln!(
                    self,
                    "lkm: {} unloaded: freed {} frames ({} pages + {} page table), {} frames leaked, slot {}; module frames in use: {}; released dependencies: {}; journal #{}",
                    name,
                    u.pages + u.tables,
                    u.pages,
                    u.tables,
                    u.leaked,
                    if u.slot_clear { "clear" } else { "NOT CLEAR" },
                    crate::lkm::frames_in_use(),
                    if u.released_deps.is_empty() { String::from("none") } else { u.released_deps.join(", ") },
                    u.journal_seq
                );
                #[cfg(feature = "wp94-module-heap")]
                if let Some(bytes) = u.reclaimed_heap_bytes {
                    outln!(self, "lkm: {} leaked {} bytes, reclaimed {} bytes", name, bytes, bytes);
                }
            }
            Err(e) => Self::lkm_error("rmmod", name, &e),
        }
    }

    fn cmd_lsmod(&mut self) {
        let modules = crate::lkm::list();
        #[cfg(feature = "wp94-module-heap")]
        {
            outln!(self, "{:<14} {:<37} {:>5} {:>6} {:>7} {:>5} {:>10} {}",
                "MODULE", "RANGE", "PAGES", "RELOCS", "IMPORTS", "USERS", "HEAP_BYTES", "DEPS");
            for m in &modules {
                let bytes = m.heap_bytes.map_or_else(|| String::from("—"), |n| format!("{n}"));
                let deps = if m.deps.is_empty() { String::from("-") } else { m.deps.join(",") };
                outln!(
                    self,
                    "{:<14} {:#x}-{:#x} {:>5} {:>6} {:>7} {:>5} {:>10} {}",
                    m.name, m.start, m.end, m.pages, m.relocs, m.imports, m.users, bytes, deps
                );
            }
        }
        #[cfg(not(feature = "wp94-module-heap"))]
        outln!(self, "{:<12} {:<37} {:>5} {:>6} {:>7} {:>5} {}", "MODULE", "RANGE", "PAGES", "RELOCS", "IMPORTS", "USERS", "DEPS");
        #[cfg(not(feature = "wp94-module-heap"))]
        for m in &modules {
            let deps = if m.deps.is_empty() { String::from("-") } else { m.deps.join(",") };
            outln!(
                self,
                "{:<12} {:#x}-{:#x} {:>5} {:>6} {:>7} {:>5} {}",
                m.name,
                m.start,
                m.end,
                m.pages,
                m.relocs,
                m.imports,
                m.users,
                deps
            );
        }
        outln!(self, "{} module(s), {} frames held by modules", modules.len(), crate::lkm::frames_in_use());
    }

    /// 15.5 строка 10: явный ABI модулей в госте — тот же набор, что
    /// `abi::module_abi` и `docs/module-abi.md` (сверяется check-modules).
    fn cmd_modabi(&mut self) {
        use abi::module_abi as m;
        outln!(self, "module ABI v{}: kernel exports: {}", m::MODULE_ABI_VERSION, m::KERNEL_EXPORT_NAMES.join(" "));
        outln!(self, "module ABI v{}: runtime symbols: {}", m::MODULE_ABI_VERSION, m::RUNTIME_SYMBOL_NAMES.join(" "));
        outln!(self, "module ABI v{}: heap profile exports: {}", m::MODULE_ABI_VERSION, m::HEAP_EXPORT_NAMES.join(" "));
        outln!(self, "module ABI v{}: entry points: {} (exit optional); heap hooks: {}",
            m::MODULE_ABI_VERSION, m::MODULE_ENTRY_NAMES.join(" "), m::HEAP_HOOK_NAMES.join(" "));
    }


    /// WP10.4: политика подписи модулей — режим, доверенные ключи,
    /// журнал решений; переключение режима только root и журналируется.
    fn cmd_modsig(&mut self, args: &[&str]) {
        use abi::module_sig::Mode;
        match args {
            [] | ["status"] => {
                let (mode, keys, source) = crate::lkm::sig_status();
                outln!(self, "modsig: mode={} trusted_keys={} config={}", mode.name(), keys.len(), source);
            }
            ["keys"] => {
                let (_, keys, _) = crate::lkm::sig_status();
                if keys.is_empty() {
                    outln!(self, "modsig: no trusted keys");
                }
                for key in keys {
                    let fp: String = key.public_key[..8].iter().map(|b| format!("{:02x}", b)).collect();
                    outln!(self, "modsig key {} {}...{}{}", key.id, fp,
                        if key.test_only { " TEST ONLY" } else { "" },
                        if key.revoked { " REVOKED" } else { "" });
                }
            }
            ["journal"] => {
                let lines = crate::lkm::sig_journal_lines();
                if lines.is_empty() {
                    outln!(self, "modsig journal: empty");
                }
                for line in lines {
                    outln!(self, "{}", line);
                }
            }
            ["mode", name] => {
                if !self.require_root("modsig") {
                    return;
                }
                let mode = match *name {
                    "warn" => Mode::Warn,
                    "enforce" => Mode::Enforce,
                    _ => {
                        errln!("usage: modsig mode warn|enforce");
                        return;
                    }
                };
                if !crate::lkm::sig_set_mode(mode) {
                    errln!("modsig: mode downgrade refused (built-in trust anchor)");
                }
            }
            _ => errln!("usage: modsig [status|keys|journal|mode warn|enforce]"),
        }
    }

    /// 15.5 строка 10: адрес экспорта и его символизация тем же снимком,
    /// что использует бэктрейс паники и dumpcat.
    fn cmd_modsym(&mut self, args: &[&str]) {
        let [name, symbol] = args else {
            errln!("usage: modsym <module> <symbol>");
            return;
        };
        match crate::lkm::symbol_addr(name, symbol) {
            Ok(addr) => {
                let sym = crate::lkm::symbolize(addr);
                let sym4 = crate::lkm::symbolize(addr + 4);
                outln!(
                    self,
                    "modsym: {}.{} at {:#x} symbolizes as {}; +4 as {}",
                    name,
                    symbol,
                    addr,
                    sym.as_ref().map_or("<none>", |s| s.as_str()),
                    sym4.as_ref().map_or("<none>", |s| s.as_str())
                );
            }
            Err(e) => Self::lkm_error("modsym", name, &e),
        }
    }

    fn cmd_modcall(&mut self, args: &[&str]) {
        let [name, symbol] = args else {
            errln!("usage: modcall <module> <symbol>");
            return;
        };
        match crate::lkm::call(name, symbol) {
            Ok(v) => outln!(self, "modcall: {}.{}() = {}", name, symbol, v),
            Err(e) => Self::lkm_error("modcall", name, &e),
        }
    }

    // ---- WP3.2: live patching ----

    fn lp_values(values: &[(u32, u64)]) -> String {
        let parts: Vec<String> = values.iter().map(|(cpu, v)| format!("cpu{}={}", cpu, v)).collect();
        parts.join(" ")
    }

    fn lp_result(&mut self, what: &str, r: Result<crate::livepatch::LpReport, crate::livepatch::LpError>) {
        match r {
            Ok(rep) => match rep.uniform() {
                Some(v) => outln!(
                    self,
                    "livepatch: {} {} ({}; stopped {} CPU(s)); entry byte {:#04x} on {} CPU(s)",
                    rep.target,
                    what,
                    rep.via,
                    rep.stopped,
                    v,
                    rep.values.len()
                ),
                None => errln!("livepatch: {} {}: CPUs disagree: {}", rep.target, what, Self::lp_values(&rep.values)),
            },
            // WP9.2 приёмка: отказ проверки ABI печатается ровно так.
            Err(e) if e.abi_mismatch => errln!("livepatch: ABI mismatch: {}", e.detail),
            Err(e) => errln!("livepatch: {}: {} ({})", what, errno::describe(e.code), e.detail),
        }
    }

    fn cmd_livepatch(&mut self, args: &[&str]) {
        match args {
            [] | ["status"] => {
                let rows = crate::livepatch::status();
                if rows.is_empty() {
                    outln!(self, "livepatch: no active patches");
                }
                for row in rows {
                    match &row.draining {
                        None => outln!(
                            self,
                            "  {} at {:#x}: PATCHED -> {} ({:#x}); entry byte {:#04x}",
                            row.target,
                            row.addr,
                            row.label,
                            row.replacement,
                            row.entry
                        ),
                        // WP9.3.3: вход уже NOP, pin модуля удерживается
                        // до выхода задач из замены.
                        Some((blockers, incomplete)) => {
                            let who = blockers
                                .iter()
                                .map(|pid| format!("pid {}", pid))
                                .collect::<Vec<_>>()
                                .join(", ");
                            outln!(
                                self,
                                "  {} at {:#x}: DRAINING (was -> {}); entry byte {:#04x}; blocked by {}; {} incomplete scan(s)",
                                row.target,
                                row.addr,
                                row.label,
                                row.entry,
                                who,
                                incomplete
                            );
                        }
                    }
                }
            }
            ["test"] => match crate::livepatch::self_test() {
                Ok(msg) => outln!(self, "livepatch: self-test OK: {}", msg),
                Err(e) => errln!("livepatch: self-test FAILED: {}", e),
            },
            // WP9.2: основной путь — цели и замены из .cos_patch модуля.
            ["apply", module] => match crate::livepatch::apply_module(module) {
                Ok(reports) => {
                    for rep in reports {
                        let what = format!("-> {}", rep.label);
                        self.lp_result(&what, Ok(rep));
                    }
                }
                Err(e) => self.lp_result("apply", Err(e)),
            },
            ["apply", target, spec] => match spec.split_once(':') {
                Some((module, symbol)) => {
                    let r = crate::livepatch::apply_from_module(target, module, symbol);
                    let what = format!("-> {}", spec);
                    self.lp_result(&what, r);
                }
                None => errln!("usage: livepatch apply <function> <module>:<symbol>"),
            },
            ["revert", target] => {
                let r = crate::livepatch::revert(target);
                self.lp_result("reverted", r);
            }
            // WP9.3.1: стенд спящего внутри lp_demo_wait (семантика до drain).
            ["sleep-spawn"] => match crate::livepatch::sleeper_spawn() {
                Ok(pid) => outln!(self, "livepatch: sleeper pid {} blocked inside lp_demo_wait", pid),
                Err(e) => errln!("livepatch: sleep-spawn: {} ({})", errno::describe(e.code), e.detail),
            },
            ["sleep-call"] => match crate::livepatch::sleeper_new_call() {
                Ok(v) => outln!(
                    self,
                    "livepatch: new call lp_demo_wait(20) = {}, sleeper still blocked in old code",
                    v
                ),
                Err(e) => errln!("livepatch: sleep-call: {} ({})", errno::describe(e.code), e.detail),
            },
            ["sleep-wake"] => match crate::livepatch::sleeper_wake() {
                Ok((value, _, true)) => outln!(
                    self,
                    "livepatch: sleeper in replacement returned {}",
                    value
                ),
                Ok((old, Some(new), false)) => outln!(
                    self,
                    "livepatch: sleeper in old lp_demo_wait returned {}, new call {}",
                    old, new
                ),
                Ok((old, None, false)) => {
                    outln!(self, "livepatch: sleeper in old lp_demo_wait returned {}", old)
                }
                Err(e) => errln!("livepatch: sleep-wake: {} ({})", errno::describe(e.code), e.detail),
            },
            // WP9.3.4: kill спящего внутри цели/замены — выход из
            // drain, который сам не проснётся; зомби с кадром модуля
            // на мёртвом стеке блокером не считается.
            ["sleep-kill"] => match crate::livepatch::sleeper_kill() {
                Ok(rep) if rep.in_replacement => outln!(
                    self,
                    "livepatch: sleeper pid {} killed inside replacement; zombie stack dead, {} blocker(s) inside lpsleep",
                    rep.pid,
                    rep.module_blockers.unwrap_or(0)
                ),
                Ok(rep) => outln!(
                    self,
                    "livepatch: sleeper pid {} killed inside old lp_demo_wait; zombie stack dead",
                    rep.pid
                ),
                Err(e) => errln!("livepatch: sleep-kill: {} ({})", errno::describe(e.code), e.detail),
            },
            // WP9.3.2: сканер стеков всех задач (блокеры диапазона).
            ["stacks", name] => match crate::livepatch::scan_stacks(name) {
                Ok(rep) => {
                    let mut line = format!(
                        "livepatch: stacks: {} task(s) inside {}",
                        rep.blockers.len(),
                        name
                    );
                    for b in &rep.blockers {
                        line.push_str(&format!(" (pid {}, {})", b.pid, b.state));
                    }
                    if rep.incomplete > 0 {
                        line.push_str(&format!("; {} incomplete scan(s)", rep.incomplete));
                    }
                    line.push_str(&format!("; scanned {} task(s)", rep.scanned));
                    outln!(self, "{}", line);
                }
                Err(e) => errln!("livepatch: stacks: {} ({})", errno::describe(e.code), e.detail),
            },
            _ => errln!("usage: livepatch [status|test|apply <module>|apply <function> <module>:<symbol>|revert <function>|stacks <function|module>|sleep-spawn|sleep-call|sleep-wake|sleep-kill]"),
        }
    }

    // ---- WP6.2: замер диска ----

    // ---- WP9.7.1/9.7.2: kexec --check/--stage (без перехода) ----

    fn cmd_kexec(&mut self, args: &[&str]) {
        match args {
            ["--check", path] => match crate::kexec::check(&self.cwd, path) {
                Ok(report) => outln!(self, "kexec: {report}"),
                Err(reason) => errln!("kexec: {reason}"),
            },
            ["--stage", path] => match crate::kexec::stage(&self.cwd, path) {
                Ok(report) => outln!(self, "kexec: {report}"),
                Err(reason) => errln!("kexec: {reason}"),
            },
            _ => errln!("usage: kexec --check <path> | kexec --stage <path>"),
        }
    }

    fn cmd_storage(&mut self, args: &[&str]) {
        match args {
            [] => outln!(self, "{}", vfs::storage_report()),
            ["test"] => match vfs::storage_test() {
                Ok(line) => outln!(self, "{}", line),
                Err(e) => errln!("storage test: {}", errno::describe(e)),
            },
            ["check"] => match vfs::storage_check() {
                Ok(line) => outln!(self, "{}", line),
                Err(e) => errln!("storage check: {}", errno::describe(e)),
            },
            _ => errln!("usage: storage [test|check]"),
        }
    }

    fn cmd_diskbench(&mut self) {
        let (irqs, waits) = (crate::ahci::irq_count(), crate::ahci::irq_waits());
        // Таймер — 10 мс: 512 КиБ достаточно, чтобы замер уложился в десятки мс,
        // и при этом смоук-шаг не тратит время на чтение десятков МиБ.
        match vfs::disk_bench(512 * 1024) {
            Ok((multi, single)) => {
                let rate = |kib: u64, ms: u64| format!("{}", kib * 1000 / ms.max(10) / 1024);
                outln!(
                    self,
                    "disk bench: 512 KiB in {} ms ({} MiB/s, {} KiB per command); 64 KiB sector by sector in {} ms ({} MiB/s); {} interrupts, {} irq-completed commands",
                    multi,
                    rate(512, multi),
                    crate::ahci::MAX_SECTORS / 2,
                    single,
                    rate(64, single),
                    crate::ahci::irq_count() - irqs,
                    crate::ahci::irq_waits() - waits
                );
            }
            Err(e) => errln!("diskbench: {}", errno::describe(e)),
        }
    }

    // ---- WP3.3: crash dump ----

    fn cmd_dumpcat(&mut self, args: &[&str]) {
        match args {
            [] => match crate::crashdump::describe() {
                Ok(Some(lines)) => {
                    for line in lines {
                        outln!(self, "{}", line);
                    }
                }
                Ok(None) => outln!(self, "crash dump: none recorded in {}", crate::crashdump::DUMP_PATH),
                Err(e) => errln!("dumpcat: {}: {}", crate::crashdump::DUMP_PATH, errno::describe(e)),
            },
            ["clear"] => match crate::crashdump::clear() {
                Ok(()) => outln!(self, "crash dump cleared"),
                Err(e) => errln!("dumpcat: clear: {}", errno::describe(e)),
            },
            ["mem", addr] => self.cmd_dumpcat_mem(addr, None),
            ["mem", addr, len] => self.cmd_dumpcat_mem(addr, Some(len)),
            _ => errln!("usage: dumpcat [clear|mem <phys> [len]]"),
        }
    }

    fn cmd_dumpcat_mem(&mut self, addr: &str, len: Option<&str>) {
        let parse = |text: &str| -> Option<u64> {
            match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16).ok(),
                None => text.parse().ok(),
            }
        };
        let (Some(phys), len) = (parse(addr), len.map(parse)) else {
            errln!("usage: dumpcat mem <phys> [len] (phys/len decimal or 0x hex)");
            return;
        };
        let len = match len {
            None => 256usize,
            Some(Some(n)) if (1..=8192).contains(&n) => n as usize,
            _ => {
                errln!("dumpcat mem: len must be 1..=8192");
                return;
            }
        };
        match crate::crashdump::mem(phys, len) {
            Ok(lines) => {
                for line in lines {
                    outln!(self, "{}", line);
                }
            }
            Err(e) => errln!("{}", e),
        }
    }

    fn cmd_net(&mut self, args: &[&str]) {
        // WP9.6.2: stop/start/restart встроенного e1000 (стенд quiesce
        // перед выносом драйвера в .ko); без аргумента — статус как раньше.
        // WP10.6.2: управление устройством — root-only, статус открыт.
        if matches!(args.first().copied(), Some("stop" | "start" | "restart"))
            && !self.require_root("net")
        {
            return;
        }
        match args.first().copied() {
            None => {}
            Some("stop") => {
                if let Err(e) = crate::net::stop_e1000() {
                    errln!("{}", e);
                }
                return;
            }
            Some("start") => {
                if let Err(e) = crate::net::start_e1000() {
                    errln!("{}", e);
                }
                return;
            }
            Some("restart") => {
                if let Err(e) = crate::net::restart_e1000() {
                    errln!("{}", e);
                }
                return;
            }
            Some(_) => {
                errln!("usage: net [stop|start|restart]");
                return;
            }
        }
        if !crate::net::is_ready() {
            errln!("net: no network device");
            return;
        }
        let (rx, tx, errs) = crate::net::stats();
        outln!(self, "net: MAC {} link {}", crate::net::mac_str(&crate::net::mac()),
            if crate::net::link_up() { "up" } else { "down" });
        let c = crate::net::config();
        outln!(self, "net: IP {} netmask {} gateway {} DNS {} DNS2 {}",
            crate::net::ip_str(c.ip), crate::net::ip_str(c.netmask),
            crate::net::ip_str(c.gateway), crate::net::ip_str(c.dns),
            crate::net::ip_str(c.dns2));
        outln!(self, "net: RX {} TX {} errors {}", rx, tx, errs);
        // 15.5 row15: бэкенд и его прерывания видны снаружи (virtio INTx).
        outln!(self, "net: backend {} irq {} {} interrupts",
            crate::net::backend_name().unwrap_or("none"),
            if crate::net::irq_enabled() { "on" } else { "off" },
            crate::net::irq_count());
        outln!(self, "net: IPv6 {} link-local {} source {}",
            crate::net::ipv6::addr_str(crate::net::ipv6::our_addr()),
            crate::net::ipv6::addr_str(crate::net::ipv6::link_local()),
            crate::net::ipv6::addr_source());
    }

    fn cmd_boot_stage(&mut self, args: &[&str]) {
        use abi::boot_control::{Slot, DEFAULT_TRIES};
        let parsed = match args {
            ["A"] => Some((Slot::A, DEFAULT_TRIES)),
            ["B"] => Some((Slot::B, DEFAULT_TRIES)),
            ["A", tries] => tries.parse::<u8>().ok().map(|t| (Slot::A, t)),
            ["B", tries] => tries.parse::<u8>().ok().map(|t| (Slot::B, t)),
            _ => None,
        };
        match parsed {
            Some((slot, tries)) => match crate::boot_control::stage(slot, tries) {
                Ok(msg) => outln!(self, "{}", msg),
                Err(e) => errln!("boot-stage: {}", e),
            },
            None => errln!("usage: boot-stage <A|B> [tries 1..=3]"),
        }
    }

    fn cmd_liveram(&mut self) {
        if vfs::live_ram() {
            outln!(
                self,
                "liveram: on (root read-only, writes denied={}, EROFS)",
                vfs::live_denied_writes()
            );
        } else {
            outln!(self, "liveram: off (normal read-write boot)");
        }
    }

    /// WP13.2: диагностика xHCI и read-only FAT сменного образа:
    /// `usb` — статус, `usb ls [path]`, `usb cat <path>` (13.2.4).
    fn cmd_usb(&mut self, args: &[&str]) {
        match args {
            ["ls", rest @ ..] => {
                let path = rest.first().copied().unwrap_or("/");
                match crate::xhci::msc_ls(path) {
                    Ok(entries) => {
                        for (name, size, is_dir) in &entries {
                            outln!(self, "usb: {}{} {}", name, if *is_dir { "/" } else { "" }, size);
                        }
                        outln!(self, "usb: {} entries on mass storage (read-only)", entries.len());
                    }
                    Err(e) => errln!("{}", e),
                }
                return;
            }
            ["cat", path] => {
                match crate::xhci::msc_cat(path) {
                    Ok(data) => {
                        let text = String::from_utf8_lossy(&data).into_owned();
                        out!(self, "{}", text);
                        if !text.is_empty() && !text.ends_with('\n') {
                            outln!(self);
                        }
                    }
                    Err(e) => errln!("{}", e),
                }
                return;
            }
            [] => {}
            _ => {
                errln!("usage: usb [ls [path]|cat <path>]");
                return;
            }
        }

        let Some(st) = crate::xhci::status() else {
            outln!(self, "usb: no xHCI controller (PCI class 0c:03:30 not found)");
            return;
        };
        outln!(
            self,
            "usb: xHCI {:04x}:{:04x} version {}.{:02x} BAR {:#x} slots {}/{} ports {} {} noop={} events={} port-changes={}",
            st.vendor, st.device, st.version >> 8, st.version & 0xFF, st.bar,
            st.slots_enabled, st.max_slots, st.max_ports,
            if st.running { "running" } else { "halted" },
            if st.noop_ok { "ok" } else { "failed" },
            st.events, st.port_changes
        );
        let mut connected = 0;
        for (i, port) in st.ports.iter().enumerate().take(st.max_ports as usize) {
            if port.connected() {
                connected += 1;
                outln!(
                    self,
                    "usb: port {} connected speed={} enabled={} powered={} pls={} portsc={:#010x}",
                    i + 1, crate::xhci::speed_name(port.speed()), port.enabled(),
                    port.powered(), port.link_state(), port.portsc
                );
            }
        }
        for entry in st.devices.iter().flatten() {
            let dev = entry.status;
            outln!(
                self,
                "usb: device slot {} port {} speed={} vid:pid={:04x}:{:04x} class={:02x}/{:02x}/{:02x} ep0={} config={} interfaces={} route={:#x} parent-slot={} hub-port={}",
                dev.slot, dev.port + 1, crate::xhci::speed_name(dev.speed),
                dev.vendor, dev.product, dev.class, dev.subclass, dev.protocol,
                dev.ep0_max_packet, dev.config_value, dev.num_interfaces,
                dev.route, dev.parent_slot, dev.hub_port
            );
            if dev.class == 9 {
                outln!(self, "usb: hub ports={} {} downstream={}",
                    entry.hub_ports,
                    if entry.hub_active { "active" } else { "inactive" },
                    st.devices.iter().flatten()
                        .filter(|d| d.status.parent_slot == dev.slot).count());
            }
            if let Some(e) = entry.hub_error {
                outln!(self, "usb: hub setup failed: {}", e);
            }
            if let Some(hid) = dev.hid {
                outln!(self, "usb: hid boot keyboard interface {} ep {:#04x} maxpacket={} interval={} {} reports={}",
                    hid.interface, hid.ep_addr, hid.max_packet, hid.interval,
                    if entry.hid_active { "active" } else { "inactive" }, entry.hid_reports);
            }
            if let Some(e) = entry.hid_error {
                outln!(self, "usb: HID setup failed: {}", e);
            }
            if let Some(msc) = dev.msc {
                let vendor = core::str::from_utf8(&entry.msc_vendor).unwrap_or("?").trim();
                let product = core::str::from_utf8(&entry.msc_product).unwrap_or("?").trim();
                outln!(self, "usb: mass storage BOT interface {} ep-in {:#04x} ep-out {:#04x} {} {} {} blocks={} block-size={} reads={} read-only",
                    msc.interface, msc.ep_in, msc.ep_out,
                    if entry.msc_active { "active" } else { "inactive" },
                    vendor, product, entry.msc_blocks, entry.msc_block_size, entry.msc_reads);
            }
            if let Some(e) = entry.msc_error {
                outln!(self, "usb: mass storage setup failed: {}", e);
            }
        }
        if let Some(e) = st.enum_error {
            outln!(self, "usb: enumeration failed: {}", e);
        }
        outln!(self, "usb: {} of {} ports connected; {} device(s) enumerated; hotplug attach={} detach={} irq={} irqs={} (WP13.2.6: hubs active)",
            connected, st.max_ports, st.device_count, st.attaches, st.detaches,
            if st.msix { "msi-x" } else if st.msi { "msi" } else { "polling" }, st.irqs);
    }

    /// WP1.4: ICMP echo.
    /// WP13.3.1: диагностика ACPI/AML — namespace, _S5/_PTS, SCI.
    fn cmd_acpi(&mut self, args: &[&str]) {
        if args.first() == Some(&"call") {
            // WP13.3.2: acpi call <\path> [int...] — исполнение метода AML.
            let Some(path) = args.get(1) else {
                outln!(self, "usage: acpi call <\\path> [int...]");
                return;
            };
            let mut values = Vec::new();
            for arg in &args[2..] {
                match parse_number(arg) {
                    Some(v) => values.push(acpi::aml::Value::Integer(v)),
                    None => {
                        outln!(self, "acpi: bad integer argument {}", arg);
                        return;
                    }
                }
            }
            match acpi::eval_method(path, &values) {
                Ok(acpi::aml::Value::Integer(v)) => outln!(self, "acpi: call {} -> {}", path, v),
                Ok(acpi::aml::Value::String(text)) => {
                    outln!(self, "acpi: call {} -> {:?}", path, String::from_utf8_lossy(&text))
                }
                Ok(other) => outln!(self, "acpi: call {} -> {:?}", path, other),
                Err(e) => outln!(self, "acpi: call {} failed: {}", path, e),
            }
            return;
        }
        let Some(a) = acpi::info() else {
            outln!(self, "acpi: no ACPI tables");
            return;
        };
        outln!(self, "acpi: rev {} tables {} dsdt={} ssdt={} sci-irq={} pm1a-evt={:#x} pm1a-cnt={:#x} gpe0={:#x}",
            a.revision, a.table_count, a.dsdt_found, a.ssdt_count, a.sci_irq,
            a.pm1a_evt, a.pm1a_cnt, a.gpe0_blk);
        let ns = acpi::namespace();
        let devices = ns.count_kind(|k| matches!(k, acpi::aml::ObjectKind::Device));
        let regions = ns.count_kind(|k| matches!(k, acpi::aml::ObjectKind::Region { .. }));
        let fields = ns.count_kind(|k| matches!(k, acpi::aml::ObjectKind::Field { .. }));
        outln!(self, "acpi: aml objects={} methods={} devices={} regions={} fields={} parse-errors={}",
            ns.objects.len(), a.aml_methods, devices, regions, fields, ns.parse_errors);
        if let Some(e) = ns.first_error {
            outln!(self, "acpi: first aml error: {}", e);
            if let Some(table) = ns.tables.first() {
                let from = e.offset.saturating_sub(16);
                let to = (e.offset + 48).min(table.len());
                for chunk_start in (from..to).step_by(16) {
                    let chunk = &table[chunk_start..(chunk_start + 16).min(to)];
                    let hex: Vec<String> = chunk.iter().map(|b| alloc::format!("{:02x}", b)).collect();
                    outln!(self, "acpi: aml @{:#x}: {}", chunk_start, hex.join(" "));
                }
            }
        }
        match ns.s5_sleep_types() {
            Some((typa, typb)) => outln!(self, "acpi: _S5_ slp-typa={} slp-typb={} (namespace)", typa >> 10, typb >> 10),
            None => outln!(self, "acpi: _S5_ missing in namespace"),
        }
        outln!(self, "acpi: sci enabled={} count={} gpe-pending={:#x}",
            acpi::sci_enabled(), acpi::sci_count(), acpi::gpe_pending());
        outln!(self, "acpi: _PTS {} _GTS {}",
            if a.pts_found { "method" } else { "missing" },
            if matches!(ns.lookup("\\_GTS").map(|o| &o.kind), Some(acpi::aml::ObjectKind::Method { .. })) { "method" } else { "missing" });
    }

    fn cmd_ping(&mut self, args: &[&str]) {
        if !crate::net::is_ready() {
            errln!("ping: no network device");
            return;
        }
        let ip = match args.first() {
            Some(s) => match crate::net::parse_ip(s) {
                Some(ip) => ip,
                None => {
                    errln!("ping: invalid address '{}'", s);
                    return;
                }
            },
            None => crate::net::gateway(),
        };
        let mut received = 0;
        for seq in 1..=3u16 {
            if crate::net::icmp::ping(ip, seq, 700) {
                outln!(self, "64 bytes from {}: icmp_seq={} ttl=64", crate::net::ip_str(ip), seq);
                received += 1;
            } else {
                outln!(self, "request timeout for icmp_seq {}", seq);
            }
        }
        outln!(self, "{} packets transmitted, {} received", 3, received);
    }

    /// WP8.2: маска допустимых CPU задачи.
    fn cmd_affinity(&mut self, args: &[&str]) {
        let pid = match args.first() {
            Some(s) => match s.parse::<scheduler::Pid>() {
                Ok(pid) => pid,
                Err(_) => {
                    errln!("affinity: invalid pid '{}'", s);
                    return;
                }
            },
            None => scheduler::current_pid(),
        };
        if let Some(mask) = args.get(1) {
            // WP10.6.2: свою привязку менять можно, чужую — только root.
            if pid != scheduler::current_pid() && !self.require_root("affinity") {
                return;
            }
            let mask = match scheduler::CpuSet::parse_hex(mask) {
                Some(m) => m,
                None => {
                    errln!("affinity: invalid mask '{}'", mask);
                    return;
                }
            };
            match scheduler::set_affinity(pid, mask) {
                Ok(m) => outln!(self, "affinity: pid {} mask {:#x}", pid, m),
                Err(e) => errln!("affinity: {}", errno::describe(e)),
            }
            return;
        }
        match scheduler::affinity(pid) {
            Some(m) => outln!(self, "affinity: pid {} mask {:#x}", pid, m),
            None => errln!("affinity: no such process"),
        }
    }

    /// 15.5 строка 16: маршруты IRQ видны и проверяемы (`irq`,
    /// `/proc/interrupts`), переназначаемы на другой CPU с проверкой
    /// чтением обратно (`irq set`, root) и балансируются по онлайн CPU
    /// (`irq balance`, root). Счётчик — доставки именно этого вектора
    /// именно на CPU назначения.
    fn cmd_irq(&mut self, args: &[&str]) {
        match args {
            [] => {
                for line in interrupts::routes_text().lines() {
                    outln!(self, "{}", line);
                }
            }
            ["set", name, cpu] => {
                if !self.require_root("irq") {
                    return;
                }
                let Ok(slot) = cpu.parse::<u32>() else {
                    errln!("irq: invalid cpu '{}'", cpu);
                    return;
                };
                match interrupts::retarget(name, slot) {
                    Ok(msg) => outln!(self, "{}", msg),
                    Err(e) => errln!("irq: {}", e),
                }
            }
            ["balance"] => {
                if !self.require_root("irq") {
                    return;
                }
                match interrupts::balance() {
                    Ok(msg) => outln!(self, "{}", msg),
                    Err(e) => errln!("irq: {}", e),
                }
            }
            _ => errln!("usage: irq [set <ahci|e1000|xhci|irqN> <cpu>|balance]"),
        }
    }

    /// WP8.3: гоняет `entry` на `cpus` потоках (по одному на CPU) и возвращает тики.
    fn bench_run(&mut self, entry: extern "C" fn(u64), name: &str, cpus: u32) -> Option<u64> {
        let t0 = time::ticks();
        let mut pids = Vec::new();
        for i in 0..cpus {
            match scheduler::spawn_kernel_pinned(i, name, entry, u64::from(i)) {
                Ok(pid) => pids.push(pid),
                Err(e) => {
                    errln!("{}: {}", name, errno::describe(e));
                    return None;
                }
            }
        }
        for pid in pids {
            let _ = process::wait(Some(pid));
        }
        Some(time::ticks() - t0)
    }

    /// WP8.3: сравнительный замер MCS и ticket-замка под нагрузкой.
    fn cmd_lockbench(&mut self) {
        let cpus = crate::smp::online_cpus().min(4);
        if cpus < 2 {
            errln!("lockbench: need at least 2 CPUs");
            return;
        }
        *BENCH_MCS.lock() = 0;
        BENCH_TICKET_COUNT.store(0, Ordering::Relaxed);
        // Три прогона, берём минимум: в QEMU TCG разброс таймера заметен.
        let mut mcs = u64::MAX;
        let mut ticket = u64::MAX;
        for _ in 0..3 {
            let Some(t) = self.bench_run(bench_mcs_thread, "bench-mcs", cpus) else { return };
            mcs = mcs.min(t);
            let Some(t) = self.bench_run(bench_ticket_thread, "bench-ticket", cpus) else { return };
            ticket = ticket.min(t);
        }
        outln!(
            self,
            "lockbench: {} CPU x {} iters: mcs {} ticks, ticket {} ticks (mcs <= ticket: {})",
            cpus,
            BENCH_ITERS,
            mcs,
            ticket,
            if mcs <= ticket { "yes" } else { "no" }
        );
    }

    /// WP7.7: ICMPv6 echo через NDP.
    fn cmd_ping6(&mut self, args: &[&str]) {
        if !crate::net::is_ready() {
            errln!("ping6: no network device");
            return;
        }
        let addr = match args.first() {
            Some(s) => match crate::net::ipv6::parse_addr(s) {
                Some(a) => a,
                None => {
                    errln!("ping6: invalid address '{}'", s);
                    return;
                }
            },
            None => crate::net::ipv6::GATEWAY,
        };
        let name = crate::net::ipv6::addr_str(addr);
        let mut received = 0;
        for seq in 1..=3u16 {
            if crate::net::ipv6::ping(addr, seq, 700) {
                outln!(self, "64 bytes from {}: icmp_seq={} hop_limit=64", name, seq);
                received += 1;
            } else {
                outln!(self, "request timeout for icmp_seq {}", seq);
            }
        }
        outln!(self, "{} packets transmitted, {} received", 3, received);
    }

    /// WP7.3 + строка 14: A/AAAA через DNS-серверы из DHCP (основной и
    /// резервный, повторы, кэш по TTL); необязательные сервер и порт
    /// направляют запрос на явный сервер (смоук-тест — на локальный
    /// ответчик хоста, без внешнего DNS). `-6` — AAAA вместо A.
    fn cmd_nslookup(&mut self, args: &[&str]) {
        if !crate::net::is_ready() {
            errln!("nslookup: no network device");
            return;
        }
        let (aaaa, args) = match args.first() {
            Some(&"-6") => (true, &args[1..]),
            _ => (false, args),
        };
        let Some(name) = args.first() else {
            errln!("usage: nslookup [-6] <name> [server [port]]");
            return;
        };
        // Явный сервер/порт, если заданы; None — серверы из DHCP.
        let explicit = match (args.get(1), args.get(2), args.get(3)) {
            (None, None, None) => None,
            (Some(server), port, None) => {
                let parsed_port = match port {
                    None => Some(53),
                    Some(text)
                        if !text.is_empty()
                            && text.len() <= 5
                            && text.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        text.parse::<u16>().ok().filter(|p| *p != 0)
                    }
                    Some(_) => None,
                };
                match (crate::net::parse_ip(server), parsed_port) {
                    (Some(server), Some(port)) => Some((server, port)),
                    _ => {
                        errln!("usage: nslookup [-6] <name> [server [port]]");
                        return;
                    }
                }
            }
            _ => {
                errln!("usage: nslookup [-6] <name> [server [port]]");
                return;
            }
        };
        let result = match (aaaa, explicit) {
            (false, None) => crate::net::dns::resolve(name)
                .map(|(ip, cached)| (crate::net::ip_str(ip), cached)),
            (false, Some((server, port))) => crate::net::dns::resolve_at(name, server, port)
                .map(|(ip, cached)| (crate::net::ip_str(ip), cached)),
            (true, None) => crate::net::dns::resolve6(name)
                .map(|(ip, cached)| (crate::net::dns::ip6_str(ip), cached)),
            (true, Some((server, port))) => crate::net::dns::resolve6_at(name, server, port)
                .map(|(ip, cached)| (crate::net::dns::ip6_str(ip), cached)),
        };
        match result {
            Ok((addr, cached)) => outln!(
                self,
                "nslookup: {} -> {}{}",
                name,
                addr,
                if cached { " (cached)" } else { "" }
            ),
            Err(e) => errln!("{}", e),
        }
    }

    fn cmd_ktest(&mut self, args: &[&str]) {
        match args.first().copied() {
            None | Some("all") => {
                let (passed, total, fail) = crate::ktest::run_all();
                if let Some(name) = fail {
                    errln!("ktest: {}/{}, FAIL: {}", passed, total, name);
                } else {
                    outln!(self, "ktest: {}/{} OK", passed, total);
                }
            }
            Some(name) => {
                match crate::ktest::run_one(name) {
                    None => errln!("ktest: unknown test '{}'", name),
                    Some(Ok(msg)) => outln!(self, "ktest: {} OK ({})", name, msg),
                    Some(Err(e)) => errln!("ktest: {} FAIL: {}", name, e),
                }
            }
        }
    }
}

/// Точка входа задачи оболочки.
pub extern "C" fn shell_main(_arg: u64) {
    // 15.5 строка 6: у приглашения группа переднего плана tty — оболочка.
    scheduler::set_foreground(scheduler::current_pid());
    let mut shell = Shell::new();
    crate::println!();
    crate::println!("\x1b[1;36mWelcome to QAH!\x1b[0m Type \x1b[1mhelp\x1b[0m for commands. Try: \x1b[1mls /bin\x1b[0m, \x1b[1mhello\x1b[0m, \x1b[1mgreet\x1b[0m, \x1b[1mspin 5 &\x1b[0m, \x1b[1mps\x1b[0m");
    loop {
        shell.reap_background();
        shell.prompt();
        if let Some(line) = shell.read_line() {
            shell.execute(&line);
        }
    }
}
