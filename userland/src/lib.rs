//! Библиотека пользовательского пространства COS.
//!
//! Системные вызовы (`int 0x80`, номер в rax, аргументы rdi/rsi/rdx/r10),
//! форматированный вывод, разбор аргументов, точка входа и обработчик паники.
//! Номера вызовов берутся из общего crate `abi` — рассинхрона с ядром нет.
#![no_std]

// WP5.5: программы могут использовать `alloc` (Vec, String, Box, BTreeMap) —
// глобальный аллокатор ниже ([`heap`]).
extern crate alloc;

pub mod directory;
pub mod env;
pub mod fs;
pub mod net;
pub mod io;
pub mod process;
pub mod text;
pub mod time;

use core::arch::asm;
use core::fmt::{self, Write};

pub use abi::sys::{errno, open_flags, seek};
use abi::sys::*;

/// Системный вызов без аргументов.
#[inline(always)]
pub fn syscall0(number: u64) -> i64 {
    let ret: i64;
    // SAFETY: int 0x80 — шлюз системных вызовов ядра; ядро сохраняет все регистры,
    // кроме rax; стек пользователя не используется (CPU переключается на стек ядра).
    unsafe { asm!("int 0x80", inlateout("rax") number as i64 => ret, options(nostack)) };
    ret
}

/// Системный вызов с одним аргументом.
#[inline(always)]
pub fn syscall1(number: u64, a: u64) -> i64 {
    let ret: i64;
    // SAFETY: см. syscall0.
    unsafe { asm!("int 0x80", inlateout("rax") number as i64 => ret, in("rdi") a, options(nostack)) };
    ret
}

/// Системный вызов с двумя аргументами.
#[inline(always)]
pub fn syscall2(number: u64, a: u64, b: u64) -> i64 {
    let ret: i64;
    // SAFETY: см. syscall0.
    unsafe { asm!("int 0x80", inlateout("rax") number as i64 => ret, in("rdi") a, in("rsi") b, options(nostack)) };
    ret
}

/// Системный вызов с тремя аргументами.
#[inline(always)]
pub fn syscall3(number: u64, a: u64, b: u64, c: u64) -> i64 {
    let ret: i64;
    // SAFETY: см. syscall0.
    unsafe {
        asm!("int 0x80", inlateout("rax") number as i64 => ret, in("rdi") a, in("rsi") b, in("rdx") c, options(nostack))
    };
    ret
}

/// Системный вызов с четырьмя аргументами.
#[inline(always)]
pub fn syscall4(number: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    let ret: i64;
    // SAFETY: см. syscall0.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") number as i64 => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            options(nostack)
        )
    };
    ret
}

/// Системный вызов с шестью аргументами (mmap).
#[inline(always)]
pub fn syscall6(number: u64, a: u64, b: u64, c: u64, d: u64, e: u64, f: u64) -> i64 {
    let ret: i64;
    // SAFETY: см. syscall0.
    unsafe {
        asm!(
            "int 0x80",
            inlateout("rax") number as i64 => ret,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            in("r10") d,
            in("r8") e,
            in("r9") f,
            options(nostack)
        )
    };
    ret
}

/// Завершает процесс.
/// WP11.1.4: перед `SYS_EXIT` дренирует fini всех загруженных библиотек
/// (главный PIE-образ раньше зависимостей exec, обратный порядок
/// загрузки) через `SYS_UNLOAD_SO(0)`/`SYS_SO_NEXT_FINI`: ядро код ring 3
/// при разборе процесса не исполняет. Рекурсивный `exit` из fini второй
/// раз fini не дренирует; при разделяемом потоками пространстве ядро
/// даёт `EBUSY` и выход идёт без fini. Сырой `SYS_EXIT`, kill, fault и
/// exec fini не вызывают (честное ограничение карточки WP11.1).
pub fn exit(code: i32) -> ! {
    static EXIT_FINIS_DONE: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    if !EXIT_FINIS_DONE.swap(true, core::sync::atomic::Ordering::SeqCst)
        && syscall1(SYS_UNLOAD_SO, 0) == 1
    {
        drain_finis();
    }
    syscall1(SYS_EXIT, code as i64 as u64);
    loop {
        core::hint::spin_loop();
    }
}

/// Пишет байты в дескриптор.
pub fn write(fd: u64, data: &[u8]) -> i64 {
    syscall3(SYS_WRITE, fd, data.as_ptr() as u64, data.len() as u64)
}

/// Читает байты из дескриптора (0 — конец файла).
pub fn read(fd: u64, buf: &mut [u8]) -> i64 {
    syscall3(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64)
}

/// Открывает файл.
pub fn open(path: &str, flags: u64) -> i64 {
    syscall3(SYS_OPEN, path.as_ptr() as u64, path.len() as u64, flags)
}

/// Закрывает дескриптор.
pub fn close(fd: u64) -> i64 {
    syscall1(SYS_CLOSE, fd)
}

/// Create a new small FAT file without replacing an existing name.
/// Acceptance is not a storage barrier; on failure examine publication state.
pub fn create_new_file(path: &str, data: &[u8]) -> Result<usize, abi::sys::create_new_file::Error> {
    abi::sys::create_new_file::decode(syscall4(
        SYS_CREATE_NEW_FILE, path.as_ptr() as u64, path.len() as u64,
        data.as_ptr() as u64, data.len() as u64,
    ))
}

/// Показывает уведомление-капсулу (WP15.8, SYS_NOTIFY). Текст до 32 Б, автоскрытие 4 с.
pub fn notify(text: &str) -> i64 {
    syscall2(SYS_NOTIFY, text.as_ptr() as u64, text.len() as u64)
}

/// Перемещает позицию в файле.
pub fn seek(fd: u64, offset: i64, whence: u64) -> i64 {
    syscall3(SYS_SEEK, fd, offset as u64, whence)
}

/// Удаляет файл.
pub fn unlink(path: &str) -> i64 {
    syscall2(SYS_UNLINK, path.as_ptr() as u64, path.len() as u64)
}

/// Отдаёт процессор другим задачам.
pub fn yield_now() {
    syscall0(SYS_YIELD);
}

/// Создаёт копию процесса: возвращает PID потомка родителю и 0 потомку.
pub fn fork() -> i64 {
    syscall0(SYS_FORK)
}

/// WP5.5: clone() — создать задачу, разделяющую адресное пространство.
/// Возвращает PID потомка родителю, 0 — клону.
pub fn clone() -> i64 {
    syscall0(SYS_CLONE)
}

/// Заменяет образ процесса программой `path` с аргументами `args`.
pub fn exec(path: &str, args: &str) -> i64 {
    syscall4(SYS_EXEC, path.as_ptr() as u64, path.len() as u64, args.as_ptr() as u64, args.len() as u64)
}

/// PID текущего процесса.
pub fn getpid() -> i64 {
    syscall0(SYS_GETPID)
}

/// PID родителя.
pub fn getppid() -> i64 {
    syscall0(SYS_GETPPID)
}

/// WP10.6.1: идентификатор пользователя процесса (0 — root).
pub fn getuid() -> i64 {
    syscall0(SYS_GETUID)
}

/// WP10.6.1: идентификатор группы процесса.
pub fn getgid() -> i64 {
    syscall0(SYS_GETGID)
}

/// WP10.6.1: сменить uid; только root, иначе `-EPERM`. Необратимо.
pub fn setuid(uid: u32) -> i64 {
    syscall1(SYS_SETUID, u64::from(uid))
}

/// WP10.6.1: сменить gid; только root, иначе `-EPERM`.
/// Сбрасывать привилегии в порядке setgid, затем setuid.
pub fn setgid(gid: u32) -> i64 {
    syscall1(SYS_SETGID, u64::from(gid))
}

/// Сон в миллисекундах.
pub fn sleep_ms(ms: u64) {
    syscall1(SYS_SLEEP, ms);
}

/// Ждёт завершения потомка (`pid` = -1 — любого). Возвращает (pid, код).
pub fn wait(pid: i64) -> Result<(i64, i32), i64> {
    let mut status: i32 = 0;
    let r = syscall2(SYS_WAIT, pid as u64, &mut status as *mut i32 as u64);
    if r < 0 { Err(r) } else { Ok((r, status)) }
}

/// WP11.3.2: waitpid с POSIX-статусом (`abi::sys::wait`): флаги
/// WNOHANG/WUNTRACED/WCONTINUED. `Ok(None)` — WNOHANG и событий нет.
pub fn waitpid(pid: i64, options: u64) -> Result<Option<(i64, i32)>, i64> {
    let mut status: i32 = 0;
    let r = syscall3(SYS_WAITPID, pid as u64, &mut status as *mut i32 as u64, options);
    if r < 0 {
        Err(r)
    } else if r == 0 {
        Ok(None)
    } else {
        Ok(Some((r, status)))
    }
}

/// Миллисекунды с загрузки.
pub fn uptime_ms() -> u64 {
    syscall0(SYS_UPTIME) as u64
}


/// Создаёт окно в GUI. Возвращает WindowId или отрицательный errno.
pub fn create_window(title: &str, x: i32, y: i32, w: u32, h: u32) -> i64 {
    let pos = ((y as u64) << 32) | (x as u64 & 0xFFFFFFFF);
    let size = ((h as u64) << 32) | (w as u64 & 0xFFFFFFFF);
    syscall4(
        SYS_CREATE_WINDOW,
        title.as_ptr() as u64,
        title.len() as u64,
        pos,
        size,
    )
}

/// Заливает прямоугольник в поверхности окна.
pub fn window_fill(id: u64, x: u32, y: u32, w: u32, h: u32, rgb: u32) -> i64 {
    let pos = ((y as u64) << 32) | (x as u64 & 0xFFFFFFFF);
    let size = ((h as u64) << 32) | (w as u64 & 0xFFFFFFFF);
    syscall4(SYS_WINDOW_FILL, id, pos, size, rgb as u64)
}

/// Уничтожает окно.
pub fn destroy_window(id: u64) -> i64 {
    syscall1(SYS_DESTROY_WINDOW, id)
}

/// Устанавливает базу FS (указатель на блок локальных данных потока).
pub fn set_tls(addr: u64) -> i64 {
    syscall1(SYS_SET_TLS, addr)
}

/// Читает первое слово блока TLS (`fs:[0]`).
pub fn tls_self() -> u64 {
    let v: u64;
    // SAFETY: вызывается только после set_tls с блоком, первое слово которого доступно.
    unsafe { asm!("mov {}, fs:[0]", out(reg) v, options(nostack, readonly, preserves_flags)) };
    v
}

/// Посылает сигнал завершения процессу (WP10.6.2: свой uid или root,
/// иначе `-EPERM`).
pub fn kill(pid: i64) -> i64 {
    syscall1(SYS_KILL, pid as u64)
}

/// WP11.4: общая проверка демо-тестов (раньше копия в heaptest/pipetest/
/// threadtest): печатает `  <what>: OK` или `  FAIL: <what>`, возвращает cond.
pub fn check(what: &str, cond: bool) -> bool {
    if cond {
        println!("  {}: OK", what);
    } else {
        println!("  FAIL: {}", what);
    }
    cond
}

/// WP11.4.2: проверка равенства (бывший локальный `check` в dynload):
/// печатает `  <what> = <got>: OK` или `  FAIL: <what> = <got> (want <want>)`.
pub fn check_eq(what: &str, got: i64, want: i64) -> bool {
    if got == want {
        println!("  {} = {}: OK", what, got);
        true
    } else {
        println!("  FAIL: {} = {} (want {})", what, got, want);
        false
    }
}

/// WP11.4.2: тихая проверка (бывший локальный `expect` в mmaptest):
/// печатает только `  FAIL: <what>`, возвращает cond.
pub fn expect(what: &str, cond: bool) -> bool {
    if !cond {
        println!("  FAIL: {}", what);
    }
    cond
}

/// Текст ошибки по отрицательному коду возврата.
pub fn error_text(code: i64) -> &'static str {
    errno::describe(-code)
}

/// Стандартный вывод.
pub struct Stdout;

impl Write for Stdout {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        io::write_all_fd(STDOUT, s.as_bytes()).map_err(|_| fmt::Error)
    }
}

/// Стандартный поток ошибок.
pub struct Stderr;

impl Write for Stderr {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        io::write_all_fd(STDERR, s.as_bytes()).map_err(|_| fmt::Error)
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    let _ = Stdout.write_fmt(args);
}

#[doc(hidden)]
pub fn _eprint(args: fmt::Arguments) {
    let _ = Stderr.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::_print(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::_print(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::_print(format_args!("{}\n", format_args!($($arg)*))) };
}

#[macro_export]
macro_rules! eprintln {
    ($($arg:tt)*) => { $crate::_eprint(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Аргументы командной строки (argv[0] — имя программы).
#[derive(Clone, Copy)]
pub struct Args {
    argc: usize,
    argv: *const *const u8,
    index: usize,
}

impl Args {
    /// # Safety
    /// `argv` должен указывать на `argc` указателей на строки, завершённые нулём
    /// (так их раскладывает ядро на стеке процесса).
    pub unsafe fn new(argc: usize, argv: *const *const u8) -> Self {
        Args { argc, argv, index: 0 }
    }

    /// Количество аргументов.
    pub fn count(&self) -> usize {
        self.argc
    }

    /// Десятичный аргумент без знака, не подменяет ошибку значением.
    pub fn decimal_u64(&self, index: usize) -> Result<u64, text::DecimalError> {
        let arg = self.get(index);
        if arg.is_none() && index < self.argc {
            return Err(text::DecimalError::InvalidUtf8);
        }
        text::parse_optional_decimal_u64(arg)
    }

    /// Аргумент по индексу.
    pub fn get(&self, index: usize) -> Option<&'static str> {
        if index >= self.argc {
            return None;
        }
        // SAFETY: инвариант конструктора — argv[index] указывает на строку с нулём в конце.
        unsafe {
            let ptr = *self.argv.add(index);
            let mut len = 0;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            core::str::from_utf8(core::slice::from_raw_parts(ptr, len)).ok()
        }
    }
}

impl Args {
    /// WP11.4.2: есть ли точный флаг среди аргументов (argv[0] не считается).
    pub fn has_flag(&self, flag: &str) -> bool {
        (1..self.argc).any(|i| self.get(i) == Some(flag))
    }

    /// WP11.4.2: значение после точного флага `--flag value`, если есть.
    pub fn value_after(&self, flag: &str) -> Option<&'static str> {
        (1..self.argc)
            .find(|&i| self.get(i) == Some(flag))
            .and_then(|i| self.get(i + 1))
    }
}

impl Iterator for Args {
    type Item = &'static str;
    fn next(&mut self) -> Option<&'static str> {
        let item = self.get(self.index);
        self.index += 1;
        item
    }
}

/// Объявляет точку входа программы: `entry!(main)`, где `fn main(args: Args) -> i32`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        #[unsafe(link_section = ".text._start")]
        pub extern "C" fn _start(argc: usize, argv: *const *const u8) -> ! {
            // WP10.5: случайная канарейка процесса до main. Сам _start
            // никогда не возвращается (exit), поэтому его собственный
            // кадр, загрузивший placeholder, не проверяется.
            $crate::stack_guard_init();
            // SAFETY: ядро раскладывает argc/argv по соглашению SysV (rdi, rsi).
            let args = unsafe { $crate::Args::new(argc, argv) };
            let code: i32 = $main(args);
            $crate::exit(code)
        }
    };
}

// ─── WP10.5: защита стека процесса ─────────────────────────────────────────
// Программы собираются с -Z stack-protector=strong (.cargo/config.toml):
// LLVM читает канарейку из __stack_chk_guard и при несовпадении в эпилоге
// вызывает __stack_chk_fail. Значение ставит stack_guard_init() из entry!
// до main: rdrand/rdseed, если CPU умеет, иначе микс rdtsc+pid+uptime —
// из образа канарейка не предсказуема. fork наследует канарейку родителя
// (как в POSIX), exec ставит новую. Precompiled core/alloc канарейки не
// имеют (allow-partial-mitigations) — защищён код userland и программ.

/// Канарейка стека процесса (placeholder до [`stack_guard_init`]).
#[unsafe(no_mangle)]
pub static __stack_chk_guard: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0x5a3c_96f0_1e2d_4b00);

/// Сбой канарейки: стек испорчен, возвращаться нельзя — сообщение и exit.
#[unsafe(no_mangle)]
pub extern "C" fn __stack_chk_fail() -> ! {
    eprintln!("*** stack smashing detected ***");
    exit(101)
}

/// SplitMix64-финализатор; скалярный, без канарейки (см. stack_guard_init).
#[inline(always)]
fn stack_mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Один регистр CPUID (`which`: 0=EAX, 1=EBX, 2=ECX, 3=EDX), скалярно.
#[inline(always)]
fn stack_cpuid_reg(leaf: u32, which: u32) -> u32 {
    let eax: u32;
    let ebx: u64;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID доступна в ring 3 на любом x86_64; rbx сохраняется
    // внутри блока, потому что LLVM резервирует его.
    unsafe {
        asm!(
            "mov {rbx_save}, rbx",
            "cpuid",
            "xchg {rbx_save}, rbx",
            rbx_save = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") 0u32 => ecx,
            out("edx") edx,
            options(nostack, preserves_flags),
        );
    }
    match which {
        0 => eax,
        1 => ebx as u32,
        2 => ecx,
        _ => edx,
    }
}

/// Ставит случайную канарейку процесса. Вызывается из `entry!` до `main`.
///
/// Как и ядерный init, функция скалярна (нет массивов и адресов локальных
/// переменных), поэтому сама не инструментируется канарейкой и её эпилог
/// не сравнивает placeholder с новым значением.
#[inline(never)]
pub fn stack_guard_init() {
    let max_basic = stack_cpuid_reg(0, 0);
    let ecx1 = stack_cpuid_reg(1, 2);
    let edx1 = stack_cpuid_reg(1, 3);
    let mut x = stack_mix((getpid() as u64) ^ 0x9e37_79b9_7f4a_7c15);
    x = stack_mix(x ^ uptime_ms());
    let ebx7 = if max_basic >= 7 { stack_cpuid_reg(7, 1) } else { 0 };
    if ebx7 & (1 << 18) != 0 {
        let mut got = 0u32;
        let mut tries = 0u32;
        while got < 2 && tries < 64 {
            tries += 1;
            let value: u64;
            let ok: u8;
            // SAFETY: CPUID.7.0:EBX[18] подтвердил rdseed; инструкция
            // доступна в ring 3 и не трогает память и стек.
            unsafe {
                asm!("rdseed {value}", "setc {ok}",
                     value = out(reg) value, ok = out(reg_byte) ok,
                     options(nomem, nostack));
            }
            if ok != 0 {
                x = stack_mix(x ^ value);
                got += 1;
            }
        }
    }
    if ecx1 & (1 << 30) != 0 {
        let mut got = 0u32;
        let mut tries = 0u32;
        while got < 2 && tries < 16 {
            tries += 1;
            let value: u64;
            let ok: u8;
            // SAFETY: CPUID.1:ECX[30] подтвердил rdrand; инструкция
            // доступна в ring 3 и не трогает память и стек.
            unsafe {
                asm!("rdrand {value}", "setc {ok}",
                     value = out(reg) value, ok = out(reg_byte) ok,
                     options(nomem, nostack));
            }
            if ok != 0 {
                x = stack_mix(x ^ value);
                got += 1;
            }
        }
    }
    if edx1 & (1 << 4) != 0 {
        let lo: u32;
        let hi: u32;
        // SAFETY: CPUID.1:EDX[4] подтвердил TSC; ядро не ставит CR4.TSD,
        // rdtsc доступна в ring 3 и не имеет побочных эффектов.
        unsafe {
            asm!("rdtsc", out("eax") lo, out("edx") hi,
                 options(nomem, nostack, preserves_flags));
        }
        x = stack_mix(x ^ ((u64::from(hi) << 32) | u64::from(lo)));
    }
    // Terminator canary: младший байт 0, целиком ноль исключён.
    let mut guard = x & !0xff;
    if guard == 0 {
        guard = 0x5a3c_96f0_1e2d_4b00;
    }
    __stack_chk_guard.store(guard, core::sync::atomic::Ordering::Relaxed);
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    eprintln!("user panic: {}", info.message());
    exit(101)
}


/// E2a: снять упакованное событие окна (0 = пусто). Poll, без блокировки.
pub fn get_event(id: u64) -> u64 {
    syscall1(abi::sys::SYS_GET_EVENT, id) as u64
}


/// E3: рисует текст в окне (шрифт 8x16). fg=0 -> цвет темы по умолчанию.
/// Draw a UTF-8 line, advancing one 8×16 cell per scalar; complete visible cells only.
pub fn window_text(id: u64, x: u32, y: u32, text: &[u8], fg: u32) -> i64 {
    let pos = ((y as u64) << 32) | (x as u64 & 0xFFFFFFFF);
    let len_fg = ((fg as u64) << 32) | (text.len() as u64 & 0xFFFFFFFF);
    syscall4(SYS_WINDOW_TEXT, id, pos, text.as_ptr() as u64, len_fg)
}

/// E3: текстовый снимок системы в буфер. Возвращает число байт или -errno.
pub fn sysinfo_text(buf: &mut [u8]) -> i64 {
    syscall2(SYS_SYSINFO, buf.as_mut_ptr() as u64, buf.len() as u64)
}


/// E3-fix: изменить размер поверхности окна. w/h в пикселях.
pub fn window_resize(id: u64, w: u32, h: u32) -> i64 {
    let size = ((h as u64) << 32) | (w as u64 & 0xFFFFFFFF);
    syscall2(SYS_WINDOW_RESIZE, id, size)
}

/// A1: сохранить байты в clipboard своего uid (WP10.6.2: слот на uid).
pub fn clipboard_set(data: &[u8]) -> i64 {
    syscall2(SYS_CLIPBOARD_SET, data.as_ptr() as u64, data.len() as u64)
}
/// A1: прочитать clipboard своего uid; число байт (0 = пусто) или -errno.
pub fn clipboard_get(buf: &mut [u8]) -> i64 {
    syscall2(SYS_CLIPBOARD_GET, buf.as_mut_ptr() as u64, buf.len() as u64)
}
/// A5: список каталога текстом "D/F\tsize\tname\n"; число байт или -errno.
pub fn readdir(path: &str, buf: &mut [u8]) -> i64 {
    syscall4(SYS_READDIR, path.as_ptr() as u64, path.len() as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
}
/// Чтение полного каталога. Ядро не отдаёт пользователю усечённый список.
fn readdir_complete(path: &str, buf: &mut [u8]) -> i64 {
    syscall4(SYS_READDIR, path.as_ptr() as u64, path.len() as u64,
        buf.as_mut_ptr() as u64, READDIR_COMPLETE | buf.len() as u64)
}
/// Read an inherited shell variable as UTF-8 bytes (not NUL terminated).
/// An empty slice queries its length; negative results are syscall errors.
pub fn getenv(name: &str, out: &mut [u8]) -> i64 {
    syscall4(SYS_GETENV, name.as_ptr() as u64, name.len() as u64, out.as_mut_ptr() as u64, out.len() as u64)
}
/// Одна строка аргумента, без разбора пробелов и без интерпретации оболочкой.
pub fn spawn_arg(path: &str, arg: &str) -> io::Result<u64> {
    io::decode(syscall4(SYS_SPAWN, path.as_ptr() as u64, path.len() as u64,
        arg.as_ptr() as u64, SPAWN_ONE_ARG | arg.len() as u64))
}

/// A5: запустить ELF (args — строка, делится по пробелам). Возвращает pid или -errno.
pub fn spawn(path: &str, args: &str) -> i64 {
    syscall4(SYS_SPAWN, path.as_ptr() as u64, path.len() as u64, args.as_ptr() as u64, args.len() as u64)
}
/// A6: установить системную настройку (key, value); WP10.6.2: только root.
pub fn settings_set(key: u64, value: u64) -> i64 { syscall2(SYS_SETTINGS_SET, key, value) }
/// A6: прочитать настройку.
pub fn settings_get(key: u64) -> i64 { syscall1(SYS_SETTINGS_GET, key) }

/// B11: текущий цвет темы из ядра.
/// i: 0=bg 1=panel 2=accent 3=accent_hover 4=text 5=text_dim 6=error 7=border.
pub fn theme_color(i: u64) -> u32 {
    let v = syscall1(SYS_SETTINGS_GET, 10 + i);
    if v < 0 { 0 } else { v as u32 }
}

// ---- WP1.4: UDP-сокеты ----

/// Создаёт UDP-сокет (AF_INET/SOCK_DGRAM). Возвращает fd или -errno.
pub fn socket_udp() -> i64 {
    syscall3(SYS_SOCKET, abi::sys::socket::AF_INET, abi::sys::socket::SOCK_DGRAM, 0)
}

/// Привязывает порт (0 — эфемерный). Возвращает порт или -errno.
pub fn bind(fd: u64, port: u16) -> i64 {
    syscall2(SYS_BIND, fd, u64::from(port))
}

/// Отправляет датаграмму; `dst` = ip (младшие 32 бита) | port << 32.
pub fn sendto(fd: u64, data: &[u8], dst: u64) -> i64 {
    syscall4(SYS_SENDTO, fd, data.as_ptr() as u64, data.len() as u64, dst)
}

/// Принимает датаграмму; `src` получает упакованный адрес источника.
pub fn recvfrom(fd: u64, buf: &mut [u8], src: &mut u64) -> i64 {
    syscall4(SYS_RECVFROM, fd, buf.as_mut_ptr() as u64, buf.len() as u64, src as *mut u64 as u64)
}

/// WP7.5: ждёт готовности дескриптора (`events` — POLLIN/POLLOUT, `timeout_ms`
/// < 0 — бесконечно, 0 — без ожидания). Возвращает revents или -errno.
pub(crate) fn pollin() -> i16 {
    abi::sys::poll::POLLIN
}

pub fn poll_fd(fd: u64, events: i16, timeout_ms: i64) -> i64 {
    let mut pfd = abi::sys::poll::PollFd { fd: fd as i32, events, revents: 0 };
    let r = syscall3(SYS_POLL, &mut pfd as *mut _ as u64, 1, timeout_ms as u64);
    if r < 0 { r } else { i64::from(pfd.revents) }
}

// ---- WP7.1: TCP-потоки ----

/// Создаёт TCP-сокет (AF_INET/SOCK_STREAM). Возвращает fd или -errno.
pub fn socket_tcp() -> i64 {
    syscall3(SYS_SOCKET, abi::sys::socket::AF_INET, abi::sys::socket::SOCK_STREAM, 0)
}

/// Устанавливает соединение; `dst` = ip (младшие 32 бита) | port << 32.
pub fn connect(fd: u64, dst: u64) -> i64 {
    syscall2(SYS_CONNECT, fd, dst)
}

/// Переводит сокет в режим прослушивания.
pub fn listen(fd: u64, backlog: u16) -> i64 {
    syscall2(SYS_LISTEN, fd, u64::from(backlog))
}

/// Принимает соединение; `src` получает упакованный адрес клиента.
pub fn accept(fd: u64, src: &mut u64) -> i64 {
    syscall2(SYS_ACCEPT, fd, src as *mut u64 as u64)
}

/// Отправляет данные в поток.
pub fn send(fd: u64, data: &[u8]) -> i64 {
    syscall3(SYS_SEND, fd, data.as_ptr() as u64, data.len() as u64)
}

/// Принимает данные из потока (0 — конец файла).
pub fn recv(fd: u64, buf: &mut [u8]) -> i64 {
    syscall3(SYS_RECV, fd, buf.as_mut_ptr() as u64, buf.len() as u64)
}

// ─── WP2.1: сигналы ──────────────────────────────────────────────────────────

/// Устанавливает обработчик сигнала. `handler` — адрес функции или SIG_DFL/SIG_IGN.
pub fn sigaction(sig: u32, handler: u64, mask: u64, flags: u64) -> i64 {
    syscall4(SYS_SIGACTION, u64::from(sig), handler, mask, flags)
}

/// Одноразовый SIGALRM через seconds; ноль отменяет таймер.
pub fn alarm(seconds: u64) -> i64 {
    syscall1(SYS_ALARM, seconds)
}

/// Меняет маску блокировки: how=0 block, 1 unblock, 2 set.
pub fn sigprocmask(how: u64, mask: u64) -> i64 {
    syscall2(SYS_SIGPROCMASK, how, mask)
}

/// Возврат из обработчика сигнала (ядро восстановит прерванный кадр).
pub fn sigreturn() -> i64 {
    syscall0(SYS_SIGRETURN)
}

/// Посылает сигнал `sig` процессу `pid` (sig=0 — проверка существования
/// и права; WP10.6.2: свой uid или root, иначе `-EPERM`).
pub fn kill_sig(pid: i64, sig: u32) -> i64 {
    syscall2(SYS_SIGSEND, pid as u64, u64::from(sig))
}

// ─── WP2.2: mmap / munmap / mprotect ─────────────────────────────────────────

/// Отображает память в адресное пространство процесса.
/// `prot`: PROT_READ|PROT_WRITE|PROT_EXEC, `flags`: MAP_ANONYMOUS|MAP_PRIVATE|...
pub fn mmap(addr: u64, len: u64, prot: u64, flags: u64, fd: u64, offset: u64) -> i64 {
    syscall6(SYS_MMAP, addr, len, prot, flags, fd, offset)
}

/// Удаляет отображение.
pub fn munmap(addr: u64, len: u64) -> i64 {
    syscall2(SYS_MUNMAP, addr, len)
}

/// Меняет права на диапазон страниц.
pub fn mprotect(addr: u64, len: u64, prot: u64) -> i64 {
    syscall3(SYS_MPROTECT, addr, len, prot)
}

/// WP5.4: записывает разделяемые страницы диапазона обратно в файл.
/// `addr` выровнен по странице; для анонимной shared-области ничего не делает.
pub fn msync(addr: u64, len: u64) -> i64 {
    syscall2(SYS_MSYNC, addr, len)
}

// ─── WP2.3: динамическая загрузка .so ────────────────────────────────────────

/// Загружает разделяемый объект в процесс. Возвращает базу (дескриптор) или -errno.
/// WP11.1.1: зависимости DT_NEEDED подтягиваются ядром из `/lib` раньше
/// зависимых; после успешной загрузки обёртка вызывает конструкторы
/// (DT_INIT, затем INIT_ARRAY; зависимости раньше зависимых) в этом
/// процессе, забирая адреса через SYS_SO_NEXT_INIT, — ядро код ring 3 само
/// не вызывает. Повторная загрузка конструкторы не повторяет.
pub fn load_so(path: &str) -> i64 {
    let base = syscall2(SYS_LOAD_SO, path.as_ptr() as u64, path.len() as u64);
    if base <= 0 {
        return base;
    }
    loop {
        let init = syscall0(SYS_SO_NEXT_INIT);
        if init <= 0 {
            break;
        }
        // SAFETY: адрес выдан ядром из очереди конструкторов загруженных .so;
        // загрузчик проверил, что он внутри исполняемого сегмента библиотеки.
        let ctor: extern "C" fn() = unsafe { core::mem::transmute(init as usize) };
        ctor();
    }
    base
}

/// Адрес экспорта `name` в библиотеке `base` (0 — во всех). Возвращает адрес или -errno.
pub fn dlsym(base: u64, name: &str) -> i64 {
    syscall3(SYS_DLSYM, base, name.as_ptr() as u64, name.len() as u64)
}

/// WP11.1.4: дренирует очередь fini каскада выгрузки, вызывая каждый
/// финализатор в этом процессе (ядро код ring 3 само не вызывает).
fn drain_finis() {
    loop {
        let fini = syscall0(SYS_SO_NEXT_FINI);
        if fini <= 0 {
            break;
        }
        // SAFETY: адрес выдан ядром из очереди fini каскада выгрузки;
        // загрузчик проверил, что он внутри исполняемого сегмента
        // библиотеки, а страницы снимаются только в SYS_SO_FINISH_UNLOAD.
        let dtor: extern "C" fn() = unsafe { core::mem::transmute(fini as usize) };
        dtor();
    }
}

/// WP11.1.4: выгрузка библиотеки по базе из `load_so` (dlclose-эквивалент).
/// Каждая успешная `load_so` — одна явная ссылка; библиотека и её
/// зависимости без других ссылок выгружаются каскадом: fini (зависимые
/// раньше зависимостей, FINI_ARRAY в обратном порядке, DT_FINI последним)
/// вызываются здесь, затем ядро снимает страницы/VMA/TLS-модули.
/// Возвращает 0 или -errno: `-EINVAL` — нет такой базы, главный образ
/// или нет явной ссылки (повторная выгрузка); `-EBUSY` — выгрузка уже
/// идёт (в т.ч. вызов из fini) или пространство разделяется потоками.
/// Ссылки остались — библиотека жива, fini не вызывались, тоже 0.
pub fn unload_so(base: u64) -> i64 {
    if base == 0 {
        // 0 у ядра — подготовка выхода, а не dlclose; обёртка exit делает её сама.
        return -errno::EINVAL;
    }
    let started = syscall1(SYS_UNLOAD_SO, base);
    if started != 1 {
        return started;
    }
    drain_finis();
    syscall0(SYS_SO_FINISH_UNLOAD)
}

// ─── WP6.6: каналы и dup2 ────────────────────────────────────────────────────

/// Создаёт канал: (дескриптор чтения, дескриптор записи) или -errno.
pub fn pipe() -> Result<(u64, u64), i64> {
    let mut fds = [0u64; 2];
    let r = syscall1(SYS_PIPE, fds.as_mut_ptr() as u64);
    if r < 0 { Err(r) } else { Ok((fds[0], fds[1])) }
}

/// Делает `newfd` копией `oldfd` (прежний `newfd` закрывается). Возвращает newfd или -errno.
pub fn dup2(oldfd: u64, newfd: u64) -> i64 {
    syscall2(SYS_DUP2, oldfd, newfd)
}

// ─── WP5.5: куча процесса ───────────────────────────────────────────────────

/// Куча процесса поверх `mmap`.
///
/// * Малые блоки (до 2 КиБ) — 8 классов размеров (степени двойки от 16 Б),
///   списки свободных блоков; блоки нарезаются из арен по 64 КиБ. Блок класса
///   выровнен по своему размеру, поэтому выравнивание до размера класса
///   соблюдается. Арены не возвращаются ядру, а переиспользуются.
/// * Крупные блоки — отдельный `mmap` на каждый; `dealloc` делает `munmap`,
///   и память возвращается ядру.
///
/// Процессы однопоточные; флаг-замок нужен, потому что `GlobalAlloc` обязан
/// быть `Sync`. Обработчики сигналов не должны выделять память (как и в POSIX):
/// повторный вход в аллокатор зациклится на замке.
pub mod heap {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    use abi::sys::mman::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};

    const CLASSES: usize = 8;
    const MIN_CLASS: usize = 16;
    const MAX_SMALL: usize = MIN_CLASS << (CLASSES - 1);
    const ARENA: usize = 64 * 1024;
    const PAGE: usize = 4096;

    struct State {
        /// Головы списков свободных блоков по классам (0 — пусто).
        free: [usize; CLASSES],
        /// Текущая арена: следующий свободный байт и конец.
        next: usize,
        end: usize,
        /// Байт в аренах, живых крупных байт, неудачных `munmap`.
        arena_bytes: usize,
        large_bytes: usize,
        munmap_failures: usize,
    }

    /// Счётчики кучи (для тестов и диагностики).
    #[derive(Clone, Copy, Debug)]
    pub struct Stats {
        pub arena_bytes: usize,
        pub large_bytes: usize,
        pub munmap_failures: usize,
    }

    pub struct Heap {
        lock: AtomicBool,
        state: UnsafeCell<State>,
    }

    // SAFETY: доступ к `state` сериализован флагом `lock`.
    unsafe impl Sync for Heap {}

    #[global_allocator]
    static HEAP: Heap = Heap {
        lock: AtomicBool::new(false),
        state: UnsafeCell::new(State {
            free: [0; CLASSES],
            next: 0,
            end: 0,
            arena_bytes: 0,
            large_bytes: 0,
            munmap_failures: 0,
        }),
    };

    /// Класс для размера (None — крупный блок).
    fn class_of(layout: Layout) -> Option<usize> {
        let size = layout.size().max(layout.align()).max(MIN_CLASS);
        if size > MAX_SMALL {
            return None;
        }
        Some((size.next_power_of_two().trailing_zeros() - MIN_CLASS.trailing_zeros()) as usize)
    }

    fn large_len(layout: Layout) -> usize {
        (layout.size().max(1) + PAGE - 1) & !(PAGE - 1)
    }

    fn map(len: usize) -> usize {
        let r = crate::mmap(0, len as u64, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
        if r <= 0 { 0 } else { r as usize }
    }

    impl Heap {
        fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
            while self.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
                core::hint::spin_loop();
            }
            // SAFETY: флаг `lock` захвачен — доступ исключительный.
            let result = f(unsafe { &mut *self.state.get() });
            self.lock.store(false, Ordering::Release);
            result
        }
    }

    /// # Safety
    /// Реализация соответствует контракту `GlobalAlloc`: `alloc` возвращает либо null,
    /// либо выровненный по `layout.align()` блок не меньше `layout.size()`;
    /// `dealloc` получает только указатель, ранее выданный `alloc` с тем же layout.
    unsafe impl GlobalAlloc for Heap {
        /// # Safety
        /// Вызывающий гарантирует, что `layout` имеет ненулевой размер;
        /// возвращённая память не инициализирована и принадлежит только ему.
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let Some(class) = class_of(layout) else {
                // Крупный блок: mmap выравнивает по странице, большее — не поддерживаем.
                if layout.align() > PAGE {
                    return core::ptr::null_mut();
                }
                let len = large_len(layout);
                let ptr = map(len);
                if ptr != 0 {
                    self.with(|s| s.large_bytes += len);
                }
                return ptr as *mut u8;
            };
            let size = MIN_CLASS << class;
            self.with(|s| {
                let head = s.free[class];
                if head != 0 {
                    // SAFETY: в свободном блоке первым словом лежит следующий.
                    s.free[class] = unsafe { *(head as *const usize) };
                    return head as *mut u8;
                }
                let mut at = (s.next + size - 1) & !(size - 1);
                if s.next == 0 || at + size > s.end {
                    let arena = map(ARENA);
                    if arena == 0 {
                        return core::ptr::null_mut();
                    }
                    s.arena_bytes += ARENA;
                    s.next = arena;
                    s.end = arena + ARENA;
                    at = arena;
                }
                s.next = at + size;
                at as *mut u8
            })
        }

        /// # Safety
        /// `ptr` должен быть получен из `alloc` с этим же `layout` и не использоваться
        /// после вызова.
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            match class_of(layout) {
                Some(class) => self.with(|s| {
                    // SAFETY: блок принадлежит классу и больше не используется
                    // вызывающим; первое слово хранит ссылку списка.
                    unsafe { *(ptr as *mut usize) = s.free[class] };
                    s.free[class] = ptr as usize;
                }),
                None => {
                    let len = large_len(layout);
                    let failed = crate::munmap(ptr as u64, len as u64) != 0;
                    self.with(|s| {
                        s.large_bytes -= len;
                        s.munmap_failures += usize::from(failed);
                    });
                }
            }
        }
    }

    /// Текущие счётчики кучи.
    pub fn stats() -> Stats {
        HEAP.with(|s| Stats { arena_bytes: s.arena_bytes, large_bytes: s.large_bytes, munmap_failures: s.munmap_failures })
    }
}

/// WP5.6: futex_wait(addr, expected). Засыпает без опроса, если *addr == expected.
pub fn futex_wait(addr: u64, expected: u32) -> i64 {
    syscall2(SYS_FUTEX_WAIT, addr, expected as u64)
}

/// WP5.6: futex_wake(addr, n). Будит до n задач на futex по адресу addr.
pub fn futex_wake(addr: u64, n: u64) -> i64 {
    syscall2(SYS_FUTEX_WAKE, addr, n)
}

/// WP5.6: thread_exit(). Завершает только текущий поток.
pub fn thread_exit() -> ! {
    syscall0(SYS_THREAD_EXIT);
    loop {
        core::hint::spin_loop();
    }
}

/// WP5.8: set_mem_limit(pages) — лимит пользовательских страниц процесса.
/// 0 — без лимита. Возвращает 0 или -errno.
pub fn set_mem_limit(pages: u64) -> i64 {
    syscall1(SYS_SET_MEM_LIMIT, pages)
}
