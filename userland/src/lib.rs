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
pub mod nativebuild;
pub mod net;
pub mod tls13;
pub mod imgtool;
pub mod io;
pub mod process;
pub mod qasm;
pub mod qcc;
pub mod qobj;
pub mod text;
pub mod time;

use core::arch::asm;
use core::fmt::{self, Write};

pub use abi::sys::{errno, open_flags, seek, wait};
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

/// Создаёт каталог (WP16.7, SYS_MKDIR); 0 или -errno.
pub fn mkdir(path: &str) -> i64 {
    syscall2(SYS_MKDIR, path.as_ptr() as u64, path.len() as u64)
}

/// WP16.5.8a: случайные байты CSPRNG ядра (`SYS_GETRANDOM`).
/// Буфер длиннее потолка одного вызова (`abi::sys::GETRANDOM_MAX`)
/// режется на куски; возвращает число записанных байт (= длина
/// буфера) или отрицательный errno (`-EAGAIN` — нет аппаратной
/// энтропии или не удался reseed ядра, слабого fallback нет).
/// При ошибке после частичной выдачи уже записанные куски остаются
/// в буфере — вызывающий обязан считать весь буфер недействительным.
pub fn getrandom(buf: &mut [u8]) -> i64 {
    let total = buf.len();
    for chunk in buf.chunks_mut(abi::sys::GETRANDOM_MAX as usize) {
        let r = syscall3(SYS_GETRANDOM, chunk.as_mut_ptr() as u64, chunk.len() as u64, 0);
        if r != chunk.len() as i64 {
            return if r < 0 { r } else { -errno::EIO };
        }
    }
    total as i64
}

/// WP16.5.8a: источник энтропии ОС для гейта доверия
/// (`abi::trust::EntropySource`). Качество `OsCsprng` заявляется
/// только после успешной пробы [`OsEntropy::probe`]: до пробы и
/// после любого отказа `getrandom` качество — `None`, `fill`
/// отказывает и зануляет буфер. Сам по себе источник TLS не
/// открывает: корней и доверенного времени в госте по-прежнему
/// нет, `assistant_tls` на живой режим не переключается.
pub struct OsEntropy {
    probed_ok: bool,
}

impl Default for OsEntropy {
    fn default() -> Self {
        Self::new()
    }
}

impl OsEntropy {
    pub const fn new() -> Self {
        Self { probed_ok: false }
    }

    /// Проба: 32 байта из ядра, не все одинаковые (залипший
    /// генератор — отказ). Байты пробы затираются и не используются
    /// как ключевой материал.
    pub fn probe(&mut self) -> bool {
        let mut scratch = [0u8; 32];
        let ok = getrandom(&mut scratch) == 32
            && !scratch.iter().all(|&b| b == scratch[0]);
        abi::csprng::wipe(&mut scratch);
        self.probed_ok = ok;
        ok
    }
}

impl abi::trust::EntropySource for OsEntropy {
    fn quality(&self) -> abi::trust::EntropyQuality {
        if self.probed_ok {
            abi::trust::EntropyQuality::OsCsprng
        } else {
            abi::trust::EntropyQuality::None
        }
    }

    fn fill(&mut self, buf: &mut [u8]) -> bool {
        if !self.probed_ok {
            abi::csprng::wipe(buf);
            return false;
        }
        if getrandom(buf) != buf.len() as i64 {
            // Источник отказал (например, reseed ядра): качество
            // честно падает до None до новой успешной пробы.
            self.probed_ok = false;
            abi::csprng::wipe(buf);
            return false;
        }
        true
    }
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

/// WP5.5: clone() — создать поток, разделяющий адресное пространство.
/// Возвращает PID потомка родителю, 0 — клону. 15.5 строка 4: ядро даёт
/// клону собственный стек (копию стека родителя с guard-страницей), кадры
/// потоков не затирают друг друга; указатели на локальные переменные
/// родителя по-прежнему указывают в его стек. Завершение потока —
/// [`thread_exit`], стек при этом возвращается ядру.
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

/// Буфер одного форматированного вывода: строка уходит одним write,
/// иначе журнал ядра (netd и др.) вклинивается между кусками println!
/// и ломает строку в консоли/serial (tcpdemo: echoed ... bytes).
struct PrintBuf {
    fd: u64,
    buf: [u8; 1024],
    len: usize,
}

impl PrintBuf {
    fn flush(&mut self) {
        if self.len > 0 {
            let _ = io::write_all_fd(self.fd, &self.buf[..self.len]);
            self.len = 0;
        }
    }
}

impl Write for PrintBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut bytes = s.as_bytes();
        while !bytes.is_empty() {
            if self.len == self.buf.len() {
                self.flush();
            }
            let take = (self.buf.len() - self.len).min(bytes.len());
            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
            self.len += take;
            bytes = &bytes[take..];
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    let mut out = PrintBuf {
        fd: STDOUT,
        buf: [0; 1024],
        len: 0,
    };
    let _ = out.write_fmt(args);
    out.flush();
}

#[doc(hidden)]
pub fn _eprint(args: fmt::Arguments) {
    let mut out = PrintBuf {
        fd: STDERR,
        buf: [0; 1024],
        len: 0,
    };
    let _ = out.write_fmt(args);
    out.flush();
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

pub(crate) fn pollout() -> i16 {
    abi::sys::poll::POLLOUT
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

// ---- 15.5 row15: IPv6-сокеты и poll нескольких FD ----

/// Создаёт UDP-сокет AF_INET6.
pub fn socket_udp6() -> i64 {
    syscall3(SYS_SOCKET, abi::sys::socket::AF_INET6, abi::sys::socket::SOCK_DGRAM, 0)
}

/// Создаёт TCP-сокет AF_INET6.
pub fn socket_tcp6() -> i64 {
    syscall3(SYS_SOCKET, abi::sys::socket::AF_INET6, abi::sys::socket::SOCK_STREAM, 0)
}

/// Отправляет датаграмму на IPv6-адрес.
pub fn sendto6(fd: u64, data: &[u8], addr: [u8; 16], port: u16) -> i64 {
    let dst = abi::sys::socket::SockAddr6 { addr, port, _pad: [0; 3] };
    syscall4(SYS_SENDTO, fd, data.as_ptr() as u64, data.len() as u64, &dst as *const _ as u64)
}

/// Принимает датаграмму IPv6; `src` получает адрес отправителя.
pub fn recvfrom6(fd: u64, buf: &mut [u8], src: &mut abi::sys::socket::SockAddr6) -> i64 {
    syscall4(SYS_RECVFROM, fd, buf.as_mut_ptr() as u64, buf.len() as u64, src as *mut _ as u64)
}

/// Устанавливает TCP-соединение на IPv6-адрес.
pub fn connect6(fd: u64, addr: [u8; 16], port: u16) -> i64 {
    let dst = abi::sys::socket::SockAddr6 { addr, port, _pad: [0; 3] };
    syscall2(SYS_CONNECT, fd, &dst as *const _ as u64)
}

/// Принимает TCP-соединение IPv6; `src` получает адрес клиента.
pub fn accept6(fd: u64, src: &mut abi::sys::socket::SockAddr6) -> i64 {
    syscall2(SYS_ACCEPT, fd, src as *mut _ as u64)
}

/// poll сразу нескольких дескрипторов: возвращает число готовых или -errno,
/// `revents` каждой записи заполнены ядром.
pub fn poll_multi(fds: &mut [abi::sys::poll::PollFd], timeout_ms: i64) -> i64 {
    syscall3(SYS_POLL, fds.as_mut_ptr() as u64, fds.len() as u64, timeout_ms as u64)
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
/// и права; WP10.6.2: свой uid или root, иначе `-EPERM`). 15.5 строка 6:
/// `pid = 0` — группа вызывающего, `pid < -1` — группа `-pid`,
/// `pid = -1` — все пользовательские процессы, кроме вызывающего.
pub fn kill_sig(pid: i64, sig: u32) -> i64 {
    syscall2(SYS_SIGSEND, pid as u64, u64::from(sig))
}

/// 15.5 строка 6: `setpgid(pid, pgid)` — группа процессов (0 — вызывающий
/// или собственная группа цели).
pub fn setpgid(pid: i64, pgid: i64) -> i64 {
    syscall2(SYS_SETPGID, pid as u64, pgid as u64)
}

/// 15.5 строка 6: `getpgid(pid)` (0 — вызывающий).
pub fn getpgid(pid: i64) -> i64 {
    syscall1(SYS_GETPGID, pid as u64)
}

/// 15.5 строка 6: группа процессов вызывающего.
pub fn getpgrp() -> i64 {
    getpgid(0)
}

/// 15.5 строка 6: группа переднего плана tty (`fd` — стандартный поток).
pub fn tcgetpgrp(fd: u64) -> i64 {
    syscall1(SYS_TCGETPGRP, fd)
}

/// 15.5 строка 6: сделать группу `pgid` передним планом tty. Из фоновой
/// группы — SIGTTOU (по умолчанию остановка группы).
pub fn tcsetpgrp(fd: u64, pgid: i64) -> i64 {
    syscall2(SYS_TCSETPGRP, fd, pgid as u64)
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
    // 15.5 строка 7: IFUNC-слоты (IRELATIVE) заполняются раньше
    // конструкторов: конструктор вправе вызывать ifunc-функцию. Резолвер
    // вызывает этот процесс, ядро код ring 3 само не исполняет.
    loop {
        let mut pair = [0u64; 2];
        let got = syscall1(SYS_SO_NEXT_IRELATIVE, pair.as_mut_ptr() as u64);
        if got != 1 {
            break;
        }
        // SAFETY: пара выдана ядром из очереди IRELATIVE загруженных .so;
        // загрузчик проверил слот по образу и резолвер в исполняемом
        // сегменте своего образа.
        let resolver: extern "C" fn() -> u64 = unsafe { core::mem::transmute(pair[1] as usize) };
        let resolved = resolver();
        // Результат в слот пишет ядро: при `-z now` слот в read-only
        // RELRO, ring 3 записать его не может.
        syscall2(SYS_SO_STORE_IRELATIVE, pair[0], resolved);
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

/// Куча процесса поверх `mmap` (15.5 строка 4: WP5.5/5.6/5.8).
///
/// * Малые блоки (до 2 КиБ) — 8 классов размеров (степени двойки от 16 Б),
///   списки свободных блоков; блоки нарезаются из арен по 64 КиБ. Блок класса
///   выровнен по своему размеру, поэтому выравнивание до размера класса
///   соблюдается. Арена, в которой не осталось живых блоков, возвращается
///   ядру (`munmap`) сразу при освобождении последнего блока; одна пустая
///   арена удерживается как запас, чтобы цикл alloc/free не дёргал ядро.
///   [`heap::trim`] возвращает и её.
/// * Крупные блоки — отдельный `mmap` на каждый; `dealloc` делает `munmap`,
///   и память возвращается ядру. Выравнивание больше страницы поддерживается
///   избыточным отображением: отображается `size + align`, указатель
///   выравнивается вверх, база и длина отображения хранятся в двух словах
///   перед блоком (страницы префикса не трогаются и RSS не растят).
/// * Потоки: все операции сериализованы спин-замком; потоки clone имеют
///   собственные стеки (ядро копирует стек родителя), поэтому параллельное
///   выделение из нескольких потоков корректно, хотя и сериализуется.
///
/// # Обработчики сигналов: выделение запрещено, безопасные альтернативы
///
/// Сигнал доставляется на выходе из любого trap, в том числе посреди
/// операции аллокатора с захваченным замком. `Box`/`Vec`/`String`/`format!`
/// из обработчика зациклятся на замке (как `malloc` в POSIX — не
/// async-signal-safe). Вместо этого обработчик может:
///
/// 1. выставить `AtomicBool`/`AtomicU64` флаг, а память выделит основной
///    цикл, увидев флаг;
/// 2. записать байт в self-pipe (`write` — системный вызов, замка кучи не
///    берёт) и обрабатывать событие в основном цикле через `poll_fd`;
/// 3. взять блок из предвыделенного резерва [`heap::signal_reserve_alloc`]:
///    16 блоков по 256 Б в BSS, захват — только атомарный CAS битовой карты,
///    без замка, системных вызовов и выделения; освободить —
///    [`heap::signal_reserve_free`]. Резерв конечен: исчерпание даёт null,
///    обработчик обязан это пережить (счётчик потерянных событий).
pub mod heap {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use abi::sys::mman::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE};

    const CLASSES: usize = 8;
    const MIN_CLASS: usize = 16;
    const MAX_SMALL: usize = MIN_CLASS << (CLASSES - 1);
    const ARENA: usize = 64 * 1024;
    const PAGE: usize = 4096;
    /// Предел таблицы арен: 1024 × 64 КиБ = 64 МиБ малых блоков (лимит
    /// процесса по умолчанию); сверх — честный null, а не порча учёта.
    const MAX_ARENAS: usize = 1024;

    #[derive(Clone, Copy)]
    struct Arena {
        base: usize,
        live: u32,
    }

    struct State {
        /// Головы списков свободных блоков по классам (0 — пусто).
        free: [usize; CLASSES],
        /// Текущая арена нарезки: база, следующий свободный байт и конец.
        cur_base: usize,
        next: usize,
        end: usize,
        arenas: [Arena; MAX_ARENAS],
        /// Байт в аренах, живых крупных байт, возвращено арен ядру,
        /// неудачных `munmap`.
        arena_bytes: usize,
        large_bytes: usize,
        returned_bytes: usize,
        munmap_failures: usize,
    }

    impl State {
        fn arena_index(&self, ptr: usize) -> Option<usize> {
            self.arenas.iter().position(|a| {
                a.base != 0 && ptr >= a.base && ptr < a.base + ARENA
            })
        }

        /// Вырезает из списков свободных блоков все блоки арены `base`:
        /// после `munmap` они не должны выдаваться повторно.
        fn purge_arena(&mut self, base: usize) {
            for head in &mut self.free {
                let mut link = head as *mut usize;
                // SAFETY: список состоит из свободных блоков кучи; первое
                // слово каждого — следующий; замок удерживается.
                unsafe {
                    while *link != 0 {
                        let block = *link;
                        if block >= base && block < base + ARENA {
                            *link = *(block as *const usize);
                        } else {
                            link = block as *mut usize;
                        }
                    }
                }
            }
        }

        /// Отмечает арену возвращённой; вызывающий делает `munmap` вне замка.
        fn retire_arena(&mut self, index: usize) -> usize {
            let base = self.arenas[index].base;
            self.purge_arena(base);
            self.arenas[index] = Arena { base: 0, live: 0 };
            self.arena_bytes -= ARENA;
            self.returned_bytes += ARENA;
            if self.cur_base == base {
                self.cur_base = 0;
                self.next = 0;
                self.end = 0;
            }
            base
        }
    }

    /// Счётчики кучи (для тестов и диагностики).
    #[derive(Clone, Copy, Debug)]
    pub struct Stats {
        pub arena_bytes: usize,
        pub large_bytes: usize,
        /// Суммарно возвращено ядру байт опустевших арен.
        pub returned_bytes: usize,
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
            cur_base: 0,
            next: 0,
            end: 0,
            arenas: [Arena { base: 0, live: 0 }; MAX_ARENAS],
            arena_bytes: 0,
            large_bytes: 0,
            returned_bytes: 0,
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

    fn round_page(n: usize) -> Option<usize> {
        n.checked_add(PAGE - 1).map(|v| v & !(PAGE - 1))
    }

    /// Длина отображения крупного блока: при выравнивании больше страницы —
    /// с запасом под выравнивание и заголовок перед блоком.
    fn large_len(layout: Layout) -> Option<usize> {
        if layout.align() > PAGE {
            round_page(layout.size().checked_add(layout.align())?)
        } else {
            round_page(layout.size().max(1))
        }
    }

    fn map(len: usize) -> usize {
        let r = crate::mmap(0, len as u64, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, 0, 0);
        if r <= 0 { 0 } else { r as usize }
    }

    fn unmap(base: usize, len: usize) {
        if crate::munmap(base as u64, len as u64) != 0 {
            HEAP.with(|s| s.munmap_failures += 1);
        }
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
                let Some(len) = large_len(layout) else {
                    return core::ptr::null_mut();
                };
                let base = map(len);
                if base == 0 {
                    return core::ptr::null_mut();
                }
                self.with(|s| s.large_bytes += len);
                if layout.align() <= PAGE {
                    return base as *mut u8;
                }
                // Выравнивание больше страницы: блок — на границе align
                // внутри отображения, база и длина — в словах перед ним.
                let ptr = (base + 16 + layout.align() - 1) & !(layout.align() - 1);
                // SAFETY: ptr-16 >= base (align > PAGE >= 16, base выровнена
                // по странице), ptr + size <= base + len по построению len.
                unsafe {
                    *((ptr - 16) as *mut usize) = base;
                    *((ptr - 8) as *mut usize) = len;
                }
                return ptr as *mut u8;
            };
            let size = MIN_CLASS << class;
            self.with(|s| {
                let head = s.free[class];
                if head != 0 {
                    // SAFETY: в свободном блоке первым словом лежит следующий.
                    s.free[class] = unsafe { *(head as *const usize) };
                    if let Some(index) = s.arena_index(head) {
                        s.arenas[index].live += 1;
                    }
                    return head as *mut u8;
                }
                let mut at = (s.next + size - 1) & !(size - 1);
                if s.next == 0 || at + size > s.end {
                    let Some(slot) = s.arenas.iter().position(|a| a.base == 0) else {
                        return core::ptr::null_mut();
                    };
                    let arena = map(ARENA);
                    if arena == 0 {
                        return core::ptr::null_mut();
                    }
                    s.arenas[slot] = Arena { base: arena, live: 0 };
                    s.arena_bytes += ARENA;
                    s.cur_base = arena;
                    s.next = arena;
                    s.end = arena + ARENA;
                    at = arena;
                }
                s.next = at + size;
                if let Some(index) = s.arena_index(at) {
                    s.arenas[index].live += 1;
                }
                at as *mut u8
            })
        }

        /// # Safety
        /// `ptr` должен быть получен из `alloc` с этим же `layout` и не использоваться
        /// после вызова.
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            match class_of(layout) {
                Some(class) => {
                    let retire = self.with(|s| {
                        // SAFETY: блок принадлежит классу и больше не
                        // используется вызывающим; первое слово — ссылка.
                        unsafe { *(ptr as *mut usize) = s.free[class] };
                        s.free[class] = ptr as usize;
                        let index = s.arena_index(ptr as usize)?;
                        s.arenas[index].live = s.arenas[index].live.saturating_sub(1);
                        // Опустевшая арена возвращается ядру; одна пустая
                        // удерживается запасом против дёргания mmap/munmap.
                        if s.arenas[index].live == 0 && s.arena_bytes > ARENA {
                            Some(s.retire_arena(index))
                        } else {
                            None
                        }
                    });
                    if let Some(base) = retire {
                        unmap(base, ARENA);
                    }
                }
                None => {
                    let (base, len) = if layout.align() > PAGE {
                        // SAFETY: заголовок записан alloc перед блоком.
                        unsafe {
                            (*((ptr as usize - 16) as *const usize),
                             *((ptr as usize - 8) as *const usize))
                        }
                    } else {
                        (ptr as usize, large_len(layout).unwrap_or(0))
                    };
                    let failed = crate::munmap(base as u64, len as u64) != 0;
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
        HEAP.with(|s| Stats {
            arena_bytes: s.arena_bytes,
            large_bytes: s.large_bytes,
            returned_bytes: s.returned_bytes,
            munmap_failures: s.munmap_failures,
        })
    }

    /// Возвращает ядру все опустевшие арены, включая запасную. Вызывать
    /// после фазы нагрузки, когда RSS важнее скорости следующего выделения.
    /// Возвращает число возвращённых байт.
    pub fn trim() -> usize {
        let mut total = 0;
        loop {
            // Порциями: список баз не держим целиком на стеке потока.
            let mut bases = [0usize; 32];
            let count = HEAP.with(|s| {
                let mut n = 0;
                for index in 0..MAX_ARENAS {
                    if n == bases.len() {
                        break;
                    }
                    if s.arenas[index].base != 0 && s.arenas[index].live == 0 {
                        bases[n] = s.retire_arena(index);
                        n += 1;
                    }
                }
                n
            });
            if count == 0 {
                return total;
            }
            for &base in &bases[..count] {
                unmap(base, ARENA);
                total += ARENA;
            }
        }
    }

    // ─── Резерв для обработчиков сигналов ────────────────────────────────

    /// Размер блока сигнального резерва.
    pub const SIGNAL_RESERVE_BLOCK: usize = 256;
    /// Число блоков сигнального резерва.
    pub const SIGNAL_RESERVE_BLOCKS: usize = 16;

    #[repr(C, align(16))]
    struct ReserveBlocks([[u8; SIGNAL_RESERVE_BLOCK]; SIGNAL_RESERVE_BLOCKS]);

    struct Reserve {
        taken: AtomicU64,
        blocks: UnsafeCell<ReserveBlocks>,
    }

    // SAFETY: блок выдаётся ровно одному владельцу через CAS бита taken;
    // содержимое блока трогает только владелец.
    unsafe impl Sync for Reserve {}

    static RESERVE: Reserve = Reserve {
        taken: AtomicU64::new(0),
        blocks: UnsafeCell::new(ReserveBlocks([[0; SIGNAL_RESERVE_BLOCK]; SIGNAL_RESERVE_BLOCKS])),
    };

    /// Берёт блок из предвыделенного резерва. Async-signal-safe: только
    /// атомарный CAS, без замка кучи, системных вызовов и выделения памяти —
    /// можно вызывать из обработчика сигнала, даже если сигнал прервал
    /// операцию аллокатора. Null — резерв исчерпан (все 16 блоков заняты).
    /// Блок выровнен на 16, размер [`SIGNAL_RESERVE_BLOCK`], содержимое
    /// не инициализировано. Освобождение — [`signal_reserve_free`].
    pub fn signal_reserve_alloc() -> *mut u8 {
        loop {
            let taken = RESERVE.taken.load(Ordering::Acquire);
            let free = !taken & ((1u64 << SIGNAL_RESERVE_BLOCKS) - 1);
            if free == 0 {
                return core::ptr::null_mut();
            }
            let index = free.trailing_zeros() as usize;
            if RESERVE
                .taken
                .compare_exchange(taken, taken | (1u64 << index), Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: бит index захвачен этим вызовом, блок наш.
                return unsafe { (*RESERVE.blocks.get()).0[index].as_mut_ptr() };
            }
        }
    }

    /// Возвращает блок резерва. Async-signal-safe (один атомарный AND).
    ///
    /// # Safety
    /// `ptr` — блок из [`signal_reserve_alloc`], ещё не освобождённый и
    /// больше не используемый. Чужие указатели и повторное освобождение
    /// игнорируются (возвращается false), порчи резерва не происходит.
    pub unsafe fn signal_reserve_free(ptr: *mut u8) -> bool {
        let base = RESERVE.blocks.get() as usize;
        let at = ptr as usize;
        if at < base || at >= base + SIGNAL_RESERVE_BLOCK * SIGNAL_RESERVE_BLOCKS {
            return false;
        }
        let offset = at - base;
        if offset % SIGNAL_RESERVE_BLOCK != 0 {
            return false;
        }
        let index = offset / SIGNAL_RESERVE_BLOCK;
        RESERVE.taken.fetch_and(!(1u64 << index), Ordering::AcqRel) & (1u64 << index) != 0
    }

    /// Сколько блоков резерва свободно сейчас (диагностика и тесты).
    pub fn signal_reserve_free_count() -> usize {
        let taken = RESERVE.taken.load(Ordering::Acquire);
        SIGNAL_RESERVE_BLOCKS - (taken & ((1u64 << SIGNAL_RESERVE_BLOCKS) - 1)).count_ones() as usize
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

/// 15.5 строка 4 (WP5.8): снимок памяти своего процесса (`SYS_MEM_INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemInfo {
    /// Отображённые пользовательские страницы адресного пространства
    /// (RSS; у потоков clone пространство общее).
    pub rss_pages: u64,
    /// Пик RSS этой задачи с момента создания.
    pub rss_peak_pages: u64,
    /// Лимит страниц задачи (0 — без лимита; fork/clone наследуют).
    pub mem_limit_pages: u64,
}

impl MemInfo {
    pub fn rss_kib(&self) -> u64 { self.rss_pages * 4 }
    pub fn rss_peak_kib(&self) -> u64 { self.rss_peak_pages * 4 }
}

/// 15.5 строка 16 (WP8.2): маска допустимых CPU задачи (`SYS_CPU_AFFINITY`).
/// Четыре слова по 64 слота: бит `i` — логический CPU `i`. `pid` 0 — свой
/// процесс. Ошибка — отрицательный errno (`-ESRCH` нет задачи, `-EPERM`
/// чужая задача другого uid при записи, `-EINVAL` пустая/офлайн маска).
pub fn cpu_affinity(pid: u64) -> Result<[u64; 4], i64> {
    let mut mask = [0u64; 4];
    let r = syscall3(SYS_CPU_AFFINITY, pid, affinity::GET, mask.as_mut_ptr() as u64);
    if r != 0 { Err(r) } else { Ok(mask) }
}

/// Задаёт маску допустимых CPU; возвращает применённую маску (ядро
/// пересекает запрошенную с онлайн-CPU и пишет результат обратно).
pub fn set_cpu_affinity(pid: u64, mut mask: [u64; 4]) -> Result<[u64; 4], i64> {
    let r = syscall3(SYS_CPU_AFFINITY, pid, affinity::SET, mask.as_mut_ptr() as u64);
    if r != 0 { Err(r) } else { Ok(mask) }
}

/// Читает RSS, пик и лимит своего процесса. None — ядро отказало.
pub fn mem_info() -> Option<MemInfo> {
    let mut buf = [0u64; 3];
    if syscall1(SYS_MEM_INFO, buf.as_mut_ptr() as u64) != 0 {
        return None;
    }
    Some(MemInfo { rss_pages: buf[0], rss_peak_pages: buf[1], mem_limit_pages: buf[2] })
}
