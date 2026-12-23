//! ABI системных вызовов COS.
//!
//! Вход: `int 0x80`. Номер вызова в `rax`, аргументы — `rdi, rsi, rdx, r10, r8, r9`.
//! Результат — в `rax`; отрицательное значение означает `-errno`.
//! Все остальные регистры сохраняются ядром.

/// Вектор прерывания системного вызова.
pub const SYSCALL_VECTOR: u8 = 0x80;

/// `exit(code: i32) -> !`
pub const SYS_EXIT: u64 = 0;
/// `write(fd, buf_ptr, len) -> bytes`
pub const SYS_WRITE: u64 = 1;
/// `read(fd, buf_ptr, len) -> bytes` (0 = конец файла)
pub const SYS_READ: u64 = 2;
/// `open(path_ptr, path_len, flags) -> fd`
pub const SYS_OPEN: u64 = 3;
/// `close(fd) -> 0`
pub const SYS_CLOSE: u64 = 4;
/// `yield() -> 0` — добровольно отдать процессор.
pub const SYS_YIELD: u64 = 5;
/// `fork() -> pid` (0 в дочернем) — приватные страницы копируются при записи, MAP_SHARED разделяются.
pub const SYS_FORK: u64 = 6;
/// `getpid() -> pid`
pub const SYS_GETPID: u64 = 7;
/// `getppid() -> pid`
pub const SYS_GETPPID: u64 = 8;
/// `sleep(ms) -> 0`
pub const SYS_SLEEP: u64 = 9;
/// `wait(pid или -1, status_ptr или 0) -> pid`
pub const SYS_WAIT: u64 = 10;
/// `uptime() -> миллисекунды с загрузки`
pub const SYS_UPTIME: u64 = 11;
/// `exec(path_ptr, path_len, args_ptr, args_len) -> только при ошибке`
pub const SYS_EXEC: u64 = 12;
/// `unlink(path_ptr, path_len) -> 0`
pub const SYS_UNLINK: u64 = 13;
/// `seek(fd, offset: i64, whence) -> новая позиция`
pub const SYS_SEEK: u64 = 14;
/// `set_tls(addr) -> 0` — задать базу FS (локальное хранилище потока).
pub const SYS_SET_TLS: u64 = 15;
/// `kill(pid) -> 0`
pub const SYS_KILL: u64 = 16;
pub const SYS_CREATE_WINDOW: u64 = 17;
pub const SYS_WINDOW_FILL: u64 = 18;
pub const SYS_DESTROY_WINDOW: u64 = 19;

/// E2a: снять упакованное событие окна (poll, 0 = пусто).
pub const SYS_GET_EVENT: u64 = 20;

/// E3: рисование текста в поверхности окна (шрифт 8x16).
pub const SYS_WINDOW_TEXT: u64 = 21;
/// E3: текстовый снимок системы в буфер пользователя.
pub const SYS_SYSINFO: u64 = 22;
/// E3-fix: изменить размер поверхности окна (владелец).
pub const SYS_WINDOW_RESIZE: u64 = 23;
pub const SYS_CLIPBOARD_SET: u64 = 24;
pub const SYS_CLIPBOARD_GET: u64 = 25;
pub const SYS_READDIR: u64 = 26;
/// Старший бит buf_len: либо весь каталог, либо EFBIG без частичного ответа.
pub const READDIR_COMPLETE: u64 = 1 << 63;
pub const READDIR_MAX: usize = 64 * 1024;
pub const SYS_SPAWN: u64 = 27;
/// Старший бит args_len: строка целиком становится argv[1], включая пробелы.
pub const SPAWN_ONE_ARG: u64 = 1 << 63;
/// Максимальная длина строки системного вызова в байтах UTF-8.
pub const MAX_PATH_BYTES: usize = 1024;
pub const SYS_SETTINGS_SET: u64 = 28;
pub const SYS_SETTINGS_GET: u64 = 29;
/// `socket(domain, type, proto) -> fd` (только AF_INET/SOCK_DGRAM).
pub const SYS_SOCKET: u64 = 30;
/// `bind(fd, port) -> port` (0 — эфемерный).
pub const SYS_BIND: u64 = 31;
/// `sendto(fd, buf_ptr, len, ip | port<<32) -> bytes`
pub const SYS_SENDTO: u64 = 32;
/// `recvfrom(fd, buf_ptr, len, src_ptr) -> bytes` (источник: u64 ip | port<<32).
pub const SYS_RECVFROM: u64 = 33;
/// `sigaction(sig, handler, mask, flags) -> 0`
pub const SYS_SIGACTION: u64 = 34;
/// `sigprocmask(how, mask) -> 0` (0=block, 1=unblock, 2=set)
pub const SYS_SIGPROCMASK: u64 = 35;
/// `sigreturn()` — вернуться из обработчика сигнала.
pub const SYS_SIGRETURN: u64 = 36;
/// `kill_sig(pid, sig) -> 0`
pub const SYS_SIGSEND: u64 = 37;
/// `mmap(addr, len, prot, flags, fd, offset) -> ptr`
pub const SYS_MMAP: u64 = 38;
/// `munmap(addr, len) -> 0`
pub const SYS_MUNMAP: u64 = 39;
/// `mprotect(addr, len, prot) -> 0`
pub const SYS_MPROTECT: u64 = 40;
/// `load_so(path_ptr, path_len) -> base` — загрузить .so в процесс.
pub const SYS_LOAD_SO: u64 = 41;
/// `dlsym(base, name_ptr, name_len) -> addr`
pub const SYS_DLSYM: u64 = 42;
/// `pipe(fds_ptr) -> 0` — WP6.6: канал; в `fds_ptr` пишутся два u64: чтение, запись.
pub const SYS_PIPE: u64 = 43;
/// `dup2(oldfd, newfd) -> newfd` — WP6.6.
pub const SYS_DUP2: u64 = 44;
/// `notify(text_ptr, text_len) -> 0` — WP15.8: показать уведомление-капсулу (до 32 Б, автоскрытие 4 с).
pub const SYS_NOTIFY: u64 = 45;
/// `clone() -> pid` — WP5.5: создать задачу, разделяющую адресное пространство
/// с вызывающим (тот же `Arc<AddressSpace>`). 0 в клоне, PID — родителю.
pub const SYS_CLONE: u64 = 46;
/// `futex_wait(addr, expected) -> 0/-errno` — WP5.6: если *addr == expected,
/// засыпает без опроса на ключе addr; пробуждается futex_wake, сигналом или kill.
pub const SYS_FUTEX_WAIT: u64 = 47;
/// `futex_wake(addr, n) -> разбужено` — WP5.6: будит до n задач, спящих на futex по адресу addr.
pub const SYS_FUTEX_WAKE: u64 = 48;
/// `thread_exit()` — WP5.6: завершает только текущий поток (задачу). Если адресное
/// пространство разделяется другими потоками (Arc::strong_count > 1), оно не уничтожается.
pub const SYS_THREAD_EXIT: u64 = 49;
/// `set_mem_limit(pages) -> 0` — WP5.8: задать лимит пользовательских страниц
/// процесса (0 — без лимита).
pub const SYS_SET_MEM_LIMIT: u64 = 50;
/// `poll(fds_ptr, nfds, timeout_ms) -> готовых` — WP7.5: ждать готовности
/// дескрипторов (struct pollfd: i32 fd, i16 events, i16 revents).
pub const SYS_POLL: u64 = 51;
/// `msync(addr, len) -> 0` — WP5.4: записать разделяемые страницы диапазона
/// обратно в файл (для анонимных shared-областей — ничего не делает).
pub const SYS_MSYNC: u64 = 52;
/// `connect(fd, packed) -> 0` — WP7.1: установить TCP-соединение
/// (`packed` = ip (младшие 32 бита) | port << 32, как у `sendto`).
pub const SYS_CONNECT: u64 = 53;
/// `listen(fd, backlog) -> 0` — WP7.1: перевести TCP-сокет в режим прослушивания.
pub const SYS_LISTEN: u64 = 54;
/// `accept(fd, src_ptr) -> новый fd` — WP7.1: принять соединение (адрес в `src_ptr`).
pub const SYS_ACCEPT: u64 = 55;
/// `send(fd, ptr, len) -> байт` — WP7.1: отправить данные в TCP-поток.
pub const SYS_SEND: u64 = 56;
/// `recv(fd, ptr, len) -> байт` (0 — EOF) — WP7.1: принять данные из TCP-потока.
pub const SYS_RECV: u64 = 57;
/// alarm(seconds) -> оставшиеся секунды старого таймера (0 — отмена).
pub const SYS_ALARM: u64 = 58;
/// WP11.3: getenv(name_ptr, name_len, out_ptr, out_cap).
/// Returns UTF-8 byte length (out_cap=0 queries length), -ENOENT if absent,
/// or -ENOSPC without a partial write when the supplied buffer cannot fit it.
// Номер 58 оставлен для SYS_ALARM (WP11.5).
pub const SYS_GETENV: u64 = 59;
/// WP16.1: create_new_file(path, path_len, data, data_len) -> byte count.
/// Canonical absolute FAT path; fails if the name already exists. Both byte
/// ranges are copied before VFS; requires exclusive caller VM. No descriptor,
/// explicit close, flush, replacement, rollback, or power-loss guarantee.
/// Read `create_new_file::decode` for the create-specific error encoding.
pub const SYS_CREATE_NEW_FILE: u64 = 60;
/// Количество системных вызовов.
pub const SYSCALL_COUNT: u64 = 61;

pub mod create_new_file {
    use super::errno;

    pub const MAX_PATH_BYTES: usize = 1024;
    pub const MAX_DATA_BYTES: usize = 2048;

    /// A returned negative errno carries this modifier only if the submitted
    /// new name may already be visible (possibly with incomplete contents).
    /// It is not part of the ordinary errno space or an overwrite indication.
    pub const MAY_EXIST_MASK: i64 = 0x1_0000;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Error {
        pub cause: i64,
        pub new_name_may_exist: bool,
    }

    pub fn decode(raw: i64) -> Result<usize, Error> {
        if raw >= 0 && raw <= MAX_DATA_BYTES as i64 {
            return Ok(raw as usize);
        }
        if let Some(encoded) = raw.checked_neg() {
            let code = encoded & !MAY_EXIST_MASK;
            if raw < 0 && (1..=4095).contains(&code) {
                return Err(Error { cause: code, new_name_may_exist: encoded & MAY_EXIST_MASK != 0 });
            }
        }
        // A malformed result does not authorize assuming nothing was created.
        Err(Error { cause: errno::EIO, new_name_may_exist: true })
    }
}

/// Флаги защиты для mmap/mprotect.
pub mod mman {
    pub const PROT_NONE: u64 = 0;
    pub const PROT_READ: u64 = 1;
    pub const PROT_WRITE: u64 = 2;
    pub const PROT_EXEC: u64 = 4;

    pub const MAP_SHARED: u64 = 1;
    pub const MAP_PRIVATE: u64 = 2;
    pub const MAP_ANONYMOUS: u64 = 0x20;
    pub const MAP_FIXED: u64 = 0x10;
    /// WP5.2: выделить страницы сразу (по умолчанию анонимные области — отложенные).
    pub const MAP_POPULATE: u64 = 0x100;

    /// WP5.4: флаги `msync`.
    pub const MS_SYNC: u64 = 1;
    pub const MS_INVALIDATE: u64 = 2;

    pub const MAP_FAILED: i64 = -1;
}

/// Номера сигналов (POSIX-подобные).
pub mod signals {
    pub const SA_RESTART: u64 = 0x1000_0000;
    pub const SA_NODEFER: u64 = 0x4000_0000;
    pub const SIGHUP: u32 = 1;
    pub const SIGINT: u32 = 2;
    pub const SIGQUIT: u32 = 3;
    pub const SIGILL: u32 = 4;
    pub const SIGTRAP: u32 = 5;
    pub const SIGABRT: u32 = 6;
    pub const SIGBUS: u32 = 7;
    pub const SIGFPE: u32 = 8;
    pub const SIGKILL: u32 = 9;
    pub const SIGUSR1: u32 = 10;
    pub const SIGSEGV: u32 = 11;
    pub const SIGUSR2: u32 = 12;
    pub const SIGPIPE: u32 = 13;
    pub const SIGALRM: u32 = 14;
    pub const SIGTERM: u32 = 15;
    pub const SIGCHLD: u32 = 17;
    pub const SIGCONT: u32 = 18;
    pub const SIGSTOP: u32 = 19;
}

/// Семейства адресов и типы сокетов.
pub mod socket {
    pub const AF_INET: u64 = 2;
    pub const SOCK_DGRAM: u64 = 2;
    /// WP7.1: потоковый сокет (TCP).
    pub const SOCK_STREAM: u64 = 1;
}

/// WP7.5: флаги и запись для `poll`.
pub mod poll {
    /// Есть данные для чтения.
    pub const POLLIN: i16 = 0x0001;
    /// Можно писать.
    pub const POLLOUT: i16 = 0x0004;
    /// Ошибка дескриптора.
    pub const POLLERR: i16 = 0x0008;
    /// Дескриптор не открыт.
    pub const POLLNVAL: i16 = 0x0020;

    /// Запись таблицы `poll`: интересуемые и случившиеся события.
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct PollFd {
        pub fd: i32,
        pub events: i16,
        pub revents: i16,
    }
}

/// Виды событий (bits 56..63 упакованного u64).
pub const EV_MOTION: u64 = 1;
pub const EV_BUTTON: u64 = 2;
pub const EV_RESIZED: u64 = 3;
pub const EV_CLOSED: u64 = 4;
/// E2b: клавиша (bits 0..7 = ASCII, bit 8 = pressed, bits 16..23 = scancode).
/// A1: bit 9 = Ctrl, bit 10 = Shift, bit 11 = Alt.
pub const EV_KEY: u64 = 5;
/// F4: колесо мыши (bits 0..7 = дельта i8, вверх положительно).
pub const EV_SCROLL: u64 = 6;

/// Стандартные дескрипторы.
pub const STDIN: u64 = 0;
pub const STDOUT: u64 = 1;
pub const STDERR: u64 = 2;

/// Флаги `open` (значения как в Linux).
pub mod open_flags {
    pub const O_RDONLY: u64 = 0;
    pub const O_WRONLY: u64 = 1;
    pub const O_RDWR: u64 = 2;
    pub const O_ACCMODE: u64 = 3;
    pub const O_CREAT: u64 = 0x40;
    pub const O_TRUNC: u64 = 0x200;
    pub const O_APPEND: u64 = 0x400;
}

/// `whence` для `seek`.
pub mod seek {
    pub const SEEK_SET: u64 = 0;
    pub const SEEK_CUR: u64 = 1;
    pub const SEEK_END: u64 = 2;
}

/// Коды ошибок (положительные; системный вызов возвращает `-код`).
pub mod errno {
    pub const EPERM: i64 = 1;
    pub const ENOENT: i64 = 2;
    pub const ESRCH: i64 = 3;
    pub const EINTR: i64 = 4;
    pub const EIO: i64 = 5;
    pub const ENOEXEC: i64 = 8;
    pub const EBADF: i64 = 9;
    pub const ECHILD: i64 = 10;
    pub const EAGAIN: i64 = 11;
    pub const ENOMEM: i64 = 12;
    pub const EFAULT: i64 = 14;
    pub const EBUSY: i64 = 16;
    pub const EEXIST: i64 = 17;
    pub const ENOTDIR: i64 = 20;
    pub const EISDIR: i64 = 21;
    pub const EINVAL: i64 = 22;
    pub const EMFILE: i64 = 24;
    pub const EFBIG: i64 = 27;
    pub const ENOSPC: i64 = 28;
    pub const ESPIPE: i64 = 29;
    pub const EPIPE: i64 = 32;
    pub const ENAMETOOLONG: i64 = 36;
    pub const ENOSYS: i64 = 38;
    pub const ENOTEMPTY: i64 = 39;
    pub const EADDRINUSE: i64 = 98;
    pub const ECONNRESET: i64 = 104;
    pub const ENOTCONN: i64 = 107;
    pub const ETIMEDOUT: i64 = 110;
    pub const ECONNREFUSED: i64 = 111;
    pub const EISCONN: i64 = 106;
    pub const EINPROGRESS: i64 = 115;

    /// Текстовое описание ошибки.
    pub fn describe(code: i64) -> &'static str {
        match code {
            EPERM => "operation not permitted",
            ENOENT => "no such file or directory",
            ESRCH => "no such process",
            EINTR => "interrupted",
            EIO => "I/O error",
            ENOEXEC => "exec format error",
            EBADF => "bad file descriptor",
            ECHILD => "no child processes",
            EAGAIN => "try again",
            ENOMEM => "out of memory",
            EFAULT => "bad address",
            EBUSY => "device or resource busy",
            EEXIST => "file exists",
            ENOTDIR => "not a directory",
            EISDIR => "is a directory",
            EINVAL => "invalid argument",
            EMFILE => "too many open files",
            EFBIG => "file too large",
            ENOSPC => "no space left on device",
            ESPIPE => "illegal seek",
            EPIPE => "broken pipe",
            ENAMETOOLONG => "file name too long",
            ENOSYS => "function not implemented",
            ENOTEMPTY => "directory not empty",
            EADDRINUSE => "address already in use",
            ECONNRESET => "connection reset",
            ENOTCONN => "socket not connected",
            ETIMEDOUT => "timed out",
            ECONNREFUSED => "connection refused",
            EISCONN => "socket already connected",
            EINPROGRESS => "operation in progress",
            _ => "unknown error",
        }
    }
}

/// Код завершения процесса, убитого через `kill`/Ctrl+C.
pub const EXIT_KILLED: i32 = 137;
/// Код завершения процесса, прерванного Ctrl+C.
pub const EXIT_INTERRUPTED: i32 = 130;
/// Код завершения процесса, убитого из-за исключения CPU.
pub const EXIT_FAULT: i32 = 139;

/// Нижняя граница пользовательских адресов (нулевая страница не отображается).
pub const USER_MIN_ADDR: u64 = 0x1000;
/// Верхняя граница (не включительно) канонической нижней половины.
pub const USER_END_ADDR: u64 = 0x0000_8000_0000_0000;
