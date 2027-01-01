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
/// `kill(pid) -> 0` — WP10.6.2: только свой uid или root, иначе `-EPERM`
/// (задачи ядра не убиваются никем).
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
/// WP10.6.2: буфер обмена — по владельцу: у каждого uid свой слот,
/// чужие данные не читаются и не затираются.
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
/// WP10.6.2: настройки системные (мышь, палитра) — запись только root
/// (`-EPERM` не-root), чтение открыто.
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
/// `kill_sig(pid, sig) -> 0` — WP10.6.2: только свой uid или root,
/// иначе `-EPERM` (включая sig=0 — проверку права). 15.5 строка 6:
/// pid = 0 — группа вызывающего, pid < -1 — группа -pid, pid = -1 — все
/// пользовательские процессы, кроме вызывающего (кому можно).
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
/// `waitpid(pid, status_ptr или 0, options) -> pid | 0 (WNOHANG, нет события)`:
/// pid > 0 — потомок, -1 — любой, 0 — группа вызывающего, < -1 — группа -pid
/// (15.5 строка 6).
/// — WP11.3.2: статус кодируется по POSIX (см. [`wait`]), в отличие от
/// исторического `SYS_WAIT`, который пишет сырой код выхода.
pub const SYS_WAITPID: u64 = 61;
/// Количество системных вызовов.

/// WP11.3.2: флаги и POSIX-кодировка статуса `waitpid` (значения как в Linux).
pub mod wait {
    /// Не блокироваться: нет события — вернуть 0.
    pub const WNOHANG: u64 = 1;
    /// Сообщать об остановке ребёнка (SIGSTOP/SIGTSTP), не только о выходе.
    pub const WUNTRACED: u64 = 2;
    /// Сообщать о продолжении остановленного ребёнка (SIGCONT).
    pub const WCONTINUED: u64 = 8;
    /// Все известные флаги; прочие биты — `EINVAL`.
    pub const KNOWN: u64 = WNOHANG | WUNTRACED | WCONTINUED;

    /// Ребёнок завершился: `(code & 0xff) << 8`. Ядро не отличает смерть от
    /// сигнала от `exit(128 + sig)` (kill даёт код 137), поэтому кодировки
    /// WIFSIGNALED здесь нет — честное ограничение WP11.3.2.
    pub const fn encode_exited(code: i32) -> i32 {
        ((code & 0xff) << 8) as i32
    }
    /// Ребёнок остановлен сигналом `sig`: `0x7f | sig << 8`.
    pub const fn encode_stopped(sig: u32) -> i32 {
        (0x7f | (sig << 8)) as i32
    }
    /// Ребёнок продолжен после остановки: `0xffff`.
    pub const fn encode_continued() -> i32 {
        0xffff
    }
    pub const fn wifexited(status: i32) -> bool {
        status & 0x7f == 0
    }
    pub const fn wexitstatus(status: i32) -> i32 {
        (status >> 8) & 0xff
    }
    pub const fn wifstopped(status: i32) -> bool {
        status & 0xff == 0x7f
    }
    pub const fn wstopsig(status: i32) -> u32 {
        ((status >> 8) & 0xff) as u32
    }
    pub const fn wifcontinued(status: i32) -> bool {
        status == 0xffff
    }
}
/// WP11.1.1: `so_next_init() -> addr` — следующий ожидающий конструктор
/// загруженных `.so` (зависимости раньше зависимых, DT_INIT раньше
/// INIT_ARRAY) или 0, если очередь пуста. Ядро не вызывает код ring 3 само:
/// обёртка `load_so` в userland забирает адреса и вызывает их по одному.
pub const SYS_SO_NEXT_INIT: u64 = 62;
/// WP11.1.4: `unload_so(base) -> 0 | 1` — dlclose-эквивалент. Уменьшает
/// явный счётчик ссылок библиотеки с базой `base` (каждая успешная
/// `load_so` того же пути — одна ссылка; зависимости держит `DT_NEEDED`
/// зависимых, главный PIE-образ закреплён). Возвращает 1, если начался
/// каскад выгрузки: обёртка дренирует fini через `SYS_SO_NEXT_FINI` и
/// завершает выгрузку `SYS_SO_FINISH_UNLOAD` (страницы/VMA/TLS-модуль
/// освобождаются только там — fini исполняется из ещё отображённого
/// образа). 0 — ссылки остались, библиотека жива, fini не вызывались.
/// `base = 0` — подготовка выхода процесса: fini всех библиотек в
/// обратном порядке загрузки (главный образ раньше зависимостей exec);
/// вызывает обёртка `exit` в userland, завершение выгрузки не требуется.
/// Ошибки: `-EINVAL` — нет такой библиотеки, главный образ или нет явной
/// ссылки (повторный dlclose, зависимость без явной загрузки); `-EBUSY` —
/// уже идёт выгрузка (в т.ч. рекурсивный вызов из fini) или адресное
/// пространство разделяется потоками clone.
pub const SYS_UNLOAD_SO: u64 = 63;
/// WP11.1.4: `so_next_fini() -> addr` — следующий финализатор каскада
/// выгрузки (зависимые раньше зависимостей, FINI_ARRAY в обратном
/// порядке, DT_FINI последним в библиотеке) или 0, если очередь пуста.
/// Ядро код ring 3 само не вызывает: адреса забирает обёртка `unload_so`.
pub const SYS_SO_NEXT_FINI: u64 = 64;
/// WP11.1.4: `so_finish_unload() -> 0` — завершает каскад после дренирования
/// fini: снимает страницы, вырезает VMA и освобождает TLS-модули библиотек
/// каскада. `-EBUSY`, пока fini не дренированы; `-EINVAL`, если выгрузка
/// не идёт. После него `dlsym` по старой базе — `-EINVAL`, повторная
/// `load_so` загружает библиотеку заново (конструкторы и шаблоны TLS —
/// с чистого листа).
pub const SYS_SO_FINISH_UNLOAD: u64 = 65;
/// WP10.6.1: `getuid() -> uid` — идентификатор пользователя процесса
/// (0 — root; задачи ядра и shell — 0). Наследуется при spawn/fork/clone,
/// сохраняется при exec.
pub const SYS_GETUID: u64 = 66;
/// WP10.6.1: `getgid() -> gid` — идентификатор группы процесса.
pub const SYS_GETGID: u64 = 67;
/// WP10.6.1: `setuid(uid) -> 0` — сменить uid процесса. Только root
/// (текущий uid 0), иначе `-EPERM`; аргумент вне u32 — `-EINVAL`.
/// Отдельных ruid/euid нет: смена необратима для процесса и потомков.
pub const SYS_SETUID: u64 = 68;
/// WP10.6.1: `setgid(gid) -> 0` — сменить gid процесса. Только root
/// (текущий uid 0), иначе `-EPERM`; аргумент вне u32 — `-EINVAL`.
/// Порядок сброса привилегий: сначала setgid, затем setuid.
pub const SYS_SETGID: u64 = 69;
/// 15.5 строка 4 (WP5.8): `mem_info(out_ptr) -> 0` — понятное чтение RSS
/// своего процесса: в `out_ptr` пишутся три u64 little-endian —
/// `[rss_pages, rss_peak_pages, mem_limit_pages]`. RSS — число отображённых
/// пользовательских страниц адресного пространства (у потоков clone общее
/// пространство, пик и лимит — на задачу); лимит 0 — без лимита.
/// Недоступный для записи буфер — `-EFAULT`, ничего не пишется.
pub const SYS_MEM_INFO: u64 = 70;
/// 15.5 строка 16 (WP8.2): `cpu_affinity(pid, op, mask_ptr) -> 0` —
/// userland-настройка привязки к CPU. `pid` 0 — вызывающий. `mask_ptr` —
/// буфер из четырёх u64 little-endian (256 логических слотов, бит `i` —
/// CPU `i`; см. [`crate::cpuset::CpuSet`]). `op` — [`affinity::GET`]:
/// текущая маска пишется в буфер. [`affinity::SET`]: маска читается,
/// пересекается с онлайн-CPU, применяется и применённая маска пишется
/// обратно в тот же буфер (усечение не молчаливое). Менять можно свою
/// привязку, задачу своего uid или любую от root, иначе `-EPERM`;
/// несуществующий pid — `-ESRCH`, пустая/полностью офлайн маска и
/// неизвестный `op` — `-EINVAL`, недоступный буфер — `-EFAULT` без
/// частичной записи. Чтение маски открыто.
pub const SYS_CPU_AFFINITY: u64 = 75;
/// Операции `SYS_CPU_AFFINITY`.
pub mod affinity {
    /// Прочитать маску задачи в буфер.
    pub const GET: u64 = 0;
    /// Задать маску задачи из буфера, применённую записать обратно.
    pub const SET: u64 = 1;
}
/// Количество системных вызовов.
pub const SYSCALL_COUNT: u64 = 81;
/// 15.5 строка 6: `setpgid(pid, pgid) -> 0` — группа процессов. `pid = 0` —
/// вызывающий, `pgid = 0` — группа с номером pid цели. Цель — вызывающий
/// или его потомок; `pgid` равен pid цели (новая группа) или существующей
/// группе. Сессий нет: одна управляющая tty на систему.
pub const SYS_SETPGID: u64 = 71;
/// 15.5 строка 6: `getpgid(pid) -> pgid` (`pid = 0` — вызывающий;
/// это же `getpgrp()`).
pub const SYS_GETPGID: u64 = 72;
/// 15.5 строка 6: `tcgetpgrp(fd) -> pgid` группы переднего плана tty;
/// `fd` не терминал — `-ENOTTY`.
pub const SYS_TCGETPGRP: u64 = 73;
/// 15.5 строка 6: `tcsetpgrp(fd, pgid) -> 0` — группа `pgid` становится
/// передним планом tty. Из фоновой группы — `SIGTTOU` (см. ядро).
pub const SYS_TCSETPGRP: u64 = 74;
/// 15.5 строка 7: `so_resolve_plt(base, index, out_ptr) -> 0` — резолвер
/// ленивого связывания PLT. Вызывает только страница-резолвер ядра в
/// ring 3 (GOT[2] ленивой библиотеки) при первом вызове через PLT:
/// `base` — GOT[1] (база библиотеки), `index` — номер записи .rela.plt,
/// в `out_ptr` пишутся два u64 `[resolved, slot]`, слот заполняет сама
/// страница-резолвер в ring 3 (COW/RELRO — естественными правами страниц,
/// ядро GOT не пишет). Отсутствующий сильный символ — `-ENOEXEC`
/// (страница-резолвер завершает процесс ud2, как glibc abort при ленивом
/// связывании), слабый — resolved=0. Чужая база/индекс — `-EINVAL`.
pub const SYS_SO_RESOLVE_PLT: u64 = 76;
/// 15.5 строка 7: `so_next_irelative(out_ptr) -> 1 | 0` — следующий
/// ожидающий IFUNC-слот: в `out_ptr` пишутся `[slot, resolver]`, обёртка
/// `load_so` (и трамплин PIE до конструкторов) вызывает резолвер в ring 3
/// и записывает результат в слот. 0 — очередь пуста. Ядро код ring 3
/// само не вызывает, как с конструкторами.
pub const SYS_SO_NEXT_IRELATIVE: u64 = 77;
/// 15.5 строка 7: `so_store_irelative(slot, value) -> 0 | -errno` —
/// запись результата IFUNC-резолвера в слот, выданный
/// `SYS_SO_NEXT_IRELATIVE`. Пишет ядро: при `-z now` слот лежит в
/// PT_GNU_RELRO (страница уже read-only к моменту дренирования), ring 3
/// записать его не может. Слот обязан быть выданным и ещё не записанным,
/// значение — внутри того же образа; иначе `-EINVAL`.
pub const SYS_SO_STORE_IRELATIVE: u64 = 78;
/// WP16.7: `mkdir(path_ptr, path_len) -> 0 | -errno` — создать каталог.
/// До этого каталоги из ring 3 создать было нельзя (только shell ядра),
/// а изолированной копии проекта помощника нужны подкаталоги. Политика та
/// же, что у open(O_CREAT)/unlink: псевдо-неймспейсы запрещает vfs::mkdir.
pub const SYS_MKDIR: u64 = 79;
/// WP16.5.8a: `getrandom(buf_ptr, len, flags) -> len | -errno` —
/// случайные байты CSPRNG ядра (`abi::csprng`, seed только
/// RDSEED/RDRAND, периодический reseed; см. `kernel/src/random.rs`).
/// `len` 0..=[`GETRANDOM_MAX`]: 0 — успех без выдачи, больше
/// максимума — `-EINVAL` без частичной записи (усечения нет:
/// вызывающий режет сам, обёртка userland это делает). `flags`
/// зарезервирован и обязан быть 0, иначе `-EINVAL`. Нет аппаратной
/// энтропии или reseed не удался — `-EAGAIN`, слабого fallback
/// (TSC/адреса) нет. Недоступный для записи буфер — `-EFAULT`.
pub const SYS_GETRANDOM: u64 = 80;
/// Потолок одного вызова `SYS_GETRANDOM`, байты.
pub const GETRANDOM_MAX: u64 = 1024;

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
    /// 15.5 строка 6: `SIGCHLD` не посылается при остановке/продолжении
    /// потомка (при выходе посылается как обычно). Значения флагов — Linux.
    pub const SA_NOCLDSTOP: u64 = 0x0000_0001;
    pub const SA_RESTART: u64 = 0x1000_0000;
    pub const SA_NODEFER: u64 = 0x4000_0000;
    /// 15.5 строка 6: при доставке обработчик сбрасывается в `SIG_DFL`.
    pub const SA_RESETHAND: u64 = 0x8000_0000;
    /// Все поддерживаемые флаги `sigaction`; прочие (`SA_SIGINFO`,
    /// `SA_NOCLDWAIT`, `SA_ONSTACK`) — `EINVAL`, честный остаток строки 6.
    pub const SA_KNOWN: u64 = SA_NOCLDSTOP | SA_RESTART | SA_NODEFER | SA_RESETHAND;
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
    pub const SIGTSTP: u32 = 20;
    /// 15.5 строка 6: фоновая группа читает tty (по умолчанию — остановка).
    pub const SIGTTIN: u32 = 21;
    /// 15.5 строка 6: фоновая группа меняет передний план tty
    /// (`tcsetpgrp`); запись на tty не гейтится (TOSTOP/termios нет).
    pub const SIGTTOU: u32 = 22;
}

/// Семейства адресов и типы сокетов.
pub mod socket {
    pub const AF_INET: u64 = 2;
    /// 15.5 row15: IPv6-сокеты UDP/TCP.
    pub const AF_INET6: u64 = 10;
    /// Адрес IPv6 для sendto/connect/recvfrom/accept: указатель на эту
    /// структуру (16 байт адреса в сетевом порядке + порт в порядке хоста).
    /// Для AF_INET прежняя упаковка в u64 не меняется.
    #[repr(C)]
    #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
    pub struct SockAddr6 {
        pub addr: [u8; 16],
        pub port: u16,
        pub _pad: [u16; 3],
    }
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
    /// Другая сторона закрылась (pipe без писателей, TCP EOF/RST).
    /// Как POLLERR, сообщается независимо от `events`.
    pub const POLLHUP: i16 = 0x0010;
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
/// WP12.2: для символов вне ASCII биты 32..52 содержат код Unicode,
/// младший байт равен нулю. Формат всех прежних клавиш сохранён.
pub const EV_KEY: u64 = 5;

/// Текстовая часть события клавиатуры.
pub const fn key_text_bits(ch: char) -> u64 {
    if ch.is_ascii() { ch as u64 } else { (ch as u64) << 32 }
}

/// Печатный символ нажатой клавиши. Управляющие клавиши обрабатываются отдельно.
pub fn key_text(event: u64) -> Option<char> {
    if event >> 56 != EV_KEY || event & (1 << 8) == 0 { return None; }
    let low = (event & 0xff) as u8;
    let high = ((event >> 32) & 0xff_ffff) as u32;
    let c = match (low, high) {
        (0x20..=0x7e, 0) => low as char,
        (0, 0x80..) => char::from_u32(high)?,
        _ => return None,
    };
    (!c.is_control()).then_some(c)
}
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
    pub const EACCES: i64 = 13;
    pub const ENOEXEC: i64 = 8;
    pub const EBADF: i64 = 9;
    pub const ECHILD: i64 = 10;
    pub const EAGAIN: i64 = 11;
    pub const ENOMEM: i64 = 12;
    pub const EFAULT: i64 = 14;
    pub const EBUSY: i64 = 16;
    pub const EEXIST: i64 = 17;
    /// 15.5 строка 3: псевдофайл не поддерживает mmap.
    pub const ENODEV: i64 = 19;
    pub const ENOTDIR: i64 = 20;
    pub const EISDIR: i64 = 21;
    pub const EINVAL: i64 = 22;
    pub const EMFILE: i64 = 24;
    pub const EFBIG: i64 = 27;
    pub const ENOSPC: i64 = 28;
    pub const ESPIPE: i64 = 29;
    /// WP13.1: запись на read-only том Live/RAM.
    pub const EROFS: i64 = 30;
    /// 15.5 строка 6: дескриптор не является терминалом (`tcgetpgrp`).
    pub const ENOTTY: i64 = 25;
    pub const EPIPE: i64 = 32;
    pub const ENAMETOOLONG: i64 = 36;
    pub const ENOSYS: i64 = 38;
    pub const ENOTEMPTY: i64 = 39;
    /// WP11.1.1: цикл в DT_NEEDED зависимостей `.so`.
    pub const ELOOP: i64 = 40;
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
            EACCES => "permission denied",
            ENOEXEC => "exec format error",
            EBADF => "bad file descriptor",
            ECHILD => "no child processes",
            EAGAIN => "try again",
            ENOMEM => "out of memory",
            EFAULT => "bad address",
            EBUSY => "device or resource busy",
            EEXIST => "file exists",
            ENODEV => "no such device",
            ENOTDIR => "not a directory",
            EISDIR => "is a directory",
            EINVAL => "invalid argument",
            EMFILE => "too many open files",
            EFBIG => "file too large",
            ENOSPC => "no space left on device",
            ESPIPE => "illegal seek",
            EROFS => "read-only file system",
            ENOTTY => "not a terminal",
            EPIPE => "broken pipe",
            ENAMETOOLONG => "file name too long",
            ENOSYS => "function not implemented",
            ENOTEMPTY => "directory not empty",
            ELOOP => "dependency cycle",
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
