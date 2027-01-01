//! Системные вызовы (`int 0x80`).
//!
//! Номер — в rax, аргументы — rdi, rsi, rdx, r10; результат — в rax
//! (отрицательный = -errno). Все указатели из ring 3 проверяются по таблицам
//! страниц текущего процесса (диапазон, бит USER, для записи — WRITABLE)
//! до обращения; ядро не доверяет ни одному адресу пользователя.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use abi::sys::*;

use crate::arch::idt::TrapFrame;
use crate::arch::{cpu, percpu};
use crate::memory::{phys_to_virt, paging::{self, flags}};
use crate::process;
use crate::scheduler::{self, Pid};
use crate::vma::Vma;
use crate::desktop;
use crate::vfs::{self, Handle};
use crate::window;
use crate::{time, tty};

mod new_file;

/// Порция копирования между ядром и пользователем.
const CHUNK: usize = 4096;
/// WP11.7.4: файловые чтение/запись режутся крупнее консольных:
/// каждый кусок — проход цепочки кластеров файла в FAT-драйвере,
/// при 4 КиБ запись образа-кандидата 16 МиБ квадратична.
const FILE_CHUNK: usize = 64 * 1024;
mod user_files;

type SysResult = Result<u64, i64>;

/// Внутренний результат pipe::read, не отдаётся пользователю.
const RESTARTABLE_PIPE_READ: i64 = i64::MAX;

fn finish_read(result: SysResult) -> SysResult {
    if result == Err(RESTARTABLE_PIPE_READ) {
        scheduler::with_current(|task| task.restart_pipe_read = true);
        Err(errno::EINTR)
    } else {
        result
    }
}

/// Проверяет, что [ptr, ptr+len) — память пользователя, доступная для
/// чтения (и записи, если `write`). 15.5 строка 18: страница не обязана
/// быть резидентной — demand/файловая VMA с нужными правами и COW-страница
/// на запись допустимы, копию обслужит fault-in в окне копирования
/// (exceptions.rs); раньше буфер в ленивой или COW-странице получал
/// `-EFAULT`, хотя ring 3 мог бы к нему обратиться. Проверка не заменяет
/// перехват #PF при самой копии: соседний поток может снять страницу
/// между проверкой и копией, тогда копия вернёт `-EFAULT`.
fn check_user(ptr: u64, len: u64, write: bool) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let end = ptr.checked_add(len).ok_or(errno::EFAULT)?;
    if ptr < USER_MIN_ADDR || end > USER_END_ADDR {
        return Err(errno::EFAULT);
    }
    let mut missing: Vec<u64> = Vec::new();
    let mut page = ptr & !0xFFF;
    while page < end {
        match paging::translate(page) {
            Some((_, f)) if f & flags::USER != 0 => {
                if write && f & flags::WRITABLE == 0 && f & flags::COW == 0 {
                    // Резидентная RO-страница: допустима, только если VMA
                    // разрешает запись (mprotect соседа мог отстать от
                    // PTE) — копию рассудит #PF/fixup.
                    missing.push(page);
                }
            }
            _ => missing.push(page),
        }
        page += 0x1000;
    }
    if missing.is_empty() {
        return Ok(());
    }
    // Не резидентные / RO страницы сверяем с VMA одним захватом SCHED.
    // Вызывающий под уже взятым SCHED сюда не попадает: create_new_file
    // использует check_user_present (все страницы резидентны).
    scheduler::with_current(|t| {
        for page in missing {
            let ok = t.vmas.find(page).is_some_and(|v| {
                v.prot != 0 && (!write || v.prot & abi::sys::mman::PROT_WRITE != 0)
            });
            if !ok {
                return Err(errno::EFAULT);
            }
        }
        Ok(())
    })
}

/// Строгий вариант для копий под взятым SCHED (create_new_file): все
/// страницы резидентны и доступны ring 3 прямо сейчас, fault-in запрещён.
fn check_user_present(ptr: u64, len: u64, write: bool) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let end = ptr.checked_add(len).ok_or(errno::EFAULT)?;
    if ptr < USER_MIN_ADDR || end > USER_END_ADDR {
        return Err(errno::EFAULT);
    }
    let mut page = ptr & !0xFFF;
    while page < end {
        let (_, f) = paging::translate(page).ok_or(errno::EFAULT)?;
        if f & flags::USER == 0 || (write && f & flags::WRITABLE == 0) {
            return Err(errno::EFAULT);
        }
        page += 0x1000;
    }
    Ok(())
}

/// Одна копия ядро↔пользователь с перехватом #PF (15.5 строка 18).
/// Диапазон пользователя уже ограничен окном check_user; остаток > 0 —
/// страница недоступна, вызывающий получает `-EFAULT`.
fn copy_user_raw(dst: *mut u8, src: *const u8, len: usize) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    let prev = scheduler::with_current(|t| {
        let prev = t.copy_faultin;
        t.copy_faultin = true;
        prev
    });
    // Быстрый per-CPU маркер для #PF-обработчика (см. percpu): без него
    // обработчик читал per-task флаг через SCHED.try_lock и голодал под
    // соседним потоком, держащим SCHED back-to-back syscall-ами.
    if percpu::ready() {
        percpu::current().copy_faultin_active.store(true, Ordering::Relaxed);
    }
    let remaining = cpu::with_user_access(|| {
        // SAFETY: одна сторона — проверенный диапазон пользователя, другая —
        // буфер ядра, не перекрываются; доступ открыт окном STAC/CLAC
        // (WP10.1); #PF перехватывается fixup_copy_user/fault-in.
        unsafe { cpu::copy_user_bytes(dst, src, len) }
    });
    if percpu::ready() {
        percpu::current().copy_faultin_active.store(false, Ordering::Relaxed);
    }
    scheduler::with_current(|t| t.copy_faultin = prev);
    if remaining == 0 {
        Ok(())
    } else {
        Err(errno::EFAULT)
    }
}

/// Копирует данные пользователя в буфер ядра.
fn copy_from_user(ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
    check_user(ptr, len as u64, false)?;
    let mut data = vec![0u8; len];
    copy_user_raw(data.as_mut_ptr(), ptr as *const u8, len)?;
    Ok(data)
}

/// Копирует данные ядра в память пользователя.
fn copy_to_user(ptr: u64, data: &[u8]) -> Result<(), i64> {
    check_user(ptr, data.len() as u64, true)?;
    copy_user_raw(ptr as *mut u8, data.as_ptr(), data.len())
}

/// Строка UTF-8 из памяти пользователя (указатель + длина).
fn user_string(ptr: u64, len: u64) -> Result<String, i64> {
    if len as usize > MAX_PATH_BYTES {
        return Err(errno::ENAMETOOLONG);
    }
    let bytes = copy_from_user(ptr, len as usize)?;
    String::from_utf8(bytes).map_err(|_| errno::EINVAL)
}

fn sys_getenv(name_ptr: u64, name_len: u64, out: u64, cap: u64) -> SysResult {
    if name_len == 0 || name_len > crate::environment::MAX_NAME as u64 {
        return Err(errno::EINVAL);
    }
    let name = user_string(name_ptr, name_len)?;
    if !crate::environment::valid_name(&name) { return Err(errno::EINVAL); }
    let snapshot = scheduler::with_current(|t| t.env.clone());
    let value = snapshot.as_ref().and_then(|vars| vars.get(&name)).ok_or(errno::ENOENT)?;
    let len = value.len() as u64;
    if cap != 0 && len != 0 {
        if len > cap { return Err(errno::ENOSPC); }
        copy_to_user(out, value.as_bytes())?;
    }
    Ok(len)
}

fn current_cwd() -> String {
    scheduler::with_current(|t| t.cwd.clone())
}

/// WP10.6.1: setuid — только root; смена необратима (ruid/euid нет).
fn sys_setuid(uid: u64) -> SysResult {
    let uid = u32::try_from(uid).map_err(|_| errno::EINVAL)?;
    scheduler::with_current(|t| {
        if t.uid != 0 {
            return Err(errno::EPERM);
        }
        t.uid = uid;
        Ok(0)
    })
}

/// WP10.6.1: setgid — только root (проверяется uid, не gid).
fn sys_setgid(gid: u64) -> SysResult {
    let gid = u32::try_from(gid).map_err(|_| errno::EINVAL)?;
    scheduler::with_current(|t| {
        if t.uid != 0 {
            return Err(errno::EPERM);
        }
        t.gid = gid;
        Ok(0)
    })
}

/// 15.5 строка 6: `setpgid(pid, pgid)` (0 — вызывающий/собственная группа).
fn sys_setpgid(pid: u64, pgid: u64) -> SysResult {
    let pid = Pid::try_from(pid).map_err(|_| errno::EINVAL)?;
    let pgid = Pid::try_from(pgid).map_err(|_| errno::EINVAL)?;
    scheduler::setpgid(scheduler::current_pid(), pid, pgid).map(|_| 0)
}

/// 15.5 строка 6: `getpgid(pid)` (0 — вызывающий, он же `getpgrp()`).
fn sys_getpgid(pid: u64) -> SysResult {
    let pid = if pid == 0 { scheduler::current_pid() } else { Pid::try_from(pid).map_err(|_| errno::EINVAL)? };
    scheduler::task_pgid(pid).map(u64::from).ok_or(errno::ESRCH)
}

/// 15.5 строка 6: дескриптор терминала — стандартный поток tty.
fn is_tty_fd(fd: u64) -> bool {
    matches!(handle_kind(fd), Some(Kind::Input | Kind::Output))
}

/// 15.5 строка 6: `tcgetpgrp(fd)` — группа переднего плана tty.
fn sys_tcgetpgrp(fd: u64) -> SysResult {
    if !is_tty_fd(fd) {
        return Err(errno::ENOTTY);
    }
    Ok(u64::from(scheduler::foreground_pgid()))
}

/// 15.5 строка 6: `tcsetpgrp(fd, pgid)` — группа становится передним
/// планом tty. Из фоновой группы сначала SIGTTOU-gate (по умолчанию
/// остановка всей группы до fg; заблокированный/игнорируемый — пропуск,
/// обработчик — доставка и пропуск).
fn sys_tcsetpgrp(fd: u64, pgid: u64) -> SysResult {
    if !is_tty_fd(fd) {
        return Err(errno::ENOTTY);
    }
    let pgid = Pid::try_from(pgid).map_err(|_| errno::EINVAL)?;
    if pgid == 0 || scheduler::group_members(pgid).is_empty() {
        return Err(errno::EINVAL);
    }
    tty::gate(abi::sys::signals::SIGTTOU)?;
    if scheduler::set_foreground_group(pgid) {
        Ok(0)
    } else {
        Err(errno::EINVAL)
    }
}

/// Точка входа из `trap_dispatch` (вектор 0x80).
pub fn dispatch(frame: &mut TrapFrame) {
    percpu::current().syscalls.fetch_add(1, Ordering::Relaxed);
    // Системный вызов может работать долго (диск) — разрешаем вытеснение.
    cpu::enable_interrupts();
    let (a1, a2, a3, a4) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    let result: SysResult = match frame.rax {
        SYS_EXIT => process::exit_current(a1 as i32),
        SYS_WRITE => sys_write(a1, a2, a3),
        SYS_READ => finish_read(sys_read(a1, a2, a3)),
        SYS_OPEN => sys_open(a1, a2, a3),
        SYS_CLOSE => sys_close(a1),
        SYS_YIELD => {
            scheduler::yield_now();
            Ok(0)
        }
        SYS_FORK => process::fork(frame).map(u64::from),
        SYS_GETPID => Ok(u64::from(scheduler::current_pid())),
        SYS_GETPPID => Ok(u64::from(scheduler::with_current(|t| t.parent))),
        SYS_GETUID => Ok(u64::from(scheduler::with_current(|t| t.uid))),
        SYS_GETGID => Ok(u64::from(scheduler::with_current(|t| t.gid))),
        SYS_SETUID => sys_setuid(a1),
        SYS_SETGID => sys_setgid(a1),
        SYS_SLEEP => {
            match time::sleep_native(a1.min(86_400_000)) {
                scheduler::SleepOutcome::Elapsed => Ok(0),
                scheduler::SleepOutcome::Interrupted => Err(errno::EINTR),
            }
        }
        SYS_WAIT => sys_wait(a1 as i64, a2),
        SYS_WAITPID => sys_waitpid(a1 as i64, a2, a3),
        SYS_UPTIME => Ok(time::uptime_ms()),
        SYS_EXEC => sys_exec(frame, a1, a2, a3, a4),
        SYS_UNLINK => user_string(a1, a2).and_then(|p| vfs::unlink(&current_cwd(), &p)).map(|_| 0),
        // WP16.7: создание каталога из ring 3 (изолированная копия проекта).
        SYS_MKDIR => user_string(a1, a2).and_then(|p| vfs::mkdir(&current_cwd(), &p)).map(|_| 0),
        // WP16.5.8a: энтропия CSPRNG ядра в userland.
        SYS_GETRANDOM => sys_getrandom(a1, a2, a3),
        SYS_SEEK => sys_seek(a1, a2 as i64, a3),
        SYS_SET_TLS => sys_set_tls(a1),
        SYS_KILL => process::kill(a1 as Pid).map(|_| 0),
        SYS_CREATE_WINDOW => sys_create_window(a1, a2, a3, a4),
        SYS_WINDOW_FILL => sys_window_fill(a1, a2, a3, a4),
        SYS_DESTROY_WINDOW => sys_destroy_window(a1),
        SYS_GET_EVENT => sys_get_event(a1),
        SYS_WINDOW_TEXT => sys_window_text(a1, a2, a3, a4),
        SYS_SYSINFO => sys_sysinfo(a1, a2),
        SYS_WINDOW_RESIZE => sys_window_resize(a1, a2),
        SYS_CLIPBOARD_SET => sys_clipboard_set(a1, a2),
        SYS_CLIPBOARD_GET => sys_clipboard_get(a1, a2),
        SYS_READDIR => sys_readdir(a1, a2, a3, a4),
        SYS_SPAWN => sys_spawn(a1, a2, a3, a4),
        SYS_SETTINGS_SET => sys_settings_set(a1, a2),
        SYS_SETTINGS_GET => sys_settings_get(a1),
        SYS_SOCKET => sys_socket(a1, a2, a3),
        SYS_BIND => sys_bind(a1, a2),
        SYS_SENDTO => sys_sendto(a1, a2, a3, a4),
        SYS_RECVFROM => sys_recvfrom(a1, a2, a3, a4),
        SYS_SIGACTION => crate::signal::set_action(a1 as u32, a2, a3, a4).map(|_| 0),
        SYS_SIGPROCMASK => crate::signal::set_mask(a1, a2).map(|_| 0),
        SYS_SIGRETURN => match crate::signal::sigreturn(frame) {
            // Кадр полностью восстановлен — не трогаем rax.
            Ok(false) => return,
            // Кадр пришёл только из собственного SigCtx ядра; данные ещё
            // не читались. Сначала повторно проверяем args обычным sys_read.
            Ok(true) => finish_read(sys_read(frame.rdi, frame.rsi, frame.rdx)),
            Err(e) => Err(e),
        },
        // 15.5 строка 6: цель может быть группой (0 / -pgid / -1).
        SYS_SIGSEND => process::signal_target(a1 as i64, a2 as u32).map(|_| 0),
        SYS_SETPGID => sys_setpgid(a1, a2),
        SYS_GETPGID => sys_getpgid(a1),
        SYS_TCGETPGRP => sys_tcgetpgrp(a1),
        SYS_TCSETPGRP => sys_tcsetpgrp(a1, a2),
        SYS_MMAP => sys_mmap(frame, a1, a2, a3, a4),
        SYS_MUNMAP => sys_munmap(a1, a2),
        SYS_MPROTECT => sys_mprotect(a1, a2, a3),
        SYS_LOAD_SO => sys_load_so(a1, a2),
        SYS_DLSYM => sys_dlsym(a1, a2, a3),
        SYS_SO_NEXT_INIT => Ok(scheduler::with_current(|t| crate::ld::next_init(&mut t.libs))),
        SYS_UNLOAD_SO => sys_unload_so(a1),
        SYS_SO_NEXT_FINI => Ok(scheduler::with_current(|t| crate::ld::next_fini(&mut t.libs))),
        SYS_SO_FINISH_UNLOAD => sys_finish_unload(),
        SYS_SO_RESOLVE_PLT => sys_so_resolve_plt(a1, a2, a3),
        SYS_SO_NEXT_IRELATIVE => sys_so_next_irelative(a1),
        SYS_SO_STORE_IRELATIVE => sys_so_store_irelative(a1, a2),
        SYS_PIPE => sys_pipe(a1),
        SYS_DUP2 => sys_dup2(a1, a2),
        SYS_NOTIFY => sys_notify(a1, a2),
        SYS_CLONE => process::clone(frame).map(u64::from),
        SYS_FUTEX_WAIT => sys_futex_wait(a1, a2),
        SYS_FUTEX_WAKE => sys_futex_wake(a1, a2),
        SYS_THREAD_EXIT => sys_thread_exit(),
        SYS_SET_MEM_LIMIT => sys_set_mem_limit(a1),
        SYS_MEM_INFO => sys_mem_info(a1),
        SYS_CPU_AFFINITY => sys_cpu_affinity(a1, a2, a3),
        SYS_POLL => sys_poll(a1, a2, a3),
        SYS_MSYNC => sys_msync(a1, a2),
        SYS_CONNECT => sys_connect(a1, a2),
        SYS_LISTEN => sys_listen(a1, a2),
        SYS_ACCEPT => sys_accept(a1, a2),
        SYS_SEND => sys_send(a1, a2, a3),
        SYS_RECV => sys_recv(a1, a2, a3),
        SYS_GETENV => sys_getenv(a1, a2, a3, a4),
        SYS_CREATE_NEW_FILE => new_file::create(a1, a2, a3, a4),
        SYS_ALARM => scheduler::replace_current_alarm(a1),
        _ => Err(errno::ENOSYS),
    };
    frame.rax = match result {
        Ok(value) => value,
        Err(code) => (-code) as u64,
    };
}

/// Вид дескриптора без клонирования его содержимого.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Input,
    Output,
    File,
    Socket,
    /// WP7.1: TCP-поток.
    Stream,
    Pipe,
}

fn handle_kind(fd: u64) -> Option<Kind> {
    scheduler::with_current(|t| {
        t.files.get(fd).map(|h| match h {
            Handle::Stdin => Kind::Input,
            Handle::Stdout | Handle::Stderr => Kind::Output,
            Handle::File(_) => Kind::File,
            Handle::Socket(_) => Kind::Socket,
            Handle::Stream(_) => Kind::Stream,
            Handle::Pipe(_) => Kind::Pipe,
        })
    })
}

/// Выполняет `f` над файлом дескриптора `fd`, временно изъяв его из таблицы
/// (дисковая операция идёт без удержания замка планировщика).
fn with_file<R>(fd: u64, f: impl FnOnce(&mut vfs::OpenFile) -> Result<R, i64>) -> Result<R, i64> {
    let mut handle = scheduler::with_current(|t| t.files.take(fd))?;
    let result = match &mut handle {
        Handle::File(file) => f(file),
        _ => Err(errno::EBADF),
    };
    scheduler::with_current(|t| t.files.put_back(fd, handle));
    result
}


/// E1: создание окна из userland. Возвращает WindowId или -errno.
fn sys_create_window(title_ptr: u64, title_len: u64, pos: u64, size: u64) -> SysResult {
    let title = user_string(title_ptr, title_len)?;
    let x = (pos & 0xFFFFFFFF) as i32;
    let y = (pos >> 32) as i32;
    let w = (size & 0xFFFFFFFF) as usize;
    let h = (size >> 32) as usize;
    let pid = scheduler::current_pid();
    let fb = crate::framebuffer::get().ok_or(errno::ENOMEM)?;
    let fmt = crate::gfx::PixelFormat::from_device_bgr(fb.is_bgr());
    window::create_for_pid(&title, x, y, w, h, fmt, pid).ok_or(errno::ENOMEM).map(u64::from)
}

/// E1: заливка прямоугольника в поверхности окна.
fn sys_window_fill(id: u64, pos: u64, size: u64, rgb: u64) -> SysResult {
    let x = (pos & 0xFFFFFFFF) as usize;
    let y = (pos >> 32) as usize;
    let w = (size & 0xFFFFFFFF) as usize;
    let h = (size >> 32) as usize;
    let rgb = rgb as u32;
    let pid = scheduler::current_pid();
    let owner = window::with_window(id as u32, |win| win.owner_pid);
    match owner {
        Some(0) => {}
        Some(o) if o == pid => {}
        _ => return Err(errno::EPERM),
    }
    window::with_surface_mut(id as u32, |surface| {
        surface.fill_rect(x, y, w, h, rgb);
    })
    .ok_or(errno::EINVAL)?;
    window::bump();
    Ok(0)
}

/// E1: уничтожение окна (только владельцем).
fn sys_destroy_window(id: u64) -> SysResult {
    let pid = scheduler::current_pid();
    if window::destroy_if_owner(id as u32, pid) {
        Ok(0)
    } else {
        Err(errno::EPERM)
    }
}
fn sys_write(fd: u64, ptr: u64, len: u64) -> SysResult {
    let len = len as usize;
    check_user(ptr, len as u64, false)?;
    match handle_kind(fd) {
        Some(Kind::Output) => {
            let mut done = 0;
            while done < len {
                let n = CHUNK.min(len - done);
                crate::console::write_bytes(&copy_from_user(ptr + done as u64, n)?);
                done += n;
            }
            Ok(len as u64)
        }
        Some(Kind::File) => with_file(fd, |file| {
            let mut done = 0;
            while done < len {
                let n = FILE_CHUNK.min(len - done);
                let chunk = copy_from_user(ptr + done as u64, n)?;
                done += vfs::write(file, &chunk)?;
            }
            Ok(done as u64)
        }),
        Some(Kind::Pipe) => {
            let pipe = pipe_of(fd, true)?;
            let mut done = 0;
            while done < len {
                let n = CHUNK.min(len - done);
                let chunk = copy_from_user(ptr + done as u64, n)?;
                match crate::pipe::write(&pipe, &chunk) {
                    Ok(w) => {
                        done += w;
                        if w < n {
                            break;
                        }
                    }
                    Err(e) if done == 0 => {
                        // 15.5 строка 6: запись в канал без читателей —
                        // SIGPIPE + EPIPE. По умолчанию процесс умрёт на
                        // доставке (128+13); обработчик/игнор/блокировка
                        // оставляют только EPIPE. Частичная запись выше
                        // возвращает короткий счёт без сигнала, как POSIX.
                        if e == errno::EPIPE {
                            crate::signal::raise_current(abi::sys::signals::SIGPIPE);
                        }
                        return Err(e);
                    }
                    Err(_) => break,
                }
            }
            Ok(done as u64)
        }
        _ => Err(errno::EBADF),
    }
}

fn sys_read(fd: u64, ptr: u64, len: u64) -> SysResult {
    let len = (len as usize).min(1 << 20);
    check_user(ptr, len as u64, true)?;
    match handle_kind(fd) {
        Some(Kind::Input) => {
            let mut buf = vec![0u8; len.min(CHUNK)];
            let n = tty::read(&mut buf)?;
            copy_to_user(ptr, &buf[..n])?;
            Ok(n as u64)
        }
        Some(Kind::Pipe) => {
            let pipe = pipe_of(fd, false)?;
            let mut buf = vec![0u8; len.min(crate::pipe::CAPACITY)];
            let n = crate::pipe::read(&pipe, &mut buf).map_err(|e| {
                if e == errno::EINTR { RESTARTABLE_PIPE_READ } else { e }
            })?;
            copy_to_user(ptr, &buf[..n])?;
            Ok(n as u64)
        }
        Some(Kind::File) => with_file(fd, |file| {
            let mut buf = vec![0u8; FILE_CHUNK];
            let mut done = 0;
            while done < len {
                let want = FILE_CHUNK.min(len - done);
                let n = vfs::read(file, &mut buf[..want])?;
                if n == 0 {
                    break;
                }
                copy_to_user(ptr + done as u64, &buf[..n])?;
                done += n;
            }
            Ok(done as u64)
        }),
        _ => Err(errno::EBADF),
    }
}

fn sys_open(path_ptr: u64, path_len: u64, open_flags: u64) -> SysResult {
    let path = user_string(path_ptr, path_len)?;
    let file = vfs::open(&current_cwd(), &path, open_flags)?;
    scheduler::with_current(|t| t.files.insert(Handle::File(file)))
}

fn sys_seek(fd: u64, offset: i64, whence: u64) -> SysResult {
    match handle_kind(fd) {
        Some(Kind::File) => with_file(fd, |file| vfs::seek(file, offset, whence)),
        Some(_) => Err(errno::ESPIPE),
        None => Err(errno::EBADF),
    }
}

fn sys_wait(pid: i64, status_ptr: u64) -> SysResult {
    if status_ptr != 0 {
        check_user(status_ptr, 4, true)?;
    }
    let filter = if pid < 0 { None } else { Some(pid as Pid) };
    let (child, code) = process::wait(filter)?;
    if status_ptr != 0 {
        copy_to_user(status_ptr, &code.to_le_bytes())?;
    }
    Ok(u64::from(child))
}

fn sys_waitpid(pid: i64, status_ptr: u64, options: u64) -> SysResult {
    if options & !abi::sys::wait::KNOWN != 0 {
        return Err(errno::EINVAL);
    }
    if status_ptr != 0 {
        check_user(status_ptr, 4, true)?;
    }
    // 15.5 строка 6: POSIX-цель waitpid: >0 потомок, -1 любой,
    // 0 группа вызывающего, <-1 группа -pid.
    let filter = match pid {
        -1 => scheduler::WaitFilter::Any,
        0 => scheduler::WaitFilter::Group(scheduler::with_current(|t| t.pgid)),
        p if p > 0 => scheduler::WaitFilter::Pid(p as Pid),
        p => scheduler::WaitFilter::Group((-p) as Pid),
    };
    match process::waitpid(filter, options)? {
        Some((child, status)) => {
            if status_ptr != 0 {
                copy_to_user(status_ptr, &status.to_le_bytes())?;
            }
            Ok(u64::from(child))
        }
        // WNOHANG без события: 0, статус не трогаем.
        None => Ok(0),
    }
}

fn sys_exec(frame: &mut TrapFrame, path_ptr: u64, path_len: u64, args_ptr: u64, args_len: u64) -> SysResult {
    let path = user_string(path_ptr, path_len)?;
    let args = if args_len > 0 { user_string(args_ptr, args_len)? } else { String::new() };
    let abs = vfs::resolve(&current_cwd(), &path);
    let mut argv = vec![process::program_name(&abs)];
    argv.extend(args.split_whitespace().map(String::from));
    process::exec(frame, &abs, &argv)?;
    Ok(0)
}

fn sys_set_tls(addr: u64) -> SysResult {
    if addr >= USER_END_ADDR {
        return Err(errno::EINVAL);
    }
    cpu::write_fs_base(addr);
    scheduler::with_current(|t| t.fs_base = addr);
    Ok(0)
}


/// E2a: poll события окна. 0 = пусто; EV_CLOSED = окно уничтожено; чужое = EINVAL.
fn sys_get_event(arg: u64) -> SysResult {
    let id = arg as u32;
    let pid = scheduler::current_pid();
    match window::with_window(id, |w| w.owner_pid) {
        None => return Ok(abi::sys::EV_CLOSED << 56),
        Some(o) if o == pid => {}
        _ => return Err(errno::EINVAL),
    }
    Ok(window::pop_event(id).unwrap_or(0))
}


/// E3: рисование текста в поверхности окна. a4 = len | (fg << 32); fg=0 -> theme::text().
fn sys_window_text(id: u64, pos: u64, ptr: u64, len_fg: u64) -> SysResult {
    let x = (pos & 0xFFFFFFFF) as usize;
    let y = (pos >> 32) as usize;
    let len = (len_fg & 0xFFFFFFFF) as usize;
    let fg_raw = (len_fg >> 32) as u32;
    // A2: бит 31 цвета = инверсия (выделение): fg/bg меняются местами.
    let reverse = fg_raw & 0x8000_0000 != 0;
    let color = fg_raw & 0x00FF_FFFF;
    let color = if color == 0 { crate::theme::text() } else { color };
    let (fg, bg) = if reverse { (crate::theme::bg(), color) } else { (color, crate::theme::bg()) };
    let s = user_string(ptr, len as u64)?;
    let pid = scheduler::current_pid();
    let owner = window::with_window(id as u32, |win| win.owner_pid);
    match owner {
        Some(0) => {}
        Some(o) if o == pid => {}
        _ => return Err(errno::EPERM),
    }
    window::with_surface_mut(id as u32, |surface| {
        surface.draw_window_text(x, y, &s, fg, bg);
    })
    .ok_or(errno::EINVAL)?;
    window::bump();
    Ok(0)
}

/// E3: текстовый снимок системы в буфер пользователя.
fn sys_sysinfo(ptr: u64, len: u64) -> SysResult {
    let len = (len as usize).min(8192);
    check_user(ptr, len as u64, true)?;
    let mut buf = vec![0u8; len];
    let n = crate::sysinfo::snapshot_text(&mut buf);
    copy_to_user(ptr, &buf[..n])?;
    Ok(n as u64)
}


/// E3-fix: пересоздать поверхность окна под новый размер (только владелец).
fn sys_window_resize(id: u64, size: u64) -> SysResult {
    let w = (size & 0xFFFFFFFF) as usize;
    let h = (size >> 32) as usize;
    if w == 0 || h == 0 || w > 4096 || h > 4096 {
        return Err(errno::EINVAL);
    }
    let pid = scheduler::current_pid();
    match window::with_window(id as u32, |win| win.owner_pid) {
        Some(0) => {}
        Some(o) if o == pid => {}
        _ => return Err(errno::EPERM),
    }
    let fb = crate::framebuffer::get().ok_or(errno::ENOMEM)?;
    let fmt = crate::gfx::PixelFormat::from_device_bgr(fb.is_bgr());
    let Some(new_surf) = crate::gfx::Surface::new(w, h, fmt) else {
        return Err(errno::ENOMEM);
    };
    window::with_window_mut(id as u32, |win| {
        win.surface = new_surf;
        win.w = w;
        win.h = h;
    })
    .ok_or(errno::EINVAL)?;
    Ok(0)
}

/// WP10.6.2: буфер обмена принадлежит uid вызывающего (см. clipboard.rs).
fn sys_clipboard_set(ptr: u64, len: u64) -> SysResult {
    let uid = scheduler::with_current(|t| t.uid);
    let len = (len as usize).min(crate::clipboard::MAX_CLIPBOARD);
    if len == 0 { crate::clipboard::set(uid, &[]); return Ok(0); }
    let data = copy_from_user(ptr, len)?;
    crate::clipboard::set(uid, &data);
    Ok(0)
}
fn sys_clipboard_get(ptr: u64, len: u64) -> SysResult {
    let uid = scheduler::with_current(|t| t.uid);
    let len = (len as usize).min(crate::clipboard::MAX_CLIPBOARD);
    check_user(ptr, len as u64, true)?;
    let mut buf = vec![0u8; len];
    let n = crate::clipboard::get(uid, &mut buf);
    if n > 0 { copy_to_user(ptr, &buf[..n])?; }
    Ok(n as u64)
}
fn sys_readdir(path_ptr: u64, path_len: u64, buf_ptr: u64, buf_len: u64) -> SysResult {
    let path = user_string(path_ptr, path_len)?;
    let entries = vfs::list(&current_cwd(), &path)?;
    let cap = ((buf_len & !READDIR_COMPLETE) as usize).min(READDIR_MAX);
    check_user(buf_ptr, cap as u64, true)?;
    let mut out = vec![0u8; cap];
    let entries = entries.iter().map(|e| (e.is_dir(), e.size, e.name.as_str()));
    let n = user_files::listing(entries, &mut out, buf_len & READDIR_COMPLETE != 0)?;
    if n > 0 { copy_to_user(buf_ptr, &out[..n])?; }
    Ok(n as u64)
}
fn sys_spawn(path_ptr: u64, path_len: u64, args_ptr: u64, args_len: u64) -> SysResult {
    let path = user_string(path_ptr, path_len)?;
    let len = args_len & !SPAWN_ONE_ARG;
    let args = if len > 0 { user_string(args_ptr, len)? } else { String::new() };
    let cwd = current_cwd();
    let abs = vfs::resolve(&cwd, &path);
    let argv = user_files::arguments(process::program_name(&abs), args, args_len & SPAWN_ONE_ARG != 0)?;
    process::spawn(&abs, &argv, &cwd).map(u64::from)
}
/// WP10.6.2: настройки здесь — системные, а не личные: чувствительность
/// мыши и палитра темы глобальны для всей машины (персонального хранилища
/// настроек нет), поэтому запись — только root, иначе `-EPERM`. Чтение
/// (`sys_settings_get`) открыто: GUI любого uid рисуется текущей темой.
/// Следствие для WP10.6.6: settings-приложение не-root сессии тему не
/// сменит, пока не появятся личные настройки или root-помощник.
fn sys_settings_set(key: u64, value: u64) -> SysResult {
    if scheduler::with_current(|t| t.uid) != 0 {
        return Err(errno::EPERM);
    }
    match key {
        0 => { crate::mouse::set_sensitivity(value as u32); Ok(0) }
        1 => { crate::mouse::set_wheel_gain(value as u32); Ok(0) }
        10..=17 => {
            let mut p = crate::theme::palette();
            let v = (value as u32) & 0xFFFFFF;
            match key { 10 => p.bg = v, 11 => p.panel = v, 12 => p.accent = v, 13 => p.accent_hover = v,
                14 => p.text = v, 15 => p.text_dim = v, 16 => p.error = v, _ => p.border = v }
            crate::theme::set_palette(p);
            Ok(0)
        }
        _ => Err(errno::EINVAL),
    }
}
fn sys_settings_get(key: u64) -> SysResult {
    match key {
        0 => Ok(crate::mouse::sensitivity() as u64),
        1 => Ok(crate::mouse::wheel_gain() as u64),
        10..=17 => {
            let p = crate::theme::palette();
            Ok((match key { 10 => p.bg, 11 => p.panel, 12 => p.accent, 13 => p.accent_hover,
                14 => p.text, 15 => p.text_dim, 16 => p.error, _ => p.border }) as u64)
        }
        _ => Err(errno::EINVAL),
    }
}

// ---- WP1.4: UDP-сокеты ----

/// Идентификатор сокета по дескриптору.
fn socket_id(fd: u64) -> Result<u32, i64> {
    scheduler::with_current(|t| match t.files.get(fd) {
        Some(Handle::Socket(end)) => Ok(end.id()),
        _ => Err(errno::EBADF),
    })
}

/// Закрывает дескриптор. Сокет/канал закрывает Drop обёртки вне замка
/// планировщика; дубликаты того же сокета продолжают жить (15.5 строка 6).
fn sys_close(fd: u64) -> SysResult {
    let handle = scheduler::with_current(|t| t.files.take(fd))?;
    drop(handle);
    Ok(0)
}

fn sys_socket(domain: u64, ty: u64, _proto: u64) -> SysResult {
    // 15.5 row15: AF_INET6 — те же UDP/TCP, адрес через SockAddr6*.
    let v6 = match domain {
        abi::sys::socket::AF_INET => false,
        abi::sys::socket::AF_INET6 => true,
        _ => return Err(errno::EINVAL),
    };
    if ty == abi::sys::socket::SOCK_STREAM {
        let id = crate::net::tcp::open_family(v6).ok_or(errno::EMFILE)?;
        return scheduler::with_current(|t| t.files.insert(Handle::Stream(crate::net::tcp::StreamEnd::new(id))));
    }
    if ty != abi::sys::socket::SOCK_DGRAM {
        return Err(errno::EINVAL);
    }
    let id = crate::net::socket::open_family(v6).ok_or(errno::EMFILE)?;
    scheduler::with_current(|t| t.files.insert(Handle::Socket(crate::net::socket::SocketEnd::new(id))))
}

/// Адрес получателя: AF_INET — упакованный u64, AF_INET6 — указатель на
/// `SockAddr6` (16 байт адреса + порт).
fn dst_addr(v6: bool, packed: u64) -> Result<(crate::net::IpAddr, u16), i64> {
    if v6 {
        let raw = copy_from_user(packed, core::mem::size_of::<abi::sys::socket::SockAddr6>())?;
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&raw[..16]);
        let port = u16::from_le_bytes([raw[16], raw[17]]);
        Ok((crate::net::IpAddr::V6(addr), port))
    } else {
        let (ip, port) = unpack_addr(packed);
        Ok((crate::net::IpAddr::V4(ip), port))
    }
}

/// Пишет адрес источника в формате семейства сокета.
fn write_src(v6: bool, src_ptr: u64, ip: crate::net::IpAddr, port: u16) -> Result<(), i64> {
    if src_ptr == 0 {
        return Ok(());
    }
    match (v6, ip) {
        (true, crate::net::IpAddr::V6(addr)) => {
            let mut out = alloc::vec![0u8; core::mem::size_of::<abi::sys::socket::SockAddr6>()];
            out[..16].copy_from_slice(&addr);
            out[16..18].copy_from_slice(&port.to_le_bytes());
            copy_to_user(src_ptr, &out)
        }
        (false, crate::net::IpAddr::V4(addr)) => {
            let packed = u64::from(u32::from_le_bytes(addr)) | (u64::from(port) << 32);
            copy_to_user(src_ptr, &packed.to_le_bytes())
        }
        _ => Err(errno::EINVAL),
    }
}

fn sys_bind(fd: u64, port: u64) -> SysResult {
    let stream = scheduler::with_current(|t| matches!(t.files.get(fd), Some(Handle::Stream(_))));
    if stream {
        let id = stream_id(fd)?;
        return crate::net::tcp::bind(id, port as u16).map(u64::from);
    }
    let id = socket_id(fd)?;
    crate::net::socket::bind(id, port as u16).map(u64::from)
}

fn sys_sendto(fd: u64, ptr: u64, len: u64, packed: u64) -> SysResult {
    let id = socket_id(fd)?;
    let len = (len as usize).min(65_507);
    let v6 = crate::net::socket::is_v6(id).ok_or(errno::EBADF)?;
    let (dst_ip, dst_port) = dst_addr(v6, packed)?;
    let data = copy_from_user(ptr, len)?;
    crate::net::socket::send_addr(id, dst_ip, dst_port, &data).map(|n| n as u64)
}

fn sys_recvfrom(fd: u64, ptr: u64, len: u64, src_ptr: u64) -> SysResult {
    let id = socket_id(fd)?;
    let len = (len as usize).min(65_507);
    check_user(ptr, len as u64, true)?;
    let v6 = crate::net::socket::is_v6(id).ok_or(errno::EBADF)?;
    if src_ptr != 0 {
        let n = if v6 { core::mem::size_of::<abi::sys::socket::SockAddr6>() as u64 } else { 8 };
        check_user(src_ptr, n, true)?;
    }
    let key = crate::net::socket::wait_key(id).ok_or(errno::EBADF)?;
    // WP7.5: до 2 секунд ждём датаграмму во сне на счётчике слота, а не опросом.
    let deadline = time::ticks() + time::ms_to_ticks(2000);
    loop {
        // Счётчик читается ДО попытки: датаграмма между ними меняет его и
        // не даёт заснуть (пробуждение не теряется).
        let seen = crate::net::socket::generation(id);
        if let Some((ip, port, data)) = crate::net::socket::recv(id) {
            let n = data.len().min(len);
            copy_to_user(ptr, &data[..n])?;
            write_src(v6, src_ptr, ip, port)?;
            return Ok(n as u64);
        }
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        if time::ticks() >= deadline {
            return Err(errno::EAGAIN);
        }
        scheduler::wait_on_timeout(key, deadline, || crate::net::socket::generation(id) == seen);
    }
}

// ---- WP7.1: TCP-потоки ----

/// Идентификатор TCP-соединения по дескриптору.
fn stream_id(fd: u64) -> Result<u32, i64> {
    scheduler::with_current(|t| match t.files.get(fd) {
        Some(Handle::Stream(end)) => Ok(end.id()),
        _ => Err(errno::EBADF),
    })
}

/// Упакованный адрес (`ip | port << 32`), как у `sendto`.
fn unpack_addr(packed: u64) -> ([u8; 4], u16) {
    let ip = [packed as u8, (packed >> 8) as u8, (packed >> 16) as u8, (packed >> 24) as u8];
    (ip, (packed >> 32) as u16)
}

/// `connect(fd, packed)`: SYN и сон до установления соединения (или ошибки).
fn sys_connect(fd: u64, packed: u64) -> SysResult {
    let id = stream_id(fd)?;
    let v6 = crate::net::tcp::is_v6(id).ok_or(errno::EBADF)?;
    let (ip, port) = dst_addr(v6, packed)?;
    crate::net::tcp::connect(id, ip, port)?;
    let key = crate::net::tcp::wait_key(id).ok_or(errno::EBADF)?;
    let deadline = time::ticks() + time::ms_to_ticks(crate::net::tcp::CONNECT_TIMEOUT_MS);
    loop {
        let seen = crate::net::tcp::generation(id);
        let state = crate::net::tcp::state(id);
        let err = crate::net::tcp::error(id);
        if err != 0 {
            return Err(err);
        }
        if state == Some(crate::net::tcp::State::Established) {
            return Ok(0);
        }
        if state.is_none() || state == Some(crate::net::tcp::State::Closed) {
            return Err(errno::ECONNREFUSED);
        }
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        if time::ticks() >= deadline {
            return Err(errno::ETIMEDOUT);
        }
        scheduler::wait_on_timeout(key, deadline, || crate::net::tcp::generation(id) == seen);
    }
}

/// `listen(fd, backlog)`.
fn sys_listen(fd: u64, backlog: u64) -> SysResult {
    let id = stream_id(fd)?;
    crate::net::tcp::listen(id, backlog as u16).map(u64::from)
}

/// `accept(fd, src_ptr)`: новый дескриптор принятого соединения.
fn sys_accept(fd: u64, src_ptr: u64) -> SysResult {
    let id = stream_id(fd)?;
    let v6 = crate::net::tcp::is_v6(id).ok_or(errno::EBADF)?;
    if src_ptr != 0 {
        let n = if v6 { core::mem::size_of::<abi::sys::socket::SockAddr6>() as u64 } else { 8 };
        check_user(src_ptr, n, true)?;
    }
    let key = crate::net::tcp::wait_key(id).ok_or(errno::EBADF)?;
    let deadline = time::ticks() + time::ms_to_ticks(crate::net::tcp::CONNECT_TIMEOUT_MS);
    loop {
        let seen = crate::net::tcp::generation(id);
        match crate::net::tcp::accept(id) {
            Ok((child, ip, port)) => {
                write_src(v6, src_ptr, ip, port)?;
                return scheduler::with_current(|t| t.files.insert(Handle::Stream(crate::net::tcp::StreamEnd::new(child))));
            }
            Err(e) if e == errno::EAGAIN => {}
            Err(e) => return Err(e),
        }
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        if time::ticks() >= deadline {
            return Err(errno::ETIMEDOUT);
        }
        scheduler::wait_on_timeout(key, deadline, || crate::net::tcp::generation(id) == seen);
    }
}

/// `send(fd, ptr, len)`.
fn sys_send(fd: u64, ptr: u64, len: u64) -> SysResult {
    let id = stream_id(fd)?;
    let len = (len as usize).min(crate::net::tcp::MAX_SEND);
    let data = copy_from_user(ptr, len)?;
    match crate::net::tcp::send(id, &data) {
        Ok(n) => Ok(n as u64),
        Err(e) => {
            if e == errno::EPIPE {
                crate::signal::raise_current(abi::sys::signals::SIGPIPE);
            }
            Err(e)
        }
    }
}

/// `recv(fd, ptr, len)` — 0 при EOF, `EAGAIN` по таймауту.
fn sys_recv(fd: u64, ptr: u64, len: u64) -> SysResult {
    let id = stream_id(fd)?;
    let len = (len as usize).min(crate::net::tcp::MAX_SEND);
    check_user(ptr, len as u64, true)?;
    let key = crate::net::tcp::wait_key(id).ok_or(errno::EBADF)?;
    let deadline = time::ticks() + time::ms_to_ticks(2000);
    let mut buf = alloc::vec![0u8; len];
    loop {
        let seen = crate::net::tcp::generation(id);
        match crate::net::tcp::recv(id, &mut buf) {
            Ok(n) => {
                copy_to_user(ptr, &buf[..n])?;
                return Ok(n as u64);
            }
            Err(e) if e == errno::EAGAIN => {}
            Err(e) => return Err(e),
        }
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        if time::ticks() >= deadline {
            return Err(errno::EAGAIN);
        }
        scheduler::wait_on_timeout(key, deadline, || crate::net::tcp::generation(id) == seen);
    }
}

/// Что опрашивает `poll` для дескриптора (собрано под замком планировщика).
enum PollTarget {
    Stdin,
    Output,
    File,
    Socket(u32),
    /// WP7.1: TCP-поток.
    Stream(u32),
    /// Конец канала и направление (true — запись).
    Pipe(Arc<crate::pipe::Pipe>, bool),
}

impl PollTarget {
    /// Готовность сейчас: биты POLLIN/POLLOUT/POLLERR.
    fn revents(&self) -> i16 {
        use abi::sys::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
        match self {
            PollTarget::Stdin => {
                if crate::tty::readable() {
                    POLLIN
                } else {
                    0
                }
            }
            PollTarget::Output | PollTarget::File => POLLOUT | POLLIN,
            PollTarget::Socket(id) => {
                if !crate::net::socket::exists(*id) {
                    return POLLERR;
                }
                let mut r = POLLOUT;
                if crate::net::socket::has_data(*id) {
                    r |= POLLIN;
                }
                r
            }
            PollTarget::Stream(id) => {
                let mut r = 0;
                if crate::net::tcp::has_data(*id) {
                    r |= POLLIN;
                }
                if crate::net::tcp::writable(*id) {
                    r |= POLLOUT;
                }
                if crate::net::tcp::hung_up(*id) {
                    r |= POLLHUP;
                }
                r
            }
            PollTarget::Pipe(pipe, write) => {
                if *write {
                    if !pipe.has_readers() {
                        POLLERR
                    } else if pipe.writable() {
                        POLLOUT
                    } else {
                        0
                    }
                } else {
                    let mut r = 0;
                    if pipe.readable() {
                        r |= POLLIN;
                    }
                    if !pipe.has_writers() {
                        r |= POLLHUP;
                    }
                    r
                }
            }
        }
    }

    /// Ключ очереди ожидания (нет — событие разбудит только таймер).
    fn wait_key(&self) -> Option<u64> {
        match self {
            // 15.5 row15: клавиатура будит poll(stdin) по ключу tty.
            PollTarget::Stdin => Some(crate::tty::wait_key()),
            PollTarget::Socket(id) => crate::net::socket::wait_key(*id),
            PollTarget::Stream(id) => crate::net::tcp::wait_key(*id),
            PollTarget::Pipe(pipe, _) => Some(Arc::as_ptr(pipe) as u64),
            _ => None,
        }
    }
}

/// WP7.5: `poll(fds_ptr, nfds, timeout_ms) -> число готовых дескрипторов`.
/// Ждёт во сне (очередь сокета/канала + дедлайн таймера), а не опросом.
fn sys_poll(fds_ptr: u64, nfds: u64, timeout_ms: u64) -> SysResult {
    use abi::sys::poll::{PollFd, POLLERR, POLLHUP, POLLNVAL};
    let n = (nfds as usize).min(64);
    let timeout = timeout_ms as i64;
    if n == 0 {
        if timeout > 0 {
            time::sleep_ms(timeout as u64);
        }
        return Ok(0);
    }
    let entry = core::mem::size_of::<PollFd>() as u64;
    let raw = copy_from_user(fds_ptr, n * entry as usize)?;
    let mut fds: Vec<PollFd> = raw
        .chunks_exact(entry as usize)
        .map(|c| PollFd {
            fd: i32::from_le_bytes([c[0], c[1], c[2], c[3]]),
            events: i16::from_le_bytes([c[4], c[5]]),
            revents: 0,
        })
        .collect();
    let targets: Vec<Option<PollTarget>> = fds
        .iter()
        .map(|e| {
            if e.fd < 0 {
                return None;
            }
            scheduler::with_current(|t| match t.files.get(e.fd as u64) {
                Some(Handle::Stdin) => Some(PollTarget::Stdin),
                Some(Handle::Stdout | Handle::Stderr) => Some(PollTarget::Output),
                Some(Handle::File(_)) => Some(PollTarget::File),
                Some(Handle::Socket(end)) => Some(PollTarget::Socket(end.id())),
                Some(Handle::Stream(end)) => Some(PollTarget::Stream(end.id())),
                Some(Handle::Pipe(end)) => {
                    let (pipe, write) = end.channel();
                    Some(PollTarget::Pipe(pipe, write))
                }
                None => None,
            })
        })
        .collect();
    let deadline = if timeout < 0 { u64::MAX } else { time::ticks() + time::ms_to_ticks(timeout as u64) };
    let ready = loop {
        let mut ready = 0u64;
        for (e, target) in fds.iter_mut().zip(&targets) {
            let rev = match target {
                Some(t) => t.revents(),
                None if e.fd < 0 => 0,
                None => POLLNVAL,
            };
            e.revents = rev & (e.events | POLLERR | POLLHUP | POLLNVAL);
            if e.revents != 0 {
                ready += 1;
            }
        }
        if ready > 0 || timeout == 0 || time::ticks() >= deadline {
            break ready;
        }
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        // 15.5 row15: ждём по ВСЕМ ключам, а не по первому: ввод и два
        // разных сокета будят ожидающего независимо.
        let keys: Vec<u64> = targets.iter().flatten().filter_map(PollTarget::wait_key).collect();
        scheduler::wait_on_timeout_multi(&keys, deadline, || {
            // Готовность с учётом маски events: сырой POLLOUT сокета при
            // запрошенном только POLLIN не должен превращать сон в спин.
            fds.iter().zip(&targets).all(|(e, t)| {
                t.as_ref().is_none_or(|t| t.revents() & (e.events | POLLERR | POLLHUP) == 0)
            })
        });
    };
    let mut out = Vec::with_capacity(fds.len() * entry as usize);
    for e in &fds {
        out.extend_from_slice(&e.fd.to_le_bytes());
        out.extend_from_slice(&e.events.to_le_bytes());
        out.extend_from_slice(&e.revents.to_le_bytes());
    }
    copy_to_user(fds_ptr, &out)?;
    Ok(ready)
}

// ─── WP2.2: mmap / munmap / mprotect ─────────────────────────────────────────

/// WP2.2-fix: длина, выровненная до страницы, если [addr, addr + len) целиком
/// лежит в пространстве пользователя. Без этой проверки ring 3 через общие
/// с ядром таблицы страниц мог снять страницу кучи ядра (`munmap`), отобразить
/// свою страницу в область ядра (`mmap` + `MAP_FIXED`) или сменить права кода
/// ядра (`mprotect`).
fn user_pages(addr: u64, len: u64) -> Result<u64, i64> {
    const PAGE: u64 = 4096;
    if len == 0 || addr & (PAGE - 1) != 0 {
        return Err(errno::EINVAL);
    }
    let aligned = len.checked_add(PAGE - 1).ok_or(errno::EINVAL)? & !(PAGE - 1);
    let end = addr.checked_add(aligned).ok_or(errno::EINVAL)?;
    if addr < USER_MIN_ADDR || end > USER_END_ADDR {
        return Err(errno::EINVAL);
    }
    Ok(aligned)
}

/// WP5.3: биты страницы для прав `prot` — (поставить, снять).
/// `PROT_NONE` — снятый USER при сохранённом PRESENT: фрейм остаётся в учёте
/// и освобождается `munmap`/выходом. Раньше снимался PRESENT — фрейм терялся
/// (обход таблиц видит только присутствующие страницы), а вернуть права было
/// нельзя. Бит NX — только если процессор его поддерживает (`paging::nx`).
/// 15.5 строка 18 (W^X): допустимые права mmap/mprotect — только
/// READ/WRITE/EXEC и никогда WRITE+EXEC одновременно.
fn valid_prot(prot: u64) -> Result<(), i64> {
    use abi::sys::mman::*;
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0
        || (prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0)
    {
        return Err(errno::EINVAL);
    }
    Ok(())
}

/// 15.5 строка 18: диапазон задевает guard-страницу стека текущего
/// процесса — операция запрещена (EPERM у вызывающих).
fn guard_overlap(addr: u64, len: u64) -> bool {
    scheduler::with_current(|t| {
        t.vmas.areas.iter().any(|v| v.guard && v.start < addr + len && addr < v.end)
    })
}

pub fn prot_bits(prot: u64) -> (u64, u64) {
    use abi::sys::mman::*;
    let mut set = flags::PRESENT;
    let mut clear = 0;
    if prot & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        set |= flags::USER;
    } else {
        clear |= flags::USER;
    }
    if prot & PROT_WRITE != 0 {
        set |= flags::WRITABLE;
    } else {
        clear |= flags::WRITABLE;
    }
    if prot & PROT_EXEC != 0 {
        clear |= flags::NO_EXECUTE;
    } else {
        set |= paging::nx();
    }
    (set, clear)
}
/// Текущее адресное пространство (потоки делят одно).
fn current_space() -> Result<Arc<paging::AddressSpace>, i64> {
    scheduler::with_current(|t| t.space.clone()).ok_or(errno::EINVAL)
}

/// Снимает страницы [addr, addr + len) и вырезает их из VMA всех потоков
/// пространства. Вызывающий держит mm-мьютекс пространства.
/// WP5.7: после снятия всех страниц освобождает опустевшие таблицы PT/PD/PDPT.
/// WP5.4: shared-файловые страницы сначала записываются обратно в файл.
fn unmap_range(space: &Arc<paging::AddressSpace>, addr: u64, len: u64) -> Result<(), i64> {
    flush_shared_range(addr, len, false)?;
    for v in (addr..addr + len).step_by(CHUNK) {
        space.unmap(v);
    }
    space.free_empty_tables(addr, addr + len);
    scheduler::with_sibling_vmas(space, |vmas| vmas.carve(addr, addr + len));
    Ok(())
}

/// Ссылки берём под SCHED, весь ввод-вывод выполняем после освобождения замка.
fn flush_shared_range(addr: u64, len: u64, explicit: bool) -> Result<(), i64> {
    let pages = scheduler::with_current(|t| t.vmas.file_pages(addr, addr + len, explicit));
    vfs::mapped::flush(&pages, explicit)
}

/// Прототип: `mmap(addr, len, prot, flags, fd, offset)`.
/// Аргументы: rdi=addr, rsi=len, rdx=prot, r10=flags, r8=fd, r9=offset.
///
/// 15.5 строка 3: операция сериализована mm-мьютексом пространства, поэтому
/// потоки одного процесса могут mmap/munmap/mprotect при живых соседях;
/// VMA-правка broadcast-ится копиям всех потоков. Страницы файла целиком за
/// EOF не отображаются: доступ — SIGBUS, рост файла поднимает их по #PF.
/// Псевдофайлы (`/dev`, `/proc`) не отображаются вовсе — `ENODEV`, без
/// фиктивных данных (для нулей есть MAP_ANONYMOUS).
fn sys_mmap(frame: &TrapFrame, addr: u64, len: u64, prot: u64, flags: u64) -> SysResult {
    use abi::sys::mman::*;
    let fd_arg = frame.r8;
    let offset = frame.r9;
    if len == 0 || len > 0x4000_0000 {
        return Err(errno::EINVAL);
    }
    valid_prot(prot)?;
    let page: u64 = 4096;
    let aligned_len = (len + page - 1) & !(page - 1);

    let is_anon = flags & MAP_ANONYMOUS != 0;
    let shared = flags & MAP_SHARED != 0;
    if shared == (flags & MAP_PRIVATE != 0)
        || (!is_anon && (offset & (page - 1) != 0 || offset.checked_add(aligned_len).is_none()))
    {
        return Err(errno::EINVAL);
    }

    let space = current_space()?;
    let _mm = space.mm.lock();

    // Выбираем адрес. MAP_FIXED — только внутри пространства пользователя;
    // подсказка вне его игнорируется (иначе addr + len в find_free переполнялся).
    let fixed = flags & MAP_FIXED != 0 && addr != 0;
    if fixed {
        user_pages(addr & !(page - 1), aligned_len)?;
        if guard_overlap(addr & !(page - 1), aligned_len) {
            return Err(errno::EPERM);
        }
    }
    let hint = if user_pages(addr & !(page - 1), aligned_len).is_ok() { addr } else { 0 };
    // WP10.2: без явной подсказки адрес случаен в окне mmap
    // (abi::aslr::MMAP_WINDOW, не пересекается с PIE/.so/стеком): коллизия
    // с VMA — повтор, после 32 попыток поиск свободного места по окну,
    // нет места — ENOMEM. Явная подсказка и MAP_FIXED не рандомизируются:
    // адрес выбрал вызывающий (семантика подсказки прежняя).
    let virt = scheduler::with_current(|t| {
        if fixed {
            return Some(addr & !(page - 1));
        }
        // 15.5/2: кандидат обязан не пересекаться не только с VMA, но и с
        // уже отображёнными страницами вне VMA (сегменты ET_EXEC, блоки
        // TLS): раньше подсказка на стек/текст давала lazy-VMA поверх живых
        // страниц, и munmap снимал чужое отображение. Стек теперь VMA-резерв,
        // остальные ловит проверка present-страниц с поиском дальше.
        let space = t.space.as_deref();
        let present_in = |base: u64| -> Option<u64> {
            let space = space?;
            (0..aligned_len / page)
                .map(|i| base + i * page)
                .find(|&v| space.translate(v).is_some())
        };
        if hint != 0 {
            let mut search = hint;
            for _ in 0..1024 {
                let base = t.vmas.find_free(aligned_len, search, 0x0000_7FFF_FFFF_F000)?;
                match present_in(base) {
                    None => return Some(base),
                    Some(p) => search = p + page,
                }
            }
            None
        } else {
            let window = abi::aslr::MMAP_WINDOW;
            for _ in 0..32 {
                let Some(base) = crate::aslr::pick_base(window, aligned_len) else { break };
                if !t.vmas.overlaps(base, base + aligned_len) && present_in(base).is_none() {
                    return Some(base);
                }
            }
            let mut search = window.0;
            for _ in 0..1024 {
                let base = t.vmas.find_free(aligned_len, search, window.1)?;
                match present_in(base) {
                    None => return Some(base),
                    Some(p) => search = p + page,
                }
            }
            None
        }
    })
    .ok_or(errno::ENOMEM)?;
    let mut pages: Vec<Option<Arc<vfs::mapped::FilePage>>> = Vec::new();
    let mut read_only = false;
    let mut private_file = None;
    let mut backing = None;
    // MAP_PRIVATE на дополнительном томе: backing-объекта нет (строки
    // 3+13), снимок читается через клон дескриптора тома, а страницы
    // целиком за EOF не отображаются (доступ — SIGSEGV, не SIGBUS:
    // подъём после роста файла работает только на корне).
    let mut mount_private_past_eof: Option<u64> = None;
    let lazy = is_anon && flags & MAP_POPULATE == 0 && !shared;
    if !lazy && !fixed && !scheduler::memory_allow((aligned_len / page) as usize) {
        return Err(errno::ENOMEM);
    }
    if !is_anon {
        use open_flags::{O_ACCMODE, O_RDONLY, O_RDWR};
        with_file(fd_arg, |f| {
            // 15.5 строка 11: унаследованный fd дампа не mmap-ится не-root.
            if f.crash_dump && scheduler::current_uid().is_some_and(|uid| uid != 0) {
                return Err(errno::EPERM);
            }
            let mode = f.flags & O_ACCMODE;
            if mode != O_RDONLY && mode != O_RDWR {
                return Err(errno::EBADF);
            }
            if f.pseudo.is_some() {
                return Err(errno::ENODEV);
            }
            if shared && f.mount.is_some() {
                // MAP_SHARED файловые страницы живут только на корне:
                // файл дополнительного тома честно получает EINVAL,
                // MAP_PRIVATE снимком работает на любом томе.
                return Err(errno::EINVAL);
            }
            let object = f.object.clone();
            if shared {
                let object = object.clone().ok_or(errno::EINVAL)?;
                read_only = mode == O_RDONLY;
                if read_only && prot & PROT_WRITE != 0 {
                    return Err(errno::EPERM);
                }
                pages = vfs::mapped::acquire(&object, offset, aligned_len)?;
            } else {
                // Частное смещение: mmap никогда не двигает позицию fd.
                let mut file = f.clone();
                file.pos = offset;
                private_file = Some(file);
                if f.mount.is_some() {
                    mount_private_past_eof =
                        Some(vfs::mapped::first_page_past_eof(u64::from(f.entry.size)));
                }
            }
            backing = object.map(|object| crate::vma::FileBacking { object, offset, shared });
            Ok(())
        })?;
    }
    // Закрепляем файловые страницы до удаления прежнего отображения.
    if fixed {
        unmap_range(&space, virt, aligned_len)?;
        if !lazy && !scheduler::memory_allow((aligned_len / page) as usize) {
            return Err(errno::ENOMEM);
        }
    }

    // Флаги страниц: отображаем с USER (промежуточные таблицы получают USER),
    // для PROT_NONE лист затем лишается USER.
    let (pg_set, pg_clear) = prot_bits(prot);
    let pg_flags = pg_set | flags::USER;

    // Анонимные MAP_SHARED заполняются до fork. Файловые общие
    // страницы уже загружены и могут одновременно иметь другие PTE.
    // Страницы за EOF (None у shared, снимок за EOF у private) PTE не получают.
    if !lazy {
        for i in 0..aligned_len / page {
            let v = virt + i * page;
            let file_off = offset + i * page;
            let past_eof = backing.as_ref().is_some_and(|b| {
                file_off >= vfs::mapped::first_page_past_eof(b.object.size())
            }) || mount_private_past_eof.is_some_and(|past| file_off >= past);
            let result = if past_eof {
                // Снимок private всё равно продвигаем по страницам диапазона.
                if let Some(file) = private_file.as_mut() {
                    file.pos = file_off + page;
                }
                Ok(())
            } else if let Some(Some(fp)) = pages.get(i as usize) {
                space.map_shared(v, fp, pg_flags).map_err(|_| errno::ENOMEM)
            } else {
                map_private_page(&space, v, pg_flags, private_file.as_mut())
            };
            if let Err(e) = result {
                // Откат не должен сбрасывать в файл незавершённое отображение.
                for prev in (virt..v).step_by(CHUNK) {
                    space.unmap(prev);
                }
                space.free_empty_tables(virt, v + page);
                return Err(e);
            }
            if !past_eof && pg_clear & flags::USER != 0 {
                space.update_flags(v, 0, flags::USER);
            }
        }
    }
    let vma = Vma { start: virt, end: virt + aligned_len, prot, lazy, shared, pages, read_only, stack: false, guard: false, backing: backing.clone() };
    scheduler::with_sibling_vmas(&space, |vmas| vmas.insert(vma.clone()));
    // Усечение могло пройти между acquire и вставкой VMA: его zap нас не
    // видел, но размер объекта уже новый — снимаем страницы за EOF сами.
    // Обратный порядок (усечение после вставки) ловит zap усекающего.
    if let Some(b) = &backing {
        if b.shared {
            scheduler::zap_mapped(b.object.id, vfs::mapped::first_page_past_eof(b.object.size()));
        }
    }
    Ok(virt)
}

/// Новый кадр без файлового кэша. Анонимные MAP_SHARED разделят его
/// при fork. Файловая MAP_PRIVATE получает независимый снимок данных.
fn map_private_page(space: &paging::AddressSpace, v: u64, pg_flags: u64, file: Option<&mut vfs::OpenFile>) -> Result<(), i64> {
    use crate::memory::frame;
    let phys = frame::alloc_zeroed().ok_or(errno::ENOMEM)?;
    if let Some(file) = file {
        // SAFETY: новый кадр принадлежит только этой функции, его нет в PTE.
        let buf = unsafe { core::slice::from_raw_parts_mut(phys_to_virt(phys) as *mut u8, CHUNK) };
        if let Err(e) = vfs::read(file, buf) {
            frame::free(phys);
            return Err(e);
        }
    }
    let result = space.map(v, phys, pg_flags).map_err(|_| errno::ENOMEM);
    if result.is_err() {
        frame::free(phys);
    }
    result
}

fn sys_munmap(addr: u64, len: u64) -> SysResult {
    // Снимаются любые отображения диапазона (в том числе вне VMA); области,
    // задетые частично, обрезаются (WP5.3). Guard-страница стека — нет
    // (15.5 строка 18).
    let aligned_len = user_pages(addr, len)?;
    if guard_overlap(addr, aligned_len) {
        return Err(errno::EPERM);
    }
    let space = current_space()?;
    let _mm = space.mm.lock();
    unmap_range(&space, addr, aligned_len)?;
    Ok(0)
}

/// WP5.4: msync(addr, len) — записывает shared-файловые страницы диапазона в файл
/// (аналог MS_SYNC; для анонимной shared-области делать нечего).
fn sys_msync(addr: u64, len: u64) -> SysResult {
    let aligned_len = user_pages(addr, len)?;
    flush_shared_range(addr, aligned_len, true)?;
    Ok(0)
}

fn sys_mprotect(addr: u64, len: u64, prot: u64) -> SysResult {
    let page: u64 = 4096;
    valid_prot(prot)?;
    let aligned_len = user_pages(addr, len)?;
    if guard_overlap(addr, aligned_len) {
        return Err(errno::EPERM);
    }
    let (pg_set, pg_clear) = prot_bits(prot);
    let space = current_space()?;
    let _mm = space.mm.lock();
    // WP5.3: сначала весь диапазон обязан быть отображён — иначе ENOMEM без
    // частичных изменений (раньше права менялись до первой дыры). WP5.2: для
    // lazy-VMA достаточно наличия самой VMA — страница отобразится по #PF с
    // правами из vma.prot, которые меняет protect ниже. Страница за EOF
    // тоже только VMA: PTE у неё нет, права применит #PF при росте файла.
    for i in 0..(aligned_len / page) {
        let v = addr + i * page;
        scheduler::with_current(|t| {
            let vma = t.vmas.find(v).ok_or(errno::ENOMEM)?;
            if vma.read_only && prot & mman::PROT_WRITE != 0 {
                return Err(errno::EPERM);
            }
            Ok(())
        })?;
    }
    for i in 0..(aligned_len / page) {
        let v = addr + i * page;
        // 15.5/2: mprotect не должен ломать COW-изоляцию. Раньше возврат
        // PROT_WRITE после fork ставил WRITABLE на общий фрейм (ref>1), и
        // запись шла в страницу родителя/потомка напрямую. Теперь такая
        // страница остаётся RO+COW: запись разрешит COW-фолт приватной
        // копией. Снятие записи COW-бит убирает, иначе фолт вернул бы
        // writable вопреки новому RO. Строка 3: пространство общее у
        // потоков, работаем через &space под mm-замком, не Arc::get_mut.
        let shared = scheduler::with_current(|t| {
            t.vmas.find(v).is_some_and(|vma| vma.shared)
        });
        let (mut set, mut clear) = (pg_set, pg_clear);
        if let Some((phys, page_flags)) = space.translate(v) {
            let phys = phys & !(page - 1);
            let cow_shared = !shared
                && (page_flags & flags::COW != 0
                    || crate::memory::frame::ref_count(phys) > 1);
            if prot & mman::PROT_WRITE != 0 && cow_shared {
                set = (set & !flags::WRITABLE) | flags::COW;
                clear &= !flags::COW;
            } else {
                clear |= flags::COW;
            }
        }
        space.update_flags(v, set, clear);
    }
    scheduler::with_sibling_vmas(&space, |vmas| vmas.protect(addr, addr + aligned_len, prot));
    Ok(0)
}

// ─── WP2.3: динамическая загрузка .so ────────────────────────────────────────

/// WP11.1.1: пределы пакета зависимостей одного `load_so`.
const MAX_SO_BATCH: usize = 32;
const MAX_SO_DEPTH: usize = 16;

/// `load_so(path) -> base`: загружает разделяемый объект в текущий процесс.
/// Повторная загрузка того же пути возвращает ту же базу (как dlopen).
/// WP11.1.1: DT_NEEDED разрешаются рекурсивно поиском в `/lib`, зависимости
/// компонуются раньше зависимых; отсутствующая зависимость — её -errno
/// (обычно ENOENT), цикл — -ELOOP, частичной загрузки не остаётся.
/// Конструкторы не вызываются ядром: их забирает обёртка через
/// `SYS_SO_NEXT_INIT` (см. ld.rs).
fn sys_load_so(path_ptr: u64, path_len: u64) -> SysResult {
    let path = user_string(path_ptr, path_len)?;
    let abs = vfs::resolve(&current_cwd(), &path);
    // WP11.1.4: во время каскада выгрузки загрузка запрещена (рекурсия
    // из fini — честный EBUSY, очередь fini не портится).
    if scheduler::with_current(|t| crate::ld::unloading(&t.libs)) {
        return Err(errno::EBUSY);
    }
    let loaded: Vec<String> = scheduler::with_current(|t| t.libs.iter().map(|l| l.path.clone()).collect());
    // WP11.1.4: повторная загрузка — та же база и ещё одна явная ссылка
    // (dlopen-семантика: unload_so нужен на каждую успешную load_so).
    if let Some(base) = scheduler::with_current(|t| {
        t.libs.iter_mut().find(|l| l.path == abs).map(|l| {
            l.explicit_refs = l.explicit_refs.saturating_add(1);
            l.base
        })
    }) {
        return Ok(base);
    }
    // Диск читаем ДО замка планировщика: with_current держит SCHED с IF=0.
    // Пакет собирается в порядке «зависимости раньше зависимых».
    let mut batch: Vec<(String, Vec<u8>)> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    collect_so(&abs, &loaded, &mut batch, &mut stack, 0)?;
    // WP11.1.3: пакет и блок TLS текущего потока — атомарно: новые модули
    // расширяют блок с сохранением значений старых, FS переключается на
    // новый TP здесь же, под замком планировщика (иначе переключение
    // задач сохранило бы старую аппаратную базу поверх новой).
    let summaries = scheduler::with_current(|t| {
        // Разделяем заимствования полей задачи до эксклюзивного пространства.
        let tls_state = t.tls_state.clone();
        let old_block = t.tls_block;
        let space = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).ok_or(errno::EINVAL)?;
        let mut tls = tls_state.lock();
        let (summaries, block) = crate::ld::load_batch_install_tls(
            &batch,
            &mut t.libs,
            space,
            &mut t.vmas,
            &mut tls,
            old_block,
        )?;
        drop(tls);
        if block != old_block {
            t.tls_block = block;
            if let Some(block) = block {
                t.fs_base = block.tp;
                cpu::write_fs_base(block.tp);
            }
        }
        Ok::<_, i64>(summaries)
    })?;
    for lib in &summaries {
        if lib.needed.is_empty() {
            crate::println!(
                "ld: {} at {:#x}-{:#x}: {} pages, {} relocations, {} RELRO page(s), {} binding",
                lib.path,
                lib.start,
                lib.end,
                lib.pages,
                lib.relocs,
                lib.relro_pages,
                if lib.bind_now { "now" } else { "lazy" }
            );
        } else {
            crate::println!(
                "ld: {} at {:#x}-{:#x}: {} pages, {} relocations, {} RELRO page(s), {} binding; needs {}",
                lib.path,
                lib.start,
                lib.end,
                lib.pages,
                lib.relocs,
                lib.relro_pages,
                if lib.bind_now { "now" } else { "lazy" },
                lib.needed.join(", ")
            );
        }
    }
    // WP11.1.4: запрошенная библиотека получает явную ссылку; зависимости
    // пакета явных ссылок не получают — их держит DT_NEEDED зависимых.
    scheduler::with_current(|t| {
        t.libs.iter_mut().find(|l| l.path == abs).map(|l| {
            l.explicit_refs = l.explicit_refs.saturating_add(1);
            l.base
        })
    })
    .ok_or(errno::EINVAL)
}

/// WP11.1.4: `unload_so(base) -> 0 | 1` — dlclose-эквивалент (семантика —
/// `abi::sys::SYS_UNLOAD_SO`, каскад — `ld::begin_unload`). `base = 0` —
/// fini всех библиотек перед выходом (обёртка `exit`). Адресное
/// пространство обязано быть эксклюзивным: при живых потоках clone
/// другой поток мог бы исполнять код или трогать TLS выгружаемой
/// библиотеки — честный `EBUSY`, как эксклюзивность `load_so`.
fn sys_unload_so(base: u64) -> SysResult {
    scheduler::with_current(|t| {
        if t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).is_none() {
            return Err(errno::EBUSY);
        }
        let started = if base == 0 {
            crate::ld::begin_exit_finis(&mut t.libs)?
        } else {
            crate::ld::begin_unload(&mut t.libs, base)?
        };
        Ok(u64::from(started))
    })
}

/// WP11.1.4: `so_finish_unload() -> 0` — завершение каскада после
/// дренирования fini обёрткой: страницы/VMA/TLS-модули освобождаются,
/// блок TLS текущего потока переставляется под замком планировщика
/// (как при `load_so`), записи библиотек удаляются.
fn sys_finish_unload() -> SysResult {
    let removed = scheduler::with_current(|t| {
        let tls_state = t.tls_state.clone();
        let old_block = t.tls_block;
        let space = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).ok_or(errno::EBUSY)?;
        let mut tls = tls_state.lock();
        let (removed, block) =
            crate::ld::finish_unload(&mut t.libs, space, &mut t.vmas, &mut tls, old_block)?;
        drop(tls);
        if block != old_block {
            t.tls_block = block;
            if let Some(block) = block {
                t.fs_base = block.tp;
                cpu::write_fs_base(block.tp);
            }
        }
        Ok::<_, i64>(removed)
    })?;
    for lib in &removed {
        crate::println!("ld: unloaded {} at {:#x}-{:#x}", lib.path, lib.start, lib.end);
    }
    Ok(0)
}

/// WP11.1.1: рекурсивно читает библиотеку и её DT_NEEDED из `/lib` в пакет
/// (post-order). Уже загруженные и уже собранные пропускаются (ромб — одна
/// копия); путь, встреченный в текущем стеке DFS, — цикл (-ELOOP).
fn collect_so(
    path: &str,
    loaded: &[String],
    batch: &mut Vec<(String, Vec<u8>)>,
    stack: &mut Vec<String>,
    depth: usize,
) -> Result<(), i64> {
    if loaded.iter().any(|p| p == path) || batch.iter().any(|(p, _)| p == path) {
        return Ok(());
    }
    if stack.iter().any(|p| p == path) {
        crate::println!("ld: dependency cycle at {}", path);
        return Err(errno::ELOOP);
    }
    if depth > MAX_SO_DEPTH {
        return Err(errno::ELOOP);
    }
    if batch.len() >= MAX_SO_BATCH {
        return Err(errno::ENOMEM);
    }
    let data = vfs::read_all("/", path)?;
    let needed = crate::ld::needed_libraries(&data)?;
    stack.push(String::from(path));
    let mut result = Ok(());
    for name in &needed {
        // Зависимость ищется только в /lib по простому имени: путь из
        // DT_NEEDED не должен уводить загрузчик в другой каталог.
        if name.contains('/') || name == "." || name == ".." {
            result = Err(errno::ENOEXEC);
            break;
        }
        // Уже загруженная библиотека с тем же именем файла удовлетворяет
        // зависимость, даже если её открыли по другому пути.
        if loaded.iter().any(|p| p.rsplit('/').next() == Some(name.as_str())) {
            continue;
        }
        let dep = alloc::format!("/lib/{}", name);
        if let Err(e) = collect_so(&dep, loaded, batch, stack, depth + 1) {
            if e == errno::ENOENT {
                crate::println!("ld: {}: missing dependency {}", path, name);
            }
            result = Err(e);
            break;
        }
    }
    stack.pop();
    result?;
    batch.push((String::from(path), data));
    Ok(())
}

/// 15.5 строка 7: `so_resolve_plt(base, index, out) -> 0` — запрос
/// страницы-резолвера ленивого PLT при первом вызове через PLT. В `out`
/// пишутся [resolved, slot]; слот заполняет резолвер в ring 3. Буфер
/// проверяется до разрешения; чужая база/индекс — EINVAL, отсутствующий
/// сильный символ — ENOEXEC (резолвер завершит процесс ud2).
fn sys_so_resolve_plt(base: u64, index: u64, out: u64) -> SysResult {
    check_user(out, 16, true)?;
    let (resolved, slot) = scheduler::with_current(|t| {
        let space = t.space.as_deref().ok_or(errno::EINVAL)?;
        // Адрес страницы __tls_get_addr — для PLT-вызова её самой.
        let tls_helper = t.tls_state.lock().helper_addr();
        crate::ld::resolve_plt(&t.libs, space, base, index, tls_helper)
    })
    .inspect_err(|e| {
        crate::println!("ld: lazy PLT resolve failed base={base:#x} index={index} errno={e}");
    })?;
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&resolved.to_le_bytes());
    buf[8..].copy_from_slice(&slot.to_le_bytes());
    copy_to_user(out, &buf)?;
    Ok(0)
}

/// 15.5 строка 7: `so_next_irelative(out) -> 1 | 0` — следующий IFUNC-слот
/// [slot, resolver] для обёртки load_so / трамплина PIE. Буфер проверяется
/// до снятия из очереди: битый указатель очередь не теряет.
fn sys_so_next_irelative(out: u64) -> SysResult {
    check_user(out, 16, true)?;
    let Some((slot, resolver)) =
        scheduler::with_current(|t| crate::ld::next_irelative(&mut t.libs))
    else {
        return Ok(0);
    };
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&slot.to_le_bytes());
    buf[8..].copy_from_slice(&resolver.to_le_bytes());
    copy_to_user(out, &buf)?;
    Ok(1)
}

/// 15.5 строка 7: `so_store_irelative(slot, value) -> 0` — запись
/// результата IFUNC-резолвера в выданный слот. Пишет ядро: при `-z now`
/// слот лежит в read-only RELRO. Слот/значение валидирует загрузчик.
fn sys_so_store_irelative(slot: u64, value: u64) -> SysResult {
    scheduler::with_current(|t| {
        let space = t.space.clone().ok_or(errno::EINVAL)?;
        crate::ld::store_irelative(&mut t.libs, &space, slot, value)
    })?;
    Ok(0)
}

/// `dlsym(base, name) -> addr`: адрес экспорта; base = 0 — поиск во всех библиотеках.
fn sys_dlsym(handle: u64, name_ptr: u64, name_len: u64) -> SysResult {
    let name = user_string(name_ptr, name_len)?;
    scheduler::with_current(|t| {
        let space = t.space.as_deref().ok_or(errno::EINVAL)?;
        if handle != 0 && !t.libs.iter().any(|l| l.base == handle) {
            return Err(errno::EINVAL);
        }
        // WP11.1.3: TLS-экспорт — адрес в блоке вызывающего потока.
        let tp = if t.fs_base != 0 { Some(t.fs_base) } else { None };
        crate::ld::dlsym(&t.libs, space, handle, &name, tp).ok_or(errno::ESRCH)
    })
}

// ─── WP6.6: каналы и dup2 ────────────────────────────────────────────────────

/// Канал дескриптора `fd` нужного направления (без изменения счётчиков концов).
fn pipe_of(fd: u64, write: bool) -> Result<alloc::sync::Arc<crate::pipe::Pipe>, i64> {
    scheduler::with_current(|t| match t.files.get(fd) {
        Some(Handle::Pipe(end)) => {
            let (pipe, is_write) = end.channel();
            if is_write == write { Ok(pipe) } else { Err(errno::EBADF) }
        }
        _ => Err(errno::EBADF),
    })
}

/// `pipe(fds_ptr)`: создаёт канал, пишет номера (чтение, запись) как два u64.
fn sys_pipe(out: u64) -> SysResult {
    check_user(out, 16, true)?;
    // Места проверяются заранее: неудачная вставка уничтожила бы конец канала
    // под замком планировщика (Drop конца берёт тот же замок).
    if scheduler::with_current(|t| t.files.free_slots()) < 2 {
        return Err(errno::EMFILE);
    }
    let (read_end, write_end) = crate::pipe::create();
    let (rfd, wfd) = scheduler::with_current(|t| {
        let rfd = t.files.insert(Handle::Pipe(read_end)).expect("fd slot checked");
        let wfd = t.files.insert(Handle::Pipe(write_end)).expect("fd slot checked");
        (rfd, wfd)
    });
    let mut fds = [0u8; 16];
    fds[..8].copy_from_slice(&rfd.to_le_bytes());
    fds[8..].copy_from_slice(&wfd.to_le_bytes());
    copy_to_user(out, &fds)?;
    Ok(0)
}

/// `dup2(oldfd, newfd)`: копия дескриптора под заданным номером.
fn sys_dup2(old: u64, new: u64) -> SysResult {
    #[cfg(feature = "wp116-statusd-restart")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    if new as usize >= vfs::MAX_FDS {
        return Err(errno::EBADF);
    }
    if old == new {
        return scheduler::with_current(|t| t.files.get(old).map(|_| new).ok_or(errno::EBADF));
    }
    // Прежний дескриптор под `new` возвращается из замка и уничтожается вне его.
    let replaced = scheduler::with_current(|t| {
        let handle = t.files.get(old).ok_or(errno::EBADF)?.clone();
        t.files.set(new, handle)
    })?;
    // Прежний дескриптор закрывает Drop вне замка; если это был дубликат
    // того же сокета/канала, счётчик ссылок просто уменьшится.
    drop(replaced);
    Ok(new)
}

/// `notify(text_ptr, text_len)`: показать уведомление-капсулу (WP15.8).
/// Текст копируется из памяти пользователя (max 32 Б); ядро хранит свою копию.
fn sys_notify(text_ptr: u64, text_len: u64) -> SysResult {
    let text = user_string(text_ptr, text_len.min(1024))?;
    desktop::push_notification(&text);
    Ok(0)
}

/// WP5.6: futex_wait(addr, expected). Если *addr == expected, засыпает без опроса
/// на ключе addr до futex_wake(addr), сигнала или kill. Возвращает 0 при успехе.
fn sys_futex_wait(addr: u64, expected: u64) -> SysResult {
    // Проверяем, что адрес отображён и доступен пользователю на чтение.
    let (phys, f) = paging::translate(addr).ok_or(errno::EFAULT)?;
    if f & flags::USER == 0 {
        return Err(errno::EFAULT);
    }
    // Читаем текущее значение futex.
    // SAFETY: адрес прошёл проверку через paging::translate (строка 975), флаг USER установлен,
    // phys — физический кадр пользовательской страницы, отображённый через HHDM.
    let mut value = unsafe { (phys_to_virt(phys) as *const u32).read_volatile() };
    if u64::from(value) != expected {
        return Err(errno::EAGAIN);
    }
    loop {
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        // Условие проверяется под замком планировщика — будящий берёт тот же замок,
        // поэтому пробуждение не теряется.
        let expected32 = expected as u32;
        scheduler::wait_on(addr, || {
            let (p, _) = paging::translate(addr).unwrap_or_default();
            // SAFETY: адрес прошёл проверку через paging::translate, флаг USER установлен,
            // phys — физический кадр пользовательской страницы через HHDM.
            let v = unsafe { (phys_to_virt(p) as *const u32).read_volatile() };
            v == expected32
        });
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        // Проверяем значение ещё раз — если изменилось, условие больше не выполняется.
        let (p, _) = paging::translate(addr).ok_or(errno::EFAULT)?;
        // SAFETY: адрес прошёл проверку через paging::translate (строка 1000), флаг USER установлен,
        // phys — физический кадр пользовательской страницы через HHDM.
        value = unsafe { (phys_to_virt(p) as *const u32).read_volatile() };
        if u64::from(value) != expected {
            return Ok(0);
        }
    }
}

/// WP5.6: futex_wake(addr, n). Будит до n задач, спящих на futex по адресу addr.
/// Возвращает число разбуженных.
fn sys_futex_wake(addr: u64, _n: u64) -> SysResult {
    // Проверяем, что адрес валиден.
    let _ = paging::translate(addr).ok_or(errno::EFAULT)?;
    Ok(scheduler::wake_on_count(addr) as u64)
}

/// WP5.6: thread_exit(). Завершает только текущий поток (задачу).
fn sys_thread_exit() -> SysResult {
    process::thread_exit();
}

/// WP5.8: `set_mem_limit(pages)` — лимит пользовательских страниц процесса.
/// 0 — снять лимит. Меньше уже занятых страниц задать нельзя (`ENOMEM`).
fn sys_set_mem_limit(pages: u64) -> SysResult {
    scheduler::set_mem_limit(pages as usize).map(|_| 0)
}

/// WP16.5.8a: `getrandom(buf_ptr, len, flags)` — случайные байты
/// пула ядра (`crate::random`). Контракт — `abi::sys::SYS_GETRANDOM`:
/// len > GETRANDOM_MAX или flags != 0 — `-EINVAL` без записи;
/// буфер проверяется до выдачи энтропии (`-EFAULT`); нет аппаратной
/// энтропии/не удался reseed — `-EAGAIN`. Промежуточный буфер ядра
/// затирается после копии пользователю.
fn sys_getrandom(buf_ptr: u64, len: u64, flags: u64) -> SysResult {
    if flags != 0 || len > GETRANDOM_MAX {
        return Err(errno::EINVAL);
    }
    if len == 0 {
        return Ok(0);
    }
    check_user(buf_ptr, len, true)?;
    let mut buf = [0u8; GETRANDOM_MAX as usize];
    let result = crate::random::fill(&mut buf[..len as usize])
        .and_then(|()| copy_to_user(buf_ptr, &buf[..len as usize]));
    abi::csprng::wipe(&mut buf);
    result.map(|()| len)
}

/// 15.5 строка 4 (WP5.8): `mem_info(out_ptr)` — три u64 LE:
/// [rss_pages, rss_peak_pages, mem_limit_pages] текущей задачи.
/// Буфер проверяется до записи: при `-EFAULT` ничего не пишется.
fn sys_mem_info(out: u64) -> SysResult {
    check_user(out, 24, true)?;
    let (rss, peak, limit) = scheduler::mem_info();
    let mut buf = [0u8; 24];
    buf[0..8].copy_from_slice(&(rss as u64).to_le_bytes());
    buf[8..16].copy_from_slice(&(peak as u64).to_le_bytes());
    buf[16..24].copy_from_slice(&(limit as u64).to_le_bytes());
    copy_to_user(out, &buf)?;
    Ok(0)
}

/// 15.5 строка 16 (WP8.2): `cpu_affinity(pid, op, mask_ptr)` — userland
/// доступ к привязке задачи к CPU (раньше только shell-команда ядра).
/// Маска — четыре u64 LE (256 слотов). GET пишет текущую маску; SET
/// читает, применяет с пересечением с онлайн-CPU и пишет применённую
/// обратно. Права SET: своя задача, задача своего uid или root.
fn sys_cpu_affinity(pid: u64, op: u64, mask_ptr: u64) -> SysResult {
    if op != affinity::GET && op != affinity::SET {
        return Err(errno::EINVAL);
    }
    let pid: Pid = if pid == 0 {
        scheduler::current_pid()
    } else {
        Pid::try_from(pid).map_err(|_| errno::EINVAL)?
    };
    // Буфер проверяем до любых изменений: при EFAULT ничего не применено.
    check_user(mask_ptr, 32, true)?;
    let current = scheduler::affinity(pid).ok_or(errno::ESRCH)?;
    let applied = if op == affinity::GET {
        current
    } else {
        let caller_uid = scheduler::with_current(|t| t.uid);
        let target_uid = scheduler::task_uid(pid).ok_or(errno::ESRCH)?;
        if pid != scheduler::current_pid() && caller_uid != 0 && caller_uid != target_uid {
            return Err(errno::EPERM);
        }
        let bytes = copy_from_user(mask_ptr, 32)?;
        let mut words = [0u64; 4];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        scheduler::set_affinity(pid, scheduler::CpuSet::from_words(words))?
    };
    let mut buf = [0u8; 32];
    for (i, word) in applied.words().iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    copy_to_user(mask_ptr, &buf)?;
    Ok(0)
}
