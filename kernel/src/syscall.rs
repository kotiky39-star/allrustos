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

/// Проверяет, что [ptr, ptr+len) — отображённая память пользователя (и доступна на запись, если `write`).
fn check_user(ptr: u64, len: u64, write: bool) -> Result<(), i64> {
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

/// Копирует данные пользователя в буфер ядра.
fn copy_from_user(ptr: u64, len: usize) -> Result<Vec<u8>, i64> {
    check_user(ptr, len as u64, false)?;
    let mut data = vec![0u8; len];
    // SAFETY: диапазон проверен check_user (отображён, доступен ring 3) в текущем
    // адресном пространстве; доступ к нему открыт окном STAC/CLAC (WP10.1);
    // однопоточный процесс не может снять отображение во время вызова.
    cpu::with_user_access(|| unsafe { core::ptr::copy_nonoverlapping(ptr as *const u8, data.as_mut_ptr(), len) });
    Ok(data)
}

/// Копирует данные ядра в память пользователя.
fn copy_to_user(ptr: u64, data: &[u8]) -> Result<(), i64> {
    check_user(ptr, data.len() as u64, true)?;
    // SAFETY: см. copy_from_user; дополнительно проверено право записи.
    cpu::with_user_access(|| unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len()) });
    Ok(())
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
        SYS_SIGSEND => process::signal(a1 as Pid, a2 as u32).map(|_| 0),
        SYS_MMAP => sys_mmap(frame, a1, a2, a3, a4),
        SYS_MUNMAP => sys_munmap(a1, a2),
        SYS_MPROTECT => sys_mprotect(a1, a2, a3),
        SYS_LOAD_SO => sys_load_so(a1, a2),
        SYS_DLSYM => sys_dlsym(a1, a2, a3),
        SYS_SO_NEXT_INIT => Ok(scheduler::with_current(|t| crate::ld::next_init(&mut t.libs))),
        SYS_UNLOAD_SO => sys_unload_so(a1),
        SYS_SO_NEXT_FINI => Ok(scheduler::with_current(|t| crate::ld::next_fini(&mut t.libs))),
        SYS_SO_FINISH_UNLOAD => sys_finish_unload(),
        SYS_PIPE => sys_pipe(a1),
        SYS_DUP2 => sys_dup2(a1, a2),
        SYS_NOTIFY => sys_notify(a1, a2),
        SYS_CLONE => process::clone(frame).map(u64::from),
        SYS_FUTEX_WAIT => sys_futex_wait(a1, a2),
        SYS_FUTEX_WAKE => sys_futex_wake(a1, a2),
        SYS_THREAD_EXIT => sys_thread_exit(),
        SYS_SET_MEM_LIMIT => sys_set_mem_limit(a1),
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
                let n = CHUNK.min(len - done);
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
                    Err(e) if done == 0 => return Err(e),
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
            let mut buf = vec![0u8; CHUNK];
            let mut done = 0;
            while done < len {
                let want = CHUNK.min(len - done);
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
    let filter = if pid < 0 { None } else { Some(pid as Pid) };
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
        Some(Handle::Socket(id)) => Ok(*id),
        _ => Err(errno::EBADF),
    })
}

/// Закрывает файл или сокет.
fn sys_close(fd: u64) -> SysResult {
    let handle = scheduler::with_current(|t| t.files.take(fd))?;
    match handle {
        Handle::Socket(id) => crate::net::socket::close(id),
        Handle::Stream(id) => crate::net::tcp::close(id),
        _ => {}
    }
    Ok(0)
}

fn sys_socket(domain: u64, ty: u64, _proto: u64) -> SysResult {
    if domain != abi::sys::socket::AF_INET {
        return Err(errno::EINVAL);
    }
    if ty == abi::sys::socket::SOCK_STREAM {
        let id = crate::net::tcp::open().ok_or(errno::EMFILE)?;
        return scheduler::with_current(|t| t.files.insert(Handle::Stream(id)));
    }
    if ty != abi::sys::socket::SOCK_DGRAM {
        return Err(errno::EINVAL);
    }
    let id = crate::net::socket::open().ok_or(errno::EMFILE)?;
    scheduler::with_current(|t| t.files.insert(Handle::Socket(id)))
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
    let dst_ip = [packed as u8, (packed >> 8) as u8, (packed >> 16) as u8, (packed >> 24) as u8];
    let dst_port = (packed >> 32) as u16;
    let data = copy_from_user(ptr, len)?;
    crate::net::socket::send(id, dst_ip, dst_port, &data).map(|n| n as u64)
}

fn sys_recvfrom(fd: u64, ptr: u64, len: u64, src_ptr: u64) -> SysResult {
    let id = socket_id(fd)?;
    let len = (len as usize).min(65_507);
    check_user(ptr, len as u64, true)?;
    if src_ptr != 0 {
        check_user(src_ptr, 8, true)?;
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
            if src_ptr != 0 {
                let packed = u64::from(u32::from_le_bytes(ip)) | (u64::from(port) << 32);
                copy_to_user(src_ptr, &packed.to_le_bytes())?;
            }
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
        Some(Handle::Stream(id)) => Ok(*id),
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
    let (ip, port) = unpack_addr(packed);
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
    if src_ptr != 0 {
        check_user(src_ptr, 8, true)?;
    }
    let key = crate::net::tcp::wait_key(id).ok_or(errno::EBADF)?;
    let deadline = time::ticks() + time::ms_to_ticks(crate::net::tcp::CONNECT_TIMEOUT_MS);
    loop {
        let seen = crate::net::tcp::generation(id);
        match crate::net::tcp::accept(id) {
            Ok((child, ip, port)) => {
                if src_ptr != 0 {
                    let packed = u64::from(u32::from_le_bytes(ip)) | (u64::from(port) << 32);
                    copy_to_user(src_ptr, &packed.to_le_bytes())?;
                }
                return scheduler::with_current(|t| t.files.insert(Handle::Stream(child)));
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
    crate::net::tcp::send(id, &data).map(|n| n as u64)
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
        use abi::sys::poll::{POLLERR, POLLIN, POLLOUT};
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
                } else if pipe.readable() {
                    POLLIN
                } else {
                    0
                }
            }
        }
    }

    /// Ключ очереди ожидания (нет — событие разбудит только таймер).
    fn wait_key(&self) -> Option<u64> {
        match self {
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
    use abi::sys::poll::{PollFd, POLLERR, POLLNVAL};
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
                Some(Handle::Socket(id)) => Some(PollTarget::Socket(*id)),
                Some(Handle::Stream(id)) => Some(PollTarget::Stream(*id)),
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
            e.revents = rev & (e.events | POLLERR | POLLNVAL);
            if e.revents != 0 {
                ready += 1;
            }
        }
        if ready > 0 || timeout == 0 || time::ticks() >= deadline || scheduler::current_interrupted() {
            break ready;
        }
        let key = targets.iter().flatten().find_map(PollTarget::wait_key).unwrap_or(0);
        scheduler::wait_on_timeout(key, deadline, || {
            targets.iter().flatten().all(|t| t.revents() == 0)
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

/// Снимает страницы [addr, addr + len) текущего процесса и вырезает их из VMA.
/// WP5.7: после снятия всех страниц освобождает опустевшие таблицы PT/PD/PDPT.
/// WP5.4: shared-файловые страницы сначала записываются обратно в файл.
fn unmap_range(addr: u64, len: u64) -> Result<(), i64> {
    flush_shared_range(addr, len, false)?;
    for v in (addr..addr + len).step_by(CHUNK) {
        scheduler::with_current(|t| {
            let space = t.space.as_mut().and_then(Arc::get_mut).ok_or(errno::EBUSY)?;
            space.unmap(v);
            Ok::<_, i64>(())
        })?;
    }
    scheduler::with_current(|t| {
        let space = t.space.as_mut().and_then(Arc::get_mut).ok_or(errno::EBUSY)?;
        space.free_empty_tables(addr, addr + len);
        t.vmas.carve(addr, addr + len);
        Ok(())
    })
}

/// Ссылки берём под SCHED, весь ввод-вывод выполняем после освобождения замка.
fn flush_shared_range(addr: u64, len: u64, explicit: bool) -> Result<(), i64> {
    let pages = scheduler::with_current(|t| t.vmas.file_pages(addr, addr + len, explicit));
    vfs::mapped::flush(&pages, explicit)
}

/// Прототип: `mmap(addr, len, prot, flags, fd, offset)`.
/// Аргументы: rdi=addr, rsi=len, rdx=prot, r10=flags, r8=fd, r9=offset.
fn sys_mmap(frame: &TrapFrame, addr: u64, len: u64, prot: u64, flags: u64) -> SysResult {
    use abi::sys::mman::*;
    let fd_arg = frame.r8;
    let offset = frame.r9;
    if len == 0 || len > 0x4000_0000 {
        return Err(errno::EINVAL);
    }
    let page: u64 = 4096;
    let aligned_len = (len + page - 1) & !(page - 1);

    let is_anon = flags & MAP_ANONYMOUS != 0;

    let shared = flags & MAP_SHARED != 0;
    if shared == (flags & MAP_PRIVATE != 0)
        || (!is_anon && (offset & (page - 1) != 0 || offset.checked_add(aligned_len).is_none()))
    {
        return Err(errno::EINVAL);
    }

    // Выбираем адрес. MAP_FIXED — только внутри пространства пользователя;
    // подсказка вне его игнорируется (иначе addr + len в find_free переполнялся).
    let fixed = flags & MAP_FIXED != 0 && addr != 0;
    if fixed {
        user_pages(addr & !(page - 1), aligned_len)?;
    }
    let hint = if user_pages(addr & !(page - 1), aligned_len).is_ok() { addr } else { 0 };
    // WP10.2: без явной подсказки адрес случаен в окне mmap
    // (abi::aslr::MMAP_WINDOW, не пересекается с PIE/.so/стеком): коллизия
    // с VMA — повтор, после 32 попыток поиск свободного места по окну,
    // нет места — ENOMEM. Явная подсказка и MAP_FIXED не рандомизируются:
    // адрес выбрал вызывающий (семантика подсказки прежняя).
    let virt = scheduler::with_current(|t| {
        if fixed {
            Some(addr & !(page - 1))
        } else if hint != 0 {
            t.vmas.find_free(aligned_len, hint, 0x0000_7FFF_FFFF_F000)
        } else {
            let window = abi::aslr::MMAP_WINDOW;
            let mut placed = None;
            for _ in 0..32 {
                let Some(base) = crate::aslr::pick_base(window, aligned_len) else { break };
                if !t.vmas.overlaps(base, base + aligned_len) {
                    placed = Some(base);
                    break;
                }
            }
            placed.or_else(|| t.vmas.find_free(aligned_len, window.0, window.1))
        }
    })
    .ok_or(errno::ENOMEM)?;
    // Нельзя изменять таблицы, когда ими владеет ещё один поток.
    if !scheduler::with_current(|t| t.space.as_mut().and_then(Arc::get_mut).is_some()) {
        return Err(errno::EBUSY);
    }
    let mut pages = Vec::new();
    let mut read_only = false;
    let mut private_file = None;
    let lazy = is_anon && flags & MAP_POPULATE == 0 && !shared;
    if !lazy && !fixed && !scheduler::memory_allow((aligned_len / page) as usize) {
        return Err(errno::ENOMEM);
    }
    if !is_anon {
        use open_flags::{O_ACCMODE, O_RDONLY, O_RDWR};
        with_file(fd_arg, |f| {
            let mode = f.flags & O_ACCMODE;
            if mode != O_RDONLY && mode != O_RDWR {
                return Err(errno::EBADF);
            }
            if shared {
                if f.pseudo.is_some() {
                    return Err(errno::EINVAL);
                }
                read_only = mode == O_RDONLY;
                if read_only && prot & PROT_WRITE != 0 {
                    return Err(errno::EPERM);
                }
                pages = vfs::mapped::acquire(&f.entry, offset, aligned_len)?;
            } else {
                // Частное смещение: mmap никогда не двигает позицию fd.
                let mut file = f.clone();
                file.pos = offset;
                private_file = Some(file);
            }
            Ok(())
        })?;
    }
    // Закрепляем файловые страницы до удаления прежнего отображения.
    if fixed {
        unmap_range(virt, aligned_len)?;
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
    if !lazy {
        for i in 0..aligned_len / page {
            let v = virt + i * page;
            let result = if let Some(fp) = pages.get(i as usize) {
                scheduler::with_current(|t| {
                    let space = t.space.as_mut().and_then(Arc::get_mut).ok_or(errno::EBUSY)?;
                    space.map_shared(v, fp, pg_flags).map_err(|_| errno::ENOMEM)
                })
            } else {
                map_private_page(v, pg_flags, private_file.as_mut())
            };
            if let Err(e) = result {
                // Откат не должен сбрасывать в файл незавершённое отображение.
                scheduler::with_current(|t| {
                    if let Some(space) = t.space.as_mut().and_then(Arc::get_mut) {
                        for prev in (virt..v).step_by(CHUNK) {
                            space.unmap(prev);
                        }
                        space.free_empty_tables(virt, v + page);
                    }
                });
                return Err(e);
            }
            if pg_clear & flags::USER != 0 {
                scheduler::with_current(|t| {
                    if let Some(space) = t.space.as_mut().and_then(Arc::get_mut) {
                        space.update_flags(v, 0, flags::USER);
                    }
                });
            }
        }
    }
    let vma = Vma { start: virt, end: virt + aligned_len, prot, lazy, shared, pages, read_only };
    scheduler::with_current(|t| t.vmas.insert(vma));
    Ok(virt)
}

/// Новый кадр без файлового кэша. Анонимные MAP_SHARED разделят его
/// при fork. Файловая MAP_PRIVATE получает независимый снимок данных.
fn map_private_page(v: u64, pg_flags: u64, file: Option<&mut vfs::OpenFile>) -> Result<(), i64> {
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
    let result = scheduler::with_current(|t| {
        let space = t.space.as_mut().and_then(Arc::get_mut).ok_or(errno::EBUSY)?;
        space.map(v, phys, pg_flags).map_err(|_| errno::ENOMEM)
    });
    if result.is_err() {
        frame::free(phys);
    }
    result
}

fn sys_munmap(addr: u64, len: u64) -> SysResult {
    // Снимаются любые отображения диапазона (в том числе вне VMA); области,
    // задетые частично, обрезаются (WP5.3).
    let aligned_len = user_pages(addr, len)?;
    unmap_range(addr, aligned_len)?;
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
    let aligned_len = user_pages(addr, len)?;
    let (pg_set, pg_clear) = prot_bits(prot);
    // WP5.3: сначала весь диапазон обязан быть отображён — иначе ENOMEM без
    // частичных изменений (раньше права менялись до первой дыры). WP5.2: для
    // lazy-VMA достаточно наличия самой VMA — страница отобразится по #PF с
    // правами из vma.prot, которые меняет vmas.protect ниже.
    for i in 0..(aligned_len / page) {
        let v = addr + i * page;
        scheduler::with_current(|t| {
            let vma = t.vmas.find(v).ok_or(errno::ENOMEM)?;
            if vma.read_only && prot & mman::PROT_WRITE != 0 {
                return Err(errno::EPERM);
            }
            if t.space.as_mut().and_then(Arc::get_mut).is_none() {
                return Err(errno::EBUSY);
            }
            Ok(())
        })?;
    }
    for i in 0..(aligned_len / page) {
        let v = addr + i * page;
        scheduler::with_current(|t| {
            if let Some(space) = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)) {
                space.update_flags(v, pg_set, pg_clear);
            }
        });
    }
    scheduler::with_current(|t| t.vmas.protect(addr, addr + aligned_len, prot));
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
                "ld: {} at {:#x}-{:#x}: {} pages, {} relocations, {} RELRO page(s)",
                lib.path,
                lib.start,
                lib.end,
                lib.pages,
                lib.relocs,
                lib.relro_pages
            );
        } else {
            crate::println!(
                "ld: {} at {:#x}-{:#x}: {} pages, {} relocations, {} RELRO page(s); needs {}",
                lib.path,
                lib.start,
                lib.end,
                lib.pages,
                lib.relocs,
                lib.relro_pages,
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
    if let Some(Handle::Socket(id)) = &replaced {
        crate::net::socket::close(*id);
    }
    if let Some(Handle::Stream(id)) = &replaced {
        crate::net::tcp::close(*id);
    }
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
