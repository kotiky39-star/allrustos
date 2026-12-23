//! Процессы: загрузка ELF в ring 3, fork/exec/exit/wait, kill, исключения пользователя.
//!
//! Вход в user mode выполняет `scheduler::spawn_user` — он кладёт [`TrapFrame`]
//! на вершину стека ядра и ставит адрес возврата на `trap_exit` (iretq).
//! Раскладка процесса: сегменты ELF с 0x400000, стек 64 КиБ под
//! [`USER_STACK_TOP`] (страница ниже не отображается — защитная).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::elf::{ElfFile, PF_W, PF_X};
use abi::sys::{EXIT_FAULT, EXIT_INTERRUPTED, EXIT_KILLED, USER_MIN_ADDR, errno};

use crate::arch::exceptions::{EXCEPTION_NAMES, describe_page_fault};
use crate::arch::idt::TrapFrame;
use crate::arch::{cpu, gdt};
use crate::memory::paging::{self, AddressSpace, MapError, flags};
use crate::memory::{PAGE_SIZE, align_down, align_up, phys_to_virt};
use crate::scheduler::{self, IDLE_PID, Pid, Reap, UserTaskSpec};
use crate::vfs::{self, FileTable};
use crate::vma::VmaList;

/// PID оболочки (усыновляет осиротевшие процессы и собирает их коды).
/// WP0.4-fix: раньше была константа 1, но оболочка запускается после задач
/// композитора и ввода и получает другой PID — сироты уходили не той задаче.
/// Задаётся при запуске оболочки ([`set_shell_pid`]); 0 — ещё не запущена.
static SHELL_PID: AtomicU32 = AtomicU32::new(0);

/// Запоминает PID оболочки (вызывается из `main` сразу после её создания).
pub fn set_shell_pid(pid: Pid) {
    SHELL_PID.store(pid, Ordering::Release);
}

/// PID оболочки.
pub fn shell_pid() -> Pid {
    SHELL_PID.load(Ordering::Acquire)
}
/// Вершина пользовательского стека.
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_FFFF_0000;
/// Размер пользовательского стека в страницах (64 КиБ).
const USER_STACK_PAGES: u64 = 16;
/// Предел суммарной длины аргументов.
const MAX_ARGS_BYTES: usize = 4096;

fn map_err(e: MapError) -> i64 {
    match e {
        MapError::OutOfMemory => errno::ENOMEM,
        MapError::AlreadyMapped | MapError::HugePage => errno::ENOEXEC,
    }
}

/// Копирует байты в чужое (не обязательно активное) адресное пространство через HHDM.
fn write_to_space(space: &AddressSpace, mut virt: u64, mut data: &[u8]) -> Result<(), i64> {
    while !data.is_empty() {
        let (phys, _) = space.translate(virt).ok_or(errno::EFAULT)?;
        let in_page = (PAGE_SIZE - (virt & (PAGE_SIZE - 1))) as usize;
        let n = in_page.min(data.len());
        // SAFETY: phys — кадр, отображённый в этом пространстве (принадлежит процессу),
        // HHDM покрывает всю RAM; n не выходит за границу страницы.
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), phys_to_virt(phys) as *mut u8, n) };
        virt += n as u64;
        data = &data[n..];
    }
    Ok(())
}

/// Загружает PT_LOAD-сегменты в адресное пространство; возвращает точку входа.
pub fn load_image(data: &[u8], space: &mut AddressSpace) -> Result<u64, i64> {
    let elf = ElfFile::parse(data).map_err(|_| errno::ENOEXEC)?;
    let stack_bottom = USER_STACK_TOP - (USER_STACK_PAGES + 1) * PAGE_SIZE;
    let mut loaded = false;
    for ph in elf.load_segments() {
        if ph.p_memsz == 0 {
            continue;
        }
        let end = ph.p_vaddr.checked_add(ph.p_memsz).ok_or(errno::ENOEXEC)?;
        if ph.p_vaddr < USER_MIN_ADDR || end > stack_bottom {
            return Err(errno::ENOEXEC);
        }
        let writable = ph.p_flags & PF_W != 0;
        let executable = ph.p_flags & PF_X != 0;
        let mut page_flags = flags::PRESENT | flags::USER;
        if writable {
            page_flags |= flags::WRITABLE;
        }
        if !executable {
            page_flags |= paging::nx();
        }
        let mut page = align_down(ph.p_vaddr, PAGE_SIZE);
        while page < align_up(end, PAGE_SIZE) {
            if space.translate(page).is_some() {
                // Страница общая с предыдущим сегментом: объединяем права.
                let set = if writable { flags::WRITABLE } else { 0 };
                let clear = if executable { flags::NO_EXECUTE } else { 0 };
                space.update_flags(page, set, clear);
            } else {
                space.alloc_and_map(page, page_flags).map_err(map_err)?;
            }
            page += PAGE_SIZE;
        }
        let bytes = elf.segment_data(&ph).map_err(|_| errno::ENOEXEC)?;
        write_to_space(space, ph.p_vaddr, bytes)?;
        loaded = true;
    }
    let entry = elf.entry();
    let entry_ok = space.translate(entry).is_some_and(|(_, f)| f & flags::NO_EXECUTE == 0);
    if !loaded || !entry_ok {
        return Err(errno::ENOEXEC);
    }
    Ok(entry)
}

/// Отображает стек и раскладывает argv по соглашению SysV.
/// Возвращает (RSP, argc, адрес argv).
fn setup_stack(space: &mut AddressSpace, args: &[String]) -> Result<(u64, u64, u64), i64> {
    let total: usize = args.iter().map(|a| a.len() + 1).sum();
    if total > MAX_ARGS_BYTES {
        return Err(errno::EINVAL);
    }
    let stack_flags = flags::PRESENT | flags::WRITABLE | flags::USER | paging::nx();
    for i in 1..=USER_STACK_PAGES {
        space.alloc_and_map(USER_STACK_TOP - i * PAGE_SIZE, stack_flags).map_err(map_err)?;
    }
    let mut sp = USER_STACK_TOP;
    let mut pointers = Vec::with_capacity(args.len() + 1);
    for arg in args {
        sp -= arg.len() as u64 + 1;
        write_to_space(space, sp, arg.as_bytes())?;
        write_to_space(space, sp + arg.len() as u64, &[0])?;
        pointers.push(sp);
    }
    pointers.push(0);
    sp &= !0xF;
    sp -= pointers.len() as u64 * 8;
    let argv = sp;
    for (i, ptr) in pointers.iter().enumerate() {
        write_to_space(space, argv + i as u64 * 8, &ptr.to_le_bytes())?;
    }
    sp &= !0xF;
    // Фиктивный адрес возврата: на входе в _start RSP ≡ 8 (mod 16), как после call.
    sp -= 8;
    write_to_space(space, sp, &0u64.to_le_bytes())?;
    Ok((sp, args.len() as u64, argv))
}

/// Кадр для входа в ring 3.
fn user_frame(entry: u64, rsp: u64, argc: u64, argv: u64) -> TrapFrame {
    TrapFrame {
        rip: entry,
        cs: u64::from(gdt::USER_CS),
        rflags: 0x202,
        rsp,
        ss: u64::from(gdt::USER_DS),
        rdi: argc,
        rsi: argv,
        ..TrapFrame::default()
    }
}

/// Имя процесса из пути: последний компонент без расширения `.elf`.
pub fn program_name(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    String::from(base.strip_suffix(".elf").unwrap_or(base))
}

/// Готовит образ: адресное пространство, точку входа и стек с аргументами.
/// WP5.5: возвращает `Arc<AddressSpace>`, чтобы procesos и потоки могли делить
/// одно адресное пространство.
fn prepare_image(path: &str, args: &[String]) -> Result<(Arc<AddressSpace>, TrapFrame), i64> {
    let data = vfs::read_all("/", path)?;
    let mut space = AddressSpace::new_user().map_err(map_err)?;
    let entry = load_image(&data, &mut space)?;
    let (rsp, argc, argv) = setup_stack(&mut space, args)?;
    Ok((Arc::new(space), user_frame(entry, rsp, argc, argv)))
}

/// Загружает ELF `path` (абсолютный путь) и создаёт процесс в ring 3.
/// `args[0]` — имя программы.
pub fn spawn(path: &str, args: &[String], cwd: &str) -> Result<Pid, i64> {
    spawn_with_files(path, args, cwd, FileTable::new_std(), false)
}

fn prepare_task(path: &str, args: &[String], cwd: &str, files: FileTable) -> Result<UserTaskSpec, i64> {
    let (space, frame) = prepare_image(path, args)?;
    Ok(UserTaskSpec {
        name: program_name(path),
        parent: scheduler::current_pid(),
        space,
        frame,
        files,
        cwd: String::from(cwd),
        env: scheduler::with_current(|t| t.env.clone()),
        fs_base: 0,
        vmas: VmaList::new(),
        libs: Vec::new(),
    })
}

/// Shell pipeline: installs the actual pipe descriptors before the task can run.
pub fn spawn_with_files(path: &str, args: &[String], cwd: &str, files: FileTable, foreground: bool) -> Result<Pid, i64> {
    scheduler::spawn_user_with_foreground(prepare_task(path, args, cwd, files)?, foreground)
}
#[cfg(not(feature = "wp116-boot-elf-pair"))]
/// Boot installs a real shell first, so even an init failure leaves a
/// known adopter for the desktop tasks it already owns.
pub(crate) fn start_gui_init() -> Result<Pid, i64> {
    let args = [String::from("init"), String::from("--desktop-reaper")];
    let mut spec = prepare_task("/bin/init.elf", &args, "/", FileTable::new_std())?;
    spec.parent = shell_pid();
    scheduler::spawn_gui_init(spec)
}

#[derive(Clone, Copy)]
pub(crate) enum GuiSource {
    Menu,
    Icon,
}

/// The launcher must not fall back to inputd as parent. Even on a boot with
/// missing init.elf the shell works, and every refused GUI launch is explicit.
pub(crate) fn launch_desktop(source: GuiSource, path: &str, args: &[String], cwd: &str) {
    match prepare_task(path, args, cwd, FileTable::new_std()).and_then(scheduler::spawn_desktop) {
        Ok(pid) => {
            let from = match source {
                GuiSource::Menu => "menu",
                GuiSource::Icon => "icon",
            };
            // One serial write so receipt fields cannot interleave with other tasks.
            crate::serial::write_str(&alloc::format!(
                "\nwp116-gui: launched source={} pid={} image={:?}\n", from, pid, path
            ));
        }
        // inputd must not acquire the console lock. Refusals stay visible
        // in the system serial log, without ever creating an unowned child.
        Err(errno::ECHILD) => crate::serial::write_str(&alloc::format!(
            "\n[WARN] desktop launch {:?} refused: GUI init unavailable\n", path
        )),
        Err(e) => crate::serial::write_str(&alloc::format!(
            "\n[WARN] desktop launch {:?} failed: {}\n", path, errno::describe(e)
        )),
    }
}

/// WP5.5: clone — создаёт задачу, разделяющую адресное пространство родителя
/// (тот же `Arc<AddressSpace>`, общие таблицы страниц). Возвращает PID потомку,
/// 0 — клону.
pub fn clone(frame: &TrapFrame) -> Result<Pid, i64> {
    #[cfg(feature = "wp116-statusd-live-pair")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    let (files, cwd, env, name, vmas, libs, space) = scheduler::with_current(|t| {
        (
            t.files.clone(),
            t.cwd.clone(),
            t.env.clone(),
            t.name.clone(),
            t.vmas.clone(),
            t.libs.clone(),
            t.space.as_ref().cloned(),
        )
    });
    let space = space.ok_or(errno::EINVAL)?;
    let mut child_frame = *frame;
    child_frame.rax = 0;
    let child = scheduler::spawn_user(UserTaskSpec {
        name,
        parent: scheduler::current_pid(),
        space,
        frame: child_frame,
        files,
        cwd,
        env,
        fs_base: cpu::read_fs_base(),
        vmas,
        libs,
    })?;
    crate::signal::inherit(child, scheduler::current_pid());
    Ok(child)
}

/// fork: потомок получает полную копию памяти, дескрипторов и кадр с rax = 0.
pub fn fork(frame: &TrapFrame) -> Result<Pid, i64> {
    #[cfg(feature = "wp116-statusd-live-pair")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    let (parent_space, files, cwd, env, name, vmas, libs) = scheduler::with_current(|t| {
        (
            t.space.as_ref().cloned(),
            t.files.clone(),
            t.cwd.clone(),
            t.env.clone(),
            t.name.clone(),
            // WP2.3: память копируется целиком, значит mmap-области и .so
            // в потомке лежат по тем же адресам — наследуем их описания.
            t.vmas.clone(),
            t.libs.clone(),
        )
    });
    let parent_space = parent_space.ok_or(errno::EINVAL)?;
    // WP5.1: COW-клон вместо полной копии (страницы помечаются RO + ref_count += 1).
    // WP5.4: страницы shared-VMA разделяются WRITABLE (записи общие).
    let child_space = parent_space
        .as_ref()
        .clone_cow(|virt| vmas.find(virt).is_some_and(|v| v.shared))
        .map_err(map_err)?;
    // WP5.4: копии VMA-описаний в потомке уже есть (vmas.clone()), их shared-флаг
    // сохраняется — анонимный shared форкается с общими фреймами.
    let mut child_frame = *frame;
    child_frame.rax = 0;
    let child = scheduler::spawn_user(UserTaskSpec {
        name,
        parent: scheduler::current_pid(),
        space: Arc::new(child_space),
        frame: child_frame,
        files,
        cwd,
        env,
        fs_base: cpu::read_fs_base(),
        vmas,
        libs,
    })?;
    // WP2.1: потомок наследует обработчики и маску сигналов.
    crate::signal::inherit(child, scheduler::current_pid());
    Ok(child)
}

/// exec: заменяет образ текущего процесса. При успехе `frame` описывает новую программу.
pub fn exec(frame: &mut TrapFrame, path: &str, args: &[String]) -> Result<(), i64> {
    let (space, new_frame) = prepare_image(path, args)?;
    let pages = scheduler::with_current(|t| t.vmas.file_pages(0, u64::MAX, false));
    crate::vfs::mapped::flush(&pages, false)?;
    drop(pages);
    #[cfg(all(feature = "wp116-statusd-live-pair", not(feature = "wp116-statusd-revoke-observer")))]
    scheduler::statusd_revoke_exec();
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    let status_receipt = scheduler::statusd_revoke_exec_observed();
    let new_cr3 = space.pml4();
    let irq = cpu::irq_save();
    let (old, old_vmas, old_libs) = scheduler::with_current(|t| {
        t.name = program_name(path);
        t.fs_base = 0;
        // WP2.3: старые mmap-области и .so принадлежали прежнему образу.
        (t.space.replace(space), core::mem::take(&mut t.vmas), core::mem::take(&mut t.libs))
    });
    // WP2.1: пользовательские обработчики сбрасываются, игнорирование остаётся.
    crate::signal::reset_for_exec();
    // SAFETY: новое пространство содержит общую верхнюю половину (ядро, стек ядра).
    unsafe { cpu::write_cr3(new_cr3) };
    cpu::write_fs_base(0);
    cpu::irq_restore(irq);
    drop(old);
    drop((old_vmas, old_libs));
    *frame = new_frame;
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    scheduler::statusd_exec_committed(status_receipt);
    Ok(())
}

/// В том числе при выходе через исключение. Вывод на диск выполняем
/// с разрешёнными прерываниями, пока задача ещё владеет своей памятью.
fn flush_on_exit() {
    let vmas = scheduler::with_current(|t| core::mem::take(&mut t.vmas));
    let pages = vmas.file_pages(0, u64::MAX, false);
    if !pages.is_empty() {
        cpu::enable_interrupts();
        if let Err(e) = crate::vfs::mapped::flush(&pages, false) {
            crate::log_warn!("mmap: write-back on exit failed ({})", e);
        }
    }
}

/// Завершает текущую задачу и навсегда отдаёт процессор.
pub fn exit_current(code: i32) -> ! {
    let pid = scheduler::current_pid();
    assert!(pid != IDLE_PID, "the idle task cannot exit");
    flush_on_exit();
    let (space, files, parent) = scheduler::with_current(|t| {
        let (space, files) = t.take_resources();
        (space, files, t.parent)
    });
    drop(files);
    if let Some(space) = space {
        paging::activate_kernel_space();
        drop(space);
    }
    // WP2.1: родителю — SIGCHLD (по умолчанию игнорируется).
    scheduler::request_signal(parent, abi::sys::signals::SIGCHLD);
    cpu::disable_interrupts();
    scheduler::mark_current_zombie(code, shell_pid());
    loop {
        scheduler::schedule();
    }
}

/// WP5.6: завершает только текущий поток (задачу). Если адресное пространство
/// разделяется другими потоками (Arc::strong_count > 1), оно не уничтожается —
/// значит, завершение одного потока не убивает весь процесс.
pub fn thread_exit() -> ! {
    let pid = scheduler::current_pid();
    assert!(pid != IDLE_PID, "the idle task cannot exit");
    flush_on_exit();
    let space = scheduler::with_current(|t| t.space.take());
    if let Some(space) = space {
        if Arc::strong_count(&space) > 1 {
            // Другие потоки ещё делят это адресное пространство — не уничтожаем.
        } else {
            paging::activate_kernel_space();
            drop(space);
        }
    }
    // Поток не присылает SIGCHLD родителю (это не дочерний процесс).
    scheduler::mark_current_zombie(0, 0);
    cpu::disable_interrupts();
    loop {
        scheduler::schedule();
    }
}

/// Ждёт завершения потомка (`filter` — конкретный PID или любой). Возвращает (pid, код).
pub fn wait(filter: Option<Pid>) -> Result<(Pid, i32), i64> {
    loop {
        let irq = cpu::irq_save();
        match scheduler::reap_child(filter, true) {
            Reap::Done(pid, code, task) => {
                cpu::irq_restore(irq);
                drop(task);
                return Ok((pid, code));
            }
            Reap::NoChildren => {
                cpu::irq_restore(irq);
                return Err(errno::ECHILD);
            }
            Reap::Blocked => {
                scheduler::schedule();
                cpu::irq_restore(irq);
                if scheduler::current_killed() {
                    return Err(errno::EINTR);
                }
            }
        }
    }
}

/// Неблокирующий сбор любого завершившегося потомка.
pub fn try_wait() -> Option<(Pid, i32)> {
    match scheduler::reap_child(None, false) {
        Reap::Done(pid, code, task) => {
            drop(task);
            Some((pid, code))
        }
        _ => None,
    }
}

/// Просит процесс завершиться. Задачи ядра (idle, оболочка, композитор, netd…)
/// защищены: флаг `killed` у них не завершает задачу, а только ломает сон.
pub fn kill(pid: Pid) -> Result<(), i64> {
    match scheduler::task_kind(pid) {
        None => return Err(errno::ESRCH),
        Some(scheduler::TaskKind::Kernel) => return Err(errno::EPERM),
        Some(scheduler::TaskKind::User) => {}
    }
    if pid == IDLE_PID {
        return Err(errno::EPERM);
    }
    scheduler::request_kill(pid, EXIT_KILLED).map(|_| ()).ok_or(errno::ESRCH)
}

/// WP2.1/WP4.1: посылает сигнал (точка входа `SYS_SIGSEND`).
/// `sig == 0` — только проверка существования. Задачам ядра сигналы не
/// посылаются (`EPERM`): доставка идёт лишь на выходе в ring 3, а пробуждение
/// спящей задачи ядра было бы ложным. `SIGKILL` идёт через [`kill`].
pub fn signal(pid: Pid, sig: u32) -> Result<(), i64> {
    let kind = scheduler::task_kind(pid).ok_or(errno::ESRCH)?;
    if sig == 0 {
        return Ok(());
    }
    if kind == scheduler::TaskKind::Kernel {
        return Err(errno::EPERM);
    }
    if sig == abi::sys::signals::SIGKILL {
        return kill(pid);
    }
    crate::signal::send(pid, sig).ok_or(errno::EINVAL)
}

/// WP5.1: обрабатывает #PF на запись в COW-страницу. Возвращает true, если
/// страница обработана (копирование выполнено, можно продолжить). false —
/// страница не COW (ошибка пользователя, будет SIGSEGV).
pub fn handle_cow_fault(frame: &mut TrapFrame) -> bool {
    use crate::memory::frame;
    let cr2 = cpu::read_cr2();
    // Обрабатываем только #PF на запись в user mode
    if frame.error_code & 0x02 == 0 || frame.error_code & 0x04 == 0 {
        return false;
    }
    // Проверяем, что страница отображена (PRESENT=1) и это защита (P=1)
    if frame.error_code & 0x01 == 0 {
        return false; // не present — demand paging или вне VMA
    }
    // Ищем запись в текущем адресном пространстве
    scheduler::with_current(|t| {
        let Some(space) = t.space.as_deref() else { return false };
        let Some((old_phys, page_flags)) = space.translate(cr2) else { return false };
        // translate добавляет offset внутри страницы — для копирования и учёта
        // фреймов нужен выровненный физический адрес кадра (иначе копия страницы
        // читает хвост одного кадра и начало следующего).
        let old_phys = old_phys & !(crate::memory::PAGE_SIZE - 1);
        // COW-страница: USER=1, COW=1 (отдельный бит в PTE; WRITABLE=0)
        if page_flags & flags::USER == 0 || page_flags & flags::COW == 0 {
            return false;
        }
        // Страницы, которые уже были только для чтения на момент fork
        // (RELRO, mprotect), не помечаются COW (см. clone_cow), поэтому запись
        // в них → #PF/SIGSEGV. Дальше — только настоящие COW-страницы.
        //
        // WP5.1-fix: если фрейм уже эксклюзивен (ref_count == 1, например
        // потомок скопировал, а родитель пишет следом), копировать не нужно —
        // достаточно снять COW и вернуть WRITABLE.
        if frame::ref_count(old_phys) <= 1 {
            let space_mut = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).expect("space vanished or shared");
            return space_mut.remap(cr2, old_phys, (page_flags & !flags::COW) | flags::WRITABLE).is_ok();
        }
        // Выделяем новый фрейм и копируем содержимое
        let Some(new_phys) = frame::alloc() else { return false };
        // SAFETY: оба фрейма отображены в HHDM (phys_to_virt покрывает всю RAM).
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::memory::phys_to_virt(old_phys) as *const u8,
                crate::memory::phys_to_virt(new_phys) as *mut u8,
                crate::memory::PAGE_SIZE as usize,
            );
        }
        // Обновляем PTE: новый фрейм + WRITABLE
        // remap — перезаписывает PTE без AlreadyMapped; старый фрейм НЕ снимается.
        // COW бит убираем: страница становится обычной writable после копирования.
        let space_mut = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).expect("space vanished or shared");
        if space_mut.remap(cr2, new_phys, (page_flags & !flags::COW) | flags::WRITABLE).is_err() {
            return false;
        }
        // Уменьшаем счётчик старого фрейма (наш фрейм теперь новый, старый — родителю)
        frame::ref_dec(old_phys);
        true
    })
}

/// WP5.2: обрабатывает #PF на отсутствие страницы внутри lazy-VMA.
/// Выделяет обнулённый фрейм и отображает его. Возвращает true, если
/// страница обработана (можно продолжить). false — вне VMA или ошибка.
pub fn handle_demand_page_fault(frame: &mut TrapFrame) -> bool {
    let cr2 = cpu::read_cr2();
    // Обрабатываем только отсутствие страницы (P=0) в user mode
    if frame.error_code & 0x01 != 0 || frame.error_code & 0x04 == 0 {
        return false;
    }
    let addr = crate::memory::align_down(cr2, crate::memory::PAGE_SIZE);
    // WP5.8: страница сверх лимита памяти — отказ (пользователь получит SIGSEGV).
    if !scheduler::memory_allow(1) {
        return false;
    }
    scheduler::with_current(|t| {
        let Some(ref vma) = t.vmas.find(addr) else { return false };
        if !vma.lazy {
            return false;
        }
        let (pg_set, pg_clear) = crate::syscall::prot_bits(vma.prot);
        let pg_flags = pg_set | flags::USER | if vma.shared { flags::WRITABLE } else { 0 };
        let space_mut = t.space.as_mut().and_then(|arc| Arc::get_mut(arc)).expect("space vanished or shared");
        // Выделяем фрейм и отображаем (demand_page возвращает false если уже есть)
        if !space_mut.demand_page(addr, pg_flags) {
            return false;
        }
        // Если PROT_NONE — снимаем USER после отображения
        if pg_clear & flags::USER != 0 {
            space_mut.update_flags(addr, 0, flags::USER);
        }
        true
    })
}

/// Исключение в ring 3: обработчик сигнала или завершение только этого процесса.
pub fn user_fault(frame: &mut TrapFrame) {
    let vector = frame.vector as usize;
    let sig = match vector {
        0 => abi::sys::signals::SIGFPE,
        6 => abi::sys::signals::SIGILL,
        17 => abi::sys::signals::SIGBUS,
        _ => abi::sys::signals::SIGSEGV,
    };
    crate::signal::raise_current(sig);
    // Если у процесса есть обработчик — прерывание вернётся в ring 3, и
    // `trap_exit` передаст управление обработчику.
    if crate::signal::has_handler(sig) {
        return;
    }
    let pid = scheduler::current_pid();
    let name = scheduler::with_current(|t| t.name.clone());
    crate::println!(
        "\x1b[1;31m[{} pid {}] {}\x1b[0m at RIP={:#x} (error code {:#x})",
        name,
        pid,
        EXCEPTION_NAMES[vector.min(31)],
        frame.rip,
        frame.error_code
    );
    if vector == 14 {
        let (cause, access, mode) = describe_page_fault(frame.error_code);
        crate::println!("  CR2 = {:#018x}: {}, {} access, {} mode", cpu::read_cr2(), cause, access, mode);
    }
    crate::println!("  process killed by the kernel (exit code {}), system keeps running", EXIT_FAULT);
    exit_current(EXIT_FAULT)
}

/// Ctrl+C: завершает процесс переднего плана (вызывается из IRQ клавиатуры).
pub fn interrupt_foreground() -> bool {
    let fg = scheduler::foreground();
    if fg == 0 || fg == shell_pid() {
        return false;
    }
    if scheduler::request_kill(fg, EXIT_INTERRUPTED).is_some() {
        crate::console::write_bytes(b"^C\n");
        true
    } else {
        false
    }
}

#[cfg(feature="wp87-witness")]
pub(crate) fn spawn_pm_sleep(slot:u32)->Result<Pid,i64>{
    let path="/bin/pmsleep.elf";
    let args=[String::from("pmsleep")];
    let (space,frame)=prepare_image(path,&args)?;
    scheduler::spawn_pinned_measurement(UserTaskSpec{
        name:program_name(path),parent:scheduler::current_pid(),space,frame,
        files:FileTable::new_std(),cwd:String::from("/"),
        env: scheduler::with_current(|t| t.env.clone()), fs_base:0,
        vmas:VmaList::new(),libs:Vec::new(),
    },slot)
}

#[cfg(feature = "wp116-boot-elf-pair")]
mod wp116_boot_pair;
#[cfg(feature = "wp116-boot-elf-pair")]
pub(crate) use wp116_boot_pair::start_gui_init;
