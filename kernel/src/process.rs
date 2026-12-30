//! Процессы: загрузка ELF в ring 3, fork/exec/exit/wait, kill, исключения пользователя.
//!
//! Вход в user mode выполняет `scheduler::spawn_user` — он кладёт [`TrapFrame`]
//! на вершину стека ядра и ставит адрес возврата на `trap_exit` (iretq).
//! Раскладка процесса: сегменты ET_EXEC с 0x400000 (база не случайна:
//! сегменты привязаны к абсолютным адресам файла), PIE (ET_DYN, WP11.2.1)
//! по случайной базе окна PIE с зависимостями из `/lib` в окне `.so`
//! (WP11.2.2, WP10.2), стек 64 КиБ под случайной вершиной
//! (`abi::aslr::pick_stack_top`; страница ниже не отображается — защитная).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::elf::{ElfFile, PF_W, PF_X};
use abi::sys::{EXIT_FAULT, EXIT_KILLED, USER_MIN_ADDR, errno};

use crate::arch::exceptions::{EXCEPTION_NAMES, describe_page_fault};
use crate::arch::idt::TrapFrame;
use crate::arch::{cpu, gdt};
use crate::memory::paging::{self, AddressSpace, MapError, flags};
use crate::memory::{PAGE_SIZE, align_down, align_up, phys_to_virt};
use crate::scheduler::{self, IDLE_PID, Pid, Reap, UserTaskSpec, WaitEvent};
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
/// Размер пользовательского стека в страницах (64 КиБ).
const USER_STACK_PAGES: u64 = 16;
/// 15.5/2: резерв роста главного стека (8 МиБ): VMA [top-8MiB, top),
/// верхние USER_STACK_PAGES отображены при exec, остальные страницы
/// выделяются demand-фолтом рядом с RSP. Ниже резерва — защитная дыра.
const USER_STACK_MAX_PAGES: u64 = 2048;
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

/// WP11.2.2: загруженный образ: точка входа и, для PIE, библиотеки
/// процесса (зависимости + главный образ) с VMA зависимостей — они
/// обязаны попасть в задачу, иначе очередь конструкторов и `dlsym`
/// потеряются, а `mmap`/`load_so` выдадут диапазон зависимости повторно.
pub struct LoadedImage {
    pub entry: u64,
    pub libs: Vec<crate::ld::LoadedSo>,
    pub vmas: VmaList,
    /// WP11.1.3: состояние TLS процесса и блок главного потока.
    pub tls_state: crate::ld::SharedTlsState,
    pub tls_block: Option<crate::ld::TlsBlock>,
}

/// Загружает PT_LOAD-сегменты в адресное пространство; возвращает образ.
/// ET_EXEC — по абсолютным адресам файла (WP10.2 его не рандомизирует);
/// ET_DYN (PIE, WP11.2.1/11.2.2) — через `ld::load_pie` по случайной базе
/// окна PIE с зависимостями из `/lib`
/// и релокациями. Всё остальное (в т.ч. битый ET_DYN) — ENOEXEC, не паника.
/// WP11.1.3: `PT_TLS` главного образа (PIE и ET_EXEC) назначается первым
/// модулем, блок главного потока устанавливается до entry.
pub fn load_image(data: &[u8], path: &str, space: &mut AddressSpace) -> Result<LoadedImage, i64> {
    let elf = match ElfFile::parse(data) {
        Ok(elf) => elf,
        Err(_) => {
            // Зависимости читаем с диска до компоновки (как sys_load_so):
            // пакет «зависимости раньше зависимых», цикл — ELOOP,
            // отсутствующая зависимость — ENOEXEC (приёмка WP11.2.2).
            let mut batch: Vec<(String, Vec<u8>)> = Vec::new();
            let mut stack: Vec<String> = Vec::new();
            for name in crate::ld::needed_libraries(data)? {
                collect_pie_dep(&name, &mut batch, &mut stack, 0)?;
            }
            let pie = crate::ld::load_pie(data, path, &batch, space)?;
            return Ok(LoadedImage {
                entry: pie.entry,
                libs: pie.libs,
                vmas: pie.vmas,
                tls_state: pie.tls_state,
                tls_block: pie.tls_block,
            });
        }
    };
    // 15.5 строка 7: динамический ET_EXEC (PT_DYNAMIC/PT_INTERP) не
    // поддерживается: релокации и зависимости компонует только путь PIE
    // (ET_DYN). Честный ENOEXEC вместо запуска с незаполненным GOT.
    if elf.dynamic_segment().is_some()
        || elf.program_headers().any(|ph| ph.p_type == abi::elf::PT_INTERP)
    {
        return Err(errno::ENOEXEC);
    }
    let stack_bottom = abi::aslr::STACK_TOP_MIN - (USER_STACK_MAX_PAGES + 1) * PAGE_SIZE;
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
        // 15.5 строка 18 (W^X): сегмент одновременно записываемый и
        // исполняемый не загружается.
        if writable && executable {
            return Err(errno::ENOEXEC);
        }
        let mut page_flags = flags::PRESENT | flags::USER;
        if writable {
            page_flags |= flags::WRITABLE;
        }
        if !executable {
            page_flags |= paging::nx();
        }
        let mut page = align_down(ph.p_vaddr, PAGE_SIZE);
        while page < align_up(end, PAGE_SIZE) {
            if let Some((_, existing)) = space.translate(page) {
                // 15.5 строка 18 (W^X): общая страница двух сегментов не
                // должна стать записываемой и исполняемой одновременно.
                if (writable && existing & flags::NO_EXECUTE == 0)
                    || (executable && existing & flags::WRITABLE != 0)
                {
                    return Err(errno::ENOEXEC);
                }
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
    // WP11.1.3: PT_TLS ET_EXEC (local-exec): модуль назначается первым,
    // блок главного потока — до entry; битый сегмент — ENOEXEC выше.
    let tls_state = crate::ld::new_tls_state();
    let tls_block = {
        let mut tls = tls_state.lock();
        crate::ld::reserve_tls(&elf, data, &mut tls)?;
        crate::ld::install_tls_block(space, &mut tls, None, 0)?
    };
    Ok(LoadedImage { entry, libs: Vec::new(), vmas: VmaList::new(), tls_state, tls_block })
}

/// WP11.2.2: пределы пакета зависимостей PIE при exec (как у `load_so`).
const MAX_PIE_DEP_BATCH: usize = 32;
const MAX_PIE_DEP_DEPTH: usize = 16;

/// WP11.2.2: рекурсивно читает зависимость главного PIE-образа и её
/// DT_NEEDED только из `/lib` по простому имени в пакет (post-order:
/// зависимости раньше зависимых, ромб — одна копия). Цикл — ELOOP,
/// отсутствующий файл — ENOEXEC (не ENOENT, как у `load_so`: при exec
/// образ целиком не запускается), имя с путём — ENOEXEC.
fn collect_pie_dep(
    name: &str,
    batch: &mut Vec<(String, Vec<u8>)>,
    stack: &mut Vec<String>,
    depth: usize,
) -> Result<(), i64> {
    if name.contains('/') || name == "." || name == ".." {
        return Err(errno::ENOEXEC);
    }
    let path = alloc::format!("/lib/{name}");
    if batch.iter().any(|(p, _)| p == &path) {
        return Ok(());
    }
    if stack.iter().any(|p| p == &path) {
        crate::println!("ld: PIE dependency cycle at {}", path);
        return Err(errno::ELOOP);
    }
    if depth > MAX_PIE_DEP_DEPTH {
        return Err(errno::ELOOP);
    }
    if batch.len() >= MAX_PIE_DEP_BATCH {
        return Err(errno::ENOMEM);
    }
    let data = vfs::read_all("/", &path).map_err(|e| {
        if e == errno::ENOENT {
            crate::println!("ld: PIE missing dependency {}", name);
            errno::ENOEXEC
        } else {
            e
        }
    })?;
    let needed = crate::ld::needed_libraries(&data)?;
    stack.push(path.clone());
    let mut result = Ok(());
    for dep in &needed {
        if let Err(e) = collect_pie_dep(dep, batch, stack, depth + 1) {
            result = Err(e);
            break;
        }
    }
    stack.pop();
    result?;
    batch.push((path, data));
    Ok(())
}

/// Отображает стек и раскладывает argv по соглашению SysV.
/// Возвращает (RSP, argc, адрес argv, VMA резерва роста стека, guard-VMA).
fn setup_stack(space: &mut AddressSpace, args: &[String]) -> Result<(u64, u64, u64, crate::vma::Vma, crate::vma::Vma), i64> {
    let total: usize = args.iter().map(|a| a.len() + 1).sum();
    if total > MAX_ARGS_BYTES {
        return Err(errno::EINVAL);
    }
    let stack_flags = flags::PRESENT | flags::WRITABLE | flags::USER | paging::nx();
    // WP10.2: случайная вершина стека (окно abi::aslr, не пересекается с
    // окнами PIE/.so/mmap); пространство свежее, коллизий там нет.
    let stack_top = crate::aslr::pick_stack_top();
    for i in 1..=USER_STACK_PAGES {
        space.alloc_and_map(stack_top - i * PAGE_SIZE, stack_flags).map_err(map_err)?;
    }
    let mut sp = stack_top;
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
    // 15.5/2: резерв роста — lazy VMA; find_free/mmap его не выдадут,
    // fork унаследует описание, страницы ниже отображённых demand-ятся
    // только при фолте рядом с RSP.
    let stack_vma = crate::vma::Vma {
        start: stack_top - USER_STACK_MAX_PAGES * PAGE_SIZE,
        end: stack_top,
        prot: abi::sys::mman::PROT_READ | abi::sys::mman::PROT_WRITE,
        lazy: true,
        stack: true,
        ..Default::default()
    };
    // 15.5 строка 18: guard-страница сразу под резервом стека.
    let guard_vma = crate::vma::Vma {
        start: stack_vma.start - PAGE_SIZE,
        end: stack_vma.start,
        prot: 0,
        guard: true,
        ..Default::default()
    };
    Ok((sp, args.len() as u64, argv, stack_vma, guard_vma))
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
struct PreparedImage {
    space: Arc<AddressSpace>,
    frame: TrapFrame,
    libs: Vec<crate::ld::LoadedSo>,
    vmas: VmaList,
    tls_state: crate::ld::SharedTlsState,
    tls_block: Option<crate::ld::TlsBlock>,
    fs_base: u64,
}

fn prepare_image(path: &str, args: &[String]) -> Result<PreparedImage, i64> {
    let data = vfs::read_all("/", path)?;
    let mut space = AddressSpace::new_user().map_err(map_err)?;
    let mut image = load_image(&data, path, Arc::get_mut(&mut space).expect("fresh space is unique"))?;
    let (rsp, argc, argv, stack_vma, guard_vma) = setup_stack(Arc::get_mut(&mut space).expect("fresh space is unique"), args)?;
    image.vmas.insert(stack_vma);
    image.vmas.insert(guard_vma);
    Ok(PreparedImage {
        space,
        frame: user_frame(image.entry, rsp, argc, argv),
        libs: image.libs,
        vmas: image.vmas,
        fs_base: image.tls_block.map(|block| block.tp).unwrap_or(0),
        tls_state: image.tls_state,
        tls_block: image.tls_block,
    })
}

/// Загружает ELF `path` (абсолютный путь) и создаёт процесс в ring 3.
/// `args[0]` — имя программы.
pub fn spawn(path: &str, args: &[String], cwd: &str) -> Result<Pid, i64> {
    spawn_with_files(path, args, cwd, FileTable::new_std(), false, None)
}

fn prepare_task(path: &str, args: &[String], cwd: &str, files: FileTable) -> Result<UserTaskSpec, i64> {
    prepare_task_pgid(path, args, cwd, files, None)
}

/// 15.5 строка 6: `pgid` — группа процессов задания shell (см.
/// `scheduler::UserTaskSpec::pgid`); `None` — наследовать группу родителя.
fn prepare_task_pgid(path: &str, args: &[String], cwd: &str, files: FileTable,
    pgid: Option<Pid>) -> Result<UserTaskSpec, i64> {
    let image = prepare_image(path, args)?;
    let (uid, gid) = scheduler::with_current(|t| (t.uid, t.gid));
    Ok(UserTaskSpec {
        name: program_name(path),
        parent: scheduler::current_pid(),
        uid,
        gid,
        pgid,
        space: image.space,
        frame: image.frame,
        files,
        cwd: String::from(cwd),
        env: scheduler::with_current(|t| t.env.clone()),
        fs_base: image.fs_base,
        tls_state: image.tls_state,
        tls_block: image.tls_block,
        clone_stack: None,
        mem_limit: scheduler::DEFAULT_MEM_LIMIT_PAGES,
        // Наследование — от user-задачи; shell/службы ядра закреплены за
        // BSP по своим причинам, их дети получают все онлайн CPU.
        affinity: scheduler::with_current(|t| {
            if t.kind == scheduler::TaskKind::User {
                t.affinity
            } else {
                scheduler::online_mask()
            }
        }),
        vmas: image.vmas,
        libs: image.libs,
    })
}

/// Shell pipeline: installs the actual pipe descriptors before the task can run.
pub fn spawn_with_files(path: &str, args: &[String], cwd: &str, files: FileTable, foreground: bool,
    pgid: Option<Pid>) -> Result<Pid, i64> {
    scheduler::spawn_user_with_foreground(prepare_task_pgid(path, args, cwd, files, pgid)?, foreground)
}

/// Boot installs a real shell first, so even an init failure leaves a
/// known adopter for the desktop tasks it already owns.
#[cfg(not(feature = "wp116-boot-elf-pair"))]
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
    /// WP15.5: клик по плитке закреплённого на нижней панели.
    Pin,
}

/// The launcher must not fall back to inputd as parent. Even on a boot with
/// missing init.elf the shell works, and every refused GUI launch is explicit.
pub(crate) fn launch_desktop(source: GuiSource, path: &str, args: &[String], cwd: &str) {
    match prepare_task(path, args, cwd, FileTable::new_std()).and_then(scheduler::spawn_desktop) {
        Ok(pid) => {
            let from = match source {
                GuiSource::Menu => "menu",
                GuiSource::Icon => "icon",
                GuiSource::Pin => "pin",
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
/// 0 — клону. WP11.1.3: если FS родителя указывает на блок TLS ядра, потомок
/// получает свежий блок из шаблонов модулей (значения родителя не копируются,
/// как у нового потока POSIX) и тот же разделяемый [`crate::ld::TlsState`];
/// ручная база `set_tls` наследуется как раньше, без блока ядра.

/// 15.5 строка 4: окно стеков потоков clone — [8 ГиБ, 16 ГиБ), выше окна
/// mmap без подсказки (4–5 ГиБ, abi::aslr) и далеко ниже стека главного
/// потока. Явный MAP_FIXED пользователя в это окно — его ответственность.
const THREAD_STACK_WINDOW: (u64, u64) = (0x2_0000_0000, 0x4_0000_0000);
/// Предел копируемого стека clone (главный стек — 64 КиБ).
const CLONE_STACK_MAX: u64 = 1024 * 1024;

/// Выделяет потоку clone собственный стек: копия непрерывного отображённого
/// диапазона вокруг RSP родителя (кадры, адреса возврата, argv) в окне
/// стеков с неотображённой guard-страницей снизу. Раньше ребёнок получал
/// тот же RSP, и потоки затирали кадры друг друга при любом глубоком вызове
/// (в т.ч. выделении памяти). Указатели на локальные переменные родителя
/// по-прежнему указывают в его стек (пространство общее) — это семантика
/// разделяемой памяти, а не копия процесса как fork.
/// Возвращает (base, end, child_rsp); освобождение — `free_clone_stack`.
fn alloc_clone_stack(space: &AddressSpace, rsp: u64) -> Result<(u64, u64, u64), i64> {
    let writable_user = |page: u64| {
        space.translate(page).is_some_and(|(_, f)| {
            f & flags::USER != 0 && f & flags::WRITABLE != 0
        })
    };
    if !writable_user(align_down(rsp, PAGE_SIZE)) {
        return Err(errno::EINVAL);
    }
    let mut lo = align_down(rsp, PAGE_SIZE);
    while lo > PAGE_SIZE && rsp - lo < CLONE_STACK_MAX && writable_user(lo - PAGE_SIZE) {
        lo -= PAGE_SIZE;
    }
    let mut hi = align_up(rsp + 1, PAGE_SIZE);
    while hi - lo < CLONE_STACK_MAX && writable_user(hi) {
        hi += PAGE_SIZE;
    }
    if hi - lo > CLONE_STACK_MAX {
        return Err(errno::EINVAL);
    }
    let size = hi - lo;
    if !scheduler::memory_allow((size / PAGE_SIZE) as usize) {
        return Err(errno::ENOMEM);
    }
    let stack_flags = flags::PRESENT | flags::WRITABLE | flags::USER | paging::nx();
    let mut candidate = THREAD_STACK_WINDOW.0;
    while candidate + PAGE_SIZE + size <= THREAD_STACK_WINDOW.1 {
        let base = candidate + PAGE_SIZE;
        if (0..size / PAGE_SIZE).any(|i| space.translate(base + i * PAGE_SIZE).is_some()) {
            candidate += PAGE_SIZE;
            continue;
        }
        let mut mapped = 0u64;
        let mut conflict = false;
        while mapped < size {
            match space.alloc_and_map_shared(base + mapped, stack_flags) {
                Ok(_) => mapped += PAGE_SIZE,
                Err(MapError::AlreadyMapped) => { conflict = true; break; }
                Err(e) => {
                    free_clone_stack(space, (base, base + mapped));
                    return Err(map_err(e));
                }
            }
        }
        if conflict {
            // Параллельный clone занял диапазон: снимаем только свои страницы.
            free_clone_stack(space, (base, base + mapped));
            candidate += PAGE_SIZE;
            continue;
        }
        // Копия содержимого стека родителя через HHDM, постранично.
        for i in 0..size / PAGE_SIZE {
            let (Some((src, _)), Some((dst, _))) = (
                space.translate(lo + i * PAGE_SIZE),
                space.translate(base + i * PAGE_SIZE),
            ) else {
                free_clone_stack(space, (base, base + size));
                return Err(errno::EFAULT);
            };
            // SAFETY: обе страницы отображены в общем пространстве процесса;
            // HHDM покрывает всю RAM, копируется ровно одна страница.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_virt(src) as *const u8,
                    phys_to_virt(dst) as *mut u8,
                    PAGE_SIZE as usize,
                );
            }
        }
        return Ok((base, base + size, base + (rsp - lo)));
    }
    Err(errno::ENOMEM)
}

/// Снимает стек потока clone (страницы возвращаются ядру).
fn free_clone_stack(space: &AddressSpace, stack: (u64, u64)) {
    let mut page = stack.0;
    while page < stack.1 {
        space.unmap_shared(page);
        page += PAGE_SIZE;
    }
}

pub fn clone(frame: &TrapFrame) -> Result<Pid, i64> {
    #[cfg(feature = "wp116-statusd-restart")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    // 15.5 строка 3: снимок VMA и создание потока — под mm-мьютексом, чтобы
    // копия списка не разошлась с таблицами при параллельном mmap соседа.
    let space = scheduler::with_current(|t| t.space.clone()).ok_or(errno::EINVAL)?;
    let _mm = space.mm.lock();
    space.mark_shared();
    let (files, cwd, env, name, vmas, libs, tls_state, tls_block, uid, gid, mem_limit, affinity) =
        scheduler::with_current(|t| {
            (
                t.files.clone(),
                t.cwd.clone(),
                t.env.clone(),
                t.name.clone(),
                t.vmas.clone(),
                t.libs.clone(),
                t.tls_state.clone(),
                t.tls_block,
                t.uid,
                t.gid,
                t.mem_limit,
                t.affinity,
            )
        });
    // 15.5 строка 4: собственный стек потока — копия стека родителя
    // (под mm-замком строки 3: mmap соседа не займёт окно стеков).
    let (stack_base, stack_end, child_rsp) = alloc_clone_stack(&space, frame.rsp)?;
    let parent_fs = cpu::read_fs_base();
    // WP11.1.3: свежий блок потока из шаблонов; ошибка выделения — clone
    // не создаётся, родитель не тронут.
    let (child_block, child_fs) = match tls_block {
        Some(block) if parent_fs == block.tp => {
            let mut tls = tls_state.lock();
            let child = match crate::ld::install_tls_block(&space, &mut tls, None, 0) {
                Ok(child) => child,
                Err(e) => {
                    free_clone_stack(&space, (stack_base, stack_end));
                    return Err(e);
                }
            };
            (child, child.map(|b| b.tp).unwrap_or(parent_fs))
        }
        _ => (None, parent_fs),
    };
    let mut child_frame = *frame;
    child_frame.rax = 0;
    child_frame.rsp = child_rsp;
    let child = match scheduler::spawn_user(UserTaskSpec {
        name,
        parent: scheduler::current_pid(),
        uid,
        gid,
        pgid: None,
        space: space.clone(),
        frame: child_frame,
        files,
        cwd,
        env,
        fs_base: child_fs,
        tls_state: tls_state.clone(),
        tls_block: child_block,
        clone_stack: Some((stack_base, stack_end)),
        mem_limit,
        affinity,
        vmas,
        libs,
    }) {
        Ok(child) => child,
        Err(e) => {
            // Задача не создана — блок потомка не должен утечь.
            if let Some(block) = child_block {
                let mut tls = tls_state.lock();
                crate::ld::release_tls_block(&space, &mut tls, block);
            }
            free_clone_stack(&space, (stack_base, stack_end));
            return Err(e);
        }
    };
    crate::signal::inherit(child, scheduler::current_pid());
    Ok(child)
}

/// fork: потомок получает полную копию памяти, дескрипторов и кадр с rax = 0.
pub fn fork(frame: &TrapFrame) -> Result<Pid, i64> {
    #[cfg(feature = "wp116-statusd-restart")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    let parent_space = scheduler::with_current(|t| t.space.clone()).ok_or(errno::EINVAL)?;
    let _mm = parent_space.mm.lock();
    let (files, cwd, env, name, vmas, libs, tls_state, tls_block, uid, gid, mem_limit, affinity) =
        scheduler::with_current(|t| {
            (
                t.files.clone(),
                t.cwd.clone(),
                t.env.clone(),
                t.name.clone(),
                // WP2.3: память копируется целиком, значит mmap-области и .so
                // в потомке лежат по тем же адресам — наследуем их описания.
                t.vmas.clone(),
                t.libs.clone(),
                t.tls_state.clone(),
                t.tls_block,
                t.uid,
                t.gid,
                t.mem_limit,
                t.affinity,
            )
        });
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
    // WP11.1.3: блок TLS скопирован COW по тому же адресу (значения
    // вызывающего потока видны потомку, записи расходятся при COW);
    // состояние — глубокая копия, FS — та же база.
    let child = scheduler::spawn_user(UserTaskSpec {
        name,
        parent: scheduler::current_pid(),
        uid,
        gid,
        pgid: None,
        space: child_space,
        frame: child_frame,
        files,
        cwd,
        env,
        fs_base: cpu::read_fs_base(),
        tls_state: crate::ld::fork_tls_state(&tls_state),
        tls_block,
        clone_stack: None,
        mem_limit,
        affinity,
        vmas,
        libs,
    })?;
    // WP2.1: потомок наследует обработчики и маску сигналов.
    crate::signal::inherit(child, scheduler::current_pid());
    Ok(child)
}

/// exec: заменяет образ текущего процесса. При успехе `frame` описывает новую программу.
/// WP10.6.1: uid/gid задачи сохраняются (exec креды не меняет).
pub fn exec(frame: &mut TrapFrame, path: &str, args: &[String]) -> Result<(), i64> {
    #[cfg(feature = "wp116-statusd-restart")]
    if scheduler::statusd_restricted() { return Err(errno::EPERM); }
    let image = prepare_image(path, args)?;
    let (space, new_frame, new_libs, new_vmas) = (image.space, image.frame, image.libs, image.vmas);
    let (new_tls_state, new_tls_block, new_fs) = (image.tls_state, image.tls_block, image.fs_base);
    // Flush и замена пространства — под mm старого пространства: соседний
    // поток не поставит новое отображение между снимком страниц и заменой.
    let old_space = scheduler::with_current(|t| t.space.clone());
    let _mm = old_space.as_ref().map(|s| s.mm.lock());
    let pages = scheduler::with_current(|t| t.vmas.file_pages(0, u64::MAX, false));
    crate::vfs::mapped::flush(&pages, false)?;
    drop(pages);
    #[cfg(feature = "wp116-statusd-restart")]
    scheduler::statusd_revoke_exec();
    let new_cr3 = space.pml4();
    let irq = cpu::irq_save();
    let (old, old_vmas, old_libs, old_tls_state) = scheduler::with_current(|t| {
        t.name = program_name(path);
        // WP11.1.3: FS и блок — нового образа (0/None без PT_TLS); старый
        // блок принадлежит старому пространству и уйдёт с ним.
        t.fs_base = new_fs;
        t.tls_block = new_tls_block;
        // Стек clone принадлежит старому пространству и уйдёт с ним.
        t.clone_stack = None;
        // WP2.3/WP11.2.2: старые mmap-области и .so принадлежали прежнему
        // образу; новые — зависимости и главный PIE-образ (или пустые).
        (
            t.space.replace(space),
            core::mem::replace(&mut t.vmas, new_vmas),
            core::mem::replace(&mut t.libs, new_libs),
            core::mem::replace(&mut t.tls_state, new_tls_state),
        )
    });
    // WP2.1: пользовательские обработчики сбрасываются, игнорирование остаётся.
    crate::signal::reset_for_exec();
    // SAFETY: новое пространство содержит общую верхнюю половину (ядро, стек ядра).
    unsafe { cpu::write_cr3(new_cr3) };
    cpu::write_fs_base(new_fs);
    cpu::irq_restore(irq);
    drop(old);
    drop((old_vmas, old_libs, old_tls_state));
    *frame = new_frame;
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

/// WP11.1.3: освобождает блок TLS текущего потока до снятия пространства:
/// страницы и диапазон окна возвращаются, утечки при завершении потока
/// (в т.ч. kill/fault через `exit_current`) нет. Блок других потоков
/// разделяемого пространства не трогается.
fn release_current_tls() {
    let (space, tls_state, block) = scheduler::with_current(|t| {
        (t.space.as_ref().cloned(), t.tls_state.clone(), t.tls_block.take())
    });
    if let (Some(space), Some(block)) = (space, block) {
        let mut tls = tls_state.lock();
        crate::ld::release_tls_block(&space, &mut tls, block);
    }
}

/// 15.5 строка 4: освобождает собственный стек потока clone до снятия
/// пространства; чужие потоки общего пространства не затрагиваются.
fn release_current_clone_stack() {
    let (space, stack) =
        scheduler::with_current(|t| (t.space.as_ref().cloned(), t.clone_stack.take()));
    if let (Some(space), Some(stack)) = (space, stack) {
        free_clone_stack(&space, stack);
    }
}

/// Завершает текущую задачу и навсегда отдаёт процессор.
pub fn exit_current(code: i32) -> ! {
    let pid = scheduler::current_pid();
    assert!(pid != IDLE_PID, "the idle task cannot exit");
    flush_on_exit();
    release_current_tls();
    release_current_clone_stack();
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
    release_current_tls();
    release_current_clone_stack();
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

/// WP11.3.2: waitpid с POSIX-статусом. `options` — флаги `abi::sys::wait`
/// (WNOHANG/WUNTRACED/WCONTINUED, валидация — на границе syscall и здесь).
/// `Ok(None)` — WNOHANG и событий нет; блокирующий вариант просыпается от
/// SIGCHLD при выходе/остановке/продолжении потомка и пересканирует.
pub fn waitpid(filter: scheduler::WaitFilter, options: u64) -> Result<Option<(Pid, i32)>, i64> {
    use abi::sys::wait;
    if options & !wait::KNOWN != 0 {
        return Err(errno::EINVAL);
    }
    loop {
        let irq = cpu::irq_save();
        match scheduler::wait_child(filter, options) {
            WaitEvent::Exited(pid, code, task) => {
                cpu::irq_restore(irq);
                drop(task);
                return Ok(Some((pid, wait::encode_exited(code))));
            }
            WaitEvent::Stopped(pid, sig) => {
                cpu::irq_restore(irq);
                return Ok(Some((pid, wait::encode_stopped(sig))));
            }
            WaitEvent::Continued(pid) => {
                cpu::irq_restore(irq);
                return Ok(Some((pid, wait::encode_continued())));
            }
            WaitEvent::NoChildren => {
                cpu::irq_restore(irq);
                return Err(errno::ECHILD);
            }
            WaitEvent::NoEvent => {
                cpu::irq_restore(irq);
                return Ok(None);
            }
            WaitEvent::Blocked => {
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

/// WP10.6.2: право послать сигнал/убить процесс `pid`: вызывающий — root
/// (uid 0; сюда попадают и задачи ядра — shell, аудит WP8.7) или владелец
/// цели (тот же uid). Иначе `EPERM`. Один uid без ruid/euid (решение
/// декомпозиции 10.6): setuid-бинарников нет, смена кредов необратима.
/// Возвращает вид цели; `ESRCH`, если задачи нет или она zombie.
fn may_signal(pid: Pid) -> Result<scheduler::TaskKind, i64> {
    let (kind, owner) = scheduler::task_owner(pid).ok_or(errno::ESRCH)?;
    let caller = scheduler::with_current(|t| t.uid);
    if caller != 0 && caller != owner {
        return Err(errno::EPERM);
    }
    Ok(kind)
}

/// Просит процесс завершиться. Задачи ядра (idle, оболочка, композитор, netd…)
/// защищены: флаг `killed` у них не завершает задачу, а только ломает сон.
/// WP10.6.2: чужой процесс (другой uid) не-root убить не может (`EPERM`).
pub fn kill(pid: Pid) -> Result<(), i64> {
    if may_signal(pid)? == scheduler::TaskKind::Kernel {
        return Err(errno::EPERM);
    }
    if pid == IDLE_PID {
        return Err(errno::EPERM);
    }
    scheduler::request_kill(pid, EXIT_KILLED).map(|_| ()).ok_or(errno::ESRCH)
}

/// WP2.1/WP4.1: посылает сигнал (точка входа `SYS_SIGSEND`).
/// `sig == 0` — только проверка существования и права (WP10.6.2: чужой
/// процесс даёт `EPERM`, как POSIX kill(pid, 0)). Задачам ядра сигналы не
/// посылаются (`EPERM`): доставка идёт лишь на выходе в ring 3, а пробуждение
/// спящей задачи ядра было бы ложным. `SIGKILL` идёт через [`kill`].
pub fn signal(pid: Pid, sig: u32) -> Result<(), i64> {
    let kind = may_signal(pid)?;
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

/// 15.5 строка 6: `kill` с POSIX-целью: `target > 0` — процесс,
/// `target == 0` — группа вызывающего, `target < -1` — группа `-target`,
/// `target == -1` — все пользовательские процессы, кроме вызывающего.
/// Право проверяется на каждого получателя (WP10.6.2); задачи ядра в
/// группе пропускаются. Успех — хотя бы один получатель принял сигнал
/// (для sig=0 — существует и доступен); иначе `EPERM`, если получатели
/// есть, но все запрещены, и `ESRCH`, если группы/процессов нет.
pub fn signal_target(target: i64, sig: u32) -> Result<(), i64> {
    if target > 0 {
        return signal(target as Pid, sig);
    }
    let caller = scheduler::current_pid();
    let members = if target == -1 {
        scheduler::all_user_pids_except(caller)
    } else {
        let pgid = if target == 0 {
            scheduler::task_pgid(caller).ok_or(errno::ESRCH)?
        } else {
            (-target) as Pid
        };
        scheduler::group_members(pgid)
    };
    if members.is_empty() {
        return Err(errno::ESRCH);
    }
    let mut sent = false;
    let mut denied = false;
    for pid in members {
        match signal(pid, sig) {
            Ok(()) => sent = true,
            Err(e) if e == errno::EPERM => denied = true,
            Err(_) => {}
        }
    }
    if sent {
        Ok(())
    } else if denied {
        Err(errno::EPERM)
    } else {
        Err(errno::ESRCH)
    }
}

/// WP5.1: обрабатывает #PF на запись в COW-страницу. Возвращает true, если
/// страница обработана (копирование выполнено, можно продолжить). false —
/// страница не COW (ошибка пользователя, будет SIGSEGV).
/// 15.5 строка 3: потоки одного пространства сериализуются cow-замком
/// пространства, а не эксклюзивным владением таблицами.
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
    let Some(space) = scheduler::with_current(|t| t.space.clone()) else { return false };
    let _cow = space.cow.lock();
    let Some((old_phys, page_flags)) = space.translate(cr2) else { return false };
    // 15.5/2: гонка потоков — другой поток уже разрешил COW этой
    // страницы, пока мы ждали cow-замок: writable, просто повторяем.
    if page_flags & flags::USER != 0 && page_flags & flags::WRITABLE != 0 {
        return true;
    }
    // translate добавляет offset внутри страницы — для копирования и учёта
    // фреймов нужен выровненный физический адрес кадра (иначе копия страницы
    // читает хвост одного кадра и начало следующего).
    let old_phys = old_phys & !(crate::memory::PAGE_SIZE - 1);
    // COW-страница: USER=1, COW=1 (отдельный бит в PTE; WRITABLE=0)
    if page_flags & flags::USER == 0 || page_flags & flags::COW == 0 {
        return false;
    }
    // 15.5/2: VMA без права записи (mprotect RO после fork) не должна
    // получать writable копию через COW-фолт. Страницы вне VMA (сегменты
    // ELF, TLS) права берутся из самой PTE, как раньше.
    let vma_ro = scheduler::with_current(|t| {
        t.vmas.find(cr2).is_some_and(|v| v.prot & abi::sys::mman::PROT_WRITE == 0)
    });
    if vma_ro {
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
        return space.remap(cr2, old_phys, (page_flags & !flags::COW) | flags::WRITABLE).is_ok();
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
    if space.remap(cr2, new_phys, (page_flags & !flags::COW) | flags::WRITABLE).is_err() {
        frame::free(new_phys);
        return false;
    }
    // Уменьшаем счётчик старого фрейма (наш фрейм теперь новый, старый — родителю)
    frame::ref_dec(old_phys);
    true
}

/// Итог #PF на отсутствующую страницу.
pub enum PageFault {
    /// Страница поднята, исполнение продолжается.
    Handled,
    /// 15.5 строка 3: файловая страница целиком за EOF — SIGBUS.
    Sigbus,
    /// Не наша страница / права запрещают доступ — SIGSEGV.
    Unhandled,
}

/// WP5.2 + 15.5 строка 3: #PF на отсутствие страницы внутри VMA.
/// Lazy anon — обнулённый фрейм; файловая за EOF — SIGBUS; файловая,
/// ставшая доступной после роста файла, поднимается (shared — общая
/// страница кэша, private — снимок). Операция под mm-мьютексом
/// пространства: потоки не ставят одну страницу дважды, munmap соседа
/// не снимает её из-под нас. Диск возможен — прерывания включаем
/// (iret восстановит флаги кадра).
pub fn handle_page_fault(frame: &mut TrapFrame) -> PageFault {
    use abi::sys::mman::{PROT_EXEC, PROT_WRITE};
    let cr2 = cpu::read_cr2();
    if frame.error_code & 0x01 != 0 || frame.error_code & 0x04 == 0 {
        return PageFault::Unhandled;
    }
    let addr = align_down(cr2, PAGE_SIZE);
    let Some(space) = scheduler::with_current(|t| t.space.clone()) else {
        return PageFault::Unhandled;
    };
    // Быстрая проверка без mm: вне VMA — обычный SIGSEGV, диск не трогаем.
    let known = scheduler::with_current(|t| {
        t.vmas.find(addr).is_some_and(|v| v.lazy || v.backing.is_some())
    });
    if !known {
        return PageFault::Unhandled;
    }
    cpu::enable_interrupts();
    let _mm = space.mm.lock();
    // Соседний поток мог уже поднять страницу, пока мы ждали mm.
    if space.translate(addr).is_some_and(|(_, f)| f & flags::USER != 0) {
        return PageFault::Handled;
    }
    let Some(vma) = scheduler::with_current(|t| t.vmas.find(addr).cloned()) else {
        return PageFault::Unhandled;
    };
    let write = frame.error_code & 0x02 != 0;
    let exec = frame.error_code & 0x10 != 0;
    if vma.prot == 0 || (write && vma.prot & PROT_WRITE == 0) || (exec && vma.prot & PROT_EXEC == 0) {
        return PageFault::Unhandled;
    }
    if vma.stack {
        // 15.5/2 рост стека: фолт обязан быть рядом с RSP (push/call/большой
        // кадр), а не диким указателем в резерв. 256 КиБ — запас на кадр;
        // глубже стек растёт последовательно, страница за страницей.
        if cr2 < frame.rsp.saturating_sub(256 * 1024) || cr2 >= vma.end {
            return PageFault::Unhandled;
        }
    }
    // WP5.8: страница сверх лимита памяти — отказ (пользователь получит SIGSEGV).
    if !scheduler::memory_allow(1) {
        return PageFault::Unhandled;
    }
    let (pg_set, pg_clear) = crate::syscall::prot_bits(vma.prot);
    let pg_flags = pg_set | flags::USER | if vma.shared { flags::WRITABLE } else { 0 };
    if vma.lazy {
        if !space.demand_page(addr, pg_flags) {
            return PageFault::Unhandled;
        }
        if pg_clear & flags::USER != 0 {
            space.update_flags(addr, 0, flags::USER);
        }
        return PageFault::Handled;
    }
    let Some(backing) = &vma.backing else { return PageFault::Unhandled };
    let file_off = backing.offset + (addr - vma.start);
    if file_off >= vfs::mapped::first_page_past_eof(backing.object.size()) {
        return PageFault::Sigbus;
    }
    if backing.shared {
        match vfs::mapped::acquire_one(&backing.object, file_off) {
            Ok(Some(page)) => {
                if space.map_shared(addr, &page, pg_flags).is_err() {
                    return PageFault::Unhandled;
                }
                if pg_clear & flags::USER != 0 {
                    space.update_flags(addr, 0, flags::USER);
                }
                // Страница теперь резидентна: VMA всех потоков обязаны её
                // знать (msync/munmap-flush/zap), иначе запись потеряется.
                let (start, idx) = (vma.start, ((addr - vma.start) / PAGE_SIZE) as usize);
                scheduler::with_sibling_vmas(&space, |vmas| {
                    if let Some(v) = vmas.areas.iter_mut().find(|v| v.start == start) {
                        if idx < v.pages.len() {
                            v.pages[idx] = Some(page.clone());
                        }
                    }
                });
                PageFault::Handled
            }
            Ok(None) => PageFault::Sigbus,
            Err(_) => PageFault::Sigbus,
        }
    } else {
        // MAP_PRIVATE после роста: свежий снимок страницы файла.
        use crate::memory::frame;
        let Some(phys) = frame::alloc_zeroed() else { return PageFault::Unhandled };
        // SAFETY: кадр только выделен и ещё не опубликован в PTE.
        let buf = unsafe {
            core::slice::from_raw_parts_mut(phys_to_virt(phys) as *mut u8, PAGE_SIZE as usize)
        };
        if vfs::mapped::read_snapshot(&backing.object, file_off, buf).is_err() {
            frame::free(phys);
            return PageFault::Sigbus;
        }
        if space.map(addr, phys, pg_flags).is_err() {
            frame::free(phys);
            return PageFault::Unhandled;
        }
        if pg_clear & flags::USER != 0 {
            space.update_flags(addr, 0, flags::USER);
        }
        PageFault::Handled
    }
}

/// Исключение в ring 3: обработчик сигнала или завершение только этого процесса.
pub fn user_fault(frame: &mut TrapFrame) {
    user_fault_sig(frame, None)
}

/// 15.5 строка 3: доступ к файловой странице за EOF — SIGBUS, а не SIGSEGV.
pub fn user_sigbus(frame: &mut TrapFrame) {
    user_fault_sig(frame, Some(abi::sys::signals::SIGBUS))
}

fn user_fault_sig(frame: &mut TrapFrame, forced: Option<u32>) {
    let vector = frame.vector as usize;
    let sig = forced.unwrap_or(match vector {
        0 => abi::sys::signals::SIGFPE,
        6 => abi::sys::signals::SIGILL,
        17 => abi::sys::signals::SIGBUS,
        _ => abi::sys::signals::SIGSEGV,
    });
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

/// 15.5 строка 6: сигнал группе от имени ядра (Ctrl+C/Ctrl+Z из IRQ,
/// SIGTTIN/SIGTTOU из tty-слоя): без uid-проверки вызывающего — в IRQ
/// «вызывающий» это случайно прерванная задача. Задачи ядра пропускаются.
/// `true` — хотя бы один член группы получил сигнал.
pub fn signal_group_kernel(pgid: Pid, sig: u32) -> bool {
    signal_group_kernel_except(pgid, sig, 0)
}

/// То же, но без одного члена группы (tty-gate останавливает себя сам
/// через `stop_current`, чтобы родитель не получил событие раньше
/// реальной остановки).
pub fn signal_group_kernel_except(pgid: Pid, sig: u32, except: Pid) -> bool {
    let mut sent = false;
    for pid in scheduler::group_members(pgid) {
        if pid == except {
            continue;
        }
        if scheduler::task_kind(pid) != Some(scheduler::TaskKind::User) {
            continue;
        }
        let ok = if sig == abi::sys::signals::SIGKILL {
            scheduler::request_kill(pid, EXIT_KILLED).is_some()
        } else {
            crate::signal::send(pid, sig).is_some()
        };
        sent |= ok;
    }
    sent
}

/// Ctrl+C: SIGINT всей группе переднего плана (вызывается из IRQ
/// клавиатуры; 15.5 строка 6 — раньше kill одной задачи). По умолчанию
/// члены группы завершаются с кодом 130 на доставке; перехваченный,
/// заблокированный или игнорируемый SIGINT процесс не убивает, как POSIX.
pub fn interrupt_foreground() -> bool {
    let fg = scheduler::foreground();
    let pgid = scheduler::foreground_pgid();
    if fg == 0 || fg == shell_pid() || pgid == 0 {
        return false;
    }
    // Эхо печатается до сигнала, как в line discipline: иначе shell на
    // другом CPU успевает напечатать результат остановки/выхода раньше
    // ^C/^Z из IRQ, и порядок в журнале обратный (флак ctrl-z 2026-12-30:
    // "[%2] sigtest stopped" раньше "^Z").
    if scheduler::group_members(pgid).iter()
        .any(|&pid| scheduler::task_kind(pid) == Some(scheduler::TaskKind::User))
    {
        crate::console::write_bytes(b"^C\n");
        signal_group_kernel(pgid, abi::sys::signals::SIGINT)
    } else {
        false
    }
}

/// WP11.3.3 + 15.5 строка 6: Ctrl+Z — SIGTSTP всей группе переднего
/// плана (вызывается из IRQ клавиатуры и из серийного ввода, как Ctrl+C):
/// конвейер останавливается целиком, не оболочка. По
/// умолчанию задача останавливается на стороне отправителя
/// (`scheduler::request_signal`), родитель-shell узнаёт об этом через
/// SIGCHLD и `waitpid(WUNTRACED)`; перехваченный/заблокированный SIGTSTP
/// остановки не даёт, и shell продолжает ждать. `false` — переднего плана
/// нет (или он уже завершился): клавиша уходит в обычную очередь и ввод
/// shell не ломает.
pub fn suspend_foreground() -> bool {
    let fg = scheduler::foreground();
    if fg == 0 || fg == shell_pid() {
        return false;
    }
    if scheduler::task_kind(fg) != Some(scheduler::TaskKind::User) {
        return false;
    }
    let pgid = scheduler::foreground_pgid();
    // ^Z — до SIGTSTP (см. interrupt_foreground): shell просыпается от
    // SIGCHLD на другом CPU и печатает "[%n] ... stopped" раньше, чем
    // IRQ-обработчик допечатает ^Z после сигнала.
    if pgid != 0 && scheduler::group_members(pgid).iter()
        .any(|&pid| scheduler::task_kind(pid) == Some(scheduler::TaskKind::User))
    {
        crate::console::write_bytes(b"^Z\n");
        signal_group_kernel(pgid, abi::sys::signals::SIGTSTP)
    } else {
        false
    }
}

#[cfg(feature="wp87-witness")]
pub(crate) fn spawn_pm_sleep(slot:u32)->Result<Pid,i64>{
    let path="/bin/pmsleep.elf";
    let args=[String::from("pmsleep")];
    let image=prepare_image(path,&args)?;
    let (uid, gid) = scheduler::with_current(|t| (t.uid, t.gid));
    scheduler::spawn_pinned_measurement(UserTaskSpec{
        name:program_name(path),parent:scheduler::current_pid(),uid,gid,pgid:None,space:image.space,frame:image.frame,
        files:FileTable::new_std(),cwd:String::from("/"),
        env: scheduler::with_current(|t| t.env.clone()), fs_base:image.fs_base,
        tls_state:image.tls_state,tls_block:image.tls_block,clone_stack:None,mem_limit:scheduler::DEFAULT_MEM_LIMIT_PAGES,affinity:scheduler::online_mask(),
        vmas:image.vmas,libs:image.libs,
    },slot)
}
#[cfg(feature = "wp116-boot-elf-pair")]
mod wp116_boot_pair;
#[cfg(feature = "wp116-boot-elf-pair")]
pub(crate) use wp116_boot_pair::start_gui_init;
#[cfg(feature = "wp116-statusd-restart")]
pub(crate) use wp116_boot_pair::start_statusd_supervisor;
