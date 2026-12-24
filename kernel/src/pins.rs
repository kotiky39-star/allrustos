//! WP15.5: закрепление приложений, файлов и папок на нижней панели.
//!
//! Хранение — технический выбор, не экран: текстовый файл
//! [`STORE_PATH`], одна строка на объект: `app\t/bin/notes.elf`,
//! `file\t/hello.txt`, `dir\t/docs`. Формат переживает перезапуск гостя
//! и читается/правится из shell (`cat /etc/pins.txt`).
//!
//! Права (WP10.6): FAT владельца и mode не хранит, а хранение владельца
//! (10.6.3) ещё не решено, поэтому файл закреплений — общий для системы,
//! без per-user разделения: любой процесс с доступом к VFS может его
//! переписать. Привилегий это не даёт: запуск закреплённого идёт тем же
//! `launch_desktop`, что лаунчер и значки стола, а ядро только разбирает
//! пути. Когда 10.6.3/10.6.6 дадут владельца и пользователей, хранилище
//! обязано переехать в per-user место с mode — это записано ограничением
//! карточки WP15.5.
//!
//! Диск вне насоса ввода и композитора: загрузка при старте и сохранение
//! после каждого pin/unpin — отдельные kernel-задачи (как deskrm/mkdir).
//! Сохранение завершается `vfs::sync()`: без барьера носителя закрепление
//! не пережило бы выключение питания, а не только перезапуск гостя.
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::SpinLock;

/// Предел плиток острова закреплённых: на 1024 px после него панели
/// задач остаётся место (геометрия — desktop.rs).
pub const MAX_PINS: usize = 8;
pub const STORE_PATH: &str = "/etc/pins.txt";
const STORE_DIR: &str = "/etc";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    App,
    File,
    Dir,
}

impl Kind {
    pub fn tag(self) -> &'static str {
        match self {
            Kind::App => "app",
            Kind::File => "file",
            Kind::Dir => "dir",
        }
    }

    fn from_tag(tag: &str) -> Option<Kind> {
        match tag {
            "app" => Some(Kind::App),
            "file" => Some(Kind::File),
            "dir" => Some(Kind::Dir),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct Pin {
    pub kind: Kind,
    pub path: String,
}

static PINS: SpinLock<Vec<Pin>> = SpinLock::new("pins", Vec::new());

fn log(msg: String) {
    // Как launch_desktop: одна запись в serial, без замка консоли —
    // вызывающие живут в inputd и в задачах сохранения.
    crate::serial::write_str(&format!("\n{msg}\n"));
}

pub fn list() -> Vec<Pin> {
    PINS.lock().clone()
}

pub fn count() -> usize {
    PINS.lock().len()
}

pub fn is_pinned(path: &str) -> bool {
    PINS.lock().iter().any(|p| p.path == path)
}

/// Путь пригоден для хранилища: абсолютный, не корень, без разделителей
/// формата и не само хранилище.
fn valid_path(path: &str) -> bool {
    path.len() > 1
        && path.starts_with('/')
        && !path.ends_with('/')
        && path != STORE_PATH
        && !path.bytes().any(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0))
}

/// Pin, если объекта ещё нет; unpin, если есть. Возвращает true, если
/// после вызова объект закреплён. Существование цели здесь не проверяется
/// (диск вне inputd): источники pin — значки стола и лаунчер, цель у них
/// существует по построению; исчезнувшая позже цель честно откажет при
/// запуске, а плитка снимается тем же unpin.
pub fn toggle(kind: Kind, path: &str) -> bool {
    if !valid_path(path) {
        log(format!("pins: refused {} {:?}", kind.tag(), path));
        return false;
    }
    let now_pinned = {
        let mut pins = PINS.lock();
        if let Some(i) = pins.iter().position(|p| p.path == path) {
            pins.remove(i);
            false
        } else if pins.len() >= MAX_PINS {
            log(format!("pins: panel full ({MAX_PINS}), refused {path}"));
            return false;
        } else {
            pins.push(Pin { kind, path: String::from(path) });
            true
        }
    };
    let total = count();
    if now_pinned {
        log(format!("pins: pinned {} {path} ({total} total)", kind.tag()));
    } else {
        log(format!("pins: unpinned {} {path} ({total} total)", kind.tag()));
    }
    crate::window::bump();
    request_save();
    now_pinned
}

/// Снять закрепление по индексу плитки (контекстное меню плитки).
pub fn unpin_index(i: usize) {
    let target = PINS.lock().get(i).map(|p| (p.kind, p.path.clone()));
    if let Some((kind, path)) = target {
        toggle(kind, &path);
    }
}

pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// Значок плитки: папка, приложение по имени, текстовый файл — заметка.
pub fn icon(pin: &Pin) -> &'static [u16; 16] {
    match pin.kind {
        Kind::Dir => &crate::icons::FOLDER,
        Kind::App => {
            let stem = basename(&pin.path).strip_suffix(".elf").unwrap_or(basename(&pin.path));
            match stem {
                "notes" | "paint" | "files" | "sysinfo" | "settings" => {
                    crate::icons::for_title(stem)
                }
                _ => &crate::icons::TERMINAL,
            }
        }
        Kind::File => {
            if pin.path.to_ascii_lowercase().ends_with(".txt") {
                &crate::icons::NOTE
            } else {
                &crate::icons::FILE
            }
        }
    }
}

/// Клик по плитке: приложение запускается, папка открывается в Files,
/// текстовый файл — в Notes, .elf-файл — как приложение, прочий файл —
/// его папка в Files (просмотрщика произвольных файлов пока нет).
pub fn launch(pin: &Pin) {
    let (image, args): (String, Vec<String>) = match pin.kind {
        Kind::App => (
            pin.path.clone(),
            alloc::vec![String::from(basename(&pin.path))],
        ),
        Kind::Dir => (
            String::from("/bin/files.elf"),
            alloc::vec![String::from("files"), pin.path.clone()],
        ),
        Kind::File if pin.path.to_ascii_lowercase().ends_with(".txt") => (
            String::from("/bin/notes.elf"),
            alloc::vec![String::from("notes"), pin.path.clone()],
        ),
        Kind::File if pin.path.to_ascii_lowercase().ends_with(".elf") => (
            pin.path.clone(),
            alloc::vec![String::from(basename(&pin.path))],
        ),
        Kind::File => (
            String::from("/bin/files.elf"),
            alloc::vec![String::from("files"), String::from(parent(&pin.path))],
        ),
    };
    log(format!(
        "pins: launched {} {} via {image}",
        pin.kind.tag(),
        pin.path
    ));
    crate::process::launch_desktop(crate::process::GuiSource::Pin, &image, &args, "/");
}

pub fn launch_index(i: usize) {
    let target = PINS.lock().get(i).cloned();
    if let Some(pin) = target {
        launch(&pin);
    }
}

// ── Хранение ────────────────────────────────────────────────────────────────

fn serialize(pins: &[Pin]) -> String {
    let mut out = String::new();
    for pin in pins {
        out.push_str(pin.kind.tag());
        out.push('\t');
        out.push_str(&pin.path);
        out.push('\n');
    }
    out
}

/// Разбор хранилища: битые строки, дубли и лишнее сверх MAX_PINS
/// пропускаются, а не роняют загрузку стола.
fn parse(text: &str) -> Vec<Pin> {
    let mut pins: Vec<Pin> = Vec::new();
    for line in text.lines() {
        if pins.len() >= MAX_PINS {
            break;
        }
        let Some((tag, path)) = line.trim_end_matches('\r').split_once('\t') else {
            continue;
        };
        let Some(kind) = Kind::from_tag(tag) else { continue };
        if !valid_path(path) || pins.iter().any(|p: &Pin| p.path == path) {
            continue;
        }
        pins.push(Pin { kind, path: String::from(path) });
    }
    pins
}

static SAVE_PENDING: AtomicBool = AtomicBool::new(false);

fn request_save() {
    SAVE_PENDING.store(true, Ordering::SeqCst);
}

/// Постоянная задача сохранения: завершающаяся kernel-задача осталась бы
/// zombie в ps (сборщика у задач стола нет), поэтому живёт как deskd.
extern "C" fn save_task(_arg: u64) {
    loop {
        if crate::scheduler::current_killed() {
            return;
        }
        if SAVE_PENDING.swap(false, Ordering::SeqCst) {
            let pins = list();
            // /etc может ещё не существовать на свежем образе; EEXIST — норма.
            let _ = crate::vfs::mkdir("/", STORE_DIR);
            match crate::vfs::write_file("/", STORE_PATH, serialize(&pins).as_bytes(), false)
                .and_then(|()| crate::vfs::sync())
            {
                Ok(()) => log(format!("pins: saved {} to {STORE_PATH}", pins.len())),
                Err(e) => log(format!(
                    "pins: save to {STORE_PATH} failed: {}",
                    abi::sys::errno::describe(e)
                )),
            }
        }
        crate::time::sleep_ms(20);
    }
}

extern "C" fn load_task(_arg: u64) {
    let loaded = match crate::vfs::read_all("/", STORE_PATH) {
        Ok(bytes) => parse(core::str::from_utf8(&bytes).unwrap_or("")),
        Err(_) => Vec::new(),
    };
    let total = {
        let mut pins = PINS.lock();
        // Закрепления, сделанные до конца загрузки, не теряем.
        let mut merged = loaded;
        for pin in pins.iter() {
            if merged.len() < MAX_PINS && !merged.iter().any(|p| p.path == pin.path) {
                merged.push(pin.clone());
            }
        }
        *pins = merged;
        pins.len()
    };
    log(format!("pins: loaded {total} from {STORE_PATH}"));
    crate::window::bump();
    // Не завершаемся: zombie в ps (см. save_task).
    loop {
        if crate::scheduler::current_killed() {
            return;
        }
        crate::time::sleep_ms(60_000);
    }
}

/// Загрузка закреплений при старте стола (после VFS и планировщика).
pub fn start() {
    let _ = crate::scheduler::spawn_kernel("pinload", load_task, 0);
    let _ = crate::scheduler::spawn_kernel("pinsave", save_task, 0);
}

/// Чистый самотест формата и путей: хранилище и реестр не трогает.
pub fn self_test() -> Result<(), &'static str> {
    let pins = alloc::vec![
        Pin { kind: Kind::App, path: String::from("/bin/notes.elf") },
        Pin { kind: Kind::File, path: String::from("/hello.txt") },
        Pin { kind: Kind::Dir, path: String::from("/docs") },
    ];
    let text = serialize(&pins);
    if text != "app\t/bin/notes.elf\nfile\t/hello.txt\ndir\t/docs\n" {
        return Err("pins serialize");
    }
    let back = parse(&text);
    if back.len() != 3
        || back[0].kind != Kind::App
        || back[1].path != "/hello.txt"
        || back[2].kind != Kind::Dir
    {
        return Err("pins parse roundtrip");
    }
    // Битые строки, дубли, относительные пути и само хранилище — мимо.
    let messy = parse(
        "garbage\napp relative.elf\nfile\t/hello.txt\nfile\t/hello.txt\n\
         dir\t/etc/pins.txt\napp\t/bin/paint.elf\r\n",
    );
    if messy.len() != 2 || messy[1].path != "/bin/paint.elf" {
        return Err("pins parse rejects junk");
    }
    if valid_path("/") || valid_path("relative") || valid_path("/a\tb") || !valid_path("/a/b") {
        return Err("pins valid_path");
    }
    if basename("/bin/notes.elf") != "notes.elf" || parent("/hello.txt") != "/"
        || parent("/docs/notes.txt") != "/docs"
    {
        return Err("pins basename/parent");
    }
    Ok(())
}
