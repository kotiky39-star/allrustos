//! F7: иконки рабочего стола — содержимое «/» сеткой 64px поверх обоев.
//!
//! Список читает задача `deskd` (VOLUME — Mutex, поэтому не в композиторе и не
//! в inputd). Компоновщик перерисовывает обои+иконки только при смене
//! [`generation`], поэтому лишних пересборок нет.
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use crate::gfx::Surface;
use crate::sync::SpinLock;
use crate::{gfx, icons, theme, vfs, window};

/// Шаг сетки по горизонтали (иконка 64 + зазор 8).
pub const CELL: usize = 72;
/// Высота слота (иконка+подпись до двух строк 60 + зазор 12).
const ROW: usize = 72;
const BOX_W: usize = 64;
const BOX_H: usize = 60;
/// WP14.3: подпись не режется на 8 знаках. Одна строка — до 9 знаков
/// (72 px = шаг сетки, соседние подписи не перекрываются), длинное имя
/// переносится на вторую строку; плашки за подписью нет (docs/DESIGN.md).
const LABEL_LINE_CHARS: usize = 9;
const LABEL_LINES: usize = 2;
pub const ICON_X0: usize = 8;
pub const ICON_Y0: usize = 32;
const MAX_ICONS: usize = 60;
/// Sentinel контекстного меню иконки (отличается от меню пустого стола).
pub const ICON_CTX: window::WindowId = u32::MAX - 1;

/// 0 = файл, 1 = каталог, 2 = .elf, 3 = .txt
#[derive(Clone)]
pub struct Entry { pub name: String, pub kind: u8 }

static LIST: SpinLock<Vec<Entry>> = SpinLock::new("deskicons", Vec::new());
static GEN: AtomicU64 = AtomicU64::new(0);
static SEL: AtomicUsize = AtomicUsize::new(usize::MAX);
/// WP14.2: значок под курсором (usize::MAX — ни одного). Ставит
/// композитор каждый кадр; смена бампит generation, как выбор.
static HOVER: AtomicUsize = AtomicUsize::new(usize::MAX);
static PEND_NAME: SpinLock<Option<String>> = SpinLock::new("deskicons-pend", None);

pub fn generation() -> u64 { GEN.load(Ordering::Relaxed) }
pub fn selected() -> usize { SEL.load(Ordering::Relaxed) }

fn cols_for(w: usize) -> usize { (w.saturating_sub(ICON_X0) / CELL).max(1) }
fn pos_of(i: usize, cols: usize) -> (usize, usize) {
    (ICON_X0 + (i % cols) * CELL, ICON_Y0 + (i / cols) * ROW)
}

/// Перечитать корень. Вызывают deskd и задачи файловых операций.
pub fn refresh() {
    let entries = match vfs::list("/", "/") { Ok(v) => v, Err(_) => return };
    let mut v: Vec<Entry> = Vec::new();
    for e in entries {
        // WP10.6.3: dotfiles на рабочем столе не показываются (база
        // владельцев /.qah-perm — служебный файл; в ls он виден честно).
        // WP10.6.4: системный /tmp — тоже не значок рабочего стола.
        if e.name.starts_with('.') || e.name.eq_ignore_ascii_case("tmp") { continue; }
        if v.len() >= MAX_ICONS { break; }
        let low = e.name.to_ascii_lowercase();
        let kind = if e.is_dir() { 1 } else if low.ends_with(".elf") { 2 } else if low.ends_with(".txt") { 3 } else { 0 };
        v.push(Entry { name: e.name, kind });
    }
    let same = {
        let l = LIST.lock();
        l.len() == v.len() && l.iter().zip(v.iter()).all(|(a, b)| a.name == b.name && a.kind == b.kind)
    };
    if same { return; }
    *LIST.lock() = v;
    GEN.fetch_add(1, Ordering::Relaxed);
    window::bump();
}

/// WP14.3: разбивка подписи значка на строки до [`LABEL_LINE_CHARS`]
/// знаков. Длинное имя не обрезается на 8 знаках: перенос предпочитает
/// разделитель (перед точкой расширения, после `-`/`_`/пробела) и строки
/// близкой длины. Имя длиннее двух строк честно усекается при отрисовке
/// второй строки — это записанное ограничение, а не молчаливая обрезка.
pub(crate) fn label_lines(name: &str) -> (&str, Option<&str>) {
    // Байтовые смещения первых 2*9+1 знаков: дальше геометрия не смотрит.
    let mut offsets = [0usize; LABEL_LINES * LABEL_LINE_CHARS + 1];
    let mut count = 0usize;
    for (byte, _) in name.char_indices() {
        if count == offsets.len() { break; }
        offsets[count] = byte;
        count += 1;
    }
    let total = name.chars().count();
    if total <= LABEL_LINE_CHARS {
        return (name, None);
    }
    let chars: alloc::vec::Vec<char> = name.chars().take(LABEL_LINES * LABEL_LINE_CHARS + 1).collect();
    // Кандидаты переноса b = знаков в первой строке. Остаток обязан
    // влезать во вторую строку, если имя вообще влезает в две.
    let mut best: Option<(bool, usize, usize)> = None; // (разделитель, дисбаланс, b)
    for b in 1..=LABEL_LINE_CHARS {
        let rest = total - b;
        if total <= LABEL_LINES * LABEL_LINE_CHARS && rest > LABEL_LINE_CHARS {
            continue;
        }
        let separator = chars.get(b) == Some(&'.')
            || matches!(chars.get(b - 1), Some('-' | '_' | ' '));
        let balance = b.abs_diff(rest.min(LABEL_LINE_CHARS));
        let cand = (separator, balance, b);
        let better = match best {
            None => true,
            Some((sep, bal, bb)) => {
                (cand.0 && !sep) || (cand.0 == sep && (cand.1 < bal || (cand.1 == bal && cand.2 > bb)))
            }
        };
        if better { best = Some(cand); }
    }
    let b = best.map(|(_, _, b)| b).unwrap_or(LABEL_LINE_CHARS);
    let byte = if b < count { offsets[b] } else { name.len() };
    (&name[..byte], Some(&name[byte..]))
}

/// Левый край строки подписи: строка центрируется под значком (центр
/// строки = центр ячейки), строка шире ячейки симметрично выходит в зазор.
pub(crate) fn label_x(cell_x: usize, line_chars: usize) -> usize {
    let line_w = line_chars * 8;
    if line_w <= BOX_W {
        cell_x + (BOX_W - line_w) / 2
    } else {
        cell_x.saturating_sub((line_w - BOX_W) / 2)
    }
}

pub(crate) fn label_self_test() -> Result<(), &'static str> {
    if label_lines("docs") != ("docs", None) {
        return Err("label short name");
    }
    // 9 знаков — одна строка целиком, без обрезки на восьми.
    if label_lines("hello.txt") != ("hello.txt", None) {
        return Err("label nine chars one line");
    }
    if label_lines("kernel.elf") != ("kernel", Some(".elf")) {
        return Err("label break before extension");
    }
    if label_lines("kernel-trunc.elf") != ("kernel-", Some("trunc.elf")) {
        return Err("label break after dash");
    }
    if label_lines("readme.txt") != ("readme", Some(".txt")) {
        return Err("label readme wrap");
    }
    // Центрирование: центр строки совпадает с центром ячейки (±полглифа).
    for n in 1..=LABEL_LINE_CHARS {
        let x = label_x(72, n);
        let center2 = 2 * x + n * 8;
        let cell_center2 = 2 * 72 + BOX_W;
        if center2.abs_diff(cell_center2) > 8 {
            return Err("label not centered");
        }
    }
    Ok(())
}

/// Рисует иконки поверх обоев (компоновщик — при смене generation).
pub fn draw(s: &mut Surface) {
    let cols = cols_for(s.width());
    let bottom = s.height().saturating_sub(crate::desktop::TASKBAR_HEIGHT);
    let list = LIST.lock();
    let sel = SEL.load(Ordering::Relaxed);
    let hover = HOVER.load(Ordering::Relaxed);
    for (i, e) in list.iter().enumerate() {
        let (cx, cy) = pos_of(i, cols);
        if cy + BOX_H > bottom { break; }
        // WP14.2: .elf — терминал, каталог — папка, .txt — заметка
        // (icons::for_desk_kind, различимость проверяет icons::self_test).
        icons::draw(s, cx + (BOX_W - 16) / 2, cy + 4, icons::for_desk_kind(e.kind), theme::text());
        // Состояния без плашки за подписью (docs/DESIGN.md): выбран —
        // акцентная обводка ячейки, наведение — нейтральная border_strong.
        if i == sel {
            gfx::rect_rounded_outline(s, cx, cy, BOX_W, BOX_H, theme::radius::MD, theme::accent());
        } else if i == hover {
            gfx::rect_rounded_outline(s, cx, cy, BOX_W, BOX_H, theme::radius::MD, theme::border_strong());
        }
        // WP14.3: подпись центрируется под значком, длинные имена — две
        // строки; ink выбирает контрастный штрих по фону, плашки нет.
        let (first, second) = label_lines(&e.name);
        let first_n = first.chars().count().min(LABEL_LINE_CHARS);
        crate::desktop::ink::draw(s, label_x(cx, first_n), cy + 24, first.chars().take(LABEL_LINE_CHARS));
        if let Some(second) = second {
            let second_n = second.chars().count().min(LABEL_LINE_CHARS);
            crate::desktop::ink::draw(s, label_x(cx, second_n), cy + 40, second.chars().take(LABEL_LINE_CHARS));
        }
    }
}

/// Индекс иконки под курсором (экранные координаты).
pub fn hit(mx: i32, my: i32, screen_w: usize) -> Option<usize> {
    if mx < 0 || my < 0 { return None; }
    let cols = cols_for(screen_w);
    let list = LIST.lock();
    for i in 0..list.len() {
        let (cx, cy) = pos_of(i, cols);
        let (mx, my) = (mx as usize, my as usize);
        if mx >= cx && mx < cx + BOX_W && my >= cy && my < cy + BOX_H { return Some(i); }
    }
    None
}

pub fn select(i: Option<usize>) {
    let v = i.unwrap_or(usize::MAX);
    if SEL.load(Ordering::Relaxed) != v {
        SEL.store(v, Ordering::Relaxed);
        GEN.fetch_add(1, Ordering::Relaxed);
        window::bump();
    }
}

/// WP14.2: наведение курсора на значок. Композитор вызывает каждый кадр
/// с результатом hit (и None, когда курсор над окном/меню); перерисовка
/// обоев — только при смене ячейки, как у выбора.
pub fn set_hover(i: Option<usize>) {
    let v = i.unwrap_or(usize::MAX);
    if HOVER.load(Ordering::Relaxed) != v {
        HOVER.store(v, Ordering::Relaxed);
        GEN.fetch_add(1, Ordering::Relaxed);
        window::bump();
    }
}

/// WP15.5: объект закрепления для иконки: каталог, .elf-приложение или
/// файл, с абсолютным путём корня.
pub fn pin_target(i: usize) -> Option<(crate::pins::Kind, String)> {
    let l = LIST.lock();
    l.get(i).map(|e| {
        let kind = match e.kind {
            1 => crate::pins::Kind::Dir,
            2 => crate::pins::Kind::App,
            _ => crate::pins::Kind::File,
        };
        (kind, alloc::format!("/{}", e.name))
    })
}

/// Двойной клик / Open: каталог -> files, .txt -> notes, .elf -> spawn.
pub fn open(i: usize) {
    let (name, kind) = {
        let l = LIST.lock();
        match l.get(i) { Some(e) => (e.name.clone(), e.kind), None => return }
    };
    let path = alloc::format!("/{}", name);
    match kind {
        1 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, "/bin/files.elf", &[String::from("files"), path], "/"); }
        3 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, "/bin/notes.elf", &[String::from("notes"), path], "/"); }
        2 => { crate::process::launch_desktop(crate::process::GuiSource::Icon, &path, &[name], "/"); }
        _ => {}
    }
}

extern "C" fn rm_task(_arg: u64) {
    let name = PEND_NAME.lock().take();
    if let Some(n) = name {
        let path = alloc::format!("/{}", n);
        let _ = vfs::unlink("/", &path);
        refresh();
    }
}

/// Delete из контекстного меню: unlink в отдельной задаче (диск вне inputd).
pub fn request_delete(i: usize) {
    let n = { let l = LIST.lock(); l.get(i).map(|e| e.name.clone()) };
    if let Some(n) = n {
        *PEND_NAME.lock() = Some(n);
        let _ = crate::scheduler::spawn_kernel("deskrm", rm_task, 0);
    }
}

extern "C" fn deskd(_arg: u64) {
    loop {
        if crate::scheduler::current_killed() { return; }
        refresh();
        crate::time::sleep_ms(2000);
    }
}

pub fn start() { let _ = crate::scheduler::spawn_kernel("deskd", deskd, 0); }
