//! F1: иконки 16x16. Одна строка = u16, бит 15 = левый пиксель.
//! Битмапы сконвертированы из макета машинно, не вручную.
use crate::gfx::Surface;

pub static FOLDER: [u16; 16] = [
    0x0000, 0x0000, 0x0780, 0x0FC0, 0x3FFC, 0x3FFC, 0x3FFC, 0x3FFC,
    0x3FFC, 0x3FFC, 0x3FFC, 0x3FFC, 0x3FFC, 0x3FFC, 0x0000, 0x0000,
];
pub static FILE: [u16; 16] = [
    0x3FFE, 0x2004, 0x2004, 0x200C, 0x201C, 0x2038, 0x2070, 0x20E0,
    0x21C0, 0x2380, 0x2700, 0x2E00, 0x3C00, 0x2000, 0x3FFC, 0x0000,
];
pub static TERMINAL: [u16; 16] = [
    0x0000, 0x3FFC, 0x2004, 0x2004, 0x2004, 0x2404, 0x2104, 0x2084,
    0x2104, 0x2404, 0x27C8, 0x2004, 0x2004, 0x3FFC, 0x0000, 0x0000,
];
pub static NOTE: [u16; 16] = [
    0x0000, 0x3FFC, 0x2004, 0x2004, 0x2004, 0x27E4, 0x2004, 0x27E4,
    0x2004, 0x27E4, 0x2004, 0x2004, 0x2004, 0x3FFC, 0x0000, 0x0000,
];
/// QAH navigation: exact 16px ink plane of the approved 20px four-tile sprite.
pub static LAUNCHER: [u16; 16] = [
    0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0x0000, 0x0000,
    0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0xFCFC, 0x0000, 0x0000,
];
pub static BRUSH: [u16; 16] = [
    0x0000, 0x0000, 0x000C, 0x001C, 0x0038, 0x0070, 0x00E0, 0x07C0,
    0x0780, 0x0F00, 0x7C00, 0x3C00, 0x1800, 0x0000, 0x0000, 0x0000,
];
pub static GAUGE: [u16; 16] = [
    0x0000, 0x0000, 0x0000, 0x0000, 0x03C0, 0x0C30, 0x1028, 0x2024,
    0x20C4, 0x0380, 0x0380, 0x0380, 0x0000, 0x0000, 0x0000, 0x0000,
];
pub static GEAR: [u16; 16] = [
    0x0000, 0x0180, 0x1188, 0x3BDC, 0x1FF8, 0x0FF0, 0x1C38, 0x7C3E,
    0x7C3E, 0x1C38, 0x0FF0, 0x1FF8, 0x3BDC, 0x1188, 0x0180, 0x0000,
];
pub static POWER: [u16; 16] = [
    0x0180, 0x0180, 0x0180, 0x0180, 0x0990, 0x1998, 0x1188, 0x2184,
    0x2184, 0x2004, 0x2004, 0x1008, 0x1818, 0x0C30, 0x03C0, 0x0000,
];
// WP15.7: трей и фейковый регулятор-динамик убраны с панели; битмапы
// остаются в каталоге значков для WP14.2, на столе не рисуются.
#[allow(dead_code)]
pub static DISK: [u16; 16] = [
    0x0000, 0x0000, 0x07E0, 0x1FF8, 0x1FF8, 0x3E7C, 0x3C3C, 0x381C,
    0x381C, 0x3C3C, 0x3E7C, 0x1FF8, 0x1FF8, 0x07E0, 0x0000, 0x0000,
];
#[allow(dead_code)] // каталог WP14.2; см. DISK выше
pub static SPEAKER: [u16; 16] = [
    0x0000, 0x0000, 0x0000, 0x0000, 0x0124, 0x0334, 0x7F12, 0x7F12,
    0x7F12, 0x7F12, 0x0334, 0x0024, 0x0000, 0x0000, 0x0000, 0x0000,
];

/// Рисует иконку одним цветом; set_pixel сам отсекает выход за поверхность.
pub fn draw(s: &mut Surface, x: usize, y: usize, icon: &[u16; 16], rgb: u32) {
    for (row, &bits) in icon.iter().enumerate() {
        for col in 0..16usize {
            if bits & (0x8000 >> col) != 0 {
                s.set_pixel(x + col, y + row, rgb);
            }
        }
    }
}

/// Иконка по заголовку окна / пункту меню.
pub fn for_title(title: &str) -> &'static [u16; 16] {
    match title {
        "console" => &TERMINAL,
        "notes" => &NOTE,
        "paint" => &BRUSH,
        "files" => &FOLDER,
        "sysinfo" => &GAUGE,
        "settings" => &GEAR,
        "shutdown" => &POWER,
        _ => &FILE,
    }
}

/// WP14.2: значок записи корня на рабочем столе. Вид записи задаёт
/// `deskicons` (0 = файл, 1 = каталог, 2 = .elf, 3 = .txt); каталог,
/// программа и текст обязаны различаться силуэтом, а не только подписью:
/// каталог — папка, .elf — терминал (программа), .txt — заметка,
/// остальной файл — лист.
pub fn for_desk_kind(kind: u8) -> &'static [u16; 16] {
    match kind {
        1 => &FOLDER,
        2 => &TERMINAL,
        3 => &NOTE,
        _ => &FILE,
    }
}

/// WP14.2: все битмапы, подключённые к столу, лаунчеру, Пульту, панели и
/// заголовкам окон. DISK/SPEAKER сюда не входят: они лежат в каталоге без
/// поверхности (полный каталог Files/приложений/состояний карточка
/// откладывает), и подключать их «для количества» нельзя.
pub const USED: &[(&str, &[u16; 16])] = &[
    ("folder", &FOLDER),
    ("file", &FILE),
    ("terminal", &TERMINAL),
    ("note", &NOTE),
    ("launcher", &LAUNCHER),
    ("brush", &BRUSH),
    ("gauge", &GAUGE),
    ("gear", &GEAR),
    ("power", &POWER),
];

/// WP14.2: каждый используемый битмап непуст, все попарно различны, а
/// подключения стол/заголовки ведут на ожидаемые силуэты. Проверка —
/// чистая арифметика над статиками, поверхности не трогает; тот же код
/// гоняет хост-тест `tools/wp142_icons_test.rs`.
pub fn self_test() -> Result<(), &'static str> {
    for (i, (name, icon)) in USED.iter().enumerate() {
        if icon.iter().all(|&row| row == 0) {
            return Err("used icon bitmap is empty");
        }
        for (other_name, other) in &USED[i + 1..] {
            if name == other_name || icon == other {
                return Err("used icon bitmaps are not pairwise distinct");
            }
        }
    }
    // Стол: dir/txt/elf/прочий файл — четыре разных силуэта.
    let desk = [for_desk_kind(0), for_desk_kind(1), for_desk_kind(2), for_desk_kind(3)];
    let want = [&FILE, &FOLDER, &TERMINAL, &NOTE];
    for i in 0..desk.len() {
        if !core::ptr::eq(desk[i], want[i]) {
            return Err("desk kind icon mapping");
        }
        for j in i + 1..desk.len() {
            if desk[i] == desk[j] {
                return Err("desk kind icons are not distinct");
            }
        }
    }
    // Заголовки/лаунчер/панель: Files — папка, а не лист; неизвестное
    // окно — лист.
    let titles = [
        ("console", &TERMINAL),
        ("notes", &NOTE),
        ("paint", &BRUSH),
        ("files", &FOLDER),
        ("sysinfo", &GAUGE),
        ("settings", &GEAR),
        ("shutdown", &POWER),
        ("unknown-window", &FILE),
    ];
    for (title, want) in titles {
        if !core::ptr::eq(for_title(title), want) {
            return Err("title icon mapping");
        }
    }
    Ok(())
}
