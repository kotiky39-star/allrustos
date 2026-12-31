//! Текстовая консоль поверх GOP-фреймбуфера.
//!
//! * сетка ячеек 8x16; копия ячеек хранится в .bss, чтобы стирать курсор
//!   и перерисовывать символы без чтения фреймбуфера;
//! * прокрутка — сдвиг пикселей фреймбуфера (memmove) + сдвиг ячеек;
//! * ANSI/VT100: SGR (16, 256 и 24-битные цвета, жирный, инверсия),
//!   перемещение курсора (A B C D E F G H f d), очистка экрана/строки (J K X),
//!   сохранение/восстановление позиции (s u, ESC 7/8), показ/скрытие курсора (?25h/l);
//! * мигающий курсор-подчёркивание (мигание — задача ядра `cursord`);
//! * верхняя строка экрана — строка состояния (обновляет задача `statusd`).
//!
//! Весь вывод дублируется в COM1.

use core::fmt::{self, Write};

use crate::font::{self, GLYPH_HEIGHT, GLYPH_WIDTH};
use crate::framebuffer::{self, Framebuffer};
use crate::gfx::Surface;
use crate::window::{self, WindowId, TITLE_H};
use crate::serial;
use crate::sync::{SpinLock, StaticCell};

#[path = "console/utf8.rs"]
mod utf8;
use utf8::{Decode, Decoder};

const MAX_COLS: usize = 256;
const MAX_ROWS: usize = 128;
const STATUS_ROWS: usize = 1;
const TAB_WIDTH: usize = 8;

/// Цвет текста по умолчанию.
pub const DEFAULT_FG: u32 = 0xD0D0D0;
/// Цвет фона по умолчанию.
pub const DEFAULT_BG: u32 = 0x0C0F16;
const BOLD_DEFAULT_FG: u32 = 0xFFFFFF;
const STATUS_FG: u32 = 0x0C0F16;
const STATUS_BG: u32 = 0x4FA3D9;

/// 16 базовых цветов ANSI (0-7 обычные, 8-15 яркие).
const PALETTE: [u32; 16] = [
    0x000000, 0xCD3131, 0x0DBC79, 0xE5E510, 0x2472C8, 0xBC3FBC, 0x11A8CD, 0xE5E5E5, 0x666666, 0xF14C4C,
    0x23D18B, 0xF5F543, 0x3B8EEA, 0xD670D6, 0x29B8DB, 0xFFFFFF,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    Default,
    Indexed(u8),
    Rgb(u32),
}

#[derive(Clone, Copy)]
struct Cell {
    ch: char,
    fg: u32,
    bg: u32,
}

// Storing scalars uses the former padding: unchanged .bss size per cell.
const _: () = assert!(core::mem::size_of::<Cell>() == 12);

const BLANK: Cell = Cell { ch: ' ', fg: DEFAULT_FG, bg: DEFAULT_BG };

/// Буфер ячеек (нули -> .bss; заполняется при init).
static CELLS: StaticCell<[Cell; MAX_COLS * MAX_ROWS]> =
    StaticCell::new([Cell { ch: '\0', fg: 0, bg: 0 }; MAX_COLS * MAX_ROWS]);
/// B7: кольцевой буфер завершённых строк (scrollback). Фиксированный .bss,
/// чтобы не аллоцировать под спинлоком с запрещёнными IRQ.
const HIST_LINES: usize = 256;
static HIST: StaticCell<[Cell; MAX_COLS * HIST_LINES]> =
    StaticCell::new([Cell { ch: '\0', fg: 0, bg: 0 }; MAX_COLS * HIST_LINES]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    Escape,
    Csi,
}

/// Состояние консоли.
pub struct Console {
    target: DrawTarget,
    cells: *mut Cell,
    cols: usize,
    rows: usize,
    top: usize,
    x: usize,
    y: usize,
    fg: Color,
    bg: Color,
    bold: bool,
    reverse: bool,
    state: State,
    params: [u32; 16],
    nparams: usize,
    private: bool,
    saved: (usize, usize),
    cursor_enabled: bool,
    cursor_drawn: bool,
    blink_on: bool,
    utf8: Decoder,
    /// B7: указатель на кольцевой буфер истории.
    hist: *mut Cell,
    hist_head: usize,
    hist_len: usize,
    /// B7: 0 = живой вывод, N = просмотр на N строк назад.
    view: usize,
    /// E6: строк вытеснено сужением окна и ещё не возвращено.
    pending: usize,
    }

// SAFETY: Console живёт только внутри SpinLock; `cells` указывает на статический буфер.
unsafe impl Send for Console {}

static CONSOLE: SpinLock<Option<Console>> = SpinLock::new("console", None);

fn indexed_rgb(index: u8) -> u32 {
    match index {
        0..=15 => PALETTE[index as usize],
        16..=231 => {
            let i = u32::from(index - 16);
            let level = |v: u32| if v == 0 { 0 } else { 55 + v * 40 };
            (level(i / 36) << 16) | (level(i / 6 % 6) << 8) | level(i % 6)
        }
        _ => {
            let g = 8 + 10 * u32::from(index - 232);
            (g << 16) | (g << 8) | g
        }
    }
}

impl Console {
    fn new(target: DrawTarget) -> Self {
        let cols = (target.width() / GLYPH_WIDTH).min(MAX_COLS);
        // C1d-2a: верх окна занят заголовком (рисует композитор), контент
        // консоли сдвинут на TITLE_H. erase/clear/scroll наследуют self.top,
        // поэтому правятся только эти два числа. X-рамки нет (см. план 2a).
        let rows = ((target.height() - TITLE_H) / GLYPH_HEIGHT).min(MAX_ROWS).max(1);
        Console {
            target,
            cells: CELLS.get() as *mut Cell,
            cols,
            rows,
            top: TITLE_H,
            x: 0,
            y: 0,
            fg: Color::Default,
            bg: Color::Default,
            bold: false,
            reverse: false,
            state: State::Normal,
            params: [0; 16],
            nparams: 0,
            private: false,
            saved: (0, 0),
            cursor_enabled: true,
            cursor_drawn: false,
            blink_on: true,
            utf8: Decoder::new(),
            hist: HIST.get() as *mut Cell,
            hist_head: 0,
            hist_len: 0,
            view: 0,
            pending: 0,
            }
    }

    fn cell(&self, x: usize, y: usize) -> Cell {
        // SAFETY: x < cols <= MAX_COLS, y < rows <= MAX_ROWS — индекс внутри статического буфера;
        // доступ сериализован замком консоли.
        unsafe { *self.cells.add(y * MAX_COLS + x) }
    }

    fn set_cell(&mut self, x: usize, y: usize, cell: Cell) {
        // SAFETY: см. `cell`.
        unsafe { *self.cells.add(y * MAX_COLS + x) = cell };
    }

    fn resolve(&self, color: Color, foreground: bool) -> u32 {
        match color {
            Color::Default if foreground => {
                if self.bold {
                    BOLD_DEFAULT_FG
                } else {
                    DEFAULT_FG
                }
            }
            Color::Default => DEFAULT_BG,
            Color::Indexed(i) if foreground && self.bold && i < 8 => indexed_rgb(i + 8),
            Color::Indexed(i) => indexed_rgb(i),
            Color::Rgb(v) => v,
        }
    }

    fn colors(&self) -> (u32, u32) {
        let fg = self.resolve(self.fg, true);
        let bg = self.resolve(self.bg, false);
        if self.reverse { (bg, fg) } else { (fg, bg) }
    }

    fn draw_cell(&mut self, x: usize, y: usize) {
        let c = self.cell(x, y);
        // B7: при просмотре истории живой вывод в поверхность не идёт.
        if self.view == 0 {
            self.target.draw_glyph(x * GLYPH_WIDTH, self.top + y * GLYPH_HEIGHT, font::glyph_char(c.ch), c.fg, c.bg);
        }
    }

    fn hide_cursor(&mut self) {
        if self.cursor_drawn {
            if self.x < self.cols {
                self.draw_cell(self.x, self.y);
            }
            self.cursor_drawn = false;
        }
    }

    fn show_cursor(&mut self) {
        if self.cursor_enabled && self.blink_on && self.x < self.cols && !self.cursor_drawn && self.view == 0 {
            let fg = self.cell(self.x, self.y).fg;
            let px = self.x * GLYPH_WIDTH;
            let py = self.top + self.y * GLYPH_HEIGHT + GLYPH_HEIGHT - 2;
            self.target.fill_rect(px, py, GLYPH_WIDTH, 2, fg);
            self.cursor_drawn = true;
        }
    }

    /// Стирает ячейки линейного диапазона [from, to) текущим цветом фона.
    fn erase(&mut self, from: usize, to: usize) {
        let (_, bg) = self.colors();
        for pos in from..to.min(self.cols * self.rows) {
            let (x, y) = (pos % self.cols, pos / self.cols);
            self.set_cell(x, y, Cell { ch: ' ', fg: DEFAULT_FG, bg });
            self.draw_cell(x, y);
        }
    }

    fn clear_screen(&mut self) {
        let (_, bg) = self.colors();
        for y in 0..self.rows {
            for x in 0..self.cols {
                self.set_cell(x, y, Cell { ch: ' ', fg: DEFAULT_FG, bg });
            }
        }
        if self.view == 0 {
            self.target.fill_rect(0, self.top, self.target.width(), self.target.height() - self.top, bg);
        }
    }

    fn scroll(&mut self) {
        let height = self.rows * GLYPH_HEIGHT;
        if self.view == 0 {
            self.target.scroll_up(self.top, height, GLYPH_HEIGHT);
        }
        // SAFETY: обе области внутри статического буфера ячеек; ptr::copy допускает перекрытие.
        unsafe {
            core::ptr::copy(self.cells.add(MAX_COLS), self.cells, (self.rows - 1) * MAX_COLS);
        }
        let (_, bg) = self.colors();
        let last = self.rows - 1;
        for x in 0..MAX_COLS {
            self.set_cell(x, last, Cell { ch: ' ', fg: DEFAULT_FG, bg });
        }
        if self.view == 0 {
            self.target.fill_rect(0, self.top + last * GLYPH_HEIGHT, self.target.width(), GLYPH_HEIGHT, bg);
        }
    }

    fn newline(&mut self) {
        self.commit_line(self.y);
        self.x = 0;
        if self.y + 1 >= self.rows {
            self.scroll();
        } else {
            self.y += 1;
        }
    }

    /// B7: завершённая строка уходит в кольцевой буфер истории.
    fn commit_line(&mut self, row: usize) {
        let full = self.hist_len == HIST_LINES;
        let slot = if full { self.hist_head } else { (self.hist_head + self.hist_len) % HIST_LINES };
        for x in 0..MAX_COLS {
            // E6: снапшот всей строки (MAX_COLS): сужение окна не должно
            // необратимо обрезать строку в истории.
            // SAFETY: row < rows <= MAX_ROWS, x < MAX_COLS — внутри буфера ячеек.
            let c = unsafe { *self.cells.add(row * MAX_COLS + x) };
            // SAFETY: slot < HIST_LINES, x < MAX_COLS — внутри статического буфера.
            unsafe { *self.hist.add(slot * MAX_COLS + x) = c };
        }
        if full {
            self.hist_head = (self.hist_head + 1) % HIST_LINES;
            if self.view > 0 { self.view -= 1; }
        } else {
            self.hist_len += 1;
        }
        // Новый вывод не дёргает просмотр: якорь истории сдвигается вместе с буфером.
        if self.view > 0 {
            self.view += 1;
            let max = self.hist_len.saturating_sub(self.rows);
            if self.view > max { self.view = max; }
        }
    }
    /// B7: полная перерисовка окна из истории (view > 0).
    fn paint_view(&mut self) {
        let rows = self.rows;
        let total = self.hist_len;
        let first = total.saturating_sub(self.view.saturating_add(rows));
        self.target.fill_rect(0, self.top, self.target.width(), rows * GLYPH_HEIGHT, DEFAULT_BG);
        for r in 0..rows {
            let idx = first + r;
            if idx >= total { break; }
            let slot = (self.hist_head + idx) % HIST_LINES;
            for x in 0..self.cols {
                // SAFETY: slot < HIST_LINES, x < cols <= MAX_COLS.
                let c = unsafe { *self.hist.add(slot * MAX_COLS + x) };
                if c.ch != ' ' || c.bg != DEFAULT_BG {
                    self.target.draw_glyph(x * GLYPH_WIDTH, self.top + r * GLYPH_HEIGHT, font::glyph_char(c.ch), c.fg, c.bg);
                }
            }
        }
    }
    /// B7: возврат к живому выводу — перерисовка из cells.
    fn repaint_live(&mut self) {
        self.target.fill_rect(0, self.top, self.target.width(), self.rows * GLYPH_HEIGHT, DEFAULT_BG);
        for y in 0..self.rows {
            for x in 0..self.cols {
                let c = self.cell(x, y);
                if c.ch != ' ' || c.bg != DEFAULT_BG {
                    self.target.draw_glyph(x * GLYPH_WIDTH, self.top + y * GLYPH_HEIGHT, font::glyph_char(c.ch), c.fg, c.bg);
                }
            }
        }
    }
    fn put(&mut self, ch: char) {
        if self.x >= self.cols {
            self.newline();
        }
        let (fg, bg) = self.colors();
        self.set_cell(self.x, self.y, Cell { ch, fg, bg });
        self.draw_cell(self.x, self.y);
        self.x += 1;
    }

    fn param(&self, index: usize, default: u32) -> u32 {
        if index < self.nparams && self.params[index] != 0 { self.params[index] } else { default }
    }

    fn raw_param(&self, index: usize) -> u32 {
        if index < self.nparams { self.params[index] } else { 0 }
    }

    fn sgr(&mut self) {
        let count = self.nparams.max(1);
        let mut i = 0;
        while i < count {
            let p = self.raw_param(i);
            match p {
                0 => {
                    self.fg = Color::Default;
                    self.bg = Color::Default;
                    self.bold = false;
                    self.reverse = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                7 => self.reverse = true,
                27 => self.reverse = false,
                30..=37 => self.fg = Color::Indexed((p - 30) as u8),
                39 => self.fg = Color::Default,
                40..=47 => self.bg = Color::Indexed((p - 40) as u8),
                49 => self.bg = Color::Default,
                90..=97 => self.fg = Color::Indexed((p - 90 + 8) as u8),
                100..=107 => self.bg = Color::Indexed((p - 100 + 8) as u8),
                38 | 48 => {
                    let color = match self.raw_param(i + 1) {
                        5 => {
                            let c = Color::Indexed(self.raw_param(i + 2).min(255) as u8);
                            i += 2;
                            Some(c)
                        }
                        2 => {
                            let r = self.raw_param(i + 2).min(255);
                            let g = self.raw_param(i + 3).min(255);
                            let b = self.raw_param(i + 4).min(255);
                            i += 4;
                            Some(Color::Rgb((r << 16) | (g << 8) | b))
                        }
                        _ => None,
                    };
                    if let Some(c) = color {
                        if p == 38 {
                            self.fg = c;
                        } else {
                            self.bg = c;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    fn csi(&mut self, final_byte: u8) {
        if self.x >= self.cols && matches!(final_byte, b'A' | b'B' | b'C' | b'D' | b'K') {
            self.x = self.cols - 1;
        }
        let n = self.param(0, 1) as usize;
        match final_byte {
            b'A' => self.y = self.y.saturating_sub(n),
            b'B' => self.y = (self.y + n).min(self.rows - 1),
            b'C' => self.x = (self.x + n).min(self.cols - 1),
            b'D' => self.x = self.x.saturating_sub(n),
            b'E' => {
                self.x = 0;
                self.y = (self.y + n).min(self.rows - 1);
            }
            b'F' => {
                self.x = 0;
                self.y = self.y.saturating_sub(n);
            }
            b'G' => self.x = (n - 1).min(self.cols - 1),
            b'd' => self.y = (n - 1).min(self.rows - 1),
            b'H' | b'f' => {
                self.y = (self.param(0, 1) as usize - 1).min(self.rows - 1);
                self.x = (self.param(1, 1) as usize - 1).min(self.cols - 1);
            }
            b'J' => {
                let cursor = self.y * self.cols + self.x.min(self.cols);
                match self.raw_param(0) {
                    0 => self.erase(cursor, self.cols * self.rows),
                    1 => self.erase(0, cursor + 1),
                    _ => self.clear_screen(),
                }
            }
            b'K' => {
                let start = self.y * self.cols;
                let cursor = start + self.x;
                match self.raw_param(0) {
                    0 => self.erase(cursor, start + self.cols),
                    1 => self.erase(start, cursor + 1),
                    _ => self.erase(start, start + self.cols),
                }
            }
            b'X' => {
                let cursor = self.y * self.cols + self.x;
                let end = (cursor + n).min(self.y * self.cols + self.cols);
                self.erase(cursor, end);
            }
            b'm' => self.sgr(),
            b's' => self.saved = (self.x, self.y),
            b'u' => (self.x, self.y) = self.saved,
            b'h' | b'l' if self.private && self.raw_param(0) == 25 => self.cursor_enabled = final_byte == b'h',
            _ => {}
        }
    }

    fn write_byte(&mut self, b: u8) {
        match self.state {
            State::Normal => {
                let c = loop {
                    match self.utf8.push(b) {
                        Decode::Pending => return,
                        Decode::Scalar(c) => break c,
                        Decode::Invalid => break '\u{FFFD}',
                        // A bad continuation does not consume an ASCII control
                        // or the first byte of a new character. The decoder
                        // has reset, so the same byte can only retry once.
                        Decode::Reprocess => self.put('\u{FFFD}'),
                    }
                };
                match c {
                    '\u{1B}' => self.state = State::Escape,
                    '\n' => self.newline(),
                    '\r' => self.x = 0,
                    '\u{08}' => {
                        if self.x >= self.cols {
                            self.x = self.cols - 1;
                        }
                        self.x = self.x.saturating_sub(1);
                    }
                    '\t' => {
                        let next = ((self.x / TAB_WIDTH) + 1) * TAB_WIDTH;
                        while self.x < next.min(self.cols) {
                            self.put(' ');
                        }
                    }
                    ' '..='~' | '\u{80}'..='\u{10FFFF}' => self.put(c),
                    _ => {}
                }
            }
            State::Escape => match b {
                b'[' => {
                    self.state = State::Csi;
                    self.params = [0; 16];
                    self.nparams = 0;
                    self.private = false;
                }
                b'7' => {
                    self.saved = (self.x, self.y);
                    self.state = State::Normal;
                }
                b'8' => {
                    (self.x, self.y) = self.saved;
                    self.state = State::Normal;
                }
                b'c' => {
                    self.fg = Color::Default;
                    self.bg = Color::Default;
                    self.bold = false;
                    self.reverse = false;
                    self.clear_screen();
                    self.x = 0;
                    self.y = 0;
                    self.state = State::Normal;
                }
                _ => self.state = State::Normal,
            },
            State::Csi => match b {
                b'0'..=b'9' => {
                    if self.nparams == 0 {
                        self.nparams = 1;
                    }
                    let slot = &mut self.params[self.nparams - 1];
                    *slot = (*slot * 10 + u32::from(b - b'0')).min(9999);
                }
                b';' => {
                    if self.nparams == 0 {
                        self.nparams = 1;
                    }
                    if self.nparams < self.params.len() {
                        self.nparams += 1;
                    }
                }
                b'?' => self.private = true,
                0x40..=0x7E => {
                    self.csi(b);
                    self.state = State::Normal;
                }
                _ => {}
            },
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.hide_cursor();
        for &b in bytes {
            self.write_byte(b);
        }
        self.blink_on = true;
        self.show_cursor();
    }

}

/// Создаёт консоль поверх фреймбуфера. Возвращает false, если фреймбуфера нет.
pub fn init() -> bool {
    let Some(fb) = framebuffer::get() else { return false };
    let fmt = crate::gfx::PixelFormat::from_device_bgr(fb.is_bgr());
    // Консоль — окно меньшего размера, чтобы вокруг проявились обои (C1c).
    // Поля и резерв под таскбар; ширина округляется вниз до кратных 8,
    // высота — до кратных 16, чтобы поверхность окна целиком покрыта
    // ячейками (иначе внутри окна были бы чёрные полосы-нули поверх обоев).
    const SIDE: usize = 80;
    const TOP: usize = 40;
    const BOTTOM_GAP: usize = 24;
    const TASKBAR: usize = 48;
    let cw = (fb.width().saturating_sub(2 * SIDE)) & !7;
    let avail_h = fb.height().saturating_sub(TOP + BOTTOM_GAP + TASKBAR);
    // C1d-2a: ch подбираем так, чтобы (ch - TITLE_H) делилось на 16 —
    // иначе снизу окна осталась бы незакрашенная полоса (surface = 0 = чёрн.).
    let ch = ((avail_h.saturating_sub(TITLE_H)) & !15) + TITLE_H;
    let cx = ((fb.width().saturating_sub(cw)) / 2) as i32;
    let cy = TOP as i32;
    let Some(win) = window::create("console", cx, cy, cw, ch, fmt) else {
        return false;
    };
    // C1d-2a: консоль — активное окно с момента загрузки. Без этого заголовок
    // рисовался бы в неактивном цвете (PANEL) до первого raise-on-click, который
    // появится только в C2. raise_and_focus не трогает window.rs, только вызывает
    // существующий API; generation растёт — композитор пересоберёт первый кадр.
    window::raise_and_focus(win);
    // cols/rows в Console::new пересчитаются из размеров окна автоматически.
    // ВНИМАНИЕ (C4): при ресайзе окна cols/rows устареют — ресайз обязан
    // пересчитать сетку; сейчас окно статично до хэндовера.
    // SAFETY: HIST — статический буфер, заполняется один раз до старта задач.
    unsafe {
        let h = HIST.get() as *mut Cell;
        for i in 0..MAX_COLS * HIST_LINES { *h.add(i) = BLANK; }
    }
    let mut console = Console::new(DrawTarget::new(win, Some(fb), (cx, cy)));
    for y in 0..MAX_ROWS {
        for x in 0..MAX_COLS {
            console.set_cell(x, y, BLANK);
        }
    }
    console.clear_screen();
    // Слой состояния: аллоцируем и заливаем фоном (текст придёт от statusd
    // после старта композитора). При OOM слоя просто не будет — окно работает.
    if let Some(mut sb) = Surface::new(fb.width(), GLYPH_HEIGHT * STATUS_ROWS, fmt) {
        paint_status(&mut sb, "", "");
        *STATUS_SURFACE.lock() = Some(sb);
    }
    *CONSOLE.lock() = Some(console);
    true
}

/// Писатель, выводящий одновременно в консоль и в COM1.
struct Writer<'a> {
    console: Option<&'a mut Console>,
}

impl Write for Writer<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Замок serial уже взят в print_fmt на весь формат.
        serial::write_bytes_locked(s.as_bytes());
        if let Some(console) = self.console.as_deref_mut() {
            console.write_bytes(s.as_bytes());
        }
        Ok(())
    }
}

/// Форматированный вывод (используется макросами `print!`/`println!`).
///
/// `CONSOLE` и замок serial держатся на весь формат (порядок
/// `console -> serial`): если serial отпускать между кусками `write_str`,
/// строка другого CPU (`serial_println!`) вклинивается между полями этой,
/// и наоборот. Без аллокаций — безопасно до кучи и на пути паники.
pub fn print_fmt(args: fmt::Arguments) {
    let mut guard = CONSOLE.lock();
    let _serial = serial::lock();
    let mut writer = Writer { console: guard.as_mut() };
    let _ = writer.write_fmt(args);
}

/// Выводит сырые байты (например, из системного вызова write).
pub fn write_bytes(bytes: &[u8]) {
    // Как в print_fmt, держим CONSOLE и serial до конца записи в COM1.
    // Иначе write с другого CPU может попасть между полями одной строки
    // оболочки.
    let mut guard = CONSOLE.lock();
    let _serial = serial::lock();
    serial::write_bytes_locked(bytes);
    if let Some(console) = guard.as_mut() {
        console.write_bytes(bytes);
    }
}

/// Очищает текстовую область и ставит курсор в начало.
pub fn clear() {
    if let Some(c) = CONSOLE.lock().as_mut() {
        c.hide_cursor();
        c.utf8 = Decoder::new();
        c.clear_screen();
        c.x = 0;
        c.y = 0;
        c.show_cursor();
    }
    serial::write_str("\x1b[2J\x1b[H");
}

/// Переключает фазу мигания курсора.
pub fn blink() {
    if let Some(c) = CONSOLE.lock().as_mut()
        && c.cursor_enabled
    {
        if c.blink_on {
            c.hide_cursor();
            c.blink_on = false;
        } else {
            c.blink_on = true;
            c.show_cursor();
        }
    }
}

/// Обновляет строку состояния.
/// Глобальный слой строки состояния (C1d-1): композитор blit-ит его поверх
/// всех окон на (0,0), поэтому статус не ездит при перемещении окна консоли.
/// До хэндовера (лог загрузки) слой невидим — это осознанная деградация:
/// в B4 статус был виден в логе лишь побочно, рисуясь в то же окно, что текст.
static STATUS_SURFACE: SpinLock<Option<Surface>> = SpinLock::new("status_bar", None);

/// Рисует строку состояния в поверхность (высота GLYPH_HEIGHT * STATUS_ROWS).
fn paint_status(surface: &mut Surface, left: &str, right: &str) {
    let width = surface.width();
    surface.fill_rect(0, 0, width, GLYPH_HEIGHT * STATUS_ROWS, STATUS_BG);
    let cols = width / GLYPH_WIDTH;
    for (i, c) in left.chars().take(cols.saturating_sub(2)).enumerate() {
        surface.draw_glyph((i + 1) * GLYPH_WIDTH, 0, font::glyph_char(c), STATUS_FG, STATUS_BG);
    }
    let start = cols.saturating_sub(right.chars().count() + 1);
    for (i, c) in right.chars().take(cols).enumerate() {
        if start + i < cols {
            surface.draw_glyph((start + i) * GLYPH_WIDTH, 0, font::glyph_char(c), STATUS_FG, STATUS_BG);
        }
    }
}

/// Доступ композитора к слою состояния (замок держится на время blit).
pub fn with_status_surface<R>(f: impl FnOnce(&Surface) -> R) -> Option<R> {
    STATUS_SURFACE.lock().as_ref().map(f)
}

/// Обновляет глобальную строку состояния (вызывает `statusd`).
pub fn set_status(left: &str, right: &str) {
    if let Some(s) = STATUS_SURFACE.lock().as_mut() {
        paint_status(s, left, right);
    }
}

/// B7: прокрутка scrollback колесом над консолью (delta > 0 = назад).
/// Замки: CONSOLE -> WINDOWS (штатный порядок), вызывающий WINDOWS не держит.
pub fn scroll_view(delta: i32) {
    let mut guard = CONSOLE.lock();
    let Some(c) = guard.as_mut() else { return };
    let max = c.hist_len.saturating_sub(c.rows) as i32;
    let nv = (c.view as i32 + delta).clamp(0, max) as usize;
    if nv == c.view { return; }
    c.view = nv;
    if nv > 0 {
        c.cursor_drawn = false;
        c.paint_view();
    } else {
        c.repaint_live();
        c.show_cursor();
    }
}
/// Размер текстовой области (колонки, строки).
pub fn size() -> (usize, usize) {
    CONSOLE.lock().as_ref().map(|c| (c.cols, c.rows)).unwrap_or((80, 25))
}

/// C1: текущее смещение просмотра истории (0 = живой вывод).
pub fn view_offset() -> usize {
    CONSOLE.lock().as_ref().map(|c| c.view).unwrap_or(0)
}

/// C1: сброс просмотра к живому выводу (вызывается при начале ввода).
/// Возвращает true, если view был > 0 и сброшен.
pub fn reset_view_if_scrolled() -> bool {
    let mut guard = CONSOLE.lock();
    let Some(c) = guard.as_mut() else { return false };
    if c.view == 0 { return false; }
    c.view = 0;
    c.repaint_live();
    c.show_cursor();
    true
}

/// Принудительно освобождает замок консоли (путь паники/фатального исключения).
///
/// # Safety
/// Владелец замка больше не продолжит работу.
pub unsafe fn force_unlock() {
    // SAFETY: инвариант функции.
    unsafe { CONSOLE.force_unlock() };
}

/// Куда рисует консоль: её окно в реестре [`crate::window`] (истина для
/// композитора) плюс зеркало во фреймбуфер — только до старта композитора,
/// чтобы лог загрузки оставался прогрессивным. После
/// [`crate::console::handoff_to_compositor`] зеркало выключается, и
/// фреймбуфер пишет исключительно композитор.
///
/// Каждая запись повышает генерацию реестра (через `with_window_mut`),
/// поэтому композитор пересобирает кадр при любом выводе в консоль.
pub struct DrawTarget {
    win: WindowId,
    mirror: Option<&'static Framebuffer>,
    /// Смещение окна на экране: зеркало рисует во фреймбуфер в координатах
    /// экрана, а консоль — в координатах окна, поэтому при дублировании
    /// прибавляем (cx, cy). Валиден только до хэндовера (окно статично).
    offset: (i32, i32),
}

impl DrawTarget {
    fn new(win: WindowId, mirror: Option<&'static Framebuffer>, offset: (i32, i32)) -> Self {
        DrawTarget { win, mirror, offset }
    }

    fn width(&self) -> usize {
        window::with_window(self.win, |w| w.w).unwrap_or(0)
    }

    fn height(&self) -> usize {
        window::with_window(self.win, |w| w.h).unwrap_or(0)
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, rgb: u32) {
        window::with_window_mut(self.win, |win| win.surface.fill_rect(x, y, w, h, rgb));
        if let Some(fb) = self.mirror {
            let (ox, oy) = self.offset;
            fb.fill_rect((x as i32 + ox).max(0) as usize, (y as i32 + oy).max(0) as usize, w, h, rgb);
        }
    }

    fn draw_glyph(&mut self, x: usize, y: usize, glyph: &[u8; 16], fg: u32, bg: u32) {
        window::with_window_mut(self.win, |win| win.surface.draw_glyph(x, y, glyph, fg, bg));
        if let Some(fb) = self.mirror {
            let (ox, oy) = self.offset;
            fb.draw_glyph((x as i32 + ox).max(0) as usize, (y as i32 + oy).max(0) as usize, glyph, fg, bg);
        }
    }

    fn scroll_up(&mut self, top: usize, height: usize, lines: usize) {
        window::with_window_mut(self.win, |win| win.surface.scroll_up(top, height, lines));
        if let Some(fb) = self.mirror {
            let oy = self.offset.1;
            fb.scroll_up((top as i32 + oy).max(0) as usize, height, lines);
        }
    }
}

/// Хэндовер фреймбуфера: консоль перестаёт писать в него напрямую.
pub fn handoff_to_compositor() {
    if let Some(c) = CONSOLE.lock().as_mut() {
        c.target.mirror = None;
    }
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::console::print_fmt(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::console::print_fmt(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::console::print_fmt(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Строка журнала загрузки «[ OK ]».
#[macro_export]
macro_rules! log_ok {
    ($($arg:tt)*) => {
        $crate::console::print_fmt(format_args!("\x1b[32m[ OK ]\x1b[0m {}\n", format_args!($($arg)*)))
    };
}

/// Строка журнала «[WARN]».
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::console::print_fmt(format_args!("\x1b[33m[WARN]\x1b[0m {}\n", format_args!($($arg)*)))
    };
}

/// Строка журнала «[INFO]».
#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::console::print_fmt(format_args!("\x1b[36m[INFO]\x1b[0m {}\n", format_args!($($arg)*)))
    };
}

/// E6: пересчёт сетки под новый размер окна БЕЗ потери текста.
/// Ширина: шаг строки фиксирован MAX_COLS, поэтому колонки правее окна
/// остаются в буфере и возвращаются при росте (раньше они стирались).
/// Высота: вытесненные строки уходят в scrollback и подтягиваются
/// обратно при увеличении окна (счётчик pending).
fn regrid(c: &mut Console, w: usize, h: usize) {
    let cols = (w / GLYPH_WIDTH).clamp(1, MAX_COLS);
    let rows = (h.saturating_sub(c.top) / GLYPH_HEIGHT).clamp(1, MAX_ROWS);
    if cols == c.cols && rows == c.rows { return; }
    c.hide_cursor();
    let orow = c.rows;
    if rows < orow {
        let drop = (c.y + 1).saturating_sub(rows);
        for k in 0..drop { c.commit_line(k); }
        if drop > 0 {
            // SAFETY: обе области внутри статического буфера ячеек;
            // drop < orow, ptr::copy допускает перекрытие (сдвиг вверх).
            unsafe { core::ptr::copy(c.cells.add(drop * MAX_COLS), c.cells, (orow - drop) * MAX_COLS); }
            c.y -= drop;
            c.pending += drop;
        }
        for y in rows..orow { for x in 0..MAX_COLS { c.set_cell(x, y, BLANK); } }
    } else if rows > orow {
        let back = c.pending.min(rows - orow).min(c.hist_len);
        if back > 0 {
            // SAFETY: сдвиг вниз внутри буфера; back + orow <= rows <= MAX_ROWS.
            unsafe { core::ptr::copy(c.cells, c.cells.add(back * MAX_COLS), orow * MAX_COLS); }
            for j in 0..back {
                let idx = c.hist_len - back + j;
                let slot = (c.hist_head + idx) % HIST_LINES;
                for x in 0..MAX_COLS {
                    // SAFETY: slot < HIST_LINES, x < MAX_COLS — внутри статических буферов.
                    let cell = unsafe { *c.hist.add(slot * MAX_COLS + x) };
                    c.set_cell(x, j, cell);
                }
            }
            c.hist_len -= back;
            c.pending -= back;
            c.y += back;
        }
        for y in (orow + back)..rows { for x in 0..MAX_COLS { c.set_cell(x, y, BLANK); } }
    }
    c.cols = cols;
    c.rows = rows;
    c.x = c.x.min(cols - 1);
    c.y = c.y.min(rows - 1);
    if c.view > 0 {
        c.view = c.view.min(c.hist_len.saturating_sub(rows));
        c.paint_view();
    } else {
        c.repaint_live();
        c.show_cursor();
    }
}

/// E1: resize/maximize окна консоли. Вызывается из inputd ПОСЛЕ изменения
/// геометрии и БЕЗ удержания WINDOWS. Аллокация новой поверхности идёт вне
/// замков; затем CONSOLE -> WINDOWS (штатный порядок) внутри regrid.
/// Для чужих окон — no-op.
pub fn resize_to(id: WindowId, w: usize, h: usize) {
    let own = { CONSOLE.lock().as_ref().map(|c| c.target.win) };
    if own != Some(id) || w == 0 || h == 0 { return; }
    let Some(fb) = crate::framebuffer::get() else { return };
    let fmt = crate::gfx::PixelFormat::from_device_bgr(fb.is_bgr());
    if let Some(s) = Surface::new(w, h, fmt) {
        let _ = window::with_window_mut(id, |win| win.surface = s);
    }
    let mut g = CONSOLE.lock();
    if let Some(c) = g.as_mut() { regrid(c, w, h); }
}
