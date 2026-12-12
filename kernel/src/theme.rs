//! Палитра GUI «Орбита-2»: токены двух тем, четыре акцента, размеры.
//!
//! Источник истины — `docs/DESIGN.md` (разделы 4.1–4.4) и `cos-ui/tokens.json`;
//! вне этого модуля цветов GUI быть не должно (WP15.1). Значения токенов
//! перенесены из макета значение в значение.
//!
//! Рантайм-состояние (текущая тема, текущий акцент, производные цвета) живёт в
//! атомарных `static`: композитор читает его без замков, окно «Настройки» и
//! shell правят на лету. Поколение [`generation`] растёт при любом изменении —
//! по нему композитор понимает, что слои нужно перерисовать.
//!
//! Совместимость: старые имена [`panel`], [`text_dim`], [`error`] остаются
//! рабочими алиасами новых токенов (elevated / text_muted / danger), поэтому
//! вызывающий код не пришлось править одной строкой. `Palette`/[`set_palette`]
//! — прежний интерфейс syscall-ов SETTINGS_SET/GET: он меняет отдельные цвета
//! поверх текущей темы, тема и акцент при этом не переключаются.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

// =============================================================================
// Токены тем (docs/DESIGN.md §4.1)
// =============================================================================

/// Набор цветов одной темы. Порядок полей — как в таблице 4.1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tokens {
    /// Фон рабочего стола и фон полей ввода.
    pub bg: u32,
    /// Тело окна.
    pub surface: u32,
    /// Острова, меню, попапы, лаунчер.
    pub elevated: u32,
    /// Наведение, подложка капсулы, кассета сегментов.
    pub raised: u32,
    /// Мягкий разделитель, контур окна (контраст не нормирован).
    pub border: u32,
    /// Граница интерактивного контрола (замерена: ≥ 3:1 на bg).
    pub border_strong: u32,
    /// Основной текст.
    pub text: u32,
    /// Вторичный текст.
    pub text_muted: u32,
    /// Третичный текст, подписи.
    pub text_faint: u32,
    /// Ошибка, «закрыть», «удалить».
    pub danger: u32,
    /// Успех.
    pub success: u32,
    /// Внимание, предупреждение.
    pub warning: u32,
    /// Цвет тени.
    pub shadow: u32,
}

/// Тёмная тема «Орбита-2» — основная.
pub const DARK: Tokens = Tokens {
    bg: 0x0B0D14,
    surface: 0x141722,
    elevated: 0x1C2030,
    raised: 0x262B3D,
    border: 0x2A3044,
    border_strong: 0x676F8A,
    text: 0xE8EAF2,
    text_muted: 0xB4BACB,
    text_faint: 0x99A1B6,
    danger: 0xFF6B6B,
    success: 0x5BD98A,
    warning: 0xE8B84B,
    shadow: 0x000000,
};

/// Светлая тема.
pub const LIGHT: Tokens = Tokens {
    bg: 0xEEF1F6,
    surface: 0xFFFFFF,
    elevated: 0xFFFFFF,
    raised: 0xF1F4F9,
    border: 0xD7DDE8,
    border_strong: 0x828BA0,
    text: 0x12161F,
    text_muted: 0x4E5668,
    text_faint: 0x666E80,
    danger: 0xC0392B,
    success: 0x1B6E42,
    warning: 0x8A5A00,
    shadow: 0x1B2130,
};

/// Обои — единственный градиент в системе (§5.7): верх, середина, низ.
#[derive(Clone, Copy)]
pub struct Wallpaper {
    pub top: u32,
    pub mid: u32,
    pub bottom: u32,
    /// Мягкое пятно акцента в углу.
    pub glow: u32,
    /// Точка-звезда: рисуется целиком, собственной альфы не имеет.
    pub star: u32,
}

pub const WALLPAPER_DARK: Wallpaper = Wallpaper {
    top: 0x0B0D14,
    mid: 0x141A2C,
    bottom: 0x0B0D14,
    glow: 0x4FD1B5,
    star: 0xFFFFFF,
};

pub const WALLPAPER_LIGHT: Wallpaper = Wallpaper {
    top: 0xF7F9FD,
    mid: 0xE3E9F5,
    bottom: 0xF7F9FD,
    glow: 0x0B8570,
    star: 0x0B0D14,
};

// =============================================================================
// Акценты (docs/DESIGN.md §4.2)
// =============================================================================

/// Один акцент: базовый цвет и цвет наведения в каждой из двух тем, плюс цвет
/// текста на залитой акцентом поверхности.
#[derive(Clone, Copy)]
pub struct Accent {
    pub name: &'static str,
    pub dark: u32,
    pub dark_hover: u32,
    pub dark_on: u32,
    pub light: u32,
    pub light_hover: u32,
    pub light_on: u32,
}

/// Порядок — как в `tokens.json` → `accents`; индекс 0 («Аврора») по умолчанию.
pub const ACCENTS: [Accent; 4] = [
    Accent {
        name: "aurora",
        dark: 0x4FD1B5,
        dark_hover: 0x7BE3CD,
        dark_on: 0x06231E,
        light: 0x0B8570,
        light_hover: 0x096B5A,
        light_on: 0xFFFFFF,
    },
    Accent {
        name: "ochre",
        dark: 0xE2A33C,
        dark_hover: 0xF0BC68,
        dark_on: 0x241703,
        light: 0x8A5A00,
        light_hover: 0x6E4700,
        light_on: 0xFFFFFF,
    },
    Accent {
        name: "indigo",
        dark: 0x9AA8FF,
        dark_hover: 0xB7C1FF,
        dark_on: 0x12173A,
        light: 0x3F4FB0,
        light_hover: 0x32409A,
        light_on: 0xFFFFFF,
    },
    Accent {
        name: "magenta",
        dark: 0xF07FBE,
        dark_hover: 0xF7A3D0,
        dark_on: 0x33101F,
        light: 0xA62A6B,
        light_hover: 0x8C2259,
        light_on: 0xFFFFFF,
    },
];

pub const ACCENT_AURORA: usize = 0;
pub const ACCENT_OCHRE: usize = 1;
pub const ACCENT_INDIGO: usize = 2;
#[allow(dead_code)]
pub const ACCENT_MAGENTA: usize = 3;

pub const THEME_DARK: usize = 0;
pub const THEME_LIGHT: usize = 1;
pub const THEMES: usize = 2;

// #[allow(dead_code)] — дизайн-токены §4.3–4.4: используются при реализации WP15.4 (окно),
// WP15.5 (остров), WP15.6 (launcher) и последующих этапов. См. DESIGN.md §4.4 значения в значение.
// =============================================================================

/// Радиусы скругления, px. `PILL` означает «полукруг»: фактический радиус
/// равен половине высоты фигуры (см. [`capsule_radius`]).
#[allow(dead_code)]
pub mod radius {
    /// Флажок, подсказка, сегмент кассеты.
    pub const XS: usize = 5;
    /// Кнопка, поле, строка списка, пункт меню.
    pub const SM: usize = 8;
    /// Задача на острове, значок рабочего стола.
    pub const MD: usize = 10;
    /// Окно, лаунчер, панель настроек, меню.
    pub const LG: usize = 12;
    /// Остров панели.
    pub const XL: usize = 14;
    /// Капсула: радиус = h/2.
    pub const PILL: usize = usize::MAX;
}

/// Сетка отступов 4 px.
#[allow(dead_code)]
pub mod space {
    pub const S1: usize = 4;
    pub const S2: usize = 8;
    pub const S3: usize = 12;
    pub const S4: usize = 16;
    pub const S5: usize = 20;
    pub const S6: usize = 24;
    pub const S7: usize = 32;
    pub const S8: usize = 40;
    pub const S9: usize = 48;
    pub const S10: usize = 64;
}

/// Целевые размеры элементов, px.
#[allow(dead_code)]
pub mod size {
    /// Высота заголовка окна.
    pub const TITLE_H: usize = 40;
    /// Кнопка заголовка.
    pub const CAPTION_BTN: usize = 24;
    /// Высота капсулы кнопок заголовка.
    pub const CAPTION_GROUP: usize = 28;
    /// Отступ капсулы кнопок от правого/верхнего края окна.
    pub const CAPTION_MARGIN: usize = 6;
    /// Обводка окна.
    pub const FRAME: usize = 1;
    /// Зона захвата по краю окна (resize).
    pub const GRAB_EDGE: usize = 6;
    /// Зона захвата в углу окна (resize).
    pub const GRAB_CORNER: usize = 14;
    /// Высота острова панели.
    pub const ISLAND: usize = 48;
    /// Отступ острова от края экрана.
    pub const EDGE_MARGIN: usize = 16;
    /// Зазор между островами.
    pub const ISLAND_GAP: usize = 12;
    /// Резерв снизу экрана под острова (ISLAND + 2*EDGE_MARGIN).
    pub const ISLAND_RESERVE: usize = 80;
    /// Регулятор громкости.
    pub const PUCK: usize = 56;
    /// Плитка задачи на острове.
    pub const TASK_TILE: usize = 44;
    pub const TASK_TILE_H: usize = 40;
    /// «Луч» активного окна.
    pub const RAY_W: usize = 44;
    pub const RAY_H: usize = 3;
    /// «Луч» задачи и строки списка.
    pub const RAY_TILE_W: usize = 18;
    /// Панель быстрых настроек.
    pub const QUICK_W: usize = 340;
    /// Строка списка / меню / контрол.
    pub const ROW: usize = 32;
    /// Контрол крупный / мелкий.
    pub const CONTROL_LG: usize = 40;
    pub const CONTROL_SM: usize = 24;
    /// Иконка: базовая / в плитке / в кнопке заголовка.
    pub const ICON: usize = 20;
    pub const ICON_LG: usize = 24;
    pub const ICON_SM: usize = 16;
    /// Минимальная цель нажатия.
    pub const HIT_MIN: usize = 24;
}

/// Радиус капсулы высотой `h`.
pub const fn capsule_radius(h: usize) -> usize {
    h / 2
}

/// Альфа производной заливки (0..255) по проценту из DESIGN.md.
pub const fn alpha_of(percent: u32) -> u32 {
    percent * 255 / 100
}

/// Заливка выделения: `accent` с альфой 14 % поверх поверхности (§4.1).
pub const SELECTION_ALPHA: u32 = alpha_of(14);
/// Подложка значка приложения: 16 % (тёмная) / 12 % (светлая).
#[allow(dead_code)]
pub const ICON_CHIP_ALPHA_DARK: u32 = alpha_of(16);
#[allow(dead_code)]
pub const ICON_CHIP_ALPHA_LIGHT: u32 = alpha_of(12);
/// Активная обводка окна: `accent` 45 % поверх `border`.
pub const ACTIVE_BORDER_ALPHA: u32 = alpha_of(45);

// =============================================================================
// Константы времени (для self_test и смоука)
// =============================================================================

/// Прежние константы: значения тёмной темы по умолчанию. Оставлены, потому
/// что на них ссылается userland через `theme::TEXT`.
#[allow(dead_code)]
pub const BG: u32 = DARK.bg;
#[allow(dead_code)]
pub const PANEL: u32 = DARK.elevated;
pub const ACCENT: u32 = ACCENTS[ACCENT_AURORA].dark;
pub const ACCENT_HOVER: u32 = ACCENTS[ACCENT_AURORA].dark_hover;
#[allow(dead_code)]
pub const TEXT: u32 = DARK.text;
#[allow(dead_code)]
pub const TEXT_DIM: u32 = DARK.text_muted;
#[allow(dead_code)]
pub const ERROR: u32 = DARK.danger;
#[allow(dead_code)]
pub const BORDER: u32 = DARK.border;
pub const WHITE: u32 = 0xFFFFFF;
pub const BLACK: u32 = 0x000000;
pub const CURSOR_PALETTE: [u32; 4] = [BLACK, BLACK, BLACK, WHITE];

// =============================================================================
// Рантайм-состояние
// =============================================================================

static RT_BG: AtomicU32 = AtomicU32::new(DARK.bg);
static RT_SURFACE: AtomicU32 = AtomicU32::new(DARK.surface);
static RT_ELEVATED: AtomicU32 = AtomicU32::new(DARK.elevated);
static RT_RAISED: AtomicU32 = AtomicU32::new(DARK.raised);
static RT_BORDER: AtomicU32 = AtomicU32::new(DARK.border);
static RT_BORDER_STRONG: AtomicU32 = AtomicU32::new(DARK.border_strong);
static RT_TEXT: AtomicU32 = AtomicU32::new(DARK.text);
static RT_TEXT_MUTED: AtomicU32 = AtomicU32::new(DARK.text_muted);
static RT_TEXT_FAINT: AtomicU32 = AtomicU32::new(DARK.text_faint);
static RT_DANGER: AtomicU32 = AtomicU32::new(DARK.danger);
static RT_SUCCESS: AtomicU32 = AtomicU32::new(DARK.success);
static RT_WARNING: AtomicU32 = AtomicU32::new(DARK.warning);
static RT_SHADOW: AtomicU32 = AtomicU32::new(DARK.shadow);
/// Акцент текущей темы и его наведение (производные от ACCENT_IDX + THEME).
static RT_ACCENT: AtomicU32 = AtomicU32::new(ACCENT);
static RT_ACCENT_HOVER: AtomicU32 = AtomicU32::new(ACCENT_HOVER);
static RT_ON_ACCENT: AtomicU32 = AtomicU32::new(ACCENTS[ACCENT_AURORA].dark_on);
/// Обои текущей темы.
static RT_WP_TOP: AtomicU32 = AtomicU32::new(WALLPAPER_DARK.top);
static RT_WP_MID: AtomicU32 = AtomicU32::new(WALLPAPER_DARK.mid);
static RT_WP_BOTTOM: AtomicU32 = AtomicU32::new(WALLPAPER_DARK.bottom);
static RT_WP_GLOW: AtomicU32 = AtomicU32::new(WALLPAPER_DARK.glow);
static RT_WP_STAR: AtomicU32 = AtomicU32::new(WALLPAPER_DARK.star);

static THEME: AtomicU32 = AtomicU32::new(THEME_DARK as u32);
static ACCENT_IDX: AtomicU32 = AtomicU32::new(ACCENT_AURORA as u32);
/// Поколение палитры: растёт при любом изменении; сравнивает композитор.
static GEN: AtomicU64 = AtomicU64::new(0);

/// Индекс текущей темы.
pub fn theme() -> usize {
    THEME.load(Ordering::Relaxed) as usize
}

/// Индекс текущего акцента.
pub fn accent_index() -> usize {
    ACCENT_IDX.load(Ordering::Relaxed) as usize
}

/// Светлая ли тема сейчас.
pub fn is_light() -> bool {
    theme() == THEME_LIGHT
}

fn store_tokens(t: &Tokens) {
    RT_BG.store(t.bg, Ordering::Relaxed);
    RT_SURFACE.store(t.surface, Ordering::Relaxed);
    RT_ELEVATED.store(t.elevated, Ordering::Relaxed);
    RT_RAISED.store(t.raised, Ordering::Relaxed);
    RT_BORDER.store(t.border, Ordering::Relaxed);
    RT_BORDER_STRONG.store(t.border_strong, Ordering::Relaxed);
    RT_TEXT.store(t.text, Ordering::Relaxed);
    RT_TEXT_MUTED.store(t.text_muted, Ordering::Relaxed);
    RT_TEXT_FAINT.store(t.text_faint, Ordering::Relaxed);
    RT_DANGER.store(t.danger, Ordering::Relaxed);
    RT_SUCCESS.store(t.success, Ordering::Relaxed);
    RT_WARNING.store(t.warning, Ordering::Relaxed);
    RT_SHADOW.store(t.shadow, Ordering::Relaxed);
}

/// Пересчитать акцентные производные из (тема, акцент).
fn store_accent() {
    let a = &ACCENTS[accent_index()];
    let light = is_light();
    RT_ACCENT.store(if light { a.light } else { a.dark }, Ordering::Relaxed);
    RT_ACCENT_HOVER.store(if light { a.light_hover } else { a.dark_hover }, Ordering::Relaxed);
    RT_ON_ACCENT.store(if light { a.light_on } else { a.dark_on }, Ordering::Relaxed);
}

fn store_wallpaper() {
    let w = if is_light() { &WALLPAPER_LIGHT } else { &WALLPAPER_DARK };
    RT_WP_TOP.store(w.top, Ordering::Relaxed);
    RT_WP_MID.store(w.mid, Ordering::Relaxed);
    RT_WP_BOTTOM.store(w.bottom, Ordering::Relaxed);
    RT_WP_GLOW.store(w.glow, Ordering::Relaxed);
    RT_WP_STAR.store(w.star, Ordering::Relaxed);
}

/// Количество цветов в наборе темы (13).
pub const TOKEN_COUNT: usize = 13;

/// Массив рантайм-токенов: [bg, surface, elevated, raised, border, border_strong,
/// text, text_muted, text_faint, danger, success, warning, shadow].
pub fn tokens_array() -> [u32; TOKEN_COUNT] {
    [
        bg(), surface(), elevated(), raised(), border(), border_strong(),
        text(), text_muted(), text_faint(), danger(), success(), warning(), shadow(),
    ]
}

/// Массив токенов тёмной темы (для сравнения в self_test).
pub fn dark_array() -> [u32; TOKEN_COUNT] {
    [
        DARK.bg, DARK.surface, DARK.elevated, DARK.raised, DARK.border, DARK.border_strong,
        DARK.text, DARK.text_muted, DARK.text_faint, DARK.danger, DARK.success, DARK.warning, DARK.shadow,
    ]
}

// =============================================================================
// Доступ к текущим значениям
// =============================================================================

pub fn bg() -> u32 { RT_BG.load(Ordering::Relaxed) }
pub fn surface() -> u32 { RT_SURFACE.load(Ordering::Relaxed) }
/// Острова, меню, попапы. Прежнее имя сохранено как алиас.
pub fn elevated() -> u32 { RT_ELEVATED.load(Ordering::Relaxed) }
pub fn panel() -> u32 { RT_ELEVATED.load(Ordering::Relaxed) }
pub fn raised() -> u32 { RT_RAISED.load(Ordering::Relaxed) }
pub fn border() -> u32 { RT_BORDER.load(Ordering::Relaxed) }
pub fn border_strong() -> u32 { RT_BORDER_STRONG.load(Ordering::Relaxed) }
pub fn text() -> u32 { RT_TEXT.load(Ordering::Relaxed) }
pub fn text_muted() -> u32 { RT_TEXT_MUTED.load(Ordering::Relaxed) }
pub fn text_dim() -> u32 { RT_TEXT_MUTED.load(Ordering::Relaxed) }
pub fn text_faint() -> u32 { RT_TEXT_FAINT.load(Ordering::Relaxed) }
pub fn danger() -> u32 { RT_DANGER.load(Ordering::Relaxed) }
pub fn error() -> u32 { RT_DANGER.load(Ordering::Relaxed) }
pub fn success() -> u32 { RT_SUCCESS.load(Ordering::Relaxed) }
pub fn warning() -> u32 { RT_WARNING.load(Ordering::Relaxed) }
pub fn shadow() -> u32 { RT_SHADOW.load(Ordering::Relaxed) }
pub fn accent() -> u32 { RT_ACCENT.load(Ordering::Relaxed) }
pub fn accent_hover() -> u32 { RT_ACCENT_HOVER.load(Ordering::Relaxed) }

/// Активная обводка окна: `accent` 45 % поверх `border` (DESIGN.md §5.1).
pub fn active_border() -> u32 {
    let accent = accent();
    let border = border();
    let a = ACTIVE_BORDER_ALPHA;
    let r = (a * ((accent >> 16) & 0xFF) + (255 - a) * ((border >> 16) & 0xFF)) / 255;
    let g = (a * ((accent >> 8) & 0xFF) + (255 - a) * ((border >> 8) & 0xFF)) / 255;
    let b = (a * (accent & 0xFF) + (255 - a) * (border & 0xFF)) / 255;
    (r << 16) | (g << 8) | b
}
/// Текст на залитой акцентом поверхности.
pub fn on_accent() -> u32 { RT_ON_ACCENT.load(Ordering::Relaxed) }
pub fn wallpaper_top() -> u32 { RT_WP_TOP.load(Ordering::Relaxed) }
#[allow(dead_code)]
pub fn wallpaper_mid() -> u32 { RT_WP_MID.load(Ordering::Relaxed) }
#[allow(dead_code)]
pub fn wallpaper_bottom() -> u32 { RT_WP_BOTTOM.load(Ordering::Relaxed) }
#[allow(dead_code)]
pub fn wallpaper_glow() -> u32 { RT_WP_GLOW.load(Ordering::Relaxed) }
#[allow(dead_code)]
pub fn wallpaper_star() -> u32 { RT_WP_STAR.load(Ordering::Relaxed) }
pub fn cursor_color(i: usize) -> u32 { CURSOR_PALETTE[i.min(3)] }

/// Поколение палитры: растёт при set_palette/set_theme/set_accent.
pub fn generation() -> u64 { GEN.load(Ordering::Relaxed) }

fn bump() {
    GEN.fetch_add(1, Ordering::Relaxed);
    crate::window::bump();
}

// =============================================================================
// Переключение темы и акцента
// =============================================================================

/// Применить тему целиком (все 13 токенов + обои + акцентные производные).
pub fn set_theme(idx: usize) {
    if idx >= THEMES {
        return;
    }
    THEME.store(idx as u32, Ordering::Relaxed);
    store_tokens(if idx == THEME_LIGHT { &LIGHT } else { &DARK });
    store_accent();
    store_wallpaper();
    bump();
}

/// Применить акцент из [`ACCENTS`] (0 = «Аврора»).
pub fn set_accent(idx: usize) {
    if idx >= ACCENTS.len() {
        return;
    }
    ACCENT_IDX.store(idx as u32, Ordering::Relaxed);
    store_accent();
    bump();
}

/// Тема по имени (`dark`/`light`); `None`, если имени нет.
pub fn theme_by_name(name: &str) -> Option<usize> {
    match name {
        "dark" | "тёмная" | "темная" => Some(THEME_DARK),
        "light" | "светлая" => Some(THEME_LIGHT),
        _ => None,
    }
}

/// Акцент по имени из `tokens.json`; `None`, если имени нет.
pub fn accent_by_name(name: &str) -> Option<usize> {
    ACCENTS.iter().position(|a| a.name == name)
}

// =============================================================================
// Legacy-интерфейс syscall SETTINGS_SET/GET и окна «Настройки»
// =============================================================================

/// Прежняя 8-полевая палитра: точечная правка цветов поверх текущей темы.
#[derive(Clone, Copy)]
pub struct Palette {
    pub bg: u32,
    pub panel: u32,
    pub accent: u32,
    pub accent_hover: u32,
    pub text: u32,
    pub text_dim: u32,
    pub error: u32,
    pub border: u32,
}

pub fn palette() -> Palette {
    Palette {
        bg: bg(),
        panel: panel(),
        accent: accent(),
        accent_hover: accent_hover(),
        text: text(),
        text_dim: text_dim(),
        error: error(),
        border: border(),
    }
}

pub fn set_palette(p: Palette) {
    RT_BG.store(p.bg, Ordering::Relaxed);
    RT_ELEVATED.store(p.panel, Ordering::Relaxed);
    RT_ACCENT.store(p.accent, Ordering::Relaxed);
    RT_ACCENT_HOVER.store(p.accent_hover, Ordering::Relaxed);
    RT_TEXT.store(p.text, Ordering::Relaxed);
    RT_TEXT_MUTED.store(p.text_dim, Ordering::Relaxed);
    RT_DANGER.store(p.error, Ordering::Relaxed);
    RT_BORDER.store(p.border, Ordering::Relaxed);
    bump();
}

/// Вернуть палитру и тему к значениям по умолчанию (тёмная + «Аврора»).
#[allow(dead_code)]
pub fn reset() {
    set_theme(THEME_DARK);
    set_accent(ACCENT_AURORA);
}

// =============================================================================
// Рантайм-самотест (стиль проекта: как gfx::self_test при загрузке)
// =============================================================================

/// Проверяет, что рантайм-значения совпадают с `docs/DESIGN.md` §4.1–4.4,
/// переключение темы/акцента повышает поколение, а legacy-алиасы не
/// расходятся с новыми токенами. Вызывается при загрузке ядра.
#[allow(dead_code)]
pub fn self_test() -> Result<&'static str, &'static str> {
    // 1. По умолчанию — тёмная тема и «Аврора».
    if theme() != THEME_DARK || accent_index() != ACCENT_AURORA {
        return Err("defaults");
    }
    // 2. Все 13 токенов тёмной темы лежат в рантайме значение в значение.
    //    Токен shadow тёмной темы (#000000) легально равен нулю, поэтому
    //    отдельной проверки «не ноль» здесь нет — значения сверяются по таблице.
    let want = dark_array();
    let got = tokens_array();
    for i in 0..TOKEN_COUNT {
        if got[i] != want[i] {
            return Err("dark tokens");
        }
    }
    // 3. Алиасы не расходятся с токенами.
    if panel() != elevated() || text_dim() != text_muted() || error() != danger() {
        return Err("legacy aliases");
    }
    // 4. Акцентные производные тёмной темы.
    if accent() != ACCENTS[ACCENT_AURORA].dark
        || accent_hover() != ACCENTS[ACCENT_AURORA].dark_hover
        || on_accent() != ACCENTS[ACCENT_AURORA].dark_on
    {
        return Err("accent dark");
    }
    // 5. Переключение темы меняет токены, акцент и обои, повышает поколение.
    let g = generation();
    set_theme(THEME_LIGHT);
    if generation() == g {
        set_theme(THEME_DARK);
        return Err("theme bump");
    }
    if bg() != LIGHT.bg || accent() != ACCENTS[ACCENT_AURORA].light {
        set_theme(THEME_DARK);
        return Err("theme light values");
    }
    if wallpaper_top() != WALLPAPER_LIGHT.top {
        set_theme(THEME_DARK);
        return Err("wallpaper light");
    }
    // 6. Смена акцента в светлой теме — на его светлое значение.
    let g = generation();
    set_accent(ACCENT_INDIGO);
    if generation() == g {
        set_theme(THEME_DARK);
        set_accent(ACCENT_AURORA);
        return Err("accent bump");
    }
    if accent() != ACCENTS[ACCENT_INDIGO].light {
        set_theme(THEME_DARK);
        set_accent(ACCENT_AURORA);
        return Err("accent light values");
    }
    // 7. Возврат к умолчанию по имени.
    set_theme(THEME_DARK);
    set_accent(ACCENT_AURORA);
    if theme_by_name("light") != Some(THEME_LIGHT) || accent_by_name("ochre") != Some(ACCENT_OCHRE)
        || accent_by_name("nope").is_some()
    {
        return Err("name lookup");
    }
    // 8. Legacy set_palette правит точечно и повышает поколение.
    let g = generation();
    let mut p = palette();
    p.text = 0x010203;
    set_palette(p);
    if generation() == g || text() != 0x010203 {
        reset();
        return Err("set_palette");
    }
    reset();
    if text() != DARK.text || accent() != ACCENT {
        return Err("reset");
    }
    // 9. Размеры и радиусы — как в токенах макета.
    if size::TITLE_H != 40
        || size::CAPTION_BTN != 24
        || size::ISLAND != 48
        || size::EDGE_MARGIN != 16
        || size::ISLAND_RESERVE != size::ISLAND + 2 * size::EDGE_MARGIN
        || size::RAY_W != 44
        || radius::LG != 12
        || radius::XL != 14
        || capsule_radius(22) != 11
        || space::S4 != 16
    {
        return Err("size constants");
    }
    // 10. Альфы производных заливок (§4.1: 14 %, 16 %, 45 %).
    if SELECTION_ALPHA != 35 || ICON_CHIP_ALPHA_DARK != 40 || ACTIVE_BORDER_ALPHA != 114 {
        return Err("derived alpha");
    }
    Ok("Theme self-test passed (tokens, aliases, theme/accent switch, palette, sizes)")
}
