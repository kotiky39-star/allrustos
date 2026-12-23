//! Модель окон и реестр.
//!
//! [`Window`] — прямоугольник экрана со своей offscreen-поверхностью
//! ([`Surface`]), заголовком, z-порядком и состоянием. Реестр —
//! `SpinLock<Vec<Window>>`; композитор рисует видимые окна в порядке
//! возрастания `z`, поэтому список не хранится отсортированным: `raise`
//! выставляет `z` выше максимума.
//!
//! Любое изменение реестра (создание/удаление/raise/move/фокус/состояние)
//! и любая запись в поверхность окна через [`with_window_mut`] повышают
//! глобальный счётчик [`generation`]. Композитор сравнивает его с прошлым
//! кадром и пересобирает слой-стек заново при любом изменении — это и есть
//! инвариант «верхний слой перерисовывается, когда изменился любой нижний».
//!
//! Хит-тест разбит на зоны ([`HitRegion`]) заранее, чтобы C2/C4 наполняли
//! поведение, не меняя геометрию: заголовок (drag), клиентская область,
//! рамки (resize), кнопки ─ □ ×.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::gfx::{PixelFormat, Surface};
use crate::sync::SpinLock;

/// Идентификатор окна. 0 не используется (резерв под «нет окна»).
pub type WindowId = u32;

/// Высота строки заголовка в пикселях (Orbita: 40 px, DESIGN.md §4.4).
pub const TITLE_H: usize = 40;
/// Ширина/высота кнопки в заголовке (Orbita: 24×24, DESIGN.md §4.4).
pub const BTN: usize = 24;
/// Минимальный размер окна (Orbita: 240×140, DESIGN.md §5.1).
pub const MIN_W: usize = 240;
pub const MIN_H: usize = 140;
/// Зона захвата по краю окна при resize (6 px, DESIGN.md §5.1).
pub const GRAB_EDGE: usize = 6;
/// Зона захвата в углу окна при resize (14 px, DESIGN.md §5.1).
pub const GRAB_CORNER: usize = 14;

/// Геометрия группы кнопок заголовка (капсула): левая граница, верхняя граница,
/// ширина и верхний край кнопок. ЕДИНСТВЕННЫЙ источник истины:
/// `region_at`, `desktop::draw_titlebar` и `self_test` считают её только здесь.
///
/// Капсула (DESIGN.md §4.4, §5.1): высота 28 (`CAPTION_GROUP`), отступ 6 от
/// правого края окна (`CAPTION_MARGIN`), внутренний отступ 3, промежуток 2 между
/// кнопками `24×24` (`CAPTION_BTN`). Возвращает `(group_x, group_y, group_w,
/// btn_y)`. Кнопки идут слева направо: minimize, maximize, close.
pub fn caption_group(w: usize) -> (usize, usize, usize, usize) {
    // size::CAPTION_GROUP = 28, size::CAPTION_MARGIN = 6, size::CAPTION_BTN = 24.
    const GROUP_H: usize = 28;
    const PAD: usize = 3;
    const GAP: usize = 2;
    const BTN: usize = 24;
    let group_w = 2 * PAD + 3 * BTN + 2 * GAP; // 82
    let group_x = w.saturating_sub(6).saturating_sub(group_w); // w - 6 - 82
    let group_y = (TITLE_H.saturating_sub(GROUP_H)) / 2;       // 6
    let btn_y = group_y.saturating_add(PAD);                   // 9
    (group_x, group_y, group_w, btn_y)
}

/// Левая граница i-й кнопки заголовка (0 — minimize, 1 — maximize, 2 — close)
/// в координатах окна.
pub fn caption_btn_x(w: usize, i: usize) -> usize {
    let (group_x, _group_y, _group_w, _btn_y) = caption_group(w);
    const PAD: usize = 3;
    const GAP: usize = 2;
    const BTN: usize = 24;
    group_x.saturating_add(PAD).saturating_add(i * (BTN + GAP))
}

/// Состояние окна.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
/// Событие окна, доставляется через dispatch_event.
pub enum WindowEvent {
    /// Размер окна изменился (после maximize/resize). Приложение должно
    /// пересоздать Surface и перерисовать контент.
    Resized { w: usize, h: usize },
}

#[derive(PartialEq)]
pub enum WindowState {
    Normal,
    Minimized,
    Maximized,
}

/// Зона попадания курсора в окно (каркас для C2/C4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HitRegion {
    /// Строка заголовка (кроме кнопок) — drag.
    Title,
    Minimize,
    Maximize,
    Close,
    /// Клиентская область (под заголовком, внутри рамок).
    Client,
    /// Рамка/угол — resize (C4).
    Border,
}

/// Окно: позиция/размер в пикселях экрана + своя поверхность.
pub struct Window {
    pub id: WindowId,
    pub title: String,
    /// Левый верхний угол окна (вместе с заголовком) в координатах экрана.
    pub x: i32,
    pub y: i32,
    /// Полный размер окна (включая заголовок и рамки).
    pub w: usize,
    pub h: usize,
    /// Поверхность окна. Заголовок рисует композитор поверх поверхности,
    /// поэтому приложение не может его затереть.
    pub surface: Surface,
    /// Порядковый номер в стеке: больше = выше.
    pub z: u32,
    pub state: WindowState,
    pub focused: bool,
    /// Геометрия до maximize/restore: (x, y, w, h).
    pub restore: (i32, i32, usize, usize),
    /// Обработчик событий окна (None для окон без поддержки событий).
    /// Вызывается вне замка WINDOWS: dispatch_event читает указатель, отпускает
    /// замок, потом вызывает — иначе обработчик не сможет взять WINDOWS снова.
    pub on_event: Option<fn(WindowId, WindowEvent)>,
    /// PID владельца окна (0 = kernel-space). Проверяется при destroy.
    pub owner_pid: u32,
    /// E2a: очередь упакованных событий userland-владельца.
    pub event_queue: Vec<u64>,
}

static NEXT_ID: AtomicU32 = AtomicU32::new(1);
static WINDOWS: SpinLock<Vec<Window>> = SpinLock::new("windows", Vec::new());
/// Счётчик изменений реестра и поверхностей окон.
static GEN: AtomicU64 = AtomicU64::new(0);

/// Повысить генерацию (вызывать при любом видимом изменении).

/// Создаёт окно с указанным владельцем (для userland через syscall).
pub fn create_for_pid(
    title: &str,
    x: i32,
    y: i32,
    w: usize,
    h: usize,
    fmt: PixelFormat,
    owner: u32,
) -> Option<WindowId> {
    let id = create(title, x, y, w, h, fmt)?;
    let _ = with_window_mut(id, |win| win.owner_pid = owner);
    Some(id)
}

/// Доступ к поверхности окна для рисования (userland fill).
pub fn with_surface_mut<F, R>(id: WindowId, f: F) -> Option<R>
where
    F: FnOnce(&mut Surface) -> R,
{
    with_window_mut(id, |win| f(&mut win.surface))
}

/// Уничтожает окно, если вызывающий — владелец (или kernel с owner=0).
pub fn destroy_if_owner(id: WindowId, caller_pid: u32) -> bool {
    let owner = with_window(id, |w| w.owner_pid);
    match owner {
        Some(0) => {
            destroy(id);
            true
        }
        Some(o) if o == caller_pid => {
            destroy(id);
            true
        }
        _ => false,
    }
}
pub fn bump() {
    GEN.fetch_add(1, Ordering::Relaxed);
}

/// Текущая генерация: композитор сравнивает с прошлым кадром.
pub fn generation() -> u64 {
    GEN.load(Ordering::Relaxed)
}

impl Window {


    fn contains(&self, mx: i32, my: i32) -> bool {
        let right = self.x.saturating_add(self.w as i32);
        let bottom = self.y.saturating_add(self.h as i32);
        mx >= self.x && mx < right && my >= self.y && my < bottom
    }

    /// Зона попадания курсора (предполагается, что `contains` истинно).
    ///
    /// C1d-2b: заголовок занимает `0..TITLE_H` целиком (верхней рамки нет —
    /// рамки resize вернутся в C4), поэтому `Border` здесь не возвращается.
    /// Позиции кнопок — только через `caption_group`/`caption_btn_x`
    /// (source of truth).
    fn region_at(&self, mx: i32, my: i32) -> HitRegion {
        let rel_y = my - self.y;
        if rel_y < TITLE_H as i32 {
            let (_group_x, _group_y, _group_w, btn_y) = caption_group(self.w);
            let rx = (mx - self.x) as usize;
            let ry = rel_y as usize;
            // Кнопки капсулы: 24×24, геометрия из `caption_btn_x`.
            if ry >= btn_y && ry < btn_y + BTN {
                if rx >= caption_btn_x(self.w, 2) && rx < caption_btn_x(self.w, 2) + BTN {
                    return HitRegion::Close;
                }
                if rx >= caption_btn_x(self.w, 1) && rx < caption_btn_x(self.w, 1) + BTN {
                    return HitRegion::Maximize;
                }
                if rx >= caption_btn_x(self.w, 0) && rx < caption_btn_x(self.w, 0) + BTN {
                    return HitRegion::Minimize;
                }
            }
            return HitRegion::Title;
        }
        // Resize zones (DESIGN.md §5.1): 6 px по краям и 14 px в углах.
        // Верхней рамки нет (C1d-2b) — только нижний и правый края + угол.
        let rel_x = mx - self.x;
        let (w, h) = (self.w as i32, self.h as i32);
        let corner = GRAB_CORNER as i32;
        let edge = GRAB_EDGE as i32;
        // правый нижний угол
        if rel_x >= w - corner && rel_y >= h - corner {
            return HitRegion::Border;
        }
        // нижний край (кроме угла)
        if rel_y >= h - edge && rel_x < w - corner {
            return HitRegion::Border;
        }
        // правый край (кроме угла)
        if rel_x >= w - edge && rel_y < h - corner {
            return HitRegion::Border;
        }
        HitRegion::Client
    }
}

/// Создаёт окно; `None` при нехватке памяти под поверхность.
pub fn create(
    title: &str,
    x: i32,
    y: i32,
    w: usize,
    h: usize,
    fmt: PixelFormat,
) -> Option<WindowId> {
    let w = w.max(MIN_W);
    let h = h.max(MIN_H);
    let surface = Surface::new(w, h, fmt)?;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let z = max_z() + 1;
    let win = Window {
        on_event: None,
        event_queue: Vec::new(),
        id,
        title: String::from(title),
        x,
        y,
        w,
        h,
        surface,
        z,
        state: WindowState::Normal,
        focused: false,
        restore: (x, y, w, h),
        owner_pid: 0,
    };
    WINDOWS.lock().push(win);
    bump();
    Some(id)
}

/// Удаляет окно.
pub fn destroy(id: WindowId) {
    let before = WINDOWS.lock().len();
    WINDOWS.lock().retain(|w| w.id != id);
    if WINDOWS.lock().len() != before {
        bump();
    }
}

fn max_z() -> u32 {
    WINDOWS.lock().iter().map(|w| w.z).max().unwrap_or(0)
}

/// Поднимает окно наверх (над всеми) и делает фокусным.
pub fn raise_and_focus(id: WindowId) {
    let top = max_z();
    let mut changed = false;
    for w in WINDOWS.lock().iter_mut() {
        if w.id == id {
            if w.z != top + 1 || !w.focused || w.state == WindowState::Minimized {
                changed = true;
            }
            w.z = top + 1;
            w.focused = true;
            if w.state == WindowState::Minimized {
                w.state = WindowState::Normal;
            }
        } else if w.focused {
            w.focused = false;
            changed = true;
        }
    }
    if changed {
        bump();
    }
}

/// Снимает фокус со всех окон (клик по обоям/панели).
pub fn clear_focus() {
    let mut changed = false;
    for w in WINDOWS.lock().iter_mut() {
        if w.focused {
            w.focused = false;
            changed = true;
        }
    }
    if changed {
        bump();
    }
}



/// Доставляет событие окну. Читает указатель на обработчик под замком,
/// отпускает замок, потом вызывает — иначе обработчик не сможет взять
/// WINDOWS снова (вложенная блокировка = дедлок).
/// C5c: контур будущего размера при resize (x, y, w, h). Пишет inputd,
/// читает композитор. Листовой замок: берётся БЕЗ удержания WINDOWS,
/// поэтому порядок блокировок не нарушается.
static RESIZE_HINT: SpinLock<Option<(i32, i32, usize, usize)>> = SpinLock::new("resize_hint", None);

/// Установить/сбросить контур resize (inputd).
pub fn set_resize_hint(hint: Option<(i32, i32, usize, usize)>) {
    *RESIZE_HINT.lock() = hint;
}

/// Текущий контур resize (композитор).
pub fn resize_hint() -> Option<(i32, i32, usize, usize)> {
    *RESIZE_HINT.lock()
}

pub fn dispatch_event(id: WindowId, event: WindowEvent) {
    let handler = with_window(id, |w| w.on_event).flatten();
    if let Some(f) = handler {
        f(id, event);
    }
}

/// Идентификатор сфокусированного окна (доставка клавиатуры, C2/C3).
pub fn focused_id() -> Option<WindowId> {
    WINDOWS.lock().iter().find(|w| w.focused).map(|w| w.id)
}

/// Верхнее окно, попадающее в точку (по максимальному z), и его зона.
/// Минимизированные окна не участвуют в хит-тесте.
pub fn top_at(mx: i32, my: i32) -> Option<(WindowId, HitRegion)> {
    let ws = WINDOWS.lock();
    let mut best: Option<(u32, WindowId, HitRegion)> = None;
    for w in ws.iter() {
        if w.state == WindowState::Minimized || !w.contains(mx, my) {
            continue;
        }
        let reg = w.region_at(mx, my);
        match best {
            Some((z, _, _)) if z >= w.z => {}
            _ => best = Some((w.z, w.id, reg)),
        }
    }
    best.map(|(_, id, reg)| (id, reg))
}

/// Чтение данных окна под замком реестра.
pub fn with_window<R>(id: WindowId, f: impl FnOnce(&Window) -> R) -> Option<R> {
    WINDOWS.lock().iter().find(|w| w.id == id).map(f)
}

/// Изменение данных окна под замком реестра; повышает генерацию.
pub fn with_window_mut<R>(id: WindowId, f: impl FnOnce(&mut Window) -> R) -> Option<R> {
    let r = WINDOWS.lock().iter_mut().find(|w| w.id == id).map(f);
    if r.is_some() {
        bump();
    }
    r
}

/// Перемещение окна (drag).
pub fn move_to(id: WindowId, x: i32, y: i32) {
    let mut changed = false;
    if let Some(w) = WINDOWS.lock().iter_mut().find(|w| w.id == id) {
        if w.state == WindowState::Normal && (w.x != x || w.y != y) {
            w.x = x;
            w.y = y;
            changed = true;
        }
    }
    if changed {
        bump();
    }
}

/// Снимок для панели задач: (id, title, focused, minimized).
pub fn list() -> Vec<(WindowId, String, bool, bool)> {
    WINDOWS
        .lock()
        .iter()
        .map(|w| (w.id, w.title.clone(), w.focused, w.state == WindowState::Minimized))
        .collect()
}

/// Видимые окна в порядке композитинга (возрастание z).
pub fn visible_zordered() -> Vec<WindowId> {
    let mut pairs: Vec<(u32, WindowId)> = WINDOWS
        .lock()
        .iter()
        .filter(|w| w.state != WindowState::Minimized)
        .map(|w| (w.z, w.id))
        .collect();
    pairs.sort_by_key(|(z, _)| *z);
    pairs.into_iter().map(|(_, id)| id).collect()
}

// =============================================================================
// Рантайм-самотест (стиль проекта: как gfx::self_test при загрузке)
// =============================================================================

pub fn self_test() -> Result<&'static str, &'static str> {
    let fmt = PixelFormat::from_device_bgr(true);
    // ktest можно запускать из работающей консоли. Проверяем только
    // собственные окна, сохраняя идентификаторы и фокус приложений.
    let previous = focused_id();
    let g0 = generation();
    let a = create("A", 10, 10, 300, 200, fmt).ok_or("alloc A")?;
    let Some(b) = create("B", 100, 100, 300, 200, fmt) else {
        destroy(a);
        return Err("alloc B");
    };
    let result = check_pair(a, b, g0);
    destroy(a);
    destroy(b);
    if let Some(id) = previous
        && focused_id().is_none()
        && with_window(id, |w| w.state != WindowState::Minimized) == Some(true)
    {
        raise_and_focus(id);
    }
    if WINDOWS.lock().iter().any(|w| w.id == a || w.id == b) {
        return Err("destroy left windows");
    }
    result
}

fn check_pair(a: WindowId, b: WindowId, g0: u64) -> Result<&'static str, &'static str> {
    if generation() == g0 {
        return Err("create must bump generation");
    }

    // B создано позже → z выше → верхнее в пересечении (150,150).
    match top_at(150, 150) {
        Some((id, HitRegion::Client)) if id == b => {}
        _ => return Err("top_at overlap"),
    }

    raise_and_focus(a);
    match top_at(150, 150) {
        Some((id, _)) if id == a => {}
        _ => return Err("raise did not top A"),
    }

    match top_at(10 + 40, 10 + 12) {
        Some((id, HitRegion::Title)) if id == a => {}
        _ => return Err("title hit"),
    }

    // Позиции кнопок — через helper (не дублируем формулу в тесте).
    let (_group_x, _group_y, _group_w, btn_y) = caption_group(300);
    let min_l = caption_btn_x(300, 0);
    let max_l = caption_btn_x(300, 1);
    let close_l = caption_btn_x(300, 2);
    let half = BTN / 2;
    let ax = 10i32; // x окна a
    let ay = 10i32; // y окна a
    let close_cx = ax + (close_l + half) as i32;
    let close_cy = ay + (btn_y + half) as i32;
    match top_at(close_cx, close_cy) {
        Some((id, HitRegion::Close)) if id == a => {}
        _ => return Err("close hit"),
    }
    let max_cx = ax + (max_l + half) as i32;
    match top_at(max_cx, close_cy) {
        Some((id, HitRegion::Maximize)) if id == a => {}
        _ => return Err("maximize hit"),
    }
    let min_cx = ax + (min_l + half) as i32;
    match top_at(min_cx, close_cy) {
        Some((id, HitRegion::Minimize)) if id == a => {}
        _ => return Err("minimize hit"),
    }
    // C1d-2b: верхней рамки нет -> левый край окна под заголовком = Client
    // (раньше это была Border-проверка; рамки resize вернутся в C4).
    match top_at(10, 10 + 100) {
        Some((id, HitRegion::Client)) if id == a => {}
        _ => return Err("left edge must be Client (no top border in 2b)"),
    }

    if top_at(900, 700).is_some_and(|(id, _)| id == a || id == b) {
        return Err("miss should be None");
    }

    // Запись в поверхность окна повышает генерацию.
    let g_before = generation();
    with_window_mut(b, |w| w.surface.fill_rect(0, 0, 4, 4, 0x00FF00));
    if generation() == g_before {
        return Err("surface write must bump generation");
    }

    if let Some(w) = WINDOWS.lock().iter_mut().find(|w| w.id == b) {
        w.state = WindowState::Minimized;
    }
    bump();
    if top_at(350, 250).is_some_and(|(id, _)| id == b) {
        return Err("minimized must not hit");
    }

    Ok("Window self-test passed (create, raise, hit-test, minimize, generation, destroy)")
}


/// E2a: кладём упакованное событие в очередь userland-окна (owner_pid != 0).
/// Прямой замок WINDOWS, БЕЗ bump(): события не меняют картинку.
pub fn post_event(id: WindowId, packed: u64) {
    let mut ws = WINDOWS.lock();
    if let Some(w) = ws.iter_mut().find(|w| w.id == id && w.owner_pid != 0) {
        queue_event(w, packed);
    }
}

fn queue_event(w: &mut Window, packed: u64) {
    if w.event_queue.len() >= 256 { w.event_queue.remove(0); }
    w.event_queue.push(packed);
}

/// A physical keyboard event is packaged only after confirming the focused
/// user window. The closure must not call anything that acquires WINDOWS.
pub(crate) fn post_focused_key(pack: impl FnOnce() -> u64) -> bool {
    let mut ws = WINDOWS.lock();
    let Some(w) = ws.iter_mut().find(|w| w.focused) else { return false };
    if w.owner_pid == 0 || w.state == WindowState::Minimized {
        return false;
    }
    queue_event(w, pack());
    true
}

/// E2a: FIFO-снятие события. None = пусто. Тоже без bump().
pub fn pop_event(id: WindowId) -> Option<u64> {
    let mut ws = WINDOWS.lock();
    let w = ws.iter_mut().find(|w| w.id == id)?;
    if w.event_queue.is_empty() { None } else { Some(w.event_queue.remove(0)) }
}

/// E4: Alt+Tab — поднять и сфокусировать следующее видимое окно по z.
/// Замки берутся последовательно (visible_zordered -> focused_id ->
/// raise_and_focus), вложения нет; вызывается из обработчика клавиатуры.
pub fn cycle_focus() {
    let ids = visible_zordered();
    if ids.is_empty() { return; }
    let cur = focused_id();
    let pos = cur.and_then(|c| ids.iter().position(|&i| i == c)).unwrap_or(ids.len() - 1);
    let next = ids[(pos + 1) % ids.len()];
    raise_and_focus(next);
}
