//! Input-задача `inputd`: мышь -> окна (C2: drag за заголовок, raise-on-click, focus).
//!
//! Читает события через [`mouse::read_event`] (блокирующе-мягкий: в покое
//! `yield_now`, CPU = 0). Кнопки в PS/2-пакетах — это СОСТОЯНИЕ, а не
//! press/release-событие, поэтому press/release вычисляются как edge'ы через
//! [`edges`] (чистый helper с self_test): иначе drag «перехватывался» бы на
//! каждом пакете движения при зажатой кнопке.
//!
//! Drag ограничен размером окна ([`clamp_pos`]): окно целиком остаётся в
//! экране, упор со всех четырёх сторон. Clamp — политика WM, живёт здесь,
//! не в общем `window::move_to`. Известная косметика: окно может подлесть
//! под строку состояния и под панель задач — work area будет на полировке.
//!
//! Порядок блокировок: inputd берёт ТОЛЬКО `WINDOWS` (top_at / raise_and_focus
//! / move_to / with_window / with_window_mut / list), никогда `CONSOLE`.
//! Циклов с `CONSOLE->WINDOWS` нет.
//! x/y окна меняет только inputd (однопоточно в цикле), поэтому grab-offset
//! стабилен между top_at и with_window в одном такте.
//!
//! Кнопки заголовка: минус сворачивает (C2b; разворот кликом по кнопке окна
//! в панели задач), крест закрывает окно (C3b) — кроме окна консоли: это
//! единственный вид шелла, переоткрыть его нечем. Квадрат -> C4 (resize).
//! Wheel-скролла нет: у консоли нет scrollback-буфера.

use crate::desktop;
use crate::mouse::{self, BTN_LEFT, BTN_RIGHT};
use crate::scheduler;
use crate::window::{self, HitRegion, WindowEvent};

/// Состояние перетаскивания: id окна и смещение курсора от его левого
/// верхнего угла на момент захвата (grab offset, в пикселях, >= 0).
struct Drag {
    id: window::WindowId,
    grab_dx: i32,
    grab_dy: i32,
}

struct DeskPinDrag {
    path: alloc::string::String,
    x: i32,
    y: i32,
    moved: bool,
}

/// Edge'ы кнопок: (pressed, released) как маски битов.
///
/// `pressed` — биты, появившиеся между `prev` и `now`; `released` — исчезнувшие.
/// Дизъюнктны по построению (бит не может появиться и исчезнуть одновременно).
fn edges(prev: u8, now: u8) -> (u8, u8) {
    (now & !prev, prev & !now)
}

/// Ограничение позиции окна: заголовок всегда заметно виден.
///
/// Окно можно утащить за край экрана, но минимум `MIN_VISIBLE` пикселей
/// заголовка остаются на экране, чтобы окно можно было легко вернуть
/// перетаскиванием. Это стандартный подход WM (Windows/macOS/X11).
///
/// * `x ∈ [MIN_VISIBLE - w, screen_w - MIN_VISIBLE]` — левый/правый край
///   заголовка виден на MIN_VISIBLE px.
/// * `y ∈ [0, screen_h - TITLE_H]` — заголовок не уходит за верх/низ экрана.
///
/// `w` — ширина окна (нужна для левого clamp). Значения маленькие, влезут
/// в i32; `screen_w`/`screen_h` > TITLE_H на любом реальном экране.
/// Окно целиком остаётся в экране: упор со всех четырёх сторон.
///
/// `x ∈ [0, screen_w - w]`, `y ∈ [0, screen_h - h]`; `w`/`h` — полный размер
/// окна на экране (контент + заголовок). Окно больше экрана: saturating_sub
/// даёт 0 — прижим к (0,0), без паники. Значения маленькие, влезут в i32.
fn clamp_pos(x: i32, y: i32, w: usize, h: usize, screen_w: usize, screen_h: usize) -> (i32, i32) {
    let max_x = screen_w.saturating_sub(w) as i32;
    let max_y = screen_h.saturating_sub(h) as i32;
    (x.clamp(0, max_x), y.clamp(0, max_y))
}

/// Тело задачи `inputd`.
extern "C" fn inputd(_arg: u64) {
    let Some(fb) = crate::framebuffer::get() else {
        crate::println!("\x1b[33m[warn]\x1b[0m inputd: no framebuffer");
        return;
    };
    let screen_w = fb.width();
    let screen_h = fb.height();

    let mut prev_buttons: u8 = 0;
    let mut drag: Option<Drag> = None;
    // C5b: окно, которое тянут за угол. Живьём меняется только геометрия;
    // Resized публикуется один раз по отпусканию кнопки.
    let mut resize: Option<window::WindowId> = None;
    // F7: двойной клик по иконке рабочего стола.
    let mut last_icon: Option<usize> = None;
    let mut last_icon_ms: u64 = 0;
    // D4: двойной клик по заголовку = maximize/restore.
    let mut last_title_id: Option<window::WindowId> = None;
    let mut last_title_ms: u64 = 0;
    let mut consumed_buttons: u8 = 0;
    let mut shelf_buttons: u8 = 0;
    // Путь именно от показанного значка, прочитанный при открытии меню.
    let mut icon_pin_target: Option<alloc::string::String> = None;
    let mut pin_drag: Option<DeskPinDrag> = None;

    loop {
        if scheduler::current_killed() {
            return;
        }
        let ev = mouse::read_event(); // блокирующе-мягкий (yield в покое)
        let (mx, my) = mouse::position(); // уже обновлён on_irq до queue.push

        let (pressed, released) = edges(prev_buttons, ev.buttons);
        prev_buttons = ev.buttons;

        // Отпускание левой кнопки завершает drag/resize (до проверки движения).
        if released & BTN_LEFT != 0 {
            drag = None;
            // C5c: конец resize — коммитим контур в геометрию ОДИН раз,
            // сбрасываем контур, затем один Resized (Surface пересоздастся).
            if let Some(id) = resize.take() {
                let hint = window::resize_hint();
                window::set_resize_hint(None);
                if let Some((_, _, nw, nh)) = hint {
                    let _ = window::with_window_mut(id, |w| { w.w = nw; w.h = nh; });
                    window::dispatch_event(id, WindowEvent::Resized { w: nw, h: nh });
                    window::post_event(id, (abi::sys::EV_RESIZED << 56) | (((nw as u64) & 0xFFFF) << 32) | (((nh as u64) & 0xFFFF) << 16));
                    crate::console::resize_to(id, nw, nh);
                }
            }
        }

        // Перетаскивание использует путь значка из нарисованного снапшота,
        // а не индекс в обновившемся списке. VFS и запись делает shelf worker.
        if let Some(pd) = pin_drag.as_mut() {
            if mx.abs_diff(pd.x).saturating_add(my.abs_diff(pd.y)) >= 8 {
                pd.moved = true;
                last_icon = None;
            }
            if released & BTN_LEFT != 0 {
                if let Some(pd) = pin_drag.take()
                    && pd.moved
                    && desktop::shelf_accepts_drop(mx, my, screen_w, screen_h)
                {
                    desktop::shelf_pin_path(&pd.path);
                }
                // Получатель не видит release без своего press.
                continue;
            }
            if ev.buttons & BTN_LEFT != 0 {
                continue;
            }
            pin_drag = None;
        }

        // Новые слои получают верхний физический edge перед очередью клиента.
        // Владелец перехвата получает и отпускание, даже если курсор вышел за край.
        let mut consume = consumed_buttons != 0;
        for (button, up) in [
            (BTN_LEFT, desktop::ShelfPointer::LeftUp),
            (BTN_RIGHT, desktop::ShelfPointer::RightUp),
        ] {
            if released & button != 0 && consumed_buttons & button != 0 {
                if shelf_buttons & button != 0 {
                    desktop::shelf_pointer(up, mx, my, screen_w, screen_h);
                }
                consumed_buttons &= !button;
                shelf_buttons &= !button;
                consume = true;
            }
        }

        if !desktop::ctx_is_open() && drag.is_none() && resize.is_none() {
            if crate::compositor::pulser_modal(screen_w, screen_h) && pressed & (BTN_LEFT | BTN_RIGHT) != 0 {
                let action = if pressed & BTN_LEFT != 0 {
                    crate::compositor::pulser_presented_hit(mx, my, screen_w, screen_h)
                } else { None };
                desktop::close_pulser();
                window::bump();
                consumed_buttons |= pressed & (BTN_LEFT | BTN_RIGHT);
                consume = true;
                let app = match action {
                    Some(desktop::PulserAction::Settings) => Some(("/bin/settings.elf", "settings")),
                    Some(desktop::PulserAction::Sysinfo) => Some(("/bin/sysinfo.elf", "sysinfo")),
                    None => None,
                };
                if let Some((path, name)) = app {
                    let _ = crate::process::spawn_gui(path, &[alloc::string::String::from(name)], "/", "pult");
                }
            } else if desktop::is_launcher_open() && pressed & (BTN_LEFT | BTN_RIGHT) != 0 {
                if pressed & BTN_RIGHT != 0 {
                    if desktop::shelf_launcher_right_app(mx, my, screen_w, screen_h) {
                        shelf_buttons |= BTN_RIGHT;
                    } else {
                        desktop::close_launcher();
                    }
                } else {
                    if let Some(i) = desktop::launcher_hit(mx, my, screen_w, screen_h) {
                        desktop::shelf_launcher_open_app(i);
                    }
                    desktop::close_launcher();
                }
                window::bump();
                consumed_buttons |= pressed & (BTN_LEFT | BTN_RIGHT);
                consume = true;
            } else if !desktop::is_launcher_open() && !crate::compositor::pulser_modal(screen_w, screen_h) {
                if pressed & BTN_LEFT != 0
                    && crate::compositor::quick_settings_hit(mx, my, screen_w, screen_h)
                {
                    desktop::open_pulser();
                    window::bump();
                    consumed_buttons |= BTN_LEFT;
                    consume = true;
                } else {
                    for (button, down) in [
                        (BTN_LEFT, desktop::ShelfPointer::LeftDown),
                        (BTN_RIGHT, desktop::ShelfPointer::RightDown),
                    ] {
                        if pressed & button != 0
                            && desktop::shelf_pointer(down, mx, my, screen_w, screen_h)
                        {
                            consumed_buttons |= button;
                            shelf_buttons |= button;
                            consume = true;
                        }
                    }
                    if !consume && desktop::shelf_pointer(desktop::ShelfPointer::Move, mx, my, screen_w, screen_h) {
                        consume = true;
                    }
                    if !consume && pressed & BTN_LEFT != 0 && window::top_at(mx, my).is_none()
                        && let Some((id, key)) = crate::compositor::imprint_hit(mx, my)
                    {
                        // Снятый/уже развёрнутый кадр поглощает нажатие. Точный
                        // ключ и incarnation повторно проверяются под WINDOWS.
                        let still_minimized = window::with_window(id, |w| w.state == window::WindowState::Minimized)
                            .unwrap_or(false);
                        if still_minimized {
                            window::restore_imprint(key);
                        }
                        last_icon = None;
                        last_title_id = None;
                        consumed_buttons |= BTN_LEFT;
                        consume = true;
                    }
                }
            }
        }
        if consume {
            continue;
        }

        publish_userland_mouse(mx as i32, my as i32, ev.buttons as u8, pressed as u8);
        // F4: колесо — отдельный путь: пакет может иметь dx=dy=0 и те же
        // кнопки, поэтому дедуп в publish_userland_mouse его бы отбросил.
        if ev.scroll != 0 {
            publish_userland_scroll(mx as i32, my as i32, ev.scroll);
        }
        // F3: ЛКМ по открытому контекстному меню — выполняем пункт и закрываем.
        // continue: этот пакет не должен ещё и попадать в обычный hit-test.
        if pressed & BTN_LEFT != 0 && desktop::ctx_is_open() {
            if let Some(k) = desktop::ctx_hit(mx, my, screen_w, screen_h)
                && let Some(id) = desktop::ctx_target()
            {
                if id == crate::deskicons::ICON_CTX {
                    let sel = crate::deskicons::selected();
                    match k {
                        0 => crate::deskicons::open(sel),
                        1 => crate::deskicons::request_delete(sel),
                        2 => {
                            if let Some(path) = icon_pin_target.take() {
                                desktop::shelf_pin_path(&path);
                            }
                        }
                        _ => {}
                    }
                    icon_pin_target = None;
                    desktop::ctx_close();
                    continue;
                }
                if id == desktop::DESKTOP_CTX {
                    match k {
                        0 => {
                            // F6: файловая операция вне насоса ввода (свой стек задачи).
                            let _ = crate::scheduler::spawn_kernel("mkdir", mkdir_task, 0);
                        }
                        2 => { let _ = crate::process::spawn_gui("/bin/settings.elf", &[alloc::string::String::from("settings")], "/", "desktop-menu"); }
                        3 => { let _ = crate::process::spawn_gui("/bin/sysinfo.elf", &[alloc::string::String::from("sysinfo")], "/", "desktop-menu"); }
                        _ => {}
                    }
                    desktop::ctx_close();
                    continue;
                }
                match k {
                    0 => {
                        window::minimize(id);
                    }
                    1 => toggle_maximize(id, screen_w, screen_h),
                    2 => {
                        let closable = window::with_window(id, |w| w.title.as_str() != "console")
                            .unwrap_or(false);
                        if closable {
                            window::destroy(id);
                            let rest = window::visible_zordered();
                            if let Some(&top) = rest.last() {
                                window::raise_and_focus(top);
                            }
                        }
                    }
                    _ => {}
                }
            }
            icon_pin_target = None;
            desktop::ctx_close();
            continue;
        }
        // F3: ПКМ — контекстное меню окна под курсором (пусто — закрыть меню).
        if pressed & BTN_RIGHT != 0 {
            icon_pin_target = None;
            match window::top_at(mx, my) {
                Some((id, _)) => {
                    window::raise_and_focus(id);
                    desktop::ctx_open(mx, my, id);
                }
                None => match crate::deskicons::hit(mx, my, screen_w) {
                    Some(i) => {
                        icon_pin_target = crate::deskicons::painted_hit_path(mx, my, screen_w, screen_h);
                        crate::deskicons::select(Some(i));
                        desktop::ctx_open(mx, my, crate::deskicons::ICON_CTX);
                    }
                    None => desktop::ctx_open(mx, my, desktop::DESKTOP_CTX),
                },
            }
        }
        // Нажатие левой кнопки: hit-test верхнего окна в точке курсора.
        if pressed & BTN_LEFT != 0 {
            match window::top_at(mx, my) {
                Some((id, HitRegion::Title)) => {
                    // Захват: поднимаем, фокусим, запоминаем grab-offset.
                    let now_ms = crate::time::uptime_ms();
                    let dbl = last_title_id == Some(id) && now_ms.saturating_sub(last_title_ms) < 400;
                    last_title_id = Some(id);
                    last_title_ms = now_ms;
                    if dbl {
                        last_title_id = None;
                        toggle_maximize(id, screen_w, screen_h);
                        continue;
                    }
                    window::raise_and_focus(id);
                    if let Some((wx, wy)) = window::with_window(id, |w| (w.x, w.y)) {
                        drag = Some(Drag { id, grab_dx: mx - wx, grab_dy: my - wy });
                    }
                }
                Some((id, HitRegion::Minimize)) => {
                    // C2b: свернуть. Фокус снимаем, чтобы он не остался на
                    // невидимом окне. with_window_mut сам повышает generation,
                    // поэтому окно исчезает с экрана в том же кадре.
                    window::minimize(id);
                }
                Some((id, HitRegion::Close)) => {
                    // C3b: закрыть окно. Окно консоли закрывать нельзя: это
                    // единственный вид шелла, переоткрыть его нечем. Остальные
                    // окна создаются командой заново, destroy освобождает и
                    // поверхность. Печатать в консоль отсюда нельзя: inputd
                    // не берёт CONSOLE (порядок замков).
                    let closable = window::with_window(id, |w| w.title.as_str() != "console")
                        .unwrap_or(false);
                    if closable {
                        window::destroy(id);
                        // Фокус — верхнему из оставшихся видимых окон.
                        let rest = window::visible_zordered();
                        if let Some(&top) = rest.last() {
                            window::raise_and_focus(top);
                        }
                    }
                }
                Some((id, HitRegion::Maximize)) => toggle_maximize(id, screen_w, screen_h),
                Some((id, HitRegion::Border)) => {
                    // C5b: resize за нижний правый угол. Консоль не ресайзим
                    // (cols/rows считаются один раз), Maximized — тоже:
                    // сначала restore кнопкой. Политика WM — здесь, не в
                    // region_at (он про чистую геометрию).
                    window::raise_and_focus(id);
                    let resizable = window::with_window(id, |w| w.state == window::WindowState::Normal)
                    .unwrap_or(false);
                    if resizable {
                        resize = Some(id);
                    }
                }
                Some((id, _)) => {
                    // Client: только raise+focus.
                    window::raise_and_focus(id);
                }
                None => {
                    if let Some(i) = crate::deskicons::hit(mx, my, screen_w) {
                        let now_ms = crate::time::uptime_ms();
                        let dbl = last_icon == Some(i) && now_ms.saturating_sub(last_icon_ms) < 400;
                        last_icon = Some(i);
                        last_icon_ms = now_ms;
                        crate::deskicons::select(Some(i));
                        if dbl {
                            crate::deskicons::open(i);
                            last_icon = None;
                        } else if let Some(path) = crate::deskicons::painted_hit_path(mx, my, screen_w, screen_h) {
                            pin_drag = Some(DeskPinDrag { path, x: mx, y: my, moved: false });
                        }
                        continue;
                    }
                    crate::deskicons::select(None);
                    // Все нарисованные кнопки уже обработаны до окон; нет
                    // невидимой зоны прежнего левого острова.
                    window::clear_focus();
                }
            }
        }

        // Движение с зажатой левой и активным drag: перемещаем окно с clamp.
        // Читаем ширину окна для clamp (в C4 ресайз обновит логику).
        if let Some(d) = &drag {
            if ev.buttons & BTN_LEFT != 0 {
                let nx = mx - d.grab_dx;
                let ny = my - d.grab_dy;
                let (ww, wh) = window::with_window(d.id, |win| (win.w, win.surface.height())).unwrap_or((0, 0));
                let (cx, cy) = clamp_pos(nx, ny, ww, wh, screen_w, screen_h);
                window::move_to(d.id, cx, cy);
            }
        }
        // C5c: outline-resize. Во время тяги геометрию окна НЕ трогаем —
        // пишем только контур будущего размера, его рисует композитор.
        // Коммит в геометрию + Resized — один раз по отпусканию. Окно стоит
        // на месте, контур показывает цель: нет двухфазности, видно и рост
        // вправо, и рост вниз.
        if ev.buttons & BTN_LEFT != 0 {
            if let Some(id) = resize {
                if let Some((wx, wy)) = window::with_window(id, |w| (w.x, w.y)) {
                    let max_w = (screen_w as i32 - wx).max(window::MIN_W as i32);
                    let max_h = (screen_h as i32 - wy).max(window::MIN_H as i32);
                    let nw = (mx - wx).max(window::MIN_W as i32).min(max_w) as usize;
                    let nh = (my - wy).max(window::MIN_H as i32).min(max_h) as usize;
                    window::set_resize_hint(Some((wx, wy, nw, nh)));
                }
            }
        }
    }
}

/// Запускает задачу `inputd` (после композитора: он владеет фреймбуфером).
pub fn start() {
    desktop::start_shelf();
    let _ = scheduler::spawn_kernel("inputd", inputd, 0);
}

// =============================================================================
// Рантайм-самотест чистых helpers (стиль проекта: как gfx/window self_test).
// Не трогает реестр окон и консоль — безопасен в любой точке после кучи.
// =============================================================================

pub fn self_test() -> Result<&'static str, &'static str> {
    // edges: press / release / удержание / отпускание правой при зажатой левой.
    if edges(0, 1) != (1, 0) {
        return Err("edges press");
    }
    if edges(1, 0) != (0, 1) {
        return Err("edges release");
    }
    if edges(1, 1) != (0, 0) {
        return Err("edges hold");
    }
    if edges(0, 0) != (0, 0) {
        return Err("edges idle");
    }
    // prev = LEFT|RIGHT, now = LEFT: правая отпущена, левая держится.
    if edges(BTN_LEFT | 0x02, BTN_LEFT) != (0, 0x02) {
        return Err("edges right release");
    }

    // clamp_pos: окно целиком в экране, упор со всех четырёх сторон.
    // Окно 300x200 на экране 1024x768.
    let (x, y) = clamp_pos(100, 100, 300, 200, 1024, 768);
    if (x, y) != (100, 100) {
        return Err("clamp inside");
    }
    // Влево и вверх: упор в 0.
    let (x, y) = clamp_pos(-500, -50, 300, 200, 1024, 768);
    if (x, y) != (0, 0) {
        return Err("clamp left/top");
    }
    // Вправо: max_x = screen_w - w = 724 (правый край окна у края экрана).
    let (x, _) = clamp_pos(2000, 0, 300, 200, 1024, 768);
    if x != 1024 - 300 {
        return Err("clamp right (max_x = screen_w - w)");
    }
    // Вниз: max_y = screen_h - h = 568 (нижний край окна у края экрана).
    let (_, y) = clamp_pos(0, 2000, 300, 200, 1024, 768);
    if y != 768 - 200 {
        return Err("clamp bottom (max_y = screen_h - h)");
    }
    // Окно больше экрана: saturating_sub -> 0, прижим к (0,0), без паники.
    let (x, y) = clamp_pos(100, 100, 2000, 2000, 1024, 768);
    if (x, y) != (0, 0) {
        return Err("clamp oversize");
    }

    // Та же геометрия, которой пользуется новый нарисованный слой.
    desktop::shelf_layout_self_test()?;

    Ok("Input self-test passed (edges, clamp bounds, taskbar hit)")
}


/// E2a: публикация мыши в очередь фокусного userland-окна (дедуп).
fn publish_userland_mouse(mx: i32, my: i32, buttons: u8, pressed: u8) {
    use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
    static LX: AtomicI32 = AtomicI32::new(i32::MIN);
    static LY: AtomicI32 = AtomicI32::new(i32::MIN);
    static LB: AtomicU32 = AtomicU32::new(u32::MAX);
    let moved = LX.load(Ordering::Relaxed) != mx || LY.load(Ordering::Relaxed) != my;
    let bch = LB.load(Ordering::Relaxed) != buttons as u32;
    if !moved && !bch { return; }
    // E2b: маршрут по окну ПОД КУРСОРОМ (не по фокусу). Координаты — локальные
    // для окна (surface coords, ровно то, что ждёт window_fill). Движение шлём
    // только из клиентской области: drag за заголовок не должен рисовать.
    let (id, wx, wy, client) = match window::top_at(mx, my) {
        Some((id, reg)) => match window::with_window(id, |w| (w.owner_pid, w.x, w.y)) {
            Some((o, x, y)) if o != 0 => (id, x, y, reg == window::HitRegion::Client),
            _ => return,
        },
        None => return,
    };
    let lx = mx - wx;
    let ly = my - wy;
    if moved {
        LX.store(mx, Ordering::Relaxed); LY.store(my, Ordering::Relaxed);
        if client {
            window::post_event(id, (abi::sys::EV_MOTION << 56) | (((lx as u16) as u64) << 32) | (((ly as u16) as u64) << 16) | ((buttons as u64) & 0xFF));
        }
    }
    if bch {
        LB.store(buttons as u32, Ordering::Relaxed);
        window::post_event(id, (abi::sys::EV_BUTTON << 56) | ((buttons as u64) << 8) | ((pressed as u64) & 1));
    }
}

/// C4a: maximize/restore окна. ЕДИНСТВЕННЫЙ источник этой политики — зовётся
/// и кнопкой □ в заголовке, и пунктом контекстного меню. Консоль не
/// разворачиваем: cols/rows считаются один раз в Console::new. После смены
/// геометрии публикуем Resized (ядерный обработчик) и EV_RESIZED (очередь
/// userland-окна), чтобы приложение пересоздало Surface под новый размер.
fn toggle_maximize(id: window::WindowId, screen_w: usize, screen_h: usize) {
    let _ = window::with_window_mut(id, |w| {
        if w.state == window::WindowState::Normal {
            w.restore = (w.x, w.y, w.w, w.h);
            w.state = window::WindowState::Maximized;
            w.x = 0;
            w.y = 16;
            w.w = screen_w;
            w.h = screen_h - 16 - 48;
        } else if w.state == window::WindowState::Maximized {
            let (rx, ry, rw, rh) = w.restore;
            w.x = rx;
            w.y = ry;
            w.w = rw;
            w.h = rh;
            w.state = window::WindowState::Normal;
        }
    });
    if let Some((nw, nh)) = window::with_window(id, |w| (w.w, w.h)) {
        crate::console::resize_to(id, nw, nh);
        window::dispatch_event(id, WindowEvent::Resized { w: nw, h: nh });
        window::post_event(
            id,
            (abi::sys::EV_RESIZED << 56)
                | (((nw as u64) & 0xFFFF) << 32)
                | (((nh as u64) & 0xFFFF) << 16),
        );
    }
    window::raise_and_focus(id);
}

/// F4: колесо мыши -> событие окну ПОД КУРСОРОМ (как и движение в E2b).
/// Пока только userland-окнам: у консоли нет scrollback, ей событие не нужно.
fn publish_userland_scroll(mx: i32, my: i32, delta: i8) {
    let Some((id, _)) = window::top_at(mx, my) else { return };
    if window::with_window(id, |w| w.owner_pid).unwrap_or(0) == 0 {
        // B7: консоль — колесо листает её scrollback. WINDOWS уже отпущен,
        // поэтому CONSOLE -> WINDOWS внутри scroll_view не образует вложения.
        if window::with_window(id, |w| w.title.as_str() == "console").unwrap_or(false) {
            let gain = crate::mouse::wheel_gain() as i32;
            let step = (i32::from(delta.wrapping_neg()) * gain).clamp(-32, 32);
            crate::console::scroll_view(step);
        }
        return;
    }
    // Знак: драйвер/QEMU отдаёт плюс при колесе «к себе» (вниз), а общая
    // конвенция EV_SCROLL и математика потребителей (`top - delta`) ждут
    // плюс = вверх. Нормализуем здесь, в одной точке.
    let d = delta.wrapping_neg();
    let gain = crate::mouse::wheel_gain() as i32;
    let scaled = (i32::from(d) * gain).clamp(-127, 127) as i8;
    window::post_event(id, (abi::sys::EV_SCROLL << 56) | ((scaled as u8) as u64));
}

/// F6: создание каталога с рабочего стола. Вынесено из inputd: FAT create —
/// это ATA PIO плюс глубокая цепочка вызовов, блокировать насос ввода нельзя.
/// Задача получает собственный стек и завершается сама (shell соберёт код).
extern "C" fn mkdir_task(_arg: u64) {
    for n in 1..=9u32 {
        let name = if n == 1 {
            alloc::string::String::from("/New Folder")
        } else {
            alloc::format!("/New Folder {}", n)
        };
        if crate::vfs::mkdir("/", &name).is_ok() {
            crate::println!("[vfs] created {}", name);
            return;
        }
    }
    crate::println!("[vfs] New Folder: no free name");
}
