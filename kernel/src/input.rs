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
use crate::mouse::{self, BTN_LEFT};
use crate::scheduler;
use crate::window::{self, HitRegion, WindowEvent};

/// Состояние перетаскивания: id окна и смещение курсора от его левого
/// верхнего угла на момент захвата (grab offset, в пикселях, >= 0).
struct Drag {
    id: window::WindowId,
    grab_dx: i32,
    grab_dy: i32,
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
                        // WP15.5: закрепить/снять приложение, файл или папку.
                        1 => {
                            if let Some((kind, path)) = crate::deskicons::pin_target(sel) {
                                crate::pins::toggle(kind, &path);
                            }
                        }
                        2 => crate::deskicons::request_delete(sel),
                        _ => {}
                    }
                    desktop::ctx_close();
                    continue;
                }
                if id == desktop::PIN_CTX {
                    if let Some(i) = desktop::ctx_pin_index() {
                        match k {
                            0 => crate::pins::launch_index(i),
                            1 => crate::pins::unpin_index(i),
                            _ => {}
                        }
                    }
                    desktop::ctx_close();
                    continue;
                }
                if id == desktop::DESKTOP_CTX {
                    match k {
                        0 => {
                            // F6: файловая операция вне насоса ввода (свой стек задачи).
                            let _ = crate::scheduler::spawn_kernel("mkdir", mkdir_task, 0);
                        }
                        2 => { crate::process::launch_desktop(crate::process::GuiSource::Menu, "/bin/settings.elf", &[alloc::string::String::from("settings")], "/"); }
                        3 => { crate::process::launch_desktop(crate::process::GuiSource::Menu, "/bin/sysinfo.elf", &[alloc::string::String::from("sysinfo")], "/"); }
                        _ => {}
                    }
                    desktop::ctx_close();
                    continue;
                }
                match k {
                    0 => {
                        let _ = window::with_window_mut(id, |w| {
                            w.state = window::WindowState::Minimized;
                            w.focused = false;
                        });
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
            desktop::ctx_close();
            continue;
        }
        // F3: ПКМ — контекстное меню окна под курсором (пусто — закрыть меню).
        // WP15.5: ПКМ по пункту открытого лаунчера закрепляет/снимает
        // приложение, ПКМ по плитке закреплённого — её меню Open/Unpin;
        // панель и лаунчер рисуются поверх окон, поэтому разбираются раньше.
        if pressed & mouse::BTN_RIGHT != 0 {
            if desktop::is_launcher_open() {
                if let Some(idx) = desktop::launcher_hit(mx, my, screen_h) {
                    if let Some((_name, path)) = desktop::launcher_app(idx) {
                        crate::pins::toggle(crate::pins::Kind::App, path);
                    }
                    desktop::close_launcher();
                    continue;
                }
            }
            if let Some(i) = desktop::pins_hit(mx, my, screen_h, crate::pins::count()) {
                desktop::ctx_open_pin(mx, my, i);
                continue;
            }
            match window::top_at(mx, my) {
                Some((id, _)) => {
                    window::raise_and_focus(id);
                    desktop::ctx_open(mx, my, id);
                }
                None => match crate::deskicons::hit(mx, my, screen_w) {
                    Some(i) => { crate::deskicons::select(Some(i)); desktop::ctx_open(mx, my, crate::deskicons::ICON_CTX); }
                    None => desktop::ctx_open(mx, my, desktop::DESKTOP_CTX),
                },
            }
        }
        // WP15.7: Пульт — оверлей поверх окон (панель раскрывается над
        // окном консоли), поэтому его клики разбираются до hit-test окон,
        // как контекстное меню выше. Открытый Пульт поглощает клик:
        // пункт запускает окно, кнопка закрывает, клик мимо — закрывает.
        if pressed & BTN_LEFT != 0 && desktop::is_pulser_open() {
            if let Some(idx) = desktop::pulser_hit(mx, my, screen_w) {
                match idx {
                    // «Настройки» — обычное окно настроек, без пресета.
                    0 => { crate::process::launch_desktop(crate::process::GuiSource::Menu, "/bin/settings.elf", &[alloc::string::String::from("settings")], "/"); }
                    // «Сведения».
                    1 => { crate::process::launch_desktop(crate::process::GuiSource::Menu, "/bin/sysinfo.elf", &[alloc::string::String::from("sysinfo")], "/"); }
                    _ => {}
                }
            }
            desktop::close_pulser();
            continue;
        }
        if pressed & BTN_LEFT != 0 && desktop::pulser_button_hit(mx, my, screen_w) {
            desktop::toggle_pulser();
            desktop::close_launcher();
            continue;
        }
        // WP15.6/WP15.5: лаунчер и нижняя панель — оверлей поверх окон
        // (панель перекрывает окно консоли и нижнюю рамку развёрнутого
        // окна), поэтому их клики разбираются до hit-test окон, как
        // Пульт выше. Открытый лаунчер поглощает клик: пункт запускает
        // приложение, клик мимо (в т.ч. по окну и по кнопке «Ядро»)
        // закрывает и не уходит окну под панелью.
        if pressed & BTN_LEFT != 0 && desktop::is_launcher_open() {
            if let Some(idx) = desktop::launcher_hit(mx, my, screen_h) {
                if let Some((name, path)) = desktop::launcher_app(idx) {
                    crate::process::launch_desktop(
                        crate::process::GuiSource::Menu,
                        path,
                        &[alloc::string::String::from(name)],
                        "/",
                    );
                }
            }
            desktop::close_launcher();
            continue;
        }
        if pressed & BTN_LEFT != 0 && desktop::launcher_button_hit(mx, my, screen_h) {
            desktop::toggle_launcher();
            desktop::close_pulser();
            continue;
        }
        if pressed & BTN_LEFT != 0 {
            // Клик по плитке закреплённого запускает объект (WP15.5).
            let pin_count = crate::pins::count();
            if let Some(i) = desktop::pins_hit(mx, my, screen_h, pin_count) {
                crate::pins::launch_index(i);
                continue;
            }
            let items = window::list();
            if let Some(k) = desktop::taskbar_hit(mx, my, screen_w, screen_h, items.len(), pin_count) {
                if let Some((id, ..)) = items.get(k) {
                    window::raise_and_focus(*id);
                }
                continue;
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
                    let _ = window::with_window_mut(id, |w| {
                        w.state = window::WindowState::Minimized;
                        w.focused = false;
                    });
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
                        if dbl { crate::deskicons::open(i); last_icon = None; }
                        continue;
                    }
                    crate::deskicons::select(None);
                    // Лаунчер, кнопка «Ядро», плитки закреплённых и задач
                    // разобраны до hit-test окон выше (WP15.6/WP15.5);
                    // здесь остался пустой стол.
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

    // C2b: taskbar_hit — ЭКРАННЫЕ координаты -> индекс кнопки окна.
    // Панель 48px внизу экрана 768 => верх панели 720, кнопка 0: y 728..760.
    let (bx, by, bw, bh) = desktop::taskbar_button_rect(0, 0);
    let cx = (bx + bw / 2) as i32;
    let cy = (768 - desktop::TASKBAR_HEIGHT + by + bh / 2) as i32;
    if desktop::taskbar_hit(cx, cy, 1024, 768, 1, 0) != Some(0) {
        return Err("taskbar hit: button 0 center");
    }
    // Выше панели кнопок нет.
    if desktop::taskbar_hit(cx, 700, 1024, 768, 1, 0).is_some() {
        return Err("taskbar hit: above bar");
    }
    // Нет окон — нет кнопок.
    if desktop::taskbar_hit(cx, cy, 1024, 768, 0, 0).is_some() {
        return Err("taskbar hit: no windows");
    }
    // Кнопка 1 не ловится, пока окно одно.
    let (bx1, ..) = desktop::taskbar_button_rect(1, 0);
    if desktop::taskbar_hit((bx1 + 4) as i32, cy, 1024, 768, 1, 0).is_some() {
        return Err("taskbar hit: index >= count");
    }

    Ok("Input self-test passed (edges, clamp bounds, taskbar hit)")
}


/// E2a: публикация мыши в очередь фокусного userland-окна (дедуп).
fn publish_userland_mouse(mx: i32, my: i32, buttons: u8, pressed: u8) {
    use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
    // Не i32::MIN/u32::MAX сентинелы: соседние статики 0x80000000,0xffffffff
    // складываются в qword link-base и check_kernel_relocs видит «указатель».
    static SEEN: AtomicBool = AtomicBool::new(false);
    static LX: AtomicI32 = AtomicI32::new(0);
    static LY: AtomicI32 = AtomicI32::new(0);
    static LB: AtomicU32 = AtomicU32::new(0);
    let seen = SEEN.swap(true, Ordering::Relaxed);
    let moved = !seen || LX.load(Ordering::Relaxed) != mx || LY.load(Ordering::Relaxed) != my;
    let bch = !seen || LB.load(Ordering::Relaxed) != buttons as u32;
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
