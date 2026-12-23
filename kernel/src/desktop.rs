//! Рабочий стол: процедурные обои + панель задач.
use crate::gfx::{self, Surface};
use crate::theme;
use crate::window;
use crate::sync::SpinLock;

#[path = "fonts/onest_title.rs"]
mod onest_title;


pub const TASKBAR_HEIGHT: usize = 80;

mod pixel_mountain;
mod shelf;

pub use shelf::ShelfPointer;
pub const SHELF_OVERLAY_HEIGHT: usize = shelf::OVERLAY_HEIGHT;
pub fn start_shelf() { shelf::start(); }
pub fn draw_shelf_cached(surface: &mut Surface, cache: &mut theme::adaptive::Cache<64>, rev: theme::adaptive::Revision) {
    shelf::draw_cached(surface,cache,rev);
}
pub fn publish_shelf() { shelf::present(); }
pub fn draw_shelf_menu(surface: &mut Surface) { shelf::draw_menu(surface); }
pub fn shelf_pointer(kind: ShelfPointer, x: i32, y: i32, screen_w: usize, screen_h: usize) -> bool {
    shelf::pointer(kind,x,y,screen_w,screen_h)
}
pub fn shelf_pin_path(path: &str) -> bool { shelf::pin_path(path) }
pub fn shelf_accepts_drop(x:i32,y:i32,w:usize,h:usize) -> bool { shelf::accepts_drop(x,y,w,h) }
pub fn shelf_layout_self_test() -> Result<(), &'static str> { shelf::layout_self_test() }
pub fn shelf_launcher_open_app(i:usize) -> bool { shelf::launcher_open_app(i) }
pub fn shelf_launcher_right_app(mx:i32,my:i32,w:usize,h:usize) -> bool {
    launcher_item_at(mx,my,w,h).is_some_and(|i| shelf::launcher_right_app(i,mx,my))
}


pub fn draw_wallpaper(surface: &mut Surface) { pixel_mountain::render(surface,theme::is_light()); }

/// WP15.9 validates the same production wallpaper in both pixel formats.
pub fn wallpaper_self_test() -> Result<&'static str, &'static str> { pixel_mountain::self_test() }

use theme::adaptive::{Cache as InkCache, Rect as InkRect, Revision as InkRevision, Role as InkRole, Style as InkStyle};

fn draw_adaptive_onest<const N:usize>(bb:&mut Surface,x:usize,y:usize,w:usize,text:&str,focused:bool,
                                     cache:&mut InkCache<N>,rev:InkRevision) {
    let width=w.min(bb.width().saturating_sub(x));
    if width==0 || bb.height().saturating_sub(y)<onest_title::HEIGHT || text.is_empty() { return; }
    // The syscall title is limited to 1024 UTF-8 bytes; internal labels are
    // shorter. Keep only the actual chosen foreground/halo for the paint pass.
    let mut choices=[0u8;1024];
    let h=onest_title::HEIGHT;
    let all=InkRect::all(bb);
    let clip=InkRect::new(x.saturating_sub(1) as i32,y.saturating_sub(1) as i32,width+1,h+2);
    let mut n=0;
    onest_title::visit(width,text,focused,|at,glyph_w,mask| {
        let rect=InkRect::new((x+at) as i32,y as i32,glyph_w,h);
        if let Some(slot)=choices.get_mut(n) {
            if let Some(style)=cache.probe_alpha(bb,rect,mask,all,InkRole::Text,rev) {
                *slot=4 | u8::from(style.foreground==0xff_ffff) | (u8::from(style.halo.is_some())<<1);
            }
        }
        n+=1;
    });
    n=0;
    onest_title::visit(width,text,focused,|at,glyph_w,mask| {
        let rect=InkRect::new((x+at) as i32,y as i32,glyph_w,h);
        let choice=choices.get(n).copied().unwrap_or(0);
        n+=1;
        if choice&4==0 { bb.draw_title_coverage(x+at,y,glyph_w,h,mask,theme::text()); return; }
        let foreground=if choice&1!=0 {0xff_ffff} else {0};
        let halo=(choice&2!=0).then_some(0xff_ffff^foreground);
        // painter consumes only the two measured colors; the cached per-glyph
        // survey (not this pigment pair) owns sample/contrast metadata.
        theme::adaptive::paint_alpha_styled(bb,rect,mask,clip,InkStyle{
            foreground,halo,min_sample_ratio_milli:0,samples:0,exhaustive:false,
        });
    });
}

/// Проекция цвета только в хроме окна; акцент и палитра приложений не меняются.
pub(crate) fn neutral_caption(rgb: u32) -> u32 {
    let r = rgb >> 16 & 255;
    let g = rgb >> 8 & 255;
    let b = rgb & 255;
    ((54 * r + 183 * g + 19 * b + 128) >> 8) * 0x01_01_01
}

/// The widget hit geometry continues to come from window::caption_group and
/// caption_btn_x. Ink is chosen after each of the actual fills is painted.
pub fn draw_titlebar(bb: &mut Surface, x: i32, y: i32, w: usize, title: &str, focused: bool, maximized:bool) {
    use crate::deskicons::{Glyph,glyph_alpha20_inner,glyph_for_title};
    let bx = x.max(0) as usize;
    let by = y.max(0) as usize;
    let title_h = crate::window::TITLE_H;
    let btn = crate::window::BTN;
    let all=InkRect::all(bb);
    let rev=InkRevision::new(0,theme::generation(),0);
    let mut ink=InkCache::<0>::new();

    let surface = neutral_caption(theme::surface());
    let raised = neutral_caption(theme::raised());
    let edge = neutral_caption(theme::border());
    bb.fill_rect(bx, by, w, title_h, surface);
    if focused {
        let ray_x = bx + (w.saturating_sub(theme::size::RAY_W)) / 2;
        gfx::rect_filled(bb, ray_x, by, theme::size::RAY_W, theme::size::RAY_H, neutral_caption(theme::text()));
    }
    gfx::hline(bb, bx, by + title_h - 1, w, edge);

    let chip_x = bx + 16;
    let chip_y = by + (title_h.saturating_sub(24)) / 2;
    gfx::rect_rounded_fill(bb, chip_x, chip_y, 24, 24, 6, raised);
    let chip_glyph=InkRect::new((chip_x+4) as i32,(chip_y+4) as i32,16,16);
    let _=ink.alpha_mask(bb,chip_glyph,glyph_alpha20_inner(glyph_for_title(title)),all,InkRole::Icon,rev);

    let tx = bx + 16 + 24 + 10;
    let ty = by + (title_h - onest_title::HEIGHT) / 2;
    let text_limit = bx + w.saturating_sub(98);
    draw_adaptive_onest(bb,tx,ty,text_limit.saturating_sub(tx),title,focused,&mut ink,rev);

    let (group_x,group_y,group_w,btn_y)=crate::window::caption_group(w);
    let group_h=28;
    gfx::rect_rounded_fill(bb,bx+group_x,by+group_y,group_w,group_h,group_h/2,raised);
    gfx::rect_rounded_outline(bb,bx+group_x,by+group_y,group_w,group_h,group_h/2,edge);
    let (mx,my)=crate::mouse::position();
    let ky=by+btn_y;
    for (i,glyph) in [Glyph::Minimize, if maximized {Glyph::Restore} else {Glyph::Maximize}, Glyph::Close].into_iter().enumerate() {
        let px=bx+crate::window::caption_btn_x(w,i);
        let cx=(px+btn/2) as i32;
        let cy=(ky+btn/2) as i32;
        if mx>=px as i32 && mx<(px+btn) as i32 && my>=ky as i32 && my<(ky+btn) as i32 {
            let fill=neutral_caption(if i==2 {theme::danger()} else {theme::border_strong()});
            gfx::circle_filled(bb,cx,cy,(btn/2) as i32,fill);
        }
        gfx::circle_outline(bb,cx,cy,(btn/2) as i32,edge);
        let glyph_box=InkRect::new((px+4) as i32,(ky+4) as i32,16,16);
        let _=ink.alpha_mask(bb,glyph_box,glyph_alpha20_inner(glyph),all,InkRole::Icon,rev);
    }
}

// =============================================================================
// F3: контекстное меню правого клика. Листовой замок CTX (внутри него WINDOWS
// не берётся), поэтому порядок блокировок не нарушается. Открытие/закрытие
// бампит генерацию — композитор пересоберёт кадр.
// =============================================================================

/// (x, y, окно-цель) в экранных координатах; None — меню закрыто.
static CTX: SpinLock<Option<(i32, i32, window::WindowId)>> = SpinLock::new("ctx_menu", None);
const CTX_W: usize = 160;
const CTX_ITEM_H: usize = 28;
const CTX_ITEMS: &[&str] = &["Minimize", "Maximize", "Close"];
/// F3: пункты меню на пустом рабочем столе (Paste — disabled).
const DESK_ITEMS: &[&str] = &["New Folder", "Paste", "Settings", "Sysinfo"];
/// F7: пункты контекстного меню иконки рабочего стола.
const ICON_ITEMS: &[&str] = &["Open", "Delete", "Pin to Shelf"];
/// F3: sentinel вместо id окна = меню рабочего стола.
pub const DESKTOP_CTX: window::WindowId = u32::MAX;
fn ctx_items(id: window::WindowId) -> &'static [&'static str] {
    if id == DESKTOP_CTX { DESK_ITEMS } else if id == crate::deskicons::ICON_CTX { ICON_ITEMS } else { CTX_ITEMS }
}

pub fn ctx_open(x: i32, y: i32, id: window::WindowId) {
    *CTX.lock() = Some((x, y, id));
    window::bump();
}

pub fn ctx_close() {
    let had = CTX.lock().take().is_some();
    if had {
        window::bump();
    }
}

pub fn ctx_is_open() -> bool {
    CTX.lock().is_some()
}

pub fn ctx_target() -> Option<window::WindowId> {
    CTX.lock().map(|(_, _, id)| id)
}

/// Прямоугольник меню с прижимом к краям экрана.
fn ctx_rect(screen_w: usize, screen_h: usize) -> Option<(usize, usize, usize, usize)> {
    let (x, y, cid) = (*CTX.lock())?;
    let h = ctx_items(cid).len() * CTX_ITEM_H;
    let x = (x.max(0) as usize).min(screen_w.saturating_sub(CTX_W));
    let y = (y.max(0) as usize).min(screen_h.saturating_sub(h));
    Some((x, y, CTX_W, h))
}

/// Индекс пункта под курсором либо None (мимо меню).
pub fn ctx_hit(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<usize> {
    let (x, y, w, h) = ctx_rect(screen_w, screen_h)?;
    if mx < x as i32 || mx >= (x + w) as i32 || my < y as i32 || my >= (y + h) as i32 {
        return None;
    }
    let k = ((my - y as i32) as usize) / CTX_ITEM_H;
    if k < ctx_items(ctx_target().unwrap_or(0)).len() { Some(k) } else { None }
}

pub fn draw_ctx(bb: &mut Surface, screen_w: usize, screen_h: usize) {
    let Some((x, y, w, h)) = ctx_rect(screen_w, screen_h) else { return };
    gfx::rect_rounded_fill(bb, x, y, w, h, theme::radius::LG, theme::panel());
    gfx::rect_rounded_outline(bb, x, y, w, h, theme::radius::LG, theme::border());
    let desk = ctx_target() == Some(DESKTOP_CTX);
    let items = ctx_items(ctx_target().unwrap_or(0));
    for (k, title) in items.iter().enumerate() {
        let iy = y + k * CTX_ITEM_H;
        let (mx, my) = crate::mouse::position();
        let hover = mx >= x as i32 && mx < (x + w) as i32 && my >= iy as i32
            && my < (iy + CTX_ITEM_H) as i32 && !(desk && k == 1);
        let fill = if hover { theme::accent_hover() } else { theme::panel() };
        if hover {
            let rr = theme::radius::SM;
            let ry = if k == 0 { rr } else { 0 };
            let rh = if k + 1 == items.len() { CTX_ITEM_H.saturating_sub(rr) } else { CTX_ITEM_H };
            gfx::rect_rounded_fill(bb, x, iy + ry, w, rh, rr, fill);
        }
        for (j, ch) in title.bytes().take((w - 16) / 8).enumerate() {
            let cfg = if desk && k == 1 { theme::border() } else { theme::text() };
            bb.draw_char(x + 8 + j * 8, iy + 6, ch, cfg, fill);
        }
    }
}

/// C3: сигнатура наведения на хром. Композитор сравнивает её между кадрами и
/// бампает генерацию: без этого движение мыши не вызывало бы пересборку и hover
/// не обновлялся. Замки берутся последовательно, без вложения.
pub fn hover_signature(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> u64 {
    let mut sig = shelf::hover_signature(mx,my,screen_w,screen_h);
    if is_launcher_open() {
        sig |= 1 | (launcher_item_at(mx,my,screen_w,screen_h).map_or(0,|i|i as u64+1) << 24);
    }
    sig
}

/// Лаунчер «Ядро» (WP15.6)
static LAUNCHER_OPEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn is_launcher_open() -> bool {
    LAUNCHER_OPEN.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn toggle_launcher() {
    let cur = is_launcher_open();
    LAUNCHER_OPEN.store(!cur, core::sync::atomic::Ordering::Relaxed);
}

pub fn close_launcher() {
    LAUNCHER_OPEN.store(false, core::sync::atomic::Ordering::Relaxed);
}

pub const LAUNCHER_W: usize = 240;
pub const LAUNCHER_H: usize = 220;

pub fn launcher_rect(screen_w:usize,screen_h:usize)->(usize,usize,usize,usize) {
    launcher_rect_for(screen_w,screen_h,false)
}
pub fn launcher_rect_drawing(screen_w:usize,screen_h:usize)->(usize,usize,usize,usize) {
    launcher_rect_for(screen_w,screen_h,true)
}
fn launcher_rect_for(screen_w: usize, screen_h: usize,drawing:bool) -> (usize,usize,usize,usize) {
    let w=LAUNCHER_W.min(screen_w);
    let h=LAUNCHER_H.min(screen_h);
    let x=shelf::launcher_x(screen_w,screen_h,drawing).min(screen_w.saturating_sub(w));
    let y=screen_h.saturating_sub(TASKBAR_HEIGHT + h + 8);
    (x,y,w,h)
}

pub fn draw_launcher(surface: &mut Surface) {
    if !is_launcher_open() {
        return;
    }
    let (lx,ly,lw,lh)=launcher_rect_drawing(surface.width(),surface.height());
    if lw < LAUNCHER_W || lh < LAUNCHER_H { return; }

    gfx::rect_rounded_fill(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::elevated());
    gfx::rect_rounded_outline(surface, lx, ly, LAUNCHER_W, LAUNCHER_H, theme::radius::LG, theme::border());

    use crate::deskicons::{Glyph,glyph_alpha20_inner};
    let rev=InkRevision::new(0,theme::generation(),0);
    let clip=InkRect::all(surface);
    let mut ink=InkCache::<0>::new();
    draw_adaptive_onest(surface,lx+16,ly+16,LAUNCHER_W-32,"QAH",true,&mut ink,rev);
    gfx::hline(surface, lx + 12, ly + 36, LAUNCHER_W - 24, theme::border());
    let items = [
        ("Заметки", Glyph::Notes), ("Рисование",Glyph::Paint),
        ("Файлы",Glyph::Files), ("Сведения",Glyph::Sysinfo),
    ];
    let (cmx,cmy)=crate::mouse::position();
    let item_y_start=ly+46;
    let item_h=34;
    for (i,(name,glyph)) in items.into_iter().enumerate() {
        let iy=item_y_start+i*item_h;
        let hover=cmx>=(lx+12) as i32 && cmx<(lx+LAUNCHER_W-12) as i32 && cmy>=iy as i32 && cmy<(iy+item_h) as i32;
        if hover { gfx::rect_rounded_fill(surface,lx+12,iy,LAUNCHER_W-24,item_h,theme::radius::MD,theme::raised()); }
        let r=InkRect::new((lx+22) as i32,(iy+9) as i32,16,16);
        let _=ink.alpha_mask(surface,r,glyph_alpha20_inner(glyph),clip,InkRole::Icon,rev);
        draw_adaptive_onest(surface,lx+52,iy+9,LAUNCHER_W-72,name,hover,&mut ink,rev);
    }
}

fn launcher_item_at(mx:i32,my:i32,screen_w:usize,screen_h:usize)->Option<usize> {
    if !is_launcher_open() { return None; }
    let (x,y,w,h)=launcher_rect(screen_w,screen_h);
    if w < LAUNCHER_W || h < LAUNCHER_H || mx < (x+12) as i32 || mx >= (x+w-12) as i32 || my < (y+46) as i32 { return None; }
    let row=(my as usize-y-46)/34;
    (row<4).then_some(row)
}

pub fn launcher_hit(mx: i32, my: i32, screen_w: usize, screen_h: usize) -> Option<usize> {
    launcher_item_at(mx,my,screen_w,screen_h)
}



/// Пульт: нечётный токен = открытие данного экземпляра. Новое меню не
/// принимает координаты старого или ещё не показанного кадра.
static PULSER_STATE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn pulser_epoch() -> Option<u64> {
    let token = PULSER_STATE.load(core::sync::atomic::Ordering::Acquire);
    (token & 1 != 0).then_some(token)
}

pub fn is_pulser_open() -> bool { pulser_epoch().is_some() }

pub(crate) fn open_pulser() {
    use core::sync::atomic::Ordering::{AcqRel, Acquire};
    let _ = PULSER_STATE.try_update(AcqRel, Acquire, |n| {
        (n & 1 == 0 && n < u64::MAX - 1).then(|| n + 1)
    });
}

pub fn close_pulser() {
    use core::sync::atomic::Ordering::{AcqRel, Acquire};
    let _ = PULSER_STATE.try_update(AcqRel, Acquire, |n| (n & 1 != 0).then(|| n + 1));
}

/// Only retire the popup that a coherent frame could no longer display.
pub(crate) fn retire_pulser(epoch: u64) {
    use core::sync::atomic::Ordering::{AcqRel, Acquire};
    if epoch & 1 != 0 && let Some(closed) = epoch.checked_add(1) {
        let _ = PULSER_STATE.compare_exchange(epoch, closed, AcqRel, Acquire);
    }
}

pub fn title_font_self_test() -> Result<(), &'static str> {
    onest_title::self_test()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PulserAction { Settings, Sysinfo }

const PULSER_W: usize = 176;
const PULSER_H: usize = 100;
const PULSER_PAD: usize = 8;
const PULSER_HEAD: usize = 34;
const PULSER_ROW: usize = 29;

#[derive(Clone, Copy)]
pub(crate) struct PulserLayout {
    pub(crate) screen: (usize, usize),
    pub(crate) epoch: u64,
    rect: gfx::Rect,
}

impl PulserLayout {
    pub(crate) fn fits_below(anchor: gfx::Rect, w: usize, h: usize) -> bool {
        w >= PULSER_W + 8 && anchor.y + anchor.h + 6 + PULSER_H + 4 <= h
    }

    pub(crate) fn anchored(anchor: gfx::Rect, w: usize, h: usize, epoch: u64) -> Option<Self> {
        if !Self::fits_below(anchor, w, h) { return None; }
        let x = (anchor.x + anchor.w / 2).saturating_sub(PULSER_W / 2)
            .clamp(4, w - PULSER_W - 4);
        let y = anchor.y + anchor.h + 6;
        Some(Self { screen: (w, h), epoch, rect: gfx::Rect { x, y, w: PULSER_W, h: PULSER_H } })
    }

    fn rows(self) -> [(gfx::Rect, PulserAction); 2] {
        let r = self.rect;
        let rect = gfx::Rect { x: r.x + PULSER_PAD, y: r.y + PULSER_HEAD,
            w: r.w - PULSER_PAD * 2, h: PULSER_ROW };
        [(rect, PulserAction::Settings),
         (gfx::Rect { y: rect.y + PULSER_ROW, ..rect }, PulserAction::Sysinfo)]
    }

    pub(crate) fn hit(self, x: i32, y: i32) -> Option<PulserAction> {
        let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y)) else { return None };
        self.rows().into_iter().find(|(r, _)| r.x <= x && x < r.x + r.w
            && r.y <= y && y < r.y + r.h).map(|(_, action)| action)
    }
}

pub(crate) fn draw_pulser(surface: &mut Surface, layout: PulserLayout) {
    use crate::deskicons::{Glyph, glyph_alpha20_inner};
    let r = layout.rect;
    let base = neutral_caption(theme::elevated());
    let edge = neutral_caption(theme::border());
    gfx::rect_rounded_fill(surface, r.x, r.y, r.w, r.h, theme::radius::LG, base);
    gfx::rect_rounded_outline(surface, r.x, r.y, r.w, r.h, theme::radius::LG, edge);
    gfx::hline(surface, r.x + 12, r.y + 30, r.w - 24, edge);
    let mut ink = InkCache::<0>::new();
    let rev = InkRevision::new(0, theme::generation(), layout.epoch);
    draw_adaptive_onest(surface, r.x + 15, r.y + 10, r.w - 30, "Пульт", true, &mut ink, rev);

    let (mx, my) = crate::mouse::position();
    let hovered = layout.hit(mx, my);
    for (row, action) in layout.rows() {
        let hot = hovered == Some(action);
        if hot {
            gfx::rect_rounded_fill(surface, row.x, row.y, row.w, row.h,
                theme::radius::MD, neutral_caption(theme::raised()));
        }
        let (label, glyph) = match action {
            PulserAction::Settings => ("Настройки", Glyph::Launcher),
            PulserAction::Sysinfo => ("Сведения", Glyph::Sysinfo),
        };
        let glyph_box = InkRect::new((row.x + 8) as i32, (row.y + 6) as i32, 16, 16);
        let clip = InkRect::new(row.x as i32, row.y as i32, row.w, row.h);
        let _ = ink.alpha_mask(surface, glyph_box, glyph_alpha20_inner(glyph), clip, InkRole::Icon, rev);
        draw_adaptive_onest(surface, row.x + 32, row.y + 9, row.w - 40, label, hot, &mut ink, rev);
    }
}

/// Уведомления-капсулы (WP15.8, философия Zero-Nagging)
#[derive(Clone, Copy)]
pub struct Notification {
    pub text: [u8; 32],
    pub len: usize,
    pub expires_at: u64,
}

static NOTIFICATIONS: crate::sync::SpinLock<[Option<Notification>; 3]> = crate::sync::SpinLock::new("notifications", [None, None, None]);

pub fn push_notification(msg: &str) {
    let mut guard = NOTIFICATIONS.lock();
    let now = crate::time::uptime_ms();
    let expires = now + 4000;
    
    let mut buf = [0u8; 32];
    let bytes = msg.as_bytes();
    let len = bytes.len().min(32);
    buf[..len].copy_from_slice(&bytes[..len]);

    let mut placed = false;
    for slot in guard.iter_mut() {
        if slot.is_none() {
            *slot = Some(Notification { text: buf, len, expires_at: expires });
            placed = true;
            break;
        }
    }
    if !placed {
        guard[0] = guard[1];
        guard[1] = guard[2];
        guard[2] = Some(Notification { text: buf, len, expires_at: expires });
    }
    // Строка в журнале — есть на что опереться в смоук-тесте (капсула появилась).
    crate::log_info!("notification: {}", core::str::from_utf8(&buf[..len]).unwrap_or("<bad utf8>"));
}

pub fn draw_notifications(surface: &mut Surface) {
    let mut guard = NOTIFICATIONS.lock();
    let now = crate::time::uptime_ms();
    let w = surface.width();
    
    let cap_w = 260;
    let cap_h = 36;
    let right_margin = 16;
    let top_margin = 16;
    let mut active_count = 0;

    for item in guard.iter_mut() {
        if let Some(n) = item {
            if now > n.expires_at {
                *item = None;
                continue;
            }
            let cx = w.saturating_sub(cap_w + right_margin);
            let cy = top_margin + active_count * (cap_h + 8);

            gfx::rect_rounded_fill(surface, cx, cy, cap_w, cap_h, theme::radius::LG, theme::elevated());
            gfx::rect_rounded_outline(surface, cx, cy, cap_w, cap_h, theme::radius::LG, theme::border());

            gfx::circle_filled(surface, (cx + 18) as i32, (cy + cap_h / 2) as i32, 4, theme::accent());

            for (j, &ch) in n.text[..n.len].iter().enumerate() {
                surface.draw_char(cx + 32 + j * 8, cy + 10, ch, theme::text(), theme::elevated());
            }

            active_count += 1;
        }
    }
}

