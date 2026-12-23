//! Borderless application and document shelves. Disk I/O belongs to shelfd,
//! never to the compositing or pointer loops.
mod model;
use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use abi::sys::{errno, open_flags::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY}};
use crate::{deskicons::{self, Glyph}, gfx::{self, Surface}, process, scheduler, sync::SpinLock,
    theme::{self, adaptive::{Cache, Rect as ContrastRect, Revision, Role}}, vfs, window};
use model::{App, Layout, PathKind, PathPin, Pins, Record, Rect};

pub const OVERLAY_HEIGHT: usize = model::BAND;
use model::RECORD_PATHS;
const MENU_W: usize = 180;
const MENU_ITEM: usize = 26;
const ICON: usize = 20;
const QUEUE_LIMIT: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ShelfPointer { LeftDown, LeftUp, RightDown, RightUp, Move }

#[derive(Clone, PartialEq, Eq)]
enum Target {
    Launcher,
    App(App),
    Window(window::WindowId),
    Path(PathPin),
}
struct Item { key: Target, label: String, glyph: Glyph, open: bool, active: bool, pinned: bool, instances: usize }
#[derive(Clone, PartialEq, Eq)]
struct Hit { area: Rect, key: Target, pinned: bool, instances: usize }
struct Painted { w: usize, h: usize, hits: Vec<Hit>, menu:Option<Menu> }
#[derive(Clone)]
struct Menu { epoch:u64, hit: Hit }
struct Press { x: i32, y: i32, target: Option<Hit>, drag: bool }
enum Job {
    Open(Target),
    PinPath(String),
    SetPin(Target, bool),
    Reorder(Target, Target),
}
struct Shared {
    pins: Option<Pins>,
    frames: model::Deck<Painted>,
    menu: Option<Menu>,
    menu_epoch:u64,
    left: Option<Press>,
    right: bool,
    queue: VecDeque<Job>,
}
static SHARED: SpinLock<Shared> = SpinLock::new("shelf", Shared {
    pins: None, frames: model::Deck::new(), menu: None, menu_epoch:0, left: None, right: false, queue: VecDeque::new(),
});
static WORKER: AtomicBool = AtomicBool::new(false);

pub fn layout_self_test() -> Result<(), &'static str> { model::layout_self_test() }

pub fn start() {
    if !WORKER.swap(true, Ordering::AcqRel) && scheduler::spawn_kernel("shelfd", worker, 0).is_err() {
        WORKER.store(false, Ordering::Release);
        super::push_notification("Shelf worker unavailable");
    }
}
fn queue(job: Job) -> bool {
    start();
    let ok = {
        let mut s = SHARED.lock();
        if !WORKER.load(Ordering::Acquire) || s.queue.len() >= QUEUE_LIMIT { false }
        else { s.queue.push_back(job); true }
    };
    if !ok { super::push_notification("Shelf busy; try again"); }
    ok
}
pub fn pin_path(path: &str) -> bool {
    if !real_path(path) {
        super::push_notification("This path cannot be pinned");
        return false;
    }
    queue(Job::PinPath(String::from(path)))
}
pub fn launcher_open_app(i: usize) -> bool {
    App::from_launcher(i).is_some_and(|app| queue(Job::Open(Target::App(app))))
}
fn pins() -> Pins {
    let saved = SHARED.lock().pins.clone();
    saved.unwrap_or_else(Pins::defaults)
}
fn app_glyph(app: App) -> Glyph {
    match app { App::Files => Glyph::Files, App::Notes => Glyph::Notes, App::Paint => Glyph::Paint, App::Sysinfo => Glyph::Sysinfo }
}
fn app_item(app: App, open: bool, active: bool, pinned: bool) -> Item {
    Item { key: Target::App(app), label: String::from(app.label()), glyph: app_glyph(app), open, active, pinned, instances: usize::from(open) }
}
fn items() -> (Vec<Item>, Vec<Item>) {
    let pins = pins();
    let mut left = alloc::vec![Item { key:Target::Launcher, label:String::from("Лаунчер"),
        glyph:Glyph::Launcher, open:super::is_launcher_open(), active:false, pinned:false, instances:0 }];
    for a in pins.apps { left.push(app_item(a, false, false, true)); }
    for (id, title, focused, minimized) in window::list() {
        let active = focused && !minimized;
        if let Some(app) = App::from_title(&title) {
            if let Some(i) = left.iter_mut().find(|i| i.key == Target::App(app)) {
                i.open = true; i.active |= active; i.instances += 1;
            } else {
                left.push(app_item(app, true, active, false));
            }
        } else {
            let glyph = deskicons::glyph_for_title(&title);
            left.push(Item { key:Target::Window(id), label:title, glyph, open:true, active, pinned:false, instances:1 });
        }
    }
    for item in &mut left {
        if item.instances > 1 { item.label = alloc::format!("{} | {}", item.label, item.instances); }
    }
    let right = pins.paths.into_iter().map(|p| {
        let label = if p.path == "/" { String::from("/") }
            else { String::from(p.path.rsplit('/').next().unwrap_or(&p.path)) };
        let glyph = match p.kind { PathKind::Folder => Glyph::Folder, PathKind::Text => Glyph::Document };
        Item { key:Target::Path(p), label, glyph, open:false, active:false, pinned:true, instances:0 }
    }).collect();
    (left, right)
}
fn contrast(rev: Revision, cache: &mut Cache<64>, surface: &Surface, r: Rect, role: Role) -> (u32, Option<u32>) {
    cache.probe(surface, ContrastRect::new(r.x as i32, r.y as i32, r.w, r.h), role, rev)
        .map_or((theme::text(),None), |s| (s.foreground, s.halo))
}
/// Horizontal half-open bounds of the glyph's actual nonzero coverage.
fn raster_ink_columns(mask: &[u8], width: usize) -> Option<(usize, usize)> {
    let (mut first, mut end) = (width, 0);
    for row in mask.chunks_exact(width) {
        if let Some(left) = row.iter().position(|&a| a != 0) {
            first = first.min(left);
            end = end.max(row.iter().rposition(|&a| a != 0).unwrap_or(left) + 1);
        }
    }
    (first < end).then_some((first, end))
}

fn tooltip_geometry(screen_w: usize, icon_x: usize, icon: &[u8; 256], label: &str) -> Option<(usize, usize)> {
    // Keep the existing word truncation and four-pixel screen margins.
    let width = (label.chars().take(25).count() * 9 + 3).min(screen_w.saturating_sub(8));
    let (mut first, mut end) = (width, 0);
    super::onest_title::visit(width, label, false, |at, w, mask| {
        if let Some((l, r)) = raster_ink_columns(mask, w) {
            first = first.min(at + l);
            end = end.max(at + r);
        }
    });
    if first >= end { return None; }
    let (icon_left, icon_end) = raster_ink_columns(icon, 16)?;
    // Work in doubled pixel positions; exact half-pixel ties round right.
    // Contrast outlines are not included: moving across a light/dark patch
    // must not change the label's position.
    let center2 = icon_x * 2 + icon_left + icon_end;
    let offset2 = center2.saturating_sub(first + end);
    let x = offset2.div_ceil(2).clamp(4, screen_w - width - 4);
    Some((x, width))
}

fn dotted_rail(surface:&mut Surface, cache:&mut Cache<64>, rev:Revision, x:usize, end:usize, y:usize) {
    if x >= end { return; }
    let (ink, _) = contrast(rev, cache, surface, Rect{x,y,w:end-x,h:1}, Role::Icon);
    for px in (x..end).step_by(4) { surface.draw_title_coverage(px,y,1,1,&[74],ink); }
}
/// Compositor owns the retained cache and revision of its *clean* underlay.
pub fn draw_cached(surface: &mut Surface, cache: &mut Cache<64>, rev: Revision) {
    let (w,h) = (surface.width(),surface.height());
    let (left,right) = items();
    let layout = Layout::new(w,h,left.len(),right.len());
    let (mx,my) = crate::mouse::position();
    let clip = ContrastRect::all(surface);
    let mut hits = Vec::new();
    let mut hover = None;
    for (right_hand, group) in [(false,&left),(true,&right)] {
        let mut rail: Option<(usize,usize)> = None;
        for (n,item) in group.iter().enumerate() {
            let Some(r) = layout.slot(right_hand,n) else { break };
            if r.y.saturating_add(r.h) > h { break; }
            let gx = r.x + (r.w-ICON)/2;
            let gy = r.y + (r.h-ICON)/2;
            let over = r.contains(mx,my);
            let boxed = over || item.key == Target::Launcher;
            let ink = Rect{x:gx+2,y:gy+2,w:16,h:16};
            if over {
                let (base, _) = contrast(rev,cache,surface,ink,Role::Icon);
                let bg = if (base & 0x00ff00) > 0x008000 { 0xeee9dd } else { 0x292620 };
                gfx::rect_rounded_fill(surface,r.x,r.y,r.w,r.h,8,bg);
            } else if item.key == Target::Launcher {
                gfx::rect_rounded_fill(surface,gx.saturating_sub(4),gy.saturating_sub(4),ICON+8,ICON+8,5,0x211e19);
            }
            let ink_box = ContrastRect::new(ink.x as i32,ink.y as i32,ink.w,ink.h);
            let glyph = deskicons::glyph_alpha20_inner(item.glyph);
            if over { hover = Some((r.y, ink.x, glyph, item.label.as_str())); }
            if boxed {
                // The exact 16px mask (and its halo) sits wholly inside the
                // flat center of these two buttons. One actual post-fill pixel
                // represents that matte; do not poison the bare-underlay cache.
                let center=ContrastRect::new((gx+ICON/2) as i32,(gy+ICON/2) as i32,1,1);
                if let Some(style)=Cache::<0>::new().probe(surface,center,Role::Icon,rev) {
                    theme::adaptive::paint_alpha_styled(surface,ink_box,glyph,clip,style);
                }
            } else {
                let _ = cache.alpha_mask(surface,ink_box,glyph,clip,Role::Icon,rev);
            }
            let cx = r.x + r.w/2;
            let mark_y = r.y + r.h + 4;
            if item.open {
                let len = if item.active { 14 } else { 4 };
                let dot = Rect{x:cx.saturating_sub(len/2),y:mark_y,w:len,h:2};
                let (mark, _) = contrast(rev,cache,surface,dot,Role::Icon);
                gfx::rect_filled(surface,dot.x,dot.y,dot.w,dot.h,mark);
            }
            if right_hand && item.pinned {
                let dot = Rect{x:gx+ICON-1,y:gy.saturating_sub(4),w:2,h:2};
                // This dot can be inside the hover tile; measure the actual fill.
                let mark = if over {
                    Cache::<0>::new().probe(surface,ContrastRect::new(dot.x as i32,dot.y as i32,dot.w,dot.h),Role::Icon,rev)
                        .map_or(theme::text(),|s|s.foreground)
                } else { contrast(rev,cache,surface,dot,Role::Icon).0 };
                gfx::rect_filled(surface,dot.x,dot.y,dot.w,dot.h,mark);
            }
            rail = Some((rail.map_or(r.x, |(x,_)| x),r.x+r.w));
            hits.push(Hit{area:r,key:item.key.clone(),pinned:item.pinned,instances:item.instances});
        }
        if let Some((x,end))=rail { dotted_rail(surface,cache,rev,x,end,h.saturating_sub(14)); }
    }
    if let Some((slot_y, icon_x, glyph, label)) = hover {
        if let Some((x, width)) = tooltip_geometry(w, icon_x, glyph, label) {
            super::draw_adaptive_onest(surface, x, slot_y.saturating_sub(26), width, label, false, cache, rev);
        }
    }
    let obsolete={
        let mut state=SHARED.lock();
        let menu=state.menu.clone();
        state.frames.stage(Painted{w,h,hits,menu})
    };
    drop(obsolete);
}

pub fn present() {
    let obsolete = SHARED.lock().frames.publish();
    drop(obsolete);
}

pub fn launcher_x(w: usize,h: usize,drawing:bool) -> usize {
    let s = SHARED.lock();
    let frame=if drawing {s.frames.drawing()} else {s.frames.shown()};
    frame.filter(|p|p.w==w && p.h==h).and_then(|p|p.hits.first())
        .map_or(w / 2, |hit| hit.area.x)
}
fn menu_rect(m:&Menu,w:usize,h:usize)->Rect {
    model::popup_rect(m.hit.area,w,h,menu_count(m),MENU_W,MENU_ITEM)
}
fn menu_count(m:&Menu)->usize {
    if matches!(m.hit.key,Target::App(_) | Target::Path(_)) { 2 } else { 1 }
}
fn shown_menu(s:&Shared,w:usize,h:usize)->Option<&Menu> {
    s.frames.shown().filter(|f|f.w==w && f.h==h)?.menu.as_ref()
}
fn set_menu(s:&mut Shared,hit:Option<Hit>) {
    if let Some(hit)=hit {
        s.menu_epoch=s.menu_epoch.wrapping_add(1);
        s.menu=Some(Menu{epoch:s.menu_epoch,hit});
    } else { s.menu=None; }
}
pub fn draw_menu(surface: &mut Surface) {
    let (w,h)=(surface.width(),surface.height());
    let menu={
        let state=SHARED.lock();
        state.frames.drawing().filter(|f|f.w==w && f.h==h).and_then(|f|f.menu.clone())
    };
    let Some(m)=menu else {return;};
    let r = menu_rect(&m,surface.width(),surface.height());
    if r.w < 18 || r.h < MENU_ITEM { return; }
    let bg = theme::panel();
    gfx::rect_rounded_fill(surface,r.x,r.y,r.w,r.h,7,bg);
    gfx::rect_rounded_outline(surface,r.x,r.y,r.w,r.h,7,theme::border());
    let (mx,my) = crate::mouse::position();
    for row in 0..menu_count(&m) {
        let y = r.y+row*MENU_ITEM;
        if y+MENU_ITEM>r.y+r.h { break; }
        let text = if row==0 {
            if m.hit.instances > 1 { "Следующее окно" } else { "Открыть" }
        } else if m.hit.pinned { "Открепить" } else { "Закрепить" };
        let focused=r.contains(mx,my) && my >= y as i32 && my < (y+MENU_ITEM) as i32;
        if focused { gfx::rect_rounded_fill(surface,r.x+3,y+1,r.w-6,MENU_ITEM-2,5,theme::raised()); }
        super::onest_title::draw(surface,r.x+11,y+5,r.w-17,text,theme::text(),focused);
    }
}
fn hit(s: &Shared,x:i32,y:i32,w:usize,h:usize) -> Option<Hit> {
    s.frames.shown().filter(|p| p.w==w && p.h==h)?.hits.iter().find(|hit|hit.area.contains(x,y)).cloned()
}
pub fn hover_signature(x:i32,y:i32,w:usize,h:usize) -> u64 {
    let s=SHARED.lock();
    let over=s.frames.shown().filter(|p|p.w==w && p.h==h).and_then(|p|p.hits.iter().position(|k|k.area.contains(x,y)));
    let menu=shown_menu(&s,w,h).map_or(0, |m| {
        let q=menu_rect(m,w,h);
        1 + model::popup_row(q,x,y,MENU_ITEM,menu_count(m)).map_or(0,|i|i as u64+1)
    });
    ((over.map_or(0,|i|i as u64+1))<<8) | ((menu as u64)<<3)
}
pub fn launcher_right_app(i:usize,x:i32,y:i32) -> bool {
    let Some(app) = App::from_launcher(i) else { return false };
    let pinned=pins().apps.contains(&app);
    let instances=window::list().iter().filter(|(_,name,_,_)| App::from_title(name)==Some(app)).count();
    let mut s=SHARED.lock();
    set_menu(&mut s,Some(Hit{area:Rect{x:x.max(0) as usize,y:y.max(0) as usize,w:1,h:1},key:Target::App(app),pinned,instances}));
    s.right=true;
    drop(s);
    super::close_launcher();
    window::bump();
    true
}
pub fn accepts_drop(x:i32,y:i32,w:usize,h:usize)->bool {
    let s=SHARED.lock();
    let Some(p)=s.frames.shown().filter(|p|p.w==w && p.h==h) else { return false; };
    let (Some(first),Some(last))=(p.hits.first(),p.hits.last()) else { return false; };
    let left=first.area.x.saturating_sub(4);
    let right=(last.area.x+last.area.w+7).min(w);
    Rect{x:left,y:first.area.y,w:right.saturating_sub(left),h:model::SLOT_H}.contains(x,y)
}
pub fn pointer(kind:ShelfPointer,x:i32,y:i32,w:usize,h:usize)->bool {
    let mut job=None;
    let mut launch=false;
    let mut changed=false;
    let consumed = {
        let mut s=SHARED.lock();
        match kind {
            ShelfPointer::Move => {
                if let Some(p)=&mut s.left {
                    p.drag |= x.abs_diff(p.x).max(y.abs_diff(p.y))>=7;
                    true
                } else { s.right }
            }
            ShelfPointer::RightUp => core::mem::take(&mut s.right),
            ShelfPointer::RightDown => {
                let next=hit(&s,x,y,w,h);
                let was=s.menu.is_some() || shown_menu(&s,w,h).is_some_and(|m|menu_rect(m,w,h).contains(x,y));
                if next.is_none() && !was { false } else {
                    set_menu(&mut s,next); s.right=true; changed=true; true
                }
            }
            ShelfPointer::LeftDown => {
                let painted=shown_menu(&s,w,h);
                let covered=painted.is_some_and(|m|menu_rect(m,w,h).contains(x,y));
                if s.menu.is_some() || covered {
                    let selected=s.menu.as_ref().filter(|live| {
                        model::popup_is_current(painted.map(|p|(p.epoch,&p.hit)),(live.epoch,&live.hit))
                    }).and_then(|live| {
                        let r=menu_rect(live,w,h);
                        let row=model::popup_row(r,x,y,MENU_ITEM,menu_count(live))?;
                        Some((row,live.hit.key.clone(),live.hit.pinned))
                    });
                    set_menu(&mut s,None);
                    if let Some((row,key,pinned))=selected {
                        if row==0 {
                            if key==Target::Launcher { launch=true; }
                            else { job=Some(Job::Open(key)); }
                        } else { job=Some(Job::SetPin(key,!pinned)); }
                    }
                    s.left=Some(Press{x,y,target:None,drag:false}); changed=true; true
                } else if let Some(press)=hit(&s,x,y,w,h) {
                    s.left=Some(Press{x,y,target:Some(press),drag:false});
                    true
                } else { false }
            }
            ShelfPointer::LeftUp => {
                if let Some(p)=s.left.take() {
                    if let (Some(from),Some(to))=(p.target,hit(&s,x,y,w,h)) {
                        let drag=p.drag || x.abs_diff(p.x).max(y.abs_diff(p.y))>=7;
                        if drag && from.pinned && to.pinned && from.key!=to.key {
                            job=Some(Job::Reorder(from.key,to.key));
                        } else if !drag && model::release_matches(&from.key,&to.key) {
                            if from.key==Target::Launcher { launch=true; }
                            else { job=Some(Job::Open(from.key)); }
                        }
                    }
                    true
                } else { false }
            }
        }
    };
    if launch { super::toggle_launcher(); }
    if changed || launch { window::bump(); }
    if let Some(j) = job { queue(j); }
    consumed
}

fn real_path(p:&str) -> bool {
    model::pin_path_syntax(p)
}

fn read_record(i:usize)->Option<Record> {
    let mut f=vfs::open("/", RECORD_PATHS[i], O_RDONLY).ok()?;
    let n=usize::try_from(f.entry.size).ok()?;
    if !(26..=model::RECORD_MAX).contains(&n) || f.pseudo.is_some() { return None; }
    let mut bytes=alloc::vec![0u8;n];
    let mut at=0;
    while at<n {
        let got=vfs::read(&mut f, &mut bytes[at..]).ok()?;
        if got==0 || got>n-at { return None; }
        at+=got;
    }
    let r=model::decode(&bytes)?;
    r.pins.paths.iter().all(|p|real_path(&p.path)).then_some(r)
}
struct Storage { index:Option<usize>, generation:u64 }
impl Storage {
    fn load()->(Self,Pins) {
        let slots=[read_record(0),read_record(1)];
        let (i,generation)=model::recover(&slots[0],&slots[1]);
        if let Some(j)=i {
            if let Some(r)=&slots[j] {
                return (Self{index:i,generation:r.generation},r.pins.clone());
            }
        }
        if slots.iter().any(Option::is_some) {
            super::push_notification("Shelf records disagree; defaults used");
        }
        (Self{index:None,generation},Pins::defaults())
    }
    fn save(&mut self, next:&Pins)->Result<(),i64> {
        let (target,generation)=model::next_record(self.index,self.generation).ok_or(errno::EINVAL)?;
        let record=Record{generation,pins:next.clone()};
        let bytes=model::encode(&record);
        let mut f=vfs::open("/", RECORD_PATHS[target], O_WRONLY | O_CREAT | O_TRUNC)?;
        let mut at=0;
        while at<bytes.len() {
            let got=vfs::write(&mut f,&bytes[at..])?;
            if got==0 || got>bytes.len()-at { return Err(errno::EIO); }
            at+=got;
        }
        drop(f); // Close the writing handle before reopening the saved slot.
        if read_record(target).as_ref()!=Some(&record) { return Err(errno::EIO); }
        self.generation=generation;
        self.index=Some(target);
        // Readback can hit the filesystem cache. Orderly shutdown syncs the
        // volume; this is explicitly not a power-loss durability claim.
        crate::log_info!("shelf: saved generation {} (readback)", generation);
        Ok(())
    }
}
fn move_to<T:PartialEq>(list:&mut Vec<T>,from:&T,to:&T)->bool {
    let Some(i)=list.iter().position(|v|v==from) else {return false;};
    let Some(j)=list.iter().position(|v|v==to) else {return false;};
    if i==j {return false;}
    let v=list.remove(i);
    list.insert(j.min(list.len()),v);
    true
}
fn commit(storage:&mut Storage,current:&mut Pins,next:Pins) {
    if &next==current { return; }
    if storage.save(&next).is_err() {
        super::push_notification("Shelf save failed; pins unchanged");
        return;
    }
    *current=next;
    SHARED.lock().pins=Some(current.clone());
    window::bump();
}

fn live_tasks()->Vec<scheduler::TaskInfo> {
    let mut t=scheduler::snapshot();
    t.retain(|i|i.kind==scheduler::TaskKind::User && !matches!(i.state,scheduler::TaskState::Zombie(_)));
    t
}
fn focus_owner(pid:u32)->bool {
    let windows=window::list();
    let mut id=None;
    for (win,_,focused,_) in windows {
        if window::with_window(win, |w|w.owner_pid)==Some(pid) {
            id=Some(win);
            if focused {break;}
        }
    }
    if let Some(id)=id {window::raise_and_focus(id);true} else {false}
}
fn open_target(t:Target, docs:&mut Vec<(PathPin,u32)>) {
    match t {
        Target::Window(id) => {
            if window::with_window(id,|_|()).is_some() {window::raise_and_focus(id);}
        }
        Target::App(a) => {
            let tasks=live_tasks();
            let has_app=tasks.iter().any(|t|t.name==a.name());
            if has_app {
                let windows=window::list();
                let focused=windows.iter().find(|(_,_,f,m)|*f && !*m).map(|w|w.0);
                let mut owned:Vec<_>=windows.iter().filter_map(|(id,_,_,_)| {
                    let pid=window::with_window(*id,|w|w.owner_pid)?;
                    tasks.iter().any(|t|t.pid==pid && t.name==a.name()).then_some(*id)
                }).collect();
                if let Some(id)=model::next_window(&mut owned,focused) {
                    window::raise_and_focus(id);
                    return;
                }
                super::push_notification("Application is starting");
                return;
            }
            if process::spawn_gui(a.binary(), &[String::from(a.name())], "/", "shelf-app").is_err() {
                super::push_notification("Application could not open");
            }
        }
        Target::Path(p) => {
            if !real_path(&p.path) { super::push_notification("Pinned path is invalid"); return; }
            let actual=vfs::stat("/",&p.path).ok().map(|entry|entry.is_dir());
            if let Err(message)=model::open_path(&p,actual) {
                super::push_notification(message);
                return;
            }
            let tasks=live_tasks();
            docs.retain(|(_,pid)|tasks.iter().any(|t|t.pid==*pid));
            if let Some((_,pid))=docs.iter().find(|(q,_)|q==&p) {
                if !focus_owner(*pid) {super::push_notification("Pinned target is opening");}
                return;
            }
            let a=match p.kind {PathKind::Folder=>App::Files,PathKind::Text=>App::Notes};
            let args=[String::from(a.name()),p.path.clone()];
            match process::spawn_gui(a.binary(),&args,"/","shelf-path") {
                Ok(pid) => {if docs.len()>=32 { docs.remove(0); } docs.push((p,pid));}
                Err(_) => super::push_notification("Pinned target could not open"),
            }
        }
        Target::Launcher=>{},
    }
}
extern "C" fn worker(_arg:u64) {
    let (mut storage,mut current)=Storage::load();
    SHARED.lock().pins=Some(current.clone());
    window::bump();
    let mut docs=Vec::new();
    loop {
        if scheduler::current_killed() {return;}
        while process::try_wait().is_some() {}
        let job=SHARED.lock().queue.pop_front();
        let Some(job)=job else {crate::time::sleep_ms(24); continue};
        match job {
            Job::Open(t)=>open_target(t,&mut docs),
            Job::PinPath(path)=>{
                if current.find_path(&path).is_some() {continue;}
                if current.paths.len()>=model::PATHS_MAX {super::push_notification("Document shelf is full");continue;}
                let Ok(e)=vfs::stat("/",&path) else {super::push_notification("Pinned target is missing");continue;};
                let kind=if e.is_dir(){PathKind::Folder}else if model::text_path(&path){PathKind::Text}else{
                    super::push_notification("Unsupported file; open in Files");
                    continue;
                };
                let mut next=current.clone();
                next.paths.push(PathPin{kind,path});
                commit(&mut storage,&mut current,next);
            }
            Job::SetPin(t,wanted)=>{
                let mut next=current.clone();
                match t {
                    Target::App(a)=>{
                        if wanted && !next.apps.contains(&a) && next.apps.len()<model::APPS_MAX {next.apps.push(a);}
                        if !wanted {next.apps.retain(|v|*v!=a);}
                    }
                    Target::Path(p) if !wanted=>next.paths.retain(|v|v!=&p),
                    _=>{},
                }
                commit(&mut storage,&mut current,next);
            }
            Job::Reorder(a,b)=>{
                let mut next=current.clone();
                let changed=match(a,b){
                    (Target::App(a),Target::App(b))=>move_to(&mut next.apps,&a,&b),
                    (Target::Path(a),Target::Path(b))=>move_to(&mut next.paths,&a,&b),
                    _=>false,
                };
                if changed {commit(&mut storage,&mut current,next);}
            }
        }
    }
}
