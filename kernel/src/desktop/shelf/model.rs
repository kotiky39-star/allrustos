//! Geometry and bounded on-disk shelf record. No framebuffer or VFS dependency.
extern crate alloc;
use alloc::{string::String, vec::Vec};

pub const APPS_MAX: usize = 4;
pub const PATHS_MAX: usize = 6;
pub const PATH_MAX: usize = 127;
pub const RECORD_MAX: usize = 8 + 8 + 2 + APPS_MAX + PATHS_MAX * (2 + PATH_MAX) + 8;
const MAGIC: &[u8; 8] = b"QAHSFL1\x00";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum App { Notes, Paint, Files, Sysinfo }

impl App {
    pub fn from_launcher(i: usize) -> Option<Self> {
        [Self::Notes, Self::Paint, Self::Files, Self::Sysinfo].get(i).copied()
    }
    fn code(self) -> u8 { match self { Self::Notes => 1, Self::Paint => 2, Self::Files => 3, Self::Sysinfo => 4 } }
    fn from_code(v: u8) -> Option<Self> { v.checked_sub(1).and_then(|i| Self::from_launcher(i as usize)) }
    pub fn name(self) -> &'static str { match self { Self::Notes => "notes", Self::Paint => "paint", Self::Files => "files", Self::Sysinfo => "sysinfo" } }
    pub fn binary(self) -> &'static str { match self { Self::Notes => "/bin/notes.elf", Self::Paint => "/bin/paint.elf", Self::Files => "/bin/files.elf", Self::Sysinfo => "/bin/sysinfo.elf" } }
    pub fn label(self) -> &'static str { match self { Self::Notes => "Заметки", Self::Paint => "Рисование", Self::Files => "Файлы", Self::Sysinfo => "Сведения" } }
    pub fn from_title(title: &str) -> Option<Self> {
        [Self::Notes, Self::Paint, Self::Files, Self::Sysinfo].into_iter().find(|app| title.eq_ignore_ascii_case(app.name()))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathKind { Folder, Text }

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PathPin { pub kind: PathKind, pub path: String }

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Pins { pub apps: Vec<App>, pub paths: Vec<PathPin> }

impl Pins {
    pub fn defaults() -> Self {
        Self { apps: alloc::vec![App::Files, App::Notes],
            paths: alloc::vec![PathPin { kind: PathKind::Folder, path: String::from("/docs") }] }
    }
    pub fn find_path(&self, path: &str) -> Option<usize> {
        self.paths.iter().position(|p| p.path.eq_ignore_ascii_case(path))
    }
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Record { pub generation: u64, pub pins: Pins }

pub fn path_syntax(path: &str) -> bool {
    if path == "/" { return true; }
    path.len() <= PATH_MAX &&
        path.strip_prefix('/').map_or(false, |tail| tail.split('/').all(|c|
            !c.is_empty() && c != "." && c != ".." &&
                !c.chars().any(|ch| ch.is_control() || matches!(ch, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))))
}

pub const RECORD_PATHS:[&str;2] = ["/docs/.qah-shelf-a", "/docs/.qah-shelf-b"];

pub fn pin_path_syntax(path: &str) -> bool {
    path_syntax(path) && !path.get(1..).and_then(|tail| tail.split('/').next()).is_some_and(|root|
        root.eq_ignore_ascii_case("dev") || root.eq_ignore_ascii_case("proc"))
        && !RECORD_PATHS.iter().any(|a| a.eq_ignore_ascii_case(path))
}

/// The positive decision needs a real VFS result with the expected type.
/// `None` includes permission/inaccessible/deleted; none of those are success.
pub fn open_path(pin:&PathPin, is_dir:Option<bool>) -> Result<(), &'static str> {
    if !pin_path_syntax(&pin.path) { return Err("Pinned path is invalid"); }
    let actual=is_dir.ok_or("Pinned target is missing or inaccessible")?;
    if actual != (pin.kind==PathKind::Folder) || (!actual && !text_path(&pin.path)) {
        return Err("Pinned target changed type");
    }
    Ok(())
}

pub fn text_path(path: &str) -> bool {
    path.rsplit('.').next().is_some_and(|ext|
        (ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("md")) && path.as_bytes().contains(&b'.'))
}

// Non-cryptographic checksum catches torn or malformed ordinary filesystem
// records. No authentication or power-loss guarantee is implied by it.
fn checksum(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf29ce484222325u64, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x100000001b3))
}

pub fn encode(r: &Record) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&r.generation.to_le_bytes());
    out.push(r.pins.apps.len() as u8);
    out.push(r.pins.paths.len() as u8);
    for a in &r.pins.apps { out.push(a.code()); }
    for p in &r.pins.paths {
        out.push(match p.kind { PathKind::Folder => 1, PathKind::Text => 2 });
        out.push(p.path.len() as u8);
        out.extend_from_slice(p.path.as_bytes());
    }
    let sum = checksum(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

pub fn decode(bytes: &[u8]) -> Option<Record> {
    if !(26..=RECORD_MAX).contains(&bytes.len()) || bytes.get(..8)? != MAGIC { return None; }
    let stop = bytes.len() - 8;
    let tail: [u8;8] = bytes[stop..].try_into().ok()?;
    if checksum(&bytes[..stop]) != u64::from_le_bytes(tail) { return None; }
    let generation = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    if generation == 0 { return None; }
    let (a_n, p_n) = (usize::from(bytes[16]), usize::from(bytes[17]));
    if a_n > APPS_MAX || p_n > PATHS_MAX { return None; }
    let data = &bytes[..stop];
    let mut at = 18;
    let mut pins = Pins { apps: Vec::new(), paths: Vec::new() };
    for _ in 0..a_n {
        let app = App::from_code(*data.get(at)?)?;
        if pins.apps.contains(&app) { return None; }
        pins.apps.push(app);
        at += 1;
    }
    for _ in 0..p_n {
        let kind = match *data.get(at)? { 1 => PathKind::Folder, 2 => PathKind::Text, _ => return None };
        let n = usize::from(*data.get(at + 1)?);
        at += 2;
        let p = core::str::from_utf8(data.get(at..at+n)?).ok()?;
        if !pin_path_syntax(p) || (kind == PathKind::Text && !text_path(p)) || pins.find_path(p).is_some() { return None; }
        pins.paths.push(PathPin { kind, path: String::from(p) });
        at += n;
    }
    if at != data.len() { return None; }
    Some(Record { generation, pins })
}

/// When saving, write the *other* slot. Never truncate the currently chosen
/// record. A readable, complete newer generation is the ordinary-save result.
pub fn newest(a: &Option<Record>, b: &Option<Record>) -> Option<usize> {
    match (a, b) {
        (None, None) => None,
        (Some(_), None) => Some(0),
        (None, Some(_)) => Some(1),
        (Some(x), Some(y)) if x.generation == y.generation && x.pins != y.pins => None,
        (Some(x), Some(y)) => Some(usize::from(y.generation > x.generation)),
    }
}

/// Return the only usable snapshot plus the most recent *observed* complete
/// generation. A disagreement falls back to default contents, but the next
/// explicit save still needs to supersede both old slots, not restart at one.
pub fn recover(a:&Option<Record>,b:&Option<Record>) -> (Option<usize>,u64) {
    let max=a.as_ref().map_or(0,|r|r.generation).max(b.as_ref().map_or(0,|r|r.generation));
    (newest(a,b),max)
}
pub fn next_record(index:Option<usize>,generation:u64)->Option<(usize,u64)> {
    let target=match index { Some(0)=>1, None | Some(1)=>0, _=>return None };
    Some((target,generation.checked_add(1)?))
}

/// Cycle concrete IDs, not owner PIDs, z-indexes, or miniature cache indices.
/// The snapshot includes minimized windows even if no thumbnail exists.
pub fn next_window(ids:&mut [u32],focused:Option<u32>)->Option<u32> {
    ids.sort_unstable();
    if let Some(i)=focused.and_then(|id|ids.binary_search(&id).ok()) {
        return ids.get(i+1).or_else(||ids.first()).copied();
    }
    ids.first().copied()
}

/// The compositor writes staged state privately; a physical present makes it
/// actionable. An input read between draw/present still uses the old frame.
pub struct Deck<T> { staged:Option<T>, shown:Option<T> }
impl<T> Deck<T> {
    pub const fn new()->Self { Self{staged:None,shown:None} }
    pub fn stage(&mut self,frame:T)->Option<T> { self.staged.replace(frame) }
    pub fn publish(&mut self)->Option<T> { self.shown.replace(self.staged.take()?) }
    pub fn shown(&self)->Option<&T> { self.shown.as_ref() }
    pub fn drawing(&self)->Option<&T> { self.staged.as_ref().or_else(||self.shown()) }
}
/// Never activate a replacement target on release, even at the same pixels.
pub fn release_matches<T:PartialEq>(pressed:&T,current:&T)->bool { pressed==current }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rect { pub x: usize, pub y: usize, pub w: usize, pub h: usize }
impl Rect {
    pub fn contains(self, x: i32, y: i32) -> bool {
        x >= 0 && y >= 0 && (x as usize).wrapping_sub(self.x) < self.w && (y as usize).wrapping_sub(self.y) < self.h
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub left: usize, pub right: usize, pub x: usize, pub y: usize,
    step: usize, gap: usize,
}
pub const BAND: usize = 116;
pub const SLOT_H: usize = 42;

impl Layout {
    pub fn new(w: usize, h: usize, left: usize, right: usize) -> Self {
        let step = if w >= 800 { 52 } else { 42 };
        let avail = w.saturating_sub(16);
        let mut r = if right != 0 && left != 0 && avail >= step * 2 + 28 {
            right.min((avail / step / 3).max(1))
        } else { 0 };
        let gap = if r == 0 { 0 } else { 28 };
        let l = left.min((avail.saturating_sub(gap) / step).saturating_sub(r));
        if l == 0 { r = 0; }
        let total = (l + r) * step + gap;
        Self { left:l, right:r, step, gap, x:w.saturating_sub(total) / 2, y:h.saturating_sub(69) }
    }
    pub fn slot(self, right: bool, index: usize) -> Option<Rect> {
        if index >= if right { self.right } else { self.left } { return None; }
        let x = self.x + if right { self.step * self.left + self.gap } else { 0 };
        Some(Rect { x:x + index * self.step + 3, y:self.y, w:self.step - 6, h:SLOT_H })
    }
}

pub fn popup_rect(anchor:Rect,w:usize,h:usize,rows:usize,menu_w:usize,row_h:usize)->Rect {
    let hh=rows.saturating_mul(row_h).min(h);
    let ww=menu_w.min(w);
    Rect{x:anchor.x.min(w.saturating_sub(ww)),y:anchor.y.saturating_sub(hh+6).min(h.saturating_sub(hh)),w:ww,h:hh}
}
pub fn popup_row(menu:Rect,x:i32,y:i32,row_h:usize,rows:usize)->Option<usize> {
    if row_h==0 || !menu.contains(x,y) {return None;}
    let row=(y as usize-menu.y)/row_h;
    (row<rows && (row+1)*row_h<=menu.h).then_some(row)
}
/// A popup action is actionable only if the shown frame presents the same
/// live epoch and immutable action descriptor. A newer invisible menu cannot
/// interpret coordinates belonging to a previous displayed popup.
pub fn popup_is_current<T:PartialEq>(shown:Option<(u64,&T)>, live:(u64,&T))->bool {
    shown.is_some_and(|(epoch,action)|epoch==live.0 && action==live.1)
}

/// The startup smoke checks actual shelf geometry, not the retired taskbar.
pub fn layout_self_test()->Result<(), &'static str> {
    let s=Layout::new(1024,768,3,1);
    let a=s.slot(false,0).ok_or("shelf launcher missing")?;
    let app=s.slot(false,2).ok_or("shelf app missing")?;
    let doc=s.slot(true,0).ok_or("shelf document missing")?;
    if !a.contains(420,720) || !app.contains(524,720) || !doc.contains(604,720) {
        return Err("shelf input: visible slot centers");
    }
    if a.contains(420,698) || a.contains(396,720) || a.contains(443,720) || a.contains(420,741) {
        return Err("shelf input: edge leak");
    }
    if s.slot(false,3).is_some() || s.slot(true,1).is_some()
        || Layout::new(1024,768,1,0).slot(false,1).is_some()
        || Layout::new(8,768,4,6).slot(false,0).is_some() || app.x+app.w>=doc.x {
        return Err("shelf input: overlap or invalid slot capacity");
    }
    let m=popup_rect(doc,1024,768,2,180,26);
    if popup_row(m,600,654,26,2)!=Some(0) || popup_row(m,600,680,26,2)!=Some(1)
        || popup_row(m,580,654,26,2).is_some() || popup_row(m,600,693,26,2).is_some() {
        return Err("shelf input: popup bound");
    }
    if release_matches(&1,&2) || popup_is_current(Some((2,&2)),(3,&2)) {
        return Err("shelf input: stale target received release");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn exact_roundtrip_and_torn_write_fallback() {
        let a = Record { generation:1, pins:Pins::defaults() };
        let mut pins = a.pins.clone();
        pins.paths.push(PathPin { kind:PathKind::Text, path:String::from("/docs/Чертёж 1.txt") });
        let b = Record { generation:2, pins };
        let bytes = encode(&b);
        assert_eq!(decode(&bytes), Some(b));
        assert_eq!(newest(&Some(a.clone()), &decode(&bytes)), Some(1));
        for n in 0..bytes.len() {
            assert_eq!(newest(&Some(a.clone()), &decode(&bytes[..n])), Some(0));
        }
        let mut bad = bytes.clone();
        bad[21] ^= 0x80;
        assert!(decode(&bad).is_none());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode(&trailing).is_none());
    }
    #[test] fn bad_targets_and_conflicting_revisions_are_refused() {
        for p in ["relative", "/docs/../a.txt", "//docs", "/a/", "/foo\n.txt", "/foo\\bar", "/./test"] { assert!(!path_syntax(p)); }
        for p in ["/", "/docs", "/docs/file with space.txt", "/docs/Привет.txt"] { assert!(path_syntax(p)); }
        let a = Record { generation:3, pins:Pins::defaults() };
        let mut b = a.clone();
        b.pins.apps.push(App::Files);
        assert!(decode(&encode(&b)).is_none());
        assert_eq!(newest(&Some(a), &Some(b)), None);
    }
    #[test] fn later_complete_generation_selection_and_snapshot_publication() {
        let a=Record{generation:10,pins:Pins::defaults()};
        let mut b=a.clone(); b.pins.apps.reverse();
        assert_eq!(recover(&Some(a.clone()),&Some(b.clone())),(None,10));
        assert_eq!(next_record(None,10),Some((0,11)));
        assert_eq!(next_record(Some(0),11),Some((1,12)));
        assert_eq!(next_record(Some(1),u64::MAX),None);
        let attempted=Record{generation:11,pins:Pins{apps:Vec::new(),paths:Vec::new()}};
        let bytes=encode(&attempted);
        for n in 0..bytes.len() {
            assert_eq!(recover(&decode(&bytes[..n]),&Some(b.clone())),(Some(1),10));
        }
        assert_eq!(recover(&decode(&bytes),&Some(b)),(Some(0),11));
        let mut deck=Deck::new();
        assert_eq!(deck.stage(a.clone()),None);
        assert!(deck.shown().is_none());
        assert!(deck.publish().is_none());
        assert_eq!(deck.stage(attempted.clone()),None);
        let press=deck.shown().unwrap().clone();
        assert_eq!(&press,&a);
        assert_eq!(deck.drawing(),Some(&attempted));
        assert_eq!(deck.publish(),Some(a));
        assert!(!release_matches(&press,deck.shown().unwrap()));
        assert!(release_matches(&attempted,deck.shown().unwrap()));
        assert!(deck.publish().is_none());
        assert_eq!(deck.shown(),Some(&attempted));
    }
    #[test] fn missing_pseudo_empty_and_changed_targets_never_open() {
        for path in ["", "/DEV", "/Proc/cpuinfo", "/docs/.QAH-SHELF-A", "../outside", "/docs/file.png"] {
            assert!(open_path(&PathPin{kind:PathKind::Text,path:String::from(path)},Some(false)).is_err(),"{path}");
        }
        for (kind,path,actual) in [(PathKind::Text,"/docs/ёж.txt",false),(PathKind::Folder,"/docs/Папка 1",true)] {
            let pin=PathPin{kind,path:String::from(path)};
            assert!(open_path(&pin,None).is_err());
            assert!(open_path(&pin,Some(!actual)).is_err());
            assert!(open_path(&pin,Some(actual)).is_ok());
        }
    }
    #[test] fn concrete_window_cycle_survives_overflow_and_one_close() {
        let mut ids=[43,3,200,7,19,100,77,2,4,50,53,70];
        let mut seen=Vec::new();
        let mut focus=None;
        for _ in 0..ids.len() { focus=next_window(&mut ids,focus); seen.push(focus.unwrap()); }
        assert_eq!(seen,ids);
        assert_eq!(next_window(&mut ids,focus),Some(2));
        let mut rest=ids.into_iter().filter(|n|*n!=19).collect::<Vec<_>>();
        assert_eq!(next_window(&mut rest,Some(7)),Some(43));
        assert_eq!(next_window(&mut rest,Some(19)),Some(2));
        assert_eq!(next_window(&mut [53],Some(53)),Some(53));
        assert_eq!(next_window(&mut [],None),None);
    }
    #[test] fn displayed_popup_never_routes_old_or_invisible_actions() {
        let mut deck=Deck::new();
        let a=(11u64,"open-left");
        let b=(12u64,"unpin-elsewhere");
        assert_eq!(deck.stage(a),None);
        assert!(!popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(a.0,&a.1)));
        assert_eq!(deck.publish(),None);
        assert!(popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(a.0,&a.1)));
        assert_eq!(deck.stage(b),None);
        assert_eq!(deck.drawing(),Some(&b));
        assert!(!popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(b.0,&b.1)));
        assert_eq!(deck.publish(),Some(a));
        assert!(!popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(a.0,&a.1)));
        assert!(popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(b.0,&b.1)));
        assert!(!popup_is_current(deck.shown().map(|(e,act)|(*e,act)),(b.0,&a.1)));
        assert_eq!(popup_row(Rect{x:0,y:0,w:4,h:30},1,27,26,2),None);
        assert!(layout_self_test().is_ok());
    }
    #[test] fn groups_have_separate_slots_and_no_overrun() {
        for w in [0,20,60,130,320,640,1024,1920] {
            let g = Layout::new(w, 768, 24, 6);
            let mut last = 0;
            for (right, n) in [(false,g.left), (true,g.right)] {
                for i in 0..n {
                    let r = g.slot(right,i).unwrap();
                    assert!(r.x >= last && r.x + r.w <= w);
                    assert!(r.contains(r.x as i32,r.y as i32));
                    assert!(!r.contains((r.x + r.w) as i32,r.y as i32));
                    last = r.x + r.w;
                }
                assert_eq!(g.slot(right,n), None);
            }
            if g.right != 0 {
                let a = g.slot(false,g.left-1).unwrap();
                let b = g.slot(true,0).unwrap();
                assert!(b.x-(a.x+a.w) >= 28);
            }
        }
    }
}
