mod generated;

#[derive(Clone, Copy)]
#[repr(u8)]
enum Kind { Folder, Other, Elf, So, Ko, Txt, Bmp, Dmp }

pub(super) use generated::SIZE;
struct Tile(u32, u32, u32, u32);

fn classify(name: &[u8], folder: bool) -> Kind {
    if folder { return Kind::Folder; }
    let Some(dot) = name.iter().rposition(|b| *b == b'.').filter(|&i| i > 0) else {
        return Kind::Other;
    };
    let ext = &name[dot + 1..];
    if ext.eq_ignore_ascii_case(b"elf") { Kind::Elf }
    else if ext.eq_ignore_ascii_case(b"so") { Kind::So }
    else if ext.eq_ignore_ascii_case(b"ko") { Kind::Ko }
    else if ext.eq_ignore_ascii_case(b"txt") { Kind::Txt }
    else if ext.eq_ignore_ascii_case(b"bmp") { Kind::Bmp }
    else if ext.eq_ignore_ascii_case(b"dmp") { Kind::Dmp }
    else { Kind::Other }
}

pub(super) fn paint(win: u64, name: &[u8], folder: bool, x: usize, y: usize, right: usize, bottom: usize, rgb: u32) {
    if right.saturating_sub(x) < SIZE || bottom.saturating_sub(y) < SIZE { return; }
    let kind = classify(name, folder);
    for &Tile(tx, ty, tw, th) in generated::TILES[kind as usize] {
        let _ = userland::window_fill(win, x as u32 + tx, y as u32 + ty, tw, th, rgb);
    }
}
