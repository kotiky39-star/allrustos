//! Local, framebuffer-format-aware contrast for already painted GUI surfaces.
//!
//! Ask only during an existing repaint/underlay change. Do not query the live
//! framebuffer, wait for a timer, or use a Surface generation polluted by the
//! control's own drawing. Before each lookup the observed pixels must be the
//! actual clean background, in the same visual order as the eventual glyph.
//! Glyph-sized masks are exhaustive; larger regions explicitly report samples,
//! not a guarantee about pixels that were not observed.

use crate::gfx::{alpha_blend, PixelFormat, Surface};

/// No query reads more pixels, even if a large rectangle is supplied.
pub const MAX_SAMPLES: usize = 384;
const GRID: usize = 19; // 19² = 361, leaving room for a fallback mask sample.
const MAX_MASK_SIDE: usize = 64;
const STENCIL_WORDS: usize = MAX_SAMPLES / 64;
const WHITE: u32 = 0xff_ff_ff;
const BLACK: u32 = 0;
const SCALE: u32 = 1_000_000;
const OFFSET: u32 = 50_000;
// sRGB EOTF, scale 1e6. This table is rounded to nearest; no FPU/SIMD in kernel.
const LINEAR: [u32; 256] = [
    0, 304, 607, 911, 1214, 1518, 1821, 2125,
    2428, 2732, 3035, 3347, 3677, 4025, 4391, 4777,
    5182, 5605, 6049, 6512, 6995, 7499, 8023, 8568,
    9134, 9721, 10330, 10960, 11612, 12286, 12983, 13702,
    14444, 15209, 15996, 16807, 17642, 18500, 19382, 20289,
    21219, 22174, 23153, 24158, 25187, 26241, 27321, 28426,
    29557, 30713, 31896, 33105, 34340, 35601, 36889, 38204,
    39546, 40915, 42311, 43735, 45186, 46665, 48172, 49707,
    51269, 52861, 54480, 56128, 57805, 59511, 61246, 63010,
    64803, 66626, 68478, 70360, 72272, 74214, 76185, 78187,
    80220, 82283, 84376, 86500, 88656, 90842, 93059, 95307,
    97587, 99899, 102242, 104616, 107023, 109462, 111932, 114435,
    116971, 119538, 122139, 124772, 127438, 130136, 132868, 135633,
    138432, 141263, 144128, 147027, 149960, 152926, 155926, 158961,
    162029, 165132, 168269, 171441, 174647, 177888, 181164, 184475,
    187821, 191202, 194618, 198069, 201556, 205079, 208637, 212231,
    215861, 219526, 223228, 226966, 230740, 234551, 238398, 242281,
    246201, 250158, 254152, 258183, 262251, 266356, 270498, 274677,
    278894, 283149, 287441, 291771, 296138, 300544, 304987, 309469,
    313989, 318547, 323143, 327778, 332452, 337164, 341914, 346704,
    351533, 356400, 361307, 366253, 371238, 376262, 381326, 386429,
    391572, 396755, 401978, 407240, 412543, 417885, 423268, 428690,
    434154, 439657, 445201, 450786, 456411, 462077, 467784, 473531,
    479320, 485150, 491021, 496933, 502886, 508881, 514918, 520996,
    527115, 533276, 539479, 545724, 552011, 558340, 564712, 571125,
    577580, 584078, 590619, 597202, 603827, 610496, 617207, 623960,
    630757, 637597, 644480, 651406, 658375, 665387, 672443, 679542,
    686685, 693872, 701102, 708376, 715694, 723055, 730461, 737910,
    745404, 752942, 760525, 768151, 775822, 783538, 791298, 799103,
    806952, 814847, 822786, 830770, 838799, 846873, 854993, 863157,
    871367, 879622, 887923, 896269, 904661, 913099, 921582, 930111,
    938686, 947307, 955973, 964686, 973445, 982251, 991102, 1000000,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Text,
    Icon,
}
impl Role {
    pub const fn minimum_ratio_milli(self) -> u32 {
        match self { Self::Text => 4_500, Self::Icon => 3_000 }
    }
}

/// Per layer, with all three values stable across repaints of unchanged
/// underlay. The layer owner supplies a new underlay value when, for example,
/// the relevant hover/fill/image content changes. Do not share a namespace
/// between unrelated backgrounds. Theme and wallpaper values come from the
/// actual policy/renderer, not from a periodic counter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Revision {
    wallpaper: u64,
    theme: u64,
    underlay: u64,
}
impl Revision {
    pub const fn new(wallpaper: u64, theme: u64, underlay: u64) -> Self {
        Self { wallpaper, theme, underlay }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    x: i32,
    y: i32,
    w: usize,
    h: usize,
}
impl Rect {
    pub const fn new(x: i32, y: i32, w: usize, h: usize) -> Self {
        Self { x, y, w, h }
    }
    pub fn all(surface: &Surface) -> Self {
        Self::new(0, 0, surface.width(), surface.height())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Style {
    /// Canonical 0xRRGGBB, not a device-encoded word.
    pub foreground: u32,
    /// Optional opposite pigment, drawn only next to the glyph stencil.
    pub halo: Option<u32>,
    /// Conservative minimum ratio over sampled underlay pixels, ×1000.
    /// This describes the chosen foreground, not semitransparent edge samples
    /// after blending and not a guarantee about arbitrary windows/app pixels.
    pub min_sample_ratio_milli: u32,
    pub samples: usize,
    pub exhaustive: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Clip { l: usize, t: usize, r: usize, b: usize }
impl Clip {
    fn new(surface: &Surface, rect: Rect) -> Option<Self> {
        fn axis(start: i32, extent: usize, limit: usize) -> (usize, usize) {
            if start < 0 {
                (0, extent.saturating_sub(start.unsigned_abs() as usize).min(limit))
            } else {
                let left = (start as usize).min(limit);
                (left, left.saturating_add(extent).min(limit))
            }
        }
        let (l,r) = axis(rect.x, rect.w, surface.width());
        let (t,b) = axis(rect.y, rect.h, surface.height());
        (l < r && t < b).then_some(Self { l,t,r,b })
    }
    fn intersect(self, other: Self) -> Option<Self> {
        let o = Self { l: self.l.max(other.l), t: self.t.max(other.t),
                       r: self.r.min(other.r), b: self.b.min(other.b) };
        (o.l < o.r && o.t < o.b).then_some(o)
    }
    fn contains(self, x: usize, y: usize) -> bool {
        x >= self.l && x < self.r && y >= self.t && y < self.b
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Signature { kind: u8, bits: [u64; STENCIL_WORDS] }
#[derive(Clone, Copy)]
enum Mask<'a> {
    Rectangle,
    Glyph(&'a [u8; 16]),
    Icon(&'a [u16; 16]),
    Alpha(&'a [u8]),
}
impl<'a> Mask<'a> {
    fn alpha(bounds: Rect, a: &'a [u8]) -> Option<Self> {
        (bounds.w > 0 && bounds.h > 0
            && bounds.w <= MAX_MASK_SIDE && bounds.h <= MAX_MASK_SIDE
            && bounds.w.checked_mul(bounds.h) == Some(a.len())).then_some(Self::Alpha(a))
    }
    fn signature(self) -> Option<Signature> {
        let mut bits = [0;STENCIL_WORDS];
        let kind = match self {
            Self::Rectangle => 0,
            Self::Glyph(g) => {
                for (i,&row) in g.iter().enumerate() { bits[i/8] |= u64::from(row) << (8*(i%8)); }
                1
            }
            Self::Icon(icon) => {
                for (i,&row) in icon.iter().enumerate() { bits[i/4] |= u64::from(row) << (16*(i%4)); }
                2
            }
            Self::Alpha(a) => {
                if a.len() > MAX_SAMPLES { return None; }
                for (i,&val) in a.iter().enumerate() {
                    if val != 0 { bits[i/64] |= 1u64 << (i%64); }
                }
                3
            }
        };
        Some(Signature { kind,bits })
    }
    fn coverage(self, r: Rect, x: i64, y: i64) -> u8 {
        if matches!(self, Self::Rectangle) { return 255; }
        if x < 0 || y < 0 || (x as u64) >= r.w as u64 || (y as u64) >= r.h as u64 { return 0; }
        let (x,y) = (x as usize, y as usize);
        match self {
            Self::Rectangle => 255,
            Self::Glyph(g) => if g[y] & (0x80 >> x) != 0 { 255 } else { 0 },
            Self::Icon(g) => if g[y] & (0x8000 >> x) != 0 { 255 } else { 0 },
            Self::Alpha(a) => a[y*r.w+x],
        }
    }
    fn covers(self, rect: Rect, x: usize, y: usize) -> bool {
        self.coverage(rect, x as i64-i64::from(rect.x), y as i64-i64::from(rect.y)) != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    revision: Revision,
    rect: Rect,
    clip: Clip,
    signature: Signature,
    role: Role,
    pixels_base: usize,
    native_bgr: bool,
}
impl Key {
    fn slot(self, len: usize) -> usize {
        let mut h = self.revision.wallpaper;
        let mut fold = |v| { h = h.rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ v; };
        fold(self.revision.theme);
        fold(self.revision.underlay);
        fold(self.pixels_base as u64);
        fold(self.rect.x as u64);
        fold(self.rect.y as u64);
        fold(self.rect.w as u64);
        fold(self.rect.h as u64);
        fold(self.clip.l as u64);
        fold(self.clip.t as u64);
        fold(self.clip.r as u64);
        fold(self.clip.b as u64);
        fold(u64::from(self.signature.kind) | ((self.role as u64) << 8) | (u64::from(self.native_bgr) << 16));
        for part in self.signature.bits { fold(part); }
        h ^= h >> 29;
        h = h.wrapping_mul(0xd6e8_feb8_6659_fd93);
        ((h ^ (h>>32)) as usize) % len
    }
}
#[derive(Clone, Copy)]
struct Entry { key: Key, style: Option<Style> }

/// Fixed-capacity local cache. Collisions replace entries, never match a
/// different region or mask. N=0 is useful for comparisons and tiny owners.
pub struct Cache<const N: usize = 64> {
    entries: [Option<Entry>; N],
}
impl<const N: usize> Default for Cache<N> {
    fn default() -> Self { Self::new() }
}
impl<const N: usize> Cache<N> {
    pub const fn new() -> Self { Self { entries: [None;N] } }
    pub fn clear(&mut self) { self.entries.fill(None); }

    /// Probe a rectangle if callers provide their own icon/glyph renderer.
    pub fn probe(&mut self, surface: &Surface, rect: Rect, role: Role, rev: Revision) -> Option<Style> {
        self.lookup(surface, rect, Rect::all(surface), Mask::Rectangle, role, rev)
    }

    /// Pick from the actual nonzero-coverage footprint before any glyph is
    /// painted. Pair with paint_alpha_styled where glyph boxes can overlap.
    pub fn probe_alpha(
        &mut self, s: &Surface, rect: Rect, mask: &[u8], clip: Rect, role: Role, rev: Revision,
    ) -> Option<Style> {
        self.lookup(s, rect, clip, Mask::alpha(rect,mask)?, role, rev)
    }

    pub fn glyph8(
        &mut self, s: &mut Surface, x: i32, y: i32, glyph: &[u8;16], clip: Rect, rev: Revision,
    ) -> Option<Style> {
        let rect=Rect::new(x,y,8,16);
        let mask=Mask::Glyph(glyph);
        let style=self.lookup(s,rect,clip,mask,Role::Text,rev)?;
        paint(s,rect,clip,mask,style,false);
        Some(style)
    }

    pub fn icon16(
        &mut self, s: &mut Surface, x: i32, y: i32, icon: &[u16;16], clip: Rect, rev: Revision,
    ) -> Option<Style> {
        let rect=Rect::new(x,y,16,16);
        let mask=Mask::Icon(icon);
        let style=self.lookup(s,rect,clip,mask,Role::Icon,rev)?;
        paint(s,rect,clip,mask,style,false);
        Some(style)
    }

    pub fn alpha_mask(
        &mut self, s: &mut Surface, rect: Rect, mask: &[u8], clip: Rect, role: Role, rev: Revision,
    ) -> Option<Style> {
        let mask=Mask::alpha(rect,mask)?;
        let style=self.lookup(s,rect,clip,mask,role,rev)?;
        paint(s,rect,clip,mask,style,true);
        Some(style)
    }

    fn lookup(
        &mut self, s: &Surface, rect: Rect, clip: Rect, mask: Mask<'_>, role: Role, rev: Revision,
    ) -> Option<Style> {
        let clip=Clip::new(s,rect)?.intersect(Clip::new(s,clip)?)?;
        let native_bgr=s.format()==PixelFormat::from_device_bgr(true);
        if N!=0 && let Some(signature)=mask.signature() {
            let key=Key { revision:rev,rect,clip,signature,role,pixels_base:s.pixels().as_ptr() as usize,
                          native_bgr };
            let slot=key.slot(N);
            if let Some(hit)=self.entries[slot] && hit.key==key { return hit.style; }
            let style=survey(s,rect,clip,mask,role,native_bgr);
            self.entries[slot]=Some(Entry { key,style });
            style
        } else {
            survey(s,rect,clip,mask,role,native_bgr)
        }
    }
}

/// Paint only a coverage stroke plus the optional 1-pixel glyph-following
/// outline. A precomputed Style can be used after other glyphs are drawn.
/// For neighboring alpha glyphs, probe all on the untouched underlay first.
pub fn paint_alpha_styled(s: &mut Surface, rect: Rect, mask: &[u8], clip: Rect, style: Style) {
    if let Some(mask)=Mask::alpha(rect,mask) { paint(s,rect,clip,mask,style,true); }
}

fn luma(pixel: u32, native_bgr: bool) -> u32 {
    let a=(pixel>>16&255) as usize;
    let g=(pixel>>8&255) as usize;
    let z=(pixel&255) as usize;
    let (r,b)=if native_bgr { (a,z) } else { (z,a) };
    // Two rounding steps have at most 1 unit absolute error at this scale.
    ((u64::from(LINEAR[r])*2126+u64::from(LINEAR[g])*7152+u64::from(LINEAR[b])*722+5000)
        /10000) as u32
}

fn strata_at(lo: usize, hi: usize, count: usize, i: usize) -> usize {
    let w=hi-lo;
    // Use division before multiplication so even huge extents cannot overflow.
    let m=2*i+1;
    let den=2*count;
    lo+(w/den)*m+((w%den)*m)/den
}

fn survey(s: &Surface, r: Rect, c: Clip, m: Mask<'_>, role: Role, native_bgr: bool) -> Option<Style> {
    let (mut low,mut high,mut sum,mut samples)=(SCALE,0,0u64,0usize);
    let exhaustive=(c.r-c.l).checked_mul(c.b-c.t).is_some_and(|n| n<=MAX_SAMPLES);
    let mut observe=|x,y| {
        if !m.covers(r,x,y) { return; }
        let v=luma(s.get_pixel(x,y),native_bgr);
        low=low.min(v); high=high.max(v);
        sum+=u64::from(v);
        samples+=1;
    };
    if exhaustive {
        for y in c.t..c.b { for x in c.l..c.r { observe(x,y); } }
    } else {
        let nx=(c.r-c.l).min(GRID);
        let ny=(c.b-c.t).min(GRID);
        for j in 0..ny {
            for i in 0..nx {
                observe(strata_at(c.l,c.r,nx,i),strata_at(c.t,c.b,ny,j));
            }
        }
    }
    if samples==0 && !exhaustive && !matches!(m,Mask::Rectangle) {
        // Sparse oversized mask: scan only the bounded bitmap coordinates;
        // even in this fallback read at most one actual background pixel.
        'ink: for y in c.t..c.b {
            for x in c.l..c.r {
                if m.covers(r,x,y) {
                    let v=luma(s.get_pixel(x,y),native_bgr);
                    low=v; high=v; sum=u64::from(v); samples=1;
                    break 'ink;
                }
            }
        }
    }
    if samples==0 { return None; }
    debug_assert!(samples<=MAX_SAMPLES);
    let low_bound=if low==SCALE { SCALE } else { low.saturating_sub(1) };
    let high_bound=if high==0 { 0 } else { high.saturating_add(1).min(SCALE) };
    let dark=(low_bound+OFFSET)*1000/OFFSET;
    let light=(SCALE+OFFSET)*1000/(high_bound+OFFSET);
    let pick_light=light>dark || (light==dark && sum<=179_129*samples as u64);
    let (fg,opposite,ratio)=if pick_light { (WHITE,BLACK,light) } else { (BLACK,WHITE,dark) };
    Some(Style { foreground:fg, halo:(ratio<role.minimum_ratio_milli()).then_some(opposite),
                 min_sample_ratio_milli:ratio, samples, exhaustive })
}

fn paint(s: &mut Surface, r: Rect, clip: Rect, mask: Mask<'_>, style: Style, overhang: bool) {
    let Some(c)=Clip::new(s,clip) else { return; };
    let fmt=s.format();
    let foreground=fmt.encode(style.foreground);
    let halo=style.halo.map(|h| fmt.encode(h));
    let pad=i64::from(overhang && halo.is_some());
    for py in -pad..(r.h as i64+pad) {
        for px in -pad..(r.w as i64+pad) {
            let gx=i64::from(r.x)+px;
            let gy=i64::from(r.y)+py;
            if gx<0 || gy<0 || !c.contains(gx as usize,gy as usize) { continue; }
            let coverage=mask.coverage(r,px,py);
            let (ink,a)=if coverage!=0 { (foreground,coverage) }
            else if let Some(h)=halo {
                // A 4-neighbor dilation makes a 1px ring, without a rectangle
                // behind the label. Anti-aliased masks keep neighbor coverage.
                let a=mask.coverage(r,px-1,py).max(mask.coverage(r,px+1,py))
                    .max(mask.coverage(r,px,py-1)).max(mask.coverage(r,px,py+1));
                (h,a)
            } else { continue; };
            if a==0 { continue; }
            let (gx,gy)=(gx as usize,gy as usize);
            let prior=s.get_pixel(gx,gy);
            let next=alpha_blend(prior,ink,u32::from(a));
            if next!=prior { s.set_pixel_raw(gx,gy,next); }
        }
    }
}
