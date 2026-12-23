//! Native thumbnail raster and the exact handle last shown in each slot.
use crate::gfx::{self, Surface};
use crate::sync::SpinLock;
use crate::{theme, window};
use crate::theme::adaptive::{Cache, Rect, Revision, Role};

#[path = "imprint_layout.rs"]
mod imprint_layout;
use imprint_layout::{Card, SLOTS, card};

#[derive(Clone, Copy)]
pub(super) struct Painted {
    key: window::ImprintKey,
    window_id: window::WindowId,
    rect: Card,
}

pub(super) type Deck = [Option<Painted>; SLOTS];
static PAINTED: SpinLock<Deck> = SpinLock::new("imprints_last_painted", [None; SLOTS]);

/// Вызывается после present, никогда не держит WINDOWS одновременно.
pub(super) fn publish(deck: Deck) {
    *PAINTED.lock() = deck;
}

/// Замок отпущен перед restore; window проверит ключ + incarnation снова.
pub(super) fn hit(x: i32, y: i32) -> Option<(window::WindowId, window::ImprintKey)> {
    PAINTED.lock().iter().flatten().find(|p| p.rect.contains(x, y))
        .map(|p| (p.window_id, p.key))
}

pub(super) fn visible_keys(w: usize, h: usize) -> [Option<window::ImprintKey>; SLOTS] {
    let mut keys = [None; SLOTS];
    let mut i = 0;
    window::for_each_imprint(|view| {
        if i < SLOTS && card(w, h, crate::desktop::TASKBAR_HEIGHT, i).is_some() {
            keys[i] = Some(view.key);
        }
        i += 1;
    });
    keys
}

pub(super) fn deck_keys(deck: &Deck) -> [Option<window::ImprintKey>; SLOTS] {
    core::array::from_fn(|i| deck[i].map(|p| p.key))
}

pub(super) fn paint(dst: &mut Surface) -> Deck {
    let mut deck = [None; SLOTS];
    let mut i = 0;
    let mut ink = Cache::<8>::new();
    let revision = Revision::new(dst.generation(), theme::generation(), 0);
    window::for_each_imprint(|view| {
        let slot = i;
        i += 1;
        let Some(rect) = card(dst.width(), dst.height(), crate::desktop::TASKBAR_HEIGHT, slot)
        else { return };
        let plate = theme::surface();
        let label_bg = theme::raised();
        gfx::rect_rounded_fill(dst, rect.x, rect.y, rect.w, rect.h, 6, plate);

        // Единственное содержимое превью — неизменяемая клиентская вырезка
        // этого свернутого окна; цвета и исходные пиксели не дорисовываем.
        let tw = view.surface.width().min(rect.w - 8);
        let th = view.surface.height().min(80);
        let tx = rect.x + (rect.w - tw) / 2;
        let ty = rect.y + 4 + (80 - th) / 2;
        dst.blit_from(view.surface, tx as i32, ty as i32, 0, 0, tw, th);

        let lx = rect.x + 4;
        let ly = rect.y + 86;
        gfx::rect_rounded_fill(dst, lx, ly, rect.w - 8, 24, 4, label_bg);
        let icon = crate::deskicons::glyph_for_title(view.title);
        let clip = Rect::new(lx as i32, ly as i32, rect.w - 8, 24);
        let icon_rect = Rect::new((lx + 5) as i32, (ly + 4) as i32, 16, 16);
        let _ = ink.alpha_mask(
            dst, icon_rect, crate::deskicons::glyph_alpha20_inner(icon), clip, Role::Icon, revision,
        );
        for (n, ch) in view.title.chars().take((rect.w - 37) / 8).enumerate() {
            let _ = ink.glyph8(
                dst, (lx + 24 + n * 8) as i32, (ly + 4) as i32,
                crate::font::glyph_char(ch), clip, revision,
            );
        }
        deck[slot] = Some(Painted { key: view.key, window_id: view.window_id, rect });
    });
    deck
}
