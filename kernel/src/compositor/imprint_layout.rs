//! Единая полузамкнутая геометрия рисования и попадания по отпечатку.
pub const SLOTS: usize = 8;
const CARD_W: usize = 144;
const CARD_H: usize = 116;
const GAP: usize = 10;
const EDGE: usize = 20;
const SHELF_GAP: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Card {
    pub x: usize,
    pub y: usize,
    pub w: usize,
    pub h: usize,
}

impl Card {
    pub fn contains(self, x: i32, y: i32) -> bool {
        x >= 0 && y >= 0
            && (x as usize) >= self.x && (x as usize) - self.x < self.w
            && (y as usize) >= self.y && (y as usize) - self.y < self.h
    }
}

pub fn card(screen_w: usize, screen_h: usize, shelf_h: usize, slot: usize) -> Option<Card> {
    if slot >= SLOTS || screen_w < 480 || screen_h < 340 {
        return None;
    }
    let left = screen_w.saturating_mul(3) / 4 - CARD_W / 2;
    let available = screen_w.saturating_sub(left).saturating_sub(EDGE);
    if available < CARD_W {
        return None;
    }
    let cols = ((available + GAP) / (CARD_W + GAP)).min(2);
    let x = left + slot % cols * (CARD_W + GAP);
    let y = screen_h.saturating_mul(2) / 5 + slot / cols * (CARD_H + GAP);
    (y + CARD_H <= screen_h.saturating_sub(shelf_h).saturating_sub(SHELF_GAP))
        .then_some(Card { x, y, w: CARD_W, h: CARD_H })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_standard_and_hidpi_slots_match_half_open_edges() {
        let c = card(1024, 768, 80, 0).unwrap();
        assert_eq!(c, Card { x: 696, y: 307, w: 144, h: 116 });
        assert!(c.contains(696, 307));
        assert!(c.contains(839, 422));
        assert!(!c.contains(695, 365));
        assert!(!c.contains(840, 365));
        assert!(!c.contains(768, 423));
        assert!(!c.contains(-1, -1));
        assert_eq!(card(1920, 1080, 80, 0).unwrap().x, 1368);
        assert!(card(1920, 1080, 80, 7).is_some());
        assert!(card(1920, 1080, 80, 8).is_none());
    }

    #[test]
    fn visible_slots_do_not_overlap_each_other_or_shelf() {
        for (w, h) in [(640, 480), (800, 600), (1024, 768), (1280, 720), (1920, 1080)] {
            let cards: Vec<_> = (0..SLOTS).filter_map(|i| card(w, h, 80, i)).collect();
            assert!(!cards.is_empty());
            for (i, a) in cards.iter().enumerate() {
                assert!(a.x + a.w <= w - EDGE && a.y + a.h <= h - 80 - SHELF_GAP);
                for b in &cards[i + 1..] {
                    assert!(a.x + a.w <= b.x || b.x + b.w <= a.x ||
                        a.y + a.h <= b.y || b.y + b.h <= a.y);
                }
            }
        }
        assert!(card(320, 200, 80, 0).is_none());
    }
}
