#![forbid(unsafe_code)]

//! Console/TTY projection of already-bound page 0x07 boot edges. Usage
//! numbers are USB-IF identifiers, never passed to the PS/2 decoder. Text
//! uses d32's documented ANSI EN/RU console repertoire; no GUI ABI.

use super::super::decode::{Key, KeyEvent, Modifiers};
use super::{BoundEdge, Kind, Source};

const MAX_EDGES: usize = 20;
const MAX_ORDINARY: usize = 6;
const MAX_RELEASES: usize = MAX_ORDINARY + 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct BootEdge {
    pub(in super::super) usage: u8,
    pub(in super::super) pressed: bool,
}

pub(in super::super) struct BootInput<'a> {
    pub(in super::super) source: Source,
    pub(in super::super) kind: Kind,
    pub(in super::super) edges: &'a [BootEdge],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) enum NormalizeError {
    TooManyEdges,
    UnexpectedOrder,
    InvalidKind,
    UnsupportedUsage(u8),
    UnsupportedInKeypadMode(u8),
    DuplicateUsage(u8),
    UnexpectedEdge(u8),
    TooManyOrdinaryHeld,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AtPress {
    usage: u8,
    key: Key,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Mapper {
    modifiers: u8,
    russian: bool,
    caps: bool,
    num: bool,
    keys: [Option<AtPress>; MAX_ORDINARY],
}

const EMPTY: BoundEdge = BoundEdge {
    usage: 0,
    event: KeyEvent {
        key: Key::Unknown,
        pressed: false,
        modifiers: Modifiers {
            shift: false,
            ctrl: false,
            alt: false,
            caps_lock: false,
            num_lock: false,
        },
        scancode: 0,
    },
};

pub(super) struct Projection {
    pub(super) mapper: Mapper,
    edges: [BoundEdge; MAX_EDGES],
    count: usize,
}

impl Projection {
    pub(super) fn edges(&self) -> &[BoundEdge] {
        &self.edges[..self.count]
    }
}

pub(super) struct AcceptedReleases {
    edges: [BootEdge; MAX_RELEASES],
    count: usize,
}

impl AcceptedReleases {
    pub(super) fn edges(&self) -> &[BootEdge] {
        &self.edges[..self.count]
    }
}

fn modifier(usage: u8) -> Option<(u8, Key)> {
    let key = match usage {
        0xe0 | 0xe4 => Key::Ctrl,
        0xe1 | 0xe5 => Key::Shift,
        0xe2 | 0xe6 => Key::Alt,
        0xe3 | 0xe7 => Key::Super,
        _ => return None,
    };
    Some((1 << (usage - 0xe0), key))
}

fn chord(bits: u8) -> bool {
    bits & 0x22 != 0 && bits & 0x44 != 0
}

const RUS_ALPHABET: [char; 26] = [
    'ф', 'и', 'с', 'в', 'у', 'а', 'п', 'р', 'ш', 'о', 'л', 'д', 'ь', 'т', 'щ', 'з', 'й', 'к', 'ы',
    'е', 'г', 'м', 'ц', 'ч', 'н', 'я',
];
const RUS_DIGITS_UPPER: [char; 10] = ['!', '"', '№', ';', '%', ':', '?', '*', '(', ')'];

impl Mapper {
    pub(super) const fn new() -> Self {
        Self {
            modifiers: 0,
            russian: false,
            caps: false,
            num: true,
            keys: [None; MAX_ORDINARY],
        }
    }

    /// Generate a terminal batch from keys already committed after queue
    /// acceptance, not from a possibly-ahead parser. The ordinary releases
    /// precede modifier releases; stage() preserves each at-press identity.
    pub(super) fn accepted_releases(self) -> AcceptedReleases {
        let mut releases = AcceptedReleases {
            edges: [BootEdge { usage: 0, pressed: false }; MAX_RELEASES],
            count: 0,
        };
        for key in self.keys.into_iter().flatten() {
            releases.edges[releases.count].usage = key.usage;
            releases.count += 1;
        }
        releases.edges[..releases.count].sort_unstable_by_key(|edge| edge.usage);
        for bit in 0..8 {
            if self.modifiers & (1 << bit) != 0 {
                releases.edges[releases.count].usage = 0xe0 + bit;
                releases.count += 1;
            }
        }
        releases
    }

    fn snapshot(self) -> Modifiers {
        Modifiers {
            shift: self.modifiers & 0x22 != 0,
            ctrl: self.modifiers & 0x11 != 0,
            alt: self.modifiers & 0x44 != 0,
            caps_lock: self.caps,
            num_lock: self.num,
        }
    }

    fn letter(self, value: char) -> Key {
        let shifted = self.snapshot().shift ^ self.caps;
        Key::Char(if shifted {
            value.to_uppercase().next().unwrap_or(value)
        } else {
            value
        })
    }

    fn key(self, usage: u8) -> Result<Key, NormalizeError> {
        let mods = self.snapshot();
        let ru_text = self.russian && !mods.ctrl;
        let glyph = |lower, upper| Key::Char(if mods.shift { upper } else { lower });
        let ru_letter = |value, lower, upper| {
            if ru_text {
                self.letter(value)
            } else {
                glyph(lower, upper)
            }
        };

        let key = match usage {
            0x04..=0x1d => {
                let i = usize::from(usage - 4);
                if mods.ctrl {
                    Key::Char((1 + i as u8) as char)
                } else if self.russian {
                    self.letter(RUS_ALPHABET[i])
                } else {
                    self.letter((b'a' + i as u8) as char)
                }
            }
            0x1e..=0x27 => {
                let i = usize::from(usage - 0x1e);
                let top = if ru_text {
                    RUS_DIGITS_UPPER[i]
                } else {
                    b"!@#$%^&*()"[i] as char
                };
                glyph(b"1234567890"[i] as char, top)
            }
            0x28 => Key::Enter,
            0x29 => Key::Escape,
            0x2a => Key::Backspace,
            0x2b => Key::Tab,
            0x2c => Key::Char(' '),
            0x2d => glyph('-', '_'),
            0x2e => glyph('=', '+'),
            0x2f => ru_letter('х', '[', '{'),
            0x30 => ru_letter('ъ', ']', '}'),
            0x31 => glyph('\\', if ru_text { '/' } else { '|' }),
            0x33 => ru_letter('ж', ';', ':'),
            0x34 => ru_letter('э', '\'', '"'),
            0x35 => ru_letter('ё', '`', '~'),
            0x36 => ru_letter('б', ',', '<'),
            0x37 => ru_letter('ю', '.', '>'),
            0x38 => {
                if ru_text {
                    glyph('.', ',')
                } else {
                    glyph('/', '?')
                }
            }
            0x39 => Key::CapsLock,
            0x3a..=0x45 => Key::Function(usage - 0x39),
            0x47 => Key::ScrollLock,
            0x49 => Key::Insert,
            0x4a => Key::Home,
            0x4b => Key::PageUp,
            0x4c => Key::Delete,
            0x4d => Key::End,
            0x4e => Key::PageDown,
            0x4f => Key::Right,
            0x50 => Key::Left,
            0x51 => Key::Down,
            0x52 => Key::Up,
            0x53 => Key::NumLock,
            0x54 => Key::Char('/'),
            0x55 => Key::Char('*'),
            0x56 => Key::Char('-'),
            0x57 => Key::Char('+'),
            0x58 => Key::Enter,
            0x59..=0x63 if self.num => Key::Char(b"1234567890."[usize::from(usage - 0x59)] as char),
            0x59 => Key::End,
            0x5a => Key::Down,
            0x5b => Key::PageDown,
            0x5c => Key::Left,
            0x5d => return Err(NormalizeError::UnsupportedInKeypadMode(usage)),
            0x5e => Key::Right,
            0x5f => Key::Home,
            0x60 => Key::Up,
            0x61 => Key::PageUp,
            0x62 => Key::Insert,
            0x63 => Key::Delete,
            0x65 => Key::Menu,
            _ => return Err(NormalizeError::UnsupportedUsage(usage)),
        };
        Ok(key)
    }

    /// Keep a resolved ordinary press identity for its matching release,
    /// even if locale/Caps/Num or modifier state has subsequently changed.
    fn apply_ordinary(&mut self, edge: BootEdge) -> Result<Key, NormalizeError> {
        if edge.pressed {
            if self
                .keys
                .iter()
                .flatten()
                .any(|key| key.usage == edge.usage)
            {
                return Err(NormalizeError::UnexpectedEdge(edge.usage));
            }
            let key = self.key(edge.usage)?;
            let empty = self
                .keys
                .iter_mut()
                .find(|cell| cell.is_none())
                .ok_or(NormalizeError::TooManyOrdinaryHeld)?;
            *empty = Some(AtPress {
                usage: edge.usage,
                key,
            });
            match key {
                Key::CapsLock => self.caps = !self.caps,
                Key::NumLock => self.num = !self.num,
                _ => {}
            }
            Ok(key)
        } else {
            let at = self
                .keys
                .iter_mut()
                .find(|entry| entry.is_some_and(|key| key.usage == edge.usage))
                .ok_or(NormalizeError::UnexpectedEdge(edge.usage))?;
            Ok(at
                .take()
                .ok_or(NormalizeError::UnexpectedEdge(edge.usage))?
                .key)
        }
    }

    /// Pure staging on scratch. No live modifier, locale, presses or queue
    /// mutation happens here; a caller must commit it only after admission.
    pub(super) fn stage(self, request: &BootInput<'_>) -> Result<Projection, NormalizeError> {
        if request.edges.len() > MAX_EDGES {
            return Err(NormalizeError::TooManyEdges);
        }
        let mut final_bits = self.modifiers;
        let mut phase = 0;
        let mut touched = [0u64; 4];
        for &edge in request.edges {
            let modifier = modifier(edge.usage);
            let group = match (edge.pressed, modifier.is_some()) {
                (false, false) => 0,
                (false, true) => 1,
                (true, true) => 2,
                (true, false) => 3,
            };
            if group < phase {
                return Err(NormalizeError::UnexpectedOrder);
            }
            phase = group;
            if (request.kind == Kind::Rollover && modifier.is_none())
                || (request.kind == Kind::Disconnect && edge.pressed)
            {
                return Err(NormalizeError::InvalidKind);
            }
            let word = usize::from(edge.usage / 64);
            let bit = 1u64 << (edge.usage % 64);
            if touched[word] & bit != 0 {
                return Err(NormalizeError::DuplicateUsage(edge.usage));
            }
            touched[word] |= bit;
            if let Some((mask, _)) = modifier {
                if (final_bits & mask != 0) == edge.pressed {
                    return Err(NormalizeError::UnexpectedEdge(edge.usage));
                }
                if edge.pressed {
                    final_bits |= mask;
                } else {
                    final_bits &= !mask;
                }
            }
        }
        let toggle = request.kind != Kind::Disconnect
            && !chord(self.modifiers)
            && chord(final_bits)
            && final_bits & 0x11 == 0;
        let final_russian = self.russian ^ toggle;
        let mut next = self;
        let mut result = [EMPTY; MAX_EDGES];
        for (out, &edge) in result.iter_mut().zip(request.edges.iter()) {
            let key = if let Some((mask, key)) = modifier(edge.usage) {
                if edge.pressed {
                    next.modifiers |= mask;
                } else {
                    next.modifiers &= !mask;
                }
                key
            } else {
                if edge.pressed {
                    next.russian = final_russian;
                }
                next.apply_ordinary(edge)?
            };
            *out = BoundEdge {
                usage: edge.usage,
                event: KeyEvent {
                    key,
                    pressed: edge.pressed,
                    modifiers: next.snapshot(),
                    scancode: 0,
                },
            };
        }
        next.russian = final_russian;
        Ok(Projection {
            mapper: next,
            edges: result,
            count: request.edges.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::Decoder;
    use core::num::NonZeroU64;

    fn synthetic_source() -> Source {
        Source {
            owner: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        }
    }

    fn e(usage: u8, pressed: bool) -> BootEdge {
        BootEdge { usage, pressed }
    }

    fn plan(mapper: Mapper, edges: &[BootEdge]) -> Result<Projection, NormalizeError> {
        mapper.stage(&BootInput {
            source: synthetic_source(),
            kind: Kind::Snapshot,
            edges,
        })
    }

    // Test-only cross-reference: the documented common ANSI physical key
    // positions, compared to the unmodified d32 set-1 implementation. No
    // translated packet is ever fed into production PS/2 or any real port.
    fn legacy_position(usage: u8) -> Option<(bool, u8)> {
        const LETTERS: [u8; 26] = [
            0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
            0x18, 0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
        ];
        Some(match usage {
            4..=0x1d => (false, LETTERS[(usage - 4) as usize]),
            0x1e..=0x27 => (false, usage - 0x1c),
            0x28 => (false, 0x1c),
            0x29 => (false, 1),
            0x2a => (false, 0x0e),
            0x2b => (false, 0x0f),
            0x2c => (false, 0x39),
            0x2d => (false, 0x0c),
            0x2e => (false, 0x0d),
            0x2f => (false, 0x1a),
            0x30 => (false, 0x1b),
            0x31 => (false, 0x2b),
            0x33 => (false, 0x27),
            0x34 => (false, 0x28),
            0x35 => (false, 0x29),
            0x36 => (false, 0x33),
            0x37 => (false, 0x34),
            0x38 => (false, 0x35),
            0x39 => (false, 0x3a),
            0x3a..=0x43 => (false, usage + 1),
            0x44 => (false, 0x57),
            0x45 => (false, 0x58),
            0x47 => (false, 0x46),
            0x49 => (true, 0x52),
            0x4a => (true, 0x47),
            0x4b => (true, 0x49),
            0x4c => (true, 0x53),
            0x4d => (true, 0x4f),
            0x4e => (true, 0x51),
            0x4f => (true, 0x4d),
            0x50 => (true, 0x4b),
            0x51 => (true, 0x50),
            0x52 => (true, 0x48),
            0x53 => (false, 0x45),
            0x54 => (true, 0x35),
            0x55 => (false, 0x37),
            0x56 => (false, 0x4a),
            0x57 => (false, 0x4e),
            0x58 => (true, 0x1c),
            0x59..=0x63 => (
                false,
                [
                    0x4f, 0x50, 0x51, 0x4b, 0x4c, 0x4d, 0x47, 0x48, 0x49, 0x52, 0x53,
                ][(usage - 0x59) as usize],
            ),
            0x65 => (true, 0x5d),
            _ => return None,
        })
    }

    fn legacy_state(russian: bool, shift: bool, caps: bool, ctrl: bool, num: bool) -> Decoder {
        let mut legacy = Decoder::new();
        if russian {
            for code in [0x38, 0x2a, 0xaa, 0xb8] {
                let _ = legacy.decode(code);
            }
        }
        if caps {
            let _ = legacy.decode(0x3a);
        }
        if shift {
            let _ = legacy.decode(0x2a);
        }
        if ctrl {
            let _ = legacy.decode(0x1d);
        }
        if !num {
            let _ = legacy.decode(0x45);
        }
        legacy
    }

    #[test]
    fn full_documented_logical_repertoire_matches_d32_press_oracle() {
        let mut compared = 0;
        let mut rejected = 0;
        for usage in 0u8..=255 {
            if modifier(usage).is_some() {
                continue;
            }
            let Some((extended, scan)) = legacy_position(usage) else {
                assert!(
                    matches!(plan(Mapper::new(), &[e(usage,true)]), Err(NormalizeError::UnsupportedUsage(code)) if code==usage)
                );
                rejected += 1;
                continue;
            };
            for bits in 0..32 {
                let (ru, shift, caps, ctrl, num) = (
                    bits & 1 != 0,
                    bits & 2 != 0,
                    bits & 4 != 0,
                    bits & 8 != 0,
                    bits & 16 != 0,
                );
                let mut legacy = legacy_state(ru, shift, caps, ctrl, num);
                if extended {
                    let _ = legacy.decode(0xe0);
                }
                let expected = legacy.decode(scan).unwrap();
                let mapper = Mapper {
                    russian: ru,
                    caps,
                    num,
                    modifiers: (if shift { 2 } else { 0 }) | (if ctrl { 1 } else { 0 }),
                    ..Mapper::new()
                };
                let actual = plan(mapper, &[e(usage, true)]);
                if expected.key == Key::Unknown {
                    assert_eq!((usage, num), (0x5d, false));
                    assert!(matches!(
                        actual,
                        Err(NormalizeError::UnsupportedInKeypadMode(0x5d))
                    ));
                } else {
                    let actual = actual.unwrap();
                    assert_eq!(
                        actual.edges()[0].event,
                        KeyEvent {
                            scancode: 0,
                            ..expected
                        },
                        "usage={usage:x} bitset={bits:x}"
                    );
                }
                compared += 1;
            }
        }
        assert_eq!(compared, 94 * 32);
        assert_eq!(rejected, 154);
    }

    #[test]
    fn independent_modifier_sides_chord_and_ctrl_policy() {
        let s = Mapper::new();
        for (i, key) in [
            Key::Ctrl,
            Key::Shift,
            Key::Alt,
            Key::Super,
            Key::Ctrl,
            Key::Shift,
            Key::Alt,
            Key::Super,
        ]
        .into_iter()
        .enumerate()
        {
            let code = 0xe0 + i as u8;
            let press = plan(s, &[e(code, true)]).unwrap();
            assert_eq!(press.edges()[0].event.key, key);
            let release = plan(press.mapper, &[e(code, false)]).unwrap();
            assert_eq!(release.mapper.modifiers, 0);
            assert_eq!(release.edges()[0].event.scancode, 0);
        }

        let right_alt_shift = plan(s, &[e(0xe1, true), e(0xe6, true)]).unwrap().mapper;
        assert!(right_alt_shift.russian);
        // A second held Shift is a physical edge, not a second locale toggle.
        let two_shifts = plan(right_alt_shift, &[e(0xe5, true)]).unwrap().mapper;
        assert!(two_shifts.russian);
        let release_one = plan(two_shifts, &[e(0xe1, false)]).unwrap();
        assert!(release_one.edges()[0].event.modifiers.shift);
        let rus_letter = plan(release_one.mapper, &[e(0x14, true)]).unwrap();
        assert_eq!(rus_letter.edges()[0].event.key, Key::Char('Й'));
        assert!(!s.russian && s.modifiers == 0);

        let ctrl_holds_english = plan(
            s,
            &[e(0xe0, true), e(0xe1, true), e(0xe6, true), e(0x06, true)],
        )
        .unwrap();
        assert!(!ctrl_holds_english.mapper.russian);
        assert_eq!(ctrl_holds_english.edges()[3].event.key, Key::Char('\x03'));
        // Already-in-RU Ctrl shortcuts use the physical position too.
        let in_russian = plan(right_alt_shift, &[e(0xe0, true), e(0x06, true)]).unwrap();
        assert_eq!(in_russian.edges()[1].event.key, Key::Char('\x03'));
        assert!(in_russian.mapper.russian);
    }

    #[test]
    fn release_preserves_press_identity_after_mode_change() {
        let press = plan(Mapper::new(), &[e(0x5d, true)]).unwrap();
        assert_eq!(press.edges()[0].event.key, Key::Char('5'));
        let change = plan(press.mapper, &[e(0x53, true)]).unwrap();
        assert!(!change.mapper.num);
        let release = plan(change.mapper, &[e(0x53, false), e(0x5d, false)]).unwrap();
        assert_eq!(release.edges()[1].event.key, Key::Char('5'));
        assert!(!release.edges()[1].event.pressed);
        assert!(matches!(
            plan(release.mapper, &[e(0x5d, true)]),
            Err(NormalizeError::UnsupportedInKeypadMode(0x5d))
        ));
    }

    #[test]
    fn invalid_order_or_duplicate_rejected_before_projection() {
        let mapper = Mapper::new();
        assert!(matches!(
            plan(mapper, &[e(4, true), e(0xe1, true)]),
            Err(NormalizeError::UnexpectedOrder)
        ));
        assert!(matches!(
            plan(mapper, &[e(4, true), e(4, true)]),
            Err(NormalizeError::DuplicateUsage(4))
        ));
        assert_eq!(mapper, Mapper::new());
    }
}
