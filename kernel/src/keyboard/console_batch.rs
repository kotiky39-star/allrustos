#![forbid(unsafe_code)]

//! Dormant fixed-console admission for already normalized input. A native
//! caller must bind source credentials to the proven transport session and
//! submit complete ordered packets. No device identities, HID-to-scan
//! mapping, window routing, wakeups or transport are supplied here.

use core::num::NonZeroU64;

use super::decode::KeyEvent;

#[path = "console_layout.rs"]
pub(super) mod layout;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AdmissionError {
    Normalization(layout::NormalizeError),
    Full { available: usize },
    SourceOrBatch(Refusal),
}

const MAX_ORDINARY: u32 = 6;
const MODIFIER_FIRST: u8 = 0xe0;
const MODIFIER_COUNT: u32 = 8;
const MODIFIER_LAST: u8 = MODIFIER_FIRST + MODIFIER_COUNT as u8 - 1;
const MODIFIER_WORD: usize = (MODIFIER_FIRST / 64) as usize;
const MODIFIER_MASK: u64 = ((1u64 << MODIFIER_COUNT) - 1) << (MODIFIER_FIRST % 64);
const MAX_REPORT: usize = (2 * MAX_ORDINARY + MODIFIER_COUNT) as usize;
const MAX_RELEASE: usize = (MAX_ORDINARY + MODIFIER_COUNT) as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Source {
    pub(super) owner: NonZeroU64,
    pub(super) generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Snapshot,
    Rollover,
    Disconnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BoundEdge {
    /// Opaque selector on Keyboard/Keypad page 0x07, not a PS/2 scan byte.
    pub(super) usage: u8,
    /// Prepared by a separate source-aware mapper. The console key path has
    /// no physical scan identity for this source; the scan field must be 0.
    pub(super) event: KeyEvent,
}

pub(super) struct Prepared<'a> {
    pub(super) source: Source,
    pub(super) kind: Kind,
    pub(super) edges: &'a [BoundEdge],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    InvalidRing,
    TooManyEdges,
    Full { available: usize },
    ForeignSource,
    StaleGeneration,
    DisconnectWithoutSource,
    InvalidUsage,
    PhysicalScanCode,
    DuplicateUsage,
    UnexpectedEdge,
    RolloverOrdinaryEdge,
    InvalidDisconnect,
    HeldLimit { ordinary: u32, modifiers: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Origin {
    source: Source,
    usage: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Held {
    last: Option<Source>,
    open: bool,
    uncertain: bool,
    usages: [u64; 4],
}

impl Held {
    const EMPTY: Self = Self {
        last: None,
        open: false,
        uncertain: false,
        usages: [0; 4],
    };

    fn check_source(self, source: Source, kind: Kind) -> Result<(), Refusal> {
        if let Some(last) = self.last {
            if last.owner != source.owner {
                return Err(Refusal::ForeignSource);
            }
            if (self.open && last != source) || (!self.open && source.generation <= last.generation)
            {
                return Err(Refusal::StaleGeneration);
            }
        }
        if !self.open && kind == Kind::Disconnect {
            return Err(Refusal::DisconnectWithoutSource);
        }
        Ok(())
    }
}

/// Owned by the same KEYBOARD lock as legacy queue storage. The origin array
/// covers only live slots; legacy pushes/pops clear the relevant tag. Held
/// is independent of the PS/2 decoder and the state of other sources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ingress<const N: usize> {
    held: Held,
    origins: [Option<Origin>; N],
    mapper: layout::Mapper,
}

impl<const N: usize> Ingress<N> {
    pub(super) const fn new() -> Self {
        Self {
            held: Held::EMPTY,
            origins: [None; N],
            mapper: layout::Mapper::new(),
        }
    }

    pub(super) fn clear_slot(&mut self, slot: usize) {
        self.origins[slot] = None;
    }

    /// Fixed console/TTY only. Do not retry a permanent refusal as queue
    /// backpressure. Neither the original source receipt nor a pending
    /// bridge enqueue is manufactured here; binding is the caller's duty.
    pub(super) fn accept_boot(
        &mut self,
        events: &mut [KeyEvent; N],
        head: usize,
        len: &mut usize,
        input: layout::BootInput<'_>,
    ) -> Result<usize, AdmissionError> {
        self.held
            .check_source(input.source, input.kind)
            .map_err(AdmissionError::SourceOrBatch)?;
        let from = if self.held.open {
            self.mapper
        } else {
            layout::Mapper::new()
        };
        let staged = from.stage(&input).map_err(AdmissionError::Normalization)?;
        let accepted = self
            .accept(
                events,
                head,
                len,
                Prepared {
                    source: input.source,
                    kind: input.kind,
                    edges: staged.edges(),
                },
            )
            .map_err(|why| match why {
                Refusal::Full { available } => AdmissionError::Full { available },
                other => AdmissionError::SourceOrBatch(other),
            })?;
        self.mapper = staged.mapper;
        Ok(accepted)
    }

    /// A serialized terminal owner invokes this only for its previously
    /// bound source, after revoking its logical submissions. A Full result
    /// leaves the complete release obligation untouched. No queue clearing,
    /// guessed releases for a parser snapshot, or implicit retry/wake.
    pub(super) fn retire_accepted_boot(
        &mut self,
        events: &mut [KeyEvent; N],
        head: usize,
        len: &mut usize,
        source: Source,
    ) -> Result<usize, AdmissionError> {
        if head >= N || *len > N {
            return Err(AdmissionError::SourceOrBatch(Refusal::InvalidRing));
        }
        if !self.held.open {
            // The bad/empty first report might leave no admitted source.
            // Still record this exact generation as closed, not as an open
            // zero-edge report. A stale or foreign generation never gets
            // an empty-success receipt that could release a different owner.
            self.held
                .check_source(source, Kind::Snapshot)
                .map_err(AdmissionError::SourceOrBatch)?;
            if self.held.usages != [0; 4] || self.held.uncertain {
                return Err(AdmissionError::SourceOrBatch(Refusal::InvalidDisconnect));
            }
            self.held = Held { last: Some(source), ..Held::EMPTY };
            self.mapper = layout::Mapper::new();
            return Ok(0);
        }

        self.held
            .check_source(source, Kind::Disconnect)
            .map_err(AdmissionError::SourceOrBatch)?;
        let releases = self.mapper.accepted_releases();
        let delivered = self.accept_boot(
            events,
            head,
            len,
            layout::BootInput {
                source,
                kind: Kind::Disconnect,
                edges: releases.edges(),
            },
        )?;
        self.mapper = layout::Mapper::new();
        Ok(delivered)
    }

    /// The caller holds the one keyboard lock. Stage semantic transitions
    /// locally, then append all queue cells, provenance and state together.
    /// No rejected operation changes a cell, count, source, or held usage.
    pub(super) fn accept(
        &mut self,
        events: &mut [KeyEvent; N],
        head: usize,
        len: &mut usize,
        batch: Prepared<'_>,
    ) -> Result<usize, Refusal> {
        if head >= N || *len > N {
            return Err(Refusal::InvalidRing);
        }
        let count = batch.edges.len();
        let limit = if batch.kind == Kind::Disconnect {
            MAX_RELEASE
        } else {
            MAX_REPORT
        };
        if count > limit {
            return Err(Refusal::TooManyEdges);
        }
        let mut next = self.held;
        next.check_source(batch.source, batch.kind)?;
        if !next.open {
            next.last = Some(batch.source);
            next.open = true;
        }

        let mut touched = [0u64; 4];
        for edge in batch.edges {
            if edge.usage < 4 {
                return Err(Refusal::InvalidUsage);
            }
            if edge.event.scancode != 0 {
                return Err(Refusal::PhysicalScanCode);
            }
            if batch.kind == Kind::Rollover
                && !(MODIFIER_FIRST..=MODIFIER_LAST).contains(&edge.usage)
            {
                return Err(Refusal::RolloverOrdinaryEdge);
            }
            if batch.kind == Kind::Disconnect && edge.event.pressed {
                return Err(Refusal::InvalidDisconnect);
            }
            let word = usize::from(edge.usage / 64);
            let bit = 1u64 << (edge.usage % 64);
            if touched[word] & bit != 0 {
                return Err(Refusal::DuplicateUsage);
            }
            if (next.usages[word] & bit != 0) == edge.event.pressed {
                return Err(Refusal::UnexpectedEdge);
            }
            touched[word] |= bit;
            if edge.event.pressed {
                next.usages[word] |= bit;
            } else {
                next.usages[word] &= !bit;
            }
        }

        // A small report batch may still overcommit across reports. Count
        // actual usage identities from the staged state (not mapped Key values).
        let modifiers = (next.usages[MODIFIER_WORD] & MODIFIER_MASK).count_ones();
        let ordinary = next.usages.into_iter().map(u64::count_ones).sum::<u32>() - modifiers;
        if ordinary > MAX_ORDINARY || modifiers > MODIFIER_COUNT {
            return Err(Refusal::HeldLimit {
                ordinary,
                modifiers,
            });
        }

        next.uncertain = batch.kind == Kind::Rollover;
        if batch.kind == Kind::Disconnect {
            if next.usages != [0; 4] {
                return Err(Refusal::InvalidDisconnect);
            }
            next.open = false;
        }

        let available = N - *len;
        if count > available {
            return Err(Refusal::Full { available });
        }
        // All validation is finished. This tail calculation cannot overflow
        // or divide by zero after the ring and capacity checks above.
        let until_wrap = N - head;
        let mut slot = if *len >= until_wrap {
            *len - until_wrap
        } else {
            head + *len
        };
        for edge in batch.edges {
            events[slot] = edge.event;
            self.origins[slot] = Some(Origin {
                source: batch.source,
                usage: edge.usage,
            });
            slot = if slot == N - 1 { 0 } else { slot + 1 };
        }
        *len += count;
        self.held = next;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{Key, Modifiers};

    const N: usize = 128;
    const LEGACY: KeyEvent = KeyEvent {
        key: Key::Char('x'),
        pressed: true,
        modifiers: Modifiers {
            shift: false,
            ctrl: false,
            alt: false,
            caps_lock: false,
            num_lock: false,
        },
        scancode: 0x2d,
    };

    fn source(owner: u64, generation: u64) -> Source {
        Source {
            owner: NonZeroU64::new(owner).unwrap(),
            generation: NonZeroU64::new(generation).unwrap(),
        }
    }

    fn edge(usage: u8, pressed: bool) -> BoundEdge {
        BoundEdge {
            usage,
            event: KeyEvent {
                // Deliberately pre-mapped host marker, not a usage map.
                key: Key::Char('p'),
                scancode: 0,
                pressed,
                ..LEGACY
            },
        }
    }

    fn send(
        ingress: &mut Ingress<N>,
        events: &mut [KeyEvent; N],
        head: usize,
        len: &mut usize,
        source: Source,
        kind: Kind,
        edges: &[BoundEdge],
    ) -> Result<usize, Refusal> {
        ingress.accept(
            events,
            head,
            len,
            Prepared {
                source,
                kind,
                edges,
            },
        )
    }

    fn six_and_mods(pressed: bool) -> [BoundEdge; 10] {
        let keys = [4, 5, 6, 7, 8, 9, 0xe0, 0xe2, 0xe4, 0xe6];
        core::array::from_fn(|i| edge(keys[i], pressed))
    }

    #[test]
    fn nineteen_slots_reject_twenty_without_prefix_then_exact_fit_wraps() {
        let mut state = Ingress::new();
        let mut events = [LEGACY; N];
        let head = 10;
        let mut len = 99;
        let s = source(5, 1);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                head,
                &mut len,
                s,
                Kind::Snapshot,
                &six_and_mods(true)
            ),
            Ok(10)
        );
        assert_eq!(len, 109);
        let fresh = [0xe1, 0xe3, 0xe5, 0xe7, 10, 11, 12, 13, 14, 15];
        let old = six_and_mods(false);
        let replacement: [BoundEdge; MAX_REPORT] = core::array::from_fn(|i| {
            if let Some(edge) = old.get(i) {
                *edge
            } else {
                edge(fresh[i - old.len()], true)
            }
        });
        let saved_events = events;
        let saved_state = state;
        assert_eq!(
            send(
                &mut state,
                &mut events,
                head,
                &mut len,
                s,
                Kind::Snapshot,
                &replacement
            ),
            Err(Refusal::Full { available: 19 })
        );
        assert_eq!((events, state, len), (saved_events, saved_state, 109));
        // One legacy consumer makes room at head; the tail stays the same.
        state.clear_slot(head);
        len -= 1;
        let tail = (head + 109) % N;
        assert!(tail + replacement.len() > N);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                head + 1,
                &mut len,
                s,
                Kind::Snapshot,
                &replacement
            ),
            Ok(20)
        );
        assert_eq!(len, N);
        for (i, change) in replacement.into_iter().enumerate() {
            let at = (tail + i) % N;
            assert_eq!(events[at], change.event);
            assert_eq!(
                state.origins[at],
                Some(Origin {
                    source: s,
                    usage: change.usage
                })
            );
        }
        for i in 0..108 {
            let at = (head + 1 + i) % N;
            assert_eq!(events[at], saved_events[at]);
            assert_eq!(state.origins[at], saved_state.origins[at]);
        }
    }

    #[test]
    fn release_is_once_and_precedes_same_usage_in_new_generation() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = 0;
        let (old, new) = (source(5, 1), source(5, 2));
        let press = [edge(4, true), edge(0xe1, true)];
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                old,
                Kind::Snapshot,
                &press
            ),
            Ok(2)
        );
        let old_snapshot = (state, events, len);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                new,
                Kind::Snapshot,
                &press
            ),
            Err(Refusal::StaleGeneration)
        );
        assert_eq!((state, events, len), old_snapshot);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                old,
                Kind::Disconnect,
                &[edge(4, false)]
            ),
            Err(Refusal::InvalidDisconnect)
        );
        assert_eq!((state, events, len), old_snapshot);
        let release = [edge(4, false), edge(0xe1, false)];
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                old,
                Kind::Disconnect,
                &release
            ),
            Ok(2)
        );
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                old,
                Kind::Disconnect,
                &release
            ),
            Err(Refusal::StaleGeneration)
        );
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                new,
                Kind::Snapshot,
                &press
            ),
            Ok(2)
        );
        assert_eq!(len, 6);
        for (slot, (stamp, usage, pressed)) in [
            (old, 4, true),
            (old, 0xe1, true),
            (old, 4, false),
            (old, 0xe1, false),
            (new, 4, true),
            (new, 0xe1, true),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                state.origins[slot],
                Some(Origin {
                    source: stamp,
                    usage
                })
            );
            assert_eq!(events[slot].pressed, pressed);
        }
    }

    #[test]
    fn empty_reports_and_disconnect_do_not_need_event_space() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = N;
        let s = source(7, 3);
        let unbound = state;
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Disconnect,
                &[]
            ),
            Err(Refusal::DisconnectWithoutSource)
        );
        assert_eq!(state, unbound);
        assert_eq!(
            send(&mut state, &mut events, 0, &mut len, s, Kind::Rollover, &[]),
            Ok(0)
        );
        assert!(state.held.uncertain && state.held.open);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Disconnect,
                &[]
            ),
            Ok(0)
        );
        assert!(!state.held.uncertain && !state.held.open);
        assert_eq!(len, N);
        assert_eq!(events, [LEGACY; N]);
        assert_eq!(state.origins, [None; N]);
        assert_eq!(
            send(&mut state, &mut events, 0, &mut len, s, Kind::Snapshot, &[]),
            Err(Refusal::StaleGeneration)
        );
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                source(7, 4),
                Kind::Snapshot,
                &[]
            ),
            Ok(0)
        );
    }

    #[test]
    fn seventh_ordinary_across_reports_is_atomic_and_full_detach_still_fits() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = 0;
        let s = source(22, 1);
        let all: [BoundEdge; 14] = core::array::from_fn(|i| {
            let code = if i < 8 {
                0xe0 + i as u8
            } else {
                4 + (i - 8) as u8
            };
            edge(code, true)
        });
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &all
            ),
            Ok(14)
        );
        let before = (state, events, len);
        // A producer can supply individually small batches. The 7th ordinary
        // key is rejected even with a valid preceding modifier release.
        let over = [edge(0xe0, false), edge(10, true)];
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &over
            ),
            Err(Refusal::HeldLimit {
                ordinary: 7,
                modifiers: 7
            })
        );
        assert_eq!((state, events, len), before);

        let replace = [edge(4, false), edge(10, true)];
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &replace
            ),
            Ok(2)
        );
        for (slot, (usage, pressed)) in [(4, false), (10, true)].into_iter().enumerate() {
            assert_eq!(events[14 + slot].pressed, pressed);
            assert_eq!(state.origins[14 + slot], Some(Origin { source: s, usage }));
        }
        let release: [BoundEdge; 14] = core::array::from_fn(|i| {
            let code = if i < 6 {
                5 + i as u8
            } else {
                0xe0 + (i - 6) as u8
            };
            edge(code, false)
        });
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Disconnect,
                &release
            ),
            Ok(14)
        );
        assert_eq!(len, 30);
        assert_eq!(state.held.usages, [0; 4]);
        assert!(!state.held.open);
        assert!(
            events[16..30]
                .iter()
                .all(|event| !event.pressed && event.scancode == 0)
        );
    }

    #[test]
    fn full_disconnect_changes_neither_hold_nor_origin_until_retried() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = N - 1;
        let s = source(31, 1);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &[edge(4, true)]
            ),
            Ok(1)
        );
        let before = (events, state, len);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Disconnect,
                &[edge(4, false)]
            ),
            Err(Refusal::Full { available: 0 })
        );
        assert_eq!((events, state, len), before);
        state.clear_slot(0);
        len -= 1;
        assert_eq!(
            send(
                &mut state,
                &mut events,
                1,
                &mut len,
                s,
                Kind::Disconnect,
                &[edge(4, false)]
            ),
            Ok(1)
        );
        assert_eq!(
            state.origins[0],
            Some(Origin {
                source: s,
                usage: 4
            })
        );
        assert_eq!(events[0], edge(4, false).event);
        assert!(!state.held.open);
    }

    #[test]
    fn wrong_owner_rollover_duplicate_and_scan_identity_are_atomic_refusals() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = 0;
        let s = source(8, 1);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &[edge(4, true)]
            ),
            Ok(1)
        );
        let before = (events, state, len);
        let physical = BoundEdge {
            usage: 5,
            event: LEGACY,
        };
        for (who, kind, edges, rejection) in [
            (
                source(9, 1),
                Kind::Snapshot,
                &[edge(5, true)][..],
                Refusal::ForeignSource,
            ),
            (
                s,
                Kind::Rollover,
                &[edge(0xe1, true), edge(4, false)][..],
                Refusal::RolloverOrdinaryEdge,
            ),
            (
                s,
                Kind::Snapshot,
                &[edge(5, true), edge(5, false)][..],
                Refusal::DuplicateUsage,
            ),
            (
                s,
                Kind::Snapshot,
                &[edge(5, true), physical][..],
                Refusal::PhysicalScanCode,
            ),
            (
                s,
                Kind::Snapshot,
                &[edge(5, true), edge(6, false)][..],
                Refusal::UnexpectedEdge,
            ),
            (
                s,
                Kind::Disconnect,
                &[edge(4, false), edge(5, true)][..],
                Refusal::InvalidDisconnect,
            ),
            (
                s,
                Kind::Snapshot,
                &[edge(5, true), edge(0, true)][..],
                Refusal::InvalidUsage,
            ),
        ] {
            assert_eq!(
                send(&mut state, &mut events, 0, &mut len, who, kind, edges),
                Err(rejection)
            );
            assert_eq!((events, state, len), before);
        }
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Rollover,
                &[edge(0xe1, true)]
            ),
            Ok(1)
        );
        assert!(state.held.uncertain);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Disconnect,
                &[edge(4, false), edge(0xe1, false)]
            ),
            Ok(2)
        );
    }

    #[test]
    fn legacy_slot_clear_never_changes_separate_held_state() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = 0;
        let s = source(8, 1);
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &[edge(0xe1, true)]
            ),
            Ok(1)
        );
        let active = state.held;
        state.clear_slot(0);
        assert_eq!(state.origins[0], None);
        assert_eq!(state.held, active);
        len -= 1;
        assert_eq!(
            send(
                &mut state,
                &mut events,
                1,
                &mut len,
                s,
                Kind::Disconnect,
                &[edge(0xe1, false)]
            ),
            Ok(1)
        );
        assert_eq!(
            state.origins[1],
            Some(Origin {
                source: s,
                usage: 0xe1
            })
        );
        assert_eq!(events[1], edge(0xe1, false).event);
    }

    fn raw(usage: u8, pressed: bool) -> layout::BootEdge {
        layout::BootEdge { usage, pressed }
    }

    #[test]
    fn permanent_normalization_is_distinct_from_full_and_cannot_commit_a_chord() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = N;
        let s = source(91, 1);
        let retry = [raw(0xe1, true), raw(0xe6, true), raw(4, true)];
        let unsupported = [
            raw(0xe1, true),
            raw(0xe6, true),
            raw(4, true),
            raw(0x66, true),
        ];
        let batch = |edges| layout::BootInput {
            source: s,
            kind: Kind::Snapshot,
            edges,
        };
        let before = (state, events, len);
        assert_eq!(
            state.accept_boot(&mut events, 0, &mut len, batch(&unsupported)),
            Err(AdmissionError::Normalization(
                layout::NormalizeError::UnsupportedUsage(0x66)
            ))
        );
        assert_eq!((state, events, len), before);
        assert_eq!(
            state.accept_boot(&mut events, 0, &mut len, batch(&retry)),
            Err(AdmissionError::Full { available: 0 })
        );
        assert_eq!((state, events, len), before);

        len = N - 3;
        assert_eq!(
            state.accept_boot(&mut events, 0, &mut len, batch(&retry)),
            Ok(3)
        );
        assert_eq!(len, N);
        assert_eq!(events[N - 1].key, Key::Char('Ф'));
        assert_eq!(events[N - 1].scancode, 0);
        assert_eq!(
            state.origins[N - 1],
            Some(Origin {
                source: s,
                usage: 4
            })
        );
    }
    #[test]
    fn bad_capacity_and_invalid_ring_refuse_without_touching_storage() {
        let mut events = [LEGACY; N];
        let mut state = Ingress::new();
        let mut len = 0;
        let s = source(7, 2);
        let many = [edge(4, true); 21];
        let pristine = state;
        assert_eq!(
            send(&mut state, &mut events, N, &mut len, s, Kind::Snapshot, &[]),
            Err(Refusal::InvalidRing)
        );
        assert_eq!(
            send(
                &mut state,
                &mut events,
                0,
                &mut len,
                s,
                Kind::Snapshot,
                &many
            ),
            Err(Refusal::TooManyEdges)
        );
        assert_eq!((state, events, len), (pristine, [LEGACY; N], 0));
    }
}
