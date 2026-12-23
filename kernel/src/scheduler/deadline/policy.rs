//! Небольшие аппаратно-независимые правила дедлайнов и учёта времени.
#[derive(Clone, Copy, Default)]
pub(crate) struct Run {
    pub(super) end: Option<u64>,
    since: Option<u64>,
    remainder: u64,
}
impl Run {
    pub(super) fn charge(&mut self, now: u64, ticks: &mut u64, per_tick: u64) {
        if let Some(t) = self.since.replace(now) {
            let span = self.remainder.saturating_add(now.saturating_sub(t));
            *ticks = ticks.saturating_add(span / per_tick);
            self.remainder = span % per_tick;
        }
    }
    pub(super) fn enter(&mut self, now: u64, quantum: u64, switched: bool, idle: bool) {
        self.since = Some(now);
        if idle {
            self.end = None;
        } else if switched || self.end.is_none_or(|t| t <= now) {
            self.end = Some(now.saturating_add(quantum));
        }
    }
}
pub(super) fn earlier(a: Option<u64>, b: u64) -> Option<u64> {
    if b == 0 {
        a
    } else {
        Some(a.map_or(b, |t| t.min(b)))
    }
}
pub(super) fn due(tick: u64, until: u64, now: u64, tsc: u64) -> bool {
    if tsc == 0 { tick >= until } else { now >= tsc }
}
pub(super) fn can_halt(queued: usize, exiting: u32, pending: bool) -> bool {
    queued == 0 && exiting == 0 && !pending
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_rechecks() {
        let mut r = Run::default();
        r.enter(1, 30, true, true);
        assert_eq!(r.end, None);
        assert!(can_halt(0, 0, false));
        for (q, z, w) in [(1, 0, false), (0, 1, false), (0, 0, true)] {
            assert!(!can_halt(q, z, w));
        }
        assert_eq!(earlier(r.end, 91), Some(91));
        assert_eq!(earlier(None, 0), None);
    }
    #[test]
    fn no_renewal_on_spurious_vector() {
        let mut r = Run::default();
        r.enter(5, 30, true, false);
        r.enter(20, 30, false, false);
        assert_eq!(r.end, Some(35));
        assert_eq!(earlier(r.end, 33), Some(33));
        assert_eq!(earlier(r.end, 67), r.end);
        r.enter(35, 30, false, false);
        assert_eq!(r.end, Some(65));
    }
    #[test]
    fn local_tsc_overrides_tick() {
        assert!(!due(99, 10, 5, 6));
        assert!(due(1, 10, 6, 6));
        assert!(due(10, 10, 1, 0));
    }
    #[test]
    fn fractional_ticks_survive_block() {
        let mut r = Run::default();
        let mut t = 0;
        r.enter(1, 30, true, false);
        r.charge(7, &mut t, 10);
        r.enter(500, 30, true, false);
        r.charge(505, &mut t, 10);
        assert_eq!(t, 1);
    }
}
