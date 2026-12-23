//! Допуск при загрузке — одна ограниченная транзакция до запуска задач вне idle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Command {
    Snapshot = 1,
    Sample = 2,
    Trial = 3,
    Normal = 4,
    Disarm = 5,
    Restore = 6,
    Drain = 7,
    Confirm = 8,
}
impl Command {
    pub(crate) fn decode(v: u64) -> Option<Self> {
        use Command::*;
        Some(match v as u8 {
            1 => Snapshot,
            2 => Sample,
            3 => Trial,
            4 => Normal,
            5 => Disarm,
            6 => Restore,
            7 => Drain,
            8 => Confirm,
            _ => return None,
        })
    }
}
pub(crate) fn next(last: u64, op: Command) -> Option<u64> {
    Some((last & !255).checked_add(256)? | op as u64)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decision {
    Unchanged,
    Exact,
    Restored,
    Quarantine,
}
pub(crate) trait Fabric {
    fn exchange(&mut self, c: Command) -> bool;
    fn common_clock(&mut self) -> bool;
    fn delivered(&mut self, c: Command) -> bool;
    fn periodic_verified(&mut self) -> bool;
}
pub(crate) fn transact(f: &mut impl Fabric) -> Decision {
    use Command::*;
    if !f.exchange(Snapshot) || !f.common_clock() {
        return Decision::Unchanged;
    }
    if f.exchange(Trial)
        && f.delivered(Trial)
        && f.exchange(Normal)
        && f.delivered(Normal)
        && f.exchange(Disarm)
    {
        return Decision::Exact;
    }
    // Даже без первого подтверждения состояние другого CPU могло измениться.
    // Восстановление запускаем без ожидания подтверждённых часов, но снимаем барьер только по доказательству.
    if f.exchange(Restore) && f.exchange(Drain) && f.periodic_verified() && f.exchange(Confirm) {
        Decision::Restored
    } else {
        Decision::Quarantine
    }
}
pub(crate) fn same_domain(a: u64, t: u64, b: u64, rate: u64) -> bool {
    let max = rate / 10;
    max != 0 && a <= b && b - a <= max && a.abs_diff(t) <= max && b.abs_diff(t) <= max
}
pub(crate) fn periodic(irq: u64, lo: u64, hi: u64, hz: u64) -> bool {
    let count = u128::from(irq) * u128::from(hz);
    irq >= 20
        && lo != 0
        && lo <= hi
        && count >= u128::from(hi) * 75
        && count <= u128::from(lo) * 125
}
/// Интервалы по независимому 64-битному HPET и циклическому 24/32-битному PM
/// должны согласовываться в течение одного и того же окна. Допуск 1 мс + 1000 ppm
/// учитывает порядок чтения. К SYS_SLEEP этот допуск не применяется.
pub(crate) fn consistent(hpet_ns: u64, pm_counts: u64, hz: u64) -> bool {
    if hz == 0 || hpet_ns >= 1_500_000_000 {
        return false;
    }
    let pm_ns = u128::from(pm_counts) * 1_000_000_000 / u128::from(hz);
    pm_ns.abs_diff(u128::from(hpet_ns)) <= 1_000_000 + u128::from(hpet_ns / 1000)
}
#[cfg(test)]
mod tests {
    use super::*;
    struct State {
        fail: u16,
        ops: u16,
    }
    impl State {
        fn step(&mut self, k: u16) -> bool {
            assert_eq!(self.ops & k, 0);
            self.ops |= k;
            self.fail & k == 0
        }
    }
    impl Fabric for State {
        fn exchange(&mut self, c: Command) -> bool {
            use Command::*;
            self.step(match c {
                Snapshot => 1,
                Trial => 4,
                Normal => 16,
                Disarm => 64,
                Restore => 128,
                Drain => 256,
                Confirm => 1024,
                Sample => unreachable!(),
            })
        }
        fn common_clock(&mut self) -> bool {
            self.step(2)
        }
        fn delivered(&mut self, c: Command) -> bool {
            self.step(if c == Command::Trial { 8 } else { 32 })
        }
        fn periodic_verified(&mut self) -> bool {
            self.step(512)
        }
    }
    #[test]
    fn all_fault_sets() {
        for fail in 0..2048 {
            let mut s = State { fail, ops: 0 };
            let got = transact(&mut s);
            let want = if fail & 3 != 0 {
                Decision::Unchanged
            } else if fail & 127 == 0 {
                Decision::Exact
            } else if fail & 1920 != 0 {
                Decision::Quarantine
            } else {
                Decision::Restored
            };
            assert_eq!(got, want, "{fail:011b}");
            assert_eq!(
                s.ops & 128 != 0,
                matches!(got, Decision::Restored | Decision::Quarantine)
            );
        }
    }
    #[test]
    fn stale_tokens_and_skew() {
        assert_eq!(Command::decode(0), None);
        assert_eq!(next(u64::MAX, Command::Restore), None);
        let s = next(257, Command::Sample).unwrap();
        assert_ne!(s, next(s, Command::Sample).unwrap());
        assert_eq!(Command::decode(s), Some(Command::Sample));
        assert!(same_domain(20, 25, 30, 100));
        assert!(!same_domain(20, 33, 30, 100));
        assert!(!same_domain(20, 25, 32, 100));
    }
    #[test]
    fn drift_rate_and_hidden_wrap() {
        assert!(consistent(250_020_000, 894886, 3579545));
        assert!(!consistent(4_687_000_000, 1, 3579545));
        assert!(!consistent(10_000_000, 0, 3579545));
        assert!(periodic(22, 219_000, 221_000, 1_000_000));
        for n in [0, 1, 19, 40, u64::MAX] {
            assert!(!periodic(n, 219_000, 221_000, 1_000_000));
        }
    }
}
