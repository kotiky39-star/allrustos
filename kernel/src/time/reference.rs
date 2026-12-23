//! Независимый счётчик PM для калибровки и замеров. Не задаёт дедлайны
//! планировщика и не позволяет игнорировать отказ аппаратного сторожевого таймера.
#[cfg(not(test))]
use crate::arch::port::Port;
pub const HZ: u64 = 3_579_545;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    pub port: u16,
    pub bits: u8,
}
impl Reference {
    pub fn mask(self) -> u32 {
        u32::MAX >> (32 - self.bits)
    }
    pub fn source(self) -> u32 {
        (self.bits as u32) << 16 | u32::from(self.port)
    }
    pub fn delta(self, a: u32, b: u32) -> u64 {
        u64::from(b.wrapping_sub(a) & self.mask())
    }
    #[cfg(test)]
    pub fn bracket(self, read: impl FnMut() -> u32) -> Option<[u32; 2]> {
        self.triplet(read).map(|[a, _, c]| [a, c])
    }
    #[cfg(any(test, feature = "wp87-witness"))]
    pub fn triplet(self, read: impl FnMut() -> u32) -> Option<[u32; 3]> {
        self.checked_triplet(read).ok()
    }
    // Two overlapping PM triples around a single fenced TSC read. Validate
    // every adjacent pair, including the pair that straddles the TSC read.
    // The full outer interval still has the original 75 us budget.
    pub fn calibration_edge(
        self,
        mut read: impl FnMut() -> u32,
        stamp: impl FnOnce() -> u64,
    ) -> Result<(u32, u32, u32, u64), [u32; 4]> {
        let mut sample = || read() & self.mask();
        let a = sample();
        let b = sample();
        let t = stamp();
        let c = sample();
        let d = sample();
        let span = self.delta(a, d);
        if span > HZ * 75 / 1_000_000
            || self.delta(a, b) + self.delta(b, c) + self.delta(c, d) != span
        {
            return Err([a, b, c, d]);
        }
        Ok((a, d, a.wrapping_add((span / 2) as u32) & self.mask(), t))
    }
    #[cfg(any(test, feature = "wp87-witness"))]
    // Preserve the original samples on failure. Never retry a rejected reading.
    pub fn checked_triplet(self, mut read: impl FnMut() -> u32) -> Result<[u32; 3], [u32; 3]> {
        let [a, b, c] = core::array::from_fn(|_| read() & self.mask());
        let span = self.delta(a, c);
        if span <= HZ / 4000 && self.delta(a, b) + self.delta(b, c) == span {
            Ok([a, b, c])
        } else {
            Err([a, b, c])
        }
    }
    #[cfg(not(test))]
    pub fn read(self) -> u32 {
        // SAFETY: закрытый конструктор использует проверенный по контрольной сумме
        // отдельный 32-битный блок SystemIO PM_TMR из FADT. Операция только читает.
        let p: Port<u32> = unsafe { Port::new(self.port) };
        use core::sync::atomic::{Ordering, compiler_fence};
        // IN в общем API помечен nomem. Не переносить выборки через
        // защищаемые чтения счётчиков и границы измеряемого вызова.
        compiler_fence(Ordering::SeqCst);
        let sample = p.read() & self.mask();
        compiler_fence(Ordering::SeqCst);
        sample
    }
    #[cfg(not(test))]
    pub fn open() -> Option<Self> {
        let (port, bits, _) = crate::acpi::info()?.pm.timer()?.fields();
        Some(Self { port, bits })
    }
}
pub struct Budget {
    d: Reference,
    prev: u32,
    total: u64,
    cap: u64,
    left: u32,
}
impl Budget {
    pub fn new(d: Reference, prev: u32, ms: u32, left: u32) -> Self {
        Self {
            d,
            prev,
            total: 0,
            cap: HZ * u64::from(ms) / 1000,
            left,
        }
    }
    pub fn observe(&mut self, now: u32) -> Option<u64> {
        self.left = self.left.checked_sub(1)?;
        let gap = self.d.delta(self.prev, now);
        self.prev = now;
        self.total = self.total.checked_add(gap)?;
        if gap > HZ / 8 || self.total >= self.cap {
            self.left = 0;
            return None;
        }
        Some(self.total)
    }
}
pub fn rate(a: u64, b: u64, counts: u64) -> Option<u64> {
    if !(HZ / 100..=HZ / 10).contains(&counts) {
        return None;
    }
    let d = counts * 1000;
    let n = b.checked_sub(a)?.checked_mul(HZ)?.checked_add(d / 2)? / d;
    (1_000..=16_000_000).contains(&n).then_some(n)
}
pub fn consensus(mut rates: [u64; 3]) -> Option<u64> {
    rates.sort_unstable();
    let [low, median, high] = rates;
    (low >= 1000 && high <= 16_000_000 && high - low <= median / 500).then_some(median)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrap_and_bad_middle() {
        for bits in [24, 32] {
            let d = Reference { port: 0x608, bits };
            let mut ok = [d.mask() - 3, d.mask(), 4].into_iter();
            assert!(d.bracket(|| ok.next().unwrap()).is_some());
            let mut bad = [110, 100, 120].into_iter();
            assert!(d.bracket(|| bad.next().unwrap()).is_none());
        }
    }
    #[test]
    fn rejected_triplets_preserve_all_three_reads() {
        for bits in [24, 32] {
            let d = Reference { port: 0x608, bits };
            let limit = (HZ / 4000) as u32;
            for samples in [[0, 1, limit + 1], [110, 100, 120]] {
                let mut raw = samples.into_iter();
                assert_eq!(d.checked_triplet(|| raw.next().unwrap()), Err(samples));
                assert_eq!(raw.next(), None);
            }
            let mut raw = [0, 1, limit].into_iter();
            assert_eq!(d.bracket(|| raw.next().unwrap()), Some([0, limit]));
        }
    }
    #[test]
    fn calibration_edge_checks_all_samples_and_tsc_order() {
        use core::cell::Cell;
        for bits in [24, 32] {
            let d = Reference { port: 0x608, bits };
            let limit = (HZ * 75 / 1_000_000) as u32;
            let capture = |raw: [u32; 4]| {
                let i = Cell::new(0);
                let result = d.calibration_edge(
                    || { let n = i.get(); i.set(n + 1); raw[n] },
                    || { assert_eq!(i.get(), 2); 71 },
                );
                assert_eq!(i.get(), 4);
                result
            };
            assert_eq!(capture([0, 5, 6, limit]), Ok((0, limit, limit / 2, 71)));
            assert_eq!(capture([d.mask()-1, d.mask(), 0, 2]), Ok((d.mask()-1, 2, 0, 71)));
            for raw in [[0, 1, 2, limit+1], [4, 3, 5, 6], [1, 5, 4, 8], [1, 2, 5, 4]] {
                assert_eq!(capture(raw), Err(raw));
            }
        }
    }
    #[test]
    fn bounded_reference() {
        let d = Reference {
            port: 0xb008,
            bits: 24,
        };
        let mut b = Budget::new(d, 2, 100, 1);
        assert_eq!(b.observe(2), Some(0));
        assert_eq!(b.observe(2), None);
        assert_eq!(Budget::new(d, 10, 90, 8).observe(9), None);
        assert_eq!(Budget::new(d, 50, 5, 8).observe(28_000), None);
    }
    #[test]
    fn calibration_bounds() {
        assert_eq!(rate(100, 71590100, 71590), Some(HZ));
        for (start, end, n) in [(0, 1, 1), (3, 2, 71590), (0, u64::MAX, 71590)] {
            assert!(rate(start, end, n).is_none());
        }
        assert_eq!(consensus([1000001, 999999, 1000000]), Some(1000000));
        assert_eq!(consensus([1000000, 1000000, 1100000]), None);
    }
}
