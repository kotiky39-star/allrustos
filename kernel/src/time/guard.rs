//! Независимый непрерывный 64-битный счётчик HPET для загрузочной транзакции BSP.
//! Его работу не подтверждаем периодическим IRQ или показаниями LAPIC либо TSC.
//! Не записываем компаратор, маршрут IRQ, флаг замещения старых таймеров или сам счётчик.
use super::{
    protocol::{Command, consistent},
    reference::{HZ, Reference},
};
use crate::acpi::hpet::{BLOCK_BYTES, Descriptor, PC_BASE};
use crate::arch::{cpu, percpu};
use crate::memory::paging;
use crate::volatile::Mmio;

const CONFIG: u64 = 0x10;
const MAX_POLLS: u32 = 1_000_000;
// Только локальное окно считывания сторожа. Допуски независимых
// часов и причинных границ SYS_SLEEP не меняются.
const CAPTURE_NS: u64 = 250_000;
const RECAPTURE_NS: u64 = 2_000_000;
#[derive(Clone, Copy, Debug)]
pub(super) enum Phase {
    Before(Command),
    Acknowledging(Command),
    After(Command),
    ClockRounds,
    Delivery(Command),
    DeliveryChecked(Command),
    RestoredCadence,
    RestoredCadenceChecked,
    Finish,
}

impl Phase {
    fn labels(self) -> (&'static str, Option<Command>) {
        match self {
            Self::Before(c) => ("before", Some(c)),
            Self::Acknowledging(c) => ("acknowledging", Some(c)),
            Self::After(c) => ("after", Some(c)),
            Self::ClockRounds => ("clock-rounds", None),
            Self::Delivery(c) => ("delivery", Some(c)),
            Self::DeliveryChecked(c) => ("delivery-check", Some(c)),
            Self::RestoredCadence => ("restore-cadence", None),
            Self::RestoredCadenceChecked => ("restore-cadence-check", None),
            Self::Finish => ("finish", None),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Reason {
    HpetMapping,
    HpetId,
    HpetPeriod,
    HpetConfig,
    HpetInUse,
    HpetReadUnstable,
    PollBudget,
    HpetElapsed,
    HpetBackward,
    CaptureWidth,
    PmGap,
    ClockDisagreement,
    NotBsp,
    FenceLost,
    HpetClose,
}

struct Failure {
    phase: Phase,
    reason: Reason,
    hpet: Option<u64>,
    pm: Option<u32>,
    // Здесь сохраняется состояние до отклонённого чтения; начальное
    // значение — пара запуска, пока ни один опрос ещё не был принят.
    prev_hpet: u64,
    prev_pm: u32,
    left: u32,
}

pub(super) struct Hardware {
    io: Mmio,
    base: u64,
    id: u32,
    period: u32,
    started: bool,
}
fn kvm_pc() -> bool {
    let v = cpu::cpuid(0x40000000, 0);
    cpu::cpuid(1, 0).ecx & (1 << 31) != 0
        && v.ebx == u32::from_le_bytes(*b"KVMK")
        && v.ecx == u32::from_le_bytes(*b"VMKV")
        && v.edx == u32::from_le_bytes(*b"M\0\0\0")
        && crate::acpi::info().is_some_and(|a| a.oem == *b"BOCHS ")
}
impl Hardware {
    fn mapping() -> Option<u64> {
        paging::boot_uc_hhdm_window(PC_BASE, BLOCK_BYTES)
    }
    fn read(&self, offset: u64) -> u32 {
        debug_assert!(offset < BLOCK_BYTES && offset % 4 == 0);
        self.io.read32(offset)
    }
    fn config(&self, value: u32) {
        debug_assert!(value <= 1);
        // Только BSP под барьером запускает ранее отключённый и неиспользуемый
        // счётчик виртуального ПК. Вторая запись возвращает его в отключённое состояние.
        self.io.write32(CONFIG, value);
    }
    fn unused(&self) -> bool {
        let timers = 1 + u64::from((self.id >> 8) & 31);
        (3..=24).contains(&timers)
            && self.read(0x20) == 0
            && (0..timers).all(|i| self.read(0x100 + i * 32) & ((1 << 2) | (1 << 14)) == 0)
    }
    fn open(table: Descriptor) -> Option<Self> {
        if percpu::current().cpu_id != 0 || !super::precise::fenced() {
            return None;
        }
        let base = Self::mapping()?;
        // SAFETY: для фиксированного блока HPET подтверждено отображение UC только ядру.
        // Используемые смещения, включая максимум 24 таймера, лежат внутри блока.
        let io = unsafe { Mmio::new(base) };
        let mut h = Self {
            base,
            io,
            id: 0,
            period: 0,
            started: false,
        };
        h.id = h.read(0);
        h.period = h.read(4);
        if !table.matches_id(h.id) || !(1..=100_000_000).contains(&h.period) {
            return None;
        }
        match h.read(CONFIG) {
            1 => {}
            0 if kvm_pc() && h.unused() => {
                h.started = true;
                h.config(1);
                if h.read(CONFIG) != 1 {
                    if !h.close() {
                        super::precise::quarantine();
                    }
                    return None;
                }
            }
            _ => return None,
        }
        Some(h)
    }
    fn stable(&self) -> Result<(), Reason> {
        if self.base != Self::mapping().unwrap_or(0) {
            return Err(Reason::HpetMapping);
        }
        if self.read(0) != self.id {
            return Err(Reason::HpetId);
        }
        if self.read(4) != self.period {
            return Err(Reason::HpetPeriod);
        }
        if self.read(CONFIG) != 1 {
            return Err(Reason::HpetConfig);
        }
        if self.started && !self.unused() {
            return Err(Reason::HpetInUse);
        }
        Ok(())
    }
    fn sample(&self) -> Result<u64, Reason> {
        if self.read(CONFIG) != 1 {
            return Err(Reason::HpetConfig);
        }
        for _ in 0..4 {
            let hi = self.read(0xf4);
            let lo = self.read(0xf0);
            if self.read(0xf4) == hi && self.read(CONFIG) == 1 {
                return Ok(u64::from(hi) << 32 | u64::from(lo));
            }
        }
        Err(Reason::HpetReadUnstable)
    }
    fn close(&self) -> bool {
        if !self.started {
            return true;
        }
        if Some(self.base) != Self::mapping()
            || self.read(0) != self.id
            || self.read(4) != self.period
            || !self.unused()
        {
            return false;
        }
        match self.read(CONFIG) {
            1 => self.config(0),
            0 => {}
            _ => return false,
        }
        self.read(CONFIG) == 0
    }
}
pub(super) struct Guard {
    hw: Hardware,
    d: Reference,
    first: u64,
    prev: u64,
    pm0: u32,
    last_pm: u32,
    limit: u32,
    live: bool,
    masked: u64,
    failure: Option<Failure>,
    // At most one recapture per transaction. Keep both rejected brackets
    // for diagnosis without doing serial I/O in the measured interval.
    wide: [Option<(Phase, u64, u32, u64)>; 2],
}
impl Guard {
    pub fn open(d: Reference) -> Option<Self> {
        let desc = crate::acpi::info()?.hpet?.ok()?;
        let h = Hardware::open(desc)?;
        let irq = cpu::irq_save();
        let init = (|| {
            let first = h.sample().ok()?;
            let p = d.read();
            let mut last = first;
            for _ in 0..1024 {
                let b = h.sample().ok()?;
                if b < last {
                    return None;
                }
                let ns = elapsed(first, b, h.period)?;
                if ns > 2_000_000 {
                    return None;
                }
                if ns >= 50_000 {
                    return Some((first, p, b));
                }
                last = b;
            }
            None
        })();
        cpu::irq_restore(irq);
        let Some((first, pm0, masked)) = init else {
            if !h.close() {
                super::precise::quarantine();
            }
            return None;
        };
        Some(Self {
            hw: h,
            d,
            first,
            prev: masked,
            pm0,
            last_pm: pm0,
            live: true,
            limit: MAX_POLLS,
            masked,
            failure: None,
            wide: [None; 2],
        })
    }
    #[cold]
    fn fail(
        &mut self,
        phase: Phase,
        reason: Reason,
        hpet: Option<u64>,
        pm: Option<u32>,
    ) -> Option<u64> {
        if self.failure.is_none() {
            self.failure = Some(Failure {
                phase,
                reason,
                hpet,
                pm,
                prev_hpet: self.prev,
                prev_pm: self.last_pm,
                left: self.limit,
            });
        }
        self.live = false;
        None
    }
    pub fn poll(&mut self, phase: Phase) -> Option<u64> {
        if !self.live {
            return None;
        }
        // Помним обе границы порядка, не подтверждая широкую пару.
        let mut previous_wide = None;
        for attempt in 0..2 {
            let Some(left) = self.limit.checked_sub(1) else {
                return self.fail(phase, Reason::PollBudget, None, None);
            };
            self.limit = left;
            let lower = match self.hw.sample() {
                Ok(h) => h,
                Err(reason) => return self.fail(phase, reason, None, None),
            };
            let p = self.d.read();
            let h = match self.hw.sample() {
                Ok(h) => h,
                Err(reason) => return self.fail(phase, reason, None, Some(p)),
            };
            let Some(t) = elapsed(self.first, h, self.hw.period) else {
                return self.fail(phase, Reason::HpetElapsed, Some(h), Some(p));
            };
            if h < lower
                || lower < self.prev
                || previous_wide.is_some_and(|(upper, _)| lower < upper)
            {
                return self.fail(phase, Reason::HpetBackward, Some(h), Some(p));
            }
            if self.d.delta(self.last_pm, p) > HZ / 8
                || previous_wide.is_some_and(|(_, earlier_pm)| self.d.delta(earlier_pm, p) > HZ / 8)
            {
                return self.fail(phase, Reason::PmGap, Some(h), Some(p));
            }
            let Some(lo) = elapsed(self.first, lower, self.hw.period) else {
                return self.fail(phase, Reason::HpetElapsed, Some(h), Some(p));
            };
            let width = capture_width(lower, h, self.hw.period);
            let pm = self.d.delta(self.pm0, p);
            if width > u128::from(CAPTURE_NS) {
                let used = self.wide[0].is_some();
                self.wide[usize::from(used)] = Some((phase, lower, p, h));
                // Проверяем старый допуск в лучшей возможной точке.
                // Определённое расхождение нельзя заменить новым чтением.
                if !plausible_capture(lo, t, pm) {
                    return self.fail(phase, Reason::ClockDisagreement, Some(h), Some(p));
                }
                // Широкий захват никогда не подтверждает часы. Разрешена
                // только одна пересъёмка за всю транзакцию, из того же бюджета.
                if attempt == 0 && !used && width <= u128::from(RECAPTURE_NS) {
                    previous_wide = Some((h, p));
                    continue;
                }
                return self.fail(phase, Reason::CaptureWidth, Some(h), Some(p));
            }
            if !consistent(lo, pm, HZ) || !consistent(t, pm, HZ) {
                return self.fail(phase, Reason::ClockDisagreement, Some(h), Some(p));
            }
            self.prev = h;
            self.last_pm = p;
            return Some(t);
        }
        unreachable!()
    }
    pub fn checkpoint(&mut self, phase: Phase) -> Option<u64> {
        if !self.live {
            return None;
        }
        if let Err(reason) = self.hw.stable() {
            return self.fail(phase, reason, None, None);
        }
        if percpu::current().cpu_id != 0 {
            return self.fail(phase, Reason::NotBsp, None, None);
        }
        if !super::precise::fenced() {
            return self.fail(phase, Reason::FenceLost, None, None);
        }
        self.poll(phase)
    }
    pub fn raw(&self) -> u64 {
        self.prev
    }
    pub fn finish(&mut self) -> (bool, bool) {
        let good = self.checkpoint(Phase::Finish).is_some();
        // Наблюдатель больше не может подтвердить откат после закрытия.
        self.live = false;
        let (id, period, started) = (self.hw.id, self.hw.period, self.hw.started);
        let closed = self.hw.close();
        if !closed {
            let _ = self.fail(Phase::Finish, Reason::HpetClose, None, None);
        }
        crate::serial_println!(
            "wp87watch: id={} period_fs={} owned={} first={} masked={} last={} p0={} p1={} good={} closed={}",
            id,
            period,
            started,
            self.first,
            self.masked,
            self.prev,
            self.pm0,
            self.last_pm,
            good,
            closed
        );
        // Отчёт вне пути отсчёта и после освобождения HPET. Этот префикс
        // не участвует в протоколе приёмки.
        if let Some(f) = &self.failure {
            for (i, &(phase, lower, pm, upper)) in self.wide.iter().flatten().enumerate() {
                let (name, command) = phase.labels();
                crate::serial_println!(
                    "qahwide: i={} phase={} command={:?} lower={} pm={} upper={} width_ns={} limit_ns={}",
                    i, name, command, lower, pm, upper, capture_width(lower, upper, period), CAPTURE_NS
                );
            }
            let (phase, cmd) = f.phase.labels();
            crate::serial_println!(
                "qahwatchdiag: phase={} command={:?} first_reason={:?} rejected_hpet={:?} rejected_pm={:?} prev_hpet={} prev_pm={} polls_left={}",
                phase,
                cmd,
                f.reason,
                f.hpet,
                f.pm,
                f.prev_hpet,
                f.prev_pm,
                f.left
            );
        }
        (good, closed)
    }
}
fn elapsed(a: u64, b: u64, period: u32) -> Option<u64> {
    u64::try_from(u128::from(b.checked_sub(a)?) * u128::from(period) / 1_000_000).ok()
}

// Нижняя граница не больше верхней (это подтверждено перед вызовом).
fn capture_width(lower: u64, upper: u64, period: u32) -> u128 {
    (u128::from(upper - lower) * u128::from(period)).div_ceil(1_000_000)
}

fn plausible_capture(lo: u64, hi: u64, pm: u64) -> bool {
    if hi >= 1_500_000_000 || lo > hi {
        return false;
    }
    let pm_ns = u128::from(pm) * 1_000_000_000 / u128::from(HZ);
    // Расхождение уменьшается слева от PM и не убывает справа:
    // запас h/1000 меняется не более чем на 1 нс за 1 нс.
    // Поэтому ближайшая точка ограниченного интервала — самый
    // благоприятный вариант при неизменном целочисленном допуске.
    let nearest = pm_ns.clamp(u128::from(lo), u128::from(hi)) as u64;
    consistent(nearest, pm, HZ)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capture_width_rounds_outward() {
        assert_eq!(capture_width(100, 25_100, 10_000_000), 250_000);
        assert_eq!(capture_width(100, 25_100, 10_000_001), 250_001);
        assert_eq!(capture_width(0, 0, 1), 0);
        assert_eq!(capture_width(0, 1, 1), 1);
    }

    #[test]
    fn nearest_matches_integer_enumeration() {
        for pm in [0_u64, 1, 3579, 374328, 5_300_000, u64::MAX] {
            let at = (u128::from(pm) * 1_000_000_000 / u128::from(HZ)).min(1_499_999_900) as u64;
            let drift = 1_000_000 + at / 1000;
            for near in [at, at.saturating_sub(drift), at + drift, 1_499_999_970] {
                for off in -8..=8 {
                    let lo = near.saturating_add_signed(off);
                    for width in 0..=16 {
                        let hi = lo + width;
                        if hi < 1_500_000_000 {
                            assert_eq!(
                                plausible_capture(lo, hi, pm),
                                (lo..=hi).any(|h| consistent(h, pm, HZ))
                            );
                        }
                    }
                }
            }
        }
        assert!(!plausible_capture(1_499_999_998, 1_500_000_000, 5_369_317));
        assert!(!plausible_capture(20, 19, 0));
        assert!(!plausible_capture(103_090_000, 104_590_000, 403_975));
    }
}
