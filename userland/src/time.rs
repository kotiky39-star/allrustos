//! WP11.4: монотонное время процесса поверх `uptime_ms` (миллисекунды
//! с загрузки). Демо раньше вручную складывали дедлайны и вычитали
//! показания; здесь арифметика одна и насыщающаяся.

/// Момент монотонного времени.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Instant(u64);

impl Instant {
    pub fn now() -> Self {
        Self(crate::uptime_ms())
    }

    /// Момент из сырого показания `uptime_ms` (для тестов и чужих замеров).
    pub const fn from_uptime_ms(ms: u64) -> Self {
        Self(ms)
    }

    pub const fn uptime_ms(self) -> u64 {
        self.0
    }

    /// Сколько миллисекунд прошло с этого момента (насыщающе).
    pub fn elapsed_ms(self) -> u64 {
        crate::uptime_ms().saturating_sub(self.0)
    }

    /// Дедлайн через `duration_ms` после этого момента.
    pub const fn deadline_after(self, duration_ms: u64) -> Deadline {
        Deadline(self.0.saturating_add(duration_ms))
    }
}

/// Срок на монотонных часах: истёк ли и сколько осталось.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Deadline(u64);

impl Deadline {
    /// Дедлайн через `duration_ms` от сейчас.
    pub fn after_ms(duration_ms: u64) -> Self {
        Instant::now().deadline_after(duration_ms)
    }

    pub const fn at_ms(uptime_ms: u64) -> Self {
        Self(uptime_ms)
    }

    pub fn expired(self) -> bool {
        self.expired_at(Instant::now())
    }

    pub const fn expired_at(self, now: Instant) -> bool {
        now.0 >= self.0
    }

    pub fn remaining_ms(self) -> u64 {
        self.remaining_at(Instant::now())
    }

    pub const fn remaining_at(self, now: Instant) -> u64 {
        self.0.saturating_sub(now.0)
    }
}
