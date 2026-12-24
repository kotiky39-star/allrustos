//! WP11.5: одноразовый таймер сигнала на системных тиках.
pub struct Alarm(Option<u64>);

impl Alarm {
    pub const DISARMED: Self = Self(None);

    /// Заменяет таймер; ноль отменяет. Ошибка не меняет прежний таймер.
    /// Возвращает оставшееся время прежнего таймера с округлением вверх.
    pub fn replace(&mut self, now: u64, hz: u64, seconds: u64) -> Option<u64> {
        let next = if seconds == 0 {
            None
        } else {
            Some(now.checked_add(seconds.checked_mul(hz)?)?)
        };
        let old = core::mem::replace(&mut self.0, next);
        Some(old.map_or(0, |deadline| deadline.saturating_sub(now).div_ceil(hz)))
    }

    /// Абсолютный срок в тиках. Планировщик читает состояние под SCHED.
    pub(crate) fn deadline(&self) -> Option<u64> {
        self.0
    }

    pub fn take_expired(&mut self, now: u64) -> bool {
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            self.0 = None;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const HZ: u64 = 100;

    #[test]
    fn deadline_reflects_arm_cancel_and_expiration() {
        let mut alarm = Alarm::DISARMED;
        assert_eq!(alarm.deadline(), None);
        assert_eq!(alarm.replace(7, HZ, 1), Some(0));
        assert_eq!(alarm.deadline(), Some(107));
        assert_eq!(alarm.replace(u64::MAX, HZ, 1), None);
        assert_eq!(alarm.deadline(), Some(107));
        assert_eq!(alarm.replace(8, HZ, 0), Some(1));
        assert_eq!(alarm.deadline(), None);
        assert_eq!(alarm.replace(10, HZ, 1), Some(0));
        assert!(!alarm.take_expired(109));
        assert_eq!(alarm.deadline(), Some(110));
        assert!(alarm.take_expired(110));
        assert_eq!(alarm.deadline(), None);
    }

    #[test]
    fn one_shot_and_expiration_boundary() {
        let mut alarm = Alarm::DISARMED;
        assert_eq!(alarm.replace(7, HZ, 1), Some(0));
        assert!(!alarm.take_expired(106));
        assert!(alarm.take_expired(107));
        assert!(!alarm.take_expired(107));
        assert!(!alarm.take_expired(u64::MAX));
    }

    #[test]
    fn replace_resets_deadline_and_rounds_previous_up() {
        let mut alarm = Alarm::DISARMED;
        assert_eq!(alarm.replace(0, HZ, 2), Some(0));
        assert_eq!(alarm.replace(101, HZ, 3), Some(1));
        assert!(!alarm.take_expired(200));
        assert!(alarm.take_expired(401));
    }

    #[test]
    fn cancellation_and_independent_task_state() {
        let mut parent = Alarm::DISARMED;
        let mut child = Alarm::DISARMED;
        assert_eq!(parent.replace(0, HZ, 1), Some(0));
        assert!(!child.take_expired(100));
        assert_eq!(parent.replace(1, HZ, 0), Some(1));
        assert!(!parent.take_expired(100));
        assert_eq!(parent.replace(100, HZ, 0), Some(0));
    }

    #[test]
    fn overflow_cannot_erase_a_live_timer() {
        let mut alarm = Alarm::DISARMED;
        assert_eq!(alarm.replace(u64::MAX - 100, HZ, 1), Some(0));
        assert_eq!(alarm.replace(u64::MAX - 100, HZ, 2), None);
        assert_eq!(alarm.replace(0, HZ, u64::MAX), None);
        assert!(alarm.take_expired(u64::MAX));
    }
}
