//! Системное время: тики таймера, uptime, сон.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::cpu;

#[cfg(feature="wp87-exact")]
mod reference;
#[cfg(feature="wp87-exact")]
mod protocol;
#[cfg(feature="wp87-exact")]
mod guard;
#[cfg(feature="wp87-exact")]
pub(crate) mod precise;
#[cfg(feature="wp87-exact")]
pub(crate) fn periodic_ticks()->u64 {TICKS.load(Ordering::Acquire)}
pub(crate) fn tickless()->bool {
    #[cfg(feature="wp87-exact")]
    {precise::active()}
    #[cfg(not(feature="wp87-exact"))]
    {false}
}

/// Частота системного таймера.
pub const HZ: u64 = 100;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// Вызывается обработчиком таймера (LAPIC или PIT).
pub fn on_tick() {
    #[cfg(feature="wp87-exact")]
    if precise::active(){return;}
    let now = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    #[cfg(feature="wp87-exact")]
    if precise::fenced(){return;}
    crate::scheduler::on_tick(now);
}

/// Тиков с момента запуска таймера.
pub fn ticks() -> u64 {
    #[cfg(feature="wp87-exact")]
    if precise::active(){return precise::uptime()/(1000/HZ);}
    TICKS.load(Ordering::Relaxed)
}

/// Миллисекунд с момента запуска таймера.
pub fn uptime_ms() -> u64 {
    #[cfg(feature="wp87-exact")]
    if precise::active(){return precise::uptime();}
    ticks() * 1000 / HZ
}

/// Перевод миллисекунд в тики (с округлением вверх).
pub fn ms_to_ticks(ms: u64) -> u64 {
    (ms.saturating_mul(HZ)).div_ceil(1000)
}

/// Для ring 3 сохраняет периодический резервный путь и точный локальный дедлайн.
/// Возвращает фактическую причину завершения ожидания из планировщика.
pub(crate) fn sleep_native(ms: u64) -> crate::scheduler::SleepOutcome {
    let target = ticks().saturating_add(ms_to_ticks(ms).max(1));
    #[cfg(feature="wp87-exact")]
    let absolute = if precise::active() { precise::after_ms(ms) } else { 0 };
    crate::scheduler::sleep_native(target, #[cfg(feature="wp87-exact")] absolute)
}

/// Засыпает минимум на `ms` миллисекунд.
pub fn sleep_ms(ms: u64) {
    #[cfg(feature="wp87-exact")]
    if precise::active() {
        crate::scheduler::sleep_precise(ms);
        return;
    }
    let target = ticks() + ms_to_ticks(ms).max(1);
    if crate::scheduler::is_running() {
        crate::scheduler::sleep_until(target);
    } else {
        let irq = cpu::interrupts_enabled();
        while ticks() < target {
            cpu::enable_and_hlt();
        }
        if !irq {
            cpu::disable_interrupts();
        }
    }
}

#[cfg(feature="wp87-witness")]
pub(crate) mod audit;
