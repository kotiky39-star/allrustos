//! Системное время: тики таймера, uptime, сон.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::cpu;

/// Частота системного таймера.
pub const HZ: u64 = 100;

static TICKS: AtomicU64 = AtomicU64::new(0);

/// Вызывается обработчиком таймера (LAPIC или PIT).
pub fn on_tick() {
    let now = TICKS.fetch_add(1, Ordering::Relaxed) + 1;
    crate::scheduler::on_tick(now);
}

/// Тиков с момента запуска таймера.
pub fn ticks() -> u64 {
    TICKS.load(Ordering::Relaxed)
}

/// Миллисекунд с момента запуска таймера.
pub fn uptime_ms() -> u64 {
    ticks() * 1000 / HZ
}

/// Перевод миллисекунд в тики (с округлением вверх).
pub fn ms_to_ticks(ms: u64) -> u64 {
    (ms.saturating_mul(HZ)).div_ceil(1000)
}

/// Засыпает минимум на `ms` миллисекунд.
pub fn sleep_ms(ms: u64) {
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
