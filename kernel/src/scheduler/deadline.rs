//! CPU выбирает ближайшее окончание кванта или ожидания с таймаутом.
//! Задачи без таймаута не требуют таймера; переходы выполняются под SCHED.
pub(super) mod policy;
use super::{
    Ordering, PENDING_EXIT, Pid, SCHED, Scheduler, TaskState, cpu, enqueue_wake, percpu, ready,
    schedule,
};
use crate::time::{self, precise};

fn next(s: &Scheduler, slot: u32, current: Pid) -> Option<u64> {
    let mut end = s.tasks.get(&current).and_then(|t| t.run.end);
    for t in s.tasks.values() {
        if t.is_idle || t.home_cpu != slot {
            continue;
        }
        if !matches!(t.state, TaskState::Zombie(_))
            && let Some(at) = t.alarm.deadline()
        {
            end = policy::earlier(end, precise::tick_deadline(at));
        }
        let when = match t.state {
            TaskState::Sleeping(_) if t.sleep_tsc != 0 => t.sleep_tsc,
            TaskState::Sleeping(tick) | TaskState::BlockedOnUntil(_, tick) => {
                precise::tick_deadline(tick)
            }
            _ => continue,
        };
        end = policy::earlier(end, when);
    }
    end
}
pub(super) fn enter(s: &mut Scheduler, slot: u32, old: Pid, new: Pid) -> Option<u64> {
    let cycles = precise::per_ms() * (1000 / time::HZ);
    let now = precise::tsc();
    if let Some(t) = s.tasks.get_mut(&old) {
        t.run.charge(now, &mut t.cpu_ticks, cycles);
    }
    if let Some(t) = s.tasks.get_mut(&new) {
        t.run.enter(
            now,
            cycles * u64::from(super::TIME_SLICE),
            old != new,
            t.is_idle,
        );
    }
    next(s, slot, new)
}
pub(crate) fn on_deadline(_irq: u64) {
    let pc = percpu::current();
    let mut switch = pc.need_resched.load(Ordering::Relaxed);
    let timer = {
        let mut g = SCHED.lock();
        let Some(s) = g.as_mut() else { return };
        let tick = time::ticks();
        let now = precise::tsc();
        for t in s.tasks.values_mut() {
            if t.is_idle || t.home_cpu != pc.cpu_id {
                continue;
            }
            let alarm_at = t.alarm.deadline();
            let interrupted = super::alarm_interrupt(t, tick);
            let expired = match t.state {
                TaskState::Sleeping(until) => policy::due(tick, until, now, t.sleep_tsc),
                TaskState::BlockedOnUntil(_, until) => tick >= until,
                _ => false,
            };
            if !expired && !interrupted {
                continue;
            }
            // Если IRQ обработан позднее обоих дедлайнов, сохраняем более раннее
            // событие. При совпадении сон завершается, а SIGALRM остаётся ожидающим.
            if let TaskState::Sleeping(until) = t.state {
                let interrupt = interrupted
                    && (!expired
                        || alarm_at.is_some_and(|at| {
                            if t.sleep_tsc == 0 {
                                at < until
                            } else {
                                precise::tick_deadline(at) < t.sleep_tsc
                            }
                        }));
                if interrupt {
                    t.native_wake.signal(true);
                } else {
                    #[cfg(feature = "wp87-witness")]
                    if t.sleep_tsc != 0 {
                        crate::time::audit::expired(t.pid, pc.cpu_id, _irq, t.sleep_tsc, now);
                    }
                    t.native_wake.expired();
                }
            }
            t.sleep_tsc = 0;
            t.state = TaskState::Ready;
            enqueue_wake(t.pid, pc.cpu_id, true, t.stopped);
            switch = true;
        }
        let current = pc.current_pid.load(Ordering::Relaxed);
        if let Some(t) = s.tasks.get_mut(&current) {
            t.run
                .charge(now, &mut t.cpu_ticks, precise::per_ms() * (1000 / time::HZ));
            switch |= !t.is_idle && t.run.end.is_none_or(|end| now >= end);
        }
        if switch {
            None
        } else {
            next(s, pc.cpu_id, current)
        }
    };
    if switch {
        pc.need_resched.store(true, Ordering::Relaxed);
    } else {
        precise::arm(timer);
    }
}
pub(crate) fn sleep_precise(ms: u64) {
    let irq = cpu::irq_save();
    let end = precise::after_ms(ms);
    let block = {
        let mut g = SCHED.lock();
        g.as_mut()
            .and_then(|s| s.tasks.get_mut(&super::current_pid()))
            .is_some_and(|t| {
                if t.is_idle || t.killed || precise::tsc() >= end {
                    return false;
                }
                t.sleep_tsc = end;
                t.state = TaskState::Sleeping(time::ticks().saturating_add(time::ms_to_ticks(ms)));
                true
            })
    };
    if block {
        schedule();
    }
    cpu::irq_restore(irq);
}
pub(crate) fn may_halt() -> bool {
    let pc = percpu::current();
    let i = pc.cpu_id as usize;
    pc.current_pid.load(Ordering::Relaxed) != pc.idle_pid.load(Ordering::Relaxed)
        || policy::can_halt(
            ready::len(i),
            PENDING_EXIT[i].load(Ordering::Acquire),
            pc.need_resched.load(Ordering::Acquire),
        )
}
