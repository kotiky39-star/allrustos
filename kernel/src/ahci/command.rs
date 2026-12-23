//! Lifetime and bounded completion of the one DMA command slot.

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Sample { Pending, Completed, DeviceError }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Completion { Completed, DeviceError, TimedOut, Cancelled }

fn terminal(sample: Sample) -> Option<Completion> {
    match sample {
        Sample::Pending => None,
        Sample::Completed => Some(Completion::Completed),
        Sample::DeviceError => Some(Completion::DeviceError),
    }
}

/// Keep one absolute deadline across stale interrupts and early wake-ups.
/// The scheduler rechecks the supplied predicate while registering the waiter.
pub(super) fn scheduled(
    deadline: u64,
    now: impl Fn() -> u64,
    sample: impl Fn() -> Sample,
    wait: impl Fn(u64, &dyn Fn() -> bool) -> bool,
) -> Completion {
    let pending = || sample() == Sample::Pending;
    loop {
        if let Some(result) = terminal(sample()) { return result; }
        if now() >= deadline {
            // Resolve a completion racing the timer instead of returning a
            // false timeout when the device has already published its result.
            return terminal(sample()).unwrap_or(Completion::TimedOut);
        }
        if !wait(deadline, &pending) {
            // The scheduler also refuses to park a killed/interrupted
            // task. Recheck hardware and the deadline first (a racing
            // completion is not cancelled); otherwise return instead
            // of repeatedly acquiring SCHED with an active CI bit.
            let fallback = if now() >= deadline { Completion::TimedOut } else { Completion::Cancelled };
            return terminal(sample()).unwrap_or(fallback);
        }
    }
}

/// Early boot, IF=0 and panic cannot rely on kernel timer/descheduling.
pub(super) fn polled(
    iterations: u32,
    sample: impl Fn() -> Sample,
    pause: impl Fn(),
) -> Completion {
    for _ in 0..iterations {
        if let Some(result) = terminal(sample()) { return result; }
        pause();
    }
    terminal(sample()).unwrap_or(Completion::TimedOut)
}

/// Shared DMA is not reusable after an unretired command, even if the caller
/// received an error or the next request is for another physical port.
pub(super) struct DmaSlot {
    outstanding_port: Option<u32>,
}

impl DmaSlot {
    pub(super) const fn new() -> Self { Self { outstanding_port: None } }

    pub(super) fn reusable(&mut self, idle: impl FnOnce(u32) -> bool) -> bool {
        if let Some(previous) = self.outstanding_port {
            if !idle(previous) { return false; }
            self.outstanding_port = None;
        }
        true
    }

    pub(super) fn issue(&mut self, port: u32) {
        debug_assert!(self.outstanding_port.is_none());
        self.outstanding_port = Some(port);
    }

    pub(super) fn completed(&mut self) {
        self.outstanding_port = None;
    }
}
