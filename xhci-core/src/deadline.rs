//! Exclusive bounds for observations of the supplied clock and I/O. A
//! platform callback is still synchronous and must itself be bounded; we
//! cannot undo an issued operation if the subsequent sample is late.

use crate::{Budget, Error, Interface, Stage};

pub(crate) struct Deadline {
    budget: Budget,
    begin: u64,
    last: u64,
    max_us: u64,
    remaining: u32,
}

impl Deadline {
    pub(crate) fn new(port: &mut impl Interface, budget: Budget, stages: u32) -> Self {
        let begin = port.now_us();
        let max_us = budget.us.saturating_mul(u64::from(stages));
        let max_polls = budget.samples.saturating_mul(stages);
        let (max_us, remaining) = budget.total.map_or((max_us, max_polls), |(us, polls)| {
            (max_us.min(us), max_polls.min(polls))
        });
        Self {
            budget,
            begin,
            last: begin,
            max_us,
            remaining,
        }
    }

    pub(crate) fn check(&mut self, port: &mut impl Interface, stage: Stage) -> Result<u64, Error> {
        let now = port.now_us();
        if now < self.last {
            return Err(Error::ClockWentBack(stage));
        }
        self.last = now;
        if now - self.begin >= self.max_us {
            return Err(Error::Timeout(stage));
        }
        Ok(now)
    }

    /// Do not issue a transition if there is no longer any budget to observe it.
    pub(crate) fn before_action(
        &mut self,
        port: &mut impl Interface,
        stage: Stage,
    ) -> Result<(), Error> {
        self.check(port, stage)?;
        if self.remaining == 0 {
            return Err(Error::Timeout(stage));
        }
        Ok(())
    }

    pub(crate) fn window(
        &mut self,
        port: &mut impl Interface,
        stage: Stage,
    ) -> Result<Window<'_>, Error> {
        let begin = self.check(port, stage)?;
        let remaining = self.budget.samples;
        Ok(Window {
            whole: self,
            stage,
            begin,
            remaining,
        })
    }
}

pub(crate) struct Window<'a> {
    whole: &'a mut Deadline,
    stage: Stage,
    begin: u64,
    remaining: u32,
}

impl Window<'_> {
    pub(crate) fn check(&mut self, port: &mut impl Interface) -> Result<(), Error> {
        let now = self.whole.check(port, self.stage)?;
        if now - self.begin >= self.whole.budget.us {
            return Err(Error::Timeout(self.stage));
        }
        Ok(())
    }

    fn poll<P: Interface, T>(
        &mut self,
        port: &mut P,
        sample: impl FnOnce(&mut P) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        self.check(port)?;
        if self.remaining == 0 || self.whole.remaining == 0 {
            return Err(Error::Timeout(self.stage));
        }
        self.remaining -= 1;
        self.whole.remaining -= 1;
        let observed = sample(port);
        // A poll can take time itself even with no call to relax(). Prefer
        // a timing failure if this observation arrived on/after the edge,
        // or if the clock regressed while it was obtained.
        self.check(port)?;
        observed
    }

    pub(crate) fn wait<P: Interface, T>(
        &mut self,
        port: &mut P,
        mut poll: impl FnMut(&mut P) -> Result<Option<T>, Error>,
    ) -> Result<T, Error> {
        loop {
            if let Some(value) = self.poll(port, &mut poll)? {
                return Ok(value);
            }
            port.relax();
        }
    }
}
