//! Real feature-only WP11.6 scheduler policy. All production transitions
//! are serialized by SCHED; VFS, pipe wake/drop, user ELF build, and UART
//! are outside this model and never happen under this state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Owner {
    pub pid: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    pub owner: Owner,
    pub epoch: u64,
}

enum Slot<P> {
    Empty,
    Pending(Ticket),
    Worker { ticket: Ticket, pid: u32, peers: Option<P> },
    Exiting { ticket: Ticket, pid: u32 },
    Reaped(Ticket),
}

#[derive(Default)]
struct Retry {
    failures: u32,
    not_before: Option<u64>,
}

impl Retry {
    fn open(now: u64) -> Self {
        Self { failures: 0, not_before: Some(now) }
    }
    fn may_start(&self, now: u64) -> bool {
        self.not_before.is_some_and(|at| now >= at)
    }
    fn fail(&mut self, now: u64, base: u64) {
        let delay = base.saturating_mul(1 << self.failures.min(4));
        self.not_before = now.checked_add(delay);
        self.failures = self.failures.saturating_add(1).min(4);
    }
}

pub struct Gate<P> {
    owner: Option<Owner>,
    generation: u64,
    epoch: u64,
    owner_waited: bool,
    slot: Slot<P>,
    base_delay: u64,
    retry: Retry,
}

pub struct Retired<P> {
    pub peers: Option<P>,
    pub detach: bool,
}

impl<P> Gate<P> {
    pub fn new(ticks_per_second: u64) -> Self {
        Self {
            owner: None, generation: 0, epoch: 0, owner_waited: false,
            slot: Slot::Empty, base_delay: ticks_per_second.max(1).div_ceil(2),
            retry: Retry::open(0),
        }
    }

    pub fn register(&mut self, pid: u32, now: u64) {
        if pid == 0 || self.owner.is_some() {
            return;
        }
        let Some(generation) = self.generation.checked_add(1) else { return };
        self.generation = generation;
        self.owner = Some(Owner { pid, generation });
        self.owner_waited = false;
        self.retry = Retry::open(now);
    }

    pub fn owner(&self) -> Option<Owner> {
        self.owner
    }

    /// The caller is the current registered ring-3 init in real wait(-1).
    /// A post-reap wait cannot happen until process::wait released old
    /// task resources and returned the exit code to that same program.
    pub fn owner_wait(&mut self, pid: u32) {
        let Some(owner) = self.owner.filter(|owner| owner.pid == pid) else { return };
        self.owner_waited = true;
        if matches!(self.slot, Slot::Reaped(ticket) if ticket.owner == owner) {
            self.slot = Slot::Empty;
        }
    }

    pub fn reserve(&mut self, owner: Owner, now: u64) -> Option<Ticket> {
        if self.owner != Some(owner) || !self.owner_waited || !self.retry.may_start(now)
            || !matches!(self.slot, Slot::Empty)
        {
            return None;
        }
        let epoch = self.epoch.checked_add(1)?;
        self.epoch = epoch;
        let ticket = Ticket { owner, epoch };
        self.slot = Slot::Pending(ticket);
        Some(ticket)
    }

    pub fn pending(&self, ticket: Ticket) -> bool {
        self.owner == Some(ticket.owner)
            && matches!(self.slot, Slot::Pending(exact) if exact == ticket)
    }

    pub fn abort(&mut self, ticket: Ticket, now: u64) -> bool {
        if !self.pending(ticket) {
            return false;
        }
        self.slot = Slot::Empty;
        self.retry.fail(now, self.base_delay);
        true
    }

    pub fn publish(&mut self, ticket: Ticket, pid: u32, peers: P) -> Result<(), P> {
        if pid == 0 || pid == ticket.owner.pid || !self.pending(ticket) {
            return Err(peers);
        }
        self.slot = Slot::Worker { ticket, pid, peers: Some(peers) };
        Ok(())
    }

    pub fn is_worker(&self, pid: u32) -> bool {
        matches!(self.slot, Slot::Worker { pid: existing, .. }
            | Slot::Exiting { pid: existing, .. } if existing == pid)
    }

    pub fn live(&self) -> Option<(Ticket, u32)> {
        match self.slot {
            Slot::Worker { ticket, pid, peers: Some(_) }
                if self.owner == Some(ticket.owner) => Some((ticket,pid)),
            _ => None,
        }
    }

    pub fn peers(&mut self, stamp: (Ticket, u32)) -> Option<&mut P> {
        if self.live() != Some(stamp) {
            return None;
        }
        match &mut self.slot {
            Slot::Worker { peers, .. } => peers.as_mut(),
            _ => None,
        }
    }

    /// A matched first exact response resets failure escalation, not a
    /// successful ELF load or a registration line.
    pub fn ready(&mut self, stamp: (Ticket, u32)) -> bool {
        if self.live() != Some(stamp) {
            return false;
        }
        self.retry.failures = 0;
        true
    }

    /// Close transport; the slot remains owned until exit/reap.
    pub fn stop(&mut self, stamp: (Ticket, u32)) -> Option<P> {
        if self.live() != Some(stamp) {
            return None;
        }
        match &mut self.slot {
            Slot::Worker { peers, .. } => peers.take(),
            _ => None,
        }
    }

    pub fn retire(&mut self, pid: u32) -> Retired<P> {
        if let Slot::Worker { ticket, pid: worker, .. } = self.slot
            && worker == pid
        {
            let Slot::Worker { peers, .. } =
                core::mem::replace(&mut self.slot, Slot::Exiting { ticket, pid })
            else { unreachable!() };
            return Retired { peers, detach: true };
        }
        if self.owner.is_some_and(|o| o.pid == pid) {
            self.owner = None;
            self.owner_waited = false;
            let peers = match &mut self.slot {
                Slot::Worker { peers, .. } => peers.take(),
                Slot::Exiting { .. } => None,
                _ => { self.slot = Slot::Empty; None }
            };
            return Retired { peers, detach: false };
        }
        Retired { peers: None, detach: false }
    }

    /// Already removed from the real task table with exited=true, by its actual
    /// parent. An orphan reaped after owner retirement cannot restart a worker.
    pub fn reaped(&mut self, parent: u32, pid: u32, now: u64) {
        let Slot::Exiting { ticket, pid: exact } = self.slot else { return };
        if pid != exact {
            return;
        }
        if self.owner == Some(ticket.owner) {
            if parent == ticket.owner.pid {
                self.retry.fail(now, self.base_delay);
                self.slot = Slot::Reaped(ticket);
            }
        } else {
            // Previous owner revoked. This reaper did not acquire authority
            // over the service; it only finished releasing the old singleton.
            self.slot = Slot::Empty;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn initialized() -> (Gate<u32>, Owner) {
        let mut gate = Gate::new(100);
        gate.register(7, 0);
        let owner=gate.owner().unwrap();
        gate.owner_wait(7);
        (gate,owner)
    }
    fn worker(g:&mut Gate<u32>, o:Owner, now:u64, pid:u32) -> Ticket {
        let t=g.reserve(o,now).unwrap();
        assert_eq!(g.publish(t,pid,pid),Ok(()));
        t
    }
    #[test]
    fn actual_owner_waits_before_first_service() {
        let mut g:Gate<u32>=Gate::new(100);
        g.register(7,1);
        let o=g.owner().unwrap();
        g.owner_wait(8);
        assert!(g.reserve(o,100).is_none());
        g.owner_wait(7);
        assert!(g.reserve(Owner{pid:7,generation:o.generation+1},100).is_none());
        let t=worker(&mut g,o,100,8);
        assert_eq!(g.live(),Some((t,8)));
    }
    #[test]
    fn one_reservation_and_worker_and_exact_transport() {
        let(mut g,o)=initialized();
        let t=g.reserve(o,1).unwrap();
        assert!(g.reserve(o,1).is_none());
        assert_eq!(g.publish(t,0,44),Err(44));
        assert_eq!(g.publish(t,7,44),Err(44));
        assert_eq!(g.publish(t,8,44),Ok(()));
        assert_eq!(g.publish(t,9,45),Err(45));
        assert_eq!(g.peers((t,8)),Some(&mut 44));
        assert_eq!(g.stop((t,9)),None);
        assert!(g.reserve(o,200).is_none());
        assert_eq!(g.stop((t,8)),Some(44));
        assert!(g.is_worker(8));
        assert!(g.reserve(o,1000).is_none(),"transport stop is not a reap");
        assert!(!g.ready((t,8)));
    }
    #[test]
    fn exit_and_reap_and_next_wait_are_distinct() {
        let(mut g,o)=initialized();
        let t=worker(&mut g,o,0,8);
        assert!(g.ready((t,8)));
        let retired=g.retire(8);
        assert!(retired.detach);
        assert_eq!(retired.peers,Some(8));
        assert!(g.is_worker(8));
        g.owner_wait(7); g.reaped(9,8,3); g.reaped(7,9,3);
        assert!(g.reserve(o,100).is_none());
        g.reaped(7,8,103); // real kernel permits only after removing exited child
        assert!(!g.is_worker(8));
        assert!(g.reserve(o,200).is_none(),"ring-3 init has not acknowledged reap");
        g.owner_wait(7);
        assert!(g.reserve(o,152).is_none());
        let u=worker(&mut g,o,153,9);
        assert!(u.epoch>t.epoch);
        assert!(!g.ready((t,8)));
        assert!(g.ready((u,9)));
    }
    #[test]
    fn load_failures_back_off_and_stale_cancel_is_harmless() {
        let(mut g,o)=initialized();
        let t=g.reserve(o,0).unwrap();
        assert!(g.abort(t,10));
        assert!(g.reserve(o,59).is_none());
        let u=g.reserve(o,60).unwrap();
        assert!(!g.abort(t,61));
        assert!(g.pending(u));
        assert!(g.abort(u,61));
        assert!(g.reserve(o,160).is_none());
        assert!(g.reserve(o,161).is_some());
    }
    #[test]
    fn successive_failures_cap_at_8_seconds_and_ready_resets() {
        let(mut g,o)=initialized();
        let mut now=0;
        for delay in [50,100,200,400,800,800,800] {
            let t=g.reserve(o,now).unwrap();
            assert!(g.abort(t,now));
            assert!(g.reserve(o,now+delay-1).is_none());
            now+=delay;
        }
        let t=worker(&mut g,o,now,8);
        assert!(g.ready((t,8)));
        assert!(g.retire(8).detach);
        g.reaped(7,8,now);
        g.owner_wait(7);
        assert!(g.reserve(o,now+49).is_none());
        assert!(g.reserve(o,now+50).is_some());
    }
    #[test]
    fn owner_loss_does_not_transfer_spawn_authority_to_an_orphan_reaper() {
        let(mut g,o)=initialized();
        let t=worker(&mut g,o,0,8);
        assert_eq!(g.retire(7).peers,Some(8));
        assert!(!g.ready((t,8)));
        assert!(g.is_worker(8));
        g.register(11,30);
        let n=g.owner().unwrap();
        g.owner_wait(11);
        assert_ne!(o.generation,n.generation);
        assert!(g.reserve(n,30).is_none());
        assert!(g.retire(8).detach);
        assert!(!g.retire(8).detach);
        g.reaped(4,8,50);
        let fresh=worker(&mut g,n,51,12);
        assert_ne!(fresh.owner,t.owner);
    }
    #[test]
    fn pending_loses_authority_on_owner_exec_or_exit() {
        let(mut g,o)=initialized();
        let t=g.reserve(o,0).unwrap();
        assert!(!g.retire(7).detach);
        assert!(!g.pending(t));
        assert!(!g.abort(t,1));
        assert_eq!(g.publish(t,8,44),Err(44));
    }
    #[test]
    fn overflow_cannot_turn_backoff_into_a_hot_loop() {
        let(mut g,o)=initialized();
        let t=g.reserve(o,u64::MAX-5).unwrap();
        assert!(g.abort(t,u64::MAX-5));
        assert!(g.reserve(o,u64::MAX).is_none());
        assert!(g.reserve(o,0).is_none());
    }
}

