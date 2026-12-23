//! Single service reservation owned by the active boot-init generation.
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
    Worker {
        ticket: Ticket,
        pid: u32,
        peers: Option<P>,
    },
}

pub struct Gate<P> {
    owner: Option<Owner>,
    generation: u64,
    epoch: u64,
    slot: Slot<P>,
}

pub struct Retired<P> {
    pub peers: Option<P>,
    pub detach: bool,
}

impl<P> Gate<P> {
    pub fn new() -> Self {
        Self {
            owner: None,
            generation: 0,
            epoch: 0,
            slot: Slot::Empty,
        }
    }
    pub fn register(&mut self, pid: u32) {
        if pid == 0 || self.owner.is_some() {
            return;
        }
        if let Some(generation) = self.generation.checked_add(1) {
            self.generation = generation;
            self.owner = Some(Owner { pid, generation });
        }
    }
    pub fn reserve(&mut self, pid: u32) -> Option<Ticket> {
        let owner = self.owner.filter(|o| o.pid == pid)?;
        if !matches!(self.slot, Slot::Empty) {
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
    pub fn abort(&mut self, ticket: Ticket) {
        if self.pending(ticket) {
            self.slot = Slot::Empty;
        }
    }
    pub fn publish(&mut self, ticket: Ticket, pid: u32, peers: P) -> Result<(), P> {
        if pid == 0 || pid == ticket.owner.pid || !self.pending(ticket) {
            return Err(peers);
        }
        self.slot = Slot::Worker {
            ticket,
            pid,
            peers: Some(peers),
        };
        Ok(())
    }
    pub fn is_worker(&self, pid: u32) -> bool {
        matches!(self.slot, Slot::Worker { pid: existing, .. } if existing == pid)
    }
    pub fn live(&self) -> Option<(Ticket, u32)> {
        match self.slot {
            Slot::Worker {
                ticket,
                pid,
                peers: Some(_),
            } if self.owner == Some(ticket.owner) => Some((ticket, pid)),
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
    /// Close transport, but keep the restrictions until the worker has detached.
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
        if self.is_worker(pid) {
            let Slot::Worker { peers, .. } = core::mem::replace(&mut self.slot, Slot::Empty) else {
                unreachable!()
            };
            return Retired {
                peers,
                detach: true,
            };
        }
        if self.owner.is_some_and(|o| o.pid == pid) {
            self.owner = None;
            let peers = match &mut self.slot {
                Slot::Worker { peers, .. } => peers.take(),
                _ => {
                    self.slot = Slot::Empty;
                    None
                }
            };
            return Retired {
                peers,
                detach: false,
            };
        }
        Retired {
            peers: None,
            detach: false,
        }
    }
}
