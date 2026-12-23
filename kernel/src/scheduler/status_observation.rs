//! Feature-only status-pair receipts. Count under SCHED; emit after locks and drops.
use super::status_role::{Owner, Ticket};
use core::fmt::{self, Write};

#[derive(Clone, Copy)]
pub(super) enum SlotWitness {
    Vacant,
    Pending { epoch: u64 },
    Worker { child: u32, epoch: u64 },
}

#[derive(Clone, Copy)]
pub(super) enum PeerChange {
    NoneMoved,
    Absent,
    Dropped,
    AlreadyClosed,
}

impl PeerChange {
    pub(super) fn retiring(moved: bool) -> Self {
        if moved { Self::Dropped } else { Self::AlreadyClosed }
    }
}

#[derive(Clone, Copy)]
pub(super) enum RetiredKind { Owner, Worker }

#[derive(Clone, Copy)]
pub(super) struct Retirement {
    pub role: RetiredKind,
    pub owner: Owner,
    pub slot: SlotWitness,
    pub peers: PeerChange,
}

#[derive(Clone, Copy)]
pub(crate) struct RetirementReceipt {
    pub(super) seq: u64,
    pub(super) transition: Retirement,
    pub(super) fd_mask: u8,
}

pub(super) struct MirrorReceipt {
    pub seq: u64,
    pub ticket: Ticket,
    pub child: u32,
    pub closed: bool,
}

pub(super) enum RetireCause { Exec, Exit }

struct Line {
    raw: [u8; 256],
    len: usize,
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = self.raw.get_mut(self.len..self.len + s.len()).ok_or(fmt::Error)?;
        bytes.copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

fn write_line(seq: u64, event: &str, cause: &str, owner: Owner, witness: SlotWitness, changes: PeerChange, fd_mask: u8) {
    let (slot, child, epoch) = match witness {
        SlotWitness::Vacant => ("vacant", 0, 0),
        SlotWitness::Pending { epoch } => ("pending", 0, epoch),
        SlotWitness::Worker { child, epoch } => ("worker", child, epoch),
    };
    let peers = match changes {
        PeerChange::NoneMoved => "retained",
        PeerChange::Absent => "absent",
        PeerChange::Dropped => "dropped",
        PeerChange::AlreadyClosed => "already-closed",
    };
    let mut line = Line { raw: [0; 256], len: 0 };
    if writeln!(
        line,
        "\nwp116-status-observer: seq={seq} event={event} cause={cause} owner={} generation={} child={child} epoch={epoch} slot={slot} peers={peers} fd-mask={fd_mask}",
        owner.pid, owner.generation,
    ).is_ok() {
        crate::serial::write_bytes(&line.raw[..line.len]);
    }
}

pub(super) fn emit_mirror(r: MirrorReceipt) {
    let (event, peers) = if r.closed {
        ("transport-closed", PeerChange::Dropped)
    } else {
        ("first-exact", PeerChange::NoneMoved)
    };
    let slot = SlotWitness::Worker { child: r.child, epoch: r.ticket.epoch };
    write_line(r.seq, event, "mirror", r.ticket.owner, slot, peers, 0);
}

pub(super) fn emit_retirement(r: RetirementReceipt, cause: RetireCause) {
    let event = match r.transition.role {
        RetiredKind::Owner => "owner-retired",
        RetiredKind::Worker => "worker-detached",
    };
    let cause = match cause {
        RetireCause::Exec => "exec",
        RetireCause::Exit => "exit",
    };
    let t = r.transition;
    write_line(r.seq, event, cause, t.owner, t.slot, t.peers, r.fd_mask);
}
