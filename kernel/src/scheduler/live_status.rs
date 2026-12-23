//! Feature-only scheduler ownership and nonblocking shadow transport.
//! Legacy kernel statusd still owns the screen; no guest acceptance is implied.
use super::status_role::Ticket;
#[cfg(feature = "wp116-statusd-revoke-observer")]
use super::status_observation::{self as trace, MirrorReceipt, RetirementReceipt};
use super::{Birth, Pid, SCHED, Scheduler, TaskKind, TaskState, current_pid};
use crate::{
    pipe::{self, FrameTry, Pipe, PipeEnd},
    status_service_wire::{Flow, Packet, RESPONSE_FD, RESPONSE_LEN, SNAPSHOT_FD},
    vfs::{FileTable, Handle},
};
use abi::sys::errno;
use alloc::sync::Arc;

pub(super) struct Peers {
    feed: PipeEnd,
    feedback: PipeEnd,
    flow: Flow,
    first_reply: bool,
}

pub(super) struct Launch {
    pub ticket: Ticket,
    pub peers: Peers,
}

impl Peers {
    pub(super) fn pair() -> Result<(FileTable, Self), i64> {
        let (snapshot, feed) = pipe::create();
        let (feedback, response) = pipe::create();
        let mut files = FileTable::new_std();
        files.set(SNAPSHOT_FD, Handle::Pipe(snapshot))?;
        files.set(RESPONSE_FD, Handle::Pipe(response))?;
        Ok((
            files,
            Self {
                feed,
                feedback,
                flow: Flow::new(),
                first_reply: false,
            },
        ))
    }

    fn exchange(&mut self, packet: Packet, output: &mut Effects) {
        if self.flow.pending() {
            let mut response = [0; RESPONSE_LEN];
            match self.feedback.service_try_read(&mut response) {
                FrameTry::Wait => {
                    output.stop = self.flow.missing_reply_limit();
                    return;
                }
                FrameTry::Closed => {
                    output.stop = true;
                    return;
                }
                FrameTry::Moved(channel, more) => {
                    output.wake[0] = Some(channel);
                    if !self.flow.reply(&response, more) {
                        output.stop = true;
                        return;
                    }
                    output.first = !self.first_reply;
                    self.first_reply = true;
                }
            }
        } else if self.feedback.service_has_bytes() {
            output.stop = true;
            return;
        }
        match self.feed.service_try_write(&packet.snapshot) {
            FrameTry::Moved(channel, _) => {
                output.wake[1] = Some(channel);
                output.stop = !self.flow.submit(packet.expected);
            }
            FrameTry::Wait | FrameTry::Closed => output.stop = true,
        }
    }
}

pub(super) struct Detached {
    // Drop these endpoints only after SCHED is released, including error paths.
    _kernel: Option<Peers>,
    _worker: [Option<Handle>; 2],
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    pub(super) receipt: Option<RetirementReceipt>,
}

pub(super) fn detach(sched: &mut Scheduler, pid: Pid) -> Detached {
    let gone = sched.status_lane.retire(pid);
    let worker = if gone.detach {
        if let Some(t) = sched.tasks.get_mut(&pid) {
            [
                t.files.take(SNAPSHOT_FD).ok(),
                t.files.take(RESPONSE_FD).ok(),
            ]
        } else {
            [None, None]
        }
    } else {
        [None, None]
    };
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    let receipt = gone.transition.and_then(|transition| {
        let seq = sched.status_lane.observe_next()?;
        let fd_mask = u8::from(worker[0].is_some()) | (u8::from(worker[1].is_some()) << 1);
        Some(RetirementReceipt { seq, transition, fd_mask })
    });
    Detached {
        #[cfg(feature = "wp116-statusd-revoke-observer")]
        receipt,
        _kernel: gone.peers,
        _worker: worker,
    }
}

pub(super) fn owner_live(s: &Scheduler, owner: Pid) -> bool {
    s.gui_reaper
        .resolve(Birth::Desktop, 0, |p| {
            let task = s.tasks.get(&p)?;
            (!task.is_idle
                && !task.killed
                && task.space.is_some()
                && !matches!(task.state, TaskState::Zombie(_)))
            .then_some(task.kind)
        })
        .ok()
        == Some(owner)
}

pub(super) fn make_launch(owner: Pid) -> Result<(FileTable, Launch), i64> {
    // Allocated and transferred endpoints are never dropped under SCHED.
    let (files, peers) = Peers::pair()?;
    let ticket = {
        let mut guard = SCHED.lock();
        guard.as_mut().and_then(|s| {
            if owner_live(s, owner) {
                s.status_lane.reserve(owner)
            } else {
                None
            }
        })
    }
    .ok_or(errno::ECHILD)?;
    Ok((files, Launch { ticket, peers }))
}

pub(super) fn abort(ticket: Ticket) {
    if let Some(s) = SCHED.lock().as_mut() {
        s.status_lane.abort(ticket);
    }
}

pub(super) fn restricted() -> bool {
    SCHED
        .lock()
        .as_ref()
        .is_some_and(|s| s.status_lane.is_worker(current_pid()))
}

#[cfg(not(feature = "wp116-statusd-revoke-observer"))]
pub(super) fn revoke_exec() {
    let retired = {
        let mut guard = SCHED.lock();
        guard.as_mut().map(|s| detach(s, current_pid()))
    };
    drop(retired);
}

#[cfg(feature = "wp116-statusd-revoke-observer")]
pub(super) fn revoke_exec_observed() -> Option<RetirementReceipt> {
    let retired = {
        let mut guard = SCHED.lock();
        guard.as_mut().map(|s| detach(s, current_pid()))
    };
    let receipt = retired.as_ref().and_then(|d| d.receipt);
    drop(retired);
    receipt
}

#[derive(Default)]
struct Effects {
    wake: [Option<Arc<Pipe>>; 2],
    stop: bool,
    first: bool,
}

pub(super) fn mirror(packet: Packet) {
    let mut effects = Effects::default();
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    let observer;
    let (stamp, retired) = {
        let mut guard = SCHED.lock();
        let Some(s) = guard.as_mut() else {
            return;
        };
        let Some(stamp) = s.status_lane.live() else {
            return;
        };
        let (ticket, pid) = stamp;
        if !owner_live(s, ticket.owner.pid)
            || !s.tasks.get(&pid).is_some_and(|t| {
                t.kind == TaskKind::User
                    && t.parent == ticket.owner.pid
                    && !t.killed
                    && t.space.is_some()
                    && !matches!(t.state, TaskState::Zombie(_))
            })
        {
            effects.stop = true;
        } else if let Some(peers) = s.status_lane.peers(stamp) {
            peers.exchange(packet, &mut effects);
        }
        let retired = if effects.stop {
            s.status_lane.stop(stamp)
        } else {
            None
        };
        #[cfg(feature = "wp116-statusd-revoke-observer")]
        {
            observer = if retired.is_some() || (effects.first && !effects.stop) {
                s.status_lane.observe_next().map(|seq| MirrorReceipt {
                    seq, ticket, child: pid, closed: retired.is_some(),
                })
            } else {
                None
            };
        }
        (stamp, retired)
    };

    for channel in effects.wake.into_iter().flatten() {
        pipe::wake_service_frame(channel);
    }
    drop(retired);
    #[cfg(feature = "wp116-statusd-revoke-observer")]
    if let Some(receipt) = observer { trace::emit_mirror(receipt); }
    if effects.first && !effects.stop {
        crate::serial::write_str(&alloc::format!(
            "\nwp116-status-pair: first exact reply owner={} generation={} child={} epoch={}\n",
            stamp.0.owner.pid,
            stamp.0.owner.generation,
            stamp.1,
            stamp.0.epoch
        ));
    }
}
