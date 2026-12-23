//! Feature-only scheduler ownership and nonblocking shadow transport.
//! Legacy kernel statusd still owns the screen; no guest acceptance is implied.
use super::status_role::Ticket;
use super::{Birth, Pid, SCHED, Scheduler, TaskKind, TaskState, current_pid};
use crate::{
    pipe::{self, FrameTry, Pipe, PipeEnd},
    status_service_wire::{Flow, Packet, RESPONSE_FD, RESPONSE_LEN, SNAPSHOT_FD},
    vfs::{FileTable, Handle},
};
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
    Detached {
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

pub(super) fn reserve() -> Option<Ticket> {
    let mut guard = SCHED.lock();
    let s = guard.as_mut()?;
    let owner = s.status_lane.owner()?;
    if !owner_live(s, owner.pid) {
        return None;
    }
    s.status_lane.reserve(owner, crate::time::ticks())
}

pub(super) fn make_launch(ticket: Ticket) -> Result<(FileTable, Launch), i64> {
    // Allocated and transferred endpoints are never dropped under SCHED.
    let (files, peers) = Peers::pair()?;
    Ok((files, Launch { ticket, peers }))
}

pub(super) fn abort(ticket: Ticket) {
    if let Some(s) = SCHED.lock().as_mut() {
        let _ = s.status_lane.abort(ticket, crate::time::ticks());
    }
}

pub(super) fn restricted() -> bool {
    SCHED
        .lock()
        .as_ref()
        .is_some_and(|s| s.status_lane.is_worker(current_pid()))
}

pub(super) fn revoke_exec() {
    let retired = {
        let mut guard = SCHED.lock();
        guard.as_mut().map(|s| detach(s, current_pid()))
    };
    drop(retired);
}

#[derive(Default)]
struct Effects {
    wake: [Option<Arc<Pipe>>; 2],
    stop: bool,
    first: bool,
}

pub(super) fn mirror(packet: Packet) {
    let mut effects = Effects::default();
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
        if effects.first && !effects.stop {
            effects.first = s.status_lane.ready(stamp);
        }
        let retired = if effects.stop {
            s.status_lane.stop(stamp)
        } else {
            None
        };
        (stamp, retired)
    };

    for channel in effects.wake.into_iter().flatten() {
        pipe::wake_service_frame(channel);
    }
    drop(retired);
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
