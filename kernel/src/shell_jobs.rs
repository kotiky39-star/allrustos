//! WP11.3 first slice: shell-local IDs for directly launched background jobs.
//! The shell's own wait path supplies exits; never look up a retained PID in
//! the global task table after reaping. No process groups or stopped state.
use alloc::{string::String, vec::Vec};

const MAX_JOBS: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Running,
    Done(i32),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StartError {
    Limit,
    NoMemory,
}

pub struct Job {
    pub id: u64,
    pub pid: u32,
    pub name: String,
    pub state: State,
}

pub struct Jobs {
    next_id: Option<u64>,
    records: Vec<Job>,
}

impl Jobs {
    pub fn new() -> Self {
        Self { next_id: Some(1), records: Vec::new() }
    }

    pub fn can_start(&self) -> bool {
        self.next_id.is_some() && (self.records.len() < MAX_JOBS
            || self.records.iter().any(|job| matches!(job.state, State::Done(_))))
    }

    /// Reserve storage before spawning; no ID or record changes until success.
    /// A full table can reuse a completed row's slot after a successful spawn.
    pub fn reserve_start(&mut self) -> Result<(), StartError> {
        if !self.can_start() {
            return Err(StartError::Limit);
        }
        if self.records.len() < MAX_JOBS {
            self.records.try_reserve(1).map_err(|_| StartError::NoMemory)?;
        }
        Ok(())
    }

    /// Commit only after reserve_start and a successful spawn on the shell task.
    pub fn started(&mut self, pid: u32, name: String) {
        assert!(self.can_start());
        assert!(self.records.len() == MAX_JOBS || self.records.len() < self.records.capacity());
        // The real scheduler does not recycle a PID while a task with that
        // PID still exists. Reaped records may retain a historical PID.
        assert!(!self.records.iter().any(|job| job.pid == pid && job.state == State::Running));
        let id = self.next_id.expect("shell job ID exhausted");
        self.next_id = id.checked_add(1);
        if self.records.len() == MAX_JOBS {
            let oldest = self.records.iter().position(|job| matches!(job.state, State::Done(_)))
                .expect("no completed job to evict");
            self.records.remove(oldest);
        }
        self.records.push(Job { id, pid, name, state: State::Running });
    }

    pub fn reaped(&mut self, pid: u32, code: i32) {
        if let Some(job) = self.records.iter_mut().find(|job| job.pid == pid && job.state == State::Running) {
            job.state = State::Done(code);
        }
    }

    pub fn rows(&self) -> &[Job] {
        &self.records
    }

    pub fn clear_completed(&mut self) -> usize {
        let old = self.records.len();
        self.records.retain(|job| job.state == State::Running);
        old - self.records.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn start(j: &mut Jobs, pid: u32, name: &str) {
        j.reserve_start().unwrap();
        j.started(pid, name.into());
    }
    #[test]
    fn reaping_then_pid_reuse_keeps_independent_records() {
        let mut j=Jobs::new();
        start(&mut j, 7, "first"); j.reaped(7,42);
        start(&mut j, 7, "second");
        assert_eq!((j.rows()[0].id,j.rows()[0].state,j.rows()[0].name.as_str()),(1,State::Done(42),"first"));
        assert_eq!((j.rows()[1].id,j.rows()[1].state,j.rows()[1].name.as_str()),(2,State::Running,"second"));
        j.reaped(7,17);
        assert_eq!(j.rows()[1].state,State::Done(17));
    }
    #[test]
    fn unknown_or_duplicate_exit_does_not_create_or_change_a_row() {
        let mut j=Jobs::new();
        j.reaped(8,1); assert!(j.rows().is_empty());
        start(&mut j, 7, "direct"); j.reaped(7,42); j.reaped(7,91);
        assert_eq!(j.rows()[0].state,State::Done(42));
    }
    #[test]
    fn capacity_refuses_before_new_spawn_and_evicts_only_oldest_done() {
        let mut j=Jobs::new();
        for p in 1..=MAX_JOBS as u32 { start(&mut j, p, "live"); }
        assert!(!j.can_start());
        j.reaped(9,0); j.reaped(7,3); assert!(j.can_start());
        start(&mut j, 99, "new");
        assert!(!j.rows().iter().any(|row| row.id==7));
        assert!(j.rows().iter().any(|row| row.id==9 && row.state==State::Done(0)));
        assert_eq!(j.rows().len(),MAX_JOBS);
    }
    #[test]
    fn clear_keeps_active_and_never_renumbers() {
        let mut j=Jobs::new();
        start(&mut j, 3, "a"); start(&mut j, 4, "b"); j.reaped(3,0);
        assert_eq!(j.clear_completed(),1); assert_eq!(j.clear_completed(),0);
        assert_eq!(j.rows()[0].id,2);
        start(&mut j, 3, "c"); assert_eq!(j.rows()[1].id,3);
    }
    #[test]
    fn thousands_of_reuses_keep_bounded_history_and_increasing_identity() {
        let mut j=Jobs::new();
        for id in 1..=4096 {
            assert!(j.can_start()); start(&mut j, 7, "repeat");
            assert_eq!(j.rows().last().unwrap().id,id);
            j.reaped(7,id as i32);
        }
        assert_eq!(j.rows().len(),MAX_JOBS);
        assert_eq!(j.rows()[0].id,4096-MAX_JOBS as u64+1);
    }
    #[test]
    fn overflow_cannot_reuse_ids() {
        let mut j=Jobs::new(); j.next_id=Some(u64::MAX);
        start(&mut j, 4, "last"); j.reaped(4,0); j.clear_completed();
        assert!(!j.can_start());
    }
}
