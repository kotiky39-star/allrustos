//! WP11.6: ownership for app launches issued by the kernel desktop.
//! The caller keeps SCHED locked across resolve, task publication and finish.
//! No user ABI can select a parent or register a GUI reaper.
use super::{Pid, TaskKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Birth {
    Inherit,
    Init,
    Desktop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    AlreadyRegistered,
    NoShellForInit,
    NoInit,
}

#[derive(Default)]
pub(super) struct GuiReaper {
    init: Option<Pid>,
}

impl GuiReaper {
    pub(super) fn resolve(
        &self,
        birth: Birth,
        requested_parent: Pid,
        live_kind: impl FnOnce(Pid) -> Option<TaskKind>,
    ) -> Result<Pid, Refusal> {
        match birth {
            Birth::Inherit => Ok(requested_parent),
            Birth::Init => {
                if self.init.is_some() {
                    return Err(Refusal::AlreadyRegistered);
                }
                if requested_parent == 0 || live_kind(requested_parent) != Some(TaskKind::Kernel) {
                    return Err(Refusal::NoShellForInit);
                }
                Ok(requested_parent)
            }
            Birth::Desktop => self
                .init
                .filter(|&pid| live_kind(pid) == Some(TaskKind::User))
                .ok_or(Refusal::NoInit),
        }
    }

    /// The task is in SCHED, but has not reached a ready queue.
    pub(super) fn publish(&mut self, birth: Birth, pid: Pid) {
        if birth == Birth::Init {
            debug_assert!(pid != 0 && self.init.is_none());
            self.init = Some(pid);
        }
    }

    /// Init can wait for future desktop work without a polling timer.
    /// Filtered waits and every ordinary process keep ECHILD.
    pub(super) fn wait_when_empty(&self, pid: Pid, filter: Option<Pid>, block: bool) -> bool {
        block && filter.is_none() && self.init == Some(pid)
    }

    /// Revocation and adoption happen in the same scheduler critical section.
    pub(super) fn retire(&mut self, pid: Pid, parent: Pid, ordinary_adopter: Pid) -> Pid {
        if self.init == Some(pid) {
            self.init = None;
            // Only the kernel's live shell was allowed to parent init.
            // Retain a parent for children already launched, even on thread_exit.
            parent
        } else {
            ordinary_adopter
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Birth, GuiReaper, Refusal, TaskKind};

    #[test]
    fn unpublished_or_missing_init_never_accepts_gui_children() {
        let r = GuiReaper::default();
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| Some(TaskKind::Kernel)),
            Ok(19)
        );
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| panic!("no owner to look up")),
            Err(Refusal::NoInit)
        );
    }

    #[test]
    fn init_requires_actual_kernel_shell_and_is_unique() {
        let mut r = GuiReaper::default();
        assert_eq!(
            r.resolve(Birth::Init, 0, |_| Some(TaskKind::Kernel)),
            Err(Refusal::NoShellForInit)
        );
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| Some(TaskKind::User)),
            Err(Refusal::NoShellForInit)
        );
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| None),
            Err(Refusal::NoShellForInit)
        );
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| Some(TaskKind::Kernel)),
            Ok(19)
        );
        r.publish(Birth::Init, 57);
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| Some(TaskKind::Kernel)),
            Err(Refusal::AlreadyRegistered)
        );
    }

    #[test]
    fn actual_published_user_pid_is_used_and_inputd_is_never_fallback() {
        let mut r = GuiReaper::default();
        r.publish(Birth::Init, 57);
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |pid| if pid == 57 {
                Some(TaskKind::User)
            } else {
                None
            }),
            Ok(57)
        );
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| Some(TaskKind::Kernel)),
            Err(Refusal::NoInit)
        );
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| None),
            Err(Refusal::NoInit)
        );
    }

    #[test]
    fn normal_spawn_and_ordinary_shell_adoption_are_unchanged() {
        let mut r = GuiReaper::default();
        r.publish(Birth::Init, 57);
        assert_eq!(
            r.resolve(Birth::Inherit, 19, |_| panic!("no policy for normal spawn")),
            Ok(19)
        );
        assert_eq!(
            r.resolve(Birth::Inherit, 0, |_| panic!("normal boot task")),
            Ok(0)
        );
        assert_eq!(r.retire(88, 57, 19), 19);
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| Some(TaskKind::User)),
            Ok(57)
        );
    }

    #[test]
    fn only_the_published_init_blocks_an_empty_unfiltered_wait() {
        let mut r = GuiReaper::default();
        assert!(!r.wait_when_empty(57, None, true));
        r.publish(Birth::Init, 57);
        assert!(r.wait_when_empty(57, None, true));
        assert!(!r.wait_when_empty(57, Some(99), true));
        assert!(!r.wait_when_empty(57, None, false));
        assert!(!r.wait_when_empty(19, None, true));
        r.retire(57, 19, 0);
        assert!(!r.wait_when_empty(57, None, true));
    }

    #[test]
    fn retirement_adopts_existing_children_to_shell_and_refuses_new_work() {
        let mut r = GuiReaper::default();
        r.publish(Birth::Init, 57);
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| Some(TaskKind::User)),
            Ok(57)
        );
        // Even a thread_exit path's default adopter (0) cannot orphan these children.
        assert_eq!(r.retire(57, 19, 0), 19);
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |_| panic!("retired")),
            Err(Refusal::NoInit)
        );
        assert_eq!(
            r.resolve(Birth::Init, 19, |_| Some(TaskKind::Kernel)),
            Ok(19)
        );
        r.publish(Birth::Init, 83);
        assert_eq!(
            r.resolve(Birth::Desktop, 42, |pid| (pid == 83)
                .then_some(TaskKind::User)),
            Ok(83)
        );
    }
}
