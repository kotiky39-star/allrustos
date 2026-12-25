//! Проверяет настоящее ядро доставки с инертным планировщиком; это не гостевой тест.
#![allow(dead_code)]
extern crate alloc;

mod arch {
    pub mod idt {
        include!("fixtures/wp115_trap_frame.rs");
    }
}
#[path = "../../kernel/src/signal.rs"]
mod signal;
#[path = "../../kernel/src/alarm.rs"]
mod alarm;
mod process {
    pub fn exit_current(code: i32) -> ! { panic!("unexpected process exit {code}") }
}
mod scheduler {
    use crate::signal::{Actions, DEFAULT_ACTIONS, SigCtx};
    use std::cell::RefCell;
    pub type Pid = u64;
    pub struct Fixture {
        pub actions: Actions,
        pub pending: u64,
        pub blocked: u64,
        pub sig_frames: Vec<SigCtx>,
        pub restart_pipe_read: bool,
        pub killed: bool,
        pub kill_code: i32,
        pub stopped_with: u32,
    }
    thread_local! {
        static FIXTURE: RefCell<Fixture> = const { RefCell::new(Fixture {
            actions: DEFAULT_ACTIONS, pending: 0, blocked: 0, sig_frames: Vec::new(), restart_pipe_read: false,
            killed: false, kill_code: 0, stopped_with: 0,
        }) };
    }
    pub fn with_current<T>(f: impl FnOnce(&mut Fixture) -> T) -> T { FIXTURE.with_borrow_mut(f) }
    pub fn request_signal(_: Pid, sig: u32) -> Option<()> {
        with_current(|t| t.pending |= 1 << (sig - 1));
        Some(())
    }
    pub fn inherit_signals(_: Pid, _: Pid) { panic!("not tested") }
    pub fn stop_current(sig: u32) { with_current(|t| t.stopped_with = sig) }
}
use arch::idt::TrapFrame;
use signal::*;

const HANDLER: u64 = 0x112230;
fn bit(sig: u32) -> u64 { 1 << (sig - 1) }
fn frame() -> TrapFrame { TrapFrame { cs: 3, rip: 0x445560, rdi: 33, rsp: 0x778893, ..TrapFrame::default() } }
fn effective_now() -> u64 {
    scheduler::with_current(|t| effective(t.pending, t.blocked, &t.actions))
}
fn check_custom(sig: u32) {
    let mut f = frame();
    set_mask(0, bit(SIGUSR1)).unwrap();
    set_action(sig, HANDLER, bit(SIGUSR2), 0).unwrap();
    send(1, sig).unwrap();
    let effective = effective_now();
    deliver(&mut f);
    assert_eq!((f.rip, f.rdi, f.rsp), (HANDLER, u64::from(sig), 0x778808));
    assert_eq!(effective, bit(sig));
    scheduler::with_current(|t| {
        assert_eq!(t.pending, 0);
        assert_eq!(t.blocked, bit(SIGUSR1) | bit(SIGUSR2) | bit(sig));
    });
    sigreturn(&mut f).unwrap();
    assert_eq!((f.rip, f.rdi, f.rsp), (0x445560, 33, 0x778893));
    scheduler::with_current(|t| assert_eq!(t.blocked, bit(SIGUSR1)));
}
#[test]
fn explicit_chld_handler_and_sigreturn() { check_custom(SIGCHLD) }
#[test]
fn explicit_cont_handler_and_sigreturn() { check_custom(SIGCONT) }
#[test]
fn default_and_explicit_ignore_stay_ineffective() {
    let mut f = frame();
    set_action(SIGCONT, SIG_IGN, 0, 0).unwrap();
    send(1, SIGCHLD).unwrap();
    send(1, SIGCONT).unwrap();
    assert_eq!(effective_now(), 0);
    deliver(&mut f);
    assert_eq!(f.rip, 0x445560);
    deliver(&mut f);
    assert_eq!(f.rip, 0x445560);
    scheduler::with_current(|t| assert_eq!(t.pending, 0));
}
#[test]
fn ignored_chld_does_not_delay_cont_one_return() {
    let mut f = frame();
    set_action(SIGCONT, HANDLER, 0, 0).unwrap();
    send(1, SIGCHLD).unwrap();
    send(1, SIGCONT).unwrap();
    deliver(&mut f);
    assert_eq!((f.rip, f.rdi), (HANDLER, u64::from(SIGCONT)));
    scheduler::with_current(|t| assert_eq!(t.pending, 0));
}
#[test]
fn explicit_cont_remains_pending_when_blocked() {
    let mut f = frame();
    set_mask(0, bit(SIGCONT)).unwrap();
    set_action(SIGCONT, HANDLER, 0, 0).unwrap();
    send(1, SIGCONT).unwrap();
    assert_eq!(effective_now(), 0);
    deliver(&mut f);
    assert_eq!(f.rip, 0x445560);
    scheduler::with_current(|t| assert_eq!(t.pending, bit(SIGCONT)));
    set_mask(1, bit(SIGCONT)).unwrap();
    assert_eq!(effective_now(), bit(SIGCONT));
    deliver(&mut f);
    assert_eq!(f.rip, HANDLER);
}
#[test]
fn ordinary_term_handler_unchanged() { check_custom(SIGTERM) }

#[test]
fn nodefer_nests_until_bound_then_preserves_pending() {
    let mut f = frame();
    set_action(SIGUSR1, HANDLER, bit(SIGUSR2), SA_NODEFER).unwrap();
    for depth in 1..=8 {
        send(1, SIGUSR1).unwrap();
        deliver(&mut f);
        scheduler::with_current(|t| assert_eq!((t.blocked, t.sig_frames.len()), (bit(SIGUSR2), depth)));
    }
    send(1, SIGUSR1).unwrap();
    deliver(&mut f);
    scheduler::with_current(|t| assert_eq!((t.pending, t.sig_frames.len()), (bit(SIGUSR1), 8)));
    sigreturn(&mut f).unwrap();
    deliver(&mut f);
    scheduler::with_current(|t| assert_eq!((t.pending, t.sig_frames.len()), (0, 8)));
    for _ in 0..8 {
        sigreturn(&mut f).unwrap();
    }
    assert_eq!(f.rip, 0x445560);
    scheduler::with_current(|t| assert_eq!(t.blocked, 0));
}

#[test]
fn explicit_mask_overrides_nodefer_and_unknown_flags_are_rejected() {
    let mut f = frame();
    set_action(SIGUSR1, HANDLER, bit(SIGUSR1), SA_NODEFER).unwrap();
    // 15.5 строка 6: SA_NOCLDSTOP (1) теперь известен; SA_SIGINFO (4) — нет.
    assert!(set_action(SIGUSR1, HANDLER, 0, SA_NODEFER | SA_NOCLDSTOP).is_ok());
    set_action(SIGUSR1, HANDLER, bit(SIGUSR1), SA_NODEFER).unwrap();
    assert!(set_action(SIGUSR1, HANDLER, 0, SA_NODEFER | 0x4).is_err());
    send(1, SIGUSR1).unwrap();
    deliver(&mut f);
    send(1, SIGUSR1).unwrap();
    assert_eq!(effective_now(), 0);
    deliver(&mut f);
    scheduler::with_current(|t| assert_eq!((t.pending, t.sig_frames.len()), (bit(SIGUSR1), 1)));
    sigreturn(&mut f).unwrap();
    assert_eq!(effective_now(), bit(SIGUSR1));
}

#[test]
fn restart_receipt_belongs_to_the_actually_delivered_handler() {
    let mut f = frame();
    // An ignored lower signal cannot consume or claim the pending read.
    set_action(SIGUSR1, SIG_IGN, 0, SA_RESTART).unwrap();
    set_action(SIGUSR2, HANDLER, 0, SA_RESTART).unwrap();
    send(1, SIGUSR1).unwrap();
    send(1, SIGUSR2).unwrap();
    scheduler::with_current(|t| t.restart_pipe_read = true);
    deliver(&mut f);
    assert_eq!((f.rip, f.rdi), (HANDLER, u64::from(SIGUSR2)));
    // A non-restarting handler interrupting that handler cannot steal receipt.
    set_action(SIGALRM, HANDLER, 0, 0).unwrap();
    send(1, SIGALRM).unwrap();
    deliver(&mut f);
    assert_eq!(sigreturn(&mut f), Ok(false));
    assert_eq!(sigreturn(&mut f), Ok(true));
    assert_eq!(f.rip, 0x445560);
    assert!(sigreturn(&mut f).is_err());
}

#[test]
fn no_restart_when_handler_does_not_opt_in_or_no_signal_is_deliverable() {
    let mut f = frame();
    set_action(SIGUSR1, HANDLER, 0, 0).unwrap();
    scheduler::with_current(|t| t.restart_pipe_read = true);
    send(1, SIGUSR1).unwrap();
    deliver(&mut f);
    assert_eq!(sigreturn(&mut f), Ok(false));

    scheduler::with_current(|t| t.restart_pipe_read = true);
    deliver(&mut f);
    set_action(SIGUSR1, HANDLER, 0, SA_RESTART).unwrap();
    send(1, SIGUSR1).unwrap();
    deliver(&mut f);
    assert_eq!(sigreturn(&mut f), Ok(false));
}

#[test]
fn default_sigtstp_stops_instead_of_exiting() {
    // WP11.3.1: SIGTSTP по умолчанию, дошедший до доставки (был
    // заблокирован), останавливает, а не завершает с кодом 148.
    let mut f = frame();
    set_mask(0, bit(SIGTSTP)).unwrap();
    send(1, SIGTSTP).unwrap();
    deliver(&mut f);
    scheduler::with_current(|t| assert_eq!(t.stopped_with, 0));
    set_mask(1, bit(SIGTSTP)).unwrap();
    deliver(&mut f);
    scheduler::with_current(|t| {
        assert_eq!(t.stopped_with, SIGTSTP);
        assert_eq!(t.pending, 0);
    });
    assert_eq!(f.rip, 0x445560);
}

#[test]
fn sigstop_cannot_be_caught_or_blocked() {
    assert!(set_action(SIGSTOP, HANDLER, 0, 0).is_err());
    set_mask(0, bit(SIGSTOP) | bit(SIGKILL)).unwrap();
    scheduler::with_current(|t| assert_eq!(t.blocked & (bit(SIGSTOP) | bit(SIGKILL)), 0));
}

#[test]
fn caught_sigtstp_runs_handler() {
    set_action(SIGTSTP, HANDLER, 0, 0).unwrap();
    send(1, SIGTSTP).unwrap();
    let mut f = frame();
    deliver(&mut f);
    assert_eq!((f.rip, f.rdi), (HANDLER, u64::from(SIGTSTP)));
    scheduler::with_current(|t| assert_eq!(t.stopped_with, 0));
}

#[test]
fn resethand_resets_handler_before_delivery() {
    // 15.5 строка 6: SA_RESETHAND — после доставки действие снова SIG_DFL.
    let mut f = frame();
    set_action(SIGUSR1, HANDLER, 0, SA_RESETHAND).unwrap();
    send(1, SIGUSR1).unwrap();
    deliver(&mut f);
    assert_eq!(f.rip, HANDLER);
    scheduler::with_current(|t| {
        assert_eq!(t.actions[(SIGUSR1 - 1) as usize].handler, SIG_DFL);
    });
    sigreturn(&mut f).unwrap();
    assert!(!has_handler(SIGUSR1));
}

#[test]
fn default_ttin_ttou_stop_instead_of_exiting() {
    // 15.5 строка 6: SIGTTIN/SIGTTOU по умолчанию — остановка, не выход.
    for sig in [SIGTTIN, SIGTTOU] {
        let mut f = frame();
        scheduler::with_current(|t| t.stopped_with = 0);
        send(1, sig).unwrap();
        deliver(&mut f);
        scheduler::with_current(|t| assert_eq!(t.stopped_with, sig));
    }
}

#[test]
fn disposition_reports_blocked_ignored_handler_default() {
    // 15.5 строка 6: tty-gate различает четыре исхода SIGTTIN.
    assert_eq!(disposition(SIGTTIN), Disposition::Default);
    set_action(SIGTTIN, SIG_IGN, 0, 0).unwrap();
    assert_eq!(disposition(SIGTTIN), Disposition::Ignored);
    set_action(SIGTTIN, HANDLER, 0, 0).unwrap();
    assert_eq!(disposition(SIGTTIN), Disposition::Handler);
    set_mask(0, bit(SIGTTIN)).unwrap();
    assert_eq!(disposition(SIGTTIN), Disposition::Blocked);
}
