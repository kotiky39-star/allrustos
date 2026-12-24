"""Compile/test real periodic and one-shot sleep, scheduler and syscall seams with host fixtures only."""
import os
from pathlib import Path
import subprocess
import tempfile

root=Path(__file__).resolve().parent

def item(text, marker):
    idx=text.index(marker)
    brace=text.index('{',idx)
    n=1
    for i in range(brace+1,len(text)):
        n+=(text[i]=='{')-(text[i]=='}')
        if not n:
            return text[idx:i+1]
    raise ValueError(f'not a full Rust item: {marker}')

def line(text, marker):
    return next(s for s in text.splitlines() if s.startswith(marker))

def contents(src, exact):
    kernel=src/'kernel/src'
    sig=(kernel/'signal.rs').read_text()
    sched=(kernel/'scheduler.rs').read_text()
    abi=(src/'abi/src/sys.rs').read_text()
    time=(kernel/'time.rs').read_text()
    sysc=(kernel/'syscall.rs').read_text()
    assert 'TSC_DEADLINE' not in time and 'pub const HZ: u64 = 100' in time
    extra=[]
    if exact:
        d=(kernel/'scheduler/deadline.rs').read_text()
        extra=['mod deadline { use super::*;',
               '#[path=r"'+str(kernel/'scheduler/deadline/policy.rs')+'"] pub(crate) mod policy;',
               item(d,'fn next('), item(d,'pub(crate) fn on_deadline('),
               'pub fn armed(slot:u32)->Option<u64>{let g=SCHED.lock(); next(g.as_ref().unwrap(),slot,0)}',
               '}']
    return '\n'.join([
        '#![allow(dead_code)]',
        item(abi,'pub mod signals {'),
        'mod alarm {'+(kernel/'alarm.rs').read_text().split('#[cfg(test)]')[0].replace('//!','//')+'}',
        *extra,
        'mod signal {pub use crate::signals::*; pub type Actions=[SigAction;NSIG];',
        line(sig,'pub const NSIG:'),
        line(sig,'pub const SIG_IGN:'), line(sig,'pub const SIG_DFL:'),
        '#[derive(Clone,Copy)] pub struct SigAction{pub handler:u64,pub mask:u64}',
        *[item(sig,k) for k in ('fn idx(','fn bit(','fn ignored(','pub fn effective(')],
        '}',
        '#[path=r"'+str(kernel/'scheduler/sleep_wake.rs')+'"] mod sleep_wake;',
        *[item(sched,k) for k in ('fn alarm_interrupt(', 'pub fn on_tick(', 'pub(crate) fn sleep_native(',
                                  'pub fn with_current<', 'pub fn request_signal(', 'pub fn request_kill(')],
        'fn sys_sleep(a1:u64)->Result<u64,i64>{'+line(abi,'pub const SYS_SLEEP:')+'match SYS_SLEEP{',
        item(sysc,'SYS_SLEEP =>')+',_=>unreachable!()}}',
        'mod time { use super::*;',
        '''pub mod precise {
           use super::*;
           pub fn active()->bool {true}
           pub fn per_ms()->u64 {1000}
           pub fn tsc()->u64 {FAKE_TSC.load(Ordering::SeqCst)}
           pub fn after_ms(ms:u64)->u64 {tsc()+ms*per_ms()}
           pub fn tick_deadline(tick:u64)->u64 {tick*10*per_ms()}
           pub fn arm(d:Option<u64>){ARMED.store(d.unwrap_or(0),Ordering::SeqCst)}
        }''',
        line(time,'pub const HZ:'),
        item(time,'pub fn ms_to_ticks('),
        item(time,'pub(crate) fn sleep_native('),
        'pub fn ticks()->u64 {TICKS.load(Ordering::Acquire)}',
        '}',
        '#[cfg(feature="wp87-exact")] use time::precise;',
        (root/'wp87_native_fixture.rs').read_text(),
    ])

def run(src,exact):
    with tempfile.TemporaryDirectory(prefix='wp87-native-') as tmp:
        path=Path(tmp)/'extracted.rs'
        binary=Path(tmp)/'extracted'
        path.write_text(contents(src.resolve(),exact))
        flags=['--cfg','feature="wp87-exact"'] if exact else []
        subprocess.run(['rustc','--edition=2024','--test','-D','warnings',*flags,str(path),'-o',str(binary)],check=True)
        return subprocess.run([str(binary),'--test-threads=1','--nocapture'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)

def negatives():
    import shutil
    sched = 'kernel/src/scheduler.rs'
    state = 'kernel/src/scheduler/sleep_wake.rs'
    d = 'kernel/src/scheduler/deadline.rs'
    paths = (sched, state, d, 'kernel/src/scheduler/deadline/policy.rs',
             'abi/src/sys.rs', 'kernel/src/signal.rs', 'kernel/src/alarm.rs',
             'kernel/src/time.rs', 'kernel/src/syscall.rs')
    checks = [
        (sched, 'let actionable = task.killed || signal::effective(task.pending, task.blocked, &task.actions) != 0;',
         'let actionable = true;', 'masked_signal_remains_pending_without_wake_or_ipi', None),
        (state, '*self = Self::Complete(Outcome::Interrupted);',
         '*self = Self::Complete(Outcome::Elapsed);', 'caught_signal_after_publication_is_eintr_and_enqueues_once', None),
        (sched, 'with_current(|task| task.native_wake.finish())',
         'with_current(|task| {let outcome=task.native_wake.finish(); if signal::effective(task.pending,task.blocked,&task.actions)!=0 {SleepOutcome::Interrupted} else {outcome}})',
         'late_signal_does_not_relabel_completed_timer', None),
        (sched, 'task.native_wake.expired();', 'let _ = task;', 'timer_waits_for_deadline_and_wins', False),
        (sched, 'task.killed || task.is_idle || signal::effective(task.pending, task.blocked, &task.actions) != 0;',
         'task.killed || task.is_idle;', 'already_pending_actionable_signal_does_not_publish_sleep', None),
        (d, 't.native_wake.expired();', 'let _ = t;', 'timer_waits_for_deadline_and_wins', True),
        (d, 'precise::tick_deadline(at) < t.sleep_tsc', 'precise::tick_deadline(at) <= t.sleep_tsc',
         'tie_keeps_expiration_and_alarm', True),
        (d, 't.native_wake.signal(true);', 't.native_wake.expired();', 'alarm_interrupts_a_sleep', True),
        (d, 'end = policy::earlier(end, precise::tick_deadline(at));', 'let _ = at;',
         'idle_timer_follows_alarm_and_migration', True),
        (d, 'policy::due(tick, until, now, t.sleep_tsc)', 'tick >= until',
         'tick_is_not_an_exact_deadline', True),
    ]
    for file, before, after, reject, only in checks:
        with tempfile.TemporaryDirectory(prefix='wp87-mutation-') as tmp:
            dst = Path(tmp)
            for path in paths:
                (dst/path).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root.parent/path, dst/path)
            text = (dst/file).read_text()
            if text.count(before) != 1:
                raise RuntimeError(f"mutation target changed: {before}")
            (dst/file).write_text(text.replace(before, after))
            for exact in ((False, True) if only is None else (only,)):
                out = run(dst, exact)
                if out.returncode != 101 or f"thread '{reject}'" not in out.stdout:
                    raise RuntimeError(out.stdout)
                print(f"mutation rejected: exact={exact} {reject}")


if __name__ == "__main__":
    import sys
    for exact in (False, True):
        result = run(root.parent, exact)
        print(result.stdout, end="")
        if result.returncode:
            raise SystemExit(result.returncode)
    if "--mutate" in sys.argv:
        negatives()
