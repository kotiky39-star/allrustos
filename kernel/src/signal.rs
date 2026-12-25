//! WP2.1: POSIX-подобные сигналы.
//!
//! * `sigaction(sig, handler, mask, flags)` — установить обработчик
//!   (`SIG_DFL`/`SIG_IGN`/адрес функции);
//! * `sigprocmask(how, mask)` — блокировка/разблокировка (0=block, 1=unblock,
//!   2=set);
//! * `kill(pid, sig)` — послать сигнал (sig=0 — только проверка);
//! * доставка — на выходе из прерывания/системного вызова: обработчик
//!   получает управление с `rdi = sig`, а вернуться обязан через `sigreturn`
//!   (ядро восстанавливает сохранённый кадр).
//!
//! `SIGKILL`/`SIGSTOP` не перехватываются и не блокируются; `SIGCHLD`/`SIGCONT`
//! по умолчанию игнорируются, `SIGSTOP` и `SIGTSTP`/`SIGTTIN`/`SIGTTOU`
//! (по умолчанию) останавливают задачу (WP11.3.1, 15.5 строка 6, см.
//! `scheduler::request_signal`), остальные завершают процесс с кодом 128+sig.
//! Флаги: `SA_RESTART`/`SA_NODEFER`/`SA_RESETHAND`/`SA_NOCLDSTOP`; прочие
//! (`SA_SIGINFO`/`SA_NOCLDWAIT`/`SA_ONSTACK`) отклоняются `EINVAL`.

use alloc::vec::Vec;

use abi::sys::errno;

use crate::arch::idt::TrapFrame;
use crate::scheduler::{self, Pid};

pub use abi::sys::signals::*;

/// Число сигналов.
pub const NSIG: usize = 32;
/// Обработчик по умолчанию.
pub const SIG_DFL: u64 = 0;
/// Игнорировать сигнал.
pub const SIG_IGN: u64 = 1;
/// Предел вложенности обработчиков.
const MAX_NESTED: usize = 8;

/// Действие для сигнала. Неподдерживаемые флаги отклоняются в [`set_action`].
#[derive(Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub mask: u64,
    pub flags: u64,
}

impl SigAction {
    pub const DEFAULT: SigAction = SigAction { handler: SIG_DFL, mask: 0, flags: 0 };
}

/// Сохранённый кадр обработчика.
pub struct SigCtx {
    frame: TrapFrame,
    blocked: u64,
    restart_pipe_read: bool,
}

#[inline]
fn idx(sig: u32) -> usize {
    (sig as usize).saturating_sub(1)
}

#[inline]
fn bit(sig: u32) -> u64 {
    1u64 << idx(sig)
}

/// Ставит сигнал задаче в очередь (политику проверяет `process::signal`).
/// `None` — задачи нет или номер сигнала недопустим.
pub fn send(pid: Pid, sig: u32) -> Option<()> {
    if sig == 0 || (sig as usize) >= NSIG {
        return None;
    }
    scheduler::request_signal(pid, sig).map(|_| ())
}

/// WP11.5: явный обработчик SIGCHLD/SIGCONT имеет приоритет над
/// игнорированием по умолчанию.
fn ignored(sig: u32, action: &SigAction) -> bool {
    sig != SIGKILL
        && (action.handler == SIG_IGN
            || (action.handler == SIG_DFL && matches!(sig, SIGCHLD | SIGCONT)))
}

/// WP6.6: ожидающие сигналы, доставка которых что-то сделает. Только они
/// прерывают ожидание в ядре: игнорируемый SIGCHLD от вышедшего потомка не
/// должен обрывать чтение канала (`EINTR`).
pub fn effective(pending: u64, blocked: u64, actions: &Actions) -> u64 {
    let mut mask = pending & !blocked;
    let mut out = 0;
    while mask != 0 {
        let sig = mask.trailing_zeros() + 1;
        mask &= mask - 1;
        if !ignored(sig, &actions[idx(sig)]) {
            out |= bit(sig);
        }
    }
    out
}

/// 15.5 строка 6: как текущая задача встретит сигнал `sig` — нужно tty-слою
/// для SIGTTIN/SIGTTOU: заблокированный/игнорируемый даёт EIO (чтение) или
/// пропуск (tcsetpgrp), обработчик — доставку, по умолчанию — остановку.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Blocked,
    Ignored,
    Handler,
    Default,
}

pub fn disposition(sig: u32) -> Disposition {
    if sig == 0 || (sig as usize) >= NSIG {
        return Disposition::Ignored;
    }
    scheduler::with_current(|t| {
        if t.blocked & bit(sig) != 0 {
            Disposition::Blocked
        } else if ignored(sig, &t.actions[idx(sig)]) {
            Disposition::Ignored
        } else if t.actions[idx(sig)].handler > SIG_IGN {
            Disposition::Handler
        } else {
            Disposition::Default
        }
    })
}

/// Установлен ли у текущей задачи настоящий обработчик.
pub fn has_handler(sig: u32) -> bool {
    if sig == 0 || (sig as usize) >= NSIG {
        return false;
    }
    scheduler::with_current(|t| t.actions[idx(sig)].handler > SIG_IGN)
}

/// Поднимает сигнал у текущей задачи (например, #PF → SIGSEGV).
pub fn raise_current(sig: u32) {
    if sig == 0 || (sig as usize) >= NSIG {
        return;
    }
    scheduler::with_current(|t| t.pending |= bit(sig));
}

/// Устанавливает обработчик. `SIGKILL`/`SIGSTOP` перехватить нельзя.
pub fn set_action(sig: u32, handler: u64, mask: u64, flags: u64) -> Result<(), i64> {
    if sig == 0 || (sig as usize) >= NSIG || sig == SIGKILL || sig == SIGSTOP || flags & !SA_KNOWN != 0 {
        return Err(errno::EINVAL);
    }
    scheduler::with_current(|t| t.actions[idx(sig)] = SigAction { handler, mask, flags });
    Ok(())
}

/// Меняет маску блокировки. `how`: 0 — block, 1 — unblock, 2 — set.
pub fn set_mask(how: u64, mask: u64) -> Result<(), i64> {
    scheduler::with_current(|t| {
        let mask = mask & !bit(SIGKILL) & !bit(SIGSTOP);
        t.blocked = match how {
            0 => t.blocked | mask,
            1 => t.blocked & !mask,
            2 => mask,
            _ => t.blocked,
        };
    });
    if how > 2 {
        return Err(errno::EINVAL);
    }
    Ok(())
}

/// Возврат из обработчика: восстанавливает прерванный кадр и маску.
pub fn sigreturn(frame: &mut TrapFrame) -> Result<bool, i64> {
    let ctx = scheduler::with_current(|t| {
        let ctx = t.sig_frames.pop();
        if let Some(c) = &ctx {
            t.blocked = c.blocked;
        }
        ctx
    });
    match ctx {
        Some(c) => {
            *frame = c.frame;
            Ok(c.restart_pipe_read)
        }
        None => Err(errno::EINVAL),
    }
}

/// Наследует обработчики и маску при fork.
pub fn inherit(child: Pid, parent: Pid) {
    scheduler::inherit_signals(child, parent);
}

/// Сбрасывает обработчики при exec (POSIX: пользовательские обработчики
/// сбрасываются, игнорирование сохраняется).
pub fn reset_for_exec() {
    scheduler::with_current(|t| {
        for a in t.actions.iter_mut() {
            if a.handler > SIG_IGN {
                *a = SigAction::DEFAULT;
            }
        }
        t.pending = 0;
        t.blocked = 0;
        t.sig_frames.clear();
        t.restart_pipe_read = false;
    });
}

enum Decision {
    None,
    Skip,
    Exit(i32),
    /// WP11.3.1: остановиться до SIGCONT/SIGKILL (SIGSTOP или SIGTSTP по
    /// умолчанию, дошедший до доставки, например после снятия блокировки).
    Stop(u32),
    Handle { sig: u32, handler: u64 },
}

/// Доставляет один отложенный сигнал перед возвратом в ring 3.
pub fn deliver(frame: &mut TrapFrame) {
    if !frame.from_user() {
        return;
    }
    // Только текущий возврат в ring 3 может передать read ожидающему
    // обработчику. Если обработчика нет, пользователь получает обычный EINTR.
    let restart_pipe_read = scheduler::with_current(|t| core::mem::take(&mut t.restart_pipe_read));
    loop {
        let decision = scheduler::with_current(|t| {
            // Kill мог прийти, пока задача стояла остановленной внутри
            // этого же deliver: обработчик SIGCONT уже не запускаем.
            if t.killed {
                return Decision::Exit(t.kill_code);
            }
            if t.pending & bit(SIGKILL) != 0 {
                t.pending &= !bit(SIGKILL);
                return Decision::Exit(128 + SIGKILL as i32);
            }
            let pending = t.pending & !t.blocked;
            if pending == 0 {
                return Decision::None;
            }
            let sig = pending.trailing_zeros() + 1;
            let action = t.actions[idx(sig)];
            if ignored(sig, &action) {
                t.pending &= !bit(sig);
                return Decision::Skip;
            }
            if action.handler == SIG_DFL {
                // WP11.3.1: остановка, а не завершение. Обычно стоп-сигнал
                // перехватывает request_signal на стороне отправителя и в
                // pending не попадает; сюда доходит SIGTSTP, который был
                // заблокирован или имел обработчик в момент отправки.
                if matches!(sig, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU) {
                    t.pending &= !bit(sig);
                    return Decision::Stop(sig);
                }
                return Decision::Exit(128 + sig as i32);
            }
            if t.sig_frames.len() >= MAX_NESTED {
                // Не теряем сигнал: sigreturn освободит место для вложения.
                return Decision::None;
            }
            t.pending &= !bit(sig);
            // 15.5 строка 6: SA_RESETHAND — обработчик сбрасывается в
            // SIG_DFL до его запуска; повторный сигнал пойдёт по умолчанию.
            if action.flags & SA_RESETHAND != 0 {
                t.actions[idx(sig)] = SigAction::DEFAULT;
            }
            t.sig_frames.push(SigCtx {
                frame: *frame,
                blocked: t.blocked,
                restart_pipe_read: restart_pipe_read && action.flags & SA_RESTART != 0,
            });
            t.blocked |= action.mask;
            if action.flags & SA_NODEFER == 0 {
                t.blocked |= bit(sig);
            }
            Decision::Handle { sig, handler: action.handler }
        });
        match decision {
            Decision::None => return,
            Decision::Skip => continue,
            Decision::Exit(code) => crate::process::exit_current(code),
            Decision::Stop(sig) => {
                // Переключаемся прочь; сюда вернёмся после SIGCONT (тогда
                // цикл доставит обработчик SIGCONT, если он есть) или
                // SIGKILL (тогда сработает проверка killed выше).
                scheduler::stop_current(sig);
                continue;
            }
            Decision::Handle { sig, handler } => {
                frame.rip = handler;
                frame.rdi = u64::from(sig);
                // Сохраняем 128 байт красной зоны прерванного кода; на входе
                // extern "C" SysV AMD64 ожидает RSP + 8, выровненный на 16.
                // Обработчик обязан завершаться sigreturn(), а не ret.
                frame.rsp = ((frame.rsp.saturating_sub(128)) & !0xF).saturating_sub(8);
                return;
            }
        }
    }
}

/// Публичный тип для хранения в Task.
pub type Actions = [SigAction; NSIG];
/// Начальные действия (все по умолчанию).
pub const DEFAULT_ACTIONS: Actions = [SigAction::DEFAULT; NSIG];
/// Начальный стек сохранённых кадров.
pub fn new_frames() -> Vec<SigCtx> {
    Vec::new()
}
