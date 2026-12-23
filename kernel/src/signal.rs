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
//! `SIGKILL` не перехватывается и не блокируется; `SIGCHLD`/`SIGCONT` по
//! умолчанию игнорируются, остальные завершают процесс с кодом 128+sig.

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

/// Действие для сигнала. Флаги `sigaction` (SA_*) пока не поддерживаются —
/// ненулевые отвергаются в [`set_action`] (WP11.5), а не игнорируются молча.
#[derive(Clone, Copy)]
pub struct SigAction {
    pub handler: u64,
    pub mask: u64,
}

impl SigAction {
    pub const DEFAULT: SigAction = SigAction { handler: SIG_DFL, mask: 0 };
}

/// Сохранённый кадр обработчика.
pub struct SigCtx {
    frame: TrapFrame,
    blocked: u64,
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

/// Сигнал игнорируется при доставке: `SIG_IGN`, а также `SIGCHLD`/`SIGCONT`
/// (их обработчики не вызываются — см. ограничения WP2.1).
fn ignored(sig: u32, action: &SigAction) -> bool {
    sig != SIGKILL && (action.handler == SIG_IGN || sig == SIGCHLD || sig == SIGCONT)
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
    if sig == 0 || (sig as usize) >= NSIG || sig == SIGKILL || sig == SIGSTOP || flags != 0 {
        return Err(errno::EINVAL);
    }
    scheduler::with_current(|t| t.actions[idx(sig)] = SigAction { handler, mask });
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
pub fn sigreturn(frame: &mut TrapFrame) -> Result<(), i64> {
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
            Ok(())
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
    });
}

enum Decision {
    None,
    Exit(i32),
    Handle { sig: u32, handler: u64 },
}

/// Доставляет один отложенный сигнал перед возвратом в ring 3.
pub fn deliver(frame: &mut TrapFrame) {
    if !frame.from_user() {
        return;
    }
    loop {
        let decision = scheduler::with_current(|t| {
            if t.pending & bit(SIGKILL) != 0 {
                t.pending &= !bit(SIGKILL);
                return Decision::Exit(128 + SIGKILL as i32);
            }
            let pending = t.pending & !t.blocked;
            if pending == 0 {
                return Decision::None;
            }
            let sig = pending.trailing_zeros() + 1;
            t.pending &= !bit(sig);
            let action = t.actions[idx(sig)];
            if ignored(sig, &action) {
                return Decision::None;
            }
            if action.handler == SIG_DFL {
                return Decision::Exit(128 + sig as i32);
            }
            if t.sig_frames.len() >= MAX_NESTED {
                return Decision::Exit(128 + sig as i32);
            }
            t.sig_frames.push(SigCtx { frame: *frame, blocked: t.blocked });
            t.blocked |= bit(sig) | action.mask;
            Decision::Handle { sig, handler: action.handler }
        });
        match decision {
            Decision::None => return,
            Decision::Exit(code) => crate::process::exit_current(code),
            Decision::Handle { sig, handler } => {
                frame.rip = handler;
                frame.rdi = u64::from(sig);
                // Красная зона/выравнивание под обработчик.
                frame.rsp = (frame.rsp.saturating_sub(128)) & !0xF;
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
