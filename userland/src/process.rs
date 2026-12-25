//! WP11.4: типизированный статус завершения потомка.
//!
//! Ядро кодирует смерть от сигнала как `128 + sig` (см. kernel signal.rs),
//! обычный `exit(code)` — как сам код. Кодировка неоднозначна: процесс,
//! сам вызвавший `exit(143)`, неотличим от убитого SIGTERM; библиотека
//! честно отражает именно ядерную кодировку, а не выдумывает различие.

use crate::io::{Error, Result};
use crate::{errno, wait};

/// Статус завершения, как его отдал `wait`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitStatus(i32);

impl ExitStatus {
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Сырой код ядра (то, что печатали демо до библиотеки).
    pub const fn raw(self) -> i32 {
        self.0
    }

    pub const fn success(self) -> bool {
        self.0 == 0
    }

    /// Сигнал, если статус в диапазоне `128 + sig` известных сигналов.
    pub const fn signal(self) -> Option<u32> {
        if self.0 > 128 && self.0 <= 128 + 20 {
            Some((self.0 - 128) as u32)
        } else {
            None
        }
    }

    /// Код выхода, если процесс завершился сам (не по сигналу).
    pub const fn code(self) -> Option<i32> {
        if self.signal().is_some() {
            None
        } else {
            Some(self.0)
        }
    }
}

/// Имя сигнала по номеру ABI (None — номер вне известного набора).
pub const fn signal_name(sig: u32) -> Option<&'static str> {
    Some(match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        17 => "SIGCHLD",
        18 => "SIGCONT",
        19 => "SIGSTOP",
        20 => "SIGTSTP",
        _ => return None,
    })
}

fn decode_wait(raw: core::result::Result<(i64, i32), i64>) -> Result<(i64, ExitStatus)> {
    match raw {
        Ok((pid, status)) if pid > 0 => Ok((pid, ExitStatus(status))),
        Ok(_) => Err(Error::InvalidResult),
        Err(e) => Err(Error::Os(e.checked_neg().ok_or(Error::InvalidResult)?)),
    }
}

/// Ждёт потомка (`pid` = -1 — любого), статус уже разобран.
pub fn wait_status(pid: i64) -> Result<(i64, ExitStatus)> {
    decode_wait(crate::wait(pid))
}

/// Запускает программу и ждёт её завершения: (pid, статус).
pub fn spawn_wait(path: &str, args: &str) -> Result<(i64, ExitStatus)> {
    let pid = crate::spawn(path, args);
    if pid <= 0 {
        return Err(match pid.checked_neg() {
            Some(code) if code > 0 => Error::Os(code),
            _ => Error::InvalidResult,
        });
    }
    wait_status(pid)
}

/// Неблокирующе пожинает любого завершившегося потомка (WNOHANG):
/// `Ok(None)` — событий нет или потомков не осталось (ECHILD не ошибка
/// для цикла пожинания GUI-приложения, открывающего программы).
/// POSIX-статус waitpid приводится к той же кодировке, что у `wait`:
/// код выхода как есть, смерть от сигнала — `128 + sig`.
pub fn try_reap_any() -> Result<Option<(i64, ExitStatus)>> {
    match crate::waitpid(-1, wait::WNOHANG) {
        Ok(None) => Ok(None),
        Ok(Some((pid, status))) if pid > 0 => {
            let raw = if status & 0x7f != 0 {
                128 + (status & 0x7f)
            } else {
                (status >> 8) & 0xff
            };
            Ok(Some((pid, ExitStatus(raw))))
        }
        Ok(Some(_)) => Err(Error::InvalidResult),
        Err(e) if e == -errno::ECHILD => Ok(None),
        Err(e) => Err(Error::Os(e.checked_neg().ok_or(Error::InvalidResult)?)),
    }
}
