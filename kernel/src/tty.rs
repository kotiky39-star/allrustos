//! Терминал для пользовательских процессов: стандартный ввод в каноническом режиме.
//!
//! Строка набирается с эхом и редактированием (Backspace, Ctrl+U), отдаётся
//! процессу по Enter; Ctrl+D на пустой строке — конец файла. Если буфер
//! процесса меньше строки, остаток сохраняется до следующего `read`.
//! Читать клавиатуру может только процесс переднего плана; фоновые процессы
//! сразу получают конец файла. Ctrl+C перехватывает драйвер клавиатуры
//! (завершает процесс переднего плана), Ctrl+Z — тоже (WP11.3.3: SIGTSTP
//! процессу переднего плана; передача tty при fg/bg — смена
//! `scheduler::foreground`, без групп процессов и SIGTTIN/SIGTTOU).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use abi::sys::errno;

use crate::keyboard::{self, line::tty_key};
use crate::scheduler;
use crate::sync::SpinLock;

/// Непрочитанный остаток последней строки.
static PENDING: SpinLock<VecDeque<u8>> = SpinLock::new("tty", VecDeque::new());

/// Читает строку с клавиатуры (с эхом). Пустой результат — конец файла.
fn read_line() -> Result<Vec<u8>, i64> {
    let mut line = String::new();
    loop {
        let event = keyboard::read_key_interruptible().ok_or(errno::EINTR)?;
        if tty_key(&mut line, event.key, crate::console::write_bytes) {
            return Ok(line.into_bytes());
        }
    }
}

/// `read(0, ...)` для текущего процесса.
pub fn read(buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() {
        return Ok(0);
    }
    if scheduler::foreground() != scheduler::current_pid() {
        return Ok(0);
    }
    let pending_empty = PENDING.lock().is_empty();
    if pending_empty {
        let line = read_line()?;
        if line.is_empty() {
            return Ok(0);
        }
        PENDING.lock().extend(line);
    }
    let mut pending = PENDING.lock();
    let n = buf.len().min(pending.len());
    for (slot, byte) in buf.iter_mut().zip(pending.drain(..n)) {
        *slot = byte;
    }
    Ok(n)
}

/// WP7.5: есть ли готовые к чтению данные (для `poll`): в каноническом режиме
/// `read` вернёт данные, только если строка уже набрана.
pub fn readable() -> bool {
    !PENDING.lock().is_empty()
}

/// Сбрасывает недочитанный ввод (при смене процесса переднего плана).
pub fn flush() {
    PENDING.lock().clear();
}
