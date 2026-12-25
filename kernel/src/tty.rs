//! Терминал для пользовательских процессов: стандартный ввод в каноническом режиме.
//!
//! Строка набирается с эхом и редактированием (Backspace, Ctrl+U), отдаётся
//! процессу по Enter; Ctrl+D на пустой строке — конец файла. Если буфер
//! процесса меньше строки, остаток сохраняется до следующего `read`.
//! Читать клавиатуру может только группа переднего плана
//! (`scheduler::foreground_pgid`); фоновая группа получает `SIGTTIN`
//! (15.5 строка 6): по умолчанию вся группа останавливается до `fg`,
//! заблокированный/игнорируемый сигнал даёт `EIO`, обработчик — доставку
//! и `EIO`. Ctrl+C/Ctrl+Z адресуются всей группе переднего плана
//! (`process::interrupt_foreground`/`suspend_foreground`). Запись на tty
//! из фона не гейтится: `TOSTOP`/termios нет, это POSIX-поведение по
//! умолчанию; `SIGTTOU` возникает при `tcsetpgrp` из фоновой группы.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use abi::sys::errno;

use crate::keyboard::{self, line::tty_key};
use crate::scheduler;
use crate::signal::{self, Disposition};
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

/// 15.5 строка 6: проверка права группы вызывающего на tty-операцию.
/// `sig` — SIGTTIN (чтение) или SIGTTOU (tcsetpgrp). Группа переднего
/// плана проходит сразу. Фон: заблокированный/игнорируемый сигнал —
/// `EIO` для чтения и пропуск для tcsetpgrp (POSIX); обработчик —
/// сигнал в очередь и тот же исход; по умолчанию вся группа
/// останавливается, и после SIGCONT проверка повторяется (shell при
/// `fg` сначала ставит группу передним планом, затем шлёт SIGCONT).
pub fn gate(sig: u32) -> Result<(), i64> {
    loop {
        let fg = scheduler::foreground_pgid();
        let me = scheduler::current_pid();
        let my_pgid = scheduler::with_current(|t| t.pgid);
        if fg == 0 || my_pgid == fg {
            return Ok(());
        }
        match signal::disposition(sig) {
            Disposition::Blocked | Disposition::Ignored => {
                return if sig == signal::SIGTTIN { Err(errno::EIO) } else { Ok(()) };
            }
            Disposition::Handler => {
                signal::raise_current(sig);
                return if sig == signal::SIGTTIN { Err(errno::EIO) } else { Ok(()) };
            }
            Disposition::Default => {
                // Остальных членов группы останавливает отправитель-ядро,
                // себя — stop_current (родитель узнаёт об остановке один
                // раз и только когда задача реально встанет).
                crate::process::signal_group_kernel_except(my_pgid, sig, me);
                scheduler::stop_current(sig);
                // Проснулись по SIGCONT (или kill — тогда deliver на
                // выходе из syscall завершит задачу): перепроверяем план.
                if scheduler::current_killed() {
                    return Err(errno::EINTR);
                }
            }
        }
    }
}

/// `read(0, ...)` для текущего процесса.
pub fn read(buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() {
        return Ok(0);
    }
    // Переднего плана нет (загрузка, до shell): прежний EOF, а не
    // зависание на клавиатуре и не SIGTTIN в никуда.
    if scheduler::foreground_pgid() == 0 {
        return Ok(0);
    }
    gate(signal::SIGTTIN)?;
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
/// `read` вернёт данные, только если строка уже набрана. 15.5 row15: строка,
/// уже лежащая в очереди клавиатуры (Enter нажат, но `read` ещё не звали),
/// тоже готова — раньше poll(stdin) не давал POLLIN никогда.
pub fn readable() -> bool {
    !PENDING.lock().is_empty() || keyboard::line_ready()
}

/// 15.5 row15: ключ ожидания poll(stdin); клавиатура будит по нему при
/// каждой доставленной клавише (см. keyboard::deliver).
pub fn wait_key() -> u64 {
    static KEY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    &KEY as *const _ as u64
}

/// Сбрасывает недочитанный ввод (при смене процесса переднего плана).
pub fn flush() {
    PENDING.lock().clear();
}
