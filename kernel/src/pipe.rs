//! WP6.6: каналы (pipe) — однонаправленный буфер между процессами.
//!
//! Канал — [`Pipe`] с кольцевым буфером [`CAPACITY`] байт и счётчиками
//! открытых концов. Конец канала ([`PipeEnd`]) живёт в таблице дескрипторов;
//! клонирование (fork, dup2) и уничтожение (close, выход) меняют счётчики.
//!
//! Блокировка — без опроса: читатель на пустом канале и писатель на полном
//! ждут в очереди планировщика по ключу канала (`scheduler::wait_on`);
//! условие перепроверяется под замком планировщика, а будит противоположная
//! сторона (`scheduler::wake_on`) под тем же замком — пробуждение не теряется.
//! Порядок замков: `SCHED` → замок канала; уничтожать конец канала под
//! `SCHED` нельзя (его `Drop` будит ждущих и берёт `SCHED`).
//!
//! Семантика POSIX: чтение пустого канала без писателей — 0 (EOF); запись
//! без читателей — `EPIPE` (15.5 строка 6: syscall-слой добавляет SIGPIPE
//! писателю); блокирующая запись пишет
//! всё; сигнал или kill прерывают ожидание (`EINTR`, если ничего не передано).

use alloc::collections::VecDeque;
use alloc::sync::Arc;

use abi::sys::errno;

use crate::scheduler;
use crate::sync::SpinLock;

/// Ёмкость буфера канала.
pub const CAPACITY: usize = 4096;

struct State {
    buf: VecDeque<u8>,
    readers: u32,
    writers: u32,
}

/// Канал.
pub struct Pipe {
    state: SpinLock<State>,
}

impl Pipe {
    /// Ключ очереди ожидания — адрес канала.
    fn key(self: &Arc<Self>) -> u64 {
        Arc::as_ptr(self) as u64
    }

    /// WP7.5: для `poll` — можно ли читать (есть данные или все писатели ушли).
    pub fn readable(&self) -> bool {
        let st = self.state.lock();
        !st.buf.is_empty() || st.writers == 0
    }

    /// WP7.5: для `poll` — можно ли писать (есть место).
    pub fn writable(&self) -> bool {
        let st = self.state.lock();
        st.buf.len() < CAPACITY
    }

    /// WP7.5: остались ли читатели (для POLLERR на конце записи).
    pub fn has_readers(&self) -> bool {
        self.state.lock().readers > 0
    }

    /// 15.5 row15: остались ли писатели (для POLLHUP на конце чтения).
    pub fn has_writers(&self) -> bool {
        self.state.lock().writers > 0
    }
}

/// Конец канала в таблице дескрипторов.
pub struct PipeEnd {
    pipe: Arc<Pipe>,
    write: bool,
}

impl PipeEnd {
    /// Канал (без изменения счётчиков концов) и направление: true — запись.
    pub fn channel(&self) -> (Arc<Pipe>, bool) {
        (Arc::clone(&self.pipe), self.write)
    }
}

impl Clone for PipeEnd {
    fn clone(&self) -> Self {
        {
            let mut st = self.pipe.state.lock();
            if self.write {
                st.writers += 1;
            } else {
                st.readers += 1;
            }
        }
        PipeEnd { pipe: Arc::clone(&self.pipe), write: self.write }
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        {
            let mut st = self.pipe.state.lock();
            if self.write {
                st.writers -= 1;
            } else {
                st.readers -= 1;
            }
        }
        // Последний писатель — читатели получат EOF; последний читатель —
        // писатели получат EPIPE. Будим тех, кто ждёт.
        scheduler::wake_on(self.pipe.key());
    }
}

/// Новый канал: (конец чтения, конец записи).
pub fn create() -> (PipeEnd, PipeEnd) {
    let pipe = Arc::new(Pipe {
        state: SpinLock::new("pipe", State { buf: VecDeque::with_capacity(CAPACITY), readers: 1, writers: 1 }),
    });
    (PipeEnd { pipe: Arc::clone(&pipe), write: false }, PipeEnd { pipe, write: true })
}

/// Читает до `buf.len()` байт; ждёт, пока канал пуст и есть писатели.
pub fn read(pipe: &Arc<Pipe>, buf: &mut [u8]) -> Result<usize, i64> {
    if buf.is_empty() {
        return Ok(0);
    }
    let key = pipe.key();
    loop {
        {
            let mut st = pipe.state.lock();
            if !st.buf.is_empty() {
                let n = buf.len().min(st.buf.len());
                for (slot, byte) in buf.iter_mut().zip(st.buf.drain(..n)) {
                    *slot = byte;
                }
                drop(st);
                scheduler::wake_on(key);
                return Ok(n);
            }
            if st.writers == 0 {
                return Ok(0);
            }
        }
        // Данные важнее прерывания: проверка — только когда читать нечего.
        if scheduler::current_interrupted() {
            return Err(errno::EINTR);
        }
        scheduler::wait_on(key, || {
            let st = pipe.state.lock();
            st.buf.is_empty() && st.writers > 0
        });
    }
}

/// Пишет все `data` (ждёт места); без читателей — `EPIPE`.
pub fn write(pipe: &Arc<Pipe>, data: &[u8]) -> Result<usize, i64> {
    let key = pipe.key();
    let mut done = 0;
    while done < data.len() {
        let room = {
            let mut st = pipe.state.lock();
            if st.readers == 0 {
                return if done > 0 { Ok(done) } else { Err(errno::EPIPE) };
            }
            let room = CAPACITY - st.buf.len();
            let n = room.min(data.len() - done);
            st.buf.extend(&data[done..done + n]);
            done += n;
            room
        };
        if room > 0 {
            scheduler::wake_on(key);
            continue;
        }
        if scheduler::current_interrupted() {
            return if done > 0 { Ok(done) } else { Err(errno::EINTR) };
        }
        scheduler::wait_on(key, || {
            let st = pipe.state.lock();
            st.buf.len() == CAPACITY && st.readers > 0
        });
    }
    Ok(done)
}

// The kernel status mirror uses these fixed records under SCHED. Like pipe
// wait predicates, this locks SCHED -> pipe, never the reverse. Return a
// strong Arc for deferred wake, and do not wake/drop an endpoint in SCHED.
#[cfg(feature = "wp116-statusd-restart")]
pub(crate) enum FrameTry {
    Wait,
    Closed,
    Moved(Arc<Pipe>, bool),
}

#[cfg(feature = "wp116-statusd-restart")]
impl PipeEnd {
    pub(crate) fn service_has_bytes(&self) -> bool {
        !self.pipe.state.lock().buf.is_empty()
    }

    pub(crate) fn service_try_read(&self, dst: &mut [u8]) -> FrameTry {
        if self.write || dst.is_empty() || dst.len() > CAPACITY { return FrameTry::Closed; }
        let mut s = self.pipe.state.lock();
        if s.buf.len() < dst.len() {
            return if s.writers == 0 { FrameTry::Closed } else { FrameTry::Wait };
        }
        let n = dst.len();
        for (byte, value) in dst.iter_mut().zip(s.buf.drain(..n)) {
            *byte = value;
        }
        FrameTry::Moved(Arc::clone(&self.pipe), !s.buf.is_empty())
    }

    pub(crate) fn service_try_write(&self, src: &[u8]) -> FrameTry {
        if !self.write || src.is_empty() || src.len() > CAPACITY { return FrameTry::Closed; }
        let mut s = self.pipe.state.lock();
        if s.readers == 0 { return FrameTry::Closed; }
        if CAPACITY - s.buf.len() < src.len() { return FrameTry::Wait; }
        s.buf.extend(src);
        FrameTry::Moved(Arc::clone(&self.pipe), false)
    }
}

#[cfg(feature = "wp116-statusd-restart")]
pub(crate) fn wake_service_frame(pipe: Arc<Pipe>) {
    scheduler::wake_on(pipe.key());
}

