//! WP11.4 host tests for userland stdlib modules (env/process/time/net).
//! The guest library cannot build its own test harness (panic handler +
//! global allocator), so pure logic is included here with syscall stubs
//! that mirror the documented ABI semantics.
extern crate alloc;

// Stubs for the crate-root items the modules reference.
pub mod io {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error {
        Os(i64),
        InvalidResult,
        WriteZero,
        UnexpectedEof,
        InvalidUtf8,
    }
    pub type Result<T> = core::result::Result<T, Error>;
    // WP11.4.2: зеркала io::decode/count/write_all_with для net.rs.
    pub fn decode(raw: i64) -> Result<u64> {
        if raw < 0 {
            Err(Error::Os(raw.checked_neg().ok_or(Error::InvalidResult)?))
        } else {
            Ok(raw as u64)
        }
    }
    pub fn count(raw: i64, capacity: usize) -> Result<usize> {
        let n = usize::try_from(decode(raw)?).map_err(|_| Error::InvalidResult)?;
        if n > capacity { Err(Error::InvalidResult) } else { Ok(n) }
    }
    pub fn write_all_with(mut bytes: &[u8], mut write: impl FnMut(&[u8]) -> i64) -> Result<()> {
        while !bytes.is_empty() {
            let n = count(write(bytes), bytes.len())?;
            if n == 0 {
                return Err(Error::WriteZero);
            }
            bytes = &bytes[n..];
        }
        Ok(())
    }
}

pub mod errno {
    pub const ENOENT: i64 = 2;
    pub const ECHILD: i64 = 10;
    pub const ENOMEM: i64 = 12;
    pub const ENOSPC: i64 = 28;
}

pub fn getenv(name: &str, out: &mut [u8]) -> i64 {
    let value: &[u8] = match name {
        "WP114_ENV" => b"stdlib ok",
        "BAD_UTF8" => b"\xff",
        _ => return -errno::ENOENT,
    };
    if out.is_empty() {
        return value.len() as i64;
    }
    if out.len() < value.len() {
        return -errno::ENOSPC;
    }
    out[..value.len()].copy_from_slice(value);
    value.len() as i64
}

pub fn wait(pid: i64) -> Result<(i64, i32), i64> {
    match pid {
        42 => Ok((42, 7)),
        43 => Ok((43, 143)),
        _ => Err(-10), // ECHILD
    }
}

pub mod wait {
    pub const WNOHANG: u64 = 1;
}

pub fn waitpid(pid: i64, options: u64) -> Result<Option<(i64, i32)>, i64> {
    // POSIX-статус exit(9); живой/пустой случай доказывает гостевой stdlibtest.
    if pid == -1 && options == wait::WNOHANG {
        Ok(Some((44, 9 << 8)))
    } else {
        Err(-errno::ECHILD)
    }
}

pub fn spawn(path: &str, _args: &str) -> i64 {
    if path == "/bin/stdlibtest.elf" { 42 } else { -errno::ENOENT }
}

pub fn uptime_ms() -> u64 {
    1000
}

// WP11.4.2: стабы сокетного ABI для net.rs (адресная логика чистая).
pub fn socket_udp() -> i64 { 3 }
pub fn socket_tcp() -> i64 { 4 }
pub fn bind(_fd: u64, port: u16) -> i64 { if port == 0 { 49152 } else { i64::from(port) } }
pub fn sendto(_fd: u64, data: &[u8], _dst: u64) -> i64 { data.len() as i64 }
pub fn recvfrom(_fd: u64, _buf: &mut [u8], _src: &mut u64) -> i64 { 0 }
pub fn poll_fd(_fd: u64, _events: i16, _timeout_ms: i64) -> i64 { 0 }
pub fn pollin() -> i16 { 0x0001 }
pub fn pollout() -> i16 { 0x0004 } // WP16.5.6: TcpStream::poll_writable
pub fn connect(_fd: u64, _dst: u64) -> i64 { 0 }
pub fn listen(_fd: u64, _backlog: u16) -> i64 { 0 }
pub fn accept(_fd: u64, _src: &mut u64) -> i64 { -11 }
pub fn send(_fd: u64, data: &[u8]) -> i64 { data.len() as i64 }
pub fn recv(_fd: u64, _buf: &mut [u8]) -> i64 { 0 }
pub fn close(_fd: u64) -> i64 { 0 }

#[path = "../userland/src/env.rs"]
pub mod env;
#[path = "../userland/src/process.rs"]
pub mod process;
#[path = "../userland/src/time.rs"]
pub mod time;
#[path = "../userland/src/net.rs"]
pub mod net;

use process::ExitStatus;

#[test]
fn exit_status_decodes_kernel_encoding() {
    assert_eq!(ExitStatus::from_raw(0).code(), Some(0));
    assert!(ExitStatus::from_raw(0).success());
    assert_eq!(ExitStatus::from_raw(7).code(), Some(7));
    assert_eq!(ExitStatus::from_raw(143).signal(), Some(15));
    assert_eq!(ExitStatus::from_raw(143).code(), None);
    assert_eq!(ExitStatus::from_raw(137).signal(), Some(9));
    // Вне диапазона сигналов — обычный код, не выдуманный сигнал.
    assert_eq!(ExitStatus::from_raw(128).code(), Some(128));
    assert_eq!(ExitStatus::from_raw(200).code(), Some(200));
    assert_eq!(process::signal_name(15), Some("SIGTERM"));
    assert_eq!(process::signal_name(16), None);
    assert_eq!(process::signal_name(0), None);
}

#[test]
fn wait_and_spawn_wait_map_errors() {
    let (pid, st) = process::wait_status(42).unwrap();
    assert_eq!((pid, st.code()), (42, Some(7)));
    assert_eq!(process::wait_status(99), Err(io::Error::Os(10)));
    let (pid, st) = process::spawn_wait("/bin/stdlibtest.elf", "--x").unwrap();
    assert_eq!((pid, st.raw()), (42, 7));
    assert_eq!(
        process::spawn_wait("/bin/nope.elf", ""),
        Err(io::Error::Os(errno::ENOENT))
    );
}

#[test]
fn env_var_present_missing_and_invalid_utf8() {
    assert_eq!(env::var("WP114_ENV").unwrap().as_deref(), Some("stdlib ok"));
    assert_eq!(env::var("WP114_MISSING").unwrap(), None);
    assert_eq!(env::var("BAD_UTF8"), Err(io::Error::InvalidUtf8));
}

#[test]
fn deadline_arithmetic_saturates() {
    let start = time::Instant::from_uptime_ms(1000);
    let deadline = start.deadline_after(60);
    assert!(!deadline.expired_at(time::Instant::from_uptime_ms(1059)));
    assert!(deadline.expired_at(time::Instant::from_uptime_ms(1060)));
    assert_eq!(deadline.remaining_at(start), 60);
    assert_eq!(deadline.remaining_at(time::Instant::from_uptime_ms(2000)), 0);
    let far = time::Instant::from_uptime_ms(u64::MAX - 10).deadline_after(1000);
    assert_eq!(far.remaining_at(time::Instant::from_uptime_ms(u64::MAX - 10)), 10);
    assert_eq!(time::Instant::now().uptime_ms(), 1000);
}

#[test]
fn socket_addr_parse_pack_display() {
    use net::SocketAddrV4;
    assert_eq!(SocketAddrV4::parse_ip("10.0.2.100"), Some([10, 0, 2, 100]));
    assert_eq!(SocketAddrV4::parse_ip("0.0.0.0"), Some([0, 0, 0, 0]));
    for bad in ["", "10.0.2", "10.0.2.1.5", "10.0.2.256", "10.0.2.-1", "10.0.2. 1", "a.b.c.d", "10..2.1"] {
        assert_eq!(SocketAddrV4::parse_ip(bad), None, "{bad}");
    }
    assert_eq!(SocketAddrV4::parse_port("53"), Some(53));
    assert_eq!(SocketAddrV4::parse_port("65535"), Some(65535));
    for bad in ["", "0", "65536", "-1", "53x", " 53"] {
        assert_eq!(SocketAddrV4::parse_port(bad), None, "{bad}");
    }
    let addr = SocketAddrV4::new([10, 0, 2, 100], 53);
    assert_eq!(addr.pack(), 10 | (2 << 16) | (100 << 24) | (53u64 << 32));
    assert_eq!(SocketAddrV4::unpack(addr.pack()), addr);
    assert_eq!(alloc::format!("{addr}"), "10.0.2.100:53");
    // Эфемерный bind через стаб ABI возвращает фактический порт.
    let socket = net::UdpSocket::new().unwrap();
    assert_eq!(socket.bind(0), Ok(49152));
    assert_eq!(socket.send_to(b"dns", addr), Ok(3));
}

#[test]
fn try_reap_any_decodes_posix_status() {
    // 15.5 строка 8: WNOHANG-пожинание приводит POSIX-статус к кодировке wait.
    let (pid, status) = process::try_reap_any().unwrap().unwrap();
    assert_eq!(pid, 44);
    assert_eq!(status.code(), Some(9));
}
