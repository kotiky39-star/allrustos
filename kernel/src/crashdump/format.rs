use alloc::{format, string::String, vec, vec::Vec};
use core::{fmt::Write, mem::size_of};

pub(super) const SECTOR: usize = 512;
pub(super) const DUMP_SECTORS: usize = 128;
/// Размер зарезервированного файла (64 КиБ).
pub(super) const DUMP_SIZE: usize = DUMP_SECTORS * SECTOR;
pub(super) const MAGIC: [u8; 8] = *b"COSDUMP1";
pub(super) const VERSION: u32 = 2;
pub(super) const HEADER_SIZE: usize = 1024;
pub(super) const MAX_FRAMES: usize = 24;
pub(super) const STACK_BYTES: usize = 8192;
pub(super) const CODE_BEFORE: u64 = 64;
pub(super) const CODE_BYTES: usize = 256;
/// Кольцевой буфер журнала и сколько его хвоста попадает в дамп.
pub(super) const KLOG_SIZE: usize = 16384;
pub(super) const LOG_BYTES: usize = 16384;

pub(super) const KIND_PANIC: u32 = 1;
pub(super) const KIND_EXCEPTION: u32 = 2;

/// Заголовок дампа (POD, читается и пишется побайтно).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DumpHeader {
    pub(super) magic: [u8; 8],
    pub(super) version: u32,
    /// Занято байт (заголовок + секции).
    pub(super) size: u32,
    /// Номер дампа (растёт от дампа к дампу).
    pub(super) seq: u32,
    pub(super) kind: u32,
    pub(super) vector: u32,
    pub(super) cpu: u32,
    pub(super) pid: u32,
    pub(super) frames: u32,
    pub(super) error_code: u64,
    pub(super) uptime_ms: u64,
    /// RTC в момент загрузки: (год << 40) | (месяц << 32) | (день << 24) | (ч << 16) | (мин << 8) | сек.
    pub(super) boot_rtc: u64,
    /// 1 — все регистры из кадра исключения; 0 — паника (только RIP/RSP/RBP).
    pub(super) regs_valid: u32,
    /// CPU, остановленные перед записью / сколько было.
    pub(super) halted: u32,
    pub(super) halt_targets: u32,
    pub(super) msg_len: u32,
    pub(super) loc_len: u32,
    pub(super) stack_len: u32,
    pub(super) stack_off: u32,
    pub(super) code_len: u32,
    pub(super) code_off: u32,
    pub(super) log_len: u32,
    pub(super) log_off: u32,
    pub(super) checksum: u32,
    /// rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rip rflags cs ss.
    pub(super) regs: [u64; 20],
    /// CR0, CR2, CR3, CR4.
    pub(super) cr: [u64; 4],
    pub(super) backtrace: [u64; MAX_FRAMES],
    pub(super) stack_addr: u64,
    pub(super) code_addr: u64,
    pub(super) msg: [u8; 256],
    pub(super) loc: [u8; 128],
    pub(super) crash_rtc: u64,
    pub(super) build_id: u64,
}

const _: () = assert!(core::mem::offset_of!(DumpHeader, crash_rtc) == 896);
const _: () = assert!(size_of::<DumpHeader>() <= HEADER_SIZE);
const _: () = assert!(HEADER_SIZE + STACK_BYTES + CODE_BYTES + LOG_BYTES <= DUMP_SIZE);

const REG_NAMES: [&str; 20] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
    "RIP", "RFLAGS", "CS", "SS",
];

pub(super) fn header_of(data: &[u8]) -> Result<Option<DumpHeader>, &'static str> {
    if data.get(..HEADER_SIZE).is_some_and(|header| header.iter().all(|byte| *byte == 0)) {
        return Ok(None);
    }
    if data.len() < HEADER_SIZE || data[..8] != MAGIC {
        return Err("invalid header");
    }
    // SAFETY: длина проверена; DumpHeader — POD из целых чисел.
    let mut header = unsafe { core::ptr::read_unaligned(data.as_ptr() as *const DumpHeader) };
    match header.version {
        1 => {
            header.crash_rtc = 0;
            header.build_id = 0;
        }
        VERSION => {}
        _ => return Err("unsupported version"),
    }
    let size = header.size as usize;
    if !(HEADER_SIZE..=DUMP_SIZE.min(data.len())).contains(&size) {
        return Err("invalid size");
    }
    let mut copy = data[..size].to_vec();
    let at = core::mem::offset_of!(DumpHeader, checksum);
    copy[at..at + 4].fill(0);
    if fnv1a(&copy) != header.checksum {
        return Err("checksum MISMATCH");
    }
    if !matches!(header.kind, KIND_PANIC | KIND_EXCEPTION)
        || header.frames as usize > MAX_FRAMES || header.msg_len > 256 || header.loc_len > 128
        || header.regs_valid != u32::from(header.kind == KIND_EXCEPTION)
        || (header.kind == KIND_EXCEPTION && header.vector >= 32)
    {
        return Err("invalid fields");
    }
    let mut end = HEADER_SIZE;
    for (offset, length, limit) in [
        (header.stack_off, header.stack_len, STACK_BYTES),
        (header.code_off, header.code_len, CODE_BYTES),
        (header.log_off, header.log_len, LOG_BYTES),
    ] {
        if offset as usize != end || length as usize > limit {
            return Err("invalid section");
        }
        end += length as usize;
    }
    if end != size { return Err("invalid section size"); }
    Ok(Some(header))
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

pub(super) fn encode(buf: &mut [u8; DUMP_SIZE], mut h: DumpHeader) {
    h.checksum = 0;
    // SAFETY: заголовок помещается в первые HEADER_SIZE байт буфера (const assert).
    unsafe { core::ptr::write_unaligned(buf.as_mut_ptr() as *mut DumpHeader, h) };
    let sum = fnv1a(&buf[..h.size as usize]);
    h.checksum = sum;
    // SAFETY: см. выше.
    unsafe { core::ptr::write_unaligned(buf.as_mut_ptr() as *mut DumpHeader, h) };
}

pub(super) fn kind_name(h: &DumpHeader) -> &'static str {
    match h.kind {
        KIND_PANIC => "kernel panic",
        KIND_EXCEPTION => "CPU exception",
        _ => "unknown",
    }
}

fn text_of(bytes: &[u8], len: u32) -> String {
    let n = (len as usize).min(bytes.len());
    String::from_utf8_lossy(&bytes[..n]).into_owned()
}

/// Убирает ANSI-последовательности (журнал хранится как ушёл в serial).
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                chars.next();
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn hex_line(out: &mut Vec<String>, addr: u64, bytes: &[u8]) {
    let mut line = format!("    {:#018x}:", addr);
    for b in bytes {
        let _ = write!(line, " {:02x}", b);
    }
    out.push(line);
}

fn timestamp(value: u64) -> String {
    let Some(date) = crate::rtc::DateTime::unpack(value) else { return String::from("unknown") };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", date.year, date.month, date.day,
            date.hour, date.minute, date.second)
}

pub(super) fn render<'a>(
    data: &[u8], current: u64, lookup: impl Fn(u64) -> Option<(&'a str, u64)>,
    exception_names: &[&str; 32],
) -> Option<Vec<String>> {
    let h = match header_of(data) {
        Ok(header) => header?,
        Err(reason) => return Some(vec![format!("crash dump: {}", reason)]),
    };
    let mut out = Vec::new();
    out.push(format!(
        "crash dump #{}: {} on cpu {} (pid {}) at uptime {} ms, {} bytes, checksum OK",
        h.seq,
        kind_name(&h),
        h.cpu,
        h.pid,
        h.uptime_ms,
        h.size,
    ));
    out.push(format!("  booted {} (RTC); other CPUs halted: {}/{}", timestamp(h.boot_rtc), h.halted, h.halt_targets));
    out.push(format!("  crash time: {} (RTC)", timestamp(h.crash_rtc)));
    let names = h.build_id != 0 && h.build_id == current;
    if h.build_id == 0 || current == 0 {
        out.push(format!("  WARNING: unknown build-id (dump {:016x}, running {:016x}); addresses only", h.build_id, current));
    } else if !names {
        out.push(format!("  WARNING: build-id mismatch (dump {:016x}, running {:016x}); addresses only", h.build_id, current));
    } else {
        out.push(format!("  build-id: {:016x} (match)", current));
    }
    out.push(format!("  message: {}", text_of(&h.msg, h.msg_len)));
    if h.loc_len > 0 {
        out.push(format!("  location: {}", text_of(&h.loc, h.loc_len)));
    }
    if h.kind == KIND_EXCEPTION {
        out.push(format!("  vector {} ({}), error code {:#x}", h.vector, exception_names[(h.vector as usize).min(31)], h.error_code));
    }
    let shown: &[usize] = if h.regs_valid != 0 { &[16, 7, 6, 0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 17] } else { &[16, 7, 6] };
    for chunk in shown.chunks(3) {
        let mut line = String::from(" ");
        for &i in chunk {
            let _ = write!(line, " {:<6} {:#018x}", REG_NAMES[i], h.regs[i]);
        }
        out.push(line);
    }
    out.push(format!("  CR0 {:#x}  CR2 {:#x}  CR3 {:#x}  CR4 {:#x}", h.cr[0], h.cr[1], h.cr[2], h.cr[3]));
    let frames = (h.frames as usize).min(MAX_FRAMES);
    out.push(format!("  backtrace ({} frames):", frames));
    for (i, ret) in h.backtrace[..frames].iter().enumerate() {
        // Кадр #0 — сам RIP, остальные — адреса возврата (имя по addr - 1).
        let probe = if i == 0 { *ret } else { ret.wrapping_sub(1) };
        match if names { lookup(probe) } else { None } {
            Some((name, off)) => {
                out.push(format!("    #{:<2} {:#018x} {}+{:#x}", i, ret, name, off + u64::from(i != 0)))
            }
            None => out.push(format!("    #{:<2} {:#018x}", i, ret)),
        }
    }
    let section = |off: u32, len: u32| -> &[u8] {
        let (o, l) = (off as usize, len as usize);
        data.get(o..o + l).unwrap_or(&[])
    };
    let stack = section(h.stack_off, h.stack_len);
    out.push(format!("  stack at {:#x}: {} bytes saved (first 64 shown)", h.stack_addr, stack.len()));
    for (i, row) in stack.chunks(16).take(4).enumerate() {
        hex_line(&mut out, h.stack_addr.wrapping_add(i as u64 * 16), row);
    }
    let code = section(h.code_off, h.code_len);
    out.push(format!("  code at RIP-{}: {} bytes saved (RIP row shown)", CODE_BEFORE, code.len()));
    if let Some(row) = code.get(CODE_BEFORE as usize..(CODE_BEFORE as usize + 16).min(code.len())) {
        hex_line(&mut out, h.code_addr.wrapping_add(CODE_BEFORE), row);
    }
    let log = strip_ansi(&String::from_utf8_lossy(section(h.log_off, h.log_len)));
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = &lines[lines.len().saturating_sub(12)..];
    out.push(format!("  console tail ({} bytes saved, last {} lines):", h.log_len, tail.len()));
    for line in tail {
        out.push(format!("    | {}", line));
    }
    Some(out)
}
