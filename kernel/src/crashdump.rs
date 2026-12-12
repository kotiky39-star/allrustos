//! WP3.3: crash dump — сохранение состояния ядра на диск при панике.
//!
//! Как kdump/дампы Windows, запись идёт МИМО файловой системы: при загрузке
//! ([`init`]) резервируется файл `/crash.dmp` фиксированного размера и
//! вычисляются LBA всех его секторов. При панике или фатальном исключении
//! ядра ([`save_panic`], [`save_exception`]):
//! 1. остальные CPU навсегда останавливаются (`smp::halt_others`);
//! 2. замки дисковых драйверов принудительно освобождаются (их владелец мёртв
//!    или остановлен), замок тома FAT не нужен вовсе;
//! 3. дамп собирается в статическом буфере (без кучи), пишется сырыми
//!    секторами по заранее известным LBA опросным драйвером (AHCI/ATA) и
//!    сбрасывается из кэша диска (FLUSH CACHE EXT).
//!
//! После перезагрузки `dumpcat` читает `/crash.dmp` обычным путём VFS.
//!
//! Формат (little-endian): [`DumpHeader`] в первых 1024 байтах, затем секции
//! (смещения и длины — в заголовке): стек от RSP, код вокруг RIP, хвост
//! журнала консоли (кольцевой буфер [`klog_append`]). Контрольная сумма —
//! FNV-1a по всем `size` байтам с обнулённым полем `checksum`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::mem::size_of;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use fat::BlockDevice;

use crate::arch::exceptions::{self, EXCEPTION_NAMES};
use crate::arch::idt::TrapFrame;
use crate::arch::cpu;
use crate::sync::StaticCell;
use crate::vfs;

/// Файл дампа.
pub const DUMP_PATH: &str = "/crash.dmp";
const SECTOR: usize = 512;
const DUMP_SECTORS: usize = 128;
/// Размер зарезервированного файла (64 КиБ).
const DUMP_SIZE: usize = DUMP_SECTORS * SECTOR;
const MAGIC: [u8; 8] = *b"COSDUMP1";
const VERSION: u32 = 1;
const HEADER_SIZE: usize = 1024;
const MAX_FRAMES: usize = 24;
const STACK_BYTES: usize = 8192;
const CODE_BEFORE: u64 = 64;
const CODE_BYTES: usize = 256;
/// Кольцевой буфер журнала и сколько его хвоста попадает в дамп.
const KLOG_SIZE: usize = 16384;
const LOG_BYTES: usize = 16384;

const KIND_PANIC: u32 = 1;
const KIND_EXCEPTION: u32 = 2;

/// Заголовок дампа (POD, читается и пишется побайтно).
#[repr(C)]
#[derive(Clone, Copy)]
struct DumpHeader {
    magic: [u8; 8],
    version: u32,
    /// Занято байт (заголовок + секции).
    size: u32,
    /// Номер дампа (растёт от дампа к дампу).
    seq: u32,
    kind: u32,
    vector: u32,
    cpu: u32,
    pid: u32,
    frames: u32,
    error_code: u64,
    uptime_ms: u64,
    /// RTC в момент загрузки: (год << 40) | (месяц << 32) | (день << 24) | (ч << 16) | (мин << 8) | сек.
    boot_rtc: u64,
    /// 1 — все регистры из кадра исключения; 0 — паника (только RIP/RSP/RBP).
    regs_valid: u32,
    /// CPU, остановленные перед записью / сколько было.
    halted: u32,
    halt_targets: u32,
    msg_len: u32,
    loc_len: u32,
    stack_len: u32,
    stack_off: u32,
    code_len: u32,
    code_off: u32,
    log_len: u32,
    log_off: u32,
    checksum: u32,
    /// rax rbx rcx rdx rsi rdi rbp rsp r8..r15 rip rflags cs ss.
    regs: [u64; 20],
    /// CR0, CR2, CR3, CR4.
    cr: [u64; 4],
    backtrace: [u64; MAX_FRAMES],
    stack_addr: u64,
    code_addr: u64,
    msg: [u8; 256],
    loc: [u8; 128],
}

const _: () = assert!(size_of::<DumpHeader>() <= HEADER_SIZE);
const _: () = assert!(HEADER_SIZE + STACK_BYTES + CODE_BYTES + LOG_BYTES <= DUMP_SIZE);

const REG_NAMES: [&str; 20] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
    "RIP", "RFLAGS", "CS", "SS",
];

// ─── Кольцевой буфер журнала ────────────────────────────────────────────────

static KLOG: StaticCell<[u8; KLOG_SIZE]> = StaticCell::new([0; KLOG_SIZE]);
/// Всего байт записано в журнал (позиция = KLOG_POS % KLOG_SIZE).
static KLOG_POS: AtomicU64 = AtomicU64::new(0);

/// Дописывает байты журнала. Вызывается под замком serial (один писатель).
pub fn klog_append(bytes: &[u8]) {
    let mut pos = KLOG_POS.load(Ordering::Relaxed);
    let log = KLOG.get() as *mut u8;
    for &b in bytes {
        // SAFETY: индекс < KLOG_SIZE; писатели сериализованы замком serial.
        unsafe { log.add((pos % KLOG_SIZE as u64) as usize).write_volatile(b) };
        pos += 1;
    }
    KLOG_POS.store(pos, Ordering::Release);
}

/// Копирует последние `out.len()` (или меньше) байт журнала; возвращает число байт.
fn klog_tail(out: &mut [u8]) -> usize {
    let pos = KLOG_POS.load(Ordering::Acquire);
    let n = (out.len() as u64).min(pos).min(KLOG_SIZE as u64) as usize;
    let log = KLOG.get() as *const u8;
    for (i, slot) in out[..n].iter_mut().enumerate() {
        let at = (pos - n as u64 + i as u64) % KLOG_SIZE as u64;
        // SAFETY: индекс < KLOG_SIZE; читаем без замка — на пути паники
        // остальные CPU остановлены, рваная строка журнала допустима.
        *slot = unsafe { log.add(at as usize).read_volatile() };
    }
    n
}

// ─── Резерв на диске ────────────────────────────────────────────────────────

static READY: AtomicBool = AtomicBool::new(false);
static LBAS: [AtomicU64; DUMP_SECTORS] = [const { AtomicU64::new(0) }; DUMP_SECTORS];
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);
static BOOT_RTC: AtomicU64 = AtomicU64::new(0);
/// Дамп пишется ровно один раз (паника на двух CPU, паника внутри записи).
static DUMPING: AtomicBool = AtomicBool::new(false);
/// Буфер дампа в .bss: на пути паники куча недоступна.
static BUF: StaticCell<[u8; DUMP_SIZE]> = StaticCell::new([0; DUMP_SIZE]);

fn header_of(data: &[u8]) -> Option<DumpHeader> {
    if data.len() < size_of::<DumpHeader>() || data[..8] != MAGIC {
        return None;
    }
    // SAFETY: длина проверена; DumpHeader — POD из целых чисел.
    Some(unsafe { core::ptr::read_unaligned(data.as_ptr() as *const DumpHeader) })
}

/// Резервирует `/crash.dmp` и запоминает LBA его секторов (нормальный контекст).
/// Возвращает строку для журнала загрузки.
pub fn init() -> Result<String, String> {
    let t = crate::rtc::now();
    BOOT_RTC.store(
        (u64::from(t.year) << 40)
            | (u64::from(t.month) << 32)
            | (u64::from(t.day) << 24)
            | (u64::from(t.hour) << 16)
            | (u64::from(t.minute) << 8)
            | u64::from(t.second),
        Ordering::Relaxed,
    );
    let err = |what: &str, e: i64| format!("crashdump: {}: {}", what, abi::sys::errno::describe(e));
    // Файл создаётся один раз; существующий дамп при загрузке НЕ затирается.
    if vfs::stat("/", DUMP_PATH).map(|e| e.size as usize) != Ok(DUMP_SIZE) {
        vfs::write_file("/", DUMP_PATH, &vec![0u8; DUMP_SIZE], false).map_err(|e| err("cannot create", e))?;
    }
    let lbas = vfs::file_sectors("/", DUMP_PATH).map_err(|e| err("cannot map sectors", e))?;
    if lbas.len() < DUMP_SECTORS || vfs::raw_disk().is_none() {
        return Err(String::from("crashdump: dump file is too short or no raw disk"));
    }
    for (slot, lba) in LBAS.iter().zip(&lbas) {
        slot.store(*lba, Ordering::Relaxed);
    }
    let data = vfs::read_all("/", DUMP_PATH).map_err(|e| err("cannot read", e))?;
    let previous = header_of(&data);
    NEXT_SEQ.store(previous.map_or(1, |h| h.seq.wrapping_add(1)), Ordering::Relaxed);
    READY.store(true, Ordering::Release);
    let contiguous = lbas.windows(2).all(|w| w[1] == w[0] + 1);
    let mut text = format!(
        "crashdump: {} reserved: {} sectors (LBA {:#x}..{:#x}{})",
        DUMP_PATH,
        DUMP_SECTORS,
        lbas[0],
        lbas[DUMP_SECTORS - 1],
        if contiguous { ", contiguous" } else { ", fragmented" }
    );
    if let Some(h) = previous {
        let _ = write!(text, "; previous crash dump #{} found ({}): run 'dumpcat'", h.seq, kind_name(&h));
    }
    Ok(text)
}

// ─── Запись при панике ──────────────────────────────────────────────────────

/// Строковый писатель в фиксированный буфер (без кучи; лишнее обрезается).
struct FixedWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for FixedWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

fn fixed_text(dst: &mut [u8], args: fmt::Arguments) -> u32 {
    let mut w = FixedWriter { buf: dst, len: 0 };
    let _ = w.write_fmt(args);
    w.len as u32
}

/// Копирует `len` байт памяти ядра с `addr` (неотображённые страницы — нули).
fn copy_memory(dst: &mut [u8], addr: u64) -> usize {
    for (i, slot) in dst.iter_mut().enumerate() {
        let a = addr.wrapping_add(i as u64);
        if (i == 0 || a & 0xFFF == 0) && !exceptions::is_mapped(a) {
            // Остаток не копируем: секция обрывается на первой дыре.
            return i;
        }
        // SAFETY: страница адреса проверена is_mapped (на её первом байте или
        // при входе в секцию); читаем один байт.
        *slot = unsafe { core::ptr::read_volatile(a as *const u8) };
    }
    dst.len()
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Регистры в порядке [`REG_NAMES`].
fn regs_of(f: &TrapFrame) -> [u64; 20] {
    [
        f.rax, f.rbx, f.rcx, f.rdx, f.rsi, f.rdi, f.rbp, f.rsp, f.r8, f.r9, f.r10, f.r11, f.r12, f.r13, f.r14, f.r15,
        f.rip, f.rflags, f.cs, f.ss,
    ]
}

/// Паника ядра: регистры текущего места (RIP/RSP/RBP), сообщение и место.
pub fn save_panic(info: &PanicInfo, stopped: crate::smp::CrashStop) {
    let (rip, rsp): (u64, u64);
    // SAFETY: чтение RIP (lea) и RSP без побочных эффектов.
    unsafe {
        core::arch::asm!("lea {}, [rip]", out(reg) rip, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
    }
    let rbp = cpu::read_rbp();
    let mut regs = [0u64; 20];
    regs[6] = rbp;
    regs[7] = rsp;
    regs[16] = rip;
    save(stopped, KIND_PANIC, 0, 0, regs, false, |msg, loc| {
        let m = fixed_text(msg, format_args!("{}", info.message()));
        let l = match info.location() {
            Some(at) => fixed_text(loc, format_args!("{}:{}:{}", at.file(), at.line(), at.column())),
            None => 0,
        };
        (m, l)
    });
}

/// Фатальное исключение в ядре: полный кадр регистров.
pub fn save_exception(frame: &TrapFrame, stopped: crate::smp::CrashStop) {
    let vector = frame.vector as usize;
    save(stopped, KIND_EXCEPTION, vector as u32, frame.error_code, regs_of(frame), true, |msg, _| {
        let m = if vector == 14 {
            fixed_text(msg, format_args!("#{} {}, CR2 {:#x}", vector, EXCEPTION_NAMES[vector], cpu::read_cr2()))
        } else {
            fixed_text(msg, format_args!("#{} {}", vector, EXCEPTION_NAMES[vector.min(31)]))
        };
        (m, 0)
    });
}

/// Сборка и запись дампа. Никаких замков, кроме принудительно освобождённых,
/// и никакой кучи.
fn save(
    stopped: crate::smp::CrashStop,
    kind: u32,
    vector: u32,
    error_code: u64,
    regs: [u64; 20],
    regs_valid: bool,
    text: impl FnOnce(&mut [u8], &mut [u8]) -> (u32, u32),
) {
    if DUMPING.swap(true, Ordering::AcqRel) {
        return;
    }
    if !READY.load(Ordering::Acquire) {
        crate::println!("crash dump: not saved (no dump file reserved)");
        return;
    }
    let Some(mut disk) = vfs::raw_disk() else { return };
    if stopped.observed_masked_sample {
        crate::println!("crash NMI: parked test peer with IF=0");
    }
    let (halted, halt_targets) = (stopped.acknowledged, stopped.targets);
    // SAFETY: все другие CPU подтвердили остановку вне IRQ-off критических секций;
    // инициатор в свой прерванный код также не вернётся.
    unsafe {
        crate::ahci::force_unlock_io();
        crate::ata::force_unlock_io();
    }
    // SAFETY: DUMPING гарантирует единственного писателя буфера.
    let buf = unsafe { &mut *BUF.get() };
    buf.fill(0);

    let mut h = DumpHeader {
        magic: MAGIC,
        version: VERSION,
        size: 0,
        seq: NEXT_SEQ.load(Ordering::Relaxed),
        kind,
        vector,
        cpu: crate::interrupts::apic::id(),
        pid: crate::scheduler::current_pid(),
        frames: 0,
        error_code,
        uptime_ms: crate::time::uptime_ms(),
        boot_rtc: BOOT_RTC.load(Ordering::Relaxed),
        regs_valid: u32::from(regs_valid),
        halted,
        halt_targets,
        msg_len: 0,
        loc_len: 0,
        stack_len: 0,
        stack_off: 0,
        code_len: 0,
        code_off: 0,
        log_len: 0,
        log_off: 0,
        checksum: 0,
        regs,
        cr: [cpu::read_cr0(), cpu::read_cr2(), cpu::read_cr3(), cpu::read_cr4()],
        backtrace: [0; MAX_FRAMES],
        stack_addr: regs[7],
        code_addr: regs[16].wrapping_sub(CODE_BEFORE),
        msg: [0; 256],
        loc: [0; 128],
    };
    let (m, l) = text(&mut h.msg, &mut h.loc);
    h.msg_len = m;
    h.loc_len = l;
    // Кадр #0 — сам RIP, далее цепочка RBP.
    h.backtrace[0] = regs[16];
    h.frames = 1 + exceptions::collect_backtrace(regs[6], &mut h.backtrace[1..]) as u32;

    let mut off = HEADER_SIZE;
    h.stack_off = off as u32;
    h.stack_len = copy_memory(&mut buf[off..off + STACK_BYTES], h.stack_addr) as u32;
    off += h.stack_len as usize;
    h.code_off = off as u32;
    h.code_len = copy_memory(&mut buf[off..off + CODE_BYTES], h.code_addr) as u32;
    off += h.code_len as usize;
    h.log_off = off as u32;
    h.log_len = klog_tail(&mut buf[off..off + LOG_BYTES]) as u32;
    off += h.log_len as usize;
    h.size = off as u32;

    // SAFETY: заголовок помещается в первые HEADER_SIZE байт буфера (const assert).
    unsafe { core::ptr::write_unaligned(buf.as_mut_ptr() as *mut DumpHeader, h) };
    let sum = fnv1a(&buf[..off]);
    h.checksum = sum;
    // SAFETY: см. выше.
    unsafe { core::ptr::write_unaligned(buf.as_mut_ptr() as *mut DumpHeader, h) };

    let sectors = off.div_ceil(SECTOR);
    let mut written = 0;
    for i in 0..sectors {
        let lba = LBAS[i].load(Ordering::Relaxed);
        let sector: &[u8; SECTOR] = buf[i * SECTOR..(i + 1) * SECTOR].try_into().expect("sector slice");
        if disk.write_sector(lba, sector).is_err() {
            break;
        }
        written += 1;
    }
    let flushed = match disk {
        vfs::Disk::Ahci(_) => crate::ahci::flush_cache(),
        // WP6.3: virtio-blk сбрасывает кэш через FLUSH (если возможность согласована).
        vfs::Disk::Virtio(_) => crate::virtio::flush(),
        // WP6.4: NVMe сбрасывает кэш командой FLUSH.
        vfs::Disk::Nvme(_) => crate::nvme::flush(),
        // ATA PIO сбрасывает кэш после каждой записи сектора.
        vfs::Disk::Ata(_) => true,
    };
    if written == sectors {
        crate::println!(
            "crash dump: saved #{} to {} ({} bytes, {} sectors, flush {}, {}/{} other CPU(s) halted)",
            h.seq,
            DUMP_PATH,
            off,
            sectors,
            if flushed { "ok" } else { "FAILED" },
            halted,
            halt_targets
        );
    } else {
        crate::println!("crash dump: write failed after {} of {} sectors", written, sectors);
    }
}

// ─── Чтение (dumpcat) ───────────────────────────────────────────────────────

fn kind_name(h: &DumpHeader) -> &'static str {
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

/// `dumpcat`: человекочитаемое содержимое дампа (None — дампа нет).
pub fn describe() -> Result<Option<Vec<String>>, i64> {
    let data = vfs::read_all("/", DUMP_PATH)?;
    let Some(h) = header_of(&data) else { return Ok(None) };
    let size = (h.size as usize).min(data.len());
    let mut copy = data[..size].to_vec();
    // Контрольная сумма считалась с нулевым полем checksum.
    let at = core::mem::offset_of!(DumpHeader, checksum);
    copy[at..at + 4].fill(0);
    let ok = fnv1a(&copy) == h.checksum;
    let rtc = h.boot_rtc;
    let mut out = Vec::new();
    out.push(format!(
        "crash dump #{}: {} on cpu {} (pid {}) at uptime {} ms, {} bytes, checksum {}",
        h.seq,
        kind_name(&h),
        h.cpu,
        h.pid,
        h.uptime_ms,
        h.size,
        if ok { "OK" } else { "MISMATCH" }
    ));
    out.push(format!(
        "  booted {:04}-{:02}-{:02} {:02}:{:02}:{:02} (RTC); other CPUs halted: {}/{}",
        rtc >> 40,
        (rtc >> 32) & 0xFF,
        (rtc >> 24) & 0xFF,
        (rtc >> 16) & 0xFF,
        (rtc >> 8) & 0xFF,
        rtc & 0xFF,
        h.halted,
        h.halt_targets
    ));
    out.push(format!("  message: {}", text_of(&h.msg, h.msg_len)));
    if h.loc_len > 0 {
        out.push(format!("  location: {}", text_of(&h.loc, h.loc_len)));
    }
    if h.kind == KIND_EXCEPTION {
        out.push(format!("  vector {} ({}), error code {:#x}", h.vector, EXCEPTION_NAMES[(h.vector as usize).min(31)], h.error_code));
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
    out.push(format!("  backtrace ({} frames; names from the running kernel's kallsyms):", frames));
    for (i, ret) in h.backtrace[..frames].iter().enumerate() {
        // Кадр #0 — сам RIP, остальные — адреса возврата (имя по addr - 1).
        let probe = if i == 0 { *ret } else { ret.wrapping_sub(1) };
        match crate::kallsyms::lookup(probe) {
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
        hex_line(&mut out, h.stack_addr + i as u64 * 16, row);
    }
    let code = section(h.code_off, h.code_len);
    out.push(format!("  code at RIP-{}: {} bytes saved (RIP row shown)", CODE_BEFORE, code.len()));
    if let Some(row) = code.get(CODE_BEFORE as usize..(CODE_BEFORE as usize + 16).min(code.len())) {
        hex_line(&mut out, h.code_addr + CODE_BEFORE, row);
    }
    let log = strip_ansi(&String::from_utf8_lossy(section(h.log_off, h.log_len)));
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = &lines[lines.len().saturating_sub(12)..];
    out.push(format!("  console tail ({} bytes saved, last {} lines):", h.log_len, tail.len()));
    for line in tail {
        out.push(format!("    | {}", line));
    }
    Ok(Some(out))
}

/// `dumpcat clear`: затирает заголовок (файл и резерв секторов остаются).
pub fn clear() -> Result<(), i64> {
    let mut file = vfs::open("/", DUMP_PATH, abi::sys::open_flags::O_WRONLY)?;
    let zero = [0u8; HEADER_SIZE];
    let mut done = 0;
    while done < zero.len() {
        done += vfs::write(&mut file, &zero[done..])?;
    }
    Ok(())
}
