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
mod format;
use format::*;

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

/// Резервирует `/crash.dmp` и запоминает LBA его секторов (нормальный контекст).
/// Возвращает строку для журнала загрузки.
pub fn init(boot: crate::rtc::DateTime) -> Result<String, String> {
    if !crate::hardware_shell::devices_allowed() { return Err(String::from("crashdump disabled in diskless hardware profile")); }
    BOOT_RTC.store(boot.pack(), Ordering::Relaxed);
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
    let previous = header_of(&data).ok().flatten();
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
    if !crate::hardware_shell::devices_allowed() { return; }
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
        crash_rtc: stopped.crash_rtc,
        build_id: crate::kallsyms::build_id(),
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

    encode(buf, h);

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

pub fn describe() -> Result<Option<Vec<String>>, i64> {
    let data = vfs::read_all("/", DUMP_PATH)?;
    Ok(render(&data, crate::kallsyms::build_id(), crate::kallsyms::lookup, &EXCEPTION_NAMES))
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
