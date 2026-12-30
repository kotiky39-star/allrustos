//! WP3.3/WP9.8a: crash dump — состояние ядра и образ RAM на диск при панике.
//!
//! Как kdump/дампы Windows, запись идёт МИМО файловой системы: при загрузке
//! ([`init`]) резервируется файл `/crash.dmp` фиксированного размера
//! (резерв-кап 32 МиБ в текущем образе, не размер RAM — гарантия «резерв =
//! RAM» это WP9.8b), вычисляются LBA его секторов (раны непрерывных секторов)
//! и снимается снимок карты памяти UEFI: регионы `is_ram` внутри HHDM,
//! слитые и выровненные по страницам. На пути паники карта не парсится.
//! При панике или фатальном исключении ядра ([`save_panic`],
//! [`save_exception`]):
//! 1. остальные CPU навсегда останавливаются (`smp::halt_others`);
//! 2. замки дисковых драйверов принудительно освобождаются (их владелец мёртв
//!    или остановлен), замок тома FAT не нужен вовсе;
//! 3. первый сектор резерва затирается (оборванная запись не валидна), затем
//!    потоковым писателем секторов пишутся секции стек/код/журнал, таблица
//!    регионов, чанки RAM (страница = чанк; нулевые пропускаются, остальные
//!    RLE/raw) и индекс чанков; checksum потока считается инкрементно;
//! 4. заголовок v3 пишется последним, диск сбрасывается из кэша (FLUSH).
//!
//! При переполнении резерва-капа запись обрывается честно: флаг truncation и
//! первый несохранённый phys в заголовке. После перезагрузки `dumpcat`
//! читает заголовок и секции, `dumpcat mem <phys> [длина]` — страницы RAM
//! по индексу (с проверкой FNV чанка). Дамп содержит сырую RAM, включая
//! возможные секреты процессов: dumpcat предупреждает об этом.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use fat::BlockDevice;

use crate::arch::cpu;
use crate::arch::exceptions::{self, EXCEPTION_NAMES};
use crate::arch::idt::TrapFrame;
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

// ─── Резерв на диске и снимок карты памяти ──────────────────────────────────

static READY: AtomicBool = AtomicBool::new(false);
/// Рана непрерывных секторов резерва: (первый LBA, число секторов).
#[derive(Clone, Copy)]
struct Run {
    lba: u64,
    sectors: u32,
}
const MAX_RUNS: usize = 512;
static RUNS: StaticCell<[Run; MAX_RUNS]> = StaticCell::new([Run { lba: 0, sectors: 0 }; MAX_RUNS]);
static RUN_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Секторов резерва реально покрыто ранами (<= DUMP_SECTORS).
static RESERVE_SECTORS: AtomicUsize = AtomicUsize::new(0);
static NEXT_SEQ: AtomicU32 = AtomicU32::new(1);
static BOOT_RTC: AtomicU64 = AtomicU64::new(0);
/// Дамп пишется ровно один раз (паника на двух CPU, паника внутри записи).
static DUMPING: AtomicBool = AtomicBool::new(false);
/// Статика секций (заголовок+стек+код+журнал) в .bss: на пути паники кучи нет.
static BUF: StaticCell<[u8; 32768]> = StaticCell::new([0; 32768]);
/// Снимок регионов RAM при init (is_ram внутри HHDM, слитые, по страницам).
static REGIONS: StaticCell<[MemRegion; MAX_REGIONS]> =
    StaticCell::new([MemRegion { start: 0, len: 0, ty: 0, pad: 0 }; MAX_REGIONS]);
static REGION_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Вся RAM по карте (байт) и флаг, что регионов оказалось больше потолка.
static RAM_TOTAL: AtomicU64 = AtomicU64::new(0);
static REGIONS_TRUNCATED: AtomicBool = AtomicBool::new(false);
/// Индекс чанков собирается здесь и пишется в конце потока.
static INDEX: StaticCell<[ChunkEntry; MAX_CHUNKS]> =
    StaticCell::new([ChunkEntry { page: 0, off: 0, len: 0, kind: 0, pad: 0, fnv: 0 }; MAX_CHUNKS]);
/// Буферы секции диагностики v4 (15.5 строка 11): кучи на пути паники нет.
const EMPTY_CPU: CpuRecord = CpuRecord {
    slot: 0, pid: PID_UNKNOWN, method: CPU_INITIATOR, frames: 0,
    rip: 0, rsp: 0, rbp: 0, rflags: 0, backtrace: [0; CPU_FRAMES],
};
static DIAG_CPUS: StaticCell<[CpuRecord; MAX_DIAG_CPUS]> = StaticCell::new([EMPTY_CPU; MAX_DIAG_CPUS]);
static DIAG_TASKS: StaticCell<[TaskRecord; MAX_DIAG_TASKS]> =
    StaticCell::new([TaskRecord { pid: 0, parent: 0, uid: 0, gid: 0, state: 0, home_cpu: 0, name: [0; 32] }; MAX_DIAG_TASKS]);
static DIAG_MODULES: StaticCell<[ModuleRecord; MAX_DIAG_MODULES]> =
    StaticCell::new([ModuleRecord { name: [0; 32], base: 0, start: 0, end: 0, image_hash: 0, slot: 0, pad: 0 }; MAX_DIAG_MODULES]);

/// Служебный маркер WP9.8a: страница кучи с магией (leak, живёт до паники).
static MARKER_PHYS: AtomicU64 = AtomicU64::new(0);
pub const MARKER_MAGIC: &str = "QAH-WP98-MARKER";

/// LBA сектора резерва по его индексу в файле.
fn lba_of(sector: usize) -> Option<u64> {
    let count = RUN_COUNT.load(Ordering::Relaxed);
    // SAFETY: раны записаны в init до READY и дальше не меняются.
    let runs = unsafe { &*RUNS.get() };
    let mut at = sector;
    for run in &runs[..count] {
        if at < run.sectors as usize {
            return Some(run.lba + at as u64);
        }
        at -= run.sectors as usize;
    }
    None
}

/// Снимок карты памяти: только is_ram внутри HHDM, выравнивание внутрь по
/// страницам, сортировка и слияние соседних/перекрывающихся регионов.
fn snapshot_regions() {
    let info = crate::boot_info();
    let hhdm = info.hhdm_size;
    let mut found: Vec<MemRegion> = Vec::new();
    for d in crate::memory::memory_map(info) {
        if !abi::boot::efi_memory_type::is_ram(d.ty) {
            continue;
        }
        let start = d.physical_start;
        let end = start.saturating_add(d.number_of_pages.saturating_mul(CHUNK_PAGE)).min(hhdm);
        let start = start.div_ceil(CHUNK_PAGE) * CHUNK_PAGE;
        let end = end / CHUNK_PAGE * CHUNK_PAGE;
        if end <= start {
            continue;
        }
        found.push(MemRegion { start, len: end - start, ty: d.ty, pad: 0 });
    }
    found.sort_by_key(|r| r.start);
    let mut merged: Vec<MemRegion> = Vec::new();
    for r in found {
        match merged.last_mut() {
            Some(last) if r.start <= last.start + last.len => {
                let end = (last.start + last.len).max(r.start + r.len);
                last.len = end - last.start;
            }
            _ => merged.push(r),
        }
    }
    // Итог — по слитым регионам (перекрытия не двоятся); хвост сверх
    // потолка таблицы в total входит, в снимок — нет (флаг truncation).
    RAM_TOTAL.store(merged.iter().map(|r| r.len).sum(), Ordering::Relaxed);
    REGIONS_TRUNCATED.store(merged.len() > MAX_REGIONS, Ordering::Relaxed);
    let keep = merged.len().min(MAX_REGIONS);
    // SAFETY: init выполняется один раз до READY; читатель — путь паники.
    let regions = unsafe { &mut *REGIONS.get() };
    regions[..keep].copy_from_slice(&merged[..keep]);
    REGION_COUNT.store(keep, Ordering::Relaxed);
}

/// Читает диапазон файла дампа через VFS (нормальный контекст).
fn read_range(off: u64, len: usize) -> Result<Vec<u8>, i64> {
    let mut file = vfs::open("/", DUMP_PATH, abi::sys::open_flags::O_RDONLY)?;
    vfs::seek(&mut file, off as i64, abi::sys::seek::SEEK_SET)?;
    let mut data = alloc::vec![0u8; len];
    let mut done = 0;
    while done < len {
        let n = vfs::read(&mut file, &mut data[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    data.truncate(done);
    Ok(data)
}

/// Резервирует `/crash.dmp`, запоминает раны LBA и снимок регионов RAM
/// (нормальный контекст). Возвращает строку для журнала загрузки.
pub fn init(boot: crate::rtc::DateTime) -> Result<String, String> {
    BOOT_RTC.store(boot.pack(), Ordering::Relaxed);
    snapshot_regions();
    let err = |what: &str, e: i64| format!("crashdump: {}: {}", what, abi::sys::errno::describe(e));
    // Файл создаётся один раз; существующий дамп при загрузке НЕ затирается.
    // Новый резерв: кластеры выделяются без записи данных (preallocate),
    // затем секторы затираются напрямую по LBA пачками — запись 32 МиБ нулей
    // через FAT на первой загрузке в TCG занимала десятки секунд.
    let fresh = vfs::stat("/", DUMP_PATH).map(|e| e.size as usize) != Ok(DUMP_SIZE);
    if fresh {
        vfs::reserve_file("/", DUMP_PATH, DUMP_SIZE as u32).map_err(|e| err("cannot create", e))?;
    }
    let lbas = vfs::file_sectors("/", DUMP_PATH).map_err(|e| err("cannot map sectors", e))?;
    if lbas.len() < DUMP_SECTORS || vfs::raw_disk().is_none() {
        return Err(String::from("crashdump: dump file is too short or no raw disk"));
    }
    // Сжимаем LBA в раны; если ран больше потолка — резерв честно урезается
    // до покрытого префикса (дамп отметит truncation).
    let mut runs: Vec<Run> = Vec::new();
    for &lba in &lbas[..DUMP_SECTORS] {
        match runs.last_mut() {
            Some(run) if run.lba + u64::from(run.sectors) == lba => run.sectors += 1,
            _ => runs.push(Run { lba, sectors: 1 }),
        }
    }
    let fragmented = runs.len() > 1;
    let keep = runs.len().min(MAX_RUNS);
    // SAFETY: init один раз до READY; читатель — путь паники после остановки CPU.
    let slots = unsafe { &mut *RUNS.get() };
    slots[..keep].copy_from_slice(&runs[..keep]);
    RUN_COUNT.store(keep, Ordering::Relaxed);
    let covered: usize = runs[..keep].iter().map(|r| r.sectors as usize).sum();
    RESERVE_SECTORS.store(covered, Ordering::Relaxed);
    if fresh {
        // Затираем резерв напрямую (содержимое preallocate не определено, а
        // чужие данные удалённых файлов в резерве оставаться не должны) и
        // выбрасываем кэш тома по этим секторам.
        let mut disk = vfs::raw_disk().expect("raw disk checked above");
        let zero = [0u8; 65536];
        for run in &runs[..keep] {
            let mut done = 0usize;
            while done < run.sectors as usize {
                let batch = (run.sectors as usize - done).min(zero.len() / SECTOR);
                disk.write_sectors(run.lba + done as u64, &zero[..batch * SECTOR])
                    .map_err(|_| err("cannot zero reserve", abi::sys::errno::EIO))?;
                done += batch;
            }
            vfs::invalidate_disk_range(run.lba, run.sectors as usize)
                .map_err(|e| err("cannot invalidate cache", e))?;
        }
    }
    // Предыдущий дамп: нужен только заголовок, весь резерв не перечитываем.
    let head = read_range(0, HEADER_SIZE).map_err(|e| err("cannot read", e))?;
    let previous = header_of(&head).ok().flatten();
    NEXT_SEQ.store(previous.map_or(1, |h| h.seq.wrapping_add(1)), Ordering::Relaxed);
    READY.store(true, Ordering::Release);
    let mut text = format!(
        "crashdump: {} reserved: {} sectors (LBA {:#x}..{:#x}{}); RAM regions {} ({} MiB)",
        DUMP_PATH,
        covered,
        lbas[0],
        lbas[covered - 1],
        if fragmented { ", fragmented" } else { ", contiguous" },
        REGION_COUNT.load(Ordering::Relaxed),
        RAM_TOTAL.load(Ordering::Relaxed) / (1024 * 1024)
    );
    if let Some(h) = previous {
        let _ = write!(text, "; previous crash dump #{} found ({}): run 'dumpcat'", h.seq, kind_name(&h));
    }
    Ok(text)
}

/// Служебный маркер приёмки WP9.8a: страница кучи с магией, возвращает её
/// phys. Страница намеренно утекает и живёт до паники; повторный вызов
/// возвращает тот же адрес.
pub fn arm_marker() -> Result<u64, String> {
    let existing = MARKER_PHYS.load(Ordering::Relaxed);
    if existing != 0 {
        return Ok(existing);
    }
    let layout = alloc::alloc::Layout::from_size_align(CHUNK_PAGE as usize, CHUNK_PAGE as usize)
        .map_err(|_| String::from("bad marker layout"))?;
    // SAFETY: layout валиден; результат проверяем на null; страница утекает
    // намеренно (маркер должен дожить до паники), освобождения не будет.
    let ptr = unsafe { alloc::alloc::alloc(layout) };
    if ptr.is_null() {
        return Err(String::from("out of memory for marker page"));
    }
    // SAFETY: ptr — страница кучи размером CHUNK_PAGE, эксклюзивно наша.
    let page = unsafe { core::slice::from_raw_parts_mut(ptr, CHUNK_PAGE as usize) };
    for (i, b) in page.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    page[..MARKER_MAGIC.len()].copy_from_slice(MARKER_MAGIC.as_bytes());
    page[2048..2048 + MARKER_MAGIC.len()].copy_from_slice(MARKER_MAGIC.as_bytes());
    let (phys, _) = crate::memory::paging::translate(ptr as u64)
        .ok_or_else(|| String::from("marker page is not mapped"))?;
    MARKER_PHYS.store(phys, Ordering::Relaxed);
    Ok(phys)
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

/// Регистры в порядке [`REG_NAMES`] формата.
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

/// Батч-буфер потокового писателя: сектора уходят многосекторными
/// командами (AHCI — до 128 секторов), а не по одному.
static STREAM_BUF: StaticCell<[u8; 65536]> = StaticCell::new([0; 65536]);

/// Потоковый писатель секторов резерва: байты -> сектора по ранам LBA,
/// инкрементная FNV потока. Заголовок (сектора 0..2) пишется отдельно,
/// последним; поток начинается со смещения HEADER_SIZE.
struct StreamWriter<'a> {
    disk: &'a mut vfs::PartitionDisk,
    /// Следующий сектор файла для записи.
    sector: usize,
    /// Байт в батч-буфере (кратно сектору, кроме хвоста перед finish).
    fill: usize,
    /// Байт потока подано (смещение в файле = HEADER_SIZE + pos).
    pos: u64,
    fnv: Fnv,
    failed: bool,
}

impl StreamWriter<'_> {
    fn feed(&mut self, mut data: &[u8]) {
        self.fnv.update(data);
        self.pos += data.len() as u64;
        // SAFETY: DUMPING гарантирует единственного писателя статики дампа.
        let buf = unsafe { &mut *STREAM_BUF.get() };
        while !data.is_empty() {
            let n = (buf.len() - self.fill).min(data.len());
            buf[self.fill..self.fill + n].copy_from_slice(&data[..n]);
            self.fill += n;
            data = &data[n..];
            if self.fill == buf.len() {
                self.flush_full();
            }
        }
    }

    /// Пишет все полные сектора батча, режа по границам ран LBA.
    fn flush_full(&mut self) {
        let sectors = self.fill / SECTOR;
        if sectors == 0 {
            return;
        }
        // SAFETY: см. feed; буфер не пересекается с другими статиками дампа.
        let buf = unsafe { &mut *STREAM_BUF.get() };
        let mut done = 0usize;
        while done < sectors {
            match run_at(self.sector + done) {
                Some((lba, room)) => {
                    let batch = room.min(sectors - done);
                    if !self.failed
                        && self.disk.write_sectors(lba, &buf[done * SECTOR..(done + batch) * SECTOR]).is_err()
                    {
                        self.failed = true;
                    }
                    done += batch;
                }
                None => {
                    self.failed = true;
                    break;
                }
            }
        }
        self.sector += sectors;
        let tail = self.fill - sectors * SECTOR;
        buf.copy_within(sectors * SECTOR..self.fill, 0);
        self.fill = tail;
    }

    /// Дописывает последний неполный сектор (хвост — нули вне `size`).
    fn finish(&mut self) {
        if self.fill % SECTOR != 0 {
            // SAFETY: см. feed.
            let buf = unsafe { &mut *STREAM_BUF.get() };
            let padded = self.fill.div_ceil(SECTOR) * SECTOR;
            buf[self.fill..padded].fill(0);
            self.fill = padded;
        }
        self.flush_full();
    }

    fn file_pos(&self) -> u64 {
        HEADER_SIZE as u64 + self.pos
    }
}

/// Рана, содержащая сектор файла: (LBA этого сектора, секторов до конца раны).
fn run_at(sector: usize) -> Option<(u64, usize)> {
    let count = RUN_COUNT.load(Ordering::Relaxed);
    // SAFETY: раны записаны в init до READY и дальше не меняются.
    let runs = unsafe { &*RUNS.get() };
    let mut at = sector;
    for run in &runs[..count] {
        if at < run.sectors as usize {
            return Some((run.lba + at as u64, run.sectors as usize - at));
        }
        at -= run.sectors as usize;
    }
    None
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
    if vfs::live_ram() {
        crate::println!("crash dump: not saved (live-ram: disk writes denied)");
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
    // SAFETY: DUMPING гарантирует единственного писателя статики дампа.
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
        mem_flags: 0,
        region_count: 0,
        regions_off: 0,
        regions_len: 0,
        mem_data_off: 0,
        mem_data_len: 0,
        index_off: 0,
        index_len: 0,
        chunk_count: 0,
        zero_pages: 0,
        ram_total: RAM_TOTAL.load(Ordering::Relaxed),
        ram_saved: 0,
        first_unsaved: u64::MAX,
        stream_checksum: 0,
        reserved: 0,
        // WP10.3.3: slide этой загрузки — dumpcat после перезагрузки
        // с другим slide переведёт адреса к именам текущей базы.
        kaslr_slide: crate::kaslr::report().slide,
        diag_off: 0,
        diag_len: 0,
        diag_flags: 0,
        cpu_count: 0,
        task_count: 0,
        module_count: 0,
        modsym_off: 0,
        modsym_len: 0,
    };
    let (m, l) = text(&mut h.msg, &mut h.loc);
    h.msg_len = m;
    h.loc_len = l;
    // Кадр #0 — сам RIP, далее цепочка RBP.
    h.backtrace[0] = regs[16];
    h.frames = 1 + exceptions::collect_backtrace(regs[6], &mut h.backtrace[1..]) as u32;

    // Секции в статическом буфере после места заголовка.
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
    // 15.5 строка 10: таблица символов загруженных модулей — dumpcat
    // после перезагрузки символизирует кадры модулей по ней, а не по
    // памяти, которой уже нет. try_lock внутри: при удержанном замке
    // слотов секция пуста, дамп всё равно пишется.
    h.modsym_off = off as u32;
    h.modsym_len = crate::lkm::dump_symbol_table(&mut buf[off..off + MODSYM_BYTES]) as u32;
    off += h.modsym_len as usize;

    // Оборванная запись не должна выглядеть валидным дампом: заголовок
    // затираем первым, настоящий пишем последним.
    let zero_sector = [0u8; SECTOR];
    if let Some(lba) = lba_of(0) {
        let _ = disk.write_sector(lba, &zero_sector);
    }

    let cap = (RESERVE_SECTORS.load(Ordering::Relaxed) * SECTOR) as u64;
    let mut w = StreamWriter {
        disk: &mut disk,
        sector: HEADER_SIZE / SECTOR,
        fill: 0,
        pos: 0,
        fnv: Fnv::new(),
        failed: false,
    };
    w.feed(&buf[HEADER_SIZE..off]);

    // Секция диагностики v4 (15.5 строка 11): кадры всех CPU, задачи,
    // модули. Остальные CPU остановлены и подтвердили кадры до перехода
    // в терминальное состояние; снимки задач/модулей — только try_lock.
    h.diag_off = w.file_pos() as u32;
    // SAFETY: DUMPING гарантирует единственного писателя статики дампа.
    let diag_cpus = unsafe { &mut *DIAG_CPUS.get() };
    let mut cpu_n = 0usize;
    {
        let mut frames = [crate::smp::CrashFrame {
            slot: 0, pid: PID_UNKNOWN, method: 0, rip: 0, rsp: 0, rbp: 0, rflags: 0,
        }; MAX_DIAG_CPUS];
        let others = crate::smp::crash_frames(&mut frames);
        if (others as u32) < halted {
            h.diag_flags |= DIAG_CPUS_INCOMPLETE;
        }
        for f in &frames[..others] {
            let mut rec = CpuRecord {
                slot: f.slot, pid: f.pid, method: f.method, frames: 1,
                rip: f.rip, rsp: f.rsp, rbp: f.rbp, rflags: f.rflags,
                backtrace: [0; CPU_FRAMES],
            };
            rec.backtrace[0] = f.rip;
            // Цепочку RBP идём только по ядерному стеку: прерванный ring-3
            // кадр честно остаётся одним RIP, чужие страницы не читаем.
            if f.rbp >= 0xFFFF_8000_0000_0000 {
                let mut chain = [0u64; CPU_FRAMES - 1];
                let got = exceptions::collect_backtrace(f.rbp, &mut chain);
                for ret in &chain[..got] {
                    if *ret < 0xFFFF_8000_0000_0000 {
                        break;
                    }
                    rec.backtrace[rec.frames as usize] = *ret;
                    rec.frames += 1;
                }
            }
            diag_cpus[cpu_n] = rec;
            cpu_n += 1;
        }
        // Инициатор — из регистров дампа; слот, а не APIC ID заголовка.
        let mut me = CpuRecord {
            slot: crate::arch::percpu::current().cpu_id,
            pid: h.pid, method: CPU_INITIATOR,
            frames: (h.frames as usize).min(CPU_FRAMES) as u32,
            rip: regs[16], rsp: regs[7], rbp: regs[6], rflags: regs[17],
            backtrace: [0; CPU_FRAMES],
        };
        me.backtrace[..me.frames as usize].copy_from_slice(&h.backtrace[..me.frames as usize]);
        diag_cpus[cpu_n] = me;
        cpu_n += 1;
        // По возрастанию слота (читатель требует уникальности и порядка).
        // sort_unstable: стабильная сортировка аллоцирует, а кучи на пути паники нет.
        diag_cpus[..cpu_n].sort_unstable_by_key(|c| c.slot);
    }
    h.cpu_count = cpu_n as u32;
    for rec in &diag_cpus[..cpu_n] {
        let mut bytes = [0u8; CPU_RECORD_BYTES];
        rec.encode(&mut bytes);
        w.feed(&bytes);
    }
    // SAFETY: см. выше.
    let diag_tasks = unsafe { &mut *DIAG_TASKS.get() };
    {
        let mut raw = [crate::scheduler::CrashTask::default(); MAX_DIAG_TASKS];
        match crate::scheduler::crash_tasks(&mut raw) {
            Some((written, total)) => {
                if total > written {
                    h.diag_flags |= DIAG_TASKS_TRUNCATED;
                }
                h.task_count = written as u32;
                for (dst, src) in diag_tasks[..written].iter_mut().zip(&raw[..written]) {
                    *dst = TaskRecord {
                        pid: src.pid, parent: src.parent, uid: src.uid, gid: src.gid,
                        state: src.state, home_cpu: src.home_cpu, name: src.name,
                    };
                }
            }
            None => h.diag_flags |= DIAG_TASKS_UNAVAILABLE,
        }
    }
    for rec in &diag_tasks[..h.task_count as usize] {
        let mut bytes = [0u8; TASK_RECORD_BYTES];
        rec.encode(&mut bytes);
        w.feed(&bytes);
    }
    // SAFETY: см. выше.
    let diag_modules = unsafe { &mut *DIAG_MODULES.get() };
    {
        let mut raw = [crate::lkm::CrashModule::default(); MAX_DIAG_MODULES];
        match crate::lkm::crash_modules(&mut raw) {
            Some(written) => {
                h.module_count = written as u32;
                for (dst, src) in diag_modules[..written].iter_mut().zip(&raw[..written]) {
                    *dst = ModuleRecord {
                        name: src.name, base: src.base, start: src.start, end: src.end,
                        image_hash: src.image_hash, slot: src.slot, pad: 0,
                    };
                }
            }
            None => h.diag_flags |= DIAG_MODULES_UNAVAILABLE,
        }
    }
    for rec in &diag_modules[..h.module_count as usize] {
        let mut bytes = [0u8; MODULE_RECORD_BYTES];
        rec.encode(&mut bytes);
        w.feed(&bytes);
    }
    h.diag_len = (w.file_pos() - u64::from(h.diag_off)) as u32;

    // Таблица регионов из снимка init.
    h.regions_off = w.file_pos() as u32;
    let region_count = REGION_COUNT.load(Ordering::Relaxed);
    h.region_count = region_count as u32;
    // SAFETY: снимок записан в init до READY; остальные CPU остановлены.
    let regions = unsafe { &*REGIONS.get() };
    for region in &regions[..region_count] {
        let mut bytes = [0u8; REGION_BYTES];
        region.encode(&mut bytes);
        w.feed(&bytes);
    }
    h.regions_len = (w.file_pos() - u64::from(h.regions_off)) as u32;
    h.mem_data_off = w.file_pos() as u32;

    // Сканирование RAM: только регионы снимка (is_ram внутри HHDM), по
    // возрастанию phys. Нулевые страницы пропускаем, остальные кодируем и
    // стримим; индекс копится в статике и уйдёт в конце потока.
    // SAFETY: DUMPING гарантирует единственного писателя индекса.
    let index = unsafe { &mut *INDEX.get() };
    let mut encoded = [0u8; CHUNK_PAGE as usize];
    let mut truncated = REGIONS_TRUNCATED.load(Ordering::Relaxed);
    if truncated {
        // Хвост карты не влез в таблицу регионов: первый несохранённый phys —
        // конец последнего сохранённого региона.
        h.first_unsaved = regions[..region_count].last().map_or(0, |r| r.start + r.len);
    }
    'scan: for region in &regions[..region_count] {
        let mut phys = region.start;
        while phys < region.start + region.len {
            // SAFETY: регион — is_ram внутри HHDM по снимку init; остальные
            // CPU остановлены, страница читается как данные.
            let page = unsafe { &*((abi::boot::HHDM_BASE + phys) as *const [u8; CHUNK_PAGE as usize]) };
            if page_is_zero(page) {
                h.zero_pages += 1;
                h.ram_saved += CHUNK_PAGE;
                phys += CHUNK_PAGE;
                continue;
            }
            let (chunk_kind, len) = encode_chunk(page, &mut encoded);
            // Место под чанк и под будущий индекс (включая эту запись).
            let projected = w.file_pos() + len as u64
                + (u64::from(h.chunk_count) + 1) * CHUNK_ENTRY_BYTES as u64;
            if h.chunk_count as usize >= MAX_CHUNKS || projected > cap {
                truncated = true;
                h.first_unsaved = phys;
                break 'scan;
            }
            let mut fnv = Fnv::new();
            fnv.update(&encoded[..len]);
            index[h.chunk_count as usize] = ChunkEntry {
                page: (phys / CHUNK_PAGE) as u32,
                off: (w.file_pos() - u64::from(h.mem_data_off)) as u32,
                len: len as u16,
                kind: chunk_kind,
                pad: 0,
                fnv: fnv.get(),
            };
            h.chunk_count += 1;
            w.feed(&encoded[..len]);
            h.ram_saved += CHUNK_PAGE;
            phys += CHUNK_PAGE;
        }
    }
    if truncated {
        h.mem_flags |= FLAG_TRUNCATED;
    } else {
        h.first_unsaved = u64::MAX;
    }
    h.mem_data_len = (w.file_pos() - u64::from(h.mem_data_off)) as u32;

    // Индекс чанков — в конце потока, пачками через статический буфер.
    h.index_off = w.file_pos() as u32;
    let mut at = 0usize;
    while at < h.chunk_count as usize {
        let batch = (h.chunk_count as usize - at).min(BUF_BATCH);
        for (i, entry) in index[at..at + batch].iter().enumerate() {
            let mut bytes = [0u8; CHUNK_ENTRY_BYTES];
            entry.encode(&mut bytes);
            buf[i * CHUNK_ENTRY_BYTES..(i + 1) * CHUNK_ENTRY_BYTES].copy_from_slice(&bytes);
        }
        w.feed(&buf[..batch * CHUNK_ENTRY_BYTES]);
        at += batch;
    }
    h.index_len = (w.file_pos() - u64::from(h.index_off)) as u32;
    h.size = w.file_pos() as u32;
    h.stream_checksum = w.fnv.get();
    w.finish();
    let stream_failed = w.failed;
    let sectors = (h.size as usize).div_ceil(SECTOR);
    drop(w);

    // Заголовок последним: checksum по заголовку с обнулёнными полями сумм.
    h.checksum = header_checksum(&h);
    let mut head = [0u8; HEADER_SIZE];
    // SAFETY: DumpHeader — POD и помещается в HEADER_SIZE.
    unsafe { core::ptr::write_unaligned(head.as_mut_ptr() as *mut DumpHeader, h) };
    let mut head_ok = !stream_failed;
    for i in 0..HEADER_SIZE / SECTOR {
        let sector: &[u8; SECTOR] = head[i * SECTOR..(i + 1) * SECTOR].try_into().expect("sector slice");
        match lba_of(i) {
            Some(lba) if disk.write_sector(lba, sector).is_ok() => {}
            _ => head_ok = false,
        }
    }
    let flushed = match disk.inner() {
        vfs::Disk::Ahci(_) => crate::ahci::flush_cache(),
        // WP6.3: virtio-blk сбрасывает кэш через FLUSH (если возможность согласована).
        vfs::Disk::Virtio(_) => crate::virtio::flush(),
        // WP6.4: NVMe сбрасывает кэш командой FLUSH.
        vfs::Disk::Nvme(_) => crate::nvme::flush(),
        // ATA PIO сбрасывает кэш после каждой записи сектора.
        vfs::Disk::Ata(_) => true,
    };
    if head_ok {
        crate::println!(
            "crash dump: saved #{} to {} ({} bytes, {} sectors, flush {}, {}/{} other CPU(s) halted)",
            h.seq,
            DUMP_PATH,
            h.size,
            sectors,
            if flushed { "ok" } else { "FAILED" },
            halted,
            halt_targets
        );
        crate::println!(
            "crash dump: mem {} regions, {} chunks ({} zero pages), {}/{} MiB RAM saved{}",
            h.region_count,
            h.chunk_count,
            h.zero_pages,
            h.ram_saved / (1024 * 1024),
            h.ram_total / (1024 * 1024),
            if truncated { " TRUNCATED (reserve cap, WP9.8b)" } else { "" }
        );
    } else {
        crate::println!("crash dump: write failed (stream/header sector error)");
    }
}

/// Записей индекса в одной пачке через статический буфер секций.
const BUF_BATCH: usize = 1024;

// ─── Чтение (dumpcat) ───────────────────────────────────────────────────────

pub fn describe() -> Result<Option<Vec<String>>, i64> {
    // Модули читающей сборки: символизация кадров модуля — только при
    // точном совпадении имени и хэша образа (15.5 строка 11).
    let current_modules: Vec<CurrentModule> = crate::lkm::list()
        .into_iter()
        .map(|m| CurrentModule { name: m.name, image_hash: m.image_hash })
        .collect();
    let module_symbol = |rec: &ModuleRecord, offset: u64| {
        crate::lkm::symbol_at(&rec.name_str(), rec.image_hash, offset)
    };
    let head = read_range(0, HEADER_SIZE)?;
    let Some(h) = header_of(&head).ok().flatten() else {
        // Нет дампа или заголовок битый: render сам скажет, что не так.
        return Ok(render(
            &head, crate::kallsyms::build_id(), crate::kaslr::report().slide,
            crate::kallsyms::lookup, &current_modules, module_symbol, &EXCEPTION_NAMES,
        ));
    };
    // Секции, диагностика и регионы нужны рендеру; чанки и индекс — нет.
    let want = if h.version >= 3 { h.mem_data_off as usize } else { h.size as usize };
    let data = read_range(0, want)?;
    Ok(render(
        &data, crate::kallsyms::build_id(), crate::kaslr::report().slide,
        crate::kallsyms::lookup, &current_modules, module_symbol, &EXCEPTION_NAMES,
    ))
}

/// `dumpcat mem <phys> [len]`: страницы RAM из дампа по индексу чанков.
pub fn mem(phys: u64, len: usize) -> Result<Vec<String>, String> {
    let head = read_range(0, HEADER_SIZE).map_err(|e| format!("dumpcat: {}", abi::sys::errno::describe(e)))?;
    let h = match header_of(&head) {
        Ok(Some(h)) => h,
        Ok(None) => return Err(format!("crash dump: none recorded in {}", DUMP_PATH)),
        Err(reason) => return Err(format!("crash dump: {}", reason)),
    };
    if h.version < 3 {
        return Err(String::from("crash dump: no memory image (format v2 or older)"));
    }
    let io = |e: i64| format!("dumpcat: {}", abi::sys::errno::describe(e));
    let region_bytes = read_range(u64::from(h.regions_off), h.regions_len as usize).map_err(io)?;
    let mut regions = Vec::with_capacity(h.region_count as usize);
    for chunk in region_bytes.chunks_exact(REGION_BYTES) {
        regions.push(MemRegion::decode(chunk).ok_or("crash dump: invalid region table")?);
    }
    let index_bytes = read_range(u64::from(h.index_off), h.index_len as usize).map_err(io)?;
    let mut index = Vec::with_capacity(h.chunk_count as usize);
    for chunk in index_bytes.chunks_exact(CHUNK_ENTRY_BYTES) {
        index.push(ChunkEntry::decode(chunk).ok_or("crash dump: invalid chunk index")?);
    }

    let mut out = Vec::new();
    out.push(String::from(SENSITIVE_WARNING));
    let mut bytes = alloc::vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let addr = phys + done as u64;
        let page_no = addr / CHUNK_PAGE;
        let in_page = (addr % CHUNK_PAGE) as usize;
        let take = (CHUNK_PAGE as usize - in_page).min(len - done);
        if !regions.iter().any(|r| addr >= r.start && addr < r.start + r.len) {
            return Err(format!("dumpcat mem: phys {:#x} is not in a saved RAM region", addr));
        }
        if h.first_unsaved != u64::MAX && page_no * CHUNK_PAGE >= h.first_unsaved {
            return Err(format!(
                "dumpcat mem: phys {:#x} was not saved (dump truncated at {:#x}, WP9.8b)",
                addr, h.first_unsaved
            ));
        }
        if let Ok(at) = index.binary_search_by_key(&(page_no as u32), |e| e.page) {
            let e = index[at];
            let data = read_range(u64::from(h.mem_data_off) + u64::from(e.off), e.len as usize).map_err(io)?;
            let mut fnv = Fnv::new();
            fnv.update(&data);
            if data.len() != e.len as usize || fnv.get() != e.fnv {
                return Err(format!("dumpcat mem: chunk at phys {:#x} checksum MISMATCH", page_no * CHUNK_PAGE));
            }
            let mut page = [0u8; CHUNK_PAGE as usize];
            decode_chunk(e.kind, &data, &mut page)
                .map_err(|reason| format!("dumpcat mem: {}", reason))?;
            bytes[done..done + take].copy_from_slice(&page[in_page..in_page + take]);
        }
        // Страницы нет в индексе — она была нулевой, bytes уже нули.
        done += take;
    }
    for (i, row) in bytes.chunks(16).enumerate() {
        out.push(mem_hex_line(phys + i as u64 * 16, row));
    }
    Ok(out)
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
