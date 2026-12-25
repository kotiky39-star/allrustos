//! Формат файла дампа `/crash.dmp` (little-endian).
//!
//! v1/v2 (WP3.3/WP9.9): заголовок 1024 байта + секции стек/код/журнал;
//! `checksum` — FNV-1a по всем `size` байтам с обнулённым полем checksum.
//! Чтение v1/v2 сохранено навсегда: дамп мог быть записан старым ядром.
//!
//! v3 (WP9.8a): тот же заголовок (поля времени WP9.9 и build-id на прежних
//! смещениях, новые поля — в хвосте заголовка) + после секций таблица
//! регионов RAM, затем поток чанков памяти и в конце индекс чанков:
//! `[header 1024][stack][code][log][regions][chunk data][index]`.
//! Чанк — одна 4-КиБ страница RAM: нулевые страницы не хранятся (их нет в
//! индексе), остальные — RLE или raw. Заголовок пишется ПОСЛЕДНИМ (первый
//! сектор сначала затирается), поэтому оборванная запись не выглядит валидным
//! дампом. Контрольные суммы v3: `checksum` — FNV-1a по заголовку (поля
//! checksum/stream_checksum обнулены), `stream_checksum` — инкрементная
//! FNV-1a по всем байтам после заголовка, считается при потоковой записи
//! секторов; у каждого чанка своя FNV в индексе (проверяется при чтении
//! `dumpcat mem`, весь файл ради этого не перечитывается).
//!
//! WP10.3.3: заголовок v3 несёт `kaslr_slide` загрузки, при которой
//! произошёл краш (новое поле в свободном хвосте заголовка; у дампов,
//! записанных до 10.3.3, там нули — slide=0, что для них верно). Версия формата не меняется: старый читатель v3 игнорирует
//! поле, контрольная сумма заголовка считается по тем же 1024 байтам.
//! Адреса в дампе (backtrace/regs) — фактические адреса той загрузки;
//! `render` переводит их в адреса текущей загрузки
//! (`addr - dump_slide + current_slide`) перед поиском имён, поэтому
//! дамп после перезагрузки с другим slide показывает те же имена, а
//! не чужие. Для v1/v2 slide неизвестен и считается 0.
//!
//! v4 (15.5 строка 11): между журналом и таблицей регионов — секция
//! диагностики `[cpu records][task records][module records]`: кадр и
//! бэктрейс каждого остановленного CPU, снимок задач (только если замок
//! планировщика удалось взять try_lock после остановки CPU; иначе флаг
//! недоступности, а не рваные данные) и идентичность загруженных модулей
//! (имя, диапазон, FNV-1a64 файла образа). Символы подставляются только
//! по точному совпадению идентичности: ядро — build-id, модуль — имя и
//! хэш образа; несовпадение даёт адреса без имён. Чтение v1–v3 сохранено;
//! читатель v3 дамп v4 отвергнет как unsupported version, а не misread.
//!
//! v5 (слияние строк 10+11): после журнала секция таблицы символов
//! модулей (строка 10, поля в хвосте заголовка после полей v4 —
//! заголовок ровно 1024 байта), затем секция диагностики v4, затем
//! регионы. Чтение v4 (диагностика без modsym) и v1–v3 сохранено.
//!
//! Резерв — кап в текущем образе диска, а не размер RAM: при переполнении
//! ставится флаг truncation и `first_unsaved` (первый несохранённый phys);
//! гарантия «резерв = RAM» — WP9.8b, отдельное решение владельца.

use alloc::{format, string::String, vec, vec::Vec};
use core::{fmt::Write, mem::size_of};

pub(super) const SECTOR: usize = 512;
/// Резерв-кап WP9.8a: 32 МиБ в текущем 64-МиБ образе (не размер RAM, WP9.8b).
pub(super) const DUMP_SECTORS: usize = 65536;
/// Размер зарезервированного файла.
pub(super) const DUMP_SIZE: usize = DUMP_SECTORS * SECTOR;
pub(super) const MAGIC: [u8; 8] = *b"COSDUMP1";
pub(super) const VERSION: u32 = 5;
/// v4 (строка 11): секция диагностики без таблицы символов модулей.
pub(super) const DIAG_VERSION: u32 = 4;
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

/// Страница RAM = один чанк дампа памяти.
pub(super) const CHUNK_PAGE: u64 = 4096;
/// Потолок таблицы регионов (снимок карты памяти при init, после слияния).
pub(super) const MAX_REGIONS: usize = 128;
/// Потолок индекса чанков (статический буфер писателя; 512 МиБ RAM страниц).
pub(super) const MAX_CHUNKS: usize = 131072;
/// Дамп обрезан: резерв-кап или потолок индекса/регионов исчерпан.
pub(super) const FLAG_TRUNCATED: u32 = 1;
/// Чанк хранится RLE-потоком токенов (см. [`encode_chunk`]).
pub(super) const CHUNK_RLE: u8 = 1;
/// Чанк хранится как есть (RLE не выиграл).
pub(super) const CHUNK_RAW: u8 = 2;
/// Предупреждение о чувствительных данных (реестр ограничений 15.5).
pub(super) const SENSITIVE_WARNING: &str =
    "WARNING: crash dump contains raw RAM (may include secrets); handle as sensitive";

/// Заголовок дампа (POD, читается и пишется побайтно).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DumpHeader {
    pub(super) magic: [u8; 8],
    pub(super) version: u32,
    /// Занято байт (заголовок + секции + регионы + данные + индекс).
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
    // ─── v3 (WP9.8a): образ памяти. В v1/v2 здесь нули. ───
    /// FLAG_* (truncation).
    pub(super) mem_flags: u32,
    pub(super) region_count: u32,
    pub(super) regions_off: u32,
    pub(super) regions_len: u32,
    pub(super) mem_data_off: u32,
    pub(super) mem_data_len: u32,
    pub(super) index_off: u32,
    pub(super) index_len: u32,
    /// Ненулевых страниц в индексе / нулевых страниц пропущено.
    pub(super) chunk_count: u32,
    pub(super) zero_pages: u32,
    /// Вся RAM по карте памяти (is_ram внутри HHDM) / сколько страниц
    /// классифицировано и сохранено (включая нулевые), байт.
    pub(super) ram_total: u64,
    pub(super) ram_saved: u64,
    /// Первый несохранённый phys при truncation; u64::MAX — сохранено всё.
    pub(super) first_unsaved: u64,
    /// FNV-1a по байтам [HEADER_SIZE, size) — инкрементно при записи.
    pub(super) stream_checksum: u32,
    pub(super) reserved: u32,
    /// WP10.3.3: slide KASLR загрузки, при которой записан дамп
    /// (кратен 64 КиБ, `abi::kaslr::SLIDE_ALIGN`; здесь константа
    /// локальная — файл собирается в хост-тестах без abi). В дампах
    /// до 10.3.3 здесь нули (свободный хвост заголовка).
    pub(super) kaslr_slide: u64,
    // ─── v4 (15.5 строка 11): секция диагностики. В v1–v3 здесь нули. ───
    pub(super) diag_off: u32,
    pub(super) diag_len: u32,
    /// DIAG_FLAG_* (недоступность снимков задач/модулей, неполнота CPU).
    pub(super) diag_flags: u32,
    pub(super) cpu_count: u32,
    pub(super) task_count: u32,
    pub(super) module_count: u32,
    /// 15.5 строка 10: секция таблицы символов модулей после журнала
    /// (текст `M`/`S`-строк, см. `lkm::dump_symbol_table`): имена
    /// кадров внутри модулей видны в dumpcat после перезагрузки, когда
    /// модулей в памяти уже нет. В дампах до этой строки здесь нули
    /// (свободный хвост заголовка) — секция отсутствует, не битая.
    pub(super) modsym_off: u32,
    pub(super) modsym_len: u32,
}

/// Потолок секции символов модулей (писатель укладывает её в статический
/// буфер секций рядом со стеком/кодом/журналом).
pub(super) const MODSYM_BYTES: usize = 4096;

/// Выравнивание slide (`abi::kaslr::SLIDE_ALIGN`) и размер окна ядра:
/// slide вне этих границ — битый заголовок, а не «другая база».
pub(super) const KASLR_SLIDE_ALIGN: u64 = 64 * 1024;
pub(super) const KASLR_WINDOW: u64 = 1 << 31;

const _: () = assert!(core::mem::offset_of!(DumpHeader, crash_rtc) == 896);
const _: () = assert!(core::mem::offset_of!(DumpHeader, mem_flags) == 912);
const _: () = assert!(size_of::<DumpHeader>() <= HEADER_SIZE);

/// Регион RAM в таблице регионов (24 байта на диске).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct MemRegion {
    pub(super) start: u64,
    pub(super) len: u64,
    /// Тип UEFI (efi_memory_type) первого дескриптора региона.
    pub(super) ty: u32,
    pub(super) pad: u32,
}

pub(super) const REGION_BYTES: usize = 24;
const _: () = assert!(size_of::<MemRegion>() == REGION_BYTES);

impl MemRegion {
    #[allow(dead_code)] // хост-фикстуры v1/v2; ядро v3 пишет заголовок само
pub(super) fn encode(&self, out: &mut [u8; REGION_BYTES]) {
        out[0..8].copy_from_slice(&self.start.to_le_bytes());
        out[8..16].copy_from_slice(&self.len.to_le_bytes());
        out[16..20].copy_from_slice(&self.ty.to_le_bytes());
        out[20..24].copy_from_slice(&self.pad.to_le_bytes());
    }

    pub(super) fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < REGION_BYTES {
            return None;
        }
        Some(Self {
            start: u64::from_le_bytes(data[0..8].try_into().ok()?),
            len: u64::from_le_bytes(data[8..16].try_into().ok()?),
            ty: u32::from_le_bytes(data[16..20].try_into().ok()?),
            pad: u32::from_le_bytes(data[20..24].try_into().ok()?),
        })
    }
}

/// Запись индекса чанков (16 байт на диске): страница, смещение данных
/// относительно `mem_data_off`, длина, вид и FNV закодированных байт.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ChunkEntry {
    pub(super) page: u32,
    pub(super) off: u32,
    pub(super) len: u16,
    pub(super) kind: u8,
    pub(super) pad: u8,
    pub(super) fnv: u32,
}

pub(super) const CHUNK_ENTRY_BYTES: usize = 16;
const _: () = assert!(size_of::<ChunkEntry>() == CHUNK_ENTRY_BYTES);

impl ChunkEntry {
    #[allow(dead_code)] // хост-фикстуры v1/v2; ядро v3 пишет заголовок само
pub(super) fn encode(&self, out: &mut [u8; CHUNK_ENTRY_BYTES]) {
        out[0..4].copy_from_slice(&self.page.to_le_bytes());
        out[4..8].copy_from_slice(&self.off.to_le_bytes());
        out[8..10].copy_from_slice(&self.len.to_le_bytes());
        out[10] = self.kind;
        out[11] = self.pad;
        out[12..16].copy_from_slice(&self.fnv.to_le_bytes());
    }

    pub(super) fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < CHUNK_ENTRY_BYTES {
            return None;
        }
        Some(Self {
            page: u32::from_le_bytes(data[0..4].try_into().ok()?),
            off: u32::from_le_bytes(data[4..8].try_into().ok()?),
            len: u16::from_le_bytes(data[8..10].try_into().ok()?),
            kind: data[10],
            pad: data[11],
            fnv: u32::from_le_bytes(data[12..16].try_into().ok()?),
        })
    }
}

// ─── v4: секция диагностики (CPU / задачи / модули) ────────────────────────

/// Кадров бэктрейса на CPU в секции диагностики (кадр 0 — сам RIP).
pub(super) const CPU_FRAMES: usize = 12;
pub(super) const MAX_DIAG_CPUS: usize = 256;
pub(super) const MAX_DIAG_TASKS: usize = 384;
pub(super) const MAX_DIAG_MODULES: usize = 8;
/// Способ остановки CPU: инициатор / кооперативный STOP-IPI / NMI.
pub(super) const CPU_INITIATOR: u32 = 0;
pub(super) const CPU_VIA_IPI: u32 = 1;
pub(super) const CPU_VIA_NMI: u32 = 2;
/// PID задачи CPU неизвестен (NMI без кооперативного входа: GS не читаем).
pub(super) const PID_UNKNOWN: u32 = u32::MAX;
/// Снимок задач не взят: замок планировщика держал остановленный CPU.
pub(super) const DIAG_TASKS_UNAVAILABLE: u32 = 1;
/// Снимок модулей не взят: замок таблицы модулей был занят.
pub(super) const DIAG_MODULES_UNAVAILABLE: u32 = 2;
/// Не все остановленные CPU оставили кадр (halted > захваченных чужих).
pub(super) const DIAG_CPUS_INCOMPLETE: u32 = 4;
/// Задач было больше потолка секции; хвост обрезан честно.
pub(super) const DIAG_TASKS_TRUNCATED: u32 = 8;

#[derive(Clone, Copy)]
pub(super) struct CpuRecord {
    pub(super) slot: u32,
    pub(super) pid: u32,
    pub(super) method: u32,
    pub(super) frames: u32,
    pub(super) rip: u64,
    pub(super) rsp: u64,
    pub(super) rbp: u64,
    pub(super) rflags: u64,
    pub(super) backtrace: [u64; CPU_FRAMES],
}
pub(super) const CPU_RECORD_BYTES: usize = 16 + 32 + CPU_FRAMES * 8;

impl Default for CpuRecord {
    fn default() -> Self {
        Self { slot: 0, pid: PID_UNKNOWN, method: CPU_INITIATOR, frames: 0,
               rip: 0, rsp: 0, rbp: 0, rflags: 0, backtrace: [0; CPU_FRAMES] }
    }
}

impl CpuRecord {
    pub(super) fn encode(&self, out: &mut [u8]) {
        let mut w = Writer { buf: out, at: 0 };
        w.u32(self.slot); w.u32(self.pid); w.u32(self.method); w.u32(self.frames);
        w.u64(self.rip); w.u64(self.rsp); w.u64(self.rbp); w.u64(self.rflags);
        for f in self.backtrace { w.u64(f); }
    }
    pub(super) fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader { buf: data, at: 0 };
        let mut rec = Self {
            slot: r.u32()?, pid: r.u32()?, method: r.u32()?, frames: r.u32()?,
            rip: r.u64()?, rsp: r.u64()?, rbp: r.u64()?, rflags: r.u64()?,
            backtrace: [0; CPU_FRAMES],
        };
        for f in &mut rec.backtrace { *f = r.u64()?; }
        Some(rec)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct TaskRecord {
    pub(super) pid: u32,
    pub(super) parent: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// Код состояния (0 ready, 1 running, 2 sleep, 3 kbd, 4 wait,
    /// 5 block, 6 zombie) | stopped << 8.
    pub(super) state: u32,
    pub(super) home_cpu: u32,
    pub(super) name: [u8; 32],
}
pub(super) const TASK_RECORD_BYTES: usize = 24 + 32;

impl TaskRecord {
    pub(super) fn encode(&self, out: &mut [u8]) {
        let mut w = Writer { buf: out, at: 0 };
        w.u32(self.pid); w.u32(self.parent); w.u32(self.uid);
        w.u32(self.gid); w.u32(self.state); w.u32(self.home_cpu);
        w.bytes(&self.name);
    }
    pub(super) fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader { buf: data, at: 0 };
        Some(Self {
            pid: r.u32()?, parent: r.u32()?, uid: r.u32()?,
            gid: r.u32()?, state: r.u32()?, home_cpu: r.u32()?,
            name: r.bytes32()?,
        })
    }
    pub(super) fn name_str(&self) -> String { name_of(&self.name) }
    pub(super) fn state_label(&self) -> &'static str {
        match self.state & 0xFF {
            0 => "ready", 1 => "running", 2 => "sleep", 3 => "kbd",
            4 => "wait", 5 => "block", 6 => "zombie", _ => "?",
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct ModuleRecord {
    pub(super) name: [u8; 32],
    /// База компоновки (bias) и диапазон образа [start, end) в дампе.
    pub(super) base: u64,
    pub(super) start: u64,
    pub(super) end: u64,
    /// FNV-1a64 файла образа модуля при загрузке: точная идентичность.
    pub(super) image_hash: u64,
    pub(super) slot: u32,
    pub(super) pad: u32,
}
pub(super) const MODULE_RECORD_BYTES: usize = 32 + 32 + 8;

impl ModuleRecord {
    pub(super) fn encode(&self, out: &mut [u8]) {
        let mut w = Writer { buf: out, at: 0 };
        w.bytes(&self.name);
        w.u64(self.base); w.u64(self.start); w.u64(self.end); w.u64(self.image_hash);
        w.u32(self.slot); w.u32(self.pad);
    }
    pub(super) fn decode(data: &[u8]) -> Option<Self> {
        let mut r = Reader { buf: data, at: 0 };
        Some(Self {
            name: r.bytes32()?,
            base: r.u64()?, start: r.u64()?, end: r.u64()?, image_hash: r.u64()?,
            slot: r.u32()?, pad: r.u32()?,
        })
    }
    pub(super) fn name_str(&self) -> String { name_of(&self.name) }
}

fn name_of(bytes: &[u8; 32]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Имя в фиксированное поле записи (обрезается по границе UTF-8 не нужно:
/// читатель lossy; писатель режет байты как есть).
#[allow(dead_code)] // хост-фикстуры; ядро пишет имена из снимков как есть
pub(super) fn name_field(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let n = name.len().min(31);
    out[..n].copy_from_slice(&name.as_bytes()[..n]);
    out
}

struct Writer<'a> { buf: &'a mut [u8], at: usize }
impl Writer<'_> {
    fn u32(&mut self, v: u32) { self.buf[self.at..self.at + 4].copy_from_slice(&v.to_le_bytes()); self.at += 4; }
    fn u64(&mut self, v: u64) { self.buf[self.at..self.at + 8].copy_from_slice(&v.to_le_bytes()); self.at += 8; }
    fn bytes(&mut self, v: &[u8]) { self.buf[self.at..self.at + v.len()].copy_from_slice(v); self.at += v.len(); }
}
struct Reader<'a> { buf: &'a [u8], at: usize }
impl Reader<'_> {
    fn u32(&mut self) -> Option<u32> {
        let v = u32::from_le_bytes(self.buf.get(self.at..self.at + 4)?.try_into().ok()?);
        self.at += 4; Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        let v = u64::from_le_bytes(self.buf.get(self.at..self.at + 8)?.try_into().ok()?);
        self.at += 8; Some(v)
    }
    fn bytes32(&mut self) -> Option<[u8; 32]> {
        let v: [u8; 32] = self.buf.get(self.at..self.at + 32)?.try_into().ok()?;
        self.at += 32; Some(v)
    }
}

/// Разобранная секция диагностики v4 (пустая для v1–v3).
#[derive(Default)]
pub(super) struct Diag {
    pub(super) cpus: Vec<CpuRecord>,
    pub(super) tasks: Vec<TaskRecord>,
    pub(super) modules: Vec<ModuleRecord>,
}

pub(super) fn parse_diag(data: &[u8], h: &DumpHeader) -> Result<Diag, &'static str> {
    if h.version < DIAG_VERSION {
        return Ok(Diag::default());
    }
    let bad = "invalid diagnostics section";
    let (off, len) = (h.diag_off as usize, h.diag_len as usize);
    let bytes = data.get(off..off + len).ok_or(bad)?;
    let cpu_bytes = h.cpu_count as usize * CPU_RECORD_BYTES;
    let task_bytes = h.task_count as usize * TASK_RECORD_BYTES;
    let mut diag = Diag::default();
    for chunk in bytes[..cpu_bytes].chunks_exact(CPU_RECORD_BYTES) {
        diag.cpus.push(CpuRecord::decode(chunk).ok_or(bad)?);
    }
    for chunk in bytes[cpu_bytes..cpu_bytes + task_bytes].chunks_exact(TASK_RECORD_BYTES) {
        diag.tasks.push(TaskRecord::decode(chunk).ok_or(bad)?);
    }
    for chunk in bytes[cpu_bytes + task_bytes..].chunks_exact(MODULE_RECORD_BYTES) {
        diag.modules.push(ModuleRecord::decode(chunk).ok_or(bad)?);
    }
    Ok(diag)
}

fn validate_diag(h: &DumpHeader, sections_end: usize) -> Result<(), &'static str> {
    let bad = "invalid diagnostics section";
    if h.version < DIAG_VERSION {
        return Ok(());
    }
    let want = h.cpu_count as usize * CPU_RECORD_BYTES
        + h.task_count as usize * TASK_RECORD_BYTES
        + h.module_count as usize * MODULE_RECORD_BYTES;
    if h.diag_flags & !(DIAG_TASKS_UNAVAILABLE | DIAG_MODULES_UNAVAILABLE
            | DIAG_CPUS_INCOMPLETE | DIAG_TASKS_TRUNCATED) != 0
        || h.cpu_count as usize > MAX_DIAG_CPUS
        || h.task_count as usize > MAX_DIAG_TASKS
        || h.module_count as usize > MAX_DIAG_MODULES
        || h.diag_off as usize != sections_end
        || h.diag_len as usize != want
        || (h.diag_flags & DIAG_TASKS_UNAVAILABLE != 0 && h.task_count != 0)
        || (h.diag_flags & DIAG_MODULES_UNAVAILABLE != 0 && h.module_count != 0)
    {
        return Err(bad);
    }
    Ok(())
}

/// Проверка записей, когда секция попала в переданный префикс: слоты CPU
/// уникальны и в диапазоне, методы/кадры валидны, диапазоны модулей не
/// пересекаются и не пусты, хэш модуля ненулевой.
fn validate_diag_records(diag: &Diag) -> Result<(), &'static str> {
    let bad = "invalid diagnostics section";
    let mut prev_slot: Option<u32> = None;
    for c in &diag.cpus {
        if c.slot as usize >= MAX_DIAG_CPUS
            || c.method > CPU_VIA_NMI
            || c.frames as usize > CPU_FRAMES
            || prev_slot.is_some_and(|p| c.slot <= p)
        {
            return Err(bad);
        }
        prev_slot = Some(c.slot);
    }
    for m in &diag.modules {
        if m.start >= m.end || m.image_hash == 0 || m.name[0] == 0 {
            return Err(bad);
        }
        for other in &diag.modules {
            if !core::ptr::eq(m, other) && m.start < other.end && other.start < m.end {
                return Err(bad);
            }
        }
    }
    Ok(())
}

/// Модуль, загруженный в читающей сборке: сверка идентичности с дампом.
pub(super) struct CurrentModule {
    pub(super) name: String,
    pub(super) image_hash: u64,
}

const REG_NAMES: [&str; 20] = [
    "RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
    "RIP", "RFLAGS", "CS", "SS",
];

/// Инкрементная FNV-1a (потоковая запись секторов, чанки).
#[derive(Clone, Copy)]
pub(super) struct Fnv(u32);

impl Fnv {
    pub(super) fn new() -> Self {
        Self(0x811C_9DC5)
    }

    pub(super) fn update(&mut self, data: &[u8]) {
        let mut h = self.0;
        for &b in data {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        self.0 = h;
    }

    pub(super) fn get(&self) -> u32 {
        self.0
    }
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut f = Fnv::new();
    f.update(data);
    f.get()
}

/// FNV заголовка v3: поля checksum/stream_checksum обнулены, хвост до
/// HEADER_SIZE — нули (писатель обнуляет буфер заголовка).
pub(super) fn header_checksum(h: &DumpHeader) -> u32 {
    let mut copy = *h;
    copy.checksum = 0;
    copy.stream_checksum = 0;
    let mut buf = [0u8; HEADER_SIZE];
    // SAFETY: DumpHeader — POD и помещается в HEADER_SIZE (const assert).
    unsafe { core::ptr::write_unaligned(buf.as_mut_ptr() as *mut DumpHeader, copy) };
    fnv1a(&buf)
}

/// Разбирает и проверяет заголовок. `data` может быть префиксом файла
/// (только заголовок или заголовок+секции+регионы): для v3 тогда проверяется
/// контрольная сумма заголовка и структура, а stream_checksum — только если
/// передан весь дамп. Для v1/v2 нужен весь дамп (checksum по всему size).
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
            header.mem_flags = 0;
            header.region_count = 0;
            header.first_unsaved = u64::MAX;
            header.kaslr_slide = 0;
            header.diag_off = 0; header.diag_len = 0; header.diag_flags = 0;
            header.cpu_count = 0; header.task_count = 0; header.module_count = 0;
            header.modsym_off = 0; header.modsym_len = 0;
        }
        2 => {
            header.mem_flags = 0;
            header.region_count = 0;
            header.first_unsaved = u64::MAX;
            header.kaslr_slide = 0;
            header.diag_off = 0; header.diag_len = 0; header.diag_flags = 0;
            header.cpu_count = 0; header.task_count = 0; header.module_count = 0;
            header.modsym_off = 0; header.modsym_len = 0;
        }
        3 => {
            // Поля v4/v5 в хвосте заголовка v3 — нули; не доверяем мусору.
            header.diag_off = 0;
            header.diag_len = 0;
            header.diag_flags = 0;
            header.cpu_count = 0;
            header.task_count = 0;
            header.module_count = 0;
            header.modsym_off = 0;
            header.modsym_len = 0;
        }
        DIAG_VERSION => {
            // v4: таблицы символов модулей ещё нет.
            header.modsym_off = 0;
            header.modsym_len = 0;
        }
        VERSION => {}
        _ => return Err("unsupported version"),
    }
    let size = header.size as usize;
    if !(HEADER_SIZE..=DUMP_SIZE).contains(&size) {
        return Err("invalid size");
    }
    if header.version >= 3 {
        if header_checksum(&header) != header.checksum {
            return Err("checksum MISMATCH");
        }
        if data.len() >= size && fnv1a(&data[HEADER_SIZE..size]) != header.stream_checksum {
            return Err("stream checksum MISMATCH");
        }
    } else {
        if size > data.len() {
            return Err("invalid size");
        }
        let mut copy = data[..size].to_vec();
        let at = core::mem::offset_of!(DumpHeader, checksum);
        copy[at..at + 4].fill(0);
        if fnv1a(&copy) != header.checksum {
            return Err("checksum MISMATCH");
        }
    }
    if header.kaslr_slide % KASLR_SLIDE_ALIGN != 0 || header.kaslr_slide >= KASLR_WINDOW {
        return Err("invalid kaslr slide");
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
    if header.version >= 3 {
        // v5: секция символов модулей сразу после журнала; v3/v4 — нет.
        if header.modsym_len as usize > MODSYM_BYTES
            || (header.modsym_len == 0 && header.modsym_off != 0 && header.modsym_off as usize != end)
            || (header.modsym_len > 0 && header.modsym_off as usize != end)
        {
            return Err("invalid modsym section");
        }
        end += header.modsym_len as usize;
        validate_diag(&header, end)?;
        validate_mem_layout(&header, end + header.diag_len as usize, size)?;
        // Записи диагностики проверяем, если секция в переданном префиксе.
        if header.version >= DIAG_VERSION && data.len() >= header.regions_off as usize {
            validate_diag_records(&parse_diag(data, &header)?)?;
        }
        // Регионы проверяем, если они попали в переданный префикс.
        if data.len() >= header.mem_data_off as usize {
            let regions = parse_regions(data, &header)?;
            validate_regions(&regions)?;
        }
        // Индекс проверяем, если передан весь дамп.
        if data.len() >= size {
            validate_index(data, &header)?;
        }
    } else if end != size {
        return Err("invalid section size");
    }
    Ok(Some(header))
}

fn validate_mem_layout(h: &DumpHeader, sections_end: usize, size: usize) -> Result<(), &'static str> {
    let bad = "invalid memory image layout";
    if h.mem_flags & !FLAG_TRUNCATED != 0
        || h.region_count as usize > MAX_REGIONS
        || h.chunk_count as usize > MAX_CHUNKS
        || h.regions_off as usize != sections_end
        || h.regions_len as usize != h.region_count as usize * REGION_BYTES
        || h.mem_data_off as usize != h.regions_off as usize + h.regions_len as usize
        || h.index_off as usize != h.mem_data_off as usize + h.mem_data_len as usize
        || h.index_len as usize != h.chunk_count as usize * CHUNK_ENTRY_BYTES
        || h.index_off as usize + h.index_len as usize != size
        || h.ram_saved > h.ram_total
        || (h.mem_flags & FLAG_TRUNCATED == 0) != (h.first_unsaved == u64::MAX)
    {
        return Err(bad);
    }
    Ok(())
}

pub(super) fn parse_regions(data: &[u8], h: &DumpHeader) -> Result<Vec<MemRegion>, &'static str> {
    let (off, len) = (h.regions_off as usize, h.regions_len as usize);
    let bytes = data.get(off..off + len).ok_or("invalid region table")?;
    let mut out = Vec::with_capacity(h.region_count as usize);
    for chunk in bytes.chunks_exact(REGION_BYTES) {
        out.push(MemRegion::decode(chunk).ok_or("invalid region table")?);
    }
    Ok(out)
}

fn validate_regions(regions: &[MemRegion]) -> Result<(), &'static str> {
    let mut prev_end = 0u64;
    for r in regions {
        if r.len == 0
            || r.start % CHUNK_PAGE != 0
            || r.len % CHUNK_PAGE != 0
            || r.start < prev_end
            || r.start.checked_add(r.len).is_none()
        {
            return Err("invalid region table");
        }
        prev_end = r.start + r.len;
    }
    Ok(())
}

pub(super) fn parse_index(data: &[u8], h: &DumpHeader) -> Result<Vec<ChunkEntry>, &'static str> {
    let (off, len) = (h.index_off as usize, h.index_len as usize);
    let bytes = data.get(off..off + len).ok_or("invalid chunk index")?;
    let mut out = Vec::with_capacity(h.chunk_count as usize);
    for chunk in bytes.chunks_exact(CHUNK_ENTRY_BYTES) {
        out.push(ChunkEntry::decode(chunk).ok_or("invalid chunk index")?);
    }
    Ok(out)
}

fn validate_index(data: &[u8], h: &DumpHeader) -> Result<(), &'static str> {
    let index = parse_index(data, h)?;
    let mut prev_page: Option<u32> = None;
    for e in &index {
        if !matches!(e.kind, CHUNK_RLE | CHUNK_RAW)
            || e.len == 0
            || e.len as usize > CHUNK_PAGE as usize
            || (e.kind == CHUNK_RAW && e.len as u64 != CHUNK_PAGE)
            || e.off as usize + e.len as usize > h.mem_data_len as usize
            || prev_page.is_some_and(|p| e.page <= p)
        {
            return Err("invalid chunk index");
        }
        prev_page = Some(e.page);
    }
    Ok(())
}

/// Кодирует страницу: RLE-токены (token < 128 — литералы token+1 байт;
/// token >= 128 — повтор следующего байта token-127 раз), если RLE не короче
/// страницы — raw. Возвращает (вид, длина в `out`).
pub(super) fn encode_chunk(page: &[u8; CHUNK_PAGE as usize], out: &mut [u8; CHUNK_PAGE as usize]) -> (u8, usize) {
    let n = page.len();
    let mut i = 0usize;
    let mut o = 0usize;
    while i < n {
        // Длина серии одинаковых байт от i.
        let mut run = 1usize;
        while i + run < n && page[i + run] == page[i] && run < 128 {
            run += 1;
        }
        if run >= 3 {
            if o + 2 > n {
                out.copy_from_slice(page);
                return (CHUNK_RAW, n);
            }
            out[o] = (run + 127) as u8;
            out[o + 1] = page[i];
            o += 2;
            i += run;
        } else {
            // Литералы до следующей серии >= 3 или 128 байт.
            let start = i;
            i += run;
            while i < n && i - start < 128 {
                let mut r = 1usize;
                while i + r < n && page[i + r] == page[i] && r < 3 {
                    r += 1;
                }
                if r >= 3 {
                    break;
                }
                i += r.min(128 - (i - start));
            }
            let lit = i - start;
            if o + 1 + lit > n {
                out.copy_from_slice(page);
                return (CHUNK_RAW, n);
            }
            out[o] = (lit - 1) as u8;
            out[o + 1..o + 1 + lit].copy_from_slice(&page[start..i]);
            o += 1 + lit;
        }
    }
    if o >= n {
        out.copy_from_slice(page);
        (CHUNK_RAW, n)
    } else {
        (CHUNK_RLE, o)
    }
}

/// Декодирует чанк ровно в одну страницу; лишние/недостающие байты — ошибка.
pub(super) fn decode_chunk(kind: u8, data: &[u8], out: &mut [u8; CHUNK_PAGE as usize]) -> Result<(), &'static str> {
    match kind {
        CHUNK_RAW => {
            if data.len() != out.len() {
                return Err("invalid raw chunk");
            }
            out.copy_from_slice(data);
            Ok(())
        }
        CHUNK_RLE => {
            let (mut i, mut o) = (0usize, 0usize);
            while i < data.len() {
                let token = data[i];
                i += 1;
                if token < 128 {
                    let lit = token as usize + 1;
                    if i + lit > data.len() || o + lit > out.len() {
                        return Err("invalid RLE chunk");
                    }
                    out[o..o + lit].copy_from_slice(&data[i..i + lit]);
                    i += lit;
                    o += lit;
                } else {
                    let run = token as usize - 127;
                    if i >= data.len() || o + run > out.len() {
                        return Err("invalid RLE chunk");
                    }
                    out[o..o + run].fill(data[i]);
                    i += 1;
                    o += run;
                }
            }
            if o != out.len() {
                return Err("invalid RLE chunk");
            }
            Ok(())
        }
        _ => Err("invalid chunk kind"),
    }
}

/// Страница целиком нулевая? Проверка словами — сканирование RAM на пути
/// паники не должно быть побайтовым.
pub(super) fn page_is_zero(page: &[u8; CHUNK_PAGE as usize]) -> bool {
    page.chunks_exact(8).all(|w| u64::from_le_bytes(w.try_into().expect("8 bytes")) == 0)
}

/// Читает диапазон физической памяти из полного образа дампа (хост-тесты;
/// ядро читает те же структуры через VFS по смещениям).
#[allow(dead_code)] // ядро читает через VFS; эта версия — для хост-тестов
pub(super) fn mem_read(data: &[u8], phys: u64, len: usize) -> Result<Vec<u8>, &'static str> {
    let h = header_of(data)?.ok_or("no crash dump recorded")?;
    if h.version < 3 {
        return Err("dump has no memory image (format v2 or older)");
    }
    if data.len() < h.size as usize {
        return Err("dump image is truncated on disk");
    }
    let regions = parse_regions(data, &h)?;
    let index = parse_index(data, &h)?;
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let addr = phys + done as u64;
        let page_no = addr / CHUNK_PAGE;
        let in_page = (addr % CHUNK_PAGE) as usize;
        let take = (CHUNK_PAGE as usize - in_page).min(len - done);
        if !regions.iter().any(|r| addr >= r.start && addr < r.start + r.len) {
            return Err("address is not in a saved RAM region");
        }
        if h.first_unsaved != u64::MAX && page_no * CHUNK_PAGE >= h.first_unsaved {
            return Err("address was not saved (dump truncated, WP9.8b)");
        }
        if let Ok(at) = index.binary_search_by_key(&(page_no as u32), |e| e.page) {
            let e = index[at];
            let off = h.mem_data_off as usize + e.off as usize;
            let bytes = data.get(off..off + e.len as usize).ok_or("invalid chunk index")?;
            if fnv1a(bytes) != e.fnv {
                return Err("chunk checksum MISMATCH");
            }
            let mut page = [0u8; CHUNK_PAGE as usize];
            decode_chunk(e.kind, bytes, &mut page)?;
            out[done..done + take].copy_from_slice(&page[in_page..in_page + take]);
        }
        // Страницы нет в индексе — она была нулевой, out уже нули.
        done += take;
    }
    Ok(out)
}

/// Пишет заголовок v1/v2 в начало буфера и проставляет checksum по `size`
/// байтам (хост-фикстуры; ядро v3 пишет заголовок отдельно, последним).
#[allow(dead_code)] // хост-фикстуры v1/v2; ядро v3 пишет заголовок само
pub(super) fn encode(buf: &mut [u8], mut h: DumpHeader) {
    h.checksum = 0;
    // SAFETY: заголовок помещается в первые HEADER_SIZE байт (const assert),
    // вызывающий гарантирует буфер не короче заголовка.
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

/// Строка hex+ASCII для `dumpcat mem` (магия видна текстом).
pub(super) fn mem_hex_line(addr: u64, bytes: &[u8]) -> String {
    let mut line = format!("    {:#018x}:", addr);
    for b in bytes {
        let _ = write!(line, " {:02x}", b);
    }
    for _ in bytes.len()..16 {
        line.push_str("   ");
    }
    line.push_str("  |");
    for &b in bytes {
        line.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
    }
    line.push('|');
    line
}

fn timestamp(value: u64) -> String {
    let Some(date) = crate::rtc::DateTime::unpack(value) else { return String::from("unknown") };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", date.year, date.month, date.day,
            date.hour, date.minute, date.second)
}

/// Рендер dumpcat. `lookup` — символы ядра текущей сборки (вызывается
/// только при точном совпадении build-id), `module_symbol` — символ
/// модуля по смещению от его базы (вызывается только при точном
/// совпадении имени и хэша образа с загруженным модулем из
/// `current_modules`): неподходящие символы не подставляются никогда.
/// 15.5 строка 10: разобранная секция символов модулей дампа.
/// `modules`: (имя, start, end); `symbols`: (адрес, размер, "модуль:символ").
/// Битые строки пропускаются: секция — диагностика, её порча не должна
/// прятать остальной дамп (целостность файла уже проверена checksum).
fn parse_modsym(data: &[u8], h: &DumpHeader) -> (Vec<(String, u64, u64)>, Vec<(u64, u64, String)>) {
    let mut modules = Vec::new();
    let mut symbols = Vec::new();
    let (off, len) = (h.modsym_off as usize, h.modsym_len as usize);
    let Some(bytes) = data.get(off..off + len) else { return (modules, symbols) };
    for line in String::from_utf8_lossy(bytes).lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("M") => {
                if let (Some(name), Some(start), Some(end)) = (parts.next(), parts.next(), parts.next())
                    && let (Ok(start), Ok(end)) =
                        (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
                    && start < end
                {
                    modules.push((String::from(name), start, end));
                }
            }
            Some("S") => {
                if let (Some(addr), Some(size), Some(name)) = (parts.next(), parts.next(), parts.next())
                    && let (Ok(addr), Ok(size)) =
                        (u64::from_str_radix(addr, 16), u64::from_str_radix(size, 16))
                {
                    symbols.push((addr, size, String::from(name)));
                }
            }
            _ => {}
        }
    }
    symbols.sort_by_key(|(addr, _, _)| *addr);
    (modules, symbols)
}

/// Символизация адреса кадра по секции модулей дампа: область модулей
/// фиксирована и от KASLR slide не зависит, адрес не переводится.
/// Возвращает готовую строку `<модуль>:<символ>+<смещение>` либо
/// `<модуль>+<смещение>`, если экспорта перед адресом нет.
fn modsym_lookup(
    modules: &[(String, u64, u64)],
    symbols: &[(u64, u64, String)],
    probe: u64,
    addr: u64,
) -> Option<String> {
    let (name, start, _) = modules.iter().find(|(_, start, end)| probe >= *start && probe < *end)?;
    match symbols.iter().rev().find(|(sym_addr, _, _)| *sym_addr <= probe) {
        Some((sym_addr, _, sym)) if sym.len() > name.len() && sym.starts_with(name.as_str()) && sym.as_bytes()[name.len()] == b':' => {
            Some(format!("{}+{:#x}", sym, addr - sym_addr))
        }
        _ => Some(format!("{}+{:#x}", name, addr - start)),
    }
}

pub(super) fn render<'a>(
    data: &[u8], current: u64, current_slide: u64,
    lookup: impl Fn(u64) -> Option<(&'a str, u64)>,
    current_modules: &[CurrentModule],
    module_symbol: impl Fn(&ModuleRecord, u64) -> Option<String>,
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
    let diag = parse_diag(data, &h).unwrap_or_default();
    let (dump_modules, dump_symbols) = parse_modsym(data, &h);
    // Символизация адреса дампа строго по идентичности: адрес внутри
    // диапазона модуля — только при точном совпадении образа модуля;
    // иначе адрес ядра — только при точном build-id (со сдвигом slide).
    let symbolize = |addr: u64, is_return: bool| -> Option<String> {
        let probe = if is_return { addr.wrapping_sub(1) } else { addr };
        // Секция символов дампа — идентичность той загрузки (строка 10).
        if let Some(sym) = modsym_lookup(&dump_modules, &dump_symbols, probe, addr) {
            return Some(sym);
        }
        if let Some(m) = diag.modules.iter().find(|m| probe >= m.start && probe < m.end) {
            let exact = current_modules.iter().any(|c| c.name == m.name_str() && c.image_hash == m.image_hash);
            return if exact { module_symbol(m, probe.wrapping_sub(m.base)) } else { None };
        }
        if !names {
            return None;
        }
        let translated = probe.wrapping_sub(h.kaslr_slide).wrapping_add(current_slide);
        lookup(translated).map(|(name, off)| format!("{}+{:#x}", name, off + u64::from(is_return)))
    };
    if h.version >= 3 {
        // Slide той загрузки: оператор консоли видит его в dumpcat
        // (дамп и так помечен чувствительным ниже).
        out.push(format!("  kaslr slide: {:#x} (dump boot)", h.kaslr_slide));
        out.push(format!("  {}", SENSITIVE_WARNING));
        let mut mem = format!(
            "  mem: {} regions, {} chunks ({} zero pages skipped), {}/{} bytes RAM saved, {} bytes encoded",
            h.region_count, h.chunk_count, h.zero_pages, h.ram_saved, h.ram_total, h.mem_data_len
        );
        if h.mem_flags & FLAG_TRUNCATED != 0 {
            let _ = write!(mem, "; TRUNCATED at phys {:#x} (reserve cap, WP9.8b)", h.first_unsaved);
        }
        out.push(mem);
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
    // 15.5 строка 10: модули, загруженные на момент краша, и их символы
    // из секции дампа — точная идентичность той загрузки, поэтому имена
    // модулей показываются и при несовпадении build-id ядра.
    if !dump_modules.is_empty() {
        let list: Vec<String> = dump_modules
            .iter()
            .map(|(name, start, end)| format!("{} {:#x}-{:#x}", name, start, end))
            .collect();
        out.push(format!("  modules at crash: {}", list.join(", ")));
    }
    let frames = (h.frames as usize).min(MAX_FRAMES);
    out.push(format!("  backtrace ({} frames):", frames));
    for (i, ret) in h.backtrace[..frames].iter().enumerate() {
        // Кадр #0 — сам RIP, остальные — адреса возврата (имя по addr - 1).
        match symbolize(*ret, i != 0) {
            Some(name) => out.push(format!("    #{:<2} {:#018x} {}", i, ret, name)),
            None => out.push(format!("    #{:<2} {:#018x}", i, ret)),
        }
    }
    if h.version >= DIAG_VERSION {
        render_diag(&mut out, &h, &diag, current_modules, &symbolize);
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

/// Секция диагностики v4: стеки всех захваченных CPU, задачи, модули.
fn render_diag(
    out: &mut Vec<String>,
    h: &DumpHeader,
    diag: &Diag,
    current_modules: &[CurrentModule],
    symbolize: &dyn Fn(u64, bool) -> Option<String>,
) {
    let others = diag.cpus.iter().filter(|c| c.method != CPU_INITIATOR).count();
    out.push(format!(
        "  cpus: {} captured ({} other halted{})",
        diag.cpus.len(),
        others,
        if h.diag_flags & DIAG_CPUS_INCOMPLETE != 0 { ", INCOMPLETE" } else { "" }
    ));
    for c in &diag.cpus {
        let method = match c.method {
            CPU_INITIATOR => "initiator",
            CPU_VIA_IPI => "stop-ipi",
            _ => "nmi",
        };
        let pid = if c.pid == PID_UNKNOWN { String::from("?") } else { format!("{}", c.pid) };
        let rip_name = symbolize(c.rip, false).map(|n| format!(" {}", n)).unwrap_or_default();
        out.push(format!(
            "  cpu {}: pid {} via {} rip {:#018x}{} rsp {:#018x} rbp {:#018x} rflags {:#x}",
            c.slot, pid, method, c.rip, rip_name, c.rsp, c.rbp, c.rflags
        ));
        for (i, ret) in c.backtrace[..(c.frames as usize).min(CPU_FRAMES)].iter().enumerate() {
            match symbolize(*ret, i != 0) {
                Some(name) => out.push(format!("    cpu{} #{:<2} {:#018x} {}", c.slot, i, ret, name)),
                None => out.push(format!("    cpu{} #{:<2} {:#018x}", c.slot, i, ret)),
            }
        }
    }
    if h.diag_flags & DIAG_TASKS_UNAVAILABLE != 0 {
        out.push(String::from(
            "  tasks: unavailable (scheduler lock was held by a halted CPU; not guessed)",
        ));
    } else {
        out.push(format!(
            "  tasks: {} captured{}",
            diag.tasks.len(),
            if h.diag_flags & DIAG_TASKS_TRUNCATED != 0 { " (TRUNCATED)" } else { "" }
        ));
        for t in &diag.tasks {
            out.push(format!(
                "  task pid {} ppid {} uid {} gid {} cpu {} {}{} {}",
                t.pid, t.parent, t.uid, t.gid, t.home_cpu, t.state_label(),
                if t.state & 0x100 != 0 { "/stopped" } else { "" },
                t.name_str()
            ));
        }
    }
    if h.diag_flags & DIAG_MODULES_UNAVAILABLE != 0 {
        out.push(String::from(
            "  modules: unavailable (module table lock was held by a halted CPU; not guessed)",
        ));
    } else {
        out.push(format!("  modules: {} loaded at crash", diag.modules.len()));
        for m in &diag.modules {
            let identity = match current_modules.iter().find(|c| c.name == m.name_str()) {
                Some(c) if c.image_hash == m.image_hash => "identity match (loaded)",
                Some(_) => "identity MISMATCH (loaded image differs; symbols not substituted)",
                None => "not loaded (symbols not substituted)",
            };
            out.push(format!(
                "  module {}: {:#x}..{:#x} image fnv1a64:{:016x} {}",
                m.name_str(), m.start, m.end, m.image_hash, identity
            ));
        }
    }
}
