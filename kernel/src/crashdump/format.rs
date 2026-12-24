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
pub(super) const VERSION: u32 = 3;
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
}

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
        }
        2 => {
            header.mem_flags = 0;
            header.region_count = 0;
            header.first_unsaved = u64::MAX;
            header.kaslr_slide = 0;
        }
        VERSION => {}
        _ => return Err("unsupported version"),
    }
    let size = header.size as usize;
    if !(HEADER_SIZE..=DUMP_SIZE).contains(&size) {
        return Err("invalid size");
    }
    if header.version == VERSION {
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
    if header.version == VERSION {
        validate_mem_layout(&header, end, size)?;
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
    if h.version != VERSION {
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

pub(super) fn render<'a>(
    data: &[u8], current: u64, current_slide: u64,
    lookup: impl Fn(u64) -> Option<(&'a str, u64)>,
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
    if h.version == VERSION {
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
    let frames = (h.frames as usize).min(MAX_FRAMES);
    out.push(format!("  backtrace ({} frames):", frames));
    for (i, ret) in h.backtrace[..frames].iter().enumerate() {
        // Кадр #0 — сам RIP, остальные — адреса возврата (имя по addr - 1).
        // WP10.3.3: адрес записан при slide дампа; имя ищется по адресу
        // той же функции в текущей загрузке.
        let probe = if i == 0 { *ret } else { ret.wrapping_sub(1) }
            .wrapping_sub(h.kaslr_slide)
            .wrapping_add(current_slide);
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
