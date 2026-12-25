//! Host tests for the kernel's on-disk codec, RTC sampling and dumpcat renderer.
extern crate alloc;

#[allow(dead_code)]
#[path = "../kernel/src/crashdump/format.rs"]
mod format;
#[allow(dead_code)]
#[path = "../kernel/src/rtc/calendar.rs"]
mod rtc;
#[cfg(not(test))]
#[allow(dead_code)]
#[path = "../kernel/src/kallsyms.rs"]
mod kallsyms;

use format::*;

fn fixture(build_id: u64, address: u64) -> DumpHeader {
    let boot = rtc::DateTime { year: 2026, month: 12, day: 17, hour: 10, minute: 0, second: 0 };
    let mut header = DumpHeader {
        magic: MAGIC, version: 2, size: HEADER_SIZE as u32, seq: 1, kind: KIND_PANIC,
        cpu: 0, pid: 1, vector: 0, frames: 2, error_code: 0, uptime_ms: 5000,
        boot_rtc: boot.pack(), crash_rtc: rtc::DateTime { second: 5, ..boot }.pack(), build_id,
        regs_valid: 0, halted: 1, halt_targets: 1, msg_len: 12, loc_len: 0,
        stack_len: 0, code_len: 0, log_len: 0, stack_off: HEADER_SIZE as u32,
        code_off: HEADER_SIZE as u32, log_off: HEADER_SIZE as u32, checksum: 0,
        regs: [0; 20], cr: [0; 4], backtrace: [0; MAX_FRAMES], stack_addr: 0,
        code_addr: address.wrapping_sub(CODE_BEFORE), msg: [0; 256], loc: [0; 128],
        mem_flags: 0, region_count: 0, regions_off: 0, regions_len: 0,
        mem_data_off: 0, mem_data_len: 0, index_off: 0, index_len: 0,
        chunk_count: 0, zero_pages: 0, ram_total: 0, ram_saved: 0,
        first_unsaved: u64::MAX, stream_checksum: 0, reserved: 0, kaslr_slide: 0,
        diag_off: 0, diag_len: 0, diag_flags: 0, cpu_count: 0, task_count: 0, module_count: 0,
        modsym_off: 0, modsym_len: 0,
    };
    header.msg[..12].copy_from_slice(b"host fixture");
    header.regs[16] = address;
    header.backtrace[..2].copy_from_slice(&[address, address + 1]);
    header
}

#[cfg(test)]
fn no_lookup(data: &[u8], current: u64) -> String {
    render(data, current, 0, |_| panic!("unexpected symbol lookup"), &[], |_, _| panic!("unexpected module lookup"), &[""; 32]).unwrap().join("\n")
}

#[test]
fn legacy_and_unknown() {
    let mut data = vec![0u8; 65536];
    assert!(header_of(&data).unwrap().is_none());
    for (version, saved, current) in [(1, 7, 7), (2, 0, 7), (2, 7, 0), (2, 0, 0), (2, 7, 8)] {
        let mut header = fixture(saved, 0x1234);
        header.version = version;
        if version == 2 { header.crash_rtc = u64::MAX; }
        encode(&mut data, header);
        let text = no_lookup(&data, current);
        assert!(text.contains(if current == 8 { "build-id mismatch" } else { "unknown build-id" }));
        assert!(text.contains("crash time: unknown"));
        assert!(text.contains("#0  0x0000000000001234\n"));
    }
}

#[test]
fn corrupt_header() {
    let mut data = vec![0u8; 65536];
    let mut header = fixture(7, 42);
    encode(&mut data, header);
    for length in [0, 8, 112, 896, 1023] {
        assert!(header_of(&data[..length]).is_err());
    }
    for size in [0u32, 1, 111, 1023, 65537, u32::MAX] {
        data[12..16].copy_from_slice(&size.to_le_bytes());
        assert!(no_lookup(&data, 7).contains("invalid size"));
    }
    encode(&mut data, header);
    data[904] ^= 1;
    assert!(no_lookup(&data, 7).contains("checksum MISMATCH"));
    header.log_off = u32::MAX;
    encode(&mut data, header);
    assert!(no_lookup(&data, 7).contains("invalid section"));
    header.version = 6;
    encode(&mut data, header);
    assert!(no_lookup(&data, 7).contains("unsupported version"));
}


/// Собирает валидный v3-дамп: регион 0x100000..0x104000 (4 страницы):
/// магия+RLE, нулевая, raw-паттерн, нулевая. truncated=true добавляет
/// флаг и first_unsaved на третьей странице (её чанк при этом не пишем).
#[cfg(test)]
fn fixture_v3(truncated: bool) -> Vec<u8> {
    fixture_v3_slide(truncated, 0, 0x1234)
}

#[cfg(test)]
fn fixture_v3_slide(truncated: bool, slide: u64, address: u64) -> Vec<u8> {
    fixture_v3_slide_modsym(truncated, slide, address, b"")
}

#[cfg(test)]
fn fixture_v3_slide_modsym(truncated: bool, slide: u64, address: u64, modsym: &[u8]) -> Vec<u8> {
    let mut page0 = [0u8; CHUNK_PAGE as usize];
    page0[..15].copy_from_slice(b"QAH-WP98-MARKER");
    page0[2048..2063].copy_from_slice(b"QAH-WP98-MARKER");
    let mut page2 = [0u8; CHUNK_PAGE as usize];
    for (i, b) in page2.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let pages: [(u32, &[u8; CHUNK_PAGE as usize]); 2] = [(0x100, &page0), (0x102, &page2)];
    let stored = if truncated { 1 } else { 2 };

    let mut header = fixture(7, address);
    // Секция символов модулей — v5 (слияние строк 10+11); без неё v3.
    header.version = if modsym.is_empty() { 3 } else { VERSION };
    header.kaslr_slide = slide;
    header.modsym_off = if modsym.is_empty() { 0 } else { HEADER_SIZE as u32 };
    header.modsym_len = modsym.len() as u32;
    header.diag_off = if modsym.is_empty() { 0 } else { (HEADER_SIZE + modsym.len()) as u32 };
    header.regions_off = (HEADER_SIZE + modsym.len()) as u32;
    header.region_count = 1;
    header.regions_len = REGION_BYTES as u32;
    header.mem_data_off = header.regions_off + header.regions_len;
    header.ram_total = 4 * CHUNK_PAGE;
    header.zero_pages = 2;
    if truncated {
        header.mem_flags = FLAG_TRUNCATED;
        header.first_unsaved = 0x102000;
        header.ram_saved = 2 * CHUNK_PAGE;
    } else {
        header.ram_saved = 4 * CHUNK_PAGE;
    }

    let mut data = vec![0u8; HEADER_SIZE];
    data.extend_from_slice(modsym);
    let mut region = [0u8; REGION_BYTES];
    MemRegion { start: 0x100000, len: 4 * CHUNK_PAGE, ty: 7, pad: 0 }.encode(&mut region);
    data.extend_from_slice(&region);
    let mut index = Vec::new();
    for (page_no, page) in &pages[..stored] {
        let mut encoded = [0u8; CHUNK_PAGE as usize];
        let (kind, len) = encode_chunk(page, &mut encoded);
        let mut fnv = Fnv::new();
        fnv.update(&encoded[..len]);
        index.push(ChunkEntry {
            page: *page_no,
            off: (data.len() - header.mem_data_off as usize) as u32,
            len: len as u16,
            kind,
            pad: 0,
            fnv: fnv.get(),
        });
        data.extend_from_slice(&encoded[..len]);
    }
    header.mem_data_len = (data.len() - header.mem_data_off as usize) as u32;
    header.index_off = data.len() as u32;
    header.chunk_count = stored as u32;
    for entry in &index {
        let mut bytes = [0u8; CHUNK_ENTRY_BYTES];
        entry.encode(&mut bytes);
        data.extend_from_slice(&bytes);
    }
    header.index_len = (data.len() - header.index_off as usize) as u32;
    header.size = data.len() as u32;
    let mut stream = Fnv::new();
    stream.update(&data[HEADER_SIZE..]);
    header.stream_checksum = stream.get();
    header.checksum = header_checksum(&header);
    // SAFETY: заголовок помещается в первые HEADER_SIZE байт.
    unsafe { core::ptr::write_unaligned(data.as_mut_ptr() as *mut DumpHeader, header) };
    data
}

#[test]
fn v3_mem_image() {
    let data = fixture_v3(false);
    let h = header_of(&data).unwrap().unwrap();
    assert_eq!((h.version, h.chunk_count, h.zero_pages), (3, 2, 2));
    // Префикс (только заголовок) тоже валиден: dumpcat/init не читают весь резерв.
    assert!(header_of(&data[..HEADER_SIZE]).unwrap().is_some());
    let text = render(&data, 7, 0, |_| None, &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(text.contains("WARNING: crash dump contains raw RAM"));
    assert!(text.contains("mem: 1 regions, 2 chunks (2 zero pages skipped)"));
    assert!(text.contains("build-id: 0000000000000007 (match)"));
    // Магия страницы кучи, нулевая страница, raw-страница, переход через границу.
    assert_eq!(&mem_read(&data, 0x100000, 15).unwrap(), b"QAH-WP98-MARKER");
    assert_eq!(&mem_read(&data, 0x100800, 15).unwrap(), b"QAH-WP98-MARKER");
    assert!(mem_read(&data, 0x101000, 256).unwrap().iter().all(|b| *b == 0));
    let raw = mem_read(&data, 0x102000, 512).unwrap();
    assert!(raw.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8));
    assert_eq!(mem_read(&data, 0x100ff0, 32).unwrap().len(), 32);
    // Вне регионов — честная ошибка.
    assert!(mem_read(&data, 0x40000000, 16).unwrap_err().contains("not in a saved RAM region"));
}

#[test]
fn v3_truncated_and_corrupt() {
    let data = fixture_v3(true);
    let text = render(&data, 7, 0, |_| None, &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(text.contains("TRUNCATED at phys 0x102000"));
    assert_eq!(&mem_read(&data, 0x100000, 15).unwrap(), b"QAH-WP98-MARKER");
    assert!(mem_read(&data, 0x102000, 16).unwrap_err().contains("was not saved"));
    // Порча данных чанка ловится stream checksum на полном образе.
    let mut bad = fixture_v3(false);
    let at = bad.len() - CHUNK_ENTRY_BYTES - 1;
    bad[at] ^= 1;
    assert!(matches!(header_of(&bad), Err(e) if e.contains("stream checksum MISMATCH")));
    // Порча заголовка ловится checksum заголовка даже на префиксе.
    let mut bad = fixture_v3(false);
    bad[40] ^= 1;
    assert!(matches!(header_of(&bad[..HEADER_SIZE]), Err(e) if e.contains("checksum MISMATCH")));
}

#[test]
fn v3_kaslr_slide_translates_backtrace() {
    // WP10.3.3: дамп записан при slide 0x10000, читается при slide 0:
    // lookup обязан получить адрес, переведённый на текущую базу.
    let slide = 0x1_0000u64;
    let address = 0xFFFF_FFFF_8000_1000 + slide;
    let data = fixture_v3_slide(false, slide, address);
    let h = header_of(&data).unwrap().unwrap();
    assert_eq!(h.kaslr_slide, slide);
    let probes = std::cell::RefCell::new(Vec::new());
    let text = render(&data, 7, 0, |probe| {
        probes.borrow_mut().push(probe);
        Some(("kernel::demo", 0x10))
    }, &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(text.contains("kaslr slide: 0x10000 (dump boot)"), "{text}");
    assert!(text.contains("kernel::demo+0x10"), "{text}");
    // Кадр #0 — RIP как есть минус slide дампа; #1 — адрес возврата - 1 - slide.
    assert_eq!(*probes.borrow(), vec![address - slide, address - slide]);
    // Тот же дамп при том же текущем slide: перевод — тождество.
    let probes2 = std::cell::RefCell::new(Vec::new());
    render(&data, 7, slide, |probe| {
        probes2.borrow_mut().push(probe);
        Some(("kernel::demo", 0x10))
    }, &[], |_, _| None, &[""; 32]).unwrap();
    assert_eq!(*probes2.borrow(), vec![address, address]);
    // Невыровненный slide — битый заголовок, а не чужие имена.
    let bad = fixture_v3_slide(false, 0x1000, address);
    assert!(matches!(header_of(&bad), Err(e) if e.contains("invalid kaslr slide")));
}

/// Собирает валидный v4-дамп: 3 CPU (инициатор, stop-ipi, nmi), 2 задачи,
/// 1 модуль; RAM — одна нулевая страница без чанков.
#[cfg(test)]
fn fixture_v4() -> Vec<u8> {
    const KERNEL: u64 = 0xFFFF_FFFF_8000_1000;
    const MODULE: u64 = 0xFFFF_D000_0000_0000;
    let mut header = fixture(7, KERNEL);
    header.version = DIAG_VERSION;
    header.halted = 2;
    header.halt_targets = 2;
    header.diag_off = HEADER_SIZE as u32;
    header.cpu_count = 3;
    header.task_count = 2;
    header.module_count = 1;
    header.diag_len = (3 * CPU_RECORD_BYTES + 2 * TASK_RECORD_BYTES + MODULE_RECORD_BYTES) as u32;
    header.regions_off = header.diag_off + header.diag_len;
    header.region_count = 1;
    header.regions_len = REGION_BYTES as u32;
    header.mem_data_off = header.regions_off + header.regions_len;
    header.mem_data_len = 0;
    header.index_off = header.mem_data_off;
    header.index_len = 0;
    header.chunk_count = 0;
    header.zero_pages = 1;
    header.ram_total = CHUNK_PAGE;
    header.ram_saved = CHUNK_PAGE;

    let cpus = [
        CpuRecord { slot: 0, pid: 5, method: CPU_INITIATOR, frames: 2,
            rip: KERNEL, rsp: 0x1000, rbp: 0x2000, rflags: 0x202,
            backtrace: { let mut b = [0; CPU_FRAMES]; b[0] = KERNEL; b[1] = KERNEL + 0x100; b } },
        CpuRecord { slot: 1, pid: 0, method: CPU_VIA_IPI, frames: 2,
            rip: KERNEL + 0x2000, rsp: 0x3000, rbp: 0x4000, rflags: 0x202,
            backtrace: { let mut b = [0; CPU_FRAMES]; b[0] = KERNEL + 0x2000; b[1] = MODULE + 0x40; b } },
        CpuRecord { slot: 2, pid: PID_UNKNOWN, method: CPU_VIA_NMI, frames: 1,
            rip: MODULE + 0x80, rsp: 0x5000, rbp: 0, rflags: 0x2,
            backtrace: { let mut b = [0; CPU_FRAMES]; b[0] = MODULE + 0x80; b } },
    ];
    let tasks = [
        TaskRecord { pid: 5, parent: 1, uid: 0, gid: 0, state: 1, home_cpu: 0, name: name_field("shell") },
        TaskRecord { pid: 9, parent: 5, uid: 1000, gid: 1000, state: 2 | 0x100, home_cpu: 1, name: name_field("actor") },
    ];
    let modules = [ModuleRecord {
        name: name_field("hello"), base: MODULE, start: MODULE, end: MODULE + 0x20_0000,
        image_hash: 0xABC, slot: 0, pad: 0,
    }];

    let mut data = vec![0u8; HEADER_SIZE];
    for rec in &cpus {
        let mut bytes = [0u8; CPU_RECORD_BYTES];
        rec.encode(&mut bytes);
        data.extend_from_slice(&bytes);
    }
    for rec in &tasks {
        let mut bytes = [0u8; TASK_RECORD_BYTES];
        rec.encode(&mut bytes);
        data.extend_from_slice(&bytes);
    }
    for rec in &modules {
        let mut bytes = [0u8; MODULE_RECORD_BYTES];
        rec.encode(&mut bytes);
        data.extend_from_slice(&bytes);
    }
    let mut region = [0u8; REGION_BYTES];
    MemRegion { start: 0x100000, len: CHUNK_PAGE, ty: 7, pad: 0 }.encode(&mut region);
    data.extend_from_slice(&region);
    header.size = data.len() as u32;
    finalize_v4(&mut data, header);
    data
}

#[cfg(test)]
fn finalize_v4(data: &mut [u8], mut header: DumpHeader) {
    let mut stream = Fnv::new();
    stream.update(&data[HEADER_SIZE..header.size as usize]);
    header.stream_checksum = stream.get();
    header.checksum = header_checksum(&header);
    // SAFETY: заголовок помещается в первые HEADER_SIZE байт.
    unsafe { core::ptr::write_unaligned(data.as_mut_ptr() as *mut DumpHeader, header) };
}

#[test]
fn v4_diag_identity() {
    let data = fixture_v4();
    let h = header_of(&data).unwrap().unwrap();
    assert_eq!((h.version, h.cpu_count, h.task_count, h.module_count), (4, 3, 2, 1));
    let exact = [CurrentModule { name: "hello".into(), image_hash: 0xABC }];
    let module_symbol = |rec: &ModuleRecord, offset: u64| {
        assert_eq!(rec.name_str(), "hello");
        Some(format!("hello!cos_module_init+{:#x}", offset))
    };
    // Точная идентичность ядра и модуля: имена везде, стеки всех CPU.
    let text = render(&data, 7, 0, |_| Some(("kernel::demo", 0)), &exact, module_symbol, &[""; 32])
        .unwrap().join("\n");
    assert!(text.contains("cpus: 3 captured (2 other halted)"), "{text}");
    assert!(text.contains("cpu 1: pid 0 via stop-ipi"), "{text}");
    assert!(text.contains("cpu 2: pid ? via nmi"), "{text}");
    assert!(text.contains("cpu1 #1"), "{text}");
    assert!(text.contains("hello!cos_module_init+0x3f"), "{text}"); // возврат: addr-1
    assert!(text.contains("hello!cos_module_init+0x80"), "{text}");
    assert!(text.contains("tasks: 2 captured"), "{text}");
    assert!(text.contains("task pid 9 ppid 5 uid 1000 gid 1000 cpu 1 sleep/stopped actor"), "{text}");
    assert!(text.contains("module hello:"), "{text}");
    assert!(text.contains("identity match (loaded)"), "{text}");
    // Другая сборка ядра: ядерных имён нет, точный модуль символизируется.
    let text = render(&data, 8, 0, |_| panic!("kernel lookup on mismatch"), &exact, module_symbol, &[""; 32])
        .unwrap().join("\n");
    assert!(text.contains("build-id mismatch"), "{text}");
    assert!(!text.contains("kernel::demo"), "{text}");
    assert!(text.contains("hello!cos_module_init+0x80"), "{text}");
    // Другая сборка модуля: имя модуля не подставляется, замыкание не зовётся.
    let other = [CurrentModule { name: "hello".into(), image_hash: 0xDEF }];
    let text = render(&data, 7, 0, |_| Some(("kernel::demo", 0)), &other,
        |_, _| panic!("module lookup on mismatch"), &[""; 32]).unwrap().join("\n");
    assert!(text.contains("identity MISMATCH"), "{text}");
    assert!(!text.contains("cos_module_init"), "{text}");
    // Модуль не загружен в читающей сборке.
    let text = render(&data, 7, 0, |_| None, &[], |_, _| panic!("module lookup when absent"), &[""; 32])
        .unwrap().join("\n");
    assert!(text.contains("not loaded (symbols not substituted)"), "{text}");
    // Недоступность снимков честно показывается, а не пустым списком.
    let mut header = h;
    header.diag_flags = DIAG_TASKS_UNAVAILABLE | DIAG_MODULES_UNAVAILABLE;
    header.task_count = 0;
    header.module_count = 0;
    header.diag_len = 3 * CPU_RECORD_BYTES as u32;
    header.regions_off = header.diag_off + header.diag_len;
    header.mem_data_off = header.regions_off + header.regions_len;
    header.index_off = header.mem_data_off;
    let mut short = data[..header.regions_off as usize].to_vec();
    let mut region = [0u8; REGION_BYTES];
    MemRegion { start: 0x100000, len: CHUNK_PAGE, ty: 7, pad: 0 }.encode(&mut region);
    short.extend_from_slice(&region);
    header.size = short.len() as u32;
    finalize_v4(&mut short, header);
    let text = render(&short, 7, 0, |_| None, &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(text.contains("tasks: unavailable"), "{text}");
    assert!(text.contains("modules: unavailable"), "{text}");
}

#[test]
fn v4_diag_corrupt() {
    // Дублирующийся слот CPU и битый метод — секция отвергается целиком.
    for mutate in [
        |d: &mut [u8]| d[HEADER_SIZE + CPU_RECORD_BYTES..HEADER_SIZE + CPU_RECORD_BYTES + 4]
            .copy_from_slice(&0u32.to_le_bytes()),
        |d: &mut [u8]| d[HEADER_SIZE + 8..HEADER_SIZE + 12].copy_from_slice(&9u32.to_le_bytes()),
    ] {
        let mut data = fixture_v4();
        let header = header_of(&data).unwrap().unwrap();
        mutate(&mut data);
        finalize_v4(&mut data, header);
        assert!(matches!(header_of(&data), Err(e) if e.contains("invalid diagnostics")), "{:?}", header_of(&data).err());
    }
    // Счётчик, не сходящийся с длиной секции.
    let mut data = fixture_v4();
    let mut header = header_of(&data).unwrap().unwrap();
    header.task_count = 3;
    finalize_v4(&mut data, header);
    assert!(matches!(header_of(&data), Err(e) if e.contains("invalid diagnostics")));
}

#[test]
fn v3_modsym_symbolizes_module_frames() {
    // 15.5 строка 10: кадр внутри модуля символизируется секцией дампа
    // (модуля в памяти читателя уже нет), slide ядра адрес не трогает,
    // а build-id mismatch имена модулей не прячет — это точная таблица
    // той загрузки, а не чужие символы.
    let base = 0xFFFF_D000_0000_0000u64;
    let crash = base + 0x1520;
    let modsym = format!(
        "M hello {:x} {:x}\nS {:x} 3c hello:cos_module_init\nS {:x} 40 hello:hello_crash\n",
        base,
        base + 0x4000,
        base + 0x14e0,
        crash
    );
    let data = fixture_v3_slide_modsym(false, 0x1_0000, crash + 0x10, modsym.as_bytes());
    let h = header_of(&data).unwrap().unwrap();
    assert_eq!(h.modsym_len as usize, modsym.len());
    // current build-id чужой (8): ядерные имена спрятаны, модульные — нет.
    let text = render(&data, 8, 0, |_| Some(("kernel::wrong", 0)), &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(text.contains("modules at crash: hello 0xffffd00000000000-0xffffd00000004000"), "{text}");
    assert!(text.contains("hello:hello_crash+0x10"), "{text}");
    assert!(!text.contains("kernel::wrong"), "{text}");
    // Старый v3 без секции (off=len=0) валиден и имён модулей не выдумывает.
    let mut old = fixture_v3(false);
    let text = render(&old, 7, 0, |_| None, &[], |_, _| None, &[""; 32]).unwrap().join("\n");
    assert!(!text.contains("modules at crash"), "{text}");
    // Хвост v3 читатель не доверяет: modsym-поля обнуляются до checksum,
    // секция из мусора не выдумывается (v5 — единственный носитель modsym).
    let at = core::mem::offset_of!(DumpHeader, modsym_off);
    old[at..at + 4].copy_from_slice(&12345u32.to_le_bytes());
    let h = header_of(&old).unwrap().unwrap();
    assert_eq!((h.modsym_off, h.modsym_len), (0, 0));
}

#[test]
fn chunk_codec_roundtrip() {
    let mut cases: Vec<[u8; CHUNK_PAGE as usize]> = vec![[0; CHUNK_PAGE as usize], [0xAB; CHUNK_PAGE as usize]];
    let mut pattern = [0u8; CHUNK_PAGE as usize];
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = (i * 37 % 256) as u8;
    }
    cases.push(pattern);
    let mut sparse = [0u8; CHUNK_PAGE as usize];
    sparse[0] = 1;
    sparse[4095] = 2;
    cases.push(sparse);
    for page in &cases {
        let mut encoded = [0u8; CHUNK_PAGE as usize];
        let (kind, len) = encode_chunk(page, &mut encoded);
        let mut decoded = [0xFFu8; CHUNK_PAGE as usize];
        decode_chunk(kind, &encoded[..len], &mut decoded).unwrap();
        assert_eq!(&decoded, page);
        assert_eq!(page_is_zero(page), page.iter().all(|b| *b == 0));
    }
    // Нулевая и однотонная страницы сжимаются в десятки байт.
    let mut encoded = [0u8; CHUNK_PAGE as usize];
    assert!(encode_chunk(&[0; CHUNK_PAGE as usize], &mut encoded).1 <= 64);
    assert!(encode_chunk(&[0xAB; CHUNK_PAGE as usize], &mut encoded).1 <= 64);
    // Битый RLE не декодируется молча.
    let mut out = [0u8; CHUNK_PAGE as usize];
    assert!(decode_chunk(CHUNK_RLE, &[200, 1], &mut out).is_err());
    assert!(decode_chunk(CHUNK_RAW, &[1, 2, 3], &mut out).is_err());
}

#[test]
fn cmos() {
    let mut registers = [0u8; 128];
    registers[13] = 128;
    registers[4] = 0x92;
    registers[7] = 0x29;
    registers[8] = 2;
    registers[9] = 0x24;
    registers[50] = 0x20;
    let read = |values: &[u8]| rtc::sample(50, |reg| values[reg as usize]);
    let date = read(&registers).unwrap();
    assert_eq!((date.year, date.hour), (2024, 12));
    for (index, bad) in [(0, 0x1a), (4, 0), (9, 0x23), (10, 128), (11, 128), (13, 0)] {
        let mut invalid = registers;
        invalid[index] = bad;
        assert!(read(&invalid).is_none());
    }
    registers[11] = 6;
    registers[4] = 23;
    registers[7] = 28;
    registers[9] = 26;
    assert_eq!(rtc::sample(0, |reg| registers[reg as usize]).unwrap().year, 2026);
    assert!(rtc::sample(0, |reg| {
        if reg == 0 { registers[0] += 1; }
        registers[reg as usize]
    }).is_none());
}

#[cfg(not(test))]
fn main() {
    let mut args = std::env::args().skip(1);
    let elf = std::fs::read(args.next().unwrap()).unwrap();
    let dump = args.next().unwrap();
    let table = elf.windows(8).enumerate().find_map(|(offset, magic)| {
        let data = &elf[offset..];
        (magic == b"KSYMTAB3" && kallsyms::validate(data).is_ok()).then_some(data)
    }).unwrap();
    let current = u64::from_be_bytes(table[24..32].try_into().unwrap());
    assert_ne!(current, 0);
    let address = args.next();
    if let Some(hex) = &address {
        let mut data = vec![0u8; 65536];
        encode(&mut data, fixture(current, u64::from_str_radix(hex, 16).unwrap()));
        std::fs::write(&dump, data).unwrap();
    }
    let data = std::fs::read(dump).unwrap();
    let lines = render(&data, current, 0, |probe| kallsyms::lookup_in(table, kallsyms::LINK_BASE, probe), &[], |_, _| None, &[""; 32]).unwrap();
    println!("{}", lines.join("\n"));
    let frames: Vec<_> = lines.iter().filter(|line| line.starts_with("    #")).collect();
    assert_eq!(frames.len(), 2);
    if address.is_some() {
        assert!(lines.iter().any(|line| line.contains("(match)")));
        assert!(frames.iter().all(|line| line.contains("::cmd_crash+")));
    } else {
        assert!(lines.iter().any(|line| line.contains("build-id mismatch")));
        assert!(frames.iter().all(|line| line.split_whitespace().count() == 2));
    }
}
