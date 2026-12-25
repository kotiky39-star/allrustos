//! WP6.4: драйвер NVMe (PCIe SSD).
//!
//! Контроллер NVMe (PCI 01:08) управляется через регистры BAR0 (MMIO) и
//! две пары очередей в памяти: admin (команды IDENTIFY, создание очередей)
//! и одна IO-очередь фиксированной глубины [`QSIZE`]. Каждая очередь —
//! кольцо 64-байтных записей (SQ) и 16-байтных завершений (CQE) с фазовым
//! битом; драйвер пишет «дверной звонок» (tail SQ / head CQ) в BAR0 и
//! опрашивает завершения.
//!
//! Данные ходят через непрерывный DMA-буфер ([`DATA_FRAMES`] кадров).
//! Запрос копирует сектора в буфер и обратно; диск реализует
//! `fat::BlockDevice` (`vfs::Disk::Nvme`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fat::{BlockDevice, DurableBlockDevice, FatError, FatTimestamp, Result, SECTOR_SIZE};

use crate::arch::pci;
use crate::memory::{frame, paging};
use crate::sync::{Mutex, Once};

#[cfg(feature = "wp163-gpt-metadata")]
mod gpt_profile;

// ---- Регистры контроллера (смещения от BAR0) ----
const CAP: u64 = 0x00;
const CC: u64 = 0x14;
const CSTS: u64 = 0x1C;
const AQA: u64 = 0x24;
const ASQ: u64 = 0x28;
const ACQ: u64 = 0x30;
/// Базовый адрес дверных звонков: SQ tail q, CQ head q.
const DOORBELL: u64 = 0x1000;

const CC_EN: u32 = 1;
/// Размер командной записи SQ — 64 Б (2^6), записи завершения CQ — 16 Б (2^4).
const CC_SQES: u32 = 6 << 16;
const CC_CQES: u32 = 4 << 20;
const CSTS_RDY: u32 = 1;

// Опкоды admin-очереди.
const OP_CREATE_SQ: u8 = 0x01;
const OP_CREATE_CQ: u8 = 0x05;
const OP_IDENTIFY: u8 = 0x06;

// Опкоды IO-очереди.
const OP_FLUSH: u8 = 0x00;
const OP_WRITE: u8 = 0x01;
const OP_READ: u8 = 0x02;
/// Единственное пространство имён, с которым работает драйвер.
const IO_NAMESPACE: u32 = 1;

/// Глубина очередей (команд).
const QSIZE: u16 = 16;
/// Размер страницы контроллера: CC.MPS=0.
const NVME_PAGE_BYTES: usize = 4096;
/// Кадров данных в одном запросе.
const DATA_FRAMES: usize = 2;
/// Секторов в одном запросе.
const MAX_SECTORS: usize = DATA_FRAMES * NVME_PAGE_BYTES / SECTOR_SIZE;
/// Предел опроса завершения команды, когда тики недоступны (ранняя
/// инициализация до планировщика, flush на пути паники с запрещёнными IRQ).
const WAIT_LIMIT: u32 = 10_000_000;
/// Runtime-дедлайн завершения по тикам, а не по итерациям опроса: на KVM
/// `WAIT_LIMIT` spin-итераций проходят за доли секунды, и flush QEMU
/// (fdatasync файла образа на хосте) под нагрузкой может не успеть, тогда
/// как в TCG те же итерации занимают намного больше стенного времени.
/// Как у AHCI (`COMMAND_TIMEOUT_MS`), срок задаётся временем.
const COMMAND_TIMEOUT_MS: u64 = 10_000;
/// Страховочный предел итераций в runtime-режиме на случай, если тики
/// перестали идти при разрешённых прерываниях: ожидание не вечное.
const WAIT_LIMIT_RUNTIME: u32 = 200_000_000;
/// Окно BAR0, отображаемое в HHDM (регистры и дверные звонки).
const BAR_WINDOW: u64 = 64 * 1024;

static READY: AtomicBool = AtomicBool::new(false);
/// 15.5 row12: MSI включён, IO CQ создан с IEN=1/IV=0.
static IRQ_ON: AtomicBool = AtomicBool::new(false);
static IRQS: AtomicU64 = AtomicU64::new(0);
static IRQ_WAITS: AtomicU64 = AtomicU64::new(0);
static STAT_CMDS: AtomicU64 = AtomicU64::new(0);
static STAT_READ_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_WRITE_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_MAX_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_FLUSHES: AtomicU64 = AtomicU64::new(0);
static STAT_ERRORS: AtomicU64 = AtomicU64::new(0);

/// 15.5 row12: диагностические данные IDENTIFY Controller/Namespace.
#[derive(Clone, Copy)]
pub struct Diag {
    pub model: [u8; 40], pub serial: [u8; 20], pub firmware: [u8; 8],
    pub vid: u16, pub mdts: u8, pub oacs: u16, pub sqes: u8, pub cqes: u8,
    pub namespaces: u32, pub ns_capacity: u64, pub ns_used: u64,
    pub nlbaf: u8, pub flbas: u8,
}
static DIAG: Once<Diag> = Once::new();
pub fn diag() -> Option<&'static Diag> { DIAG.get() }

pub struct Stats { pub cmds: u64, pub read_sectors: u64, pub write_sectors: u64,
    pub max_sectors: u64, pub flushes: u64, pub errors: u64, pub irq_waits: u64,
    pub irqs: u64, pub sectors: u64, pub irq_on: bool }
pub fn stats() -> Stats { Stats {
    cmds: STAT_CMDS.load(Ordering::Relaxed),
    read_sectors: STAT_READ_SECTORS.load(Ordering::Relaxed),
    write_sectors: STAT_WRITE_SECTORS.load(Ordering::Relaxed),
    max_sectors: STAT_MAX_SECTORS.load(Ordering::Relaxed),
    flushes: STAT_FLUSHES.load(Ordering::Relaxed),
    errors: STAT_ERRORS.load(Ordering::Relaxed),
    irq_waits: IRQ_WAITS.load(Ordering::Relaxed), irqs: IRQS.load(Ordering::Relaxed),
    sectors: NVME.lock().as_ref().map_or(0, |st| st.capacity),
    irq_on: IRQ_ON.load(Ordering::Relaxed) } }
pub fn capacity_sectors() -> u64 { NVME.lock().as_ref().map_or(0, |st| st.capacity) }

/// 15.5 row12: обработчик MSI — счётчик и пробуждение ожидающего IO.
pub fn on_irq() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(&IRQS as *const _ as u64);
}

/// Состояние контроллера: адреса очередей, индексы и фазовые биты.
struct Nvme {
    bar: u64,
    stride: u64,
    qsize: u16,
    admin_sq: u64,
    admin_cq: u64,
    admin_tail: u16,
    admin_head: u16,
    admin_phase: bool,
    io_sq: u64,
    io_cq: u64,
    io_tail: u16,
    io_head: u16,
    io_phase: bool,
    cid: u16,
    /// Физический адрес двух непрерывных страниц DMA-буфера.
    data: u64,
    /// Ёмкость пространства имён, секторов по 512 Б.
    capacity: u64,
    #[cfg(feature = "wp163-gpt-metadata")]
    gpt_512_blocks: Option<u64>,
}

/// Замок сериализует доступ к регистрам и очередям контроллера.
static NVME: Mutex<Option<Nvme>> = Mutex::new("nvme", None);

#[inline]
fn hhdm(phys: u64) -> u64 {
    abi::boot::HHDM_BASE + phys
}

/// Отображает окно BAR0 в HHDM: 64-битный BAR NVMe может лежать выше
/// отображённой загрузчиком памяти, тогда страницы отображаем сами (UC).
fn map_bar(bar: u64) -> bool {
    let base = bar & !0xFFF;
    let flags = paging::flags::PRESENT
        | paging::flags::WRITABLE
        | paging::flags::NO_CACHE
        | paging::flags::WRITE_THROUGH
        | paging::flags::GLOBAL
        | paging::nx();
    let mut off = 0;
    while off < BAR_WINDOW {
        let virt = hhdm(base + off);
        if paging::translate(virt).is_none() && paging::kernel_map(virt, base + off, flags).is_err() {
            return false;
        }
        off += 4096;
    }
    true
}

fn read32(st: &Nvme, off: u64) -> u32 {
    // SAFETY: off лежит в BAR0 контроллера NVMe, доступ сериализован замком NVME.
    unsafe { core::ptr::read_volatile((hhdm(st.bar) + off) as *const u32) }
}

fn write32(st: &Nvme, off: u64, value: u32) {
    // SAFETY: см. read32.
    unsafe { core::ptr::write_volatile((hhdm(st.bar) + off) as *mut u32, value) }
}

fn read64(st: &Nvme, off: u64) -> u64 {
    // SAFETY: см. read32; регистр 8-байтный и выровнен.
    unsafe { core::ptr::read_volatile((hhdm(st.bar) + off) as *const u64) }
}

fn write64(st: &Nvme, off: u64, value: u64) {
    // SAFETY: см. read64.
    unsafe { core::ptr::write_volatile((hhdm(st.bar) + off) as *mut u64, value) }
}

/// Ждёт установки/снятия CSTS.RDY.
fn wait_ready(st: &Nvme, want: bool) -> bool {
    for _ in 0..WAIT_LIMIT {
        if (read32(st, CSTS) & CSTS_RDY != 0) == want {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Записывает 64-байтную командную запись в кольцо SQ.
fn write_sqe(sq: u64, index: u16, dw: &[u32; 16]) {
    // SAFETY: index < qsize, запись кольца выделена драйверу; видимость
    // устройству обеспечивает барьер перед дверным звонком.
    unsafe {
        let p = (hhdm(sq) + u64::from(index) * 64) as *mut u32;
        for (i, value) in dw.iter().enumerate() {
            core::ptr::write_volatile(p.add(i), *value);
        }
    }
}

/// Ждёт завершения команды `cid` в очереди, сдвигает head и звонит в CQ.
/// Возвращает командный результат (dw0) или ошибку статуса.
///
/// Завершения потребляются строго по порядку кольца. Если на head лежит
/// готовое завершение чужого CID, это позднее завершение команды, уже
/// отдавшей timeout вызывающему: его надо потребить и идти дальше, иначе
/// оно навсегда закрывает head и каждая следующая команда тоже уходит в
/// timeout, хотя устройство исправно (каскад WP11.6 KVM SMP2: sync, cat и
/// shutdown падали все три). Одновременно в очереди одна команда
/// (доступ сериализует замок `NVME`), поэтому чужой CID здесь может быть
/// только таким опоздавшим завершением.
fn wait_cq(st: &mut Nvme, admin: bool, cid: u16) -> Result<u32> {
    let qsize = st.qsize;
    let cq = if admin { st.admin_cq } else { st.io_cq };
    let mut head = if admin { st.admin_head } else { st.io_head };
    let mut phase = if admin { st.admin_phase } else { st.io_phase };
    // Дедлайн по тикам — только когда тики гарантированно идут и можно
    // уступать CPU; иначе (init до планировщика, паника) — предел итераций.
    let deadline = if crate::arch::cpu::interrupts_enabled() && crate::scheduler::is_running() {
        Some(
            crate::time::ticks()
                .saturating_add(crate::time::ms_to_ticks(COMMAND_TIMEOUT_MS).max(1)),
        )
    } else {
        None
    };
    let limit = if deadline.is_some() { WAIT_LIMIT_RUNTIME } else { WAIT_LIMIT };
    let mut out = Err(FatError::Io);
    let mut timed_out = true;
    let mut irq_counted = false;
    for iter in 0..limit {
        if let Some(deadline) = deadline
            && crate::time::ticks() >= deadline
        {
            break;
        }
        let cqe = hhdm(cq) + u64::from(head) * 16;
        // SAFETY: head < qsize, CQE пишет устройство в выделенную очередь;
        // dw3 лежит по смещению 12 в той же записи. Фазовый бит устройство
        // выставляет последним, поэтому сначала читаем dw3.
        let dw3 = unsafe { core::ptr::read_volatile((cqe + 12) as *const u32) };
        // DW3: CID (15:0), статус (31:16): бит 0 статуса — фаза, 15:1 — код.
        let status = dw3 >> 16;
        if (status & 1 != 0) == phase {
            core::sync::atomic::fence(Ordering::Acquire);
            // SAFETY: см. выше; фаза совпала — запись целиком записана
            // устройством, dw0 можно читать после барьера.
            let dw0 = unsafe { core::ptr::read_volatile(cqe as *const u32) };
            head = (head + 1) % qsize;
            if head == 0 {
                phase = !phase;
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            let hdbl = DOORBELL + if admin { 4 } else { 3 * st.stride };
            write32(st, hdbl, u32::from(head));
            if (dw3 & 0xFFFF) != u32::from(cid) {
                crate::log_warn!(
                    "nvme: late completion consumed (admin {}, cid {}, waiting {})",
                    admin,
                    dw3 & 0xFFFF,
                    cid
                );
                continue;
            }
            timed_out = false;
            if status >> 1 == 0 {
                out = Ok(dw0);
            } else {
                STAT_ERRORS.fetch_add(1, Ordering::Relaxed);
                crate::log_warn!("nvme: command failed (status {:#x})", status >> 1);
            }
            break;
        }
        core::hint::spin_loop();
        // 15.5 row12: IO-завершение при живом MSI ждём сном до прерывания
        // (срез 10 тиков страхует от потерянного IRQ; irq_waits считает
        // только ожидания, где IRQ реально пришёл). Admin и путь без MSI —
        // прежний опрос с уступкой CPU.
        if !admin && deadline.is_some() && IRQ_ON.load(Ordering::Acquire)
            && crate::arch::cpu::interrupts_enabled() && crate::scheduler::is_running()
        {
            let irqs_before = IRQS.load(Ordering::Relaxed);
            let slice = crate::time::ticks().saturating_add(10)
                .min(deadline.unwrap_or(u64::MAX));
            let slept = crate::scheduler::wait_on_timeout(
                &IRQS as *const _ as u64, slice, || {
                    // SAFETY: см. чтение CQE выше; фаза ещё не совпала.
                    let dw3 = unsafe { core::ptr::read_volatile((cqe + 12) as *const u32) };
                    ((dw3 >> 16) & 1 != 0) != phase
                });
            if slept && !irq_counted && IRQS.load(Ordering::Relaxed) > irqs_before {
                irq_counted = true;
                IRQ_WAITS.fetch_add(1, Ordering::Relaxed);
            }
        } else if deadline.is_some() && iter % 8192 == 8191 {
            crate::scheduler::yield_now();
        }
    }
    if timed_out {
        STAT_ERRORS.fetch_add(1, Ordering::Relaxed);
        crate::log_warn!("nvme: command timeout (admin {}, cid {})", admin, cid);
    }
    if admin {
        st.admin_head = head;
        st.admin_phase = phase;
    } else {
        st.io_head = head;
        st.io_phase = phase;
    }
    out
}

/// Выдаёт admin-команду и ждёт её завершения.
fn admin_cmd(st: &mut Nvme, opcode: u8, nsid: u32, cdw10: u32, cdw11: u32, prp1: u64) -> Result<u32> {
    st.cid = st.cid % 0xFFF + 1;
    let cid = st.cid;
    let mut dw = [0u32; 16];
    dw[0] = u32::from(opcode) | (u32::from(cid) << 16);
    dw[1] = nsid;
    dw[6] = prp1 as u32;
    dw[7] = (prp1 >> 32) as u32;
    dw[10] = cdw10;
    dw[11] = cdw11;
    write_sqe(st.admin_sq, st.admin_tail, &dw);
    st.admin_tail = (st.admin_tail + 1) % st.qsize;
    core::sync::atomic::fence(Ordering::SeqCst);
    write32(st, DOORBELL, u32::from(st.admin_tail));
    wait_cq(st, true, cid)
}

/// Выдаёт IO-команду над `buf` (для FLUSH буфер пуст).
fn io_cmd(st: &mut Nvme, opcode: u8, lba: u64, buf: &mut [u8]) -> Result<()> {
    let flush = opcode == OP_FLUSH;
    let sectors = buf.len() / SECTOR_SIZE;
    if !flush && (buf.len() % SECTOR_SIZE != 0 || sectors == 0 || sectors > MAX_SECTORS) {
        return Err(FatError::Io);
    }
    if opcode == OP_WRITE {
        // SAFETY: DMA-буфер драйвера вмещает DATA_FRAMES кадров, buf не длиннее.
        unsafe {
            core::ptr::copy_nonoverlapping(buf.as_ptr(), hhdm(st.data) as *mut u8, buf.len());
        }
    }
    // PRP1 выровнен на страницу. При пересечении одной границы PRP2
    // указывает прямо на вторую страницу данных (не на список PRP).
    let prp2 = if buf.len() > NVME_PAGE_BYTES { st.data + NVME_PAGE_BYTES as u64 } else { 0 };
    st.cid = st.cid % 0xFFF + 1;
    let cid = st.cid;
    let mut dw = [0u32; 16];
    dw[0] = u32::from(opcode) | (u32::from(cid) << 16);
    dw[1] = IO_NAMESPACE;
    dw[6] = st.data as u32;
    dw[7] = (st.data >> 32) as u32;
    dw[8] = prp2 as u32;
    dw[9] = (prp2 >> 32) as u32;
    dw[10] = lba as u32;
    dw[11] = (lba >> 32) as u32;
    dw[12] = if flush { 0 } else { sectors as u32 - 1 };
    STAT_CMDS.fetch_add(1, Ordering::Relaxed);
    STAT_MAX_SECTORS.fetch_max(sectors as u64, Ordering::Relaxed);
    match opcode {
        OP_READ => { STAT_READ_SECTORS.fetch_add(sectors as u64, Ordering::Relaxed); }
        OP_WRITE => { STAT_WRITE_SECTORS.fetch_add(sectors as u64, Ordering::Relaxed); }
        OP_FLUSH => { STAT_FLUSHES.fetch_add(1, Ordering::Relaxed); }
        _ => {}
    }
    write_sqe(st.io_sq, st.io_tail, &dw);
    st.io_tail = (st.io_tail + 1) % st.qsize;
    core::sync::atomic::fence(Ordering::SeqCst);
    write32(st, DOORBELL + 2 * st.stride, u32::from(st.io_tail));
    wait_cq(st, false, cid)?;
    if opcode == OP_READ {
        // SAFETY: устройство записало данные в DMA-буфер драйвера.
        unsafe {
            core::ptr::copy_nonoverlapping(hhdm(st.data) as *const u8, buf.as_mut_ptr(), buf.len());
        }
    }
    Ok(())
}

/// Выделяет две физически непрерывные страницы DMA-буфера.
fn alloc_dma(st: &mut Nvme) -> bool {
    let Some(data) = frame::alloc_contiguous(DATA_FRAMES) else { return false };
    st.data = data;
    true
}

/// Инициализация: найти NVMe, поднять admin- и IO-очереди, узнать ёмкость.
/// Возвращает число найденных дисков (0 или 1).
pub fn init() -> usize {
    let Some(dev) = pci::find(0x01, 0x08) else { return 0 };
    pci::enable_device(&dev);
    let Some(bar) = pci::mmio_bar(&dev, 0) else {
        crate::log_warn!("nvme: BAR0 is not a memory BAR");
        return 0;
    };
    if !map_bar(bar) {
        crate::log_warn!("nvme: cannot map BAR {:#x}", bar);
        return 0;
    }
    let mut st = Nvme {
        bar,
        stride: 4,
        qsize: QSIZE,
        admin_sq: 0,
        admin_cq: 0,
        admin_tail: 0,
        admin_head: 0,
        admin_phase: true,
        io_sq: 0,
        io_cq: 0,
        io_tail: 0,
        io_head: 0,
        io_phase: true,
        cid: 0,
        data: 0,
        capacity: 0,
        #[cfg(feature = "wp163-gpt-metadata")]
        gpt_512_blocks: None,
    };
    let cap = read64(&st, CAP);
    let mqes = (cap & 0xFFFF) as u16 + 1;
    st.stride = 4 << ((cap >> 32) & 0xF);
    st.qsize = QSIZE.min(mqes);
    // Сброс и выключение контроллера.
    write32(&st, CC, 0);
    if !wait_ready(&st, false) {
        crate::log_warn!("nvme: controller did not stop");
        return 0;
    }
    let qsize = st.qsize;
    let page = |bytes: usize| bytes.div_ceil(4096);
    let Some(admin_sq) = frame::alloc_contiguous(page(qsize as usize * 64)) else {
        crate::log_warn!("nvme: no memory for admin queues");
        return 0;
    };
    let Some(admin_cq) = frame::alloc_contiguous(page(qsize as usize * 16)) else {
        crate::log_warn!("nvme: no memory for admin queues");
        return 0;
    };
    st.admin_sq = admin_sq;
    st.admin_cq = admin_cq;
    if !alloc_dma(&mut st) {
        crate::log_warn!("nvme: no DMA memory");
        return 0;
    }
    // Admin-очереди: размер 0-based в AQA, адреса в ASQ/ACQ.
    let aqa = u32::from(qsize - 1) | (u32::from(qsize - 1) << 16);
    write32(&st, AQA, aqa);
    write64(&st, ASQ, admin_sq);
    write64(&st, ACQ, admin_cq);
    // Включаем контроллер: CSS=NVM, страницы 4 КиБ, размеры записей 64/16 Б.
    write32(&st, CC, CC_EN | CC_SQES | CC_CQES);
    if !wait_ready(&st, true) {
        crate::log_warn!("nvme: controller did not start");
        return 0;
    }
    // IDENTIFY controller (CNS=1) — проверка связи с очередью.
    let data = st.data;
    if admin_cmd(&mut st, OP_IDENTIFY, 0, 1, 0, data).is_err() {
        crate::log_warn!("nvme: IDENTIFY controller failed");
        return 0;
    }
    // 15.5 row12: сохраняем диагностику контроллера до перезаписи буфера
    // IDENTIFY namespace (модель/серийный/прошивка/MDTS/OACS/NN...).
    let mut diag = Diag { model: [0; 40], serial: [0; 20], firmware: [0; 8],
        vid: 0, mdts: 0, oacs: 0, sqes: 0, cqes: 0, namespaces: 0,
        ns_capacity: 0, ns_used: 0, nlbaf: 0, flbas: 0 };
    // SAFETY: страница IDENTIFY controller заполнена контроллером целиком.
    unsafe {
        let src = hhdm(data) as *const u8;
        core::ptr::copy_nonoverlapping(src.add(24), diag.model.as_mut_ptr(), 40);
        core::ptr::copy_nonoverlapping(src.add(4), diag.serial.as_mut_ptr(), 20);
        core::ptr::copy_nonoverlapping(src.add(64), diag.firmware.as_mut_ptr(), 8);
        diag.vid = core::ptr::read_volatile(src as *const u16);
        diag.mdts = core::ptr::read_volatile(src.add(77));
        diag.oacs = core::ptr::read_volatile(src.add(256) as *const u16);
        diag.sqes = core::ptr::read_volatile(src.add(512));
        diag.cqes = core::ptr::read_volatile(src.add(513));
        diag.namespaces = core::ptr::read_volatile(src.add(516) as *const u32);
    }
    // IDENTIFY namespace 1 (CNS=0): ёмкость и размер сектора.
    if admin_cmd(&mut st, OP_IDENTIFY, IO_NAMESPACE, 0, 0, data).is_err() {
        crate::log_warn!("nvme: IDENTIFY namespace failed");
        return 0;
    }
    // SAFETY: страница идентификации заполнена контроллером.
    let (nsze, lbaf) = unsafe {
        (
            core::ptr::read_volatile(hhdm(data) as *const u64),
            core::ptr::read_volatile((hhdm(data) + 128) as *const u32),
        )
    };
    let lbads = (lbaf >> 16) & 0xFF;
    if lbads != 9 {
        crate::log_warn!("nvme: unsupported LBA size 2^{}", lbads);
        return 0;
    }
    st.capacity = nsze;
    // SAFETY: та же страница IDENTIFY namespace, до следующего reuse.
    unsafe {
        let src = hhdm(data) as *const u8;
        diag.ns_capacity = core::ptr::read_volatile(src.add(8) as *const u64);
        diag.ns_used = core::ptr::read_volatile(src.add(16) as *const u64);
        diag.nlbaf = core::ptr::read_volatile(src.add(25));
        diag.flbas = core::ptr::read_volatile(src.add(26));
    }
    DIAG.call_once(|| diag);
    #[cfg(feature = "wp163-gpt-metadata")]
    {
        // SAFETY: this is the same fully completed Identify Namespace buffer
        // read above; both fields are within that DMA page and before reuse.
        let (flbas, dps) = unsafe {
            (
                core::ptr::read_volatile((hhdm(data) + gpt_profile::FLBAS_OFFSET) as *const u8),
                core::ptr::read_volatile((hhdm(data) + gpt_profile::DPS_OFFSET) as *const u8),
            )
        };
        st.gpt_512_blocks = gpt_profile::admit(nsze, flbas, dps, lbaf);
    }
    // IO-очередь 1: CQ (16-байтные записи), затем SQ (64-байтные).
    let Some(io_sq) = frame::alloc_contiguous(page(qsize as usize * 64)) else {
        crate::log_warn!("nvme: no memory for IO queues");
        return 0;
    };
    let Some(io_cq) = frame::alloc_contiguous(page(qsize as usize * 16)) else {
        crate::log_warn!("nvme: no memory for IO queues");
        return 0;
    };
    st.io_sq = io_sq;
    st.io_cq = io_cq;
    let qd = u32::from(qsize - 1) << 16 | 1;
    // 15.5 row12: MSI до создания IO CQ, чтобы CQ сразу создавался с
    // IEN=1/IV=0; без MSI capability честно остаёмся на опросе (IEN=0).
    // QEMU NVMe умеет только MSI-X (MSI capability нет), пробуем MSI, затем MSI-X.
    let mut irq_on = crate::interrupts::msi::NVME.enable(dev);
    if !irq_on {
        if let Some(entry) = pci::msix_table_entry(&dev) {
            irq_on = map_bar(entry & !0xFFF)
                && crate::interrupts::msi::NVME.enable_msix(dev, entry);
        }
    }
    if irq_on {
        IRQ_ON.store(true, Ordering::Release);
        crate::log_ok!("msi-x: nvme -> vector {:#x} on APIC {}",
            crate::interrupts::VECTOR_NVME, crate::interrupts::apic::id());
    }
    let ien = if IRQ_ON.load(Ordering::Relaxed) { 1 << 1 } else { 0 };
    // PC=1 (память физ. непрерывна), IEN по MSI, IV=0; размер записи CQ задан в CC.
    if admin_cmd(&mut st, OP_CREATE_CQ, 0, qd, 1 | ien, io_cq).is_err() {
        crate::log_warn!("nvme: CREATE IO CQ failed");
        return 0;
    }
    // PC=1, CQID=1; размер записи SQ задан в CC.
    if admin_cmd(&mut st, OP_CREATE_SQ, 0, qd, 1 | (1 << 16), io_sq).is_err() {
        crate::log_warn!("nvme: CREATE IO SQ failed");
        return 0;
    }
    let capacity = st.capacity;
    let stride = st.stride;
    *NVME.lock() = Some(st);
    READY.store(true, Ordering::Release);
    crate::log_ok!(
        "nvme: BAR {:#x}, {} MiB, queue {}, doorbell stride {}",
        bar,
        capacity * SECTOR_SIZE as u64 / (1024 * 1024),
        qsize,
        stride
    );
    1
}

/// WP3.3: сброс кэша записи контроллера (для дампа при панике).
pub fn flush() -> bool {
    if !READY.load(Ordering::Relaxed) {
        return true;
    }
    let mut guard = NVME.lock();
    let Some(st) = guard.as_mut() else { return true };
    io_cmd(st, OP_FLUSH, 0, &mut []).is_ok()
}

/// Cached namespace LBA count; no new admin or I/O request.
#[cfg(feature = "volume-inventory")]
pub fn reported_lbas() -> u64 { NVME.lock().as_ref().map_or(0, |st| st.capacity) }

/// Дескриптор диска.
pub fn disk() -> Option<NvmeDisk> {
    READY.load(Ordering::Relaxed).then_some(NvmeDisk)
}

/// Диск NVMe — копируемый дескриптор (состояние контроллера глобальное).
#[derive(Clone, Copy)]
pub struct NvmeDisk;

/// A local I/O route, not a UEFI handle or an authenticated disk identity.
#[cfg(feature = "wp163-gpt-metadata")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct GptMetadataRoute {
    pub bar: u64,
    pub namespace: u32,
    pub blocks: u64,
}

#[cfg(feature = "wp163-gpt-metadata")]
fn gpt_metadata_route(st: &Nvme) -> Option<GptMetadataRoute> {
    let blocks = st.gpt_512_blocks?;
    (st.bar != 0 && blocks == st.capacity).then_some(GptMetadataRoute {
        bar: st.bar,
        namespace: IO_NAMESPACE,
        blocks,
    })
}

#[cfg(feature = "wp163-gpt-metadata")]
impl NvmeDisk {
    pub(crate) fn gpt_metadata_route(self) -> Option<GptMetadataRoute> {
        if !READY.load(Ordering::Acquire) {
            return None;
        }
        NVME.lock().as_ref().and_then(gpt_metadata_route)
    }

    pub(crate) fn read_gpt_metadata(
        self,
        route: GptMetadataRoute,
        lba: u64,
        dst: &mut [u8; SECTOR_SIZE],
    ) -> Result<()> {
        if !READY.load(Ordering::Acquire) || !gpt_profile::allowed_metadata_lba(route.blocks, lba) {
            return Err(FatError::Io);
        }
        let mut guard = NVME.lock();
        let st = guard.as_mut().ok_or(FatError::Io)?;
        // Bind validation and the one read command under the same controller lock.
        if gpt_metadata_route(st) != Some(route) {
            return Err(FatError::Io);
        }
        io_cmd(st, OP_READ, lba, dst)
    }
}

#[cfg(feature = "wp163-root-observation")]
impl NvmeDisk {
    pub(crate) fn selected_endpoint(self) -> (u64, u32) {
        (NVME.lock().as_ref().map_or(0, |st| st.bar), IO_NAMESPACE)
    }
}

impl DurableBlockDevice for NvmeDisk {
    fn flush_persistent(&mut self) -> Result<()> {
        if !READY.load(Ordering::Acquire) {
            return Err(FatError::Io);
        }
        let mut guard = NVME.lock();
        let st = guard.as_mut().ok_or(FatError::Io)?;
        io_cmd(st, OP_FLUSH, 0, &mut [])
    }
}

impl BlockDevice for NvmeDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.read_sectors(lba, buf)
    }

    /// До [`MAX_SECTORS`] секторов одной командой; буфер режется на запросы.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        let mut guard = NVME.lock();
        let st = guard.as_mut().ok_or(FatError::Io)?;
        for (i, chunk) in buf.chunks_mut(MAX_SECTORS * SECTOR_SIZE).enumerate() {
            io_cmd(st, OP_READ, lba + (i * MAX_SECTORS) as u64, chunk)?;
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        self.write_sectors(lba, buf)
    }

    /// 15.5 row12: до [`MAX_SECTORS`] секторов одной командой, как чтение;
    /// раньше запись шла посекторно через значение по умолчанию трейта.
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let mut owned = alloc::vec::Vec::from(buf);
        let mut guard = NVME.lock();
        let st = guard.as_mut().ok_or(FatError::Io)?;
        for (i, chunk) in owned.chunks_mut(MAX_SECTORS * SECTOR_SIZE).enumerate() {
            io_cmd(st, OP_WRITE, lba + (i * MAX_SECTORS) as u64, chunk)?;
        }
        Ok(())
    }

    fn timestamp(&self) -> FatTimestamp {
        let t = crate::rtc::now();
        FatTimestamp::new(t.year, t.month, t.day, t.hour, t.minute, t.second)
    }
}
