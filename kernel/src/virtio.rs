//! WP6.3: virtio-blk (legacy PCI-интерфейс virtio 0.9.5).
//!
//! Паравиртуальный диск для QEMU/KVM: PCI-устройство virtio-blk (vendor
//! 0x1AF4, device 0x1001), регистры управления — в BAR0 (I/O-порты), данные
//! ходят через очередь (virtqueue) в непрерывном DMA-регионе.
//!
//! Очередь 0 (одна, синхронная): desc (16 Б на запись) и avail-кольцо в первой
//! странице, used-кольцо — со следующей границы 4 КиБ. Запрос — цепочка
//! дескрипторов: заголовок (тип, LBA), до [`DATA_MAX`] кадров данных, байт
//! статуса. После заполнения avail-кольца драйвер пишет Queue Notify и ждёт,
//! пока used-индекс устройства не сдвинется (опрос: MSI для virtio не
//! подключён). Реализует `fat::BlockDevice`, поэтому монтируется как AHCI/ATA.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use fat::{BlockDevice, DurableBlockDevice, FatError, FatTimestamp, Result, SECTOR_SIZE};

use crate::arch::pci;
use crate::arch::port::Port;
use crate::memory::{frame, paging};
use crate::sync::Mutex;

const VIRTIO_VENDOR: u16 = 0x1AF4;
const VIRTIO_BLK: u16 = 0x1001;

// ---- Legacy-регистры (смещения в BAR0) ----
const HOST_FEATURES: u16 = 0x00;
const GUEST_FEATURES: u16 = 0x04;
const QUEUE_PFN: u16 = 0x08;
const QUEUE_NUM: u16 = 0x0C;
const QUEUE_SEL: u16 = 0x0E;
const QUEUE_NOTIFY: u16 = 0x10;
const STATUS: u16 = 0x12;
const ISR: u16 = 0x13;
const CONFIG_CAPACITY: u16 = 0x14;

const S_ACK: u8 = 1;
const S_DRIVER: u8 = 2;
const S_DRIVER_OK: u8 = 4;

/// Возможность гостя: устройство имеет кэш записи, FLUSH его сбрасывает.
const F_FLUSH: u32 = 1 << 9;

// Типы запросов virtio-blk.
const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;

const D_NEXT: u16 = 1;
const D_WRITE: u16 = 2;

const PAGE: u64 = 4096;
const DESC_SIZE: usize = 16;
/// Кадров данных в одном запросе (цепочка: заголовок + данные + статус).
const DATA_MAX: usize = 6;
/// Предел опроса used-индекса (таймаут команды).
const WAIT_LIMIT: u32 = 10_000_000;

/// Одна запись таблицы дескрипторов.
#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

/// DMA-буферы драйвера: заголовок/статус запроса, кадры данных, кольцо очереди.
struct Dma {
    hdr_phys: u64,
    data: [u64; DATA_MAX],
    queue_phys: u64,
    qsize: u16,
    data_max: u16,
}

static DMA: AtomicU64 = AtomicU64::new(0);
static IO_BASE: AtomicU32 = AtomicU32::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static CAPACITY_512: AtomicU64 = AtomicU64::new(0);
/// 15.5 row12: MSI-X включён, ожидание завершения — сном до прерывания.
static IRQ_ON: AtomicBool = AtomicBool::new(false);
static IRQS: AtomicU64 = AtomicU64::new(0);
static IRQ_WAITS: AtomicU64 = AtomicU64::new(0);
static STAT_REQS: AtomicU64 = AtomicU64::new(0);
static STAT_READ_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_WRITE_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_MAX_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_FLUSHES: AtomicU64 = AtomicU64::new(0);
static STAT_ERRORS: AtomicU64 = AtomicU64::new(0);
static QUEUE_SIZE: AtomicU32 = AtomicU32::new(0);
/// Ожидания, где MSI-X так и не пришёл: после 3 — честный откат на опрос.
static IRQ_MISSES: AtomicU64 = AtomicU64::new(0);
static HOST_FEATURES_SEEN: AtomicU32 = AtomicU32::new(0);

pub struct Stats { pub reqs: u64, pub read_sectors: u64, pub write_sectors: u64,
    pub max_sectors: u64, pub flushes: u64, pub errors: u64, pub irq_waits: u64,
    pub irqs: u64, pub sectors: u64, pub queue: u32, pub flush: bool,
    pub irq_on: bool, pub host_features: u32 }
pub fn stats() -> Stats { Stats {
    reqs: STAT_REQS.load(Ordering::Relaxed),
    read_sectors: STAT_READ_SECTORS.load(Ordering::Relaxed),
    write_sectors: STAT_WRITE_SECTORS.load(Ordering::Relaxed),
    max_sectors: STAT_MAX_SECTORS.load(Ordering::Relaxed),
    flushes: STAT_FLUSHES.load(Ordering::Relaxed),
    errors: STAT_ERRORS.load(Ordering::Relaxed),
    irq_waits: IRQ_WAITS.load(Ordering::Relaxed), irqs: IRQS.load(Ordering::Relaxed),
    sectors: CAPACITY_512.load(Ordering::Relaxed),
    queue: QUEUE_SIZE.load(Ordering::Relaxed),
    flush: FLUSH.load(Ordering::Relaxed), irq_on: IRQ_ON.load(Ordering::Relaxed),
    host_features: HOST_FEATURES_SEEN.load(Ordering::Relaxed) } }

/// 15.5 row12: обработчик MSI-X — счётчик и пробуждение ожидающего.
pub fn on_irq() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(&IRQS as *const _ as u64);
}
/// Согласована ли возможность FLUSH.
static FLUSH: AtomicBool = AtomicBool::new(false);
/// Сериализует запросы к очереди (спящий: под ним можно ждать).
static IO: Mutex<()> = Mutex::new("virtio-io", ());

#[inline]
fn hhdm(phys: u64) -> u64 {
    abi::boot::HHDM_BASE + phys
}

#[inline]
fn iobase() -> u16 {
    IO_BASE.load(Ordering::Relaxed) as u16
}

fn in8(off: u16) -> u8 {
    // SAFETY: BAR0 устройства virtio-blk, доступ сериализован замком IO.
    unsafe { Port::<u8>::new(iobase() + off).read() }
}

fn out8(off: u16, value: u8) {
    // SAFETY: см. in8.
    unsafe { Port::<u8>::new(iobase() + off).write(value) }
}

fn in16(off: u16) -> u16 {
    // SAFETY: см. in8.
    unsafe { Port::<u16>::new(iobase() + off).read() }
}

fn out16(off: u16, value: u16) {
    // SAFETY: см. in8.
    unsafe { Port::<u16>::new(iobase() + off).write(value) }
}

fn in32(off: u16) -> u32 {
    // SAFETY: см. in8.
    unsafe { Port::<u32>::new(iobase() + off).read() }
}

fn out32(off: u16, value: u32) {
    // SAFETY: см. in8.
    unsafe { Port::<u32>::new(iobase() + off).write(value) }
}

/// Смещение used-кольца: следующая граница 4 КиБ после desc + avail (legacy).
fn used_offset(qsize: u16) -> usize {
    let avail_end = DESC_SIZE * qsize as usize + 6 + 2 * qsize as usize;
    avail_end.div_ceil(4096) * 4096
}

/// Сколько непрерывных страниц занимает кольцо очереди.
fn vring_pages(qsize: u16) -> usize {
    let bytes = used_offset(qsize) + 6 + 8 * qsize as usize;
    bytes.div_ceil(4096)
}

fn dma() -> &'static Dma {
    let v = DMA.load(Ordering::Acquire);
    if v != 0 {
        // SAFETY: инициализирован один раз при init и живёт вечно (Box::leak).
        return unsafe { &*(v as *const Dma) };
    }
    panic!("virtio: DMA buffers are not initialised");
}

impl Dma {
    fn desc(&self, i: u16) -> *mut Desc {
        (hhdm(self.queue_phys) + (i as usize * DESC_SIZE) as u64) as *mut Desc
    }

    fn avail_idx(&self) -> *mut u16 {
        (hhdm(self.queue_phys) + (DESC_SIZE * self.qsize as usize) as u64 + 2) as *mut u16
    }

    fn avail_ring(&self, i: u16) -> *mut u16 {
        (hhdm(self.queue_phys)
            + (DESC_SIZE * self.qsize as usize + 4 + 2 * (i % self.qsize) as usize) as u64)
            as *mut u16
    }

    fn used_idx(&self) -> *mut u16 {
        (hhdm(self.queue_phys) + used_offset(self.qsize) as u64 + 2) as *mut u16
    }
}

fn write_desc(d: &Dma, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
    // SAFETY: i < qsize, таблица дескрипторов выделена под очередь; запись
    // видимая устройству (volatile) до барьера перед Queue Notify.
    unsafe {
        let p = d.desc(i);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).addr), addr);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).len), len);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).flags), flags);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).next), next);
    }
}

/// Выдаёт один запрос `kind` на `buf` (для FLUSH буфер пуст) и ждёт завершения.
fn submit(kind: u32, lba: u64, buf: &mut [u8]) -> Result<()> {
    let d = dma();
    if buf.len() % SECTOR_SIZE != 0 || buf.len() > d.data_max as usize * PAGE as usize {
        return Err(FatError::Io);
    }
    if kind != T_FLUSH && buf.is_empty() {
        return Err(FatError::Io);
    }
    // Заголовок запроса: type u32, reserved u32, sector u64; статус — байт 16.
    // SAFETY: кадр заголовка выделен драйверу и отображён в HHDM.
    unsafe {
        let hdr = hhdm(d.hdr_phys) as *mut u8;
        core::ptr::write_volatile(hdr as *mut u32, kind);
        core::ptr::write_volatile(hdr.add(4) as *mut u32, 0);
        core::ptr::write_volatile(hdr.add(8) as *mut u64, lba);
        core::ptr::write_volatile(hdr.add(16), 0xFF);
    }
    let mut n = 0u16;
    write_desc(d, n, d.hdr_phys, 16, D_NEXT, n + 1);
    n += 1;
    for (i, chunk) in buf.chunks(PAGE as usize).enumerate() {
        if kind == T_OUT {
            // SAFETY: кадр i выделен драйверу, chunk не длиннее кадра.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), hhdm(d.data[i]) as *mut u8, chunk.len());
            }
        }
        let flags = D_NEXT | if kind == T_IN { D_WRITE } else { 0 };
        write_desc(d, n, d.data[i], chunk.len() as u32, flags, n + 1);
        n += 1;
    }
    write_desc(d, n, d.hdr_phys + 16, 1, D_WRITE, 0);

    // avail: кладём голову цепочки (0) и сдвигаем индекс после барьера.
    // SAFETY: avail-кольцо выделено под очередь, head < qsize.
    let head = unsafe { core::ptr::read_volatile(d.avail_idx()) };
    // SAFETY: см. выше.
    unsafe { core::ptr::write_volatile(d.avail_ring(head), 0u16) };
    core::sync::atomic::fence(Ordering::SeqCst);
    // SAFETY: см. выше.
    unsafe { core::ptr::write_volatile(d.avail_idx(), head.wrapping_add(1)) };
    core::sync::atomic::fence(Ordering::SeqCst);
    out16(QUEUE_NOTIFY, 0);

    let want = head.wrapping_add(1);
    // SAFETY: used-кольцо выделено под очередь; индекс пишет устройство.
    let done_now = || unsafe { core::ptr::read_volatile(d.used_idx()) } == want;
    STAT_REQS.fetch_add(1, Ordering::Relaxed);
    STAT_MAX_SECTORS.fetch_max((buf.len() / SECTOR_SIZE) as u64, Ordering::Relaxed);
    match kind {
        T_IN => { STAT_READ_SECTORS.fetch_add((buf.len() / SECTOR_SIZE) as u64, Ordering::Relaxed); }
        T_OUT => { STAT_WRITE_SECTORS.fetch_add((buf.len() / SECTOR_SIZE) as u64, Ordering::Relaxed); }
        T_FLUSH => { STAT_FLUSHES.fetch_add(1, Ordering::Relaxed); }
        _ => {}
    }
    // 15.5 row12: при живом MSI-X и работающем планировщике спим до
    // прерывания (срез дедлайна страхует от потерянного/непришедшего IRQ:
    // used-индекс перепроверяется, irq_waits считает только реальные IRQ).
    // Без MSI-X, при IF=0 (паника) или до планировщика — прежний опрос.
    let can_sleep = IRQ_ON.load(Ordering::Acquire)
        && crate::arch::cpu::interrupts_enabled()
        && crate::scheduler::is_running();
    let mut done = done_now();
    if can_sleep && !done {
        let irqs_before = IRQS.load(Ordering::Relaxed);
        let deadline = crate::time::ticks()
            .saturating_add(crate::time::ms_to_ticks(10_000).max(1));
        while !done && crate::time::ticks() < deadline {
            let slice = crate::time::ticks().saturating_add(10).min(deadline);
            if !crate::scheduler::wait_on_timeout(&IRQS as *const _ as u64, slice, || !done_now()) {
                crate::scheduler::yield_now();
            }
            done = done_now();
        }
        if done && IRQS.load(Ordering::Relaxed) > irqs_before {
            IRQ_WAITS.fetch_add(1, Ordering::Relaxed);
        } else if done && IRQ_MISSES.fetch_add(1, Ordering::Relaxed) + 1 >= 3 {
            IRQ_ON.store(false, Ordering::Release);
            crate::log_warn!("virtio-blk: MSI-X never delivered, falling back to polling");
        }
    } else if !done {
        for _ in 0..WAIT_LIMIT {
            if done_now() { done = true; break; }
            core::hint::spin_loop();
        }
    }
    if !done {
        STAT_ERRORS.fetch_add(1, Ordering::Relaxed);
        crate::log_warn!("virtio-blk: request timeout (kind {})", kind);
        return Err(FatError::Io);
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    let _ = in8(ISR);
    // SAFETY: статус записан устройством в кадр заголовка.
    let status = unsafe { core::ptr::read_volatile((hhdm(d.hdr_phys) + 16) as *const u8) };
    if status != 0 {
        STAT_ERRORS.fetch_add(1, Ordering::Relaxed);
        crate::log_warn!("virtio-blk: request failed (kind {}, status {})", kind, status);
        return Err(FatError::Io);
    }
    if kind == T_IN {
        for (i, chunk) in buf.chunks_mut(PAGE as usize).enumerate() {
            // SAFETY: устройство записало данные в кадр i, chunk не длиннее кадра.
            unsafe {
                core::ptr::copy_nonoverlapping(hhdm(d.data[i]) as *const u8, chunk.as_mut_ptr(), chunk.len());
            }
        }
    }
    Ok(())
}

/// Выделяет DMA-буферы и кольцо очереди `qsize`, публикует их в `DMA`.
fn setup(qsize: u16) -> Option<&'static Dma> {
    let hdr = frame::alloc_zeroed()?;
    let mut data = [0u64; DATA_MAX];
    for slot in &mut data {
        *slot = frame::alloc_zeroed()?;
    }
    let queue = frame::alloc_contiguous(vring_pages(qsize))?;
    // Queue PFN в legacy-интерфейсе 32-битный: кольцо обязано быть ниже 4 ГиБ.
    if queue + vring_pages(qsize) as u64 * PAGE > (1u64 << 32) {
        return None;
    }
    let d = Dma {
        hdr_phys: hdr,
        data,
        queue_phys: queue,
        qsize,
        data_max: (qsize - 2).min(DATA_MAX as u16),
    };
    let leaked = alloc::boxed::Box::leak(alloc::boxed::Box::new(d));
    DMA.store(leaked as *const Dma as u64, Ordering::Release);
    Some(leaked)
}

/// Инициализация: найти virtio-blk, согласовать возможности, поднять очередь 0.
/// Возвращает число найденных дисков (0 или 1).
pub fn init() -> usize {
    let Some(dev) = pci::find_ids(VIRTIO_VENDOR, VIRTIO_BLK) else { return 0 };
    let Some(base) = pci::io_bar(&dev, 0) else { return 0 };
    pci::enable_device(&dev);
    IO_BASE.store(u32::from(base), Ordering::Relaxed);
    let _io = IO.lock();
    // Сброс устройства и переход к состоянию ACK|DRIVER.
    out8(STATUS, 0);
    for _ in 0..1000 {
        if in8(STATUS) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    out8(STATUS, S_ACK | S_DRIVER);
    let host = in32(HOST_FEATURES);
    HOST_FEATURES_SEEN.store(host, Ordering::Relaxed);
    let guest = host & F_FLUSH;
    FLUSH.store(guest & F_FLUSH != 0, Ordering::Relaxed);
    out32(GUEST_FEATURES, guest);
    out16(QUEUE_SEL, 0);
    let qsize = in16(QUEUE_NUM);
    if qsize < 4 {
        crate::log_warn!("virtio-blk: queue size {} is too small", qsize);
        return 0;
    }
    let Some(d) = setup(qsize) else {
        crate::log_warn!("virtio-blk: no DMA memory");
        return 0;
    };
    QUEUE_SIZE.store(u32::from(qsize), Ordering::Relaxed);
    let capacity = u64::from(in32(CONFIG_CAPACITY)) | (u64::from(in32(CONFIG_CAPACITY + 4)) << 32);
    CAPACITY_512.store(capacity, Ordering::Relaxed);
    // 15.5 row12: MSI-X запись 0 для очереди 0 (legacy transitional device).
    // Векторы legacy MSI-X config (write-only BAR0+0 config, BAR0+2 queue
    // выбранной очереди) пишем до QUEUE_PFN/DRIVER_OK. Не получилось —
    // честный опрос, IRQ_ON остаётся false.
    if let Some(entry) = pci::msix_table_entry(&dev) {
        let base = entry & !0xFFF;
        let flags = paging::flags::PRESENT | paging::flags::WRITABLE
            | paging::flags::NO_CACHE | paging::flags::WRITE_THROUGH
            | paging::flags::GLOBAL | paging::nx();
        let mapped = paging::translate(hhdm(base)).is_some()
            || paging::kernel_map(hhdm(base), base, flags).is_ok();
        if mapped {
            out16(0, 0);
            out16(2, 0);
            if crate::interrupts::msi::VIRTIO_BLK.enable_msix(dev, entry) {
                IRQ_ON.store(true, Ordering::Release);
                // SAFETY: запись таблицы отображена выше; читаем для диагностики.
                let ctrl = unsafe { core::ptr::read_volatile((hhdm(entry) + 12) as *const u32) };
                crate::log_ok!("virtio-blk: msix table {:#x} entry-ctrl {:#x}", entry, ctrl);
            }
        }
    }
    out32(QUEUE_PFN, (d.queue_phys / PAGE) as u32);
    out8(STATUS, S_ACK | S_DRIVER | S_DRIVER_OK);
    READY.store(true, Ordering::Release);
    crate::log_ok!(
        "virtio-blk: IO {:#x}, queue {}, {} MiB{}",
        base,
        qsize,
        capacity / 2048,
        if guest & F_FLUSH != 0 { ", flush" } else { "" }
    );
    if IRQ_ON.load(Ordering::Relaxed) {
        crate::log_ok!("msi-x: virtio-blk -> vector {:#x} on APIC {}",
            crate::interrupts::VECTOR_VIRTIO_BLK, crate::interrupts::apic::id());
    }
    1
}

/// WP3.3: сброс кэша устройства (для дампа при панике). true — сбрасывать нечего
/// или FLUSH завершился успешно.
pub fn flush() -> bool {
    if !READY.load(Ordering::Relaxed) || !FLUSH.load(Ordering::Relaxed) {
        return true;
    }
    let _io = IO.lock();
    submit(T_FLUSH, 0, &mut []).is_ok()
}

/// Cached virtio-blk capacity in protocol-defined 512-byte units.
#[cfg(feature = "volume-inventory")]
pub fn reported_lbas() -> u64 { CAPACITY_512.load(Ordering::Relaxed) }
/// Ёмкость в секторах по 512 Б (для storage test: ошибка за концом диска).
pub fn capacity_sectors() -> u64 { CAPACITY_512.load(Ordering::Relaxed) }

/// Дескриптор диска.
pub fn disk() -> Option<VirtioDisk> {
    READY.load(Ordering::Relaxed).then_some(VirtioDisk)
}

/// Диск virtio-blk — копируемый дескриптор (состояние очереди глобальное).
#[derive(Clone, Copy)]
pub struct VirtioDisk;

#[cfg(feature = "wp163-root-observation")]
impl VirtioDisk {
    pub(crate) fn selected_io_base(self) -> u32 {
        IO_BASE.load(Ordering::Relaxed)
    }
}

impl DurableBlockDevice for VirtioDisk {
    fn flush_persistent(&mut self) -> Result<()> {
        if !READY.load(Ordering::Acquire) {
            return Err(FatError::Io);
        }
        if !FLUSH.load(Ordering::Relaxed) {
            // Отсутствие договорённой FLUSH не подтверждает сохранность;
            // необязательный путь crashdump имеет другую семантику.
            return Err(FatError::Unsupported);
        }
        let _io = IO.lock();
        submit(T_FLUSH, 0, &mut [])
    }
}

impl BlockDevice for VirtioDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.read_sectors(lba, buf)
    }

    /// До `data_max` кадров (24 КиБ) одной цепочкой; буфер режется на запросы.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let d = dma();
        let max = d.data_max as usize * PAGE as usize;
        let per_request = max / SECTOR_SIZE;
        for (i, chunk) in buf.chunks_mut(max).enumerate() {
            let _io = IO.lock();
            submit(T_IN, lba + (i * per_request) as u64, chunk)?;
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        self.write_sectors(lba, buf)
    }

    /// 15.5 row12: до `data_max` кадров (24 КиБ) одной цепочкой, как чтение;
    /// раньше запись шла посекторно через значение по умолчанию трейта.
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let d = dma();
        let max = d.data_max as usize * PAGE as usize;
        let per_request = max / SECTOR_SIZE;
        // submit копирует данные в DMA-кадры, но сигнатура требует &mut.
        let mut owned = alloc::vec::Vec::from(buf);
        for (i, chunk) in owned.chunks_mut(max).enumerate() {
            let _io = IO.lock();
            submit(T_OUT, lba + (i * per_request) as u64, chunk)?;
        }
        Ok(())
    }

    fn timestamp(&self) -> FatTimestamp {
        let t = crate::rtc::now();
        FatTimestamp::new(t.year, t.month, t.day, t.hour, t.minute, t.second)
    }
}
