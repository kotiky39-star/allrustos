//! WP7.6: virtio-net (legacy PCI-интерфейс virtio 0.9.5).
//!
//! Паравиртуальный сетевой адаптер QEMU/KVM: PCI-устройство virtio-net (vendor
//! 0x1AF4, device 0x1000), регистры управления в BAR0 (I/O-порты), MAC — в
//! конфигурационном пространстве устройства. Две очереди: RX (0) и TX (1).
//!
//! RX: заранее размещённые буферы (по кадру на дескриптор) в avail-кольце;
//! устройство пишет кадр и кладёт запись в used-кольцо, драйвер копирует кадр,
//! возвращает буфер в avail. TX: цепочка «заголовок virtio-net + кадр» с
//! ожиданием used-индекса. 15.5 row15: прерывания подключены (legacy INTx
//! через IOAPIC, как запасной путь e1000; MSI у legacy-интерфейса нет):
//! обработчик читает ISR и будит netd, netd спит до IRQ вместо опроса
//! каждые 10 мс. Если INTx недоступен, честный откат на опрос netd.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::arch::pci;
use crate::arch::port::Port;
use crate::memory::frame;
use crate::sync::{Mutex, SpinLock};

use super::Mac;

const VIRTIO_VENDOR: u16 = 0x1AF4;
const VIRTIO_NET: u16 = 0x1000;

// ---- Legacy-регистры (смещения в BAR0) ----
const HOST_FEATURES: u16 = 0x00;
const GUEST_FEATURES: u16 = 0x04;
const QUEUE_PFN: u16 = 0x08;
const QUEUE_NUM: u16 = 0x0C;
const QUEUE_SEL: u16 = 0x0E;
const QUEUE_NOTIFY: u16 = 0x10;
const STATUS: u16 = 0x12;
const ISR: u16 = 0x13;
/// Начало конфигурационного пространства устройства (MAC).
const CONFIG: u16 = 0x14;

const S_ACK: u8 = 1;
const S_DRIVER: u8 = 2;
const S_DRIVER_OK: u8 = 4;

/// Возможность: устройство задаёт MAC-адрес.
const F_MAC: u32 = 1 << 5;
/// Возможность: байт статуса линка в конфигурации.
const F_STATUS: u32 = 1 << 16;

// Индексы очередей.
const RXQ: u16 = 0;
const TXQ: u16 = 1;

const D_NEXT: u16 = 1;
const D_WRITE: u16 = 2;

const PAGE: u64 = 4096;
const DESC_SIZE: usize = 16;
/// Размер RX-буфера (один кадр Ethernet + запас).
const RX_BUF: usize = 2048;
/// Сколько RX-буферов драйвер держит в очереди (кольцо может быть больше).
const RX_BUFS: u16 = 16;
/// Заголовок virtio-net в legacy-режиме (без mergeable RX).
const NET_HDR: usize = 10;
/// Предел опроса used-индекса.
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

/// Кольцо одной очереди (desc + avail + used в непрерывном DMA-регионе).
struct Queue {
    phys: u64,
    qsize: u16,
    /// Следующий ожидаемый used-индекс.
    last_used: u16,
    /// Текущий avail-индекс (сколько буферов выставлено).
    avail_idx: u16,
}

impl Queue {
    fn desc(&self, i: u16) -> *mut Desc {
        (hhdm(self.phys) + (i as usize * DESC_SIZE) as u64) as *mut Desc
    }

    fn avail_idx_ptr(&self) -> *mut u16 {
        (hhdm(self.phys) + (DESC_SIZE * self.qsize as usize) as u64 + 2) as *mut u16
    }

    fn avail_ring(&self, i: u16) -> *mut u16 {
        (hhdm(self.phys)
            + (DESC_SIZE * self.qsize as usize + 4 + 2 * (i % self.qsize) as usize) as u64)
            as *mut u16
    }

    fn used_idx_ptr(&self) -> *mut u16 {
        (hhdm(self.phys) + used_offset(self.qsize) as u64 + 2) as *mut u16
    }

    /// Элемент used-кольца `i`: (id, len).
    fn used(&self, i: u16) -> (u32, u32) {
        let base = hhdm(self.phys) + used_offset(self.qsize) as u64 + 4 + 8 * (i % self.qsize) as u64;
        // SAFETY: used-кольцо выделено под очередь, i < qsize; поля пишет устройство.
        unsafe {
            (
                core::ptr::read_volatile(base as *const u32),
                core::ptr::read_volatile((base + 4) as *const u32),
            )
        }
    }

    /// Выставляет буфер `id` в avail-кольцо и звонит в устройство.
    fn post(&mut self, id: u16, notify: u16) {
        let ring = self.avail_idx % self.qsize;
        // SAFETY: ring < qsize, avail-кольцо выделено под очередь.
        unsafe { core::ptr::write_volatile(self.avail_ring(ring), id) };
        core::sync::atomic::fence(Ordering::SeqCst);
        // SAFETY: см. выше; индекс хранит сам драйвер.
        unsafe { core::ptr::write_volatile(self.avail_idx_ptr(), self.avail_idx.wrapping_add(1)) };
        core::sync::atomic::fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        out16(QUEUE_NOTIFY, notify);
    }
}

/// DMA-буферы драйвера.
struct Dma {
    rx: Queue,
    tx: Queue,
    /// Кадры RX-буферов (по одному на дескриптор).
    rx_bufs: Vec<u64>,
    tx_hdr: u64,
    tx_data: u64,
    /// Максимальный кадр TX.
    tx_max: usize,
}

static DMA: AtomicU64 = AtomicU64::new(0);
static IO_BASE: AtomicU64 = AtomicU64::new(0);
static MAC: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
/// 15.5 row15: прерывания, счётчики и линия INTx.
static IRQS: AtomicU64 = AtomicU64::new(0);
static IRQ_ON: AtomicBool = AtomicBool::new(false);
static IRQ_LINE: AtomicU32 = AtomicU32::new(u32::MAX);
static RX_PACKETS: AtomicU64 = AtomicU64::new(0);
static TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
static HAS_STATUS: AtomicBool = AtomicBool::new(false);
/// Сериализует доступ к очереди TX.
static TX: Mutex<()> = Mutex::new("virtio-net-tx", ());
/// Сериализует RX-очередь.
static RX: SpinLock<()> = SpinLock::new("virtio-net-rx", ());

#[inline]
fn hhdm(phys: u64) -> u64 {
    abi::boot::HHDM_BASE + phys
}

#[inline]
fn iobase() -> u16 {
    IO_BASE.load(Ordering::Relaxed) as u16
}

fn in8(off: u16) -> u8 {
    // SAFETY: BAR0 устройства virtio-net, доступ сериализован при инициализации.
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

fn vring_pages(qsize: u16) -> usize {
    let bytes = used_offset(qsize) + 6 + 8 * qsize as usize;
    bytes.div_ceil(4096)
}

/// Изменяемый доступ к DMA под замком (поля очередей меняет один поток).
///
/// # Safety
/// Вызывающий держит замок TX или RX для соответствующей очереди.
unsafe fn dma_mut() -> &'static mut Dma {
    // SAFETY: указатель валиден вечно; доступ к очередям сериализован замками.
    unsafe { &mut *(DMA.load(Ordering::Acquire) as *mut Dma) }
}

fn write_desc(q: &Queue, i: u16, addr: u64, len: u32, flags: u16, next: u16) {
    // SAFETY: i < qsize, таблица дескрипторов выделена под очередь; запись
    // volatile и видна устройству после барьера перед Queue Notify.
    unsafe {
        let p = q.desc(i);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).addr), addr);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).len), len);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).flags), flags);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*p).next), next);
    }
}

/// Выделяет кольцо очереди и настраивает его в устройстве.
fn setup_queue(sel: u16, _want: u16) -> Option<Queue> {
    out16(QUEUE_SEL, sel);
    let qsize = in16(QUEUE_NUM);
    if qsize < 4 {
        return None;
    }
    let phys = frame::alloc_contiguous(vring_pages(qsize))?;
    // Queue PFN 32-битный: кольцо обязано быть ниже 4 ГиБ.
    if phys + vring_pages(qsize) as u64 * PAGE > (1u64 << 32) {
        return None;
    }
    out32(QUEUE_PFN, (phys / PAGE) as u32);
    Some(Queue { phys, qsize, last_used: 0, avail_idx: 0 })
}

/// Заполняет RX-очередь буферами (id = номер дескриптора).
fn fill_rx(q: &mut Queue, bufs: &[u64]) {
    for (i, buf) in bufs.iter().enumerate() {
        write_desc(q, i as u16, *buf, RX_BUF as u32, D_WRITE, 0);
    }
    for i in 0..bufs.len() as u16 {
        q.post(i, RXQ);
    }
}

/// Инициализация: найти virtio-net, согласовать MAC, поднять RX и TX.
pub fn init() -> bool {
    let Some(dev) = pci::find_ids(VIRTIO_VENDOR, VIRTIO_NET) else { return false };
    let Some(base) = pci::io_bar(&dev, 0) else { return false };
    pci::enable_device(&dev);
    IO_BASE.store(u64::from(base), Ordering::Relaxed);
    // Сброс и переход к ACK|DRIVER.
    out8(STATUS, 0);
    for _ in 0..1000 {
        if in8(STATUS) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    out8(STATUS, S_ACK | S_DRIVER);
    let host = in32(HOST_FEATURES);
    let guest = host & (F_MAC | F_STATUS);
    HAS_STATUS.store(guest & F_STATUS != 0, Ordering::Relaxed);
    out32(GUEST_FEATURES, guest);
    // MAC из конфигурационного пространства (legacy: смещение 0x14).
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = in8(CONFIG + i as u16);
    }
    if mac == [0; 6] {
        return false;
    }
    let packed = mac.iter().rev().fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
    MAC.store(packed, Ordering::Relaxed);
    let Some(rx) = setup_queue(RXQ, 16) else {
        crate::log_warn!("virtio-net: no RX queue");
        return false;
    };
    let Some(tx) = setup_queue(TXQ, 16) else {
        crate::log_warn!("virtio-net: no TX queue");
        return false;
    };
    let mut rx_bufs = Vec::with_capacity(rx.qsize.min(RX_BUFS) as usize);
    for _ in 0..rx.qsize.min(RX_BUFS) {
        let Some(f) = frame::alloc_zeroed() else { return false };
        rx_bufs.push(f);
    }
    let Some(tx_hdr) = frame::alloc_zeroed() else { return false };
    let Some(tx_data) = frame::alloc_zeroed() else { return false };
    let d = Dma { rx, tx, rx_bufs, tx_hdr, tx_data, tx_max: PAGE as usize - NET_HDR };
    let leaked = alloc::boxed::Box::leak(alloc::boxed::Box::new(d));
    DMA.store(leaked as *const Dma as u64, Ordering::Release);
    fill_rx(&mut leaked.rx, &leaked.rx_bufs);
    out8(STATUS, S_ACK | S_DRIVER | S_DRIVER_OK);
    READY.store(true, Ordering::Release);
    crate::log_ok!(
        "virtio-net: IO {:#x}, MAC {}, rx/tx {}",
        base,
        super::mac_str(&mac),
        leaked.rx.qsize
    );
    true
}

/// MAC-адрес устройства.
pub fn mac() -> Mac {
    let packed = MAC.load(Ordering::Relaxed);
    [
        packed as u8,
        (packed >> 8) as u8,
        (packed >> 16) as u8,
        (packed >> 24) as u8,
        (packed >> 32) as u8,
        (packed >> 40) as u8,
    ]
}

/// Отправляет Ethernet-кадр.
pub fn transmit(frame: &[u8]) -> bool {
    if !READY.load(Ordering::Relaxed) {
        return false;
    }
    let _tx = TX.lock();
    // SAFETY: доступ к TX-очереди под замком TX.
    let d = unsafe { dma_mut() };
    if frame.len() > d.tx_max {
        return false;
    }
    // Заголовок virtio-net (10 нулевых байт) + кадр.
    // SAFETY: кадр заголовка и данных выделен драйверу; длины проверены.
    unsafe {
        let hdr = hhdm(d.tx_hdr) as *mut u8;
        for i in 0..NET_HDR {
            core::ptr::write_volatile(hdr.add(i), 0);
        }
        core::ptr::copy_nonoverlapping(frame.as_ptr(), hhdm(d.tx_data) as *mut u8, frame.len());
    }
    write_desc(&d.tx, 0, d.tx_hdr, NET_HDR as u32, D_NEXT, 1);
    write_desc(&d.tx, 1, d.tx_data, frame.len() as u32, 0, 0);
    d.tx.post(0, TXQ);
    let want = d.tx.last_used.wrapping_add(1);
    for _ in 0..WAIT_LIMIT {
        // SAFETY: used-кольцо выделено под очередь; индекс пишет устройство.
        if unsafe { core::ptr::read_volatile(d.tx.used_idx_ptr()) } == want {
            d.tx.last_used = want;
            // ISR здесь НЕ читаем: это подтверждение прерывания, его делает
            // обработчик; чтение тут украло бы пробуждение netd по RX.
            TX_PACKETS.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        core::hint::spin_loop();
    }
    ERRORS.fetch_add(1, Ordering::Relaxed);
    crate::log_warn!("virtio-net: transmit timeout");
    false
}

/// Забирает принятые кадры (без заголовка virtio-net).
pub fn poll() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if !READY.load(Ordering::Relaxed) {
        return out;
    }
    let _rx = RX.lock();
    // SAFETY: доступ к RX-очереди под замком RX.
    let d = unsafe { dma_mut() };
    loop {
        // SAFETY: used-кольцо выделено под очередь; индекс пишет устройство.
        let used = unsafe { core::ptr::read_volatile(d.rx.used_idx_ptr()) };
        if used == d.rx.last_used {
            break;
        }
        let (id, len) = d.rx.used(d.rx.last_used);
        d.rx.last_used = d.rx.last_used.wrapping_add(1);
        let id16 = id as u16;
        if (id as usize) < d.rx_bufs.len() && len as usize > NET_HDR + 14 {
            let buf = d.rx_bufs[id as usize];
            let n = (len as usize - NET_HDR).min(RX_BUF);
            let mut frame = alloc::vec![0u8; n];
            // SAFETY: буфер id16 выделен драйверу, устройство записало len байт.
            unsafe {
                core::ptr::copy_nonoverlapping((hhdm(buf) + NET_HDR as u64) as *const u8, frame.as_mut_ptr(), n);
            }
            RX_PACKETS.fetch_add(1, Ordering::Relaxed);
            out.push(frame);
        }
        // Возвращаем буфер устройству.
        d.rx.post(id16, RXQ);
    }
    out
}

/// Ключ ожидания netd — адрес счётчика прерываний.
pub fn wait_key() -> u64 {
    &IRQS as *const _ as u64
}

/// Включены ли прерывания (netd может спать до IRQ).
pub fn irq_enabled() -> bool {
    IRQ_ON.load(Ordering::Acquire)
}

/// Линия INTx (None — прерывания не подключены, netd опрашивает).
pub fn irq_line() -> Option<u8> {
    let line = IRQ_LINE.load(Ordering::Acquire);
    (line != u32::MAX).then_some(line as u8)
}

/// Принятых прерываний virtio-net.
pub fn irq_count() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Статистика (принято, отправлено, ошибки).
pub fn stats() -> (u64, u64, u64) {
    (
        RX_PACKETS.load(Ordering::Relaxed),
        TX_PACKETS.load(Ordering::Relaxed),
        ERRORS.load(Ordering::Relaxed),
    )
}

/// Линк: бит 0 статуса конфигурации (если F_STATUS согласован), иначе up.
pub fn link_up() -> bool {
    if !READY.load(Ordering::Relaxed) {
        return false;
    }
    if HAS_STATUS.load(Ordering::Relaxed) {
        in8(CONFIG + 6) & 1 != 0
    } else {
        true
    }
}

/// Обработчик прерывания (контекст IRQ, без замков и печати): чтение ISR
/// подтверждает прерывание устройства, счётчик и пробуждение netd.
pub fn on_irq() {
    if !READY.load(Ordering::Relaxed) {
        return;
    }
    let _ = in8(ISR);
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(wait_key());
}

/// Подключает legacy INTx: линия из прошивки, иначе PIRQ-роутер PIIX3 на
/// свободную ISA-линию 11 (тот же запасной путь, что у e1000 без MSI).
/// `Err` — netd останется на опросе, сеть работает как раньше.
pub fn enable_irq() -> Result<u8, &'static str> {
    if !READY.load(Ordering::Relaxed) {
        return Err("no virtio-net device");
    }
    let dev = pci::find_ids(VIRTIO_VENDOR, VIRTIO_NET).ok_or("no virtio-net device")?;
    let cfg = pci::read32(dev.bus, dev.dev, dev.func, 0x3C);
    let pin = ((cfg >> 8) & 0xFF) as u8;
    if !(1..=4).contains(&pin) {
        return Err("no interrupt pin");
    }
    let mut line = (cfg & 0xFF) as u8;
    if line == 0 || line == 0xFF {
        line = 11;
        let isa = pci::find_ids(0x8086, 0x7000).ok_or("no PIIX3 ISA bridge")?;
        let value = u32::from_le_bytes([0x80 | line, 0x80 | line, 0x80 | line, 0x80 | line]);
        pci::write32(isa.bus, isa.dev, isa.func, 0x60, value);
    }
    // Разрешить INTx: снять Interrupt Disable, включить I/O space.
    let cmd = pci::read32(dev.bus, dev.dev, dev.func, 0x04);
    pci::write32(dev.bus, dev.dev, dev.func, 0x04, (cmd & !(1 << 10)) | 1);
    // Avail-флаги очередей уже 0 (кольца занулены): прерывания не подавлены.
    let _ = in8(ISR); // сбросить старые причины до размаскировки
    IRQ_LINE.store(u32::from(line), Ordering::Release);
    IRQ_ON.store(true, Ordering::Release);
    crate::interrupts::unmask_irq(line);
    Ok(line)
}
