//! WP1.4: драйвер Intel E1000 (82540EM, QEMU `-device e1000`).
//!
//! Регистры — в MMIO BAR0 (128 КиБ, 32-битный memory BAR), отображён в HHDM.
//! Приём и передача — кольца дескрипторов в физических кадрах (DMA):
//! * RX: 32 дескриптора по 16 Б, буфер 2048 Б на дескриптор;
//! * TX: 8 дескрипторов по 16 Б, буфер 2048 Б на дескриптор.
//!
//! WP7.4: MSI включён (вектор `VECTOR_E1000`), обработчик подтверждает ICR и
//! будит `netd`; без MSI (или до планировщика) `netd` спит по 10 мс и опрашивает
//! RX-кольцо, как раньше. Блокирующие ожидания в syscall по-прежнему опрашивают.
//!
//! WP9.6.2: stop/start встроенного драйвера (репетиция quiesce перед выносом
//! в .ko): `stop` маскирует IRQ, гасит RCTL/TCTL, дожидается тишины DMA и
//! освобождает кадры колец; `start` выделяет кольца заново и поднимает
//! устройство тем же путём, что и первичный `init`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::pci;
use crate::memory::{frame, phys_to_virt};
use crate::sync::SpinLock;
use crate::volatile::Mmio;

// ---- Регистры (смещения от BAR0) ----
const CTRL: u64 = 0x0000;
const STATUS: u64 = 0x0008;
const EERD: u64 = 0x0014;
const ICR: u64 = 0x00C0;
const IMS: u64 = 0x00D0;
const IMC: u64 = 0x00D8;
const RCTL: u64 = 0x0100;
const TCTL: u64 = 0x0400;
const RDBAL: u64 = 0x2800;
const RDBAH: u64 = 0x2804;
const RDLEN: u64 = 0x2808;
const RDH: u64 = 0x2810;
const RDT: u64 = 0x2818;
const RDTR: u64 = 0x2820;
const TDBAL: u64 = 0x3800;
const TDBAH: u64 = 0x3804;
const TDLEN: u64 = 0x3808;
const TDH: u64 = 0x3810;
const TDT: u64 = 0x3818;
const MTA: u64 = 0x5200;
const RAL: u64 = 0x5400;
const RAH: u64 = 0x5404;

const CTRL_RST: u32 = 1 << 26;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_ASDE: u32 = 1 << 5;

const RCTL_EN: u32 = 1 << 1;
const RCTL_SBP: u32 = 1 << 2;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_BSIZE_2048: u32 = 0 << 16;
const RCTL_SECRC: u32 = 1 << 26;

const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT: u32 = 0x10 << 4;
const TCTL_COLD: u32 = 0x40 << 12;

const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;

const RX_DESC: usize = 32;
const TX_DESC: usize = 8;
const BUF_SIZE: usize = 2048;

// ---- Прерывания (ICR/IMS/IMC) ----
const ICR_TXDW: u32 = 1 << 0;
const ICR_LSC: u32 = 1 << 2;
const ICR_RXDMT0: u32 = 1 << 4;
const ICR_RXO: u32 = 1 << 6;
const ICR_RXT0: u32 = 1 << 7;
/// Задержка RX-таймера (единицы ~1.024 мкс): короткая, чтобы RXT0 приходил сразу.
const RDTR_DELAY: u32 = 0x40;

/// Кольца и буферы DMA. WP9.6.2: кадры принадлежат работающему драйверу:
/// выделяются при init/start, освобождаются при stop (раньше утекали через
/// `Box::leak` навсегда).
struct Rings {
    rx_desc_phys: u64,
    tx_desc_phys: u64,
    rx_buf_phys: [u64; RX_DESC],
    tx_buf_phys: [u64; TX_DESC],
}

/// Состояние контроллера.
struct Nic {
    base: u64,
    mac: [u8; 6],
    rings: Rings,
    rx_head: u32,
    tx_tail: u32,
}

static NIC: SpinLock<Option<Nic>> = SpinLock::new("e1000", None);
static RX_PACKETS: AtomicU64 = AtomicU64::new(0);
static TX_PACKETS: AtomicU64 = AtomicU64::new(0);
static RX_ERRORS: AtomicU64 = AtomicU64::new(0);
/// WP7.4: BAR0 для обработчика прерывания (без взятия замка NIC).
static BASE: AtomicU64 = AtomicU64::new(0);
static IRQ_ON: AtomicBool = AtomicBool::new(false);
/// WP9.6.2: маршрутизация IRQ (MSI/INTx) уже настроена `enable_irq` и
/// переживает stop/start: при start достаточно снова размаскировать IMS.
static IRQ_CONFIGURED: AtomicBool = AtomicBool::new(false);
static IRQS: AtomicU64 = AtomicU64::new(0);
/// Линия прерывания (INTx GSI); u32::MAX — прерывания не подключены.
static IRQ_LINE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
/// Свободная ISA-линия для PCI INTx (не занята таймером, клавиатурой, мышью, COM1).
const LEGACY_IRQ: u8 = 11;

#[inline]
fn mmio(base: u64) -> Mmio {
    // SAFETY: base — начало окна MMIO BAR0, отображённого в HHDM.
    unsafe { Mmio::new(base) }
}

#[inline]
fn desc_va(phys: u64, index: usize) -> *mut u8 {
    phys_to_virt(phys + (index * 16) as u64) as *mut u8
}

#[inline]
fn buf_va(phys: u64) -> *mut u8 {
    phys_to_virt(phys) as *mut u8
}

// ---- Доступ к полям дескриптора (little-endian, без выравнивания) ----
// SAFETY: p + off..+8 гарантированно лежит внутри 16-байтного дескриптора
// кольца (см. вызывающие места), write_unaligned не требует выравнивания.
unsafe fn put_u64(p: *mut u8, off: usize, v: u64) {
    // SAFETY: диапазон внутри дескриптора проверен контрактом put_u64.
    unsafe { core::ptr::write_unaligned(p.add(off) as *mut u64, v.to_le()) };
}
// SAFETY: p + off..+2 внутри дескриптора кольца.
unsafe fn put_u16(p: *mut u8, off: usize, v: u16) {
    // SAFETY: диапазон внутри дескриптора проверен контрактом put_u16.
    unsafe { core::ptr::write_unaligned(p.add(off) as *mut u16, v.to_le()) };
}
// SAFETY: p + off внутри дескриптора кольца.
unsafe fn put_u8(p: *mut u8, off: usize, v: u8) {
    // SAFETY: байт внутри дескриптора проверен контрактом put_u8.
    unsafe { core::ptr::write_unaligned(p.add(off), v) };
}
// SAFETY: p + off..+2 внутри дескриптора, который записал контроллер.
unsafe fn get_u16(p: *const u8, off: usize) -> u16 {
    // SAFETY: диапазон внутри дескриптора проверен контрактом get_u16.
    unsafe { u16::from_le(core::ptr::read_unaligned(p.add(off) as *const u16)) }
}
// SAFETY: p + off внутри дескриптора, который записал контроллер.
unsafe fn get_u8(p: *const u8, off: usize) -> u8 {
    // SAFETY: байт внутри дескриптора проверен контрактом get_u8.
    unsafe { core::ptr::read_unaligned(p.add(off)) }
}

/// Выделяет кольца и буферы DMA; при нехватке кадров откатывает уже
/// выделенное (частичная утечка при неудачном start недопустима).
fn alloc_rings() -> Option<Rings> {
    let rx_desc_phys = frame::alloc_zeroed()?;
    let tx_desc_phys = match frame::alloc_zeroed() {
        Some(p) => p,
        None => {
            frame::free(rx_desc_phys);
            return None;
        }
    };
    let mut rx_buf_phys = [0u64; RX_DESC];
    let mut tx_buf_phys = [0u64; TX_DESC];
    let mut filled = 0usize;
    for slot in rx_buf_phys.iter_mut().chain(tx_buf_phys.iter_mut()) {
        match frame::alloc_zeroed() {
            Some(p) => {
                *slot = p;
                filled += 1;
            }
            None => {
                for p in rx_buf_phys.iter().chain(tx_buf_phys.iter()).take(filled) {
                    frame::free(*p);
                }
                frame::free(rx_desc_phys);
                frame::free(tx_desc_phys);
                return None;
            }
        }
    }
    Some(Rings { rx_desc_phys, tx_desc_phys, rx_buf_phys, tx_buf_phys })
}

/// Освобождает все кадры колец. Вызывать только после quiesce DMA
/// (см. `stop`): контроллер не должен писать в освобождённые кадры.
fn free_rings(rings: &Rings) {
    frame::free(rings.rx_desc_phys);
    frame::free(rings.tx_desc_phys);
    for p in rings.rx_buf_phys.iter().chain(rings.tx_buf_phys.iter()) {
        frame::free(*p);
    }
}

fn read_mac(m: &Mmio) -> [u8; 6] {
    let lo = m.read32(RAL);
    let hi = m.read32(RAH);
    let mut mac = [
        lo as u8,
        (lo >> 8) as u8,
        (lo >> 16) as u8,
        (lo >> 24) as u8,
        hi as u8,
        (hi >> 8) as u8,
    ];
    if mac == [0; 6] {
        // EEPROM: слова 0..2 содержат MAC.
        for (i, w) in mac.chunks_mut(2).enumerate() {
            m.write32(EERD, 1 | ((i as u32) << 8));
            for _ in 0..100_000 {
                let v = m.read32(EERD);
                if v & (1 << 4) != 0 {
                    let word = (v >> 16) as u16;
                    w[0] = word as u8;
                    w[1] = (word >> 8) as u8;
                    break;
                }
                core::hint::spin_loop();
            }
        }
    }
    mac
}

/// Находит контроллер и поднимает кольца. `false` — E1000 не найден/не поднялся.
pub fn init() -> bool {
    let Some(dev) = pci::find(0x02, 0x00) else { return false };
    if dev.vendor != 0x8086 {
        return false;
    }
    pci::enable_device(&dev);
    let Some(bar) = pci::mmio_bar(&dev, 0) else { return false };
    let base = phys_to_virt(bar);
    let m = mmio(base);

    // Сброс.
    m.write32(CTRL, m.read32(CTRL) | CTRL_RST);
    for _ in 0..1_000_000 {
        if m.read32(CTRL) & CTRL_RST == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    // Link up + авто-скорость.
    m.write32(CTRL, m.read32(CTRL) | CTRL_SLU | CTRL_ASDE);
    // Очистить таблицу многоадресной рассылки.
    for i in 0..128u64 {
        m.write32(MTA + i * 4, 0);
    }
    let mac = read_mac(&m);
    let Some(rings) = alloc_rings() else { return false };

    // RX-кольцо.
    for i in 0..RX_DESC {
        let d = desc_va(rings.rx_desc_phys, i);
        // SAFETY: дескриптор внутри выделенного кадра.
        unsafe {
            put_u64(d, 0, rings.rx_buf_phys[i]);
            put_u16(d, 8, 0);
            put_u8(d, 12, 0);
            put_u8(d, 13, 0);
        }
    }
    m.write32(RDBAL, rings.rx_desc_phys as u32);
    m.write32(RDBAH, (rings.rx_desc_phys >> 32) as u32);
    m.write32(RDLEN, (RX_DESC * 16) as u32);
    m.write32(RDH, 0);

    // TX-кольцо.
    for i in 0..TX_DESC {
        let d = desc_va(rings.tx_desc_phys, i);
        // SAFETY: дескриптор внутри выделенного кадра.
        unsafe {
            put_u64(d, 0, rings.tx_buf_phys[i]);
            put_u16(d, 8, 0);
            put_u8(d, 11, 0);
            put_u8(d, 12, 0);
        }
    }
    m.write32(TDBAL, rings.tx_desc_phys as u32);
    m.write32(TDBAH, (rings.tx_desc_phys >> 32) as u32);
    m.write32(TDLEN, (TX_DESC * 16) as u32);
    m.write32(TDH, 0);
    m.write32(TDT, 0);

    // Включить приём и передачу. RDT пишем ПОСЛЕ RCTL.EN: некоторые
    // реализации e1000 инициализируют кольцо в момент включения приёма.
    m.write32(RCTL, 0);
    m.write32(RCTL, RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_BSIZE_2048 | RCTL_SECRC);
    m.write32(RDT, (RX_DESC - 1) as u32);
    m.write32(TCTL, TCTL_EN | TCTL_PSP | TCTL_CT | TCTL_COLD);

    *NIC.lock() = Some(Nic { base, mac, rings, rx_head: 0, tx_tail: 0 });
    BASE.store(base, Ordering::Release);
    true
}

/// Режим прерываний E1000.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrqMode {
    /// MSI (если устройство его поддерживает).
    Msi,
    /// INTx через IOAPIC: номер GSI.
    Intx(u8),
}

/// WP7.4: подключает прерывания E1000: MSI, иначе PCI INTx через IOAPIC.
/// Возвращает (vendor, device, режим).
pub fn enable_irq() -> core::result::Result<(u16, u16, IrqMode), &'static str> {
    if BASE.load(Ordering::Relaxed) == 0 {
        return Err("no E1000 controller");
    }
    let dev = pci::find(0x02, 0x00).ok_or("no E1000 controller")?;
    let mode = if crate::interrupts::msi::E1000.enable(dev) {
        IrqMode::Msi
    } else {
        // INTx: линию назначает прошивка (Interrupt Line); если она не задана,
        // сами направляем PIRQ-роутер PIIX3 на свободную ISA-линию.
        let cfg = pci::read32(dev.bus, dev.dev, dev.func, 0x3C);
        let pin = ((cfg >> 8) & 0xFF) as u8;
        if !(1..=4).contains(&pin) {
            return Err("no MSI and no interrupt pin");
        }
        let mut line = (cfg & 0xFF) as u8;
        if line == 0 || line == 0xFF {
            line = LEGACY_IRQ;
            let isa = pci::find_ids(0x8086, 0x7000).ok_or("no PIIX3 ISA bridge")?;
            // Все четыре PIRQ -> одна линия: не важно, к какому PIRQ подключён слот.
            let value = u32::from_le_bytes([
                0x80 | line,
                0x80 | line,
                0x80 | line,
                0x80 | line,
            ]);
            pci::write32(isa.bus, isa.dev, isa.func, 0x60, value);
        }
        // Разрешить INTx: снять Interrupt Disable, включить I/O space.
        let cmd = pci::read32(dev.bus, dev.dev, dev.func, 0x04);
        pci::write32(dev.bus, dev.dev, dev.func, 0x04, (cmd & !(1 << 10)) | 1);
        IRQ_LINE.store(u32::from(line), Ordering::Release);
        crate::interrupts::unmask_irq(line);
        IrqMode::Intx(line)
    };
    let m = mmio(BASE.load(Ordering::Relaxed));
    m.write32(IMC, 0xFFFF_FFFF); // замаскировать всё
    let _ = m.read32(ICR); // сбросить старые причины
    m.write32(RDTR, RDTR_DELAY);
    m.write32(IMS, ICR_RXT0 | ICR_RXDMT0 | ICR_RXO | ICR_LSC | ICR_TXDW);
    IRQ_CONFIGURED.store(true, Ordering::Release);
    IRQ_ON.store(true, Ordering::Release);
    Ok((dev.vendor, dev.device, mode))
}

/// WP7.4: ключ очереди ожидания — адрес счётчика прерываний.
pub fn wait_key() -> u64 {
    &IRQS as *const _ as u64
}

/// Включены ли прерывания (можно спать до IRQ вместо опроса).
pub fn irq_enabled() -> bool {
    IRQ_ON.load(Ordering::Acquire)
}

/// Линия INTx (None — прерывания идут через MSI или не подключены).
pub fn irq_line() -> Option<u8> {
    let line = IRQ_LINE.load(Ordering::Acquire);
    (line != u32::MAX).then_some(line as u8)
}

/// WP7.4: обработчик прерывания (без замков и печати): читает ICR (сбрасывает
/// причины), считает прерывания и будит `netd`.
pub fn on_irq() {
    let base = BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let _ = mmio(base).read32(ICR);
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(wait_key());
}

/// WP7.4: принятых прерываний E1000.
pub fn irq_count() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// MAC-адрес.
pub fn mac() -> Option<[u8; 6]> {
    NIC.lock().as_ref().map(|n| n.mac)
}

/// Статистика (принято, отправлено, ошибки).
pub fn stats() -> (u64, u64, u64) {
    (
        RX_PACKETS.load(Ordering::Relaxed),
        TX_PACKETS.load(Ordering::Relaxed),
        RX_ERRORS.load(Ordering::Relaxed),
    )
}

/// Отправляет Ethernet-кадр (без CRC — его добавляет контроллер).
pub fn transmit(frame: &[u8]) -> bool {
    if frame.len() > BUF_SIZE {
        return false;
    }
    let mut guard = NIC.lock();
    let Some(nic) = guard.as_mut() else { return false };
    let i = nic.tx_tail as usize;
    let d = desc_va(nic.rings.tx_desc_phys, i);
    // SAFETY: дескриптор и буфер — выделенные кадры; len проверен.
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), buf_va(nic.rings.tx_buf_phys[i]), frame.len());
        put_u64(d, 0, nic.rings.tx_buf_phys[i]);
        put_u16(d, 8, frame.len() as u16);
        put_u8(d, 11, TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS);
        put_u8(d, 12, 0);
    }
    nic.tx_tail = ((i + 1) % TX_DESC) as u32;
    mmio(nic.base).write32(TDT, nic.tx_tail);
    // Ждём, пока контроллер пометит дескриптор как обработанный.
    for _ in 0..1_000_000 {
        // SAFETY: дескриптор валиден.
        if unsafe { get_u8(d, 12) } & 1 != 0 {
            TX_PACKETS.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Забирает все готовые кадры из RX-кольца.
pub fn poll() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut guard = NIC.lock();
    let Some(nic) = guard.as_mut() else { return out };
    let m = mmio(nic.base);
    loop {
        let i = nic.rx_head as usize;
        let d = desc_va(nic.rings.rx_desc_phys, i);
        // SAFETY: дескриптор валиден.
        let status = unsafe { get_u8(d, 12) };
        if status & 1 == 0 {
            break; // DD не выставлен — кадров больше нет
        }
        // SAFETY: дескриптор валиден, поле длины записал контроллер к этому моменту.
        let len = unsafe { get_u16(d, 8) } as usize;
        // SAFETY: дескриптор валиден, поле ошибок читается после выставленного DD.
        let errors = unsafe { get_u8(d, 13) };
        if status & 0x2 != 0 && errors == 0 && len >= 14 && len <= BUF_SIZE {
            // SAFETY: буфер выделен на BUF_SIZE, len в пределах.
            let mut frame = alloc::vec![0u8; len];
            // SAFETY: буфер RX выделен на BUF_SIZE, len проверен в пределах BUF_SIZE,
            // буферы колец и `frame` не пересекаются.
            unsafe { core::ptr::copy_nonoverlapping(buf_va(nic.rings.rx_buf_phys[i]), frame.as_mut_ptr(), len) };
            out.push(frame);
            RX_PACKETS.fetch_add(1, Ordering::Relaxed);
        } else if errors != 0 {
            RX_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        // Вернуть дескриптор контроллеру.
        // SAFETY: дескриптор валиден.
        unsafe {
            put_u8(d, 12, 0);
            put_u8(d, 13, 0);
        }
        m.write32(RDT, i as u32);
        nic.rx_head = ((i + 1) % RX_DESC) as u32;
    }
    out
}

/// Состояние линка (бит LU в STATUS).
pub fn link_up() -> bool {
    let guard = NIC.lock();
    match guard.as_ref() {
        Some(nic) => mmio(nic.base).read32(STATUS) & (1 << 1) != 0,
        None => false,
    }
}

// ─── WP9.6.2: stop/start встроенного драйвера (quiesce DMA) ───────────────
// Порядок остановки принципиален: сначала маска IRQ (обработчик больше не
// будит netd и не трогает ICR), затем RCTL.EN off (контроллер перестаёт
// писать принятые кадры в RX-буферы), ожидание тишины TX при ещё включённом
// TCTL (TDH догнал TDT; transmit синхронный, обычно уже тихо), TCTL.EN off,
// ожидание стабильности RDH (последняя RX-запись завершена), сброс ICR и
// только потом освобождение кадров колец. Если тишины за бюджет спинов нет,
// кадры НЕ освобождаются (утечка честнее, чем DMA в чужой кадр) и stop
// возвращает false.

/// Работает ли драйвер (кольца выделены, устройство поднято).
pub fn is_running() -> bool {
    NIC.lock().is_some()
}

/// Останавливает устройство и освобождает кадры колец. `false` — драйвер
/// не работал или DMA не затих за бюджет (кадры тогда намеренно утекают).
pub fn stop() -> bool {
    let mut guard = NIC.lock();
    let Some(nic) = guard.take() else { return false };
    let m = mmio(nic.base);
    // 1. Маска IRQ: все источники, обработчик больше не нужен.
    m.write32(IMC, 0xFFFF_FFFF);
    IRQ_ON.store(false, Ordering::Release);
    // 2. Приём выключен: новых RX-записей в буферы не будет.
    m.write32(RCTL, m.read32(RCTL) & !RCTL_EN);
    // 3. Тишина TX: голова догнала хвост (бюджет как у transmit).
    let mut tx_quiet = false;
    for _ in 0..1_000_000 {
        if m.read32(TDH) == m.read32(TDT) {
            tx_quiet = true;
            break;
        }
        core::hint::spin_loop();
    }
    // 4. Передача выключена.
    m.write32(TCTL, m.read32(TCTL) & !TCTL_EN);
    // 5. RDH стабилен: контроллер завершил последнюю RX-запись.
    let mut rdh_stable = false;
    let mut prev = m.read32(RDH);
    let mut stable_reads = 0u32;
    for _ in 0..100_000 {
        let cur = m.read32(RDH);
        if cur == prev {
            stable_reads += 1;
            if stable_reads >= 64 {
                rdh_stable = true;
                break;
            }
        } else {
            prev = cur;
            stable_reads = 0;
        }
        core::hint::spin_loop();
    }
    // 6. Сброс причин прерываний и повторная маска (на всякий случай).
    let _ = m.read32(ICR);
    m.write32(IMC, 0xFFFF_FFFF);
    let quiesced = tx_quiet && rdh_stable;
    if quiesced {
        // 7. DMA тиха — кадры колец можно освобождать.
        free_rings(&nic.rings);
    }
    drop(guard);
    if !quiesced {
        crate::log_warn!(
            "e1000: stop incomplete (tx_quiet {} rdh_stable {}), ring frames leaked intentionally",
            tx_quiet,
            rdh_stable
        );
    }
    quiesced
}

/// Повторный старт после `stop`: тот же путь, что первичный init
/// (сброс контроллера, новые кадры колец). IRQ размаскирует
/// `resume_irq` после регистрации бэкенда.
pub fn start() -> bool {
    if is_running() {
        return false;
    }
    init()
}

/// WP9.6.2: снова размаскировать IRQ после start, если маршрутизация
/// (MSI/INTx) была настроена при загрузке. Вызывать после регистрации
/// бэкенда, чтобы обработчик сразу мог подтвердить ICR.
pub fn resume_irq() {
    if !IRQ_CONFIGURED.load(Ordering::Acquire) || !is_running() {
        return;
    }
    let base = BASE.load(Ordering::Relaxed);
    if base == 0 {
        return;
    }
    let m = mmio(base);
    m.write32(IMC, 0xFFFF_FFFF);
    let _ = m.read32(ICR);
    m.write32(RDTR, RDTR_DELAY);
    m.write32(IMS, ICR_RXT0 | ICR_RXDMT0 | ICR_RXO | ICR_LSC | ICR_TXDW);
    IRQ_ON.store(true, Ordering::Release);
}
