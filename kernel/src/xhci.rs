//! WP13.2: драйвер USB xHCI (нативный transport, не хостовая модель).
//!
//! Подэтап 13.2.1 — подъём контроллера: PCI class 0x0C/0x03 prog-if 0x30,
//! MMIO BAR0 (UC-окно в HHDM, как NVMe), capability/operational/runtime/
//! doorbell регистры, BIOS→OS handoff через xECP USBLEGSUP (если есть),
//! halt + HCRST, DCBAA (+ scratchpad buffers, если контроллер просит),
//! командное кольцо и кольцо событий (один сегмент ERST, interrupter 0,
//! опрос без прерываний), CONFIG.MaxSlotsEn, старт (RS), питание портов
//! (PORTSC.PP) и доказательство живого transport: No-Op команда, чьё
//! Command Completion Event прочитано из кольца событий.
//!
//! Подэтап 13.2.2 — перечисление первого подключённого устройства:
//! Supported Protocol xECP (USB2/USB3 порты), port reset / warm reset,
//! Enable Slot, Address Device с input/slot/EP0 контекстами, control
//! transfers по EP0 (Setup/Data/Status TRB) и разбор дескрипторов
//! устройства и конфигурации с границами, включая поиск HID boot
//! клавиатуры (интерфейс и interrupt IN endpoint) для 13.2.3.
//!
//! Подэтап 13.2.3 — HID boot-клавиатура: SET_CONFIGURATION,
//! Configure Endpoint interrupt IN, SET_PROTOCOL boot + SET_IDLE,
//! кольцо Normal TRB с буферами отчётов и опросная задача ядра
//! `usbkbd`, декодирующая 8-байтный boot report (модификаторы,
//! press/release по diff с предыдущим отчётом) в скан-коды набора 1
//! существующего декодера клавиатуры — раскладки EN/RU, Alt+Shift,
//! Ctrl+C/Z и маршрутизация в окна/shell те же, что у PS/2.
//!
//! Подэтап 13.2.4 — USB mass storage (BOT, class 8/sub 6/proto 0x50):
//! bulk IN/OUT кольца, Configure Endpoint, CBW/CSW с валидацией
//! сигнатур/тега/остатка, SCSI INQUIRY/READ CAPACITY(10)/READ(10)
//! (REQUEST SENSE + повтор при CHECK CONDITION), stall recovery
//! (CLEAR_FEATURE ENDPOINT_HALT + Reset Endpoint + Set TR Dequeue),
//! reset recovery при phase error. Устройство — блочное только для
//! чтения: FAT16/32 монтируется существующим парсером `fat` на каждый
//! shell `usb ls`/`usb cat`, запись не реализована (отдельное решение).
//!
//! Подэтап 13.2.5 — несколько устройств и hotplug: перечисляются все
//! подключённые порты (до MAX_DEVICES устройств одновременно, HID и
//! mass storage на разных портах), задача `usbkbd` опрашивает кольцо
//! событий (Port Status Change считаются) и состояние портов:
//! подключение после дебаунса перечисляется и настраивается как при
//! загрузке, отключение освобождает клавиши HID, делает Disable Slot,
//! чистит DCBAA и возвращает кадры. Чужие Transfer Event (HID во время
//! BOT/команды) не теряются: они складываются в stash и разбираются
//! задачей. Ошибка перечисления не утекает слотом: Enable Slot
//! откатывается Disable Slot, кадры освобождаются, порт помечается
//! failed до отключения (без цикла повторов).
//!
//! Прерывания: MSI или MSI-X interrupter 0 (вектор 0x48, реестр
//! §7.3; qemu-xhci умеет только MSI-X): обработчик только считает и
//! будит задачу `usbkbd` (wait_on_timeout, таймаут 5 мс остаётся для
//! дебаунса hotplug и как страховка). Без MSI/MSI-X — честный опрос
//! той же задачей, режим виден в shell `usb` (irq=msi/msi-x/polling).
//!
//! Подэтап 13.2.6 — USB-хабы (hub class 9, USB2): hub descriptor,
//! питание и сброс downstream-портов, перечисление устройств за хабом
//! (route string и TT в slot context, Evaluate Context Hub/Number of
//! Ports для самого хаба), interrupt endpoint статуса портов +
//! периодический rescan, hotplug за хабом и рекурсивное отключение
//! поддерева. Вложенные хабы — до предела route string (5 уровней).
//!
//! Ограничения 13.2.6: SuperSpeed-хабы (hub descriptor 0x2A, Set Hub
//! Depth) не реализованы — такой хаб честно не активируется; один
//! вектор interrupter 0; реальное железо — WP13.1, этап не DONE.
//!
//! Все DMA-структуры — отдельные кадры frame-аллокатора (физически
//! непрерывные, выровненные на страницу), доступ ядра — через HHDM,
//! видимость устройству — fence перед doorbell, от устройства —
//! acquire-fence после совпадения cycle-бита события.

use core::sync::atomic::{AtomicBool, Ordering};

use abi::usb::{
    parse_config_header, parse_device_descriptor, parse_hid_keyboard, parse_mass_storage,
};

use crate::arch::pci;
use crate::memory::{frame, paging};
use crate::sync::Mutex;

// ---- Capability registers (смещения от BAR0) ----
const CAP_HCSPARAMS1: u64 = 0x04;
const CAP_HCSPARAMS2: u64 = 0x08;
const CAP_HCCPARAMS1: u64 = 0x10;
const CAP_DBOFF: u64 = 0x14;
const CAP_RTSOFF: u64 = 0x18;

// ---- Operational registers (смещения от BAR0 + CAPLENGTH) ----
const OP_USBCMD: u64 = 0x00;
const OP_USBSTS: u64 = 0x04;
const OP_PAGESIZE: u64 = 0x08;
const OP_DNCTRL: u64 = 0x14;
const OP_CRCR: u64 = 0x18;
const OP_DCBAAP: u64 = 0x30;
const OP_CONFIG: u64 = 0x38;
const OP_PORTS: u64 = 0x400;
const PORT_STRIDE: u64 = 0x10;

const USBCMD_RS: u32 = 1 << 0;
const USBCMD_HCRST: u32 = 1 << 1;
const USBCMD_INTE: u32 = 1 << 2;

const USBSTS_HCH: u32 = 1 << 0;
const USBSTS_HSE: u32 = 1 << 2;
const USBSTS_EINT: u32 = 1 << 3;
const USBSTS_PCD: u32 = 1 << 4;
const USBSTS_CNR: u32 = 1 << 11;
const USBSTS_HCE: u32 = 1 << 12;

// PORTSC: биты, которые можно сохранять при записи (RWS), и change-биты
// (RW1CS: запись 1 сбрасывает). PED — RW1CS (запись 1 отключает порт),
// PR/WPR — RW1S: в обычной записи они обязаны быть нулями.
const PORTSC_CCS: u32 = 1 << 0;
const PORTSC_PED: u32 = 1 << 1;
const PORTSC_PR: u32 = 1 << 4;
const PORTSC_PP: u32 = 1 << 9;
const PORTSC_PRC: u32 = 1 << 21;
const PORTSC_WRC: u32 = 1 << 19;
const PORTSC_WPR: u32 = 1 << 31;
const PORTSC_RWS: u32 = (0xF << 5) | (0x3 << 14) | (1 << 16) | (0x7 << 25);
const PORTSC_CHANGES: u32 = (0x7F << 17) & !(1 << 24); // CSC..CEC, кроме CAS (RO)

// ---- Runtime / interrupter 0 (смещения от BAR0 + RTSOFF) ----
const RT_IMAN0: u64 = 0x20;
const RT_IMOD0: u64 = 0x24;
const RT_ERSTSZ0: u64 = 0x28;
const RT_ERSTBA0: u64 = 0x30;
const RT_ERDP0: u64 = 0x38;
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;
const ERDP_EHB: u64 = 1 << 3;

// ---- TRB ----
const TRB_BYTES: u64 = 16;
/// Записей в кольце: одна страница; последняя — Link TRB.
const RING_TRBS: usize = 256;
const TRB_CYCLE: u32 = 1 << 0;
const TRB_LINK_TC: u32 = 1 << 1;
const fn trb_type(ty: u32) -> u32 {
    ty << 10
}
const TRB_TYPE_SETUP: u32 = 2;
const TRB_TYPE_DATA: u32 = 3;
const TRB_TYPE_STATUS: u32 = 4;
const TRB_TYPE_LINK: u32 = 6;
const TRB_TYPE_ENABLE_SLOT: u32 = 9;
const TRB_TYPE_DISABLE_SLOT: u32 = 10;
const TRB_TYPE_NORMAL: u32 = 1;
const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_TYPE_EVALUATE_CONTEXT: u32 = 13;
const TRB_TYPE_RESET_ENDPOINT: u32 = 14;
const TRB_TYPE_SET_TR_DEQUEUE: u32 = 16;
const TRB_TYPE_NOOP_CMD: u32 = 23;
const TRB_IDT: u32 = 1 << 6;
const TRB_IOC: u32 = 1 << 5;
const TRB_DIR_IN: u32 = 1 << 16;
const EVT_TRANSFER: u32 = 32;
const EVT_COMMAND_COMPLETION: u32 = 33;
const EVT_PORT_STATUS_CHANGE: u32 = 34;
const COMPLETION_SUCCESS: u32 = 1;
const COMPLETION_SHORT_PACKET: u32 = 13;
const COMPLETION_STALL: u32 = 6;
/// Bulk endpoint встал (halt): вызывающий BOT решает, продолжать ли
/// к CSW (data phase) или повторять CSW; восстановление уже сделано.
const ERR_BULK_STALL: &str = "xhci: bulk endpoint stalled (halt cleared)";

/// Предел опроса регистров/событий при подъёме (до планировщика тиков
/// для дедлайна нет; QEMU отвечает мгновенно, железо — за миллисекунды).
const WAIT_LIMIT: u32 = 5_000_000;
/// Слотов включаем не больше этого (DCBAA всё равно на страницу).
const MAX_SLOTS_EN: u8 = 16;
/// Портов в диагностике (реальные контроллеры укладываются с запасом).
pub const MAX_PORTS: usize = 64;
/// Одновременно перечисленных устройств (13.2.5): слотов контроллера
/// включаем 16, устройств держим до 8 — с запасом для QEMU (8 портов)
/// и типового ноутбука; лишнее подключение честно отклоняется в лог.
pub const MAX_DEVICES: usize = 12;
/// Downstream-портов хаба обслуживаем не больше этого: route string
/// хранит номер порта в ниббле (1..=15), порты старше не перечисляются.
pub const MAX_HUB_PORTS: usize = 15;
/// Дебаунс hotplug: CCS обязан держаться столько опросов задачи
/// (5 мс) подряд, прежде чем порт сбрасывается и перечисляется.
const HOTPLUG_DEBOUNCE_POLLS: u8 = 10;
/// Глубина stash чужих Transfer Event (HID во время BOT/команды).
const EVENT_STASH: usize = 16;
/// Окно BAR0, отображаемое в HHDM: cap+op+порты+runtime+doorbell
/// у QEMU и типового железа меньше 64 КиБ.
const BAR_WINDOW: u64 = 64 * 1024;

static READY: AtomicBool = AtomicBool::new(false);

/// Снимок одного порта для диагностики `usb`.
#[derive(Clone, Copy)]
pub struct PortStatus {
    pub portsc: u32,
}

impl PortStatus {
    pub fn connected(self) -> bool {
        self.portsc & PORTSC_CCS != 0
    }
    pub fn enabled(self) -> bool {
        self.portsc & PORTSC_PED != 0
    }
    pub fn powered(self) -> bool {
        self.portsc & PORTSC_PP != 0
    }
    pub fn speed(self) -> u32 {
        (self.portsc >> 10) & 0xF
    }
    pub fn link_state(self) -> u32 {
        (self.portsc >> 5) & 0xF
    }
}

/// Имя скорости порта по PORTSC.PortSpeed (значения по умолчанию xHCI).
pub fn speed_name(speed: u32) -> &'static str {
    match speed {
        1 => "full",
        2 => "low",
        3 => "high",
        4 => "super",
        5 => "super+",
        _ => "?",
    }
}

/// Снимок контроллера для shell `usb` (порты перечитаны при запросе).
#[derive(Clone, Copy)]
pub struct Status {
    pub vendor: u16,
    pub device: u16,
    pub version: u16,
    pub bar: u64,
    pub max_slots: u8,
    pub slots_enabled: u8,
    pub max_ports: u8,
    pub max_intrs: u16,
    pub context_64: bool,
    pub running: bool,
    pub noop_ok: bool,
    pub events: u64,
    pub port_changes: u64,
    pub ports: [PortStatus; MAX_PORTS],
    pub devices: [Option<DeviceEntry>; MAX_DEVICES],
    pub device_count: usize,
    /// Hotplug после загрузки: успешные подключения/отключения (13.2.5).
    pub attaches: u64,
    pub detaches: u64,
    /// MSI/MSI-X interrupter 0 включён (иначе опрос) и принятых IRQ.
    pub msi: bool,
    pub msix: bool,
    pub irqs: u64,
    pub enum_error: Option<&'static str>,
}

/// Одно перечисленное устройство в снимке для shell `usb` (13.2.5:
/// устройств может быть несколько, у каждого свои HID/MSC поля).
#[derive(Clone, Copy)]
pub struct DeviceEntry {
    pub status: DeviceStatus,
    pub hid_active: bool,
    pub hid_reports: u64,
    pub hid_error: Option<&'static str>,
    pub msc_active: bool,
    pub msc_blocks: u64,
    pub msc_block_size: u32,
    pub msc_reads: u64,
    pub msc_vendor: [u8; 8],
    pub msc_product: [u8; 16],
    pub msc_error: Option<&'static str>,
    /// Хаб активен (13.2.6): downstream-порты питаются и сканируются.
    pub hub_active: bool,
    pub hub_ports: u8,
    pub hub_error: Option<&'static str>,
}

/// HID boot-клавиатура / mass storage BOT из дескриптора конфигурации:
/// типы и разбор — общий abi::usb (хост-тесты и фаззер, реестр 15.5/9).
pub type HidStatus = abi::usb::HidKeyboard;
pub type MscStatus = abi::usb::MassStorage;

/// Hub-интерфейс из дескриптора конфигурации (13.2.6): interrupt IN
/// endpoint статуса портов (bitmap изменений).
#[derive(Clone, Copy)]
pub struct HubStatus {
    pub interface: u8,
    pub ep_addr: u8,
    pub max_packet: u16,
    pub interval: u8,
}

/// Перечисленное устройство (13.2.2) для shell `usb`.
#[derive(Clone, Copy)]
pub struct DeviceStatus {
    pub slot: u8,
    pub port: usize,
    pub speed: u32,
    pub vendor: u16,
    pub product: u16,
    pub bcd_usb: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub ep0_max_packet: u16,
    pub config_value: u8,
    pub num_interfaces: u8,
    pub hid: Option<HidStatus>,
    pub msc: Option<MscStatus>,
    pub hub: Option<HubStatus>,
    /// Route string xHCI (0 — устройство прямо на root-порту).
    pub route: u32,
    /// Слот родительского хаба (0 — root-порт) и его downstream-порт
    /// (0 — root-порт).
    pub parent_slot: u8,
    pub hub_port: u8,
}

/// Кольцо TRB производителя: страница, индекс записи, cycle-бит.
#[derive(Clone, Copy)]
struct Ring {
    phys: u64,
    enqueue: usize,
    cycle: bool,
}

impl Ring {
    const fn empty() -> Self {
        Self { phys: 0, enqueue: 0, cycle: true }
    }
    fn new(phys: u64) -> Self {
        Self { phys, enqueue: 0, cycle: true }
    }
}

/// Устройство внутри драйвера: контексты и кольца EP0/HID живут весь
/// срок слота, дескрипторы уже разобраны в поля статуса.
#[derive(Clone, Copy)]
// device_ctx/data_buf не читаются ядром после перечисления, но кадры
// обязаны жить, пока слот включён (DCBAA указывает на device_ctx).
#[allow(dead_code)]
struct UsbDevice {
    status: DeviceStatus,
    input_ctx: u64,
    device_ctx: u64,
    ep0_ring: Ring,
    data_buf: u64,
    hid_ring: Ring,
    hid_buf: u64,
    hid_dci: u32,
    hid_active: bool,
    /// (TRB физ. адрес, буфер отчёта): Transfer Event указывает на TRB.
    hid_trbs: [(u64, u64); HID_REPORT_BUFFERS],
    hid_reports: u64,
    hid_error: Option<&'static str>,
    prev_report: [u8; 8],
    msc_in_ring: Ring,
    msc_out_ring: Ring,
    /// DMA-буфер данных BOT: одна страница = 8 секторов по 512.
    msc_buf: u64,
    msc_in_dci: u32,
    msc_out_dci: u32,
    msc_active: bool,
    msc_blocks: u64,
    msc_block_size: u32,
    msc_tag: u32,
    msc_reads: u64,
    msc_vendor: [u8; 8],
    msc_product: [u8; 16],
    msc_error: Option<&'static str>,
    /// Уровень в дереве: 0 — root-порт, 1 — за одним хабом и т.д.
    tier: u8,
    /// Transaction Translator для FS/LS за HS-хабом (0 — не нужен).
    tt_slot: u8,
    tt_port: u8,
    ttt: u8,
    /// Устройство — хаб: Hub-бит и Number of Ports в slot context.
    is_hub: bool,
    mtt: bool,
    hub_ports: u8,
    hub_ttt: u8,
    hub_ring: Ring,
    hub_buf: u64,
    hub_dci: u32,
    hub_active: bool,
    hub_trbs: [(u64, u64); HUB_REPORT_BUFFERS],
    hub_error: Option<&'static str>,
    /// Downstream-порт с неудавшимся перечислением (индекс = порт).
    hub_port_failed: [bool; MAX_HUB_PORTS + 1],
    hub_port_stable: [u8; MAX_HUB_PORTS + 1],
}

/// Параметры перечисления: root-порт или downstream-порт хаба.
#[derive(Clone, Copy)]
struct EnumParams {
    root_port: usize,
    speed: u32,
    route: u32,
    parent_slot: u8,
    hub_port: u8,
    tier: u8,
    tt_slot: u8,
    tt_port: u8,
    ttt: u8,
}

struct Xhci {
    vendor: u16,
    device: u16,
    version: u16,
    bar: u64,
    op: u64,
    runtime: u64,
    doorbell: u64,
    max_slots: u8,
    slots_enabled: u8,
    max_ports: u8,
    max_intrs: u16,
    context_64: bool,
    dcbaa: u64,
    cmd_ring: Ring,
    event_ring: u64,
    event_dequeue: usize,
    event_cycle: bool,
    noop_ok: bool,
    events: u64,
    port_changes: u64,
    /// Major версия протокола порта из Supported Protocol xECP (2/3, 0 — нет).
    port_protocol: [u8; MAX_PORTS],
    devices: [Option<UsbDevice>; MAX_DEVICES],
    attaches: u64,
    detaches: u64,
    /// Порт с неудавшимся перечислением: не повторяем, пока устройство
    /// не отключат (иначе цикл reset/enumerate каждые 5 мс).
    port_failed: [bool; MAX_PORTS],
    /// Подряд опросов с CCS=1 без устройства (дебаунс hotplug).
    port_stable: [u8; MAX_PORTS],
    /// Transfer Event, пришедшие во время чужой команды/передачи
    /// (HID-отчёт во время BOT): задача разберёт их в poll_events.
    stash: [Option<(u64, u32, u32)>; EVENT_STASH],
    stash_dropped: u64,
    /// Bitmap хаба сообщил об изменении портов: нужен scan (13.2.6).
    hub_change_pending: bool,
    /// Проходов задачи с последнего периодического scan хабов.
    hub_scan_age: u32,
    msi: bool,
    msix: bool,
    enum_error: Option<&'static str>,
}

/// Замок сериализует регистры и кольца (опросный transport 13.2.1).
static XHCI: Mutex<Option<Xhci>> = Mutex::new("xhci", None);

#[inline]
fn hhdm(phys: u64) -> u64 {
    abi::boot::HHDM_BASE + phys
}

/// Отображает окно BAR0 в HHDM как UC (как NVMe: BAR может лежать выше
/// отображённой загрузчиком памяти).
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

/// Отображает одну UC-страницу в HHDM (таблица MSI-X в BAR).
fn map_uc_page(phys: u64) -> bool {
    let base = phys & !0xFFF;
    let flags = paging::flags::PRESENT
        | paging::flags::WRITABLE
        | paging::flags::NO_CACHE
        | paging::flags::WRITE_THROUGH
        | paging::flags::GLOBAL
        | paging::nx();
    let virt = hhdm(base);
    paging::translate(virt).is_some() || paging::kernel_map(virt, base, flags).is_ok()
}

impl Xhci {
    fn read32(&self, off: u64) -> u32 {
        // SAFETY: off внутри отображённого UC-окна BAR0, доступ под замком XHCI.
        unsafe { core::ptr::read_volatile((hhdm(self.bar) + off) as *const u32) }
    }

    fn write32(&self, off: u64, value: u32) {
        // SAFETY: см. read32.
        unsafe { core::ptr::write_volatile((hhdm(self.bar) + off) as *mut u32, value) }
    }

    fn write64(&self, off: u64, value: u64) {
        // SAFETY: см. read32; регистр 8-байтный и выровнен, xHCI допускает
        // 64-битный доступ к CRCR/DCBAAP/ERSTBA/ERDP.
        unsafe { core::ptr::write_volatile((hhdm(self.bar) + off) as *mut u64, value) }
    }

    fn op_read(&self, off: u64) -> u32 {
        self.read32(self.op + off)
    }

    fn op_write(&self, off: u64, value: u32) {
        self.write32(self.op + off, value)
    }

    fn portsc(&self, port: usize) -> u32 {
        self.op_read(OP_PORTS + port as u64 * PORT_STRIDE)
    }

    /// Запись PORTSC без побочных эффектов: сохраняем только RWS-биты,
    /// change-биты сбрасываем только перечисленные в `clear_changes`.
    fn portsc_write(&self, port: usize, set: u32, clear_changes: u32) {
        let cur = self.portsc(port);
        let value = (cur & PORTSC_RWS) | set | (clear_changes & PORTSC_CHANGES);
        self.op_write(OP_PORTS + port as u64 * PORT_STRIDE, value);
    }

    fn wait_op(&self, off: u64, mask: u32, want: u32) -> bool {
        for _ in 0..WAIT_LIMIT {
            if self.op_read(off) & mask == want {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Пишет TRB в DMA-кольцо `ring` по индексу (param/status/control).
    fn write_trb(ring: u64, index: usize, param: u64, status: u32, control: u32) {
        // SAFETY: index < RING_TRBS, кольцо — выделенный драйверу кадр;
        // cycle-бит пишется последним словом control.
        unsafe {
            let p = (hhdm(ring) + index as u64 * TRB_BYTES) as *mut u32;
            core::ptr::write_volatile(p, param as u32);
            core::ptr::write_volatile(p.add(1), (param >> 32) as u32);
            core::ptr::write_volatile(p.add(2), status);
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(p.add(3), control);
        }
    }

    /// Ставит TRB в кольцо производителя, возвращает его физ. адрес.
    /// Link TRB в конце кольца переключает cycle (TC) на новом круге.
    fn enqueue(ring: &mut Ring, param: u64, status: u32, control: u32) -> u64 {
        if ring.enqueue == RING_TRBS - 1 {
            let cycle = u32::from(ring.cycle);
            Self::write_trb(
                ring.phys,
                RING_TRBS - 1,
                ring.phys,
                0,
                trb_type(TRB_TYPE_LINK) | TRB_LINK_TC | cycle,
            );
            ring.cycle = !ring.cycle;
            ring.enqueue = 0;
        }
        let index = ring.enqueue;
        let phys = ring.phys + index as u64 * TRB_BYTES;
        Self::write_trb(ring.phys, index, param, status, control | u32::from(ring.cycle));
        ring.enqueue += 1;
        phys
    }

    /// Кладёт чужой Transfer Event в stash для задачи: HID-отчёт,
    /// пришедший во время BOT/команды другого устройства, не должен
    /// ни теряться, ни валить чужую передачу ошибкой протокола.
    /// Переполнение (задача не успевает за 5 мс — на практике нет)
    /// считается в stash_dropped и видно в диагностике.
    fn stash_event(&mut self, event: (u64, u32, u32)) {
        for slot in self.stash.iter_mut() {
            if slot.is_none() {
                *slot = Some(event);
                return;
            }
        }
        self.stash_dropped += 1;
    }

    /// Ставит командный TRB в кольцо, звонит в doorbell 0 и ждёт его
    /// Command Completion Event. Возвращает (completion code, slot id).
    /// События портов по пути считаются и пропускаются, чужие события
    /// завершения — ошибка протокола (команда в полёте всегда одна).
    fn command(&mut self, param: u64, status: u32, control: u32) -> Result<(u32, u8), &'static str> {
        let mut ring = self.cmd_ring;
        let cmd_phys = Self::enqueue(&mut ring, param, status, control);
        self.cmd_ring = ring;
        core::sync::atomic::fence(Ordering::SeqCst);
        // Doorbell 0 = командное кольцо хост-контроллера, target 0.
        self.write32(self.doorbell, 0);

        for _ in 0..WAIT_LIMIT {
            let Some((eparam, estatus, econtrol)) = self.poll_event() else {
                core::hint::spin_loop();
                continue;
            };
            match (econtrol >> 10) & 0x3F {
                EVT_COMMAND_COMPLETION => {
                    if eparam != cmd_phys {
                        return Err("xhci: completion for unknown command TRB");
                    }
                    return Ok((estatus >> 24, (econtrol >> 24) as u8));
                }
                EVT_PORT_STATUS_CHANGE => {
                    self.port_changes += 1;
                }
                EVT_TRANSFER => self.stash_event((eparam, estatus, econtrol)),
                _ => return Err("xhci: unexpected event during command"),
            }
        }
        Err("xhci: command completion timeout")
    }

    /// Control transfer по EP0 слота: Setup (+Data) + Status TRB,
    /// doorbell target DCI=1, ожидание Transfer Event статус-TRB.
    /// `data` — (физ. буфер, длина, направление IN); возвращает
    /// фактически переданные байты данных (длина минус residual).
    fn control_transfer(
        &mut self,
        slot: u8,
        ring: &mut Ring,
        setup: u64,
        data: Option<(u64, u32, bool)>,
    ) -> Result<u32, &'static str> {
        // TRT: 0 нет данных, 2 OUT, 3 IN; setup-пакет прямо в TRB (IDT).
        let trt = match data {
            None => 0,
            Some((_, _, true)) => 3,
            Some((_, _, false)) => 2,
        };
        Self::enqueue(
            ring,
            setup,
            8,
            trb_type(TRB_TYPE_SETUP) | TRB_IDT | (trt << 16),
        );
        if let Some((buf, len, dir_in)) = data {
            Self::enqueue(
                ring,
                buf,
                len,
                trb_type(TRB_TYPE_DATA) | if dir_in { TRB_DIR_IN } else { 0 },
            );
        }
        // Status: направление противоположно данным; без данных — IN.
        let status_dir = match data {
            Some((_, _, true)) => 0,
            _ => TRB_DIR_IN,
        };
        let status_phys = Self::enqueue(
            ring,
            0,
            0,
            trb_type(TRB_TYPE_STATUS) | TRB_IOC | status_dir,
        );
        core::sync::atomic::fence(Ordering::SeqCst);
        self.write32(self.doorbell + u64::from(slot) * 4, 1);

        for _ in 0..WAIT_LIMIT {
            let Some((eparam, estatus, econtrol)) = self.poll_event() else {
                core::hint::spin_loop();
                continue;
            };
            match (econtrol >> 10) & 0x3F {
                EVT_TRANSFER => {
                    if eparam != status_phys {
                        // Отчёт HID другого устройства — в stash, ждём свой.
                        self.stash_event((eparam, estatus, econtrol));
                        continue;
                    }
                    let code = estatus >> 24;
                    if code != COMPLETION_SUCCESS && code != COMPLETION_SHORT_PACKET {
                        return Err("xhci: control transfer failed (stall/error)");
                    }
                    let residual = estatus & 0x00FF_FFFF;
                    let len = data.map_or(0, |(_, len, _)| len);
                    return Ok(len.saturating_sub(residual));
                }
                EVT_PORT_STATUS_CHANGE => {
                    self.port_changes += 1;
                }
                _ => return Err("xhci: unexpected event during control transfer"),
            }
        }
        Err("xhci: control transfer timeout")
    }

    fn ctx_size(&self) -> u64 {
        if self.context_64 { 64 } else { 32 }
    }

    /// DWORD контекста в DMA-кадре по байтовому смещению.
    fn ctx_write(ctx: u64, byte_off: u64, value: u32) {
        // SAFETY: ctx — кадр контекста драйвера, byte_off внутри него
        // (input context: ICC+slot+EP0 укладываются в страницу).
        unsafe {
            core::ptr::write_volatile((hhdm(ctx) + byte_off) as *mut u32, value);
        }
    }

    fn ctx_write64(ctx: u64, byte_off: u64, value: u64) {
        Self::ctx_write(ctx, byte_off, value as u32);
        Self::ctx_write(ctx, byte_off + 4, (value >> 32) as u32);
    }

    /// Записывает slot context в input context по полям устройства:
    /// route string, скорость, Hub/MTT, Context Entries, root-порт,
    /// Number of Ports (хаб), TT Hub Slot/Port и TTT (13.2.6).
    fn write_slot_ctx(input_ctx: u64, ctx: u64, dev: &UsbDevice, entries: u32) {
        let st = &dev.status;
        Self::ctx_write(
            input_ctx,
            ctx,
            (st.route & 0xF_FFFF)
                | (st.speed << 20)
                | (u32::from(dev.mtt) << 25)
                | (u32::from(dev.is_hub) << 26)
                | (entries << 27),
        );
        Self::ctx_write(
            input_ctx,
            ctx + 4,
            ((st.port as u32 + 1) << 16)
                | if dev.is_hub { u32::from(dev.hub_ports) << 24 } else { 0 },
        );
        Self::ctx_write(
            input_ctx,
            ctx + 8,
            u32::from(dev.tt_slot)
                | (u32::from(dev.tt_port) << 8)
                | (u32::from(dev.ttt & 0x3) << 16),
        );
    }

    /// Сброс порта и ожидание PED. USB3-порт — warm reset (WPR),
    /// USB2 — обычный PR; без Supported Protocol пробуем PR.
    fn reset_port(&self, port: usize) -> Result<u32, &'static str> {
        let usb3 = self.port_protocol[port] >= 3;
        if usb3 {
            self.portsc_write(port, PORTSC_WPR, 0);
        } else {
            self.portsc_write(port, PORTSC_PR, 0);
        }
        let done_bit = if usb3 { PORTSC_WRC } else { PORTSC_PRC };
        for _ in 0..WAIT_LIMIT {
            let portsc = self.portsc(port);
            if portsc & PORTSC_CCS == 0 {
                return Err("xhci: device disconnected during port reset");
            }
            if portsc & done_bit != 0 && portsc & PORTSC_PED != 0 {
                // Recovery после сброса (USB spec ~10 мс; QEMU не требует,
                // железу даём спин с запасом, тиков до планировщика нет).
                for _ in 0..200_000 {
                    core::hint::spin_loop();
                }
                self.portsc_write(port, 0, PORTSC_CHANGES);
                return Ok(self.portsc(port));
            }
            core::hint::spin_loop();
        }
        Err("xhci: port reset timeout")
    }

    /// Перечисление устройства на root-порту (13.2.2). Ошибка не
    /// фатальна для загрузки: вызывающий записывает её в enum_error.
    fn enumerate(&mut self, port: usize) -> Result<UsbDevice, &'static str> {
        let portsc = self.reset_port(port)?;
        let speed = (portsc >> 10) & 0xF;
        if speed == 0 {
            return Err("xhci: port speed unknown after reset");
        }
        self.enumerate_common(EnumParams {
            root_port: port,
            speed,
            route: 0,
            parent_slot: 0,
            hub_port: 0,
            tier: 0,
            tt_slot: 0,
            tt_port: 0,
            ttt: 0,
        })
    }

    /// Перечисление устройства за хабом (13.2.6): сброс downstream-
    /// порта уже сделан hub class запросами вызывающим, скорость —
    /// из GET_PORT_STATUS. Route string дополняется нибблом порта,
    /// TT назначается для FS/LS за HS-хабом (иначе наследуется).
    fn enumerate_downstream(
        &mut self,
        parent_idx: usize,
        hub_port: u8,
        speed: u32,
    ) -> Result<UsbDevice, &'static str> {
        let Some(parent) = self.devices[parent_idx] else {
            return Err("xhci: parent hub vanished before enumeration");
        };
        if parent.tier >= 5 || hub_port == 0 || hub_port as usize > MAX_HUB_PORTS {
            return Err("xhci: hub depth/port beyond route string");
        }
        let route = parent.status.route | (u32::from(hub_port) << (4 * parent.tier));
        let (tt_slot, tt_port, ttt) = if parent.status.speed == 3 && speed < 3 {
            (parent.status.slot, hub_port, parent.hub_ttt)
        } else {
            (parent.tt_slot, parent.tt_port, parent.ttt)
        };
        self.enumerate_common(EnumParams {
            root_port: parent.status.port,
            speed,
            route,
            parent_slot: parent.status.slot,
            hub_port,
            tier: parent.tier + 1,
            tt_slot,
            tt_port,
            ttt,
        })
    }

    /// Enable Slot + адресация/дескрипторы; ошибка откатывает слот и
    /// кадры, чтобы hotplug не утекал ресурсами.
    fn enumerate_common(&mut self, params: EnumParams) -> Result<UsbDevice, &'static str> {
        let (code, slot) = self.command(0, 0, trb_type(TRB_TYPE_ENABLE_SLOT))?;
        if code != COMPLETION_SUCCESS || slot == 0 || slot > self.slots_enabled {
            return Err("xhci: Enable Slot failed");
        }
        let mut frames = [0u64; 4];
        let mut nframes = 0usize;
        match self.enumerate_addressed(params, slot, &mut frames, &mut nframes) {
            Ok(dev) => Ok(dev),
            Err(e) => {
                let _ = self.disable_slot(slot);
                for &f in &frames[..nframes] {
                    frame::free(f);
                }
                Err(e)
            }
        }
    }

    /// Disable Slot + чистка DCBAA[slot]: устройство отключено или
    /// перечисление не удалось. Ошибка команды не фатальна для
    /// локальной чистки вызывающего (устройства физически может не быть).
    fn disable_slot(&mut self, slot: u8) -> Result<(), &'static str> {
        let (code, _) = self.command(
            0,
            0,
            trb_type(TRB_TYPE_DISABLE_SLOT) | (u32::from(slot) << 24),
        )?;
        // SAFETY: dcbaa — кадр драйвера, slot <= slots_enabled <= 16.
        unsafe {
            core::ptr::write_volatile(
                (hhdm(self.dcbaa) + u64::from(slot) * 8) as *mut u64,
                0,
            );
        }
        if code != COMPLETION_SUCCESS {
            return Err("xhci: Disable Slot failed");
        }
        Ok(())
    }

    /// Адресация и дескрипторы после Enable Slot; выделенные кадры
    /// записываются в `frames` для отката вызывающим при ошибке.
    fn enumerate_addressed(
        &mut self,
        params: EnumParams,
        slot: u8,
        frames: &mut [u64; 4],
        nframes: &mut usize,
    ) -> Result<UsbDevice, &'static str> {
        let port = params.root_port;
        let speed = params.speed;
        let mut alloc = |what: &'static str| -> Result<u64, &'static str> {
            let f = frame::alloc_zeroed().ok_or(what)?;
            frames[*nframes] = f;
            *nframes += 1;
            Ok(f)
        };
        let input_ctx = alloc("xhci: no memory for input context")?;
        let device_ctx = alloc("xhci: no memory for device context")?;
        let mut ep0_ring = Ring::new(alloc("xhci: no memory for EP0 ring")?);
        let data_buf = alloc("xhci: no memory for descriptor buffer")?;
        // DCBAA[slot] -> device context, до Address Device.
        // SAFETY: dcbaa — кадр драйвера, slot <= slots_enabled <= 16.
        unsafe {
            core::ptr::write_volatile(
                (hhdm(self.dcbaa) + u64::from(slot) * 8) as *mut u64,
                device_ctx,
            );
        }
        let ctx = self.ctx_size();
        // Начальный max packet EP0 по скорости; FS уточним Evaluate Context.
        let mut ep0_max: u16 = match speed {
            2 => 8,    // low
            1 => 8,    // full (8/16/32/64, старт с минимума)
            3 => 64,   // high
            _ => 512,  // super и выше
        };
        let ep0_phys = ep0_ring.phys;
        let fill_input = |add_flags: u32, ep0_max: u16| {
            Self::ctx_write(input_ctx, 0, 0); // drop flags
            Self::ctx_write(input_ctx, 4, add_flags);
            // Slot context: route string, скорость, Context Entries=1
            // (только EP0), root-порт, TT. Hub-бит хаба выставит
            // Evaluate Context после hub descriptor (13.2.6).
            Self::ctx_write(
                input_ctx,
                ctx,
                (params.route & 0xF_FFFF) | (speed << 20) | (1 << 27),
            );
            Self::ctx_write(input_ctx, ctx + 4, ((port as u32 + 1) << 16) as u32);
            Self::ctx_write(
                input_ctx,
                ctx + 8,
                u32::from(params.tt_slot)
                    | (u32::from(params.tt_port) << 8)
                    | (u32::from(params.ttt & 0x3) << 16),
            );
            // EP0 context: CErr=3, тип Control, max packet, dequeue+DCS.
            let ep = input_ctx + 2 * ctx;
            Self::ctx_write(ep, 0, 0);
            Self::ctx_write(ep, 4, (3 << 1) | (4 << 3) | (u32::from(ep0_max) << 16));
            Self::ctx_write64(ep, 8, ep0_phys | 1);
            Self::ctx_write(ep, 16, 8); // average TRB length
        };
        fill_input(0b11, ep0_max);
        core::sync::atomic::fence(Ordering::SeqCst);
        let (code, _) = self.command(
            input_ctx,
            0,
            trb_type(TRB_TYPE_ADDRESS_DEVICE) | (u32::from(slot) << 24),
        )?;
        if code != COMPLETION_SUCCESS {
            return Err("xhci: Address Device failed");
        }

        // GET_DESCRIPTOR device (18 байт).
        let setup = Self::setup_packet;
        let got = self.control_transfer(
            slot,
            &mut ep0_ring,
            setup(0x80, 6, 0x0100, 0, 18),
            Some((data_buf, 18, true)),
        )?;
        if got < 18 {
            return Err("xhci: short device descriptor");
        }
        let dev_bytes = read_dma(data_buf, 18);
        let Some(dev) = parse_device_descriptor(&dev_bytes) else {
            return Err("xhci: bogus device descriptor");
        };
        let bcd_usb = dev.bcd_usb;
        let real_ep0 = if speed >= 4 {
            1u16 << dev.ep0_max_packet_raw.min(9) // SS: bMaxPacketSize0 — степень двойки
        } else {
            u16::from(dev.ep0_max_packet_raw)
        };
        if real_ep0 != 0 && real_ep0 != ep0_max {
            ep0_max = real_ep0;
            fill_input(0b10, ep0_max);
            core::sync::atomic::fence(Ordering::SeqCst);
            let (code, _) = self.command(
                input_ctx,
                0,
                trb_type(TRB_TYPE_EVALUATE_CONTEXT) | (u32::from(slot) << 24),
            )?;
            if code != COMPLETION_SUCCESS {
                return Err("xhci: Evaluate Context (EP0 packet) failed");
            }
        }

        // GET_DESCRIPTOR configuration: сначала заголовок, потом целиком.
        let got = self.control_transfer(
            slot,
            &mut ep0_ring,
            setup(0x80, 6, 0x0200, 0, 9),
            Some((data_buf, 9, true)),
        )?;
        if got < 9 {
            return Err("xhci: short configuration descriptor");
        }
        let head_bytes = read_dma(data_buf, 9);
        // parse_config_header проверяет и тип, и wTotalLength 9..=1024;
        // прежние две ошибки слиты в одну строку диагностики.
        let Some(head) = parse_config_header(&head_bytes) else {
            return Err("xhci: bogus configuration descriptor");
        };
        let total = head.total_len;
        let got = self.control_transfer(
            slot,
            &mut ep0_ring,
            setup(0x80, 6, 0x0200, 0, total),
            Some((data_buf, u32::from(total), true)),
        )?;
        if got < u32::from(total) {
            return Err("xhci: short full configuration descriptor");
        }
        let cfg = read_dma(data_buf, total as usize);
        let hid = parse_hid_keyboard(&cfg);
        let msc = parse_mass_storage(&cfg);
        let hub = parse_hub(&cfg);

        Ok(UsbDevice {
            status: DeviceStatus {
                slot,
                port,
                speed,
                vendor: dev.vendor,
                product: dev.product,
                bcd_usb,
                class: dev.class,
                subclass: dev.subclass,
                protocol: dev.protocol,
                ep0_max_packet: ep0_max,
                config_value: head.config_value,
                num_interfaces: head.num_interfaces,
                hid,
                msc,
                hub,
                route: params.route,
                parent_slot: params.parent_slot,
                hub_port: params.hub_port,
            },
            input_ctx,
            device_ctx,
            ep0_ring,
            data_buf,
            hid_ring: Ring::empty(),
            hid_buf: 0,
            hid_dci: 0,
            hid_active: false,
            hid_trbs: [(0, 0); HID_REPORT_BUFFERS],
            hid_reports: 0,
            hid_error: None,
            prev_report: [0; 8],
            msc_in_ring: Ring::empty(),
            msc_out_ring: Ring::empty(),
            msc_buf: 0,
            msc_in_dci: 0,
            msc_out_dci: 0,
            msc_active: false,
            msc_blocks: 0,
            msc_block_size: 0,
            msc_tag: 1,
            msc_reads: 0,
            msc_vendor: [b' '; 8],
            msc_product: [b' '; 16],
            msc_error: None,
            tier: params.tier,
            tt_slot: params.tt_slot,
            tt_port: params.tt_port,
            ttt: params.ttt,
            is_hub: false,
            mtt: false,
            hub_ports: 0,
            hub_ttt: 0,
            hub_ring: Ring::empty(),
            hub_buf: 0,
            hub_dci: 0,
            hub_active: false,
            hub_trbs: [(0, 0); HUB_REPORT_BUFFERS],
            hub_error: None,
            hub_port_failed: [false; MAX_HUB_PORTS + 1],
            hub_port_stable: [0; MAX_HUB_PORTS + 1],
        })
    }


    /// 8-байтный setup-пакет control transfer в param TRB (IDT).
    fn setup_packet(req_type: u8, req: u8, value: u16, index: u16, len: u16) -> u64 {
        u64::from(req_type)
            | (u64::from(req) << 8)
            | (u64::from(value) << 16)
            | (u64::from(index) << 32)
            | (u64::from(len) << 48)
    }

    /// Подъём HID boot-клавиатуры перечисленного устройства (13.2.3):
    /// SET_CONFIGURATION, Configure Endpoint interrupt IN,
    /// SET_PROTOCOL boot, SET_IDLE и первые Normal TRB отчётов.
    fn configure_hid(&mut self, idx: usize) -> Result<(), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: no enumerated device for HID");
        };
        let Some(hid) = dev.status.hid else {
            return Err("xhci: device has no HID boot keyboard interface");
        };
        let slot = dev.status.slot;
        // SET_CONFIGURATION уже сделан в init один раз на устройство:
        // повторный сбросил бы bulk endpoints составного устройства.
        let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
        dev.hid_ring = Ring::new(alloc("xhci: no memory for HID ring")?);
        dev.hid_buf = alloc("xhci: no memory for HID report buffers")?;
        let ep_num = u32::from(hid.ep_addr & 0x0F);
        let dci = ep_num * 2 + 1; // interrupt IN
        dev.hid_dci = dci;

        // Input context: slot + endpoint DCI. Context Entries покрывает
        // и уже сконфигурированные bulk endpoints (составное устройство).
        let entries = dci.max(dev.msc_in_dci).max(dev.msc_out_dci);
        let ctx = self.ctx_size();
        Self::ctx_write(dev.input_ctx, 0, 0);
        Self::ctx_write(dev.input_ctx, 4, (1 << 0) | (1 << dci));
        Self::write_slot_ctx(dev.input_ctx, ctx, &dev, entries);
        // Interval: HS/SS bInterval — степень двойки микрофреймов,
        // поле xHCI на единицу меньше; FS/LS bInterval — миллисекунды,
        // период 2^Interval * 125 мкс, аппроксимация fls(bInterval)+2.
        let interval: u32 = if dev.status.speed >= 3 {
            u32::from(hid.interval.saturating_sub(1)).min(15)
        } else {
            (31 - u32::from(hid.interval.max(1)).leading_zeros()) + 2
        };
        let ep = dev.input_ctx + u64::from(dci + 1) * ctx;
        Self::ctx_write(ep, 0, interval << 16);
        Self::ctx_write(
            ep,
            4,
            (3 << 1) | (7 << 3) | (u32::from(hid.max_packet) << 16),
        );
        Self::ctx_write64(ep, 8, dev.hid_ring.phys | 1);
        Self::ctx_write(
            ep,
            16,
            u32::from(hid.max_packet) | (u32::from(hid.max_packet) << 16),
        );
        core::sync::atomic::fence(Ordering::SeqCst);
        let (code, _) = self.command(
            dev.input_ctx,
            0,
            trb_type(TRB_TYPE_CONFIGURE_ENDPOINT) | (u32::from(slot) << 24),
        )?;
        if code != COMPLETION_SUCCESS {
            self.devices[idx] = Some(dev);
            return Err("xhci: Configure Endpoint (HID) failed");
        }

        // SET_PROTOCOL boot (0) и SET_IDLE (отчёт только по изменению).
        // SET_IDLE устройство вправе не поддержать — не фатально,
        // повторные отчёты отсекает diff с предыдущим.
        self.control_transfer(
            slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x21, 0x0B, 0, u16::from(hid.interface), 0),
            None,
        )?;
        let _ = self.control_transfer(
            slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x21, 0x0A, 0, u16::from(hid.interface), 0),
            None,
        );

        // Первые буферы отчётов в кольцо endpoint и doorbell.
        for i in 0..HID_REPORT_BUFFERS {
            let buf = dev.hid_buf + i as u64 * 64;
            let trb = Self::enqueue(
                &mut dev.hid_ring,
                buf,
                8,
                trb_type(TRB_TYPE_NORMAL) | TRB_IOC,
            );
            dev.hid_trbs[i] = (trb, buf);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        self.write32(self.doorbell + u64::from(slot) * 4, dci);
        dev.hid_active = true;
        self.devices[idx] = Some(dev);
        Ok(())
    }


    /// SET_CONFIGURATION один раз на устройство (13.2.3/13.2.4):
    /// повторный запрос сбрасывает состояние уже настроенных endpoints.
    fn set_configuration(&mut self, idx: usize) -> Result<(), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: no enumerated device for SET_CONFIGURATION");
        };
        let r = self.control_transfer(
            dev.status.slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x00, 9, u16::from(dev.status.config_value), 0, 0),
            None,
        );
        self.devices[idx] = Some(dev);
        r.map(|_| ())
    }


    /// Hub class запрос по EP0 хаба (копия устройства туда-обратно,
    /// как в configure_*): SET/CLEAR_FEATURE порта и GET_PORT_STATUS.
    fn hub_feature(&mut self, idx: usize, set: bool, feature: u16, port: u8) -> Result<(), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: hub vanished during feature request");
        };
        // bmRequestType 0x23: host-to-device, class, other (порт).
        let r = self.control_transfer(
            dev.status.slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x23, if set { 3 } else { 1 }, feature, u16::from(port), 0),
            None,
        );
        self.devices[idx] = Some(dev);
        r.map(|_| ())
    }

    /// GET_PORT_STATUS downstream-порта: (wPortStatus, wPortChange).
    fn hub_port_status(&mut self, idx: usize, port: u8) -> Result<(u16, u16), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: hub vanished during port status");
        };
        let r = self.control_transfer(
            dev.status.slot,
            &mut dev.ep0_ring,
            // 0xA3: device-to-host, class, other; GET_STATUS=0.
            Self::setup_packet(0xA3, 0, 0, u16::from(port), 4),
            Some((dev.data_buf, 4, true)),
        );
        let buf = dev.data_buf;
        self.devices[idx] = Some(dev);
        let got = r?;
        if got < 4 {
            return Err("xhci: short hub port status");
        }
        let raw = read_dma(buf, 4);
        Ok((
            u16::from_le_bytes([raw[0], raw[1]]),
            u16::from_le_bytes([raw[2], raw[3]]),
        ))
    }

    /// Подъём хаба (13.2.6): hub descriptor, Evaluate Context
    /// (Hub-бит + Number of Ports + MTT), Configure Endpoint
    /// interrupt IN статуса портов, питание downstream-портов.
    /// SET_CONFIGURATION уже сделан в setup_device. SuperSpeed-хаб
    /// (descriptor 0x2A/Set Hub Depth) честно не активируется.
    fn configure_hub(&mut self, idx: usize) -> Result<(), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: no enumerated device for hub");
        };
        if dev.status.speed >= 4 {
            return Err("xhci: SuperSpeed hub not supported (13.2.6 is USB2 hub)");
        }
        let slot = dev.status.slot;
        // GET_DESCRIPTOR hub: wValue 0x2900, длина до 16 байт.
        let got = self.control_transfer(
            slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0xA0, 6, 0x2900, 0, 16),
            Some((dev.data_buf, 16, true)),
        )?;
        if got < 7 {
            self.devices[idx] = Some(dev);
            return Err("xhci: short hub descriptor");
        }
        let desc = read_dma(dev.data_buf, 16);
        if desc[1] != 0x29 {
            self.devices[idx] = Some(dev);
            return Err("xhci: bogus hub descriptor type");
        }
        let ports = desc[2];
        if ports == 0 {
            self.devices[idx] = Some(dev);
            return Err("xhci: hub descriptor reports zero ports");
        }
        let characteristics = u16::from_le_bytes([desc[3], desc[4]]);
        dev.hub_ports = ports.min(MAX_HUB_PORTS as u8);
        dev.hub_ttt = ((characteristics >> 5) & 0x3) as u8;
        // bDeviceProtocol: 1 — один TT, 2 — несколько TT (MTT-бит).
        dev.mtt = dev.status.protocol == 2;
        dev.is_hub = true;
        // Evaluate Context: только slot context (add flag A0).
        let ctx = self.ctx_size();
        Self::ctx_write(dev.input_ctx, 0, 0);
        Self::ctx_write(dev.input_ctx, 4, 1 << 0);
        Self::write_slot_ctx(dev.input_ctx, ctx, &dev, 1);
        core::sync::atomic::fence(Ordering::SeqCst);
        let (code, _) = self.command(
            dev.input_ctx,
            0,
            trb_type(TRB_TYPE_EVALUATE_CONTEXT) | (u32::from(slot) << 24),
        )?;
        if code != COMPLETION_SUCCESS {
            self.devices[idx] = Some(dev);
            return Err("xhci: Evaluate Context (hub) failed");
        }
        // Interrupt IN endpoint статуса портов, если хаб его дал.
        if let Some(hub) = dev.status.hub {
            let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
            dev.hub_ring = Ring::new(alloc("xhci: no memory for hub ring")?);
            dev.hub_buf = alloc("xhci: no memory for hub status buffers")?;
            let dci = u32::from(hub.ep_addr & 0x0F) * 2 + 1;
            dev.hub_dci = dci;
            Self::ctx_write(dev.input_ctx, 0, 0);
            Self::ctx_write(dev.input_ctx, 4, (1 << 0) | (1 << dci));
            Self::write_slot_ctx(dev.input_ctx, ctx, &dev, dci);
            let interval: u32 = if dev.status.speed >= 3 {
                u32::from(hub.interval.saturating_sub(1)).min(15)
            } else {
                (31 - u32::from(hub.interval.max(1)).leading_zeros()) + 2
            };
            let ep = dev.input_ctx + u64::from(dci + 1) * ctx;
            Self::ctx_write(ep, 0, interval << 16);
            Self::ctx_write(
                ep,
                4,
                (3 << 1) | (7 << 3) | (u32::from(hub.max_packet) << 16),
            );
            Self::ctx_write64(ep, 8, dev.hub_ring.phys | 1);
            Self::ctx_write(
                ep,
                16,
                u32::from(hub.max_packet) | (u32::from(hub.max_packet) << 16),
            );
            core::sync::atomic::fence(Ordering::SeqCst);
            let (code, _) = self.command(
                dev.input_ctx,
                0,
                trb_type(TRB_TYPE_CONFIGURE_ENDPOINT) | (u32::from(slot) << 24),
            )?;
            if code != COMPLETION_SUCCESS {
                self.devices[idx] = Some(dev);
                return Err("xhci: Configure Endpoint (hub) failed");
            }
            for i in 0..HUB_REPORT_BUFFERS {
                let buf = dev.hub_buf + i as u64 * 64;
                let trb = Self::enqueue(
                    &mut dev.hub_ring,
                    buf,
                    u32::from(hub.max_packet.max(1)),
                    trb_type(TRB_TYPE_NORMAL) | TRB_IOC,
                );
                dev.hub_trbs[i] = (trb, buf);
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            self.write32(self.doorbell + u64::from(slot) * 4, dci);
        }
        dev.hub_active = true;
        let hub_ports = dev.hub_ports;
        let pwr_good = desc[5];
        self.devices[idx] = Some(dev);
        // Питание downstream-портов (PORT_POWER=8) и ожидание
        // bPwrOn2PwrGood * 2 мс спин-циклом (тиков при загрузке нет;
        // QEMU питает мгновенно, железу даём запас как в reset_port).
        for port in 1..=hub_ports {
            self.hub_feature(idx, true, 8, port)?;
        }
        for _ in 0..u32::from(pwr_good).saturating_mul(400_000).min(4_000_000) {
            core::hint::spin_loop();
        }
        Ok(())
    }

    /// Сброс downstream-порта хаба и скорость устройства за ним
    /// (xHCI speed id из битов wPortStatus: low/high, иначе full).
    fn hub_reset_port(&mut self, idx: usize, port: u8) -> Result<u32, &'static str> {
        // PORT_RESET=4.
        self.hub_feature(idx, true, 4, port)?;
        for _ in 0..WAIT_LIMIT {
            let (status, _change) = self.hub_port_status(idx, port)?;
            if status & 0x0001 == 0 {
                return Err("xhci: device disconnected during hub port reset");
            }
            // PORT_ENABLE=bit1, PORT_RESET=bit4: сброс завершён.
            if status & 0x0010 == 0 && status & 0x0002 != 0 {
                // Recovery после сброса, как у root-порта.
                for _ in 0..200_000 {
                    core::hint::spin_loop();
                }
                // Чистим change-биты сброса/подключения/включения.
                for feature in [20u16, 16, 17] {
                    let _ = self.hub_feature(idx, false, feature, port);
                }
                let speed = if status & 0x0200 != 0 {
                    2 // low
                } else if status & 0x0400 != 0 {
                    3 // high
                } else {
                    1 // full
                };
                return Ok(speed);
            }
            core::hint::spin_loop();
        }
        Err("xhci: hub port reset timeout")
    }

    /// Перечисление и настройка устройства за хабом в свободную
    /// ячейку devices. Возвращает индекс ячейки.
    fn attach_downstream(
        &mut self,
        parent_idx: usize,
        hub_port: u8,
        speed: u32,
    ) -> Result<usize, &'static str> {
        let Some(idx) = self.devices.iter().position(|d| d.is_none()) else {
            return Err("xhci: too many USB devices (MAX_DEVICES reached)");
        };
        let dev = self.enumerate_downstream(parent_idx, hub_port, speed)?;
        self.devices[idx] = Some(dev);
        self.setup_device(idx);
        if let Some(dev) = self.devices[idx] {
            crate::log_ok!(
                "xhci: downstream attach root-port {} hub-slot {} hub-port {} slot {} speed={} vid:pid={:04x}:{:04x} class={:02x}/{:02x}/{:02x} route={:#x}{}",
                dev.status.port + 1,
                dev.status.parent_slot,
                dev.status.hub_port,
                dev.status.slot,
                speed_name(dev.status.speed),
                dev.status.vendor,
                dev.status.product,
                dev.status.class,
                dev.status.subclass,
                dev.status.protocol,
                dev.status.route,
                if dev.hid_active {
                    " hid active"
                } else if dev.msc_active {
                    " mass storage active"
                } else if dev.hub_active {
                    " hub active"
                } else {
                    ""
                }
            );
            if let Some(e) = dev.hid_error {
                crate::log_warn!("xhci: HID setup failed: {}", e);
            }
            if let Some(e) = dev.msc_error {
                crate::log_warn!("xhci: mass storage setup failed: {}", e);
            }
            if let Some(e) = dev.hub_error {
                crate::log_warn!("xhci: hub setup failed: {}", e);
            }
        }
        Ok(idx)
    }

    /// Scan downstream-портов одного хаба (13.2.6): подключение после
    /// дебаунса (initial scan при подъёме — сразу) перечисляется,
    /// отключение разбирает поддерево. Change-биты чистятся после
    /// обработки, failed-порт не повторяется до отключения.
    fn scan_hub(
        &mut self,
        idx: usize,
        initial: bool,
        out: &mut [(u8, bool, bool); 32],
        n: &mut usize,
    ) {
        let Some(hub) = self.devices[idx] else { return };
        if !hub.hub_active {
            return;
        }
        let hub_slot = hub.status.slot;
        for port in 1..=hub.hub_ports {
            let Ok((status, change)) = self.hub_port_status(idx, port) else {
                continue;
            };
            let connected = status & 0x0001 != 0;
            let known = self.devices.iter().position(|d| {
                d.map_or(false, |d| {
                    d.status.parent_slot == hub_slot && d.status.hub_port == port
                })
            });
            match (known, connected) {
                (Some(child), false) => {
                    if let Some(h) = self.devices[idx].as_mut() {
                        h.hub_port_stable[port as usize] = 0;
                        h.hub_port_failed[port as usize] = false;
                    }
                    self.detach_device(child, out, n);
                }
                (None, true) => {
                    let failed = self.devices[idx]
                        .map_or(true, |h| h.hub_port_failed[port as usize]);
                    if !failed {
                        let stable = if initial {
                            HOTPLUG_DEBOUNCE_POLLS
                        } else if let Some(h) = self.devices[idx].as_mut() {
                            h.hub_port_stable[port as usize] =
                                h.hub_port_stable[port as usize].saturating_add(1);
                            h.hub_port_stable[port as usize]
                        } else {
                            0
                        };
                        // Хаб сам дебаунсит подключение (~100 мс по
                        // USB spec), двух scan-ов достаточно.
                        if stable >= 2 {
                            if let Some(h) = self.devices[idx].as_mut() {
                                h.hub_port_stable[port as usize] = 0;
                            }
                            let attached = self
                                .hub_reset_port(idx, port)
                                .and_then(|speed| self.attach_downstream(idx, port, speed));
                            match attached {
                                Ok(_) => {
                                    if !initial {
                                        self.attaches += 1;
                                    }
                                }
                                Err(e) => {
                                    if let Some(h) = self.devices[idx].as_mut() {
                                        h.hub_port_failed[port as usize] = true;
                                    }
                                    self.enum_error = Some(e);
                                    crate::log_warn!(
                                        "xhci: downstream enumeration failed hub-slot {} hub-port {}: {}",
                                        hub_slot,
                                        port,
                                        e
                                    );
                                }
                            }
                        }
                    }
                }
                (None, false) => {
                    if let Some(h) = self.devices[idx].as_mut() {
                        h.hub_port_stable[port as usize] = 0;
                        h.hub_port_failed[port as usize] = false;
                    }
                }
                (Some(_), true) => {}
            }
            // C_PORT_CONNECTION/ENABLE/SUSPEND/OVER_CURRENT/RESET.
            for (bit, feature) in [(0u16, 16u16), (1, 17), (2, 18), (3, 19), (4, 20)] {
                if change & (1 << bit) != 0 {
                    let _ = self.hub_feature(idx, false, feature, port);
                }
            }
            // Хаб мог исчезнуть вместе с родителем во время scan.
            if self.devices[idx].map_or(true, |h| h.status.slot != hub_slot) {
                return;
            }
        }
    }

    /// Scan всех активных хабов задачей: по bitmap-событию сразу и
    /// периодически как страховка от потерянного события.
    fn service_hubs(&mut self, out: &mut [(u8, bool, bool); 32], n: &mut usize) {
        self.hub_scan_age = self.hub_scan_age.saturating_add(1);
        if !self.hub_change_pending && self.hub_scan_age < 20 {
            return;
        }
        self.hub_change_pending = false;
        self.hub_scan_age = 0;
        for idx in 0..MAX_DEVICES {
            if self.devices[idx].map_or(false, |d| d.hub_active) {
                self.scan_hub(idx, false, out, n);
            }
        }
    }

    /// Bitmap статуса портов хаба: содержимое не разбираем по битам —
    /// авторитетен GET_PORT_STATUS в scan_hub; событие лишь будит
    /// scan, буфер возвращается в кольцо endpoint.
    fn handle_hub_event(&mut self, eparam: u64) -> bool {
        for idx in 0..MAX_DEVICES {
            let Some(mut dev) = self.devices[idx] else { continue };
            if !dev.hub_active {
                continue;
            }
            let Some(slot_idx) = dev.hub_trbs.iter().position(|&(t, _)| t == eparam) else {
                continue;
            };
            let buf = dev.hub_trbs[slot_idx].1;
            let max_packet = dev.status.hub.map_or(1, |h| h.max_packet.max(1));
            let trb = Self::enqueue(
                &mut dev.hub_ring,
                buf,
                u32::from(max_packet),
                trb_type(TRB_TYPE_NORMAL) | TRB_IOC,
            );
            dev.hub_trbs[slot_idx] = (trb, buf);
            let slot = dev.status.slot;
            let dci = dev.hub_dci;
            self.devices[idx] = Some(dev);
            self.hub_change_pending = true;
            core::sync::atomic::fence(Ordering::SeqCst);
            self.write32(self.doorbell + u64::from(slot) * 4, dci);
            return true;
        }
        false
    }

    /// Подъём mass storage BOT (13.2.4): Configure Endpoint bulk
    /// IN/OUT, SCSI INQUIRY и READ CAPACITY(10). SET_CONFIGURATION
    /// уже сделан в init. Ошибка не фатальна для загрузки.
    fn configure_msc(&mut self, idx: usize) -> Result<(), &'static str> {
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: no enumerated device for mass storage");
        };
        let Some(msc) = dev.status.msc else {
            return Err("xhci: device has no mass storage BOT interface");
        };
        let slot = dev.status.slot;
        let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
        let setup = (|| -> Result<(), &'static str> {
            dev.msc_in_ring = Ring::new(alloc("xhci: no memory for bulk IN ring")?);
            dev.msc_out_ring = Ring::new(alloc("xhci: no memory for bulk OUT ring")?);
            dev.msc_buf = alloc("xhci: no memory for BOT data buffer")?;
            dev.msc_in_dci = u32::from(msc.ep_in & 0x0F) * 2 + 1;
            dev.msc_out_dci = u32::from(msc.ep_out & 0x0F) * 2;
            // Input context: slot + оба bulk endpoint. Context Entries
            // покрывает и HID endpoint составного устройства.
            let entries = dev.msc_in_dci.max(dev.msc_out_dci).max(dev.hid_dci);
            let ctx = self.ctx_size();
            Self::ctx_write(dev.input_ctx, 0, 0);
            Self::ctx_write(
                dev.input_ctx,
                4,
                (1 << 0) | (1 << dev.msc_in_dci) | (1 << dev.msc_out_dci),
            );
            Self::write_slot_ctx(dev.input_ctx, ctx, &dev, entries);
            // Типы endpoints xHCI: bulk OUT=2, bulk IN=6; CErr=3.
            for (dci, ep_type, max_packet, ring) in [
                (dev.msc_out_dci, 2u32, msc.max_packet_out, dev.msc_out_ring.phys),
                (dev.msc_in_dci, 6u32, msc.max_packet_in, dev.msc_in_ring.phys),
            ] {
                let ep = dev.input_ctx + u64::from(dci + 1) * ctx;
                Self::ctx_write(ep, 0, 0); // interval: bulk не периодический
                Self::ctx_write(
                    ep,
                    4,
                    (3 << 1) | (ep_type << 3) | (u32::from(max_packet) << 16),
                );
                Self::ctx_write64(ep, 8, ring | 1);
                Self::ctx_write(
                    ep,
                    16,
                    u32::from(max_packet) | (u32::from(max_packet) << 16),
                );
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            let (code, _) = self.command(
                dev.input_ctx,
                0,
                trb_type(TRB_TYPE_CONFIGURE_ENDPOINT) | (u32::from(slot) << 24),
            )?;
            if code != COMPLETION_SUCCESS {
                return Err("xhci: Configure Endpoint (bulk) failed");
            }
            // INQUIRY: тип устройства и строки vendor/product.
            let got = self.bot_command(&mut dev, &[0x12, 0, 0, 0, 36, 0], 36)?;
            if got < 32 {
                return Err("xhci: short SCSI INQUIRY response");
            }
            let inq = read_dma(dev.msc_buf, 36);
            if inq[0] & 0x1F != 0 {
                return Err("xhci: SCSI device is not direct-access");
            }
            dev.msc_vendor.copy_from_slice(&inq[8..16]);
            dev.msc_product.copy_from_slice(&inq[16..32]);
            // READ CAPACITY(10): последний LBA и размер блока (BE).
            let got = self.bot_command(&mut dev, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8)?;
            if got < 8 {
                return Err("xhci: short READ CAPACITY response");
            }
            let cap = read_dma(dev.msc_buf, 8);
            let last_lba = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
            dev.msc_block_size = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
            if dev.msc_block_size != 512 {
                return Err("xhci: unsupported SCSI block size (only 512)");
            }
            dev.msc_blocks = u64::from(last_lba) + 1;
            dev.msc_active = true;
            Ok(())
        })();
        self.devices[idx] = Some(dev);
        setup
    }

    /// Одна bulk-передача Normal TRB с IOC; возвращает переданные
    /// байты. Stall: восстановление (CLEAR_FEATURE + Reset Endpoint +
    /// Set TR Dequeue) и ERR_BULK_STALL — BOT решает, что дальше.
    fn bulk_transfer(
        &mut self,
        dev: &mut UsbDevice,
        dir_in: bool,
        buf: u64,
        len: u32,
    ) -> Result<u32, &'static str> {
        let (ring, dci) = if dir_in {
            (&mut dev.msc_in_ring, dev.msc_in_dci)
        } else {
            (&mut dev.msc_out_ring, dev.msc_out_dci)
        };
        let trb_phys = Self::enqueue(ring, buf, len, trb_type(TRB_TYPE_NORMAL) | TRB_IOC);
        core::sync::atomic::fence(Ordering::SeqCst);
        self.write32(self.doorbell + u64::from(dev.status.slot) * 4, dci);
        for _ in 0..WAIT_LIMIT {
            let Some((eparam, estatus, econtrol)) = self.poll_event() else {
                core::hint::spin_loop();
                continue;
            };
            match (econtrol >> 10) & 0x3F {
                EVT_TRANSFER => {
                    if eparam != trb_phys {
                        self.stash_event((eparam, estatus, econtrol));
                        continue;
                    }
                    let code = estatus >> 24;
                    let residual = estatus & 0x00FF_FFFF;
                    match code {
                        COMPLETION_SUCCESS | COMPLETION_SHORT_PACKET => {
                            return Ok(len.saturating_sub(residual));
                        }
                        COMPLETION_STALL => {
                            self.clear_halt(dev, dir_in)?;
                            return Err(ERR_BULK_STALL);
                        }
                        _ => return Err("xhci: bulk transfer failed"),
                    }
                }
                EVT_PORT_STATUS_CHANGE => {
                    self.port_changes += 1;
                }
                _ => return Err("xhci: unexpected event during bulk transfer"),
            }
        }
        Err("xhci: bulk transfer timeout")
    }

    /// Снятие halt bulk endpoint: CLEAR_FEATURE(ENDPOINT_HALT) по EP0,
    /// Reset Endpoint (Halted -> Stopped) и Set TR Dequeue Pointer на
    /// текущую позицию производителя кольца с его cycle-битом.
    fn clear_halt(&mut self, dev: &mut UsbDevice, dir_in: bool) -> Result<(), &'static str> {
        let Some(msc) = dev.status.msc else {
            return Err("xhci: clear halt without mass storage interface");
        };
        let (ep_addr, dci) = if dir_in {
            (msc.ep_in, dev.msc_in_dci)
        } else {
            (msc.ep_out, dev.msc_out_dci)
        };
        self.control_transfer(
            dev.status.slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x02, 1, 0, u16::from(ep_addr), 0),
            None,
        )?;
        let (code, _) = self.command(
            0,
            0,
            trb_type(TRB_TYPE_RESET_ENDPOINT)
                | (dci << 16)
                | (u32::from(dev.status.slot) << 24),
        )?;
        if code != COMPLETION_SUCCESS {
            return Err("xhci: Reset Endpoint failed");
        }
        let ring = if dir_in { &mut dev.msc_in_ring } else { &mut dev.msc_out_ring };
        if ring.enqueue == RING_TRBS - 1 {
            // Позиция производителя — на Link TRB: дописываем его и
            // переходим на новый круг, как это сделал бы enqueue.
            Self::write_trb(
                ring.phys,
                RING_TRBS - 1,
                ring.phys,
                0,
                trb_type(TRB_TYPE_LINK) | TRB_LINK_TC | u32::from(ring.cycle),
            );
            ring.cycle = !ring.cycle;
            ring.enqueue = 0;
        }
        let dequeue = ring.phys + ring.enqueue as u64 * TRB_BYTES | u64::from(ring.cycle);
        let (code, _) = self.command(
            dequeue,
            0,
            trb_type(TRB_TYPE_SET_TR_DEQUEUE)
                | (dci << 16)
                | (u32::from(dev.status.slot) << 24),
        )?;
        if code != COMPLETION_SUCCESS {
            return Err("xhci: Set TR Dequeue Pointer failed");
        }
        Ok(())
    }

    /// BOT reset recovery: Mass Storage Reset (class request) и
    /// снятие halt обоих bulk endpoints.
    fn msc_reset_recovery(&mut self, dev: &mut UsbDevice) -> Result<(), &'static str> {
        let Some(msc) = dev.status.msc else {
            return Err("xhci: reset recovery without mass storage interface");
        };
        self.control_transfer(
            dev.status.slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x21, 0xFF, 0, u16::from(msc.interface), 0),
            None,
        )?;
        self.clear_halt(dev, true)?;
        self.clear_halt(dev, false)
    }

    /// Одна BOT-команда без повторов: CBW (bulk OUT), фаза данных
    /// (bulk IN в msc_buf, `data_len` байт; 0 — без данных), CSW
    /// (bulk IN). Возвращает (передано по CSW residue, статус CSW).
    /// CBW/CSW живут в data_buf (+0/+512), данные — в msc_buf.
    fn bot_once(
        &mut self,
        dev: &mut UsbDevice,
        cdb: &[u8],
        data_len: u32,
    ) -> Result<(u32, u8), &'static str> {
        if cdb.is_empty() || cdb.len() > 16 {
            return Err("xhci: bad SCSI CDB length");
        }
        let tag = dev.msc_tag;
        dev.msc_tag = dev.msc_tag.wrapping_add(1).max(1);
        // CBW: сигнатура USBC, тег, длина, флаги (IN), LUN 0, длина CDB.
        let mut cbw = [0u8; 31];
        cbw[0..4].copy_from_slice(&0x4342_5355u32.to_le_bytes());
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&data_len.to_le_bytes());
        cbw[12] = if data_len > 0 { 0x80 } else { 0 };
        cbw[13] = 0; // LUN 0 (GET_MAX_LUN не запрашиваем — ограничение)
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);
        write_dma(dev.data_buf, &cbw);
        match self.bulk_transfer(dev, false, dev.data_buf, 31) {
            Ok(31) => {}
            Ok(_) => return Err("xhci: short CBW transfer"),
            Err(ERR_BULK_STALL) => {
                // Stall на CBW: устройство не приняло команду —
                // полный BOT reset recovery, команда не выполнена.
                self.msc_reset_recovery(dev)?;
                return Err("xhci: CBW stalled, reset recovery done");
            }
            Err(e) => return Err(e),
        }
        if data_len > 0 {
            match self.bulk_transfer(dev, true, dev.msc_buf, data_len) {
                Ok(_) => {}
                // Stall фазы данных: halt уже снят, по BOT дальше CSW.
                Err(ERR_BULK_STALL) => {}
                Err(e) => return Err(e),
            }
        }
        // CSW: при stall bulk IN halt снимается в bulk_transfer и
        // чтение CSW повторяется один раз (BOT spec).
        let mut csw = [0u8; 13];
        let mut attempt = 0;
        loop {
            attempt += 1;
            match self.bulk_transfer(dev, true, dev.data_buf + 512, 13) {
                Ok(13) => break,
                Ok(_) => return Err("xhci: short CSW transfer"),
                Err(ERR_BULK_STALL) if attempt == 1 => continue,
                Err(e) => return Err(e),
            }
        }
        csw.copy_from_slice(&read_dma(dev.data_buf + 512, 13)[..13]);
        if u32::from_le_bytes([csw[0], csw[1], csw[2], csw[3]]) != 0x5342_5355 {
            return Err("xhci: bad CSW signature");
        }
        if u32::from_le_bytes([csw[4], csw[5], csw[6], csw[7]]) != tag {
            return Err("xhci: CSW tag mismatch");
        }
        let residue = u32::from_le_bytes([csw[8], csw[9], csw[10], csw[11]]);
        if residue > data_len {
            return Err("xhci: CSW residue exceeds transfer length");
        }
        let status = csw[12];
        if status > 2 {
            return Err("xhci: bad CSW status");
        }
        Ok((data_len - residue, status))
    }

    /// BOT-команда с обработкой CHECK CONDITION: REQUEST SENSE и
    /// повтор (до 5 раз — UNIT ATTENTION после подключения/старта).
    /// Phase error (статус 2) — reset recovery и ошибка.
    /// Возвращает фактически переданные байты данных.
    fn bot_command(
        &mut self,
        dev: &mut UsbDevice,
        cdb: &[u8],
        data_len: u32,
    ) -> Result<u32, &'static str> {
        for _ in 0..5 {
            let (got, status) = self.bot_once(dev, cdb, data_len)?;
            match status {
                0 => return Ok(got),
                1 => {
                    // REQUEST SENSE (18 байт) сбрасывает UNIT ATTENTION;
                    // содержимое sense диагностике не нужно.
                    let _ = self.bot_once(dev, &[0x03, 0, 0, 0, 18, 0], 18)?;
                }
                _ => {
                    self.msc_reset_recovery(dev)?;
                    return Err("xhci: BOT phase error, reset recovery done");
                }
            }
        }
        Err("xhci: SCSI CHECK CONDITION persists")
    }

    /// READ(10) `blocks` секторов (1..=8) с `lba` в msc_buf.
    fn msc_read10(
        &mut self,
        dev: &mut UsbDevice,
        lba: u64,
        blocks: u32,
    ) -> Result<(), &'static str> {
        if blocks == 0 || blocks > 8 {
            return Err("xhci: READ(10) block count out of range");
        }
        if lba + u64::from(blocks) > dev.msc_blocks {
            return Err("xhci: READ(10) beyond device capacity");
        }
        let lba32 = u32::try_from(lba).map_err(|_| "xhci: LBA beyond READ(10)")?;
        let mut cdb = [0u8; 10];
        cdb[0] = 0x28;
        cdb[2..6].copy_from_slice(&lba32.to_be_bytes());
        cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
        let want = blocks * 512;
        let got = self.bot_command(dev, &cdb, want)?;
        if got != want {
            return Err("xhci: short READ(10) data phase");
        }
        dev.msc_reads += u64::from(blocks);
        Ok(())
    }

    /// Чтение секторов mass storage в буфер ядра (длина кратна 512).
    /// Замок XHCI держит вызывающий; устройство копируется туда-обратно,
    /// как в configure_*, чтобы кольца/тег пережили вызов.
    fn msc_read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        // Первое активное mass storage устройство (13.2.5: их может
        // быть несколько; shell usb ls/cat работает с первым).
        let Some(idx) = self
            .devices
            .iter()
            .position(|d| d.map_or(false, |d| d.msc_active))
        else {
            return Err("xhci: no mass storage device");
        };
        let Some(mut dev) = self.devices[idx] else {
            return Err("xhci: no mass storage device");
        };
        let mut done = 0usize;
        let mut result = Ok(());
        while done < buf.len() {
            let blocks = ((buf.len() - done) / 512).min(8) as u32;
            match self.msc_read10(&mut dev, lba + (done / 512) as u64, blocks) {
                Ok(()) => {
                    let n = blocks as usize * 512;
                    // SAFETY: msc_buf — страница BOT-буфера устройства,
                    // n <= 4096, передача завершена CSW со статусом 0.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            hhdm(dev.msc_buf) as *const u8,
                            buf[done..].as_mut_ptr(),
                            n,
                        );
                    }
                    done += n;
                }
                Err(e) => {
                    dev.msc_error = Some(e);
                    result = Err(e);
                    break;
                }
            }
        }
        self.devices[idx] = Some(dev);
        result
    }

    /// Разбор одного Transfer Event HID: устройство ищется по физ.
    /// адресу завершённого TRB среди всех перечисленных (13.2.5).
    /// Неизвестный TRB (устройство уже отключено) честно игнорируется.
    fn handle_hid_event(
        &mut self,
        eparam: u64,
        estatus: u32,
        out: &mut [(u8, bool, bool); 32],
        n: &mut usize,
    ) {
        for idx in 0..MAX_DEVICES {
            let Some(mut dev) = self.devices[idx] else { continue };
            if !dev.hid_active {
                continue;
            }
            let Some(slot_idx) = dev.hid_trbs.iter().position(|&(t, _)| t == eparam) else {
                continue;
            };
            let buf = dev.hid_trbs[slot_idx].1;
            let code = estatus >> 24;
            if code == COMPLETION_SUCCESS || code == COMPLETION_SHORT_PACKET {
                let mut report = [0u8; 8];
                // SAFETY: buf — один из буферов отчётов кадра hid_buf,
                // передача завершена событием.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        hhdm(buf) as *const u8,
                        report.as_mut_ptr(),
                        8,
                    );
                }
                dev.hid_reports += 1;
                *n += decode_report(&dev.prev_report, &report, &mut out[*n..]);
                dev.prev_report = report;
            }
            // Буфер обратно в кольцо, doorbell endpoint. При ошибке
            // (устройство выдернули) буфер всё равно возвращаем:
            // отключение разберёт service_ports в том же проходе задачи.
            let trb = Self::enqueue(
                &mut dev.hid_ring,
                buf,
                8,
                trb_type(TRB_TYPE_NORMAL) | TRB_IOC,
            );
            dev.hid_trbs[slot_idx] = (trb, buf);
            let slot = dev.status.slot;
            let dci = dev.hid_dci;
            self.devices[idx] = Some(dev);
            core::sync::atomic::fence(Ordering::SeqCst);
            self.write32(self.doorbell + u64::from(slot) * 4, dci);
            return;
        }
    }

    /// Опрос событий задачей `usbkbd`: сначала stash чужих передач,
    /// затем кольцо событий. Port Status Change считаются; само
    /// подключение/отключение разбирает service_ports по PORTSC —
    /// событие лишь будит диагностику, состояние порта авторитетно.
    fn poll_events(&mut self, out: &mut [(u8, bool, bool); 32]) -> usize {
        let mut n = 0;
        for i in 0..EVENT_STASH {
            if let Some((eparam, estatus, _)) = self.stash[i].take() {
                if !self.handle_hub_event(eparam) {
                    self.handle_hid_event(eparam, estatus, out, &mut n);
                }
            }
        }
        loop {
            let Some((eparam, estatus, econtrol)) = self.poll_event() else {
                break;
            };
            match (econtrol >> 10) & 0x3F {
                EVT_TRANSFER => {
                    if !self.handle_hub_event(eparam) {
                        self.handle_hid_event(eparam, estatus, out, &mut n);
                    }
                }
                EVT_PORT_STATUS_CHANGE => {
                    self.port_changes += 1;
                }
                _ => {}
            }
            if n >= out.len() - 16 {
                break;
            }
        }
        n
    }

    /// SET_CONFIGURATION + MSC/HID одного устройства (общий путь
    /// загрузки и hotplug). Ошибки записываются в устройство, не фатальны.
    fn setup_device(&mut self, idx: usize) {
        let Some(dev) = self.devices[idx] else { return };
        let wants_hid = dev.status.hid.is_some();
        let wants_msc = dev.status.msc.is_some();
        let wants_hub = dev.status.class == 9;
        if !wants_hid && !wants_msc && !wants_hub {
            return;
        }
        match self.set_configuration(idx) {
            Ok(()) => {
                if wants_msc {
                    if let Err(e) = self.configure_msc(idx) {
                        if let Some(d) = self.devices[idx].as_mut() {
                            d.msc_error = Some(e);
                        }
                    }
                }
                if wants_hid {
                    if let Err(e) = self.configure_hid(idx) {
                        if let Some(d) = self.devices[idx].as_mut() {
                            d.hid_error = Some(e);
                        }
                    }
                }
                if wants_hub {
                    match self.configure_hub(idx) {
                        Ok(()) => {
                            // Устройства за хабом перечисляются сразу;
                            // клавиш отпускать некому (детей ещё нет).
                            let mut keys = [(0u8, false, false); 32];
                            let mut n = 0;
                            self.scan_hub(idx, true, &mut keys, &mut n);
                        }
                        Err(e) => {
                            if let Some(d) = self.devices[idx].as_mut() {
                                d.hub_error = Some(e);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                if let Some(d) = self.devices[idx].as_mut() {
                    if wants_hid {
                        d.hid_error = Some(e);
                    }
                    if wants_msc {
                        d.msc_error = Some(e);
                    }
                    if wants_hub {
                        d.hub_error = Some(e);
                    }
                }
            }
        }
    }

    /// Перечисление и настройка устройства на порту в свободную
    /// ячейку devices. Возвращает индекс ячейки.
    fn attach_port(&mut self, port: usize) -> Result<usize, &'static str> {
        let Some(idx) = self.devices.iter().position(|d| d.is_none()) else {
            return Err("xhci: too many USB devices (MAX_DEVICES reached)");
        };
        let dev = self.enumerate(port)?;
        self.devices[idx] = Some(dev);
        self.setup_device(idx);
        Ok(idx)
    }

    /// Отключение устройства: отпускание клавиш HID, Disable Slot,
    /// возврат кадров. Локальное состояние чистится даже если
    /// контроллер не подтвердил Disable Slot (устройства уже нет).
    fn detach_device(
        &mut self,
        idx: usize,
        out: &mut [(u8, bool, bool); 32],
        n: &mut usize,
    ) {
        let Some(dev) = self.devices[idx].take() else { return };
        // Поддерево хаба разбирается раньше самого хаба (13.2.6):
        // слоты детей отключаются, пока их родитель ещё известен.
        if dev.is_hub {
            loop {
                let child = self.devices.iter().position(|d| {
                    d.map_or(false, |d| d.status.parent_slot == dev.status.slot)
                });
                let Some(child) = child else { break };
                self.detach_device(child, out, n);
            }
        }
        if dev.hid_active && dev.prev_report != [0; 8] {
            *n += decode_report(&dev.prev_report, &[0; 8], &mut out[*n..]);
        }
        let disable = self.disable_slot(dev.status.slot);
        for f in [
            dev.input_ctx,
            dev.device_ctx,
            dev.ep0_ring.phys,
            dev.data_buf,
            dev.hid_ring.phys,
            dev.hid_buf,
            dev.msc_in_ring.phys,
            dev.msc_out_ring.phys,
            dev.msc_buf,
            dev.hub_ring.phys,
            dev.hub_buf,
        ] {
            if f != 0 {
                frame::free(f);
            }
        }
        self.detaches += 1;
        crate::log_warn!(
            "xhci: hotplug detach port {} slot {} vid:pid={:04x}:{:04x}{} route={:#x} parent-slot={} hub-port={}",
            dev.status.port + 1,
            dev.status.slot,
            dev.status.vendor,
            dev.status.product,
            if disable.is_ok() { " slot disabled" } else { " (Disable Slot failed)" },
            dev.status.route,
            dev.status.parent_slot,
            dev.status.hub_port
        );
    }

    /// Hotplug-проход задачи (13.2.5): состояние каждого порта против
    /// известных устройств. Отключение — сразу, подключение — после
    /// дебаунса CCS. Change-биты порта сбрасываются, чтобы диагностика
    /// и следующие события не тащили историю.
    fn service_ports(&mut self, out: &mut [(u8, bool, bool); 32], n: &mut usize) {
        for port in 0..self.max_ports as usize {
            let portsc = self.portsc(port);
            if portsc & PORTSC_CHANGES != 0 {
                self.portsc_write(port, 0, PORTSC_CHANGES);
            }
            let connected = portsc & PORTSC_CCS != 0;
            // Только root-устройство порта: устройства за хабом делят
            // root-порт родителя и разбираются scan_hub (13.2.6).
            let known = self.devices.iter().position(|d| {
                d.map_or(false, |d| {
                    d.status.port == port && d.status.parent_slot == 0
                })
            });
            match (known, connected) {
                (Some(idx), false) => {
                    self.port_stable[port] = 0;
                    self.port_failed[port] = false;
                    self.detach_device(idx, out, n);
                }
                (None, true) => {
                    if self.port_failed[port] {
                        continue;
                    }
                    self.port_stable[port] = self.port_stable[port].saturating_add(1);
                    if self.port_stable[port] < HOTPLUG_DEBOUNCE_POLLS {
                        continue;
                    }
                    self.port_stable[port] = 0;
                    match self.attach_port(port) {
                        Ok(idx) => {
                            self.attaches += 1;
                            if let Some(dev) = self.devices[idx] {
                                crate::log_ok!(
                                    "xhci: hotplug attach port {} slot {} speed={} vid:pid={:04x}:{:04x} class={:02x}/{:02x}/{:02x}{}",
                                    port + 1,
                                    dev.status.slot,
                                    speed_name(dev.status.speed),
                                    dev.status.vendor,
                                    dev.status.product,
                                    dev.status.class,
                                    dev.status.subclass,
                                    dev.status.protocol,
                                    if dev.hid_active {
                                        " hid active"
                                    } else if dev.msc_active {
                                        " mass storage active"
                                    } else {
                                        ""
                                    }
                                );
                                if let Some(e) = dev.hid_error {
                                    crate::log_warn!("xhci: HID setup failed: {}", e);
                                }
                                if let Some(e) = dev.msc_error {
                                    crate::log_warn!("xhci: mass storage setup failed: {}", e);
                                }
                            }
                        }
                        Err(e) => {
                            // Не повторяем до отключения: иначе цикл
                            // сбросов порта каждые 50 мс и спам в лог.
                            self.port_failed[port] = true;
                            self.enum_error = Some(e);
                            crate::log_warn!(
                                "xhci: hotplug enumeration failed port {}: {}",
                                port + 1,
                                e
                            );
                        }
                    }
                }
                (None, false) => {
                    self.port_stable[port] = 0;
                    self.port_failed[port] = false;
                }
                (Some(_), true) => {}
            }
        }
    }

    /// Одно событие из кольца, если cycle-бит совпал с ожидаемым.
    /// Сдвигает dequeue, обновляет ERDP (EHB) и квитирует EINT/IP.
    fn poll_event(&mut self) -> Option<(u64, u32, u32)> {
        let index = self.event_dequeue;
        // SAFETY: index < RING_TRBS, кольцо событий — кадр драйвера,
        // пишет его только контроллер.
        let (lo, hi, status, control) = unsafe {
            let p = (hhdm(self.event_ring) + index as u64 * TRB_BYTES) as *const u32;
            let control = core::ptr::read_volatile(p.add(3));
            if control & TRB_CYCLE != u32::from(self.event_cycle) {
                return None;
            }
            core::sync::atomic::fence(Ordering::Acquire);
            (
                core::ptr::read_volatile(p),
                core::ptr::read_volatile(p.add(1)),
                core::ptr::read_volatile(p.add(2)),
                control,
            )
        };
        self.events += 1;
        self.event_dequeue += 1;
        if self.event_dequeue == RING_TRBS {
            self.event_dequeue = 0;
            self.event_cycle = !self.event_cycle;
        }
        let erdp = self.event_ring + self.event_dequeue as u64 * TRB_BYTES;
        self.write64(self.runtime + RT_ERDP0, erdp | ERDP_EHB);
        // Квитируем прерывание события (опросный режим: INTE/IE выключены,
        // но биты EINT/IP всё равно надо сбрасывать записью 1).
        self.op_write(OP_USBSTS, USBSTS_EINT | USBSTS_PCD);
        // IP сбрасывается записью 1; IE обязан пережить квитирование,
        // иначе первое же событие выключит MSI (13.2.5).
        self.write32(
            self.runtime + RT_IMAN0,
            IMAN_IP | if self.msi { IMAN_IE } else { 0 },
        );
        Some((u64::from(lo) | (u64::from(hi) << 32), status, control))
    }

    fn status(&self) -> Status {
        let mut ports = [PortStatus { portsc: 0 }; MAX_PORTS];
        for (i, slot) in ports.iter_mut().enumerate().take(self.max_ports as usize) {
            slot.portsc = self.portsc(i);
        }
        let mut devices = [None; MAX_DEVICES];
        let mut device_count = 0;
        for (i, dev) in self.devices.iter().enumerate() {
            if let Some(d) = dev {
                device_count += 1;
                devices[i] = Some(DeviceEntry {
                    status: d.status,
                    hid_active: d.hid_active,
                    hid_reports: d.hid_reports,
                    hid_error: d.hid_error,
                    msc_active: d.msc_active,
                    msc_blocks: d.msc_blocks,
                    msc_block_size: d.msc_block_size,
                    msc_reads: d.msc_reads,
                    msc_vendor: d.msc_vendor,
                    msc_product: d.msc_product,
                    msc_error: d.msc_error,
                    hub_active: d.hub_active,
                    hub_ports: d.hub_ports,
                    hub_error: d.hub_error,
                });
            }
        }
        Status {
            vendor: self.vendor,
            device: self.device,
            version: self.version,
            bar: self.bar,
            max_slots: self.max_slots,
            slots_enabled: self.slots_enabled,
            max_ports: self.max_ports,
            max_intrs: self.max_intrs,
            context_64: self.context_64,
            running: self.op_read(OP_USBSTS) & USBSTS_HCH == 0,
            noop_ok: self.noop_ok,
            events: self.events,
            port_changes: self.port_changes,
            ports,
            devices,
            device_count,
            attaches: self.attaches,
            detaches: self.detaches,
            msi: self.msi,
            msix: self.msix,
            irqs: IRQS.load(Ordering::Relaxed),
            enum_error: self.enum_error,
        }
    }
}

/// Буферов boot report в кольце HID endpoint одновременно.
const HID_REPORT_BUFFERS: usize = 4;
/// Буферов bitmap статуса портов в кольце hub endpoint одновременно.
const HUB_REPORT_BUFFERS: usize = 2;

/// HID usage -> скан-код набора 1 (+ признак префикса 0xE0).
/// None — клавиша без пары в декодере PS/2 (пропускается честно).
fn usage_scancode(usage: u8) -> Option<(u8, bool)> {
    let plain = |c: u8| Some((c, false));
    let ext = |c: u8| Some((c, true));
    match usage {
        // a..z
        0x04 => plain(0x1E), 0x05 => plain(0x30), 0x06 => plain(0x2E),
        0x07 => plain(0x20), 0x08 => plain(0x12), 0x09 => plain(0x21),
        0x0A => plain(0x22), 0x0B => plain(0x23), 0x0C => plain(0x17),
        0x0D => plain(0x24), 0x0E => plain(0x25), 0x0F => plain(0x26),
        0x10 => plain(0x32), 0x11 => plain(0x31), 0x12 => plain(0x18),
        0x13 => plain(0x19), 0x14 => plain(0x10), 0x15 => plain(0x13),
        0x16 => plain(0x1F), 0x17 => plain(0x14), 0x18 => plain(0x16),
        0x19 => plain(0x2F), 0x1A => plain(0x11), 0x1B => plain(0x2D),
        0x1C => plain(0x15), 0x1D => plain(0x2C),
        // 1..9, 0
        0x1E..=0x26 => plain(0x02 + (usage - 0x1E)),
        0x27 => plain(0x0B),
        0x28 => plain(0x1C), // Enter
        0x29 => plain(0x01), // Escape
        0x2A => plain(0x0E), // Backspace
        0x2B => plain(0x0F), // Tab
        0x2C => plain(0x39), // Space
        0x2D => plain(0x0C), 0x2E => plain(0x0D),
        0x2F => plain(0x1A), 0x30 => plain(0x1B),
        0x31 => plain(0x2B), // backslash
        0x33 => plain(0x27), 0x34 => plain(0x28), 0x35 => plain(0x29),
        0x36 => plain(0x33), 0x37 => plain(0x34), 0x38 => plain(0x35),
        0x39 => plain(0x3A), // CapsLock
        0x3A..=0x43 => plain(0x3B + (usage - 0x3A)), // F1..F10
        0x44 => plain(0x57), 0x45 => plain(0x58), // F11, F12
        0x47 => plain(0x46), // ScrollLock
        0x49 => ext(0x52), 0x4A => ext(0x47), 0x4B => ext(0x49),
        0x4C => ext(0x53), 0x4D => ext(0x4F), 0x4E => ext(0x51),
        0x4F => ext(0x4D), 0x50 => ext(0x4B), // Right, Left
        0x51 => ext(0x50), 0x52 => ext(0x48), // Down, Up
        0x53 => plain(0x45), // NumLock
        0x54 => ext(0x35), 0x55 => plain(0x37),
        0x56 => plain(0x4A), 0x57 => plain(0x4E),
        0x58 => ext(0x1C), // keypad Enter
        0x59 => plain(0x4F), 0x5A => plain(0x50), 0x5B => plain(0x51),
        0x5C => plain(0x4B), 0x5D => plain(0x4C), 0x5E => plain(0x4D),
        0x5F => plain(0x47), 0x60 => plain(0x48), 0x61 => plain(0x49),
        0x62 => plain(0x52), 0x63 => plain(0x53),
        _ => None,
    }
}

/// Diff двух boot report -> скан-коды: сначала отпускания, потом
/// нажатия; модификаторы — своими скан-кодами. Rollover (все 0x01)
/// игнорируется: предыдущий отчёт сохраняется вызывающим как есть
/// только при успешном декоде — здесь просто нет событий.
fn decode_report(
    prev: &[u8; 8],
    cur: &[u8; 8],
    out: &mut [(u8, bool, bool)],
) -> usize {
    if cur[2..].iter().all(|&k| k == 0x01) {
        return 0;
    }
    let mut n = 0;
    let mut push = |code: u8, extended: bool, pressed: bool, n: &mut usize| {
        if *n < out.len() {
            out[*n] = (code, extended, pressed);
            *n += 1;
        }
    };
    // Модификаторы: LCtrl, LShift, LAlt, LGUI, RCtrl, RShift, RAlt, RGUI.
    const MODS: [(u8, bool); 8] = [
        (0x1D, false), (0x2A, false), (0x38, false), (0x5B, true),
        (0x1D, true), (0x36, false), (0x38, true), (0x5C, true),
    ];
    for (bit, (code, extended)) in MODS.iter().enumerate() {
        let was = prev[0] & (1 << bit) != 0;
        let now = cur[0] & (1 << bit) != 0;
        if was && !now {
            push(*code, *extended, false, &mut n);
        }
    }
    for &usage in &prev[2..] {
        if usage != 0 && !cur[2..].contains(&usage) {
            if let Some((code, extended)) = usage_scancode(usage) {
                push(code, extended, false, &mut n);
            }
        }
    }
    for (bit, (code, extended)) in MODS.iter().enumerate() {
        let was = prev[0] & (1 << bit) != 0;
        let now = cur[0] & (1 << bit) != 0;
        if now && !was {
            push(*code, *extended, true, &mut n);
        }
    }
    for &usage in &cur[2..] {
        if usage != 0 && !prev[2..].contains(&usage) {
            if let Some((code, extended)) = usage_scancode(usage) {
                push(code, extended, true, &mut n);
            }
        }
    }
    n
}

/// Копия DMA-буфера дескриптора в стековый массив (граница 1024).
fn read_dma(phys: u64, len: usize) -> [u8; 1024] {
    let mut out = [0u8; 1024];
    let n = len.min(1024);
    // SAFETY: phys — кадр буфера драйвера, n <= 1024 внутри кадра;
    // устройство завершило передачу (Transfer Event получен).
    unsafe {
        core::ptr::copy_nonoverlapping(hhdm(phys) as *const u8, out.as_mut_ptr(), n);
    }
    out
}

/// Разбор цепочки дескрипторов конфигурации: hub-интерфейс
/// (class 9, alt 0) и его interrupt IN endpoint статуса портов.
/// Все длины проверяются, битая цепочка — None.
fn parse_hub(cfg: &[u8]) -> Option<HubStatus> {
    let mut off = 0usize;
    let mut hub_iface: Option<u8> = None;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let ty = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            return None;
        }
        let d = &cfg[off..off + len];
        match ty {
            4 if len >= 9 => {
                if d[3] == 0 && d[5] == 9 {
                    hub_iface = Some(d[2]);
                } else if hub_iface == Some(d[2]) {
                    hub_iface = None;
                }
            }
            5 if len >= 7 => {
                if hub_iface.is_some() && d[2] & 0x80 != 0 && d[3] & 0x3 == 3 {
                    let max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7FF;
                    if max_packet == 0 {
                        return None;
                    }
                    return Some(HubStatus {
                        interface: hub_iface.unwrap_or(0),
                        ep_addr: d[2],
                        max_packet,
                        interval: d[6],
                    });
                }
            }
            _ => {}
        }
        off += len;
    }
    None
}

/// Запись небольшого буфера ядра в DMA-кадр (CBW в data_buf).
fn write_dma(phys: u64, data: &[u8]) {
    // SAFETY: phys — кадр буфера драйвера, data не длиннее кадра
    // (вызывающие пишут CBW 31 байт в начало data_buf).
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), hhdm(phys) as *mut u8, data.len());
    }
    core::sync::atomic::fence(Ordering::Release);
}

/// Supported Protocol xECP (id 2): какой протокол (USB2/USB3) у портов.
/// Заполняет port_protocol; отсутствие capability — не ошибка.
fn parse_protocols(x: &mut Xhci, hccparams1: u32) {
    let mut ptr = u64::from((hccparams1 >> 16) & 0xFFFF) * 4;
    for _ in 0..64 {
        if ptr == 0 || ptr + 16 > BAR_WINDOW {
            return;
        }
        let cap = x.read32(ptr);
        if cap & 0xFF == 2 {
            let dw2 = x.read32(ptr + 8);
            let major = ((dw2 >> 8) & 0xFF) as u8;
            let offset = ((dw2 >> 16) & 0xFF) as usize;
            let count = ((dw2 >> 24) & 0xFF) as usize;
            if offset >= 1 {
                for port in offset - 1..(offset - 1 + count).min(MAX_PORTS) {
                    x.port_protocol[port] = major;
                }
            }
        }
        let next = u64::from((cap >> 8) & 0xFF) * 4;
        if next == 0 {
            return;
        }
        ptr += next;
    }
}

/// BIOS→OS handoff: xECP capability 1 (USBLEGSUP). Ставим OS Owned,
/// ждём снятия BIOS Owned, гасим SMI в USBLEGCTLSTS. Нет capability —
/// не ошибка (QEMU). Таймаут — ошибка: контроллером владеет прошивка.
fn bios_handoff(x: &Xhci, hccparams1: u32) -> Result<(), &'static str> {
    let mut ptr = u64::from((hccparams1 >> 16) & 0xFFFF) * 4;
    // Список xECP не длиннее окна BAR; защита от зацикливания — 64 шага.
    for _ in 0..64 {
        if ptr == 0 || ptr + 8 > BAR_WINDOW {
            return Ok(());
        }
        let cap = x.read32(ptr);
        if cap & 0xFF == 1 {
            // USBLEGSUP: BIOS Owned bit16, OS Owned bit24.
            if cap & (1 << 16) != 0 {
                x.write32(ptr, cap | (1 << 24));
                let mut released = false;
                for _ in 0..WAIT_LIMIT {
                    if x.read32(ptr) & (1 << 16) == 0 {
                        released = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !released {
                    return Err("xhci: BIOS did not release controller (USBLEGSUP)");
                }
            } else {
                x.write32(ptr, cap | (1 << 24));
            }
            // USBLEGCTLSTS: все SMI enable биты (0..=4,13..=15) в 0,
            // статусные биты сбрасываются записью 1 — пишем их как есть.
            let ctl = x.read32(ptr + 4);
            x.write32(ptr + 4, ctl & !((0x1F) | (0x7 << 13)));
            return Ok(());
        }
        let next = u64::from((cap >> 8) & 0xFF) * 4;
        if next == 0 {
            return Ok(());
        }
        ptr += next;
    }
    Ok(())
}

/// Инициализация 13.2.1. `Ok(None)` — контроллера нет (штатно без
/// `-device qemu-xhci`), `Ok(Some)` — поднят и No-Op подтверждён.
pub fn init() -> Result<Option<Status>, &'static str> {
    // PCI class 0x0C (serial bus), subclass 0x03 (USB), prog-if 0x30 (xHCI).
    let Some(dev) = pci::find_prog(0x0C, 0x03, 0x30) else {
        return Ok(None);
    };
    pci::enable_device(&dev);
    let Some(bar) = pci::mmio_bar(&dev, 0) else {
        return Err("xhci: BAR0 is not a memory BAR");
    };
    if !map_bar(bar) {
        return Err("xhci: cannot map BAR0 window");
    }

    let mut x = Xhci {
        vendor: dev.vendor,
        device: dev.device,
        version: 0,
        bar,
        op: 0,
        runtime: 0,
        doorbell: 0,
        max_slots: 0,
        slots_enabled: 0,
        max_ports: 0,
        max_intrs: 0,
        context_64: false,
        dcbaa: 0,
        cmd_ring: Ring::empty(),
        event_ring: 0,
        event_dequeue: 0,
        event_cycle: true,
        noop_ok: false,
        events: 0,
        port_changes: 0,
        port_protocol: [0; MAX_PORTS],
        devices: [None; MAX_DEVICES],
        attaches: 0,
        detaches: 0,
        port_failed: [false; MAX_PORTS],
        port_stable: [0; MAX_PORTS],
        stash: [None; EVENT_STASH],
        stash_dropped: 0,
        hub_change_pending: false,
        hub_scan_age: 0,
        msi: false,
        msix: false,
        enum_error: None,
    };

    // Capability registers.
    let cap0 = x.read32(0);
    let caplength = u64::from(cap0 & 0xFF);
    x.version = (cap0 >> 16) as u16;
    if caplength < 0x20 || x.version == 0 {
        return Err("xhci: bogus capability registers");
    }
    let hcs1 = x.read32(CAP_HCSPARAMS1);
    let hcs2 = x.read32(CAP_HCSPARAMS2);
    let hcc1 = x.read32(CAP_HCCPARAMS1);
    x.max_slots = (hcs1 & 0xFF) as u8;
    x.max_intrs = ((hcs1 >> 8) & 0x7FF) as u16;
    x.max_ports = (hcs1 >> 24) as u8;
    x.context_64 = hcc1 & (1 << 2) != 0;
    x.op = caplength;
    x.doorbell = u64::from(x.read32(CAP_DBOFF) & !0x3);
    x.runtime = u64::from(x.read32(CAP_RTSOFF) & !0x1F);
    if x.max_slots == 0 || x.max_ports == 0 || x.max_ports as usize > MAX_PORTS {
        return Err("xhci: unsupported slot/port counts");
    }
    if x.op + OP_PORTS + x.max_ports as u64 * PORT_STRIDE > BAR_WINDOW
        || x.runtime + RT_ERDP0 + 8 > BAR_WINDOW
        || x.doorbell + 4 > BAR_WINDOW
    {
        return Err("xhci: register windows outside mapped BAR");
    }
    // Max Scratchpad Buffers: Hi биты 25:21, Lo биты 31:27.
    let scratchpads = (((hcs2 >> 21) & 0x1F) << 5) | ((hcs2 >> 27) & 0x1F);

    bios_handoff(&x, hcc1)?;
    parse_protocols(&mut x, hcc1);

    // Halt, затем сброс; CNR обязан сняться после HCRST.
    if x.op_read(OP_USBSTS) & USBSTS_HCH == 0 {
        x.op_write(OP_USBCMD, x.op_read(OP_USBCMD) & !USBCMD_RS);
        if !x.wait_op(OP_USBSTS, USBSTS_HCH, USBSTS_HCH) {
            return Err("xhci: controller did not halt");
        }
    }
    x.op_write(OP_USBCMD, USBCMD_HCRST);
    if !x.wait_op(OP_USBCMD, USBCMD_HCRST, 0) {
        return Err("xhci: HCRST did not clear");
    }
    if !x.wait_op(OP_USBSTS, USBSTS_CNR, 0) {
        return Err("xhci: CNR did not clear after reset");
    }
    if x.op_read(OP_PAGESIZE) & 1 == 0 {
        return Err("xhci: 4 KiB pages not supported");
    }

    // DMA-структуры: DCBAA, командное кольцо, кольцо событий, ERST.
    let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
    x.dcbaa = alloc("xhci: no memory for DCBAA")?;
    x.cmd_ring = Ring::new(alloc("xhci: no memory for command ring")?);
    x.event_ring = alloc("xhci: no memory for event ring")?;
    let erst = alloc("xhci: no memory for ERST")?;
    if scratchpads > 0 {
        // DCBAA[0] -> массив указателей на scratchpad-страницы.
        let array = alloc("xhci: no memory for scratchpad array")?;
        for i in 0..scratchpads as u64 {
            let page = alloc("xhci: no memory for scratchpad page")?;
            // SAFETY: array — кадр драйвера, i < scratchpads <= 1023,
            // запись внутри страницы массива.
            unsafe {
                core::ptr::write_volatile((hhdm(array) + i * 8) as *mut u64, page);
            }
        }
        // SAFETY: dcbaa — кадр драйвера, запись DCBAA[0].
        unsafe {
            core::ptr::write_volatile(hhdm(x.dcbaa) as *mut u64, array);
        }
    }
    // ERST[0]: адрес сегмента событий и его размер в TRB.
    // SAFETY: erst — кадр драйвера, одна 16-байтная запись таблицы.
    unsafe {
        let p = hhdm(erst) as *mut u32;
        core::ptr::write_volatile(p, x.event_ring as u32);
        core::ptr::write_volatile(p.add(1), (x.event_ring >> 32) as u32);
        core::ptr::write_volatile(p.add(2), RING_TRBS as u32);
        core::ptr::write_volatile(p.add(3), 0);
    }

    x.slots_enabled = x.max_slots.min(MAX_SLOTS_EN);
    x.op_write(OP_CONFIG, u32::from(x.slots_enabled));
    x.op_write(OP_DNCTRL, 0);
    // DCBAAP и CRCR — 64-битные регистры operational-блока.
    x.write64(x.op + OP_DCBAAP, x.dcbaa);
    // CRCR: указатель кольца + RCS (начальный cycle команд = 1).
    x.write64(x.op + OP_CRCR, x.cmd_ring.phys | 1);

    // Interrupter 0: один сегмент событий. Прерывания (13.2.5): MSI,
    // иначе MSI-X (qemu-xhci умеет только его), иначе опрос задачей.
    // Маршрут на BSP сейчас, после подъёма AP его перенесёт
    // interrupts::msi::distribute. Режим честно виден в `usb`.
    x.msi = crate::interrupts::msi::XHCI.enable(dev);
    if !x.msi {
        if let Some(entry) = pci::msix_table_entry(&dev) {
            if map_uc_page(entry) && crate::interrupts::msi::XHCI.enable_msix(dev, entry) {
                x.msi = true;
                x.msix = true;
            }
        }
    }
    x.write32(x.runtime + RT_IMAN0, if x.msi { IMAN_IE } else { 0 });
    x.write32(x.runtime + RT_IMOD0, 0);
    x.write32(x.runtime + RT_ERSTSZ0, 1);
    x.write64(x.runtime + RT_ERDP0, x.event_ring | ERDP_EHB);
    x.write64(x.runtime + RT_ERSTBA0, erst);

    // Старт: INTE только при живом MSI-маршруте.
    x.op_write(
        OP_USBCMD,
        USBCMD_RS | if x.msi { USBCMD_INTE } else { 0 },
    );
    if !x.wait_op(OP_USBSTS, USBSTS_HCH, 0) {
        return Err("xhci: controller did not start");
    }
    if x.op_read(OP_USBSTS) & (USBSTS_HSE | USBSTS_HCE) != 0 {
        return Err("xhci: host system/controller error after start");
    }

    // Питание портов: PP=1 там, где прошивка/QEMU не включили сами.
    for port in 0..x.max_ports as usize {
        if x.portsc(port) & PORTSC_PP == 0 {
            x.portsc_write(port, PORTSC_PP, 0);
        }
    }

    // Доказательство transport: No-Op команда -> completion success.
    let (code, _slot) = x.command(0, 0, trb_type(TRB_TYPE_NOOP_CMD))?;
    if code != COMPLETION_SUCCESS {
        return Err("xhci: No-Op command did not complete with success");
    }
    x.noop_ok = true;

    // Сбрасываем change-биты портов, накопившиеся от включения питания:
    // диагностика показывает состояние, а не историю подъёма.
    for port in 0..x.max_ports as usize {
        x.portsc_write(port, 0, PORTSC_CHANGES);
    }
    x.op_write(OP_USBSTS, USBSTS_EINT | USBSTS_PCD);

    // 13.2.5: перечисляем все подключённые порты (HID и mass storage
    // одновременно на разных портах). Ошибка одного порта не валит
    // загрузку и не мешает остальным: она видна в диагностике `usb`,
    // порт помечается failed до отключения устройства.
    for port in 0..x.max_ports as usize {
        if x.portsc(port) & PORTSC_CCS == 0 {
            continue;
        }
        if let Err(e) = x.attach_port(port) {
            x.port_failed[port] = true;
            x.enum_error = Some(e);
        }
    }

    let status = x.status();
    *XHCI.lock() = Some(x);
    READY.store(true, Ordering::Release);
    Ok(Some(status))
}

/// Контроллер поднят (13.2.1) — для shell и будущих подэтапов.
pub fn is_ready() -> bool {
    READY.load(Ordering::Acquire)
}

/// Живой снимок для shell `usb`; None — контроллера нет/не поднялся.
pub fn status() -> Option<Status> {
    if !is_ready() {
        return None;
    }
    XHCI.lock().as_ref().map(|x| x.status())
}

/// Принято MSI xHCI (13.2.5); ключ очереди ожидания задачи usbkbd.
static IRQS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Обработчик MSI: без замков и печати (инвариант IRQ-путей) —
/// счётчик и пробуждение задачи, кольцо событий разберёт она.
pub fn on_irq() {
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(&IRQS as *const _ as u64);
}

/// Задача ядра `usbkbd`: разбор кольца событий (HID-отчёты всех
/// клавиатур + Port Status Change), hotplug-проход по портам
/// (13.2.5) и доставка клавиш в общий путь клавиатуры. Запускается
/// при живом контроллере, даже если клавиатуры при загрузке нет:
/// подключённая позже обязана заработать. Ждёт MSI с таймаутом 5 мс
/// (дебаунс hotplug и страховка без MSI — тот же опрос).
pub extern "C" fn hid_task(_arg: u64) {
    loop {
        let seen = IRQS.load(Ordering::Acquire);
        let mut keys = [(0u8, false, false); 32];
        let n = {
            let mut guard = XHCI.lock();
            match guard.as_mut() {
                Some(x) => {
                    let mut n = x.poll_events(&mut keys);
                    x.service_ports(&mut keys, &mut n);
                    x.service_hubs(&mut keys, &mut n);
                    n
                }
                None => 0,
            }
        };
        for &(code, extended, pressed) in &keys[..n] {
            crate::keyboard::push_scancode(code, extended, pressed);
        }
        let deadline = crate::time::ticks()
            .saturating_add(crate::time::ms_to_ticks(5).max(1));
        crate::scheduler::wait_on_timeout(&IRQS as *const _ as u64, deadline, || {
            IRQS.load(Ordering::Acquire) == seen
        });
    }
}

/// Mass storage активно (INQUIRY + READ CAPACITY прошли).
pub fn msc_ready() -> bool {
    status().map_or(false, |st| {
        st.devices.iter().flatten().any(|d| d.msc_active)
    })
}

/// Блочное устройство только для чтения поверх BOT (13.2.4) для
/// существующего FAT-парсера. Запись честно отклоняется: WRITE(10)
/// не реализован, образ сменного носителя не трогается.
struct UsbDisk;

impl fat::BlockDevice for UsbDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; 512]) -> fat::Result<()> {
        let mut guard = XHCI.lock();
        match guard.as_mut() {
            Some(x) => x.msc_read_sectors(lba, buf).map_err(|_| fat::FatError::Io),
            None => Err(fat::FatError::Io),
        }
    }

    fn write_sector(&mut self, _lba: u64, _buf: &[u8; 512]) -> fat::Result<()> {
        Err(fat::FatError::Io)
    }

    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> fat::Result<()> {
        let mut guard = XHCI.lock();
        match guard.as_mut() {
            Some(x) => x.msc_read_sectors(lba, buf).map_err(|_| fat::FatError::Io),
            None => Err(fat::FatError::Io),
        }
    }
}

fn fat_error_text(e: fat::FatError) -> &'static str {
    match e {
        fat::FatError::Io => "usb: I/O error reading mass storage",
        fat::FatError::NotFat => "usb: no FAT volume on mass storage",
        fat::FatError::Unsupported => "usb: unsupported FAT variant",
        fat::FatError::Corrupted => "usb: corrupted FAT volume",
        fat::FatError::NotFound => "usb: path not found on mass storage",
        fat::FatError::NotADirectory => "usb: not a directory",
        fat::FatError::IsADirectory => "usb: is a directory",
        fat::FatError::InvalidName | fat::FatError::InvalidPath => "usb: invalid path",
        _ => "usb: FAT error",
    }
}

/// Монтирует FAT сменного образа только для чтения (свежий mount на
/// каждый вызов: носитель сменный, кэш между вызовами не держим).
fn msc_mount() -> Result<fat::FatFs<UsbDisk>, &'static str> {
    if !msc_ready() {
        return Err("usb: no active mass storage device");
    }
    fat::FatFs::mount(UsbDisk).map_err(fat_error_text)
}

/// Содержимое каталога сменного образа: (имя, размер, каталог?).
pub fn msc_ls(path: &str) -> Result<alloc::vec::Vec<(alloc::string::String, u32, bool)>, &'static str> {
    let mut fs = msc_mount()?;
    let dir = fs.lookup(path).map_err(fat_error_text)?;
    if !dir.is_dir() {
        return Ok(alloc::vec![(dir.name.clone(), dir.size, false)]);
    }
    let entries = fs.read_dir(&dir).map_err(fat_error_text)?;
    Ok(entries
        .into_iter()
        .map(|e| (e.name.clone(), e.size, e.is_dir()))
        .collect())
}

/// Предел `usb cat`: файл целиком в память ядра.
pub const MSC_CAT_LIMIT: u32 = 64 * 1024;

/// Файл сменного образа целиком (только чтение, предел MSC_CAT_LIMIT).
pub fn msc_cat(path: &str) -> Result<alloc::vec::Vec<u8>, &'static str> {
    let mut fs = msc_mount()?;
    let entry = fs.lookup(path).map_err(fat_error_text)?;
    if entry.is_dir() {
        return Err("usb: is a directory");
    }
    if entry.size > MSC_CAT_LIMIT {
        return Err("usb: file too large for usb cat (64 KiB limit)");
    }
    fs.read_all(&entry).map_err(fat_error_text)
}
