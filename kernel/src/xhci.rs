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
//! Mass storage — 13.2.4, hotplug/IRQ/хабы — 13.2.5. Отключение
//! клавиатуры и повторное подключение пока не обрабатываются.
//!
//! Все DMA-структуры — отдельные кадры frame-аллокатора (физически
//! непрерывные, выровненные на страницу), доступ ядра — через HHDM,
//! видимость устройству — fence перед doorbell, от устройства —
//! acquire-fence после совпадения cycle-бита события.

use core::sync::atomic::{AtomicBool, Ordering};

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
// IMAN.IE (bit1) намеренно не включаем: опросный transport 13.2.1.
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
const TRB_TYPE_NORMAL: u32 = 1;
const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_TYPE_EVALUATE_CONTEXT: u32 = 13;
const TRB_TYPE_NOOP_CMD: u32 = 23;
const TRB_IDT: u32 = 1 << 6;
const TRB_IOC: u32 = 1 << 5;
const TRB_DIR_IN: u32 = 1 << 16;
const EVT_TRANSFER: u32 = 32;
const EVT_COMMAND_COMPLETION: u32 = 33;
const EVT_PORT_STATUS_CHANGE: u32 = 34;
const COMPLETION_SUCCESS: u32 = 1;
const COMPLETION_SHORT_PACKET: u32 = 13;

/// Предел опроса регистров/событий при подъёме (до планировщика тиков
/// для дедлайна нет; QEMU отвечает мгновенно, железо — за миллисекунды).
const WAIT_LIMIT: u32 = 5_000_000;
/// Слотов включаем не больше этого (DCBAA всё равно на страницу).
const MAX_SLOTS_EN: u8 = 16;
/// Портов в диагностике (реальные контроллеры укладываются с запасом).
pub const MAX_PORTS: usize = 64;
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
    pub usb_device: Option<DeviceStatus>,
    pub enum_error: Option<&'static str>,
    pub hid_active: bool,
    pub hid_reports: u64,
    pub hid_error: Option<&'static str>,
}

/// HID boot-клавиатура из дескриптора конфигурации (для 13.2.3).
#[derive(Clone, Copy)]
pub struct HidStatus {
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
    usb_device: Option<UsbDevice>,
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
                        return Err("xhci: transfer event for unknown TRB");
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

    /// Перечисление устройства на порту (13.2.2). Ошибка не фатальна
    /// для загрузки: вызывающий записывает её в enum_error.
    fn enumerate(&mut self, port: usize) -> Result<UsbDevice, &'static str> {
        let portsc = self.reset_port(port)?;
        let speed = (portsc >> 10) & 0xF;
        if speed == 0 {
            return Err("xhci: port speed unknown after reset");
        }
        let (code, slot) = self.command(0, 0, trb_type(TRB_TYPE_ENABLE_SLOT))?;
        if code != COMPLETION_SUCCESS || slot == 0 || slot > self.slots_enabled {
            return Err("xhci: Enable Slot failed");
        }
        let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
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
            // Slot context: скорость, Context Entries=1 (только EP0).
            Self::ctx_write(input_ctx, ctx, (speed << 20) | (1 << 27));
            Self::ctx_write(input_ctx, ctx + 4, ((port as u32 + 1) << 16) as u32);
            Self::ctx_write(input_ctx, ctx + 8, 0); // interrupter target 0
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
        let dev = read_dma(data_buf, 18);
        if dev[0] != 18 || dev[1] != 1 {
            return Err("xhci: bogus device descriptor");
        }
        let bcd_usb = u16::from_le_bytes([dev[2], dev[3]]);
        let real_ep0 = if speed >= 4 {
            1u16 << dev[7].min(9) // SS: bMaxPacketSize0 — степень двойки
        } else {
            u16::from(dev[7])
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
        let head = read_dma(data_buf, 9);
        if head[0] != 9 || head[1] != 2 {
            return Err("xhci: bogus configuration descriptor");
        }
        let total = u16::from_le_bytes([head[2], head[3]]);
        if total < 9 || total > 1024 {
            return Err("xhci: configuration descriptor size out of bounds");
        }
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

        Ok(UsbDevice {
            status: DeviceStatus {
                slot,
                port,
                speed,
                vendor: u16::from_le_bytes([dev[8], dev[9]]),
                product: u16::from_le_bytes([dev[10], dev[11]]),
                bcd_usb,
                class: dev[4],
                subclass: dev[5],
                protocol: dev[6],
                ep0_max_packet: ep0_max,
                config_value: head[5],
                num_interfaces: head[4],
                hid,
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
    fn configure_hid(&mut self) -> Result<(), &'static str> {
        let Some(mut dev) = self.usb_device else {
            return Err("xhci: no enumerated device for HID");
        };
        let Some(hid) = dev.status.hid else {
            return Err("xhci: device has no HID boot keyboard interface");
        };
        let slot = dev.status.slot;
        // SET_CONFIGURATION: конфигурация из дескриптора.
        self.control_transfer(
            slot,
            &mut dev.ep0_ring,
            Self::setup_packet(0x00, 9, u16::from(dev.status.config_value), 0, 0),
            None,
        )?;

        let alloc = |what: &'static str| frame::alloc_zeroed().ok_or(what);
        dev.hid_ring = Ring::new(alloc("xhci: no memory for HID ring")?);
        dev.hid_buf = alloc("xhci: no memory for HID report buffers")?;
        let ep_num = u32::from(hid.ep_addr & 0x0F);
        let dci = ep_num * 2 + 1; // interrupt IN
        dev.hid_dci = dci;

        // Input context: slot + endpoint DCI. Context Entries = DCI.
        let ctx = self.ctx_size();
        Self::ctx_write(dev.input_ctx, 0, 0);
        Self::ctx_write(dev.input_ctx, 4, (1 << 0) | (1 << dci));
        Self::ctx_write(
            dev.input_ctx,
            ctx,
            (dev.status.speed << 20) | (dci << 27),
        );
        Self::ctx_write(
            dev.input_ctx,
            ctx + 4,
            ((dev.status.port as u32 + 1) << 16) as u32,
        );
        Self::ctx_write(dev.input_ctx, ctx + 8, 0);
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
            self.usb_device = Some(dev);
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
        self.usb_device = Some(dev);
        Ok(())
    }

    /// Опрос событий HID: завершённые отчёты декодируются в скан-коды
    /// (code, extended, pressed), буферы возвращаются в кольцо.
    /// Вызывается задачей usbkbd; замок XHCI держится только здесь.
    fn poll_hid(&mut self, out: &mut [(u8, bool, bool); 32]) -> usize {
        let mut n = 0;
        loop {
            let Some((eparam, estatus, econtrol)) = self.poll_event() else {
                break;
            };
            match (econtrol >> 10) & 0x3F {
                EVT_TRANSFER => {
                    let Some(mut dev) = self.usb_device else { break };
                    // Transfer Event param — физ. адрес завершённого TRB.
                    let Some(slot_idx) = dev.hid_trbs.iter().position(|&(t, _)| t == eparam)
                    else {
                        self.usb_device = Some(dev);
                        continue;
                    };
                    let buf = dev.hid_trbs[slot_idx].1;
                    let code = estatus >> 24;
                    if code == COMPLETION_SUCCESS || code == COMPLETION_SHORT_PACKET {
                        let mut report = [0u8; 8];
                        // SAFETY: buf — один из буферов отчётов кадра
                        // hid_buf, передача завершена событием.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                hhdm(buf) as *const u8,
                                report.as_mut_ptr(),
                                8,
                            );
                        }
                        dev.hid_reports += 1;
                        n += decode_report(&dev.prev_report, &report, &mut out[n..]);
                        dev.prev_report = report;
                    }
                    // Буфер обратно в кольцо, doorbell endpoint.
                    let trb = Self::enqueue(
                        &mut dev.hid_ring,
                        buf,
                        8,
                        trb_type(TRB_TYPE_NORMAL) | TRB_IOC,
                    );
                    dev.hid_trbs[slot_idx] = (trb, buf);
                    let slot = dev.status.slot;
                    let dci = dev.hid_dci;
                    self.usb_device = Some(dev);
                    core::sync::atomic::fence(Ordering::SeqCst);
                    self.write32(self.doorbell + u64::from(slot) * 4, dci);
                    if n >= out.len() - 16 {
                        break;
                    }
                }
                EVT_PORT_STATUS_CHANGE => {
                    self.port_changes += 1;
                }
                _ => {}
            }
        }
        n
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
        self.write32(self.runtime + RT_IMAN0, IMAN_IP);
        Some((u64::from(lo) | (u64::from(hi) << 32), status, control))
    }

    fn status(&self) -> Status {
        let mut ports = [PortStatus { portsc: 0 }; MAX_PORTS];
        for (i, slot) in ports.iter_mut().enumerate().take(self.max_ports as usize) {
            slot.portsc = self.portsc(i);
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
            usb_device: self.usb_device.map(|d| d.status),
            enum_error: self.enum_error,
            hid_active: self.usb_device.map_or(false, |d| d.hid_active),
            hid_reports: self.usb_device.map_or(0, |d| d.hid_reports),
            hid_error: self.usb_device.and_then(|d| d.hid_error),
        }
    }
}

/// Буферов boot report в кольце HID endpoint одновременно.
const HID_REPORT_BUFFERS: usize = 4;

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

/// Разбор цепочки дескрипторов конфигурации: HID boot-клавиатура
/// (interface class 3, subclass 1, protocol 1, alt 0) и её interrupt
/// IN endpoint. Все длины проверяются, битая цепочка — None.
fn parse_hid_keyboard(cfg: &[u8]) -> Option<HidStatus> {
    let mut off = 0usize;
    let mut current_iface: Option<u8> = None;
    let mut hid_iface: Option<u8> = None;
    while off + 2 <= cfg.len() {
        let len = cfg[off] as usize;
        let ty = cfg[off + 1];
        if len < 2 || off + len > cfg.len() {
            return None;
        }
        let d = &cfg[off..off + len];
        match ty {
            4 if len >= 9 => {
                // Interface: номер, alt, класс/подкласс/протокол.
                current_iface = Some(d[2]);
                if d[3] == 0 && d[5] == 3 && d[6] == 1 && d[7] == 1 {
                    hid_iface = Some(d[2]);
                } else if hid_iface == Some(d[2]) && d[3] != 0 {
                    // Другой alt того же интерфейса — не наш endpoint дальше.
                    current_iface = None;
                }
            }
            5 if len >= 7 => {
                // Endpoint: адрес, атрибуты (interrupt=3), max packet, interval.
                if current_iface.is_some()
                    && current_iface == hid_iface
                    && d[2] & 0x80 != 0
                    && d[3] & 0x3 == 3
                {
                    return Some(HidStatus {
                        interface: hid_iface.unwrap_or(0),
                        ep_addr: d[2],
                        max_packet: u16::from_le_bytes([d[4], d[5]]) & 0x7FF,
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
        usb_device: None,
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

    // Interrupter 0: один сегмент событий, прерывания выключены (опрос).
    x.write32(x.runtime + RT_IMAN0, 0);
    x.write32(x.runtime + RT_IMOD0, 0);
    x.write32(x.runtime + RT_ERSTSZ0, 1);
    x.write64(x.runtime + RT_ERDP0, x.event_ring | ERDP_EHB);
    x.write64(x.runtime + RT_ERSTBA0, erst);

    // Старт без INTE: события читаем опросом кольца.
    x.op_write(OP_USBCMD, USBCMD_RS & !USBCMD_INTE);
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

    // 13.2.2: перечисляем первое подключённое устройство. Ошибка
    // перечисления не валит загрузку — она видна в диагностике `usb`.
    if let Some(port) = (0..x.max_ports as usize).find(|&p| x.portsc(p) & PORTSC_CCS != 0) {
        match x.enumerate(port) {
            Ok(dev) => x.usb_device = Some(dev),
            Err(e) => x.enum_error = Some(e),
        }
    }

    // 13.2.3: HID boot-клавиатура, если перечисленное устройство её
    // объявило. Ошибка не фатальна и видна в диагностике `usb`.
    if x.usb_device.map_or(false, |d| d.status.hid.is_some()) {
        if let Err(e) = x.configure_hid() {
            if let Some(dev) = x.usb_device.as_mut() {
                dev.hid_error = Some(e);
            }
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

/// HID-клавиатура активна и ждёт опросную задачу.
pub fn hid_ready() -> bool {
    status().map_or(false, |st| st.hid_active)
}

/// Задача ядра `usbkbd`: опрос кольца событий HID и доставка клавиш
/// в общий путь клавиатуры. Спит между опросами, CPU не жжёт.
pub extern "C" fn hid_task(_arg: u64) {
    loop {
        let mut keys = [(0u8, false, false); 32];
        let n = {
            let mut guard = XHCI.lock();
            match guard.as_mut() {
                Some(x) => x.poll_hid(&mut keys),
                None => 0,
            }
        };
        for &(code, extended, pressed) in &keys[..n] {
            crate::keyboard::push_scancode(code, extended, pressed);
        }
        crate::time::sleep_ms(5);
    }
}
