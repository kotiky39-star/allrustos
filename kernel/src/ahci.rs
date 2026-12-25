//! WP1.3: AHCI (Advanced Host Controller Interface) — SATA-контроллер.
//!
//! Второй (рядом с ATA PIO) путь к диску. AHCI — PCI-устройство (класс
//! 0x01/подкласс 0x06, ICH9), регистры — в MMIO (ABAR = BAR5). Порты говорят
//! по DMA: контроллер читает Command Header из Command List, по CTBA находит
//! Command Table (там Command FIS и PRD-таблица), исполняет команду и
//! копирует данные по PRD. Реализует `fat::BlockDevice`, поэтому монтируется
//! так же, как ATA PIO (`FatFs::mount(ahci::disk())`).
//!
//! WP6.2: чтение — до [`MAX_SECTORS`] секторов одной командой (PRDT из
//! кадров по 4 КиБ). Завершение команды ждётся прерыванием MSI (WP8.1): задача
//! засыпает в очереди планировщика, обработчик будит её. Без MSI, при IF=0
//! (загрузка, паника) или до запуска планировщика — ограниченный опрос.
//! Ошибка TFES завершает ожидание даже с выставленным PxCI; слот и общие
//! DMA-буферы нельзя использовать снова, пока устройство владеет ими.
//! Замок контроллера — спящий `Mutex`: под ним задача может заснуть.
//!
//! Раскладка DMA-буферов (отдельные физические кадры 4 КиБ, все ниже 4 ГиБ,
//! уже отображены в HHDM как identity):
//! * `data` — до 16 кадров данных (PRDT по 4 КиБ на запись, 64 КиБ на команду);
//! * `clb`  — Command List (1 КиБ, 32 слота по 32 Б); используем слот 0;
//! * `ct`   — Command Table: CFIS в [0..20), PRDT с 0x80 (до 16 записей по 16 Б);
//! * `fis`  — область приёма FIS (256 Б, нужна для FRE).

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use fat::{BlockDevice, DurableBlockDevice, FatError, FatTimestamp, Result, SECTOR_SIZE};

use crate::arch::pci;
use crate::memory::frame;
use crate::sync::{Mutex, SpinLock};
use crate::volatile::Mmio;

mod command;
use command::{Completion, DmaSlot, Sample};

// ---- HBA (Generic Host Control) ----
const HBA_GHC: u64 = 0x04;
const HBA_IS: u64 = 0x08; // Interrupt Status (по биту на порт)
const GHC_IE: u32 = 1 << 1; // Interrupt Enable
const HBA_PI: u64 = 0x0C; // Ports Implemented
// ---- Порт (offset 0x100 + port*0x80) ----
const P_CLB: u64 = 0x00;
const P_CLBU: u64 = 0x04;
const P_FB: u64 = 0x08;
const P_FBU: u64 = 0x0C;
const P_IS: u64 = 0x10;
const P_IE: u64 = 0x14;
// PxIE: D2H Register FIS (завершение команды) и ошибка task file.
const P_IE_DHRE: u32 = 1 << 0;
const P_IE_TFEE: u32 = 1 << 30;
const P_IS_TFES: u32 = 1 << 30;
const P_CMD: u64 = 0x18;
const P_TFD: u64 = 0x20;
const P_SSTS: u64 = 0x28;
const P_SERR: u64 = 0x30;
const P_CI: u64 = 0x38;

const P_CMD_ST: u32 = 1 << 0; // Start
const P_CMD_FRE: u32 = 1 << 4; // FIS Receive Enable
const P_CMD_FR: u32 = 1 << 14; // FIS Receive Running
const P_CMD_CR: u32 = 1 << 15; // Command List Running

const P_TFD_ERR: u32 = 1 << 0;
const P_TFD_BSY: u32 = 1 << 7;
const P_TFD_DRQ: u32 = 1 << 3;
const COMMAND_TIMEOUT_MS: u64 = 30_000;
const COMMAND_POLL_LIMIT: u32 = 10_000_000;
const STOPS_REUSE_POLL_LIMIT: u32 = 1_000_000;

const FIS_H2D: u8 = 0x27;
const FIS_CMD_FLAG: u8 = 0x80;

const CMD_READ_DMA_EXT: u8 = 0x25;
const CMD_WRITE_DMA_EXT: u8 = 0x35;
const CMD_IDENTIFY: u8 = 0xEC;
const CMD_FLUSH_CACHE_EXT: u8 = 0xEA;

/// Диск AHCI — копируемый дескриптор.
#[derive(Clone, Copy)]
pub struct AhciDisk {
    port: u8,
}

/// Сериализует обращения к HBA (выдаём по одной команде за раз). WP6.2: спящий
/// мьютекс — держатель может ждать прерывания завершения.
static IO: Mutex<DmaSlot> = Mutex::new("ahci-io", DmaSlot::new());
/// Serialize IRQ snapshot/ACK with the new-command W1C/arm boundary. Never
/// acquire SCHED or the sleeping I/O mutex here, and never sleep with it held.
static IRQ_EDGE: SpinLock<()> = SpinLock::new("ahci-irq-edge", ());
/// ISR must retain port TFES before W1C so that the waiter can observe it.
static TFES_LATCH: AtomicU32 = AtomicU32::new(0);
/// Кадров данных в PRDT и байт в кадре.
const PRD_MAX: usize = 16;
const FRAME: usize = 4096;
/// WP6.2: секторов в одной команде чтения (64 КиБ).
pub const MAX_SECTORS: usize = PRD_MAX * FRAME / SECTOR_SIZE;
/// MSI включён — можно ждать прерывания вместо опроса.
static MSI_ON: AtomicBool = AtomicBool::new(false);
/// WP6.2: команд, завершение которых дождались по прерыванию (а не опросом).
static IRQ_WAITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static ABAR: AtomicU32 = AtomicU32::new(0);
static PORT: AtomicU32 = AtomicU32::new(0);
static SECTORS: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
/// 15.5 row12: счётчики команд для `storage` (доказательство многосекторности).
static STAT_CMDS: AtomicU64 = AtomicU64::new(0);
static STAT_READ_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_WRITE_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_MAX_SECTORS: AtomicU64 = AtomicU64::new(0);
static STAT_FLUSHES: AtomicU64 = AtomicU64::new(0);
static STAT_ERRORS: AtomicU64 = AtomicU64::new(0);

pub struct Stats { pub cmds: u64, pub read_sectors: u64, pub write_sectors: u64,
    pub max_sectors: u64, pub flushes: u64, pub errors: u64, pub irq_waits: u64,
    pub irqs: u64, pub sectors: u64, pub port: u32 }
pub fn stats() -> Stats { Stats {
    cmds: STAT_CMDS.load(Ordering::Relaxed),
    read_sectors: STAT_READ_SECTORS.load(Ordering::Relaxed),
    write_sectors: STAT_WRITE_SECTORS.load(Ordering::Relaxed),
    max_sectors: STAT_MAX_SECTORS.load(Ordering::Relaxed),
    flushes: STAT_FLUSHES.load(Ordering::Relaxed),
    errors: STAT_ERRORS.load(Ordering::Relaxed),
    irq_waits: irq_waits(), irqs: irq_count(),
    sectors: SECTORS.load(Ordering::Relaxed), port: PORT.load(Ordering::Relaxed) } }

/// DMA-кадры, размещаются лениво при первом использовании.
struct Dma {
    data: [u64; PRD_MAX],
    clb_phys: u64,
    ct_phys: u64,
    fis_phys: u64,
}

static DMA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline]
fn hba_base() -> u64 {
    abi::boot::HHDM_BASE + u64::from(ABAR.load(Ordering::Relaxed))
}

#[inline]
fn hhdm(phys: u64) -> u64 {
    abi::boot::HHDM_BASE + phys
}

fn port_mmio(port: u32) -> Mmio {
    // SAFETY: hba_base + 0x100 + port*0x80 лежит внутри окна HBA.
    unsafe { Mmio::new(hba_base() + 0x100 + u64::from(port) * 0x80) }
}

fn dma() -> &'static Dma {
    let v = DMA.load(Ordering::Acquire);
    if v != 0 {
        // SAFETY: инициализирован ниже один раз, живёт вечно (Box::leak).
        return unsafe { &*(v as *const Dma) };
    }
    let alloc = || frame::alloc_zeroed().expect("ahci: out of DMA frames");
    let d = Dma {
        data: core::array::from_fn(|_| alloc()),
        clb_phys: alloc(),
        ct_phys: alloc(),
        fis_phys: alloc(),
    };
    let leaked = alloc::boxed::Box::leak(alloc::boxed::Box::new(d));
    DMA.store(leaked as *const Dma as u64, Ordering::Release);
    leaked
}

#[inline]
fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off] = value as u8;
    buf[off + 1] = (value >> 8) as u8;
    buf[off + 2] = (value >> 16) as u8;
    buf[off + 3] = (value >> 24) as u8;
}

/// Заполняет Command FIS (20 байт): H2D, команда, LBA (48 бит), счётчик.
fn fill_fis(buf: &mut [u8; 20], lba: u64, count: u16, command: u8) {
    buf.fill(0);
    buf[0] = FIS_H2D;
    buf[1] = FIS_CMD_FLAG; // C=1: обновить регистр Command
    buf[2] = command;
    buf[3] = 0; // Feature (low)
    buf[4] = lba as u8;
    buf[5] = (lba >> 8) as u8;
    buf[6] = (lba >> 16) as u8;
    buf[7] = if command == CMD_IDENTIFY { 0 } else { 0x40 }; // DEVICE: LBA-режим
    buf[8] = (lba >> 24) as u8;
    buf[9] = (lba >> 32) as u8;
    buf[10] = (lba >> 40) as u8;
    buf[12] = count as u8;
    buf[13] = (count >> 8) as u8;
}

/// Заполняет одну запись PRDT (16 Б): DBA (64 бит), DBC = len-1, IOC — у последней.
fn fill_prdt(prd: &mut [u8; 16], data_phys: u64, len: usize, ioc: bool) {
    prd.fill(0);
    put_u32(prd, 0, data_phys as u32);
    put_u32(prd, 4, (data_phys >> 32) as u32);
    put_u32(prd, 12, ((len as u32 - 1) & 0x3F_FFFF) | (u32::from(ioc) << 31));
}

/// Заполняет Command Header слота 0 (32 Б): CFL=5, W, PRDTL (0 или 1), CTBA.
fn fill_cmd(hdr: &mut [u8; 32], ct_phys: u64, write: bool, prdtl: u32) {
    hdr.fill(0);
    let dw0 = 5u32 | (u32::from(write) << 6) | (prdtl << 16);
    put_u32(hdr, 0, dw0);
    put_u32(hdr, 8, ct_phys as u32);
    put_u32(hdr, 12, (ct_phys >> 32) as u32);
}

/// Ждёт, пока `reg & mask == want`, не дольше 1M итераций.
fn wait_bits(p: &Mmio, reg: u64, mask: u32, want: u32) -> bool {
    for _ in 0..1_000_000u32 {
        if p.read32(reg) & mask == want {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Останавливает порт, программирует CLB/FB, включает FRE и ST.
fn port_start(port: u32, reg: &Dma) -> bool {
    let p = port_mmio(port);
    // Остановить порт (ST=0, ждать CR=0).
    let cmd = p.read32(P_CMD);
    if cmd & P_CMD_ST != 0 {
        p.write32(P_CMD, cmd & !P_CMD_ST);
        if !wait_bits(&p, P_CMD, P_CMD_CR, 0) {
            return false;
        }
    }
    // Выключить приём FIS (FRE=0, ждать FR=0).
    let cmd = p.read32(P_CMD);
    if cmd & P_CMD_FRE != 0 {
        p.write32(P_CMD, cmd & !P_CMD_FRE);
        if !wait_bits(&p, P_CMD, P_CMD_FR, 0) {
            return false;
        }
    }
    p.write32(P_CLB, reg.clb_phys as u32);
    p.write32(P_CLBU, (reg.clb_phys >> 32) as u32);
    p.write32(P_FB, reg.fis_phys as u32);
    p.write32(P_FBU, (reg.fis_phys >> 32) as u32);
    p.write32(P_SERR, 0xFFFF_FFFF);
    p.write32(P_IS, 0xFFFF_FFFF);
    // FRE=1, ждать FR=1; затем ST=1, ждать CR=1.
    p.write32(P_CMD, p.read32(P_CMD) | P_CMD_FRE);
    if !wait_bits(&p, P_CMD, P_CMD_FR, P_CMD_FR) {
        crate::log_warn!("ahci: port {} FRE/FR timeout (CMD {:#x})", port, p.read32(P_CMD));
        return false;
    }
    p.write32(P_CMD, p.read32(P_CMD) | P_CMD_ST);
    if !wait_bits(&p, P_CMD, P_CMD_CR, P_CMD_CR) {
        crate::log_warn!("ahci: port {} ST/CR timeout (CMD {:#x})", port, p.read32(P_CMD));
        return false;
    }
    true
}

/// Ключ очереди ожидания завершения команды (адрес счётчика прерываний).
fn wait_key() -> u64 {
    &IRQS as *const _ as u64
}

/// WP6.2: можно ли заснуть до прерывания: MSI включён, IF=1, планировщик работает.
fn can_sleep() -> bool {
    MSI_ON.load(Ordering::Acquire) && crate::arch::cpu::interrupts_enabled() && crate::scheduler::is_running()
}

fn slot_idle(p: &Mmio) -> bool {
    p.read32(P_CI) & 1 == 0 && p.read32(P_TFD) & (P_TFD_BSY | P_TFD_DRQ) == 0
}

fn reusable(slot: &mut DmaSlot) -> bool {
    slot.reusable(|previous_port| {
        let p = port_mmio(previous_port);
        if slot_idle(&p) { return true; }
        // The crash path may have inherited a healthy in-flight slot after
        // stopping a CPU. Give the controller a bounded polling grace period
        // without touching its frames. Ordinary callers fail immediately.
        if !crate::arch::cpu::interrupts_enabled() && sample(&p, previous_port) == Sample::Pending {
            let _ = command::polled(STOPS_REUSE_POLL_LIMIT, || sample(&p, previous_port), core::hint::spin_loop);
            return slot_idle(&p);
        }
        false
    })
}

fn sample(p: &Mmio, port: u32) -> Sample {
    let ci = p.read32(P_CI);
    if p.read32(P_IS) & P_IS_TFES != 0
        || TFES_LATCH.load(Ordering::Acquire) & (1 << port) != 0
    {
        return Sample::DeviceError;
    }
    if ci & 1 != 0 {
        // TFD.ERR alone can be left over from an earlier command; before
        // PxCI clears, only this submission's TFES is a terminal error.
        return Sample::Pending;
    }
    let tfd = p.read32(P_TFD);
    if tfd & P_TFD_ERR != 0 {
        Sample::DeviceError
    } else if tfd & (P_TFD_BSY | P_TFD_DRQ) != 0 {
        Sample::Pending
    } else {
        Sample::Completed
    }
}

/// Start slot 0 and return a confirmed completion or an explicit error.
fn run(p: &Mmio, port: u32) -> Result<()> {
    {
        let _edge = IRQ_EDGE.lock();
        p.write32(P_IS, u32::MAX);
        p.write32(P_SERR, u32::MAX);
        // Flush the old posted W1C before admitting a new event epoch.
        let _ = p.read32(P_IS);
        TFES_LATCH.fetch_and(!(1 << port), Ordering::AcqRel);
        p.write32(P_CI, 1);
    }
    let sleeping = can_sleep();
    let result = if sleeping {
        let ticks = crate::time::ms_to_ticks(COMMAND_TIMEOUT_MS).max(1);
        let deadline = crate::time::ticks().saturating_add(ticks);
        command::scheduled(deadline, crate::time::ticks, || sample(p, port), |until, pending| {
            crate::scheduler::wait_on_timeout(wait_key(), until, pending)
        })
    } else {
        command::polled(COMMAND_POLL_LIMIT, || sample(p, port), core::hint::spin_loop)
    };
    let reason = match result {
        Completion::Completed => {
            if sleeping { IRQ_WAITS.fetch_add(1, Ordering::Relaxed); }
            return Ok(());
        }
        Completion::DeviceError => "failed",
        Completion::TimedOut => "timeout",
        Completion::Cancelled => "wait cancelled",
    };
    crate::log_warn!(
        "ahci: port {} command {}: CI {:#x} TFD {:#x} IS {:#x} SERR {:#x} latched TFES {}",
        port, reason, p.read32(P_CI), p.read32(P_TFD), p.read32(P_IS), p.read32(P_SERR),
        TFES_LATCH.load(Ordering::Acquire) & (1 << port) != 0
    );
    Err(FatError::Io)
}

/// Выдаёт команду на `sectors` секторов (0 — без данных): `write` — направление,
/// `command` — ATA. Данные — в кадрах `reg.data` по порядку.
fn issue(
    slot: &mut DmaSlot, reg: &Dma, port: u32, lba: u64, sectors: usize,
    command: u8, write: bool, prepare_data: impl FnOnce(),
) -> Result<()> {
    let bytes = sectors * SECTOR_SIZE;
    let entries = bytes.div_ceil(FRAME);
    if entries > PRD_MAX {
        return Err(FatError::Io);
    }
    // No CT, header or payload changes until the previous device owner,
    // from any port, stopped accessing the shared frames.
    if !reusable(slot) { return Err(FatError::Io); }
    let p = port_mmio(port);
    if !wait_bits(&p, P_CI, 1, 0) || !wait_bits(&p, P_TFD, P_TFD_BSY | P_TFD_DRQ, 0) {
        return Err(FatError::Io);
    }
    prepare_data();
    // SAFETY: все буферы — отображённые в HHDM физические кадры; таблица
    // команды (0x80 + 16 * PRD_MAX байт) помещается в свой кадр.
    unsafe {
        let ct = &mut *(hhdm(reg.ct_phys) as *mut [u8; 0x80 + 16 * PRD_MAX]);
        let mut fis = [0u8; 20];
        fill_fis(&mut fis, lba, sectors as u16, command);
        ct[..20].copy_from_slice(&fis);
        for i in 0..entries {
            let len = (bytes - i * FRAME).min(FRAME);
            let mut prd = [0u8; 16];
            fill_prdt(&mut prd, reg.data[i], len, i + 1 == entries);
            ct[0x80 + i * 16..0x80 + (i + 1) * 16].copy_from_slice(&prd);
        }
        let hdr = &mut *(hhdm(reg.clb_phys) as *mut [u8; 32]);
        fill_cmd(hdr, reg.ct_phys, write, entries as u32);
    }
    slot.issue(port);
    STAT_CMDS.fetch_add(1, Ordering::Relaxed);
    STAT_MAX_SECTORS.fetch_max(sectors as u64, Ordering::Relaxed);
    match command {
        CMD_READ_DMA_EXT => { STAT_READ_SECTORS.fetch_add(sectors as u64, Ordering::Relaxed); }
        CMD_WRITE_DMA_EXT => { STAT_WRITE_SECTORS.fetch_add(sectors as u64, Ordering::Relaxed); }
        CMD_FLUSH_CACHE_EXT => { STAT_FLUSHES.fetch_add(1, Ordering::Relaxed); }
        _ => {}
    }
    if let Err(e) = run(&p, port) {
        STAT_ERRORS.fetch_add(1, Ordering::Relaxed);
        // 15.5 row12: TFES может оставить PxCI выставленным и слот во
        // владении устройства; без восстановления каждая следующая команда
        // падала бы на reusable() и диск оставался отравленным после одной
        // ошибки (проверено out-of-range чтением). Перезапуск порта
        // (ST/FRE цикл port_start) бросает команду и возвращает владение.
        if !slot_idle(&p) && port_start(port, reg) {
            crate::log_warn!("ahci: port {} recovered after command error", port);
            slot.completed();
        }
        return Err(e);
    }
    // Completion confirms that DMA no longer owns the slot. Fault/timeout
    // deliberately leaves ownership in DmaSlot for the next operation to test.
    slot.completed();
    Ok(())
}

/// IDENTIFY DEVICE (DMA): возвращает ёмкость в секторах.
fn identify(slot: &mut DmaSlot, reg: &Dma, port: u32) -> Result<u64> {
    issue(slot, reg, port, 0, 1, CMD_IDENTIFY, false, || {
        // SAFETY: буфер данных — отображённый физический кадр, слот уже свободен.
        unsafe { core::ptr::write_bytes(hhdm(reg.data[0]) as *mut u8, 0, SECTOR_SIZE); }
    })?;
    // SAFETY: контроллер заполнил буфер данными IDENTIFY (512 Б).
    let buf: &[u16; 256] = unsafe { &*(hhdm(reg.data[0]) as *const [u16; 256]) };
    let secs28 = (u64::from(buf[61]) << 16) | u64::from(buf[60]);
    let lba48 = buf[83] & (1 << 10) != 0;
    let mut n = secs28;
    if lba48 {
        let n48 = u64::from(buf[100])
            | (u64::from(buf[101]) << 16)
            | (u64::from(buf[102]) << 32)
            | (u64::from(buf[103]) << 48);
        if n48 > n {
            n = n48;
        }
    }
    if n == 0 {
        return Err(FatError::Io);
    }
    Ok(n)
}

/// Инициализация: найти контроллер, опросить порты, выполнить IDENTIFY.
/// Возвращает число активных портов с диском.
pub fn init() -> usize {
    let abar_phys = pci::find_ahci_abar();
    if abar_phys == 0 {
        return 0;
    }
    ABAR.store(abar_phys as u32, Ordering::Relaxed);
    let mut slot = IO.lock();
    let reg = dma();
    // SAFETY: ABAR отображён в HHDM (окно MMIO).
    let hba = unsafe { Mmio::new(hba_base()) };
    // GHC.AE (бит 31): включить режим AHCI.
    hba.write32(HBA_GHC, hba.read32(HBA_GHC) | (1 << 31));
    let pi = hba.read32(HBA_PI);
    let mut active = 0u32;
    let mut first = 0u32;
    let mut sectors = 0u64;
    for port in 0..32u32 {
        if pi & (1 << port) == 0 {
            continue;
        }
        let p = port_mmio(port);
        let ssts = p.read32(P_SSTS);
        // DET (биты 3:0) == 3 — устройство подключено и линк готов.
        if ssts & 0x0F != 3 {
            continue;
        }
        if !reusable(&mut slot) { break; }
        if !port_start(port, reg) {
            continue;
        }
        match identify(&mut slot, reg, port) {
            Ok(n) => {
                if active == 0 {
                    first = port;
                    sectors = n;
                }
                active += 1;
            }
            Err(e) => crate::log_warn!("ahci: port {} identify failed: {}", port, e.as_str()),
        }
    }
    if active == 0 {
        ABAR.store(0, Ordering::Relaxed);
        return 0;
    }
    PORT.store(first, Ordering::Relaxed);
    SECTORS.store(sectors, Ordering::Relaxed);
    READY.store(true, Ordering::Relaxed);
    crate::log_ok!(
        "AHCI: ABAR {:#x}, port {} active, {} MiB",
        abar_phys,
        first,
        sectors / 2048
    );
    active as usize
}

/// WP3.3: release software locks for the stopped-CPU crash path. This
/// cannot release ownership held by the AHCI controller; DmaSlot is retained.
///
/// # Safety
/// All other CPUs stopped outside IRQ-off lock sections; the initiator's
/// interrupted code will not resume. Only its IRQ_EDGE guard may be abandoned.
pub unsafe fn force_unlock_io() {
    // SAFETY: only the initiator can still own the spinlock; neither old
    // software owner resumes. DmaSlot remains unchanged until hardware idles.
    unsafe {
        IRQ_EDGE.force_unlock();
        IO.force_unlock();
    }
}

/// WP3.3: FLUSH CACHE EXT — данные из кэша диска на носитель (дамп при
/// панике обязан пережить перезагрузку). Команда без данных: PRDTL = 0.
pub fn flush_cache() -> bool {
    disk().is_some_and(|mut disk| disk.flush_persistent().is_ok())
}

/// WP8.1: прерываний AHCI (MSI) принято.
static IRQS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Первоначальный адресат MSI — BSP. После запуска AP маршрут
/// обновляет interrupts::msi::distribute, не прерывая ожидание команд.
pub fn enable_msi() -> core::result::Result<(u16, u16), &'static str> {
    if !READY.load(Ordering::Relaxed) {
        return Err("no AHCI controller");
    }
    let dev = pci::find(0x01, 0x06).ok_or("no AHCI controller")?;
    if !crate::interrupts::msi::AHCI.enable(dev) {
        return Err("controller has no MSI capability");
    }
    let _io = IO.lock();
    let port = PORT.load(Ordering::Relaxed);
    let p = port_mmio(port);
    p.write32(P_IS, 0xFFFF_FFFF);
    p.write32(P_IE, P_IE_DHRE | P_IE_TFEE);
    // SAFETY: ABAR отображён в HHDM (окно MMIO).
    let hba = unsafe { Mmio::new(hba_base()) };
    hba.write32(HBA_IS, 0xFFFF_FFFF);
    hba.write32(HBA_GHC, hba.read32(HBA_GHC) | GHC_IE);
    MSI_ON.store(true, Ordering::Release);
    Ok((dev.vendor, dev.device))
}

/// WP8.1: retain TFES before ACK; release IRQ_EDGE before waking SCHED.
pub fn on_irq() {
    {
        let _edge = IRQ_EDGE.lock();
        // SAFETY: ABAR отображён в HHDM (окно MMIO).
        let hba = unsafe { Mmio::new(hba_base()) };
        let pending = hba.read32(HBA_IS);
        for port in 0..32u32 {
            if pending & (1 << port) != 0 {
                let p = port_mmio(port);
                let is = p.read32(P_IS);
                if is & P_IS_TFES != 0 {
                    TFES_LATCH.fetch_or(1 << port, Ordering::Release);
                }
                p.write32(P_IS, is);
            }
        }
        hba.write32(HBA_IS, pending);
    }
    IRQS.fetch_add(1, Ordering::Relaxed);
    crate::scheduler::wake_on(wait_key());
}

/// WP6.2: команд, дождавшихся завершения по прерыванию.
pub fn irq_waits() -> u64 {
    IRQ_WAITS.load(Ordering::Relaxed)
}

/// WP8.1: число принятых прерываний AHCI.
pub fn irq_count() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Cached IDENTIFY count for the selected LBA view, not a second port probe.
#[cfg(feature = "volume-inventory")]
pub fn reported_lbas() -> u64 { SECTORS.load(Ordering::Relaxed) }

/// Дескриптор диска (первый активный порт).
pub fn disk() -> Option<AhciDisk> {
    READY
        .load(Ordering::Relaxed)
        .then_some(AhciDisk { port: PORT.load(Ordering::Relaxed) as u8 })
}

#[cfg(feature = "wp163-root-observation")]
impl AhciDisk {
    pub(crate) fn selected_endpoint(self) -> (u32, u8) {
        (ABAR.load(Ordering::Relaxed), self.port)
    }
}

impl DurableBlockDevice for AhciDisk {
    fn flush_persistent(&mut self) -> Result<()> {
        if !READY.load(Ordering::Acquire) {
            return Err(FatError::Io);
        }
        let reg = dma();
        let mut slot = IO.lock();
        issue(&mut slot, reg, u32::from(self.port), 0, 0, CMD_FLUSH_CACHE_EXT, false, || {})
    }
}

impl BlockDevice for AhciDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<()> {
        self.read_sectors(lba, buf)
    }

    /// WP6.2: до MAX_SECTORS секторов одной командой.
    fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let reg = dma();
        for (i, chunk) in buf.chunks_mut(MAX_SECTORS * SECTOR_SIZE).enumerate() {
            let at = lba + (i * MAX_SECTORS) as u64;
            let mut slot = IO.lock();
            issue(&mut slot, reg, u32::from(self.port), at, chunk.len() / SECTOR_SIZE, CMD_READ_DMA_EXT, false, || {})?;
            for (j, part) in chunk.chunks_mut(FRAME).enumerate() {
                // SAFETY: DMA-кадр j заполнен контроллером (part.len() <= 4 КиБ).
                unsafe { core::ptr::copy_nonoverlapping(hhdm(reg.data[j]) as *const u8, part.as_mut_ptr(), part.len()) };
            }
        }
        Ok(())
    }

    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<()> {
        self.write_sectors(lba, buf)
    }

    /// WP9.8a: до MAX_SECTORS секторов одной командой (потоковый дамп RAM).
    fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<()> {
        if buf.len() % SECTOR_SIZE != 0 {
            return Err(FatError::Io);
        }
        let reg = dma();
        for (i, chunk) in buf.chunks(MAX_SECTORS * SECTOR_SIZE).enumerate() {
            let at = lba + (i * MAX_SECTORS) as u64;
            let mut slot = IO.lock();
            issue(&mut slot, reg, u32::from(self.port), at, chunk.len() / SECTOR_SIZE, CMD_WRITE_DMA_EXT, true, || {
                for (j, part) in chunk.chunks(FRAME).enumerate() {
                    // SAFETY: DMA-кадры отображены в HHDM; предыдущая команда
                    // уже не владеет ими (issue проверяет reusable до prepare).
                    unsafe { core::ptr::copy_nonoverlapping(part.as_ptr(), hhdm(reg.data[j]) as *mut u8, part.len()) };
                }
            })?;
        }
        Ok(())
    }

    fn timestamp(&self) -> FatTimestamp {
        let t = crate::rtc::now();
        FatTimestamp::new(t.year, t.month, t.day, t.hour, t.minute, t.second)
    }
}
