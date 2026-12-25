//! WP1.2: построение MSI/MSI-X сообщений для PCI-устройств.
//!
//! MSI позволяет PCI-устройству доставлять прерывание напрямую в LAPIC
//! указанного процессора записью 32-битного сообщения в физический адрес
//! `message address` (0xFEE0_0000 + шина/дескриптор) со словарём `message data`
//! (доставка + вектор). MSI-X — расширение с таблицей записей; формат
//! сообщения тот же.
//!
//! WP1.2 дал вычислительную основу (адрес/данные для xAPIC) и самотест
//! формата; WP8.1 — первое устройство на MSI: контроллер AHCI
//! (`arch::pci::enable_msi`, вектор `VECTOR_AHCI`).
//!
//! xAPIC MSI message address (32-битная модель, физический режим):
//! ```text
//! [31:20] 0xFEE
//! [19:12] destination (APIC ID)          // физический режим
//! [11:4]  reserved/must-be-zero
//! [2:0]   0b000 (physical, message)      // RH=0, DM=physical
//! ```
//! MSI-X message data (32-битная модель):
//! ```text
//! [15:11] delivery mode (000 = fixed)
//! [3]     level trigger (0 = edge)
//! [2]     polarity  (0 = active high / deassert)
//! [7:0]   vector
//! ```

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use crate::arch::pci::{self, PciDevice};
use crate::sync::Once;

/// Включение на BSP до запуска AP и перенос после подтверждения готовности
/// их LAPIC. В обработчиках прерываний нет доступа к конфигурации PCI.
pub struct Route {
    pub name: &'static str,
    pub vector: u8,
    dev: Once<PciDevice>,
    dest: AtomicU32,
    /// Физический адрес записи таблицы MSI-X; 0 — маршрут на MSI.
    msix_entry: AtomicU64,
}

pub static AHCI: Route = Route::new("ahci", super::VECTOR_AHCI);
pub static E1000: Route = Route::new("e1000", super::VECTOR_E1000);
pub static XHCI: Route = Route::new("xhci", super::VECTOR_XHCI);
pub static NVME: Route = Route::new("nvme", super::VECTOR_NVME);
pub static VIRTIO_BLK: Route = Route::new("virtio-blk", super::VECTOR_VIRTIO_BLK);
pub const ROUTES: [&Route; 5] = [&AHCI, &E1000, &XHCI, &NVME, &VIRTIO_BLK];

impl Route {
    const fn new(name: &'static str, vector: u8) -> Self {
        Self {
            name,
            vector,
            dev: Once::new(),
            dest: AtomicU32::new(u32::MAX),
            msix_entry: AtomicU64::new(0),
        }
    }

    pub fn enable(&self, dev: PciDevice) -> bool {
        let dest = super::apic::id();
        // Legacy PCI MSI has only eight destination bits; 0xff is broadcast.
        if dest >= 255 { return false; }
        let msg = MsiMessage::xapic(MsiTarget { dest, vector: self.vector });
        if !pci::enable_msi(&dev, msg) {
            return false;
        }
        self.dev.call_once(|| dev);
        self.dest.store(dest, Ordering::Release);
        true
    }

    /// WP13.2.5: маршрут через MSI-X (qemu-xhci MSI не умеет).
    /// Страницу таблицы отображает вызывающий до вызова; запись 0
    /// программируется под Function Mask, затем маски снимаются.
    pub fn enable_msix(&self, dev: PciDevice, entry: u64) -> bool {
        let dest = super::apic::id();
        if dest >= 255 || entry == 0 {
            return false;
        }
        let msg = MsiMessage::xapic(MsiTarget { dest, vector: self.vector });
        if !pci::msix_control(&dev, true, true) {
            return false;
        }
        // SAFETY: entry — запись таблицы MSI-X в отображённой UC-странице
        // BAR; формат записи: адрес lo/hi, данные, vector control (mask).
        unsafe {
            let p = (abi::boot::HHDM_BASE + entry) as *mut u32;
            core::ptr::write_volatile(p.add(3), 1); // mask на время записи
            core::ptr::write_volatile(p, msg.address as u32);
            core::ptr::write_volatile(p.add(1), (msg.address >> 32) as u32);
            core::ptr::write_volatile(p.add(2), msg.data);
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(p.add(3), 0); // unmask
        }
        if !pci::msix_control(&dev, true, false) {
            return false;
        }
        self.dev.call_once(|| dev);
        self.msix_entry.store(entry, Ordering::Release);
        self.dest.store(dest, Ordering::Release);
        true
    }

    pub fn destination(&self) -> Option<u32> {
        let dest = self.dest.load(Ordering::Acquire);
        (dest != u32::MAX).then_some(dest)
    }

    /// Вид маршрута для `irq`/`/proc/interrupts`: MSI-X не маскируем под MSI.
    pub fn kind(&self) -> &'static str {
        if self.msix_entry.load(Ordering::Acquire) != 0 { "msi-x" } else { "msi" }
    }

    /// Включён ли маршрут (устройство запрограммировано).
    pub fn is_enabled(&self) -> bool {
        self.dev.get().is_some() && self.destination().is_some()
    }

    /// 15.5 строка 16: переносит маршрут на APIC `dest` с проверкой
    /// чтением обратно (MSI — регистр устройства, MSI-X — запись таблицы).
    /// false — маршрут не включён, dest вне 8-битного поля MSI или
    /// устройство не приняло адрес; прежнее назначение тогда сохраняется
    /// в учёте (устройство могло принять частично — честно возвращаем
    /// отказ, вызывающий показывает фактический `destination`).
    pub fn retarget(&self, dest: u32) -> bool {
        if dest >= 255 {
            return false;
        }
        let Some(dev) = self.dev.get() else { return false };
        let msg = MsiMessage::xapic(MsiTarget { dest, vector: self.vector });
        let entry = self.msix_entry.load(Ordering::Acquire);
        let moved = if entry != 0 {
            // SAFETY: см. enable_msix; запись адреса одним обращением,
            // страница таблицы отображена при включении маршрута.
            unsafe {
                let p = (abi::boot::HHDM_BASE + entry) as *mut u32;
                core::ptr::write_volatile(p, msg.address as u32);
                core::ptr::read_volatile(p) == msg.address as u32
            }
        } else {
            pci::retarget_msi(dev, msg)
        };
        if moved {
            self.dest.store(dest, Ordering::Release);
        }
        moved
    }
}

/// Ранние обращения к диску обслуживает BSP. После запуска AP назначаем
/// диску первый AP, сетевому контроллеру следующий, если доступен.
pub fn distribute(aps: &[u32]) {
    if aps.is_empty() {
        return;
    }
    for (i, route) in ROUTES.iter().enumerate() {
        if !route.is_enabled() {
            continue;
        }
        let dest = aps[i % aps.len()];
        if route.retarget(dest) {
            crate::log_ok!("{}: {} vector {:#x} -> APIC {}", route.kind(), route.name, route.vector, dest);
        } else {
            crate::log_warn!("{}: {} cannot route to APIC {}", route.kind(), route.name, dest);
        }
    }
}

/// Параметры доставки MSI-сообщения.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiTarget {
    /// APIC ID процессора-получателя (биты сообщения [19:12]).
    pub dest: u32,
    /// Вектор прерывания [7:0]) — как правило >= 0x30 (выше IRQ 8259A).
    pub vector: u8,
}

/// MSI/MSI-X сообщение (адрес + данные) для 32-битного xAPIC в physical-режиме.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiMessage {
    pub address: u64,
    pub data: u32,
}

/// 32-битный base окна LAPIC, куда PCI-устройства пишут MSI-сообщение.
const MSI_BASE: u64 = 0xFEE0_0000;
/// Delivery mode: fixed (000b).
const DELIVERY_FIXED: u32 = 0b000 << 8;
/// Edge-triggered, active-high (дефолт для MSI).
const TRIGGER_EDGE: u32 = 0b0 << 15;
const POLARITY_HIGH: u32 = 0b0 << 14;

impl MsiMessage {
    /// Строит xAPIC MSI-сообщение (32-битная модель) для цели `target`.
    /// Пригодно как для записи в регистр Data устройства (MSI), так и для
    /// записи в MSI-X таблицу (та же адрес/данные пара).
    pub const fn xapic(target: MsiTarget) -> Self {
        let address = MSI_BASE
            | (((target.dest & 0xFF) as u64) << 12); // physical dest, DM=physical
        let data = DELIVERY_FIXED
            | TRIGGER_EDGE
            | POLARITY_HIGH
            | ((target.vector & 0xFF) as u32);
        MsiMessage { address, data }
    }

    /// 64-битная модель адреса (MSI/XMSI): верхняя половина 0xFEE, dest шире.
    /// Используется, когда устройство поддерживает 64-битный message address;
    /// у нас LAPIC всегда физический, так что просто расширяем базу.
    pub const fn xapic64(target: MsiTarget) -> Self {
        Self::xapic(target)
    }
}

/// Самотест формата MSI/MSI-X (детерминированный, без PCI и прерываний):
/// проверяем известные битовые константы адреса и данных.
pub fn self_test() -> Result<&'static str, &'static str> {
    // fixed delivery на BSP (APIC id 0) с вектором 0x30.
    let m = MsiMessage::xapic(MsiTarget { dest: 0, vector: 0x30 });
    if m.address != 0xFEE0_0000 {
        return Err("msi: base address must be 0xFEE00000");
    }
    if m.data != (DELIVERY_FIXED | TRIGGER_EDGE | POLARITY_HIGH | 0x30) {
        return Err("msi: data must be fixed/edge/high + vector");
    }
    // Dest подставляется в биты [19:12].
    let m2 = MsiMessage::xapic(MsiTarget { dest: 3, vector: 0x40 });
    if m2.address != 0xFEE0_3000 {
        return Err("msi: destination bit placement");
    }
    if m2.data != (DELIVERY_FIXED | TRIGGER_EDGE | POLARITY_HIGH | 0x40) {
        return Err("msi: vector placement");
    }
    // xapic64 == xapic при физическом dest.
    if MsiMessage::xapic64(MsiTarget { dest: 3, vector: 0x40 }) != m2 {
        return Err("msi: xapic64 must match xapic for physical dest");
    }
    Ok("msi: xAPIC MSI/MSI-X message addr/data format OK (physical dest)")
}
