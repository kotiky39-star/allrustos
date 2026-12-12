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
