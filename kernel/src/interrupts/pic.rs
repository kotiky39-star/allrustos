//! Контроллеры прерываний 8259A (master + slave).
//!
//! Переназначаются на векторы 0x20..0x2F. При работающем LAPIC их выход
//! приходит на LINT0 (режим ExtINT, «virtual wire») — так доставляются
//! IRQ клавиатуры и COM1. Если LAPIC нет, PIC обслуживает и таймер (IRQ0).

use core::sync::atomic::{AtomicU16, Ordering};

use crate::arch::port::{Port, io_wait};

// SAFETY: 0x20/0x21 и 0xA0/0xA1 — регистры двух 8259A, ими управляет только этот модуль.
const MASTER_CMD: Port<u8> = unsafe { Port::new(0x20) };
// SAFETY: см. выше.
const MASTER_DATA: Port<u8> = unsafe { Port::new(0x21) };
// SAFETY: см. выше.
const SLAVE_CMD: Port<u8> = unsafe { Port::new(0xA0) };
// SAFETY: см. выше.
const SLAVE_DATA: Port<u8> = unsafe { Port::new(0xA1) };

/// Первый вектор master PIC.
pub const OFFSET: u8 = 0x20;

/// Текущая маска (бит = IRQ замаскирован).
static MASK: AtomicU16 = AtomicU16::new(0xFFFF);

fn apply(mask: u16) {
    MASK.store(mask, Ordering::Relaxed);
    MASTER_DATA.write(mask as u8);
    SLAVE_DATA.write((mask >> 8) as u8);
}

/// Переназначает векторы и маскирует все линии, кроме каскада (IRQ2).
pub fn init() {
    MASTER_CMD.write(0x11);
    io_wait();
    SLAVE_CMD.write(0x11);
    io_wait();
    MASTER_DATA.write(OFFSET);
    io_wait();
    SLAVE_DATA.write(OFFSET + 8);
    io_wait();
    MASTER_DATA.write(0x04);
    io_wait();
    SLAVE_DATA.write(0x02);
    io_wait();
    MASTER_DATA.write(0x01);
    io_wait();
    SLAVE_DATA.write(0x01);
    io_wait();
    apply(0xFFFF & !(1 << 2));
}

/// Разрешает линию IRQ.
pub fn unmask(irq: u8) {
    apply(MASK.load(Ordering::Relaxed) & !(1 << irq));
}

/// Замаскировать все линии (всегда, включая каскад IRQ2). Используется при
/// полном переходе на IOAPIC — 8259A больше не обслуживает прерывания.
pub fn mask_all() {
    apply(0xFFFF);
}

/// Подтверждение конца обработки (EOI).
pub fn eoi(irq: u8) {
    if irq >= 8 {
        SLAVE_CMD.write(0x20);
    }
    MASTER_CMD.write(0x20);
}

fn in_service() -> u16 {
    MASTER_CMD.write(0x0B);
    SLAVE_CMD.write(0x0B);
    u16::from(MASTER_CMD.read()) | (u16::from(SLAVE_CMD.read()) << 8)
}

/// Проверка ложных IRQ7/IRQ15 (для них EOI не посылается, кроме каскада).
pub fn is_spurious(irq: u8) -> bool {
    match irq {
        7 => in_service() & (1 << 7) == 0,
        15 => {
            if in_service() & (1 << 15) == 0 {
                MASTER_CMD.write(0x20);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}
