//! Собственная реализация volatile-доступа к памяти устройств.
//!
//! Компилятор не имеет права выбрасывать, объединять или переупорядочивать
//! volatile-обращения между собой — это обязательно для MMIO (LAPIC, IOAPIC)
//! и желательно для фреймбуфера.

use core::ptr;

/// Volatile-запись по сырому указателю.
///
/// # Safety
/// `dst` должен быть валиден для записи и выровнен.
#[inline(always)]
pub unsafe fn write<T>(dst: *mut T, value: T) {
    // SAFETY: инвариант функции.
    unsafe { ptr::write_volatile(dst, value) }
}

/// Volatile-чтение по сырому указателю.
///
/// # Safety
/// `src` должен быть валиден для чтения и выровнен.
#[inline(always)]
pub unsafe fn read<T>(src: *const T) -> T {
    // SAFETY: инвариант функции.
    unsafe { ptr::read_volatile(src) }
}

/// Окно MMIO-регистров (32-битные регистры по смещениям от базы).
#[derive(Clone, Copy)]
pub struct Mmio {
    base: u64,
}

impl Mmio {
    /// # Safety
    /// `base` — отображённый (некэшируемый) виртуальный адрес регистров устройства,
    /// все используемые смещения лежат внутри окна.
    pub const unsafe fn new(base: u64) -> Self {
        Mmio { base }
    }

    /// Читает 32-битный регистр.
    pub fn read32(&self, offset: u64) -> u32 {
        // SAFETY: инвариант конструктора — окно отображено, смещение внутри него.
        unsafe { read((self.base + offset) as *const u32) }
    }

    /// Пишет 32-битный регистр.
    pub fn write32(&self, offset: u64, value: u32) {
        // SAFETY: инвариант конструктора — окно отображено, смещение внутри него.
        unsafe { write((self.base + offset) as *mut u32, value) }
    }
}
