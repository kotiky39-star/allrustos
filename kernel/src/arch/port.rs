//! Порты ввода-вывода x86 (инструкции `in`/`out`).
//!
//! Конструктор [`Port::new`] небезопасен: вызывающий модуль утверждает, что порт
//! принадлежит устройству, которым он управляет. После этого чтение и запись
//! безопасны в смысле Rust (не нарушают память ядра).

use core::arch::asm;
use core::marker::PhantomData;

/// Тип, который можно читать/писать через порт.
pub trait PortValue: Copy {
    /// # Safety
    /// Порт должен существовать и принадлежать вызывающему драйверу.
    unsafe fn read_from(port: u16) -> Self;
    /// # Safety
    /// Порт должен существовать и принадлежать вызывающему драйверу.
    unsafe fn write_to(port: u16, value: Self);
}

impl PortValue for u8 {
    // SAFETY: инвариант трейта — порт существует и принадлежит вызывающему
    // драйверу (`Port::new` небезопасен по той же причине); `in` не трогает память.
    unsafe fn read_from(port: u16) -> u8 {
        let value: u8;
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags)) };
        value
    }
    // SAFETY: инвариант трейта — порт принадлежит драйверу; `out` не трогает память.
    unsafe fn write_to(port: u16, value: u8) {
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags)) };
    }
}

impl PortValue for u16 {
    // SAFETY: инвариант трейта — порт принадлежит драйверу; `in` не трогает память.
    unsafe fn read_from(port: u16) -> u16 {
        let value: u16;
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("in ax, dx", out("ax") value, in("dx") port, options(nomem, nostack, preserves_flags)) };
        value
    }
    // SAFETY: инвариант трейта — порт принадлежит драйверу; `out` не трогает память.
    unsafe fn write_to(port: u16, value: u16) {
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags)) };
    }
}

impl PortValue for u32 {
    // SAFETY: инвариант трейта — порт принадлежит драйверу; `in` не трогает память.
    unsafe fn read_from(port: u16) -> u32 {
        let value: u32;
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("in eax, dx", out("eax") value, in("dx") port, options(nomem, nostack, preserves_flags)) };
        value
    }
    // SAFETY: инвариант трейта — порт принадлежит драйверу; `out` не трогает память.
    unsafe fn write_to(port: u16, value: u32) {
        // SAFETY: инвариант трейта — порт принадлежит драйверу.
        unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags)) };
    }
}

/// Типизированный порт ввода-вывода.
#[derive(Clone, Copy)]
pub struct Port<T: PortValue> {
    number: u16,
    _marker: PhantomData<T>,
}

impl<T: PortValue> Port<T> {
    /// Создаёт порт.
    ///
    /// # Safety
    /// Порт `number` должен принадлежать устройству, которым управляет вызывающий код,
    /// и обращения к нему не должны нарушать работу других драйверов.
    pub const unsafe fn new(number: u16) -> Self {
        Port { number, _marker: PhantomData }
    }

    /// Читает значение из порта.
    #[inline]
    pub fn read(&self) -> T {
        // SAFETY: инвариант конструктора — порт принадлежит драйверу.
        unsafe { T::read_from(self.number) }
    }

    /// Пишет значение в порт.
    #[inline]
    pub fn write(&self, value: T) {
        // SAFETY: инвариант конструктора — порт принадлежит драйверу.
        unsafe { T::write_to(self.number, value) }
    }

}

/// Небольшая задержка (~1 мкс) записью в неиспользуемый POST-порт 0x80.
#[inline]
pub fn io_wait() {
    // SAFETY: порт 0x80 (POST-коды) зарезервирован для таких задержек, побочных эффектов нет.
    unsafe { u8::write_to(0x80, 0) };
}
