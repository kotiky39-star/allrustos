//! Вывод текста через EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL (только до ExitBootServices).

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::efi::{EfiSimpleTextOutputProtocol, EfiSystemTable};

/// Указатель на системную таблицу; null после ExitBootServices.
static SYSTEM_TABLE: AtomicPtr<EfiSystemTable> = AtomicPtr::new(core::ptr::null_mut());

/// Запоминает системную таблицу для последующего вывода.
pub fn init(st: *mut EfiSystemTable) {
    SYSTEM_TABLE.store(st, Ordering::Release);
}

/// Отключает вывод (вызывается перед ExitBootServices).
pub fn disable() {
    SYSTEM_TABLE.store(core::ptr::null_mut(), Ordering::Release);
}

fn con_out() -> Option<*mut EfiSimpleTextOutputProtocol> {
    let st = SYSTEM_TABLE.load(Ordering::Acquire);
    if st.is_null() {
        return None;
    }
    // SAFETY: `st` выставлен из аргумента efi_main и валиден, пока boot services
    // активны; после ExitBootServices указатель обнуляется в `disable`.
    let out = unsafe { (*st).con_out };
    if out.is_null() { None } else { Some(out) }
}

/// Устанавливает атрибут цвета (EFI_TEXT_ATTR).
pub fn set_color(attr: usize) {
    if let Some(out) = con_out() {
        // SAFETY: `out` — действующий протокол консоли из системной таблицы.
        unsafe {
            ((*out).set_attribute)(out, attr);
        }
    }
}

/// Очищает экран.
pub fn clear() {
    if let Some(out) = con_out() {
        // SAFETY: `out` — действующий протокол консоли из системной таблицы.
        unsafe {
            ((*out).clear_screen)(out);
        }
    }
}

/// Писатель, конвертирующий UTF-8 в UCS-2 порциями.
pub struct ConOut;

impl ConOut {
    fn flush(out: *mut EfiSimpleTextOutputProtocol, buf: &mut [u16; 129], len: &mut usize) {
        buf[*len] = 0;
        // SAFETY: буфер завершён нулём, `out` — действующий протокол консоли.
        unsafe {
            ((*out).output_string)(out, buf.as_ptr());
        }
        *len = 0;
    }
}

impl Write for ConOut {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Some(out) = con_out() else { return Ok(()) };
        let mut buf = [0u16; 129];
        let mut len = 0usize;
        for ch in s.chars() {
            if ch == '\n' {
                if len + 2 > 128 {
                    Self::flush(out, &mut buf, &mut len);
                }
                buf[len] = u16::from(b'\r');
                buf[len + 1] = u16::from(b'\n');
                len += 2;
            } else {
                let mut units = [0u16; 2];
                for &unit in ch.encode_utf16(&mut units).iter() {
                    if len + 1 > 128 {
                        Self::flush(out, &mut buf, &mut len);
                    }
                    buf[len] = unit;
                    len += 1;
                }
            }
        }
        if len > 0 {
            Self::flush(out, &mut buf, &mut len);
        }
        Ok(())
    }
}

/// Форматированный вывод (используется макросами).
pub fn print_fmt(args: fmt::Arguments) {
    let _ = ConOut.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::con::print_fmt(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::con::print_fmt(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Выводит строку UCS-2, завершённую нулём (например, имя производителя прошивки).
pub fn print_ucs2(ptr: *const u16) {
    if ptr.is_null() {
        return;
    }
    let mut chars = [0u8; 64];
    let mut n = 0;
    // SAFETY: прошивка гарантирует, что строка завершена нулём; читаем не более 63 символов.
    unsafe {
        while n < 63 {
            let c = *ptr.add(n);
            if c == 0 {
                break;
            }
            chars[n] = if c < 0x80 { c as u8 } else { b'?' };
            n += 1;
        }
    }
    if let Ok(s) = core::str::from_utf8(&chars[..n]) {
        print!("{}", s);
    }
}
