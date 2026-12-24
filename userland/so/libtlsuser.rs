//! libtlsuser.so — стенд WP11.1.3: `PT_TLS` в модели global-dynamic
//! (модель по умолчанию для `.so`): доступ идёт через `__tls_get_addr` с
//! парой `R_X86_64_DTPMOD64`/`R_X86_64_DTPOFF64` в GOT. Зависит от
//! `libtls.so` (`DT_NEEDED`): своя переменная — пара с символом 0, чужая
//! экспортированная `TLS_VAL` — пара с символом зависимости.
#![feature(thread_local)]
#![no_std]

/// Своя `.tdata`-переменная: каждый поток стартует с 7.
#[thread_local]
static mut OWN: u64 = 7;

/// Своя `.tbss`-переменная: каждый поток стартует с нуля.
#[thread_local]
static mut OWN_ZERO: u64 = 0;

unsafe extern "C" {
    /// Экспорт `libtls.so`: та же переменная, что видит `tls_get`.
    #[thread_local]
    static mut TLS_VAL: u64;
}

/// Увеличивает свою переменную текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_own_inc() -> u64 {
    // SAFETY: OWN — переменная текущего потока.
    unsafe {
        OWN += 1;
        OWN
    }
}

/// Значение своей переменной текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_own_get() -> u64 {
    // SAFETY: см. tlsuser_own_inc.
    unsafe { OWN }
}

/// Значение своей `.tbss`-переменной текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_zero() -> u64 {
    // SAFETY: см. tlsuser_own_inc.
    unsafe { OWN_ZERO }
}

/// Пишет свою `.tbss`-переменную текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_set_zero(value: u64) {
    // SAFETY: см. tlsuser_own_inc.
    unsafe { OWN_ZERO = value };
}

/// `TLS_VAL` зависимости в текущем потоке (global-dynamic по чужому символу).
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_ext_get() -> u64 {
    // SAFETY: DT_NEEDED гарантирует загрузку libtls.so и назначение её
    // модуля до конструкторов и вызовов; адрес даёт __tls_get_addr ядра.
    unsafe { TLS_VAL }
}

/// Прибавляет к `TLS_VAL` зависимости в текущем потоке.
#[unsafe(no_mangle)]
pub extern "C" fn tlsuser_ext_add(value: u64) -> u64 {
    // SAFETY: см. tlsuser_ext_get.
    unsafe {
        TLS_VAL += value;
        TLS_VAL
    }
}
