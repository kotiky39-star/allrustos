//! libtls.so — стенд WP11.1.3: `PT_TLS` в модели initial-exec
//! (`-Z tls-model=initial-exec` в Makefile): доступ к переменным идёт через
//! GOT-слоты с релокациями `R_X86_64_TPOFF64`, которые загрузчик заполняет
//! смещением от TP. `TLS_VAL` экспортируется: её читает `libtlsuser.so`
//! (global-dynamic) и находит `dlsym` как адрес в блоке вызывающего потока.
#![feature(thread_local)]
#![no_std]

/// Инициализатор шаблона `.tdata`: каждый поток стартует с 41.
#[thread_local]
#[unsafe(no_mangle)]
pub static mut TLS_VAL: u64 = 41;

/// `.tbss`: каждый поток стартует с нуля.
#[thread_local]
static mut TLS_ZERO: u64 = 0;

/// Увеличивает `TLS_VAL` текущего потока и возвращает новое значение.
#[unsafe(no_mangle)]
pub extern "C" fn tls_inc() -> u64 {
    // SAFETY: TLS_VAL — переменная текущего потока, доступ однопоточный по построению TLS.
    unsafe {
        TLS_VAL += 1;
        TLS_VAL
    }
}

/// Значение `TLS_VAL` текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tls_get() -> u64 {
    // SAFETY: см. tls_inc.
    unsafe { TLS_VAL }
}

/// Значение `.tbss`-переменной текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tls_zero() -> u64 {
    // SAFETY: см. tls_inc.
    unsafe { TLS_ZERO }
}

/// Пишет `.tbss`-переменную текущего потока.
#[unsafe(no_mangle)]
pub extern "C" fn tls_set_zero(value: u64) {
    // SAFETY: см. tls_inc.
    unsafe { TLS_ZERO = value };
}
