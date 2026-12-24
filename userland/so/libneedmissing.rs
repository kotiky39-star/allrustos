//! libneedmissing.so — негативный стенд WP11.1.1: DT_NEEDED `libmissing.so`,
//! которой нет в образе (линкуется со стабом из `stub.rs`, в `/lib` стаб не
//! попадает). `load_so` обязан честно вернуть -ENOENT, не отобразив ничего.
#![no_std]

unsafe extern "C" {
    fn missing_value() -> i64;
}

/// Недостижима: библиотека не загружается без зависимости.
#[unsafe(no_mangle)]
pub extern "C" fn libneedmissing_answer() -> i64 {
    // SAFETY: вызов возможен только после успешной загрузки, которой не будет.
    unsafe { missing_value() }
}
