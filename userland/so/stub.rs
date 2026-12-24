//! Стаб только для линковки негативных стендов WP11.1.1: из него Makefile
//! делает `build/so-stub/libmissing.so` и `build/so-stub/libcyca.so`
//! (soname задаёт DT_NEEDED зависимых), в образ стабы не попадают.
#![no_std]

#[unsafe(no_mangle)]
pub extern "C" fn missing_value() -> i64 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn cyca_value() -> i64 {
    1
}
