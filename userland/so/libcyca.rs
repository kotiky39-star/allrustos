//! libcyca.so — половина циклической пары WP11.1.1: DT_NEEDED `libcycb.so`,
//! а та зависит обратно от `libcyca.so`. Загрузчик обязан отказать с -ELOOP
//! до отображения страниц, а не зациклиться и не запаниковать.
#![no_std]

unsafe extern "C" {
    fn cycb_value() -> i64;
}

#[unsafe(no_mangle)]
pub extern "C" fn cyca_value() -> i64 {
    // SAFETY: вызов возможен только после успешной загрузки, которой не будет.
    unsafe { cycb_value() }.wrapping_add(1)
}
