//! libcycb.so — вторая половина циклической пары WP11.1.1 (см. libcyca.rs):
//! DT_NEEDED `libcyca.so` при линковке со стабом, в образе лежит настоящая
//! пара, поэтому загрузка любой из них — цикл и честный -ELOOP.
#![no_std]

unsafe extern "C" {
    fn cyca_value() -> i64;
}

#[unsafe(no_mangle)]
pub extern "C" fn cycb_value() -> i64 {
    // SAFETY: вызов возможен только после успешной загрузки, которой не будет.
    unsafe { cyca_value() }.wrapping_add(1)
}
