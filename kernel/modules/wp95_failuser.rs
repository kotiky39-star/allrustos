//! wp95_failuser.ko — негативный тест WP9.5: зависит от wp95_base.ko
//! (DT_NEEDED), но `cos_module_init` возвращает ошибку. Откат загрузки
//! обязан снять закрепление зависимости: после отказа `rmmod wp95_base`
//! не должен давать EBUSY из-за утёкшего pin.
#![no_std]

unsafe extern "C" {
    /// Экспорт wp95_base.ko (не ядра): резолвится через зависимость.
    fn wp95_answer() -> u64;
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    // SAFETY: экспорт зависимости, закреплённой на время загрузки.
    let base = unsafe { wp95_answer() };
    if base == 90 { 7 } else { 8 }
}
