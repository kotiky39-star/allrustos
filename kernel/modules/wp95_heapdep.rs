//! wp95_heapdep.ko — негативный тест границы WP9.5/WP9.4: зависит от
//! heap-модуля wp94_leakcheck.ko (DT_NEEDED). Контракт WP9.4 запрещает
//! закрепление heap-модулей, поэтому insmod обязан отказать (EPERM) и
//! init никогда не выполняется — сигнатура импорта здесь намеренно
//! упрощена до одного слова, вызов недостижим.
#![no_std]

unsafe extern "C" {
    /// Экспорт wp94_leakcheck.ko; реально не вызывается (см. выше).
    fn cos_module_call_heap_v1(scope_word: u64) -> u64;
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    // SAFETY: недостижимо при корректном ядре (отказ до компоновки);
    // ссылка нужна линкеру, чтобы записать DT_NEEDED.
    unsafe { cos_module_call_heap_v1(0) as i32 }
}
