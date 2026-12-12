//! lpfix.ko — «горячее исправление» для WP3.2: модуль поставляет новую
//! версию функции ядра `lp_demo_answer`, а `livepatch apply` переключает на неё
//! вызовы без перезагрузки. Модуль лежит далеко от `.text` ядра (вне ±2 ГиБ),
//! поэтому переход идёт через thunk в ядре. Пока патч активен, модуль закреплён
//! и `rmmod` отвечает EBUSY.
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "lpfix.ko: hotfix for lp_demo_answer ready (lp_demo_answer_v2: 3x)";
    // SAFETY: экспорт ядра; строка в образе модуля.
    unsafe { cos_log(text.as_ptr(), text.len()) };
    0
}

/// Новая версия `lp_demo_answer(x)`: 3x (для x = 20 → 60). ABI совпадает с оригиналом.
#[unsafe(no_mangle)]
pub extern "C" fn lp_demo_answer_v2(x: u64) -> u64 {
    x.wrapping_mul(3)
}

/// WP9.1: замена `mouse::sensitivity() -> u32` (та же сигнатура `extern "C"`):
/// смоук патчит функцию вне демо-цели и проверяет вывод `mouse` (250%).
#[unsafe(no_mangle)]
pub extern "C" fn lp_mouse_sensitivity_v2() -> u32 {
    250
}
