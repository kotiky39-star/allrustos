//! badimport.ko — негативный тест WP3.1: импортирует символ, которого нет в
//! таблице экспортов ядра. `insmod` обязан отказать ("unresolved symbol") и
//! откатить всё отображённое (страницы и таблицу PT слота).
#![no_std]

unsafe extern "C" {
    fn cos_log(ptr: *const u8, len: usize);
    fn cos_not_exported() -> u64;
}

#[unsafe(no_mangle)]
pub extern "C" fn cos_module_init() -> i32 {
    let text = "badimport.ko: init must never run";
    // SAFETY: экспорты ядра (второго не существует — загрузка до сюда не дойдёт).
    unsafe {
        cos_log(text.as_ptr(), text.len());
        cos_not_exported() as i32
    }
}
