//! 15.5 строка 10: явный поддерживаемый ABI модулей ядра (`.ko`).
//!
//! Это единственный источник истины о наборе символов, которые модуль
//! вправе импортировать у ядра. Человекочитаемый контракт —
//! `docs/module-abi.md`; `tools/check_module_abi.py` (цель
//! `make check-modules`) сверяет этот файл, документ и фактические
//! неопределённые символы каждого собранного `.ko`, а ядро
//! (`kernel/src/lkm.rs`) константно сверяет свою таблицу экспортов с
//! [`KERNEL_EXPORT_NAMES`]. Добавление символа сюда без реализации в
//! ядре и строки в документе проверку не пройдёт — и наоборот.
//!
//! Граница: это НЕ драйверный ABI. Доступа к железу, IRQ, DMA, шинам и
//! сетевому стеку модулям не обещано; объём драйверного ABI и
//! автозагрузка `e1000.ko` — отдельные решения владельца, здесь не
//! предрешаются.

/// Версия ABI модулей. Меняется только при несовместимом изменении
/// набора символов или их сигнатур; добавление символа — не повод
/// (старый модуль продолжит загружаться), удаление/переименование — повод.
pub const MODULE_ABI_VERSION: u32 = 1;

/// Экспорты ядра для обычных (legacy) модулей, в порядке таблицы
/// `KERNEL_EXPORTS` ядра. Сигнатуры — в `docs/module-abi.md`.
pub const KERNEL_EXPORT_NAMES: [&str; 4] = [
    "cos_log",
    "cos_log_u64",
    "cos_uptime_ms",
    // Стенд live patch WP9.3.2: спящий внутри замены. Это тестовый
    // экспорт, а не общий сервис; в ABI он честно перечислен, потому
    // что `lpsleep.ko` его импортирует.
    "cos_lp_sleeper_wait",
];

/// Символы рантайма компилятора, а не API: модуль с
/// `-Z stack-protector=strong` импортирует их, когда хоть одна функция
/// инструментирована канарейкой (WP10.5). Загрузчик разрешает их в
/// канарейку и обработчик ядра.
pub const RUNTIME_SYMBOL_NAMES: [&str; 2] = ["__stack_chk_guard", "__stack_chk_fail"];

/// Экспорты профиля `module-heap-v1` (WP9.4, `docs/wp94-module-heap.md`):
/// доступны только модулю с heap-хуками и не смешиваются с legacy
/// импортами выше.
pub const HEAP_EXPORT_NAMES: [&str; 2] = ["cos_alloc", "cos_free"];

/// Точки входа обычного модуля: `cos_module_init` обязателен
/// (`extern "C" fn() -> i32`, 0 — успех), `cos_module_exit` необязателен
/// (`extern "C" fn()`).
pub const MODULE_ENTRY_NAMES: [&str; 2] = ["cos_module_init", "cos_module_exit"];

/// Хуки профиля `module-heap-v1` вместо обычных точек входа.
pub const HEAP_HOOK_NAMES: [&str; 3] = [
    "cos_module_init_heap_v1",
    "cos_module_call_heap_v1",
    "cos_module_exit_heap_v1",
];

/// `true`, если ядро обязано разрешить импорт `name` обычному модулю
/// без зависимостей (экспорт ядра или рантайм канарейки).
pub fn is_kernel_provided(name: &str) -> bool {
    KERNEL_EXPORT_NAMES.contains(&name) || RUNTIME_SYMBOL_NAMES.contains(&name)
}

/// `true`, если `name` — экспорт профиля `module-heap-v1`.
pub fn is_heap_provided(name: &str) -> bool {
    HEAP_EXPORT_NAMES.contains(&name)
}
