//! Включаемый явно ABI WP9.4 для доверенных синхронных модулей (x86-64 SysV).
//!
//! Модуль объявляет три отдельные C-функции: `cos_module_init_heap_v1`
//! (Scope -> i32), `cos_module_call_heap_v1` (Scope -> u64) и
//! `cos_module_exit_heap_v1` (Scope -> ()). Scope действует только на время
//! одного вызова; сохранять его нельзя. Память остаётся за поколением
//! владельца между вызовами, пока не освобождена явно, при откате init или
//! выгрузке. IRQ, отложенная работа, DMA и live patching не поддерживаются.
//! Точный контракт — в docs/wp94-module-heap.md.

/// Непрозрачный идентификатор одного вызова. Ноль не обозначает живой вызов.
pub type Scope = u64;

/// Результат `cos_alloc`: успех — ненулевые указатель и токен.
/// Указатель доступен только по контракту доверенного синхронного модуля.
/// `cos_free` принимает токен, не указатель и не Layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModuleAllocation {
    pub pointer: *mut u8,
    pub token: u64,
}

impl ModuleAllocation {
    pub const NONE: Self = Self {
        pointer: core::ptr::null_mut(),
        token: 0,
    };
}
