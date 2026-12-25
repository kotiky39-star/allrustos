//! 15.5 строка 10: набор символов ABI модулей не расползается молча.

use abi::module_abi::*;

#[test]
fn export_sets_are_disjoint_and_unique() {
    let all: Vec<&str> = KERNEL_EXPORT_NAMES
        .iter()
        .chain(RUNTIME_SYMBOL_NAMES.iter())
        .chain(HEAP_EXPORT_NAMES.iter())
        .chain(MODULE_ENTRY_NAMES.iter())
        .chain(HEAP_HOOK_NAMES.iter())
        .copied()
        .collect();
    let mut sorted = all.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len(), "duplicate name in module ABI sets: {all:?}");
}

#[test]
fn kernel_provided_is_exactly_exports_plus_canary_runtime() {
    for name in KERNEL_EXPORT_NAMES.iter().chain(RUNTIME_SYMBOL_NAMES.iter()) {
        assert!(is_kernel_provided(name), "{name}");
        assert!(!is_heap_provided(name), "{name}");
    }
    for name in HEAP_EXPORT_NAMES {
        assert!(is_heap_provided(name), "{name}");
        assert!(!is_kernel_provided(name), "{name}");
    }
    // Негативный стенд badimport.ko импортирует именно это имя: оно
    // обязано оставаться вне ABI, иначе insmod перестанет отказывать.
    assert!(!is_kernel_provided("cos_not_exported"));
    assert!(!is_heap_provided("cos_not_exported"));
    assert_eq!(MODULE_ABI_VERSION, 1);
}
