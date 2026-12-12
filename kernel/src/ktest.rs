//! WP4.7: единый реестр自我тестов подсистем ядра.
//! Shell-команда `ktest [имя|all]` вызывает тесты по имени и печатает
//! `ktest: N/N OK` (или `ktest: N/N, FAIL: <имя>` при ошибке).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Результат одного自我теста.
type TestResult = Result<String, String>;

/// Сигнатура自我теста: `Ok(сообщение)` или `Err(причина)`.
type TestFn = fn() -> TestResult;

struct TestEntry {
    name: &'static str,
    run: TestFn,
}

/// Все自我тесты подсистем, доступные через `ktest`.
static TESTS: &[TestEntry] = &[
    TestEntry { name: "sync",     run: wrap_sync },
    TestEntry { name: "window",   run: wrap_window },
    TestEntry { name: "input",    run: wrap_input },
    TestEntry { name: "heap",     run: wrap_heap },
    TestEntry { name: "gfx",      run: wrap_gfx },
    TestEntry { name: "gfxr",     run: wrap_gfx_rounded },
    TestEntry { name: "gfxs",     run: wrap_gfx_shadow },
    TestEntry { name: "theme",    run: wrap_theme },
    TestEntry { name: "msi",      run: wrap_msi },
    TestEntry { name: "pci",      run: wrap_pci },
    TestEntry { name: "tlb",      run: wrap_tlb },
    TestEntry { name: "tlbsync",  run: wrap_tlb_sync },
    TestEntry { name: "livepatch",run: wrap_livepatch },
];

// ── обёртки на одинаковую сигнатуру (разные自我тесты возвращают разные типы) ──

fn wrap_sync() -> TestResult {
    crate::sync::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_window() -> TestResult {
    crate::window::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_input() -> TestResult {
    crate::input::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_heap() -> TestResult {
    crate::memory::heap::self_test().map(|()| "heap self-test passed".to_string()).map_err(|e| e.to_string())
}
fn wrap_gfx() -> TestResult {
    crate::gfx::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_gfx_rounded() -> TestResult {
    crate::gfx::rounded_self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_gfx_shadow() -> TestResult {
    crate::gfx::shadow_self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_theme() -> TestResult {
    crate::theme::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_msi() -> TestResult {
    crate::interrupts::msi::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_pci() -> TestResult {
    crate::arch::pci::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_tlb() -> TestResult {
    crate::tlb::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_tlb_sync() -> TestResult {
    crate::tlb::self_test_sync().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_livepatch() -> TestResult {
    crate::livepatch::self_test()
}

/// Запуск всех自我тестов. Возвращает (пройдено, всего, имя упавшего теста или None).
pub fn run_all() -> (usize, usize, Option<&'static str>) {
    let mut passed = 0usize;
    for t in TESTS.iter() {
        match (t.run)() {
            Ok(_) => passed += 1,
            Err(_) => return (passed, TESTS.len(), Some(t.name)),
        }
    }
    (passed, TESTS.len(), None)
}

/// Запуск одного自我теста по имени.
pub fn run_one(name: &str) -> Option<TestResult> {
    TESTS.iter().find(|t| t.name == name).map(|t| (t.run)())
}

/// Pretty-перечисление имён тестов для справки.
#[allow(dead_code)]
pub fn names() -> Vec<&'static str> {
    TESTS.iter().map(|t| t.name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ktest_has_tests() {
        assert!(!TESTS.is_empty());
    }
    #[test]
    fn ktest_names_unique() {
        let mut names: Vec<&str> = names();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), TESTS.len());
    }
}
