//! WP4.7: единый реестр самотестов подсистем ядра.
//! Shell-команда `ktest [имя|all]` вызывает тесты по имени и печатает
//! `ktest: N/N OK` (или `ktest: N/N, FAIL: <имя>` при ошибке).

use alloc::string::{String, ToString};

/// Результат одного самотеста.
type TestResult = Result<String, String>;

/// Сигнатура самотеста: `Ok(сообщение)` или `Err(причина)`.
type TestFn = fn() -> TestResult;

struct TestEntry {
    name: &'static str,
    run: TestFn,
}

/// Все самотесты подсистем, доступные через `ktest`.
static TESTS: &[TestEntry] = &[
    TestEntry { name: "sync",     run: wrap_sync },
    TestEntry { name: "window",   run: wrap_window },
    TestEntry { name: "input",    run: wrap_input },
    TestEntry { name: "heap",     run: wrap_heap },
    TestEntry { name: "gfx",      run: wrap_gfx },
    TestEntry { name: "gfxr",     run: wrap_gfx_rounded },
    TestEntry { name: "gfxs",     run: wrap_gfx_shadow },
    TestEntry { name: "theme",    run: wrap_theme },
    TestEntry { name: "wallpaper",run: wrap_wallpaper },
    TestEntry { name: "font",     run: wrap_font },
    TestEntry { name: "msi",      run: wrap_msi },
    TestEntry { name: "pci",      run: wrap_pci },
    TestEntry { name: "tlb",      run: wrap_tlb },
    TestEntry { name: "tlbsync",  run: wrap_tlb_sync },
    TestEntry { name: "livepatch",run: wrap_livepatch },
];

// У ядра нет хостового тестового запуска. Проверяем реестр при каждой сборке:
// он не пуст, и каждое имя однозначно выбирает один самотест.
const _: () = {
    assert!(!TESTS.is_empty());
    let mut i = 0;
    while i < TESTS.len() {
        let a = TESTS[i].name.as_bytes();
        let mut j = 0;
        while j < i {
            let b = TESTS[j].name.as_bytes();
            if a.len() == b.len() {
                let mut k = 0;
                while k < a.len() && a[k] == b[k] {
                    k += 1;
                }
                assert!(k < a.len(), "повтор имени самотеста ядра");
            }
            j += 1;
        }
        i += 1;
    }
};

// ── обёртки на одинаковую сигнатуру (разные самотесты возвращают разные типы) ──

fn wrap_sync() -> TestResult {
    crate::sync::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_window() -> TestResult {
    crate::window::self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
}
fn wrap_input() -> TestResult {
    crate::keyboard::self_test().map_err(|s| s.to_string())?;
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
fn wrap_font() -> TestResult {
    crate::font::self_test().map_err(|s| s.to_string())?;
    crate::desktop::title_font_self_test().map_err(|s| s.to_string())?;
    Ok("Console and Onest glyph banks passed".to_string())
}

fn wrap_wallpaper() -> TestResult {
    crate::desktop::wallpaper_self_test().map(|s| s.to_string()).map_err(|e| e.to_string())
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

/// Запуск всех самотестов. Возвращает (пройдено, всего, имя упавшего теста или None).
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

/// Запуск одного самотеста по имени.
pub fn run_one(name: &str) -> Option<TestResult> {
    #[cfg(feature = "wp116-nvme-prp2-test")]
    if name == nvme_prp2::TEST_NAME {
        return Some(nvme_prp2::run());
    }
    TESTS.iter().find(|t| t.name == name).map(|t| (t.run)())
}

#[cfg(feature = "wp116-nvme-prp2-test")]
mod nvme_prp2;
