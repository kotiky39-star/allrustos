//! WP10.2: адресная карта ASLR для userland — окна случайных баз.
//!
//! Чистая арифметика без источника случайности: ядро (`kernel/src/aslr.rs`)
//! даёт 64-битное случайное число, здесь оно превращается в выровненную по
//! странице базу внутри окна. Окна не пересекаются и не пересекаются с
//! образом `ET_EXEC` (0x400000), поэтому коллизия между подсистемами
//! невозможна по построению; внутри окна коллизию с уже занятым диапазоном
//! обрабатывает вызывающий (повтор с новым случайным числом, затем честный
//! детерминированный поиск/отказ — см. `ld.rs`/`syscall.rs`).
//!
//! Энтропия базы — число страниц-кандидатов в окне при максимальном образе
//! (16 МиБ для PIE/`.so`, одна страница для `mmap`/стека):
//! PIE ≈ 17.8 бит, `.so` ≈ 18.0 бит, `mmap` = 18 бит, стек = 20 бит.
//! Вероятность совпадения баз двух независимых запусков — обратная величина
//! числа кандидатов: не выше ~4.4e-6 (PIE), у остальных меньше.

/// Размер страницы: все базы выравниваются по нему.
pub const PAGE: u64 = 4096;

/// Окно базы PIE-программы (`ET_DYN` в exec): [128 МиБ, 1 ГиБ).
/// Страница трамплина конструкторов лежит сразу ниже выбранной базы;
/// при базе в начале окна это 0x07FF_F000 — резерв ниже окна, там больше
/// ничего не размещается. Образ ≤16 МиБ целиком внутри окна.
pub const PIE_WINDOW: (u64, u64) = (0x0800_0000, 0x4000_0000);
/// Окно баз разделяемых библиотек: [1 ГиБ, 2 ГиБ). Ниже 2 ГиБ, как раньше:
/// программы собраны с `code-model=small`, указатели на код `.so` остаются
/// «малыми» (знаковый 32-битный диапазон от образа 0x400000).
pub const SO_WINDOW: (u64, u64) = (0x4000_0000, 0x8000_0000);
/// WP11.1.3: окно блоков TLS потоков и страницы `__tls_get_addr`:
/// [2 ГиБ, 4 ГиБ) — свободный зазор между окном `.so` и окном `mmap`.
/// Блоки выделяет ядро bump-аллокатором состояния процесса (случайности
/// нет: адрес блока не секрет, TP и так виден программе через `fs:[0]`),
/// освобождённые диапазоны переиспользуются при завершении потока.
pub const TLS_WINDOW: (u64, u64) = (0x8000_0000, 0x1_0000_0000);
/// Окно подсказки `mmap` без явного адреса: [4 ГиБ, 5 ГиБ). Явная подсказка
/// и `MAP_FIXED` не рандомизируются — адрес выбирает вызывающий.
pub const MMAP_WINDOW: (u64, u64) = (0x1_0000_0000, 0x1_4000_0000);
/// Максимальная вершина пользовательского стека (как до WP10.2).
pub const STACK_TOP_MAX: u64 = 0x0000_7FFF_FFFF_0000;
/// Число кандидатов вершины стека: 2^20 страниц = 4 ГиБ вниз от максимума.
pub const STACK_SLOTS: u64 = 1 << 20;
/// Минимальная вершина стека: `STACK_TOP_MAX - (STACK_SLOTS - 1) * PAGE`.
pub const STACK_TOP_MIN: u64 = STACK_TOP_MAX - (STACK_SLOTS - 1) * PAGE;

/// Число выровненных по странице баз, при которых образ размером `span`
/// целиком помещается в `window`; 0, если не помещается.
pub fn slot_count(window: (u64, u64), span: u64) -> u64 {
    let (start, end) = window;
    if span == 0 || end <= start || span > end - start {
        return 0;
    }
    (end - start - span) / PAGE + 1
}

/// Случайная база образа размером `span` в `window` из 64-битного `rand`.
/// `None`, если образ в окно не помещается. Модульное смещение: при 64-битном
/// `rand` и ≤2^20 кандидатов отклонение от равномерного < 2^-44.
pub fn pick_base(rand: u64, window: (u64, u64), span: u64) -> Option<u64> {
    let slots = slot_count(window, span);
    if slots == 0 {
        return None;
    }
    Some(window.0 + (rand % slots) * PAGE)
}

/// Случайная вершина стека из 64-битного `rand`: страница в
/// [`STACK_TOP_MIN`, `STACK_TOP_MAX`], ровно 20 бит энтропии.
pub fn pick_stack_top(rand: u64) -> u64 {
    STACK_TOP_MAX - (rand % STACK_SLOTS) * PAGE
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_IMAGE: u64 = 16 << 20;

    #[test]
    fn windows_are_disjoint_aligned_and_above_et_exec() {
        // ET_EXEC-образ начинается с 0x400000; резерв трамплина — страница
        // ниже начала PIE-окна. Дальше окна идут по возрастанию без зазоров
        // на пересечения: PIE < .so < mmap < стек.
        let trampoline_reserve = PIE_WINDOW.0 - PAGE;
        assert!(trampoline_reserve > 0x40_0000);
        assert_eq!(PIE_WINDOW.1, SO_WINDOW.0);
        assert_eq!(SO_WINDOW.1, TLS_WINDOW.0);
        assert_eq!(TLS_WINDOW.1, MMAP_WINDOW.0);
        assert!(MMAP_WINDOW.1 < STACK_TOP_MIN);
        for (start, end) in [PIE_WINDOW, SO_WINDOW, TLS_WINDOW, MMAP_WINDOW] {
            assert_eq!(start % PAGE, 0);
            assert_eq!(end % PAGE, 0);
            assert!(start < end);
        }
        assert_eq!(STACK_TOP_MAX % PAGE, 0);
        assert_eq!(STACK_TOP_MIN % PAGE, 0);
    }

    #[test]
    fn entropy_at_least_16_bits_for_every_base() {
        // Кандидатов при максимальном образе (PIE/.so) и одной странице
        // (mmap/стек) — не меньше 2^16, т.е. энтропия не ниже 16 бит.
        assert!(slot_count(PIE_WINDOW, MAX_IMAGE) >= 1 << 16);
        assert!(slot_count(SO_WINDOW, MAX_IMAGE) >= 1 << 16);
        assert!(slot_count(MMAP_WINDOW, PAGE) >= 1 << 16);
        assert!(STACK_SLOTS >= 1 << 16);
        // Точные числа для реестра §7.2/карточки WP10.2.
        assert_eq!(slot_count(PIE_WINDOW, MAX_IMAGE), 225_281);
        assert_eq!(slot_count(SO_WINDOW, MAX_IMAGE), 258_049);
        assert_eq!(slot_count(MMAP_WINDOW, PAGE), 262_144);
        assert_eq!(STACK_SLOTS, 1_048_576);
    }

    #[test]
    fn pick_base_stays_in_window_and_aligned() {
        for window in [PIE_WINDOW, SO_WINDOW, MMAP_WINDOW] {
            for span in [PAGE, 4 * PAGE, MAX_IMAGE] {
                if span > window.1 - window.0 {
                    continue;
                }
                for rand in [0, 1, 4095, 4096, u64::MAX, 0x9e37_79b9_7f4a_7c15] {
                    let base = pick_base(rand, window, span).expect("span fits");
                    assert_eq!(base % PAGE, 0);
                    assert!(base >= window.0 && base + span <= window.1, "{base:#x}");
                }
            }
        }
        // Края: rand=0 — начало окна, rand=slots-1 — последняя база.
        assert_eq!(pick_base(0, SO_WINDOW, PAGE), Some(SO_WINDOW.0));
        let slots = slot_count(SO_WINDOW, PAGE);
        assert_eq!(pick_base(slots - 1, SO_WINDOW, PAGE), Some(SO_WINDOW.1 - PAGE));
        // Образ больше окна — честный None, а не база вне окна.
        assert_eq!(pick_base(0, PIE_WINDOW, PIE_WINDOW.1 - PIE_WINDOW.0 + PAGE), None);
        assert_eq!(pick_base(0, PIE_WINDOW, 0), None);
    }

    #[test]
    fn pick_stack_top_range() {
        assert_eq!(pick_stack_top(0), STACK_TOP_MAX);
        assert_eq!(pick_stack_top(STACK_SLOTS - 1), STACK_TOP_MIN);
        for rand in [1, 12345, u64::MAX] {
            let top = pick_stack_top(rand);
            assert_eq!(top % PAGE, 0);
            assert!((STACK_TOP_MIN..=STACK_TOP_MAX).contains(&top));
        }
    }
}
