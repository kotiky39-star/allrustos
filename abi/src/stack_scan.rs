//! WP9.3.2: чистый ходок по RBP-цепочке стека задачи (live patch
//! consistency): есть ли на стеке адрес возврата в заданный диапазон
//! кода (образ модуля-замены или старая цель).
//!
//! Ядро и модули собраны с frame pointers, поэтому кадр устроен
//! стандартно: по адресу RBP лежит сохранённый RBP вызывающего, по
//! RBP+8 — адрес возврата в вызывающего. Ходок не знает, чья это
//! память: слова стека читает переданный замыканием `read`, а сам
//! ходок до каждого чтения проверяет, что адрес кадра выровнен,
//! целиком внутри границ стека `[stack_lo, stack_hi)` и строго выше
//! предыдущего кадра (стек растёт вниз, цепочка обязана монотонно
//! подниматься — цикл и спуск означают битую цепочку). Глубина
//! ограничена `max_depth`.
//!
//! Итог честно разделяет «не найдено, цепочка дочитана до конца»
//! ([`WalkOutcome::complete`]) и «не найдено, но цепочка оборвалась»:
//! оборванная цепочка (naked-функция, trap-кадр, вход из ring 3,
//! инлайн/хвостовая рекурсия, спрятавшие кадр) не доказывает, что
//! задачи нет внутри диапазона, — вызывающий обязан считать такой
//! скан неполным, а не чистым. Найденный адрес возврата — блокер
//! независимо от того, дочиталась ли цепочка дальше.

/// Итог одного прохода по цепочке.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkOutcome {
    /// Кадров прочитано (адресов возврата проверено).
    pub frames: usize,
    /// Адрес возврата попал в целевой диапазон `[target_lo, target_hi)`.
    pub found: bool,
    /// Цепочка дочитана до конца (RBP = 0 или адрес возврата 0):
    /// «не найдено» при `complete == false` ничего не доказывает.
    pub complete: bool,
}

impl WalkOutcome {
    const fn new(frames: usize, found: bool, complete: bool) -> Self {
        WalkOutcome { frames, found, complete }
    }
}

/// Адрес внутри полуоткрытого диапазона `[lo, hi)`; пустой диапазон
/// (`lo >= hi`) не содержит ничего.
pub fn in_range(addr: u64, lo: u64, hi: u64) -> bool {
    addr >= lo && addr < hi
}

/// Ищет адрес возврата в `[target_lo, target_hi)` по цепочке от
/// `start_rbp`, не выходя за границы стека `[stack_lo, stack_hi)` и
/// не глубже `max_depth` кадров. `read(addr)` возвращает слово стека
/// по выровненному адресу внутри границ (ходок гарантирует оба
/// условия до вызова) или `None`, если прочитать нельзя, — тогда
/// цепочка считается оборванной.
pub fn scan_frames(
    start_rbp: u64,
    stack_lo: u64,
    stack_hi: u64,
    target_lo: u64,
    target_hi: u64,
    max_depth: usize,
    read: &mut dyn FnMut(u64) -> Option<u64>,
) -> WalkOutcome {
    let mut rbp = start_rbp;
    let mut prev = 0u64;
    let mut frames = 0usize;
    loop {
        if rbp == 0 {
            return WalkOutcome::new(frames, false, true);
        }
        if frames >= max_depth {
            return WalkOutcome::new(frames, false, false);
        }
        // Кадр: [rbp, rbp+16) целиком внутри стека, выровнен и строго
        // выше предыдущего (иначе цикл или битая цепочка).
        let frame_ok = rbp & 7 == 0
            && rbp > prev
            && rbp >= stack_lo
            && rbp.checked_add(16).is_some_and(|end| end <= stack_hi);
        if !frame_ok {
            return WalkOutcome::new(frames, false, false);
        }
        let (Some(next), Some(ret)) = (read(rbp), read(rbp + 8)) else {
            return WalkOutcome::new(frames, false, false);
        };
        frames += 1;
        if in_range(ret, target_lo, target_hi) {
            // Блокер найден; дочитывать цепочку незачем.
            return WalkOutcome::new(frames, true, false);
        }
        if ret == 0 {
            return WalkOutcome::new(frames, false, true);
        }
        prev = rbp;
        rbp = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Фейковый стек: слова по адресам из таблицы, вне таблицы — None.
    const LO: u64 = 0x1000;
    const HI: u64 = 0x2000;
    const TLO: u64 = 0xFFFF_8000;
    const THI: u64 = 0xFFFF_9000;

    fn scan(words: &[(u64, u64)], start: u64, max_depth: usize) -> WalkOutcome {
        let mut read = |addr: u64| words.iter().find(|&&(a, _)| a == addr).map(|&(_, v)| v);
        scan_frames(start, LO, HI, TLO, THI, max_depth, &mut read)
    }

    /// Цепочка из трёх кадров: 0x1100 -> 0x1200 -> 0x1300 -> 0,
    /// адреса возврата задаются аргументами.
    fn chain(ret1: u64, ret2: u64, ret3: u64) -> [(u64, u64); 6] {
        [
            (0x1100, 0x1200),
            (0x1108, ret1),
            (0x1200, 0x1300),
            (0x1208, ret2),
            (0x1300, 0),
            (0x1308, ret3),
        ]
    }

    #[test]
    fn empty_chain_is_complete() {
        assert_eq!(scan(&[], 0, 128), WalkOutcome::new(0, false, true));
    }

    #[test]
    fn clean_chain_not_found_complete() {
        let words = chain(0x4000, 0x5000, 0x6000);
        assert_eq!(scan(&words, 0x1100, 128), WalkOutcome::new(3, false, true));
    }

    #[test]
    fn return_address_in_target_found() {
        // Средний кадр возвращает в целевой диапазон.
        let words = chain(0x4000, TLO + 0x42, 0x6000);
        assert_eq!(scan(&words, 0x1100, 128), WalkOutcome::new(2, true, false));
    }

    #[test]
    fn target_bounds_are_half_open() {
        // Нижняя граница включительно, верхняя — уже снаружи.
        assert!(scan(&chain(TLO, 0x5000, 0x6000), 0x1100, 128).found);
        let out = scan(&chain(THI, 0x5000, 0x6000), 0x1100, 128);
        assert_eq!(out, WalkOutcome::new(3, false, true));
        // Пустой диапазон не находит ничего.
        let mut read = |addr: u64| chain(TLO, 0, 0).iter().find(|&&(a, _)| a == addr).map(|&(_, v)| v);
        let out = scan_frames(0x1100, LO, HI, TLO, TLO, 128, &mut read);
        assert!(!out.found);
    }

    #[test]
    fn broken_chain_misaligned_and_unreadable() {
        // Невыровненный стартовый RBP.
        assert_eq!(scan(&chain(0x4000, 0, 0), 0x1104, 128), WalkOutcome::new(0, false, false));
        // Слово кадра не читается.
        assert_eq!(scan(&[(0x1100, 0x1200)], 0x1100, 128), WalkOutcome::new(0, false, false));
    }

    #[test]
    fn cycle_and_descent_are_broken() {
        // Кадр указывает сам на себя.
        let words = [(0x1100, 0x1100), (0x1108, 0x4000)];
        assert_eq!(scan(&words, 0x1100, 128), WalkOutcome::new(1, false, false));
        // Следующий кадр ниже предыдущего (спуск вместо подъёма).
        let words = [(0x1200, 0x1100), (0x1208, 0x4000), (0x1100, 0), (0x1108, 0x5000)];
        assert_eq!(scan(&words, 0x1200, 128), WalkOutcome::new(1, false, false));
    }

    #[test]
    fn frame_outside_stack_bounds_is_broken() {
        // Стартовый кадр ниже стека.
        assert_eq!(scan(&chain(0x4000, 0, 0), LO - 0x100, 128), WalkOutcome::new(0, false, false));
        // Кадр у самой вершины: [rbp, rbp+16) не помещается в стек.
        let words = [(HI - 8, 0), (HI, 0x4000)];
        assert_eq!(scan(&words, HI - 8, 128), WalkOutcome::new(0, false, false));
        // Цепочка уходит за вершину стека.
        let words = [(0x1100, HI), (0x1108, 0x4000)];
        assert_eq!(scan(&words, 0x1100, 128), WalkOutcome::new(1, false, false));
    }

    #[test]
    fn depth_limit_is_incomplete_not_clean() {
        let words = chain(0x4000, 0x5000, TLO + 1);
        // Цель в третьем кадре, лимит 2: не найдено, но и не чисто.
        assert_eq!(scan(&words, 0x1100, 2), WalkOutcome::new(2, false, false));
        assert!(scan(&words, 0x1100, 3).found);
    }

    #[test]
    fn zero_return_address_ends_chain() {
        let words = [(0x1100, 0x1200), (0x1108, 0)];
        assert_eq!(scan(&words, 0x1100, 128), WalkOutcome::new(1, false, true));
    }
}
