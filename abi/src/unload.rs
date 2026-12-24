//! WP11.1.4: чистая логика учёта ссылок и каскадной выгрузки `.so`.
//!
//! Модель (как `dlopen`/`dlclose` в glibc, упрощённая до контрактов QAH):
//! каждая загруженная библиотека держится явными ссылками `load_so`
//! (`explicit_refs`), зависимыми библиотеками (`DT_NEEDED`: зависимая
//! держит зависимость, пока сама загружена) и закреплением главного
//! PIE-образа (`pinned`: его `dlclose` запрещён, зависимости exec держит
//! сам главный образ через свой `DT_NEEDED`). `dlclose` уменьшает только
//! явный счётчик; библиотека выгружается, когда явных ссылок нет, она не
//! закреплена и все зависимые от неё библиотеки выгружаются тем же
//! каскадом. Здесь только вычисление множества каскада — без аллокаций и
//! адресов процесса; ядро (`ld.rs`) применяет его к страницам/VMA/TLS.

/// Снимок одной библиотеки для вычисления каскада выгрузки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LibRef {
    /// Явные ссылки `load_so` (у цели `dlclose` счётчик уже уменьшен).
    pub explicit_refs: u32,
    /// Главный PIE-образ: никогда не выгружается через `dlclose`.
    pub pinned: bool,
}

/// Вычисляет множество библиотек, выгружаемых каскадом от `target` после
/// уменьшения его явного счётчика. `depends_on(lib, dep)` — библиотека
/// `lib` зависит от `dep` по `DT_NEEDED`. Результат пишется в `out`
/// (длина — как у `libs`); возвращается, выгружается ли сама цель.
/// Библиотека вне замыкания зависимостей цели в множество не попадает,
/// даже если у неё нет ссылок: её жизненный цикл не связан с этим
/// `dlclose`. Зависимость с живым зависимым вне каскада или с явной
/// ссылкой остаётся загруженной (её fini не вызываются).
pub fn unload_set(
    libs: &[LibRef],
    target: usize,
    depends_on: impl Fn(usize, usize) -> bool,
    out: &mut [bool],
) -> bool {
    debug_assert_eq!(libs.len(), out.len());
    for slot in out.iter_mut() {
        *slot = false;
    }
    let Some(target_lib) = libs.get(target) else {
        return false;
    };
    if target_lib.pinned || target_lib.explicit_refs != 0 {
        return false;
    }
    // Живой зависимый держит цель: зависимые в каскад не входят (каскад
    // идёт по зависимостям цели, цикл DT_NEEDED загрузчик отклоняет).
    if (0..libs.len()).any(|lib| lib != target && depends_on(lib, target)) {
        return false;
    }
    out[target] = true;
    // Замыкание по зависимостям: зависимость добавляется, когда все её
    // зависимые уже в множестве (или их нет), явных ссылок нет и она не
    // закреплена. Порядок fini задаёт вызывающий (обратный загрузке).
    loop {
        let mut changed = false;
        for dep in 0..libs.len() {
            if out[dep] || libs[dep].pinned || libs[dep].explicit_refs != 0 {
                continue;
            }
            // Только зависимости уже выгружаемых библиотек.
            if !(0..libs.len()).any(|lib| out[lib] && depends_on(lib, dep)) {
                continue;
            }
            // Живой зависимый вне каскада держит зависимость.
            if (0..libs.len()).any(|lib| !out[lib] && depends_on(lib, dep)) {
                continue;
            }
            out[dep] = true;
            changed = true;
        }
        if !changed {
            break;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lib(explicit_refs: u32) -> LibRef {
        LibRef { explicit_refs, pinned: false }
    }

    #[test]
    fn chain_cascades_to_dependency() {
        // liba (0) <- libb (1, цель после dlclose): выгружаются обе.
        let libs = [lib(0), lib(0)];
        let mut out = [false; 2];
        assert!(unload_set(&libs, 1, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [true, true]);
    }

    #[test]
    fn explicit_ref_and_live_dependent_hold_dependency() {
        // Явная ссылка на liba держит её при выгрузке libb.
        let libs = [lib(1), lib(0)];
        let mut out = [false; 2];
        assert!(unload_set(&libs, 1, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [false, true]);
        // Второй зависимый libc жив — liba остаётся при выгрузке libb.
        let libs = [lib(0), lib(0), lib(1)];
        let mut out = [false; 3];
        let dep = |l: usize, d: usize| d == 0 && (l == 1 || l == 2);
        assert!(unload_set(&libs, 1, dep, &mut out));
        assert_eq!(out, [false, true, false]);
    }

    #[test]
    fn remaining_refs_or_pinned_target_unload_nothing() {
        // dlclose уменьшил счётчик, но ссылка осталась — ничего не выгружается.
        let libs = [lib(0), lib(1)];
        let mut out = [true; 2];
        assert!(!unload_set(&libs, 1, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [false, false]);
        // Главный образ закреплён; зависимость exec держит его DT_NEEDED:
        // явный dlclose зависимости (счётчик уже 0) её не выгружает.
        let libs = [lib(0), LibRef { explicit_refs: 0, pinned: true }];
        let mut out = [false; 2];
        assert!(!unload_set(&libs, 1, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [false, false]);
        let mut out = [false; 2];
        assert!(!unload_set(&libs, 0, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [false, false]);
    }

    #[test]
    fn diamond_unloads_once_after_both_dependents() {
        // liba <- libb, libc; обе зависят и от libd-цели? Раскладка:
        // 0=liba, 1=libb(->0), 2=libc(->0), 3=libd(->1,2): каскад от libd
        // забирает ромб целиком.
        let libs = [lib(0), lib(0), lib(0), lib(0)];
        let dep = |l: usize, d: usize| matches!((l, d), (1, 0) | (2, 0) | (3, 1) | (3, 2));
        let mut out = [false; 4];
        assert!(unload_set(&libs, 3, dep, &mut out));
        assert_eq!(out, [true, true, true, true]);
        // Несвязанная библиотека без ссылок в каскад не попадает.
        let libs = [lib(0), lib(0), lib(0)];
        let mut out = [false; 3];
        assert!(unload_set(&libs, 1, |l, d| l == 1 && d == 0, &mut out));
        assert_eq!(out, [true, true, false]);
    }
}
