//! WP9.3.4: автомат состояний live-патча одной цели — единственное
//! место, где решено, какие переходы разрешены, а какие честно
//! отклоняются и с каким errno. Ядро (`kernel::livepatch`) хранит
//! данные патча (pin, thunk, блокеры drain), но решение «можно /
//! нельзя и почему» берёт отсюда; хост-тесты ниже фиксируют таблицу
//! переходов целиком.
//!
//! Модель (а) drain (WP9.3.3): `Active` — вход цели прыгает в замену,
//! модуль закреплён. `Draining` — вход уже возвращён в NOP (новые
//! вызовы идут в старую версию), но pin модуля и thunk удерживаются,
//! пока сканер стеков показывает задачи внутри образа модуля.
//! `Absent` — патча нет, цель можно патчить снова.
//!
//! Граница модели: новые вызовы переключаются мгновенно в обе
//! стороны, уже вошедшие задачи заканчивают ту версию, в которую
//! вошли; состояние между версиями не мигрирует (не полный kpatch).

use crate::sys::errno;

/// Фаза патча одной цели.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchPhase {
    /// Патча нет (никогда не применялся либо drain завершён).
    Absent,
    /// Патч активен: вход цели — `jmp` в замену, модуль закреплён.
    Active,
    /// Откат выполнен, вход — NOP, но pin/thunk удерживаются до
    /// чистого скана стеков (модуль выгрузить нельзя).
    Draining,
}

/// Событие, меняющее фазу.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchEvent {
    /// `livepatch apply` на эту цель.
    Apply,
    /// `livepatch revert` этой цели. Встроенная замена (`module:
    /// false`) снимается сразу; модульная уходит в drain.
    Revert { module: bool },
    /// Проход сканера стеков при drain: есть ли ещё задачи внутри
    /// образа модуля/thunk.
    DrainScan { blocked: bool },
}

/// Итог перехода: новая фаза либо честный отказ с errno и причиной.
/// Причина — статическая часть пояснения; ядро добавляет имя цели и
/// список блокеров.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transition {
    To(PatchPhase),
    Refuse { code: i64, reason: &'static str },
}

/// Таблица переходов автомата. Любая пара (фаза, событие), не
/// перечисленная как разрешённая, — отказ, а не молчаливое «как
/// получится»: повторный apply во время drain — EBUSY (цель занята
/// незавершённым откатом, а не «уже существует»), повторный revert
/// во время drain — EBUSY с указанием состояния.
pub fn transition(phase: PatchPhase, event: PatchEvent) -> Transition {
    use PatchEvent as E;
    use PatchPhase as P;
    match (phase, event) {
        (P::Absent, E::Apply) => Transition::To(P::Active),
        (P::Active, E::Apply) => Transition::Refuse {
            code: errno::EEXIST,
            reason: "is already patched",
        },
        (P::Draining, E::Apply) => Transition::Refuse {
            code: errno::EBUSY,
            reason: "is draining after revert; apply again after drain completes",
        },
        (P::Absent, E::Revert { .. }) => Transition::Refuse {
            code: errno::ENOENT,
            reason: "is not patched",
        },
        (P::Active, E::Revert { module: true }) => Transition::To(P::Draining),
        (P::Active, E::Revert { module: false }) => Transition::To(P::Absent),
        (P::Draining, E::Revert { .. }) => Transition::Refuse {
            code: errno::EBUSY,
            reason: "is already reverted and draining",
        },
        (P::Draining, E::DrainScan { blocked: true }) => Transition::To(P::Draining),
        (P::Draining, E::DrainScan { blocked: false }) => Transition::To(P::Absent),
        // Скан drain вне drain — ошибка вызывающего, не состояние
        // системы: честный отказ вместо тихого «чисто».
        (P::Absent | P::Active, E::DrainScan { .. }) => Transition::Refuse {
            code: errno::EINVAL,
            reason: "has no drain in progress",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::PatchEvent as E;
    use super::PatchPhase as P;
    use super::{Transition, transition};
    use crate::sys::errno;

    #[test]
    fn apply_only_from_absent() {
        assert_eq!(transition(P::Absent, E::Apply), Transition::To(P::Active));
        assert_eq!(
            transition(P::Active, E::Apply),
            Transition::Refuse { code: errno::EEXIST, reason: "is already patched" }
        );
    }

    #[test]
    fn apply_during_drain_is_ebusy_with_reason() {
        // WP9.3.4, случай 1: не EEXIST «уже есть», а EBUSY — цель
        // занята незавершённым откатом, повтор возможен после drain.
        match transition(P::Draining, E::Apply) {
            Transition::Refuse { code, reason } => {
                assert_eq!(code, errno::EBUSY);
                assert!(reason.contains("draining"), "reason: {reason}");
            }
            other => panic!("apply during drain must refuse, got {other:?}"),
        }
    }

    #[test]
    fn revert_paths() {
        assert_eq!(
            transition(P::Active, E::Revert { module: true }),
            Transition::To(P::Draining)
        );
        assert_eq!(
            transition(P::Active, E::Revert { module: false }),
            Transition::To(P::Absent)
        );
        assert_eq!(
            transition(P::Absent, E::Revert { module: true }),
            Transition::Refuse { code: errno::ENOENT, reason: "is not patched" }
        );
    }

    #[test]
    fn revert_during_drain_is_ebusy_with_status() {
        // WP9.3.4, случай 2: повторный revert не «успешен» и не
        // ENOENT — патч существует, но уже откачен и ждёт drain.
        match transition(P::Draining, E::Revert { module: true }) {
            Transition::Refuse { code, reason } => {
                assert_eq!(code, errno::EBUSY);
                assert!(reason.contains("already reverted and draining"), "reason: {reason}");
            }
            other => panic!("revert during drain must refuse, got {other:?}"),
        }
    }

    #[test]
    fn drain_scan_completes_only_when_clean() {
        assert_eq!(
            transition(P::Draining, E::DrainScan { blocked: true }),
            Transition::To(P::Draining)
        );
        assert_eq!(
            transition(P::Draining, E::DrainScan { blocked: false }),
            Transition::To(P::Absent)
        );
    }

    #[test]
    fn drain_scan_outside_drain_refuses() {
        for phase in [P::Absent, P::Active] {
            match transition(phase, E::DrainScan { blocked: false }) {
                Transition::Refuse { code, .. } => assert_eq!(code, errno::EINVAL),
                other => panic!("drain scan in {phase:?} must refuse, got {other:?}"),
            }
        }
    }

    #[test]
    fn full_lifecycle_module_patch() {
        // apply → revert → (блокер держит) → чисто → снова apply.
        let mut phase = P::Absent;
        for (event, want) in [
            (E::Apply, P::Active),
            (E::Revert { module: true }, P::Draining),
            (E::DrainScan { blocked: true }, P::Draining),
            (E::DrainScan { blocked: false }, P::Absent),
            (E::Apply, P::Active),
        ] {
            match transition(phase, event) {
                Transition::To(next) => {
                    assert_eq!(next, want);
                    phase = next;
                }
                other => panic!("{phase:?} + {event:?} must allow, got {other:?}"),
            }
        }
    }

    #[test]
    fn drain_busy_regression_sequence() {
        // Регрессия гостевого флака drain/BUSY (реестр 15.5/9): пока
        // блокер держит drain, повторные apply/revert обязаны стабильно
        // давать EBUSY и не двигать фазу; после чистого скана apply
        // снова разрешён. Воспроизводимо на хосте без QEMU/таймингов.
        let mut phase = P::Absent;
        let step = |phase: P, event: E| match transition(phase, event) {
            Transition::To(next) => next,
            Transition::Refuse { code, reason } => {
                panic!("{phase:?} + {event:?} refused {code}: {reason}")
            }
        };
        phase = step(phase, E::Apply);
        phase = step(phase, E::Revert { module: true });
        assert_eq!(phase, P::Draining);
        for _ in 0..3 {
            for event in [E::Apply, E::Revert { module: true }, E::Revert { module: false }] {
                match transition(phase, event) {
                    Transition::Refuse { code, .. } => assert_eq!(code, errno::EBUSY),
                    other => panic!("draining + {event:?} must be EBUSY, got {other:?}"),
                }
            }
            phase = step(phase, E::DrainScan { blocked: true });
            assert_eq!(phase, P::Draining);
        }
        phase = step(phase, E::DrainScan { blocked: false });
        assert_eq!(phase, P::Absent);
        assert_eq!(step(phase, E::Apply), P::Active);
    }
}
