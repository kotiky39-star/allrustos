#!/bin/bash
# Единый CI (WP4.6, усилен по независимому аудиту 2026-12-29, P1).
# Одна команда проверяет всё по DoD и находкам аудита:
#   make build, make unit, компиляция всех 5 специальных сборок WP8.7
#   (аудит нашёл, что они не компилировались, — CI обязан это ловить),
#   make test SMP=2, make test SMP=4, make ab-boot-test (A/B переключения
#   загрузчика P0), make safety.
# После специальных сборок основная пересобирается самим make test
# (цель kernel форсированная, cargo возвращает обычные фичи).
#
# Честность: каждый этап печатает PASS/FAIL/SKIP с временем; CI: OK и код 0
# только если ВСЕ этапы PASS. Пропуск по QAH_CI_SKIP="имя,имя" печатается
# как SKIP и даёт ненулевой код (SKIP не PASS, пороги не ослабляются).
# Этапы не останавливаются на первом FAIL: итоговая сводка показывает всё,
# что реально прогналось. Локальная сеть смоука: unix dgram, при запрете
# AF_UNIX SOCK_DGRAM — UDP loopback, при запрете inet sendto — TCP stream
# (tools/local_net.py, выбранный транспорт печатается в лог).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

declare -a RESULTS=()
FAILED=0
SKIPPED=0

run_stage() {
    local name="$1"; shift
    case ",${QAH_CI_SKIP:-}," in
        *",$name,"*)
            echo "[$(date -Is)] CI SKIP: $name (QAH_CI_SKIP; SKIP не PASS)"
            RESULTS+=("SKIP $name")
            SKIPPED=$((SKIPPED + 1))
            return
            ;;
    esac
    echo "[$(date -Is)] CI: $name: $*"
    local start=$SECONDS
    if "$@"; then
        echo "[$(date -Is)] CI PASS: $name ($((SECONDS - start))s)"
        RESULTS+=("PASS $name")
    else
        local rc=$?
        echo "[$(date -Is)] CI FAIL: $name (rc=$rc, $((SECONDS - start))s)"
        RESULTS+=("FAIL $name (rc=$rc)")
        FAILED=$((FAILED + 1))
    fi
}

run_stage build make build
run_stage unit make unit
for feat in wp87-exact wp87-witness wp87-rollback wp87-edge-wide wp87-edge-late; do
    run_stage "wp87-build-$feat" make kernel "KERNEL_FEATURES=$feat"
done
run_stage test-smp2 make test SMP=2
run_stage test-smp4 make test SMP=4
run_stage ab-boot-test make ab-boot-test
run_stage safety make safety

echo "=== CI summary ==="
printf '%s\n' "${RESULTS[@]}"
if [ "$FAILED" -eq 0 ] && [ "$SKIPPED" -eq 0 ]; then
    echo "CI: OK"
    exit 0
fi
echo "CI: FAIL (failed=$FAILED skipped=$SKIPPED; SKIP не PASS)"
exit 1
