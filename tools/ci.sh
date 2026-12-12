#!/bin/bash
# CI-скрипт этапа WP4.6 (Стадия 4: качество, тесты, инструменты).
# Одна команда проверяет всё, что требует Definition of Done (§2.3):
#   make build, make unit (хост-тесты abi/fat), make test (дым QEMU),
#   make test SMP=4 (проверки на каждом AP), make safety (INV-10).
# Итог: CI: OK или ненулевой код возврата при любом FAIL.
set -euo pipefail

LABEL="${LABEL:-ci}"
BACKUP_DIR="backups"
mkdir -p "$BACKUP_DIR"

echo "[$(date -Is)] CI: start (label=$LABEL)"

echo "[$(date -Is)] CI: make build"
make build

echo "[$(date -Is)] CI: make unit (хост-тесты abi + fat)"
make unit

echo "[$(date -Is)] CI: make test (дым, SMP=2)"
make test

echo "[$(date -Is)] CI: make test SMP=4"
make test SMP=4

echo "[$(date -Is)] CI: make safety (INV-10 // SAFETY:)"
make safety

tools/backup.sh "$LABEL" >/dev/null 2>&1 || true

echo "CI: OK"
