#!/usr/bin/env bash
# Бэкап проекта COS: исходники + последняя собранная сборка (если есть).
# Использование: tools/backup.sh [метка]   (или: make backup LABEL=метка)
# Результат: backups/cos-ГГГГММДД-ЧЧММСС-<метка>.tar.gz
# Откат: tar -xzf backups/<файл>.tar.gz -C <пустая папка>  (или поверх проекта)
set -euo pipefail
cd "$(dirname "$0")/.."
label="${1:-manual}"
label="${label//[^A-Za-z0-9_.-]/_}"
mkdir -p backups
name="backups/cos-$(date +%Y%m%d-%H%M%S)-${label}.tar.gz"
extra=()
[ -f build/disk.img ] && extra+=(build/disk.img)
[ -f build/kernel.elf ] && extra+=(build/kernel.elf)
tar --exclude=./target --exclude=./build --exclude=./dist --exclude=./backups --exclude=./.git \
    -czf "$name" . "${extra[@]}"
echo "backup: $name ($(du -h "$name" | cut -f1))"
