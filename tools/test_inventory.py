#!/usr/bin/env python3
"""Реестр 15.5 строка 9: честный подсчёт хост-тестов по подсистемам.

Это НЕ покрытие строк/ветвей: coverage-инструмента в проекте нет
(внешние крейты запрещены философией, llvm-cov не настроен), и выдавать
число тестов за покрытие нельзя. Скрипт считает #[test] и python
test_* по областям, показывает, что реально входит в `make unit`, и
падает, если тестовый файл молча выпал из unit без записанной причины
(так до этого среза вне unit жили 30 тестов WP8.7).

Запуск: python3 tools/test_inventory.py (входит в make unit).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Файлы, сознательно вне make unit, с причиной. Всё остальное обязано
# быть подключено: abi/fat — через cargo test, tools — поименно в Makefile.
KNOWN_OUTSIDE_UNIT = {
    "tools/test_wp124_visual.py": "нужен архив исторических кадров аргументом",
    # Rust-стенды WP8.7 компилируются и запускаются python-тестами
    # test_wp87_* из make unit, поименно в Makefile не стоят.
    "tools/wp87_boot.rs": "стенд python-тестов WP8.7 (make unit)",
    "tools/wp87_fadt.rs": "стенд python-тестов WP8.7 (make unit)",
    "tools/wp87_host.rs": "стенд python-тестов WP8.7 (make unit)",
    "tools/wp87_native_fixture.rs": "стенд python-тестов WP8.7 (make unit)",
    "tools/wp87_observer_fixture.rs": "стенд python-тестов WP8.7 (make unit)",
}


def count_rust_tests(path):
    return len(re.findall(r"#\[test\]", path.read_text(errors="replace")))


def count_py_tests(path):
    text = path.read_text(errors="replace")
    n = len(re.findall(r"^\s*def test", text, re.MULTILINE))
    return n


def area_of(rel):
    parts = rel.split("/")
    if rel.startswith("abi/src/"):
        return "abi (модули)"
    if rel.startswith("abi/tests/fuzz"):
        return "фаззинг abi"
    if rel.startswith("abi/tests/"):
        return "abi (интеграционные)"
    if rel.startswith("fat/"):
        return "fat"
    if rel.startswith("tools/") and rel.endswith(".rs"):
        return "tools rust (ядро/подсистемы)"
    if rel.startswith("tools/test_wp87"):
        return "tools python WP8.7"
    if rel.startswith("tools/"):
        return "tools python"
    return parts[0]


def main():
    makefile = (ROOT / "Makefile").read_text()
    files = []
    for pattern in ("abi/src/**/*.rs", "abi/tests/*.rs", "fat/src/**/*.rs",
                    "fat/tests/*.rs", "tools/*.rs", "tools/test_*.py"):
        files.extend(sorted(ROOT.glob(pattern)))
    rows = {}
    outside = []
    total = 0
    for path in files:
        rel = str(path.relative_to(ROOT))
        n = count_py_tests(path) if rel.endswith(".py") else count_rust_tests(path)
        if n == 0:
            # Скриптовые python-проверки без def test (assert в main):
            # считаем файл одной проверкой, честно помечая в выводе ниже.
            if rel.endswith(".py"):
                n = 1
            elif "#[path" in path.read_text(errors="replace"):
                # Тесты внутри включённого модуля ядра (gui_reaper):
                # файл — одна проверка, точное число здесь не видно.
                n = 1
            else:
                continue
        total += n
        rows[area_of(rel)] = rows.get(area_of(rel), 0) + n
        in_unit = (
            rel.startswith(("abi/", "fat/"))  # cargo test -p abi -p fat
            or path.name in makefile
            or path.stem in makefile  # python -m unittest <модуль>
        )
        if not in_unit:
            outside.append(rel)
    print("test-inventory: хост-тесты по подсистемам (не покрытие строк)")
    for area in sorted(rows):
        print(f"  {area}: {rows[area]}")
    print(f"  ИТОГО хост-тестов: {total}")
    print("  гостевые проверки: make test (TCG SMP=2 по умолчанию; TCG != KVM,")
    print("    SMP=4/KVM — отдельный утренний прогон, здесь не засчитывается)")
    unknown = [rel for rel in outside if rel not in KNOWN_OUTSIDE_UNIT]
    for rel in outside:
        reason = KNOWN_OUTSIDE_UNIT.get(rel, "ПРИЧИНА НЕ ЗАПИСАНА")
        print(f"  вне make unit: {rel} ({reason})")
    if unknown:
        print(f"test-inventory: FAIL: {len(unknown)} файлов вне make unit без причины",
              file=sys.stderr)
        return 1
    print("test-inventory: OK (все тесты в unit или с записанной причиной)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
