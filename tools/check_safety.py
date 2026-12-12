#!/usr/bin/env python3
"""WP4.9: механическая проверка INV-10 — у каждого `unsafe` есть обоснование.

Запуск: check_safety.py [каталог ...]   (по умолчанию — все исходники проекта)

Проверяются три формы, названные в INV-10: `unsafe {`, `unsafe fn`,
`unsafe impl`. Для блока `unsafe {` обоснованием считается комментарий
`// SAFETY:` в непосредственно предшествующем блоке комментариев; для
`unsafe fn`/`unsafe impl` — `// SAFETY:` там же или раздел `/// # Safety`
в документационном комментарии над элементом.

`unsafe extern "C" { ... }` (объявления внешних функций) и атрибуты вида
`unsafe(naked)`/`unsafe(opaque)` не проверяются: они ничего не выполняют,
безопасность места вызова обосновывается у самого вызова.

Кодовые строки берутся без хвостовых комментариев, поэтому закомментированный
пример не создаёт ложного места проверки. Только стандартная библиотека Python.
"""
import os
import re
import sys

# Формы unsafe из INV-10.
SITE = re.compile(r"\bunsafe\s*\{|\bunsafe\s+fn\b|\bunsafe\s+impl\b")
DEFAULT_ROOTS = ["kernel", "abi", "fat", "userland", "uefi-stub", "tools"]
SKIP_DIRS = {"target", "build", "dist", "backups", ".git", "__pycache__", "node_modules"}
DOC_SAFETY_SECTION = "/// # Safety"


def sources(roots):
    for root in roots:
        if os.path.isfile(root):
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                if name.endswith(".rs"):
                    yield os.path.join(dirpath, name)


def justified(lines, index):
    """True, если над строкой `index` (0-based) есть `SAFETY:` или `# Safety`."""
    i = index - 1
    while i >= 0:
        text = lines[i].strip()
        if not text:
            i -= 1
            continue
        # Атрибуты и doc-строки не прерывают блок комментариев над элементом.
        if text.startswith("#[") or text.startswith("#!["):
            i -= 1
            continue
        if text.startswith("//"):
            if "SAFETY:" in text:
                return True
            if text.startswith("/// # Safety"):
                return True
            i -= 1
            continue
        return False
    return False


def check_file(path):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    total, missing = 0, []
    for number, line in enumerate(lines):
        if not SITE.search(line.split("//")[0]):
            continue
        total += 1
        if not justified(lines, number):
            missing.append((number + 1, line.strip()))
    return total, missing


def main():
    roots = sys.argv[1:] or DEFAULT_ROOTS
    total = 0
    report = []
    for path in sources(roots):
        count, missing = check_file(path)
        total += count
        for line, text in missing:
            report.append(f"{path}:{line}: {text[:88]}")
    for item in report:
        print(f"[FAIL] check_safety: {item}")
    if report:
        print(f"check_safety: {len(report)} of {total} unsafe site(s) without `// SAFETY:` (INV-10)")
        return 1
    print(f"check_safety: {total} unsafe sites, every one has `// SAFETY:` or `# Safety`")
    return 0


if __name__ == "__main__":
    sys.exit(main())
