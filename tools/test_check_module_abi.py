#!/usr/bin/env python3
"""15.5 строка 10: хост-тесты tools/check_module_abi.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_module_abi as abi_check


def fake_modules(table):
    abi_check.elf_dynsym = lambda path: table[Path(path).stem]
    return [f"{name}.ko" for name in table]


def expect_failure(table, sets, needle):
    try:
        abi_check.check_modules(fake_modules(table), sets)
    except SystemExit as e:
        assert needle in str(e), f"{needle!r} not in {e}"
    else:
        raise AssertionError(f"expected failure containing {needle!r}")


def main():
    sets = abi_check.abi_sets()
    abi_check.check_doc(abi_check.ROOT, sets)
    abi_check.check_kernel_sources(abi_check.ROOT, sets)

    ok = {
        "base": ({"cos_log"}, {"cos_module_init", "base_answer"}, []),
        "user": ({"cos_log", "base_answer"}, {"cos_module_init"}, ["base.ko"]),
        "badimport": ({"cos_not_exported"}, {"cos_module_init"}, []),
        "heapmod": (
            {"cos_alloc", "cos_free", "__stack_chk_guard"},
            {"cos_module_init_heap_v1", "cos_module_call_heap_v1"},
            [],
        ),
    }
    abi_check.check_modules(fake_modules(ok), sets)

    # Импорт вне ABI — отказ с именем символа.
    expect_failure(
        {"rogue": ({"cos_secret"}, {"cos_module_init"}, [])}, sets, "cos_secret"
    )
    # Негативная фикстура обязана оставаться негативной ровно на один символ.
    expect_failure(
        {"badimport": ({"cos_log"}, {"cos_module_init"}, [])}, sets, "badimport"
    )
    # Heap-импорты без хуков и смешение с legacy — отказ (контракт WP9.4).
    expect_failure(
        {"h": ({"cos_alloc"}, {"cos_module_init"}, [])}, sets, "without module-heap-v1 hooks"
    )
    expect_failure(
        {"h": ({"cos_alloc", "cos_log"}, {"cos_module_init_heap_v1"}, [])},
        sets,
        "mixes heap and legacy",
    )
    # Зависимость вне проверяемого набора — отказ, а не молчаливый пропуск.
    expect_failure(
        {"u": (set(), {"cos_module_init"}, ["ghost.ko"])}, sets, "ghost.ko"
    )
    print("check_module_abi tests OK")


if __name__ == "__main__":
    main()
