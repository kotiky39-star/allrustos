#!/usr/bin/env python3
"""15.5 строка 10: проверка явного ABI модулей ядра.

Сверяет четыре источника, которые не должны расползаться молча:
  * abi/src/module_abi.rs — источник истины о наборе символов;
  * docs/module-abi.md — человекочитаемый контракт;
  * kernel/src/lkm.rs + kernel/src/lkm/heap_owner.rs — фактические
    экспорты ядра;
  * каждый собранный .ko — его неопределённые символы обязаны быть
    внутри ABI (ядро + канарейка + heap-профиль) или экспортами его
    DT_NEEDED-зависимостей. Единственное исключение — негативный стенд
    badimport.ko, который обязан импортировать ровно один символ вне
    ABI (иначе гостевой смоук отказа insmod перестанет что-то доказывать).

Запуск из Makefile (цель check-modules): аргументы — пути .ko.
"""

import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Негативные фикстуры: имя модуля -> символы вне ABI, которые он обязан
# импортировать (и никаких других вне ABI).
NEGATIVE_FIXTURES = {"badimport": {"cos_not_exported"}}


def abi_sets(root=ROOT):
    text = (root / "abi/src/module_abi.rs").read_text()
    sets = {}
    for const in (
        "KERNEL_EXPORT_NAMES",
        "RUNTIME_SYMBOL_NAMES",
        "HEAP_EXPORT_NAMES",
        "MODULE_ENTRY_NAMES",
        "HEAP_HOOK_NAMES",
    ):
        m = re.search(rf"pub const {const}[^=]*=\s*\[(.*?)\];", text, re.S)
        if not m:
            raise SystemExit(f"check_module_abi: {const} not found in abi/src/module_abi.rs")
        sets[const] = re.findall(r'"([^"]+)"', m.group(1))
    version = re.search(r"pub const MODULE_ABI_VERSION: u32 = (\d+);", text)
    if not version:
        raise SystemExit("check_module_abi: MODULE_ABI_VERSION not found")
    sets["VERSION"] = int(version.group(1))
    return sets


def check_doc(root, sets):
    doc = (root / "docs/module-abi.md").read_text()
    known = set()
    for const in (
        "KERNEL_EXPORT_NAMES",
        "RUNTIME_SYMBOL_NAMES",
        "HEAP_EXPORT_NAMES",
        "MODULE_ENTRY_NAMES",
        "HEAP_HOOK_NAMES",
    ):
        known.update(sets[const])
        for name in sets[const]:
            if f"`{name}`" not in doc:
                raise SystemExit(f"check_module_abi: {name} ({const}) is not documented in docs/module-abi.md")
    if f"версия {sets['VERSION']}" not in doc.lower():
        raise SystemExit("check_module_abi: docs/module-abi.md does not state the ABI version")
    # Документ не вправе обещать символ вне ABI: каждый упомянутый
    # `cos_*`/`__stack_chk_*` в обратных кавычках обязан быть известен.
    for name in re.findall(r"`((?:cos|__stack_chk)_[a-z0-9_]+)`", doc):
        if name not in known and name not in {"cos_not_exported"}:  # негативный пример
            raise SystemExit(f"check_module_abi: docs/module-abi.md mentions unknown symbol {name}")


def check_kernel_sources(root, sets):
    lkm = (root / "kernel/src/lkm.rs").read_text()
    m = re.search(r"pub static KERNEL_EXPORTS[^=]*=\s*\[(.*?)\n\];", lkm, re.S)
    if not m:
        raise SystemExit("check_module_abi: KERNEL_EXPORTS not found in kernel/src/lkm.rs")
    names = re.findall(r'KernelExport \{ name: "([^"]+)"', m.group(1))
    if names != sets["KERNEL_EXPORT_NAMES"]:
        raise SystemExit(
            f"check_module_abi: kernel KERNEL_EXPORTS {names} != abi KERNEL_EXPORT_NAMES {sets['KERNEL_EXPORT_NAMES']}"
        )
    heap = (root / "kernel/src/lkm/heap_owner.rs").read_text()
    m = re.search(r"pub\(super\) fn export\(name: &\[u8\]\)[^{]*\{(.*?)\n\}", heap, re.S)
    if not m:
        raise SystemExit("check_module_abi: heap export() not found in heap_owner.rs")
    heap_names = re.findall(r'b"([^"]+)"\s*=>', m.group(1))
    if sorted(heap_names) != sorted(sets["HEAP_EXPORT_NAMES"]):
        raise SystemExit(
            f"check_module_abi: heap exports {heap_names} != abi HEAP_EXPORT_NAMES {sets['HEAP_EXPORT_NAMES']}"
        )


def elf_dynsym(path):
    """(undefined, defined, needed) из .dynsym/.dynamic ELF64."""
    data = Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise SystemExit(f"check_module_abi: {path} is not ELF64 little-endian")
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        name, typ = struct.unpack_from("<II", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        link, entsize = struct.unpack_from("<I", data, off + 0x28)[0], struct.unpack_from("<Q", data, off + 0x38)[0]
        sections.append((name, typ, addr, offset, size, link, entsize))
    shstr = sections[shstrndx]
    def sec_name(sec):
        start = shstr[3] + sec[0]
        return data[start:data.index(b"\0", start)].decode()
    by_name = {sec_name(s): s for s in sections}
    dynsym, dynstr = by_name[".dynsym"], by_name[".dynstr"]
    undefined, defined = set(), set()
    count = dynsym[4] // dynsym[6]
    for i in range(count):
        off = dynsym[3] + i * dynsym[6]
        st_name, _info, _other, st_shndx = struct.unpack_from("<IBBH", data, off)
        if st_name == 0:
            continue
        start = dynstr[3] + st_name
        name = data[start:data.index(b"\0", start)].decode()
        (undefined if st_shndx == 0 else defined).add(name)
    needed = []
    dynamic = by_name.get(".dynamic")
    if dynamic:
        for i in range(dynamic[4] // 16):
            tag, val = struct.unpack_from("<qQ", data, dynamic[3] + i * 16)
            if tag == 1:  # DT_NEEDED
                start = dynstr[3] + val
                needed.append(data[start:data.index(b"\0", start)].decode())
    return undefined, defined, needed


def check_modules(paths, sets):
    modules = {}
    for path in paths:
        undefined, defined, needed = elf_dynsym(path)
        modules[Path(path).stem] = (undefined, defined, needed)
    kernel = set(sets["KERNEL_EXPORT_NAMES"]) | set(sets["RUNTIME_SYMBOL_NAMES"])
    heap = set(sets["HEAP_EXPORT_NAMES"])
    for name, (undefined, defined, needed) in sorted(modules.items()):
        dep_exports = set()
        for soname in needed:
            dep = soname.removesuffix(".ko")
            if dep not in modules:
                raise SystemExit(f"check_module_abi: {name}.ko needs {soname}, not among checked modules")
            dep_exports |= modules[dep][1]
        outside = undefined - kernel - heap - dep_exports
        expected_outside = NEGATIVE_FIXTURES.get(name, set())
        if outside != expected_outside:
            raise SystemExit(
                f"check_module_abi: {name}.ko imports outside module ABI v{sets['VERSION']}: "
                f"{sorted(outside)} (expected {sorted(expected_outside)}); "
                "add the symbol to abi/src/module_abi.rs + docs/module-abi.md or drop the import"
            )
        if name in NEGATIVE_FIXTURES:
            continue
        heap_hooks = set(sets["HEAP_HOOK_NAMES"]) & defined
        if undefined & heap and not heap_hooks:
            raise SystemExit(f"check_module_abi: {name}.ko imports heap exports without module-heap-v1 hooks")
        if undefined & heap and undefined & set(sets["KERNEL_EXPORT_NAMES"]):
            raise SystemExit(f"check_module_abi: {name}.ko mixes heap and legacy kernel imports (WP9.4 contract)")
        if not ({"cos_module_init"} & defined or heap_hooks):
            raise SystemExit(f"check_module_abi: {name}.ko exports neither cos_module_init nor heap hooks")
    return modules


def main(argv):
    paths = [a for a in argv if not a.startswith("-")]
    if not paths:
        raise SystemExit("usage: check_module_abi.py <module.ko>...")
    sets = abi_sets()
    check_doc(ROOT, sets)
    check_kernel_sources(ROOT, sets)
    modules = check_modules(paths, sets)
    print(
        f"module ABI v{sets['VERSION']} OK: {len(sets['KERNEL_EXPORT_NAMES'])} kernel exports, "
        f"{len(sets['HEAP_EXPORT_NAMES'])} heap exports, {len(modules)} modules checked"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
