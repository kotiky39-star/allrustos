#!/usr/bin/env python3
"""WP9.2: штампует build-id ядра в `.cos_patch` модулей-патчей.

Запуск: stamp_patch.py <kernel.elf> <module.ko> [<module.ko> ...]

kernel.elf — уже после tools/kallsyms.py (в заголовке KSYMTAB2 лежат
8 байт build-id). В каждом .ko ищутся записи `.cos_patch` (магия
COSPATCH, формат abi::patch_meta) и поле build_id каждой записи
перезаписывается build-id ядра. Так поставляемый с образом патч привязан
к точной сборке; модуль без штампа (заполнитель COSBUILD) или с чужим
build-id ядро отвергает как ABI mismatch.

Штампуются копии в build/root/lib/modules (правило образа в Makefile),
исходные build/modules/*.ko остаются с заполнителем: .ko не зависит от
kernel.elf, пересборка детерминирована (штамп — функция ELF ядра).
Модуль без записей .cos_patch — ошибка: штамповать нечего, а молча
пропустить значит поставить в образ незаштампованный патч.
Только стандартная библиотека Python.
"""
import struct
import sys

MAGIC = b"COSPATCH"
VERSION = 1
RECORD_LEN = 160
BUILD_ID_OFF = 136
KSYM_MAGIC = b"KSYMTAB2"


def kernel_build_id(kernel_elf):
    data = open(kernel_elf, "rb").read()
    # Магия встречается и в коде ядра (константа сравнения), поэтому
    # заголовок опознаётся по раскладке таблицы: names_off = 32 + count*24,
    # вся таблица в пределах зарезервированных 256 КиБ (kallsyms.rs AREA).
    candidates = []
    at = 0
    while True:
        at = data.find(KSYM_MAGIC, at)
        if at < 0:
            break
        if at + 32 <= len(data):
            count, names_off, names_len = struct.unpack_from("<III", data, at + 8)
            if 0 < count < 100000 and names_off == 32 + count * 24 \
                    and 0 < names_len and names_off + names_len <= 256 * 1024:
                candidates.append(at)
        at += 1
    if len(candidates) != 1:
        sys.exit(f"stamp_patch: KSYMTAB2 header not found exactly once in {kernel_elf} "
                 "(run tools/kallsyms.py first)")
    at = candidates[0]
    return data[at + 24:at + 32]


def stamp(module_path, build_id):
    data = bytearray(open(module_path, "rb").read())
    stamped = 0
    at = 0
    while True:
        at = data.find(MAGIC, at)
        if at < 0:
            break
        if at + RECORD_LEN > len(data):
            sys.exit(f"stamp_patch: truncated .cos_patch record in {module_path}")
        version, record_len = struct.unpack_from("<II", data, at + 8)
        if version != VERSION or record_len != RECORD_LEN:
            sys.exit(f"stamp_patch: unsupported .cos_patch v{version}/{record_len} "
                     f"in {module_path}")
        data[at + BUILD_ID_OFF:at + BUILD_ID_OFF + 8] = build_id
        stamped += 1
        at += RECORD_LEN
    if stamped == 0:
        sys.exit(f"stamp_patch: no .cos_patch records in {module_path}")
    open(module_path, "wb").write(data)
    return stamped


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: stamp_patch.py <kernel.elf> <module.ko> [<module.ko> ...]")
    build_id = kernel_build_id(sys.argv[1])
    for module_path in sys.argv[2:]:
        n = stamp(module_path, build_id)
        print(f"stamp_patch: {module_path}: {n} record(s) stamped with kernel "
              f"build-id {build_id.hex()}")


if __name__ == "__main__":
    main()
