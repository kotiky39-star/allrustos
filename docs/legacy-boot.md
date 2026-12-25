# Legacy BIOS загрузка QAH (15.5, реестр строка 1)

Отдельный путь загрузки для совместимых x86-64 машин без UEFI. UEFI-путь
(`uefi-stub`, `\EFI\BOOT\BOOTX64.EFI` + `\kernel.elf` на ESP) не изменён;
контракт `BootInfo` (`abi::boot`) общий для обоих загрузчиков.

## Образ

`make legacy` собирает `build/legacy.img`:

| LBA | Содержимое |
|---|---|
| 0 | MBR (`boot/mbr.S`, ≤446 байт кода + таблица разделов) |
| 1..2047 | stage2 (`legacy-stub`, бинарь с VMA 0x10000) |
| 2048.. | FAT32-раздел (активный, тип 0x0C) с тем же корнем, что UEFI-образ: `kernel.elf`, `/bin`, `/lib`, … |

Ядро монтирует этот же раздел как корень: `fat` умеет MBR-разделы, выбор
диска прежний (AHCI > virtio > NVMe > ATA). Сборка образа —
`tools/mklegacy.py`; нужны host `as`/`ld`/`objcopy` (binutils).

## Цепочка загрузки

1. **MBR** (real mode): COM1 115200, проверка int 13h extensions,
   загрузка stage2 с LBA 1 по адресу 0x10000 кусками по 64 сектора,
   прыжок `0x1000:0x0000`, `DL` = загрузочный диск.
2. **stage2, real mode** (asm в `legacy-stub/src/main.rs`): проверка
   CPUID/long mode и A20; карта памяти E820 (до 128 записей); активный
   MBR-раздел; BPB строго FAT32/512; поиск `kernel.elf` в корневом
   каталоге с учётом LFN (маркер `QAH-LIVE` включает Live/RAM, как у
   UEFI); загрузка файла цепочкой кластеров через int 13h AH=42h в
   bounce-буфер 0x60000 и unreal-копия в staging 0x1000000 (предел
   файла 16 МиБ); VBE: режим 1024×768×32 LFB предпочтительно, иначе
   лучший ≤1280×1024, иначе serial-only с предупреждением; переход в
   long mode с временной identity-картой 4 ГиБ.
3. **stage2, long mode** (Rust, тот же код контракта, что UEFI stub):
   `ElfFile::parse_kernel`, план базы `abi::kaslr::plan_load_base`
   (slide 0), копирование PT_LOAD, RELATIVE-релокации; образ ядра сразу
   за staging, пул таблиц/BootInfo/карты следом; карта E820
   синтезируется в EFI-дескрипторы (usable → Conventional с вырезом
   образа и пула в LoaderData, ACPI reclaim/NVS и reserved сохраняются);
   RSDP ищется в EBDA и 0xE0000..0x100000 (ревизия ≥2 предпочтительно);
   таблицы identity+HHDM по 2 МиБ и ядро по 4 КиБ; `BootInfo` с
   флагом `BOOT_FLAG_LEGACY_BIOS` (и `BOOT_FLAG_LIVE_RAM` по маркеру),
   `efi_system_table = 0`; прыжок в `_start`, `rdi` = физический адрес
   BootInfo. Ядро пишет в журнал `boot: legacy BIOS (...)`.

## Понятные отказы

Неподдерживаемая конфигурация останавливается с `FATAL: <причина>` в
COM1 и на экране, без перезагрузки и тройного сбоя: нет CPUID/long
mode, не включается A20, нет E820, нет int 13h LBA extensions, нет
MBR-раздела, раздел не FAT32/512, нет `kernel.elf`, файл больше
16 МиБ или цепочка кластеров обрывается, мало usable RAM над 16 МиБ,
битый ELF/релокации. Отсутствие VBE LFB не фатально: предупреждение,
ядро работает только по serial, рабочего стола нет.

## Проверка

- `make run-legacy` — QEMU + SeaBIOS, окно и serial-журнал.
- `make test-legacy` — `tools/legacy_smoke.py`: загрузка до shell,
  команда shell по serial, screendump рабочего стола 1024×768, отказ
  без `kernel.elf`, отказ на CPU без long mode (`-cpu qemu32`).
- UEFI-регрессия — штатный `make test` (TCG, SMP=2).

## Честные ограничения среза

- Только FAT32-раздел MBR и только корневой каталог для `kernel.elf`;
  GPT, FAT16, El Torito/CD и загрузка по сети не поддерживаются.
- `kernel.elf` ≤16 МиБ, staging и образ требуют usable RAM над 16 МиБ
  одним непрерывным диапазоном E820.
- VBE LFB только 32 bpp direct color; без него нет рабочего стола.
- ACPI: RSDP только из EBDA/0xE0000 (SeaBIOS отдаёт ревизию 0 — ядро
  её принимает); S5/AML проверяются ядром как обычно.
- Проверено в QEMU/SeaBIOS (TCG, SMP=2, AHCI). Реальное железо, KVM и
  SMP=4 не проверялись; DONE по строке 1 не ставится.
