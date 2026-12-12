## Известные ограничения

- SMP: AP запускаются по INIT-SIPI-SIPI через ICR и исполняют задачи (per-CPU runqueue,
  задачи не мигрируют между CPU). Проверено на 2 и 4 CPU (`make test SMP=4`).
- Блокировки: `SpinLock` — ticket-замок (FIFO) с запретом прерываний на время владения.
- Нет вытеснения FPU/SSE-состояния: ядро, программы, `.so` и модули собираются как soft-float.
- fork копирует память целиком (без copy-on-write). `mmap` с `MAP_SHARED` копирует файл
  и не пишет изменения обратно.
- Динамическая компоновка (`load_so`/`dlsym`): без DT_NEEDED, DT_INIT и TLS; нужен DT_HASH.
- Модули ядра (`insmod`) — доверенный код в кольце 0; live patching — только функции
  с 5-байтовым NOP на входе (`#[patchable_function_entry]`), ABI замены не проверяется.
- Crash dump: стек, код у RIP и хвост журнала (64 КиБ), а не вся память; остановка других
  CPU при панике — фиксированный IPI, не NMI.
- Диск: AHCI (SATA) или ATA PIO, без NVMe и virtio; команды по одному сектору, опросом.
- Сеть: E1000, ARP/IPv4/ICMP/UDP; TCP нет.
- FAT: короткие имена создаются по схеме `NAME~N`; метки времени из RTC без часового пояса.
- Оболочка: нет конвейеров (`|`); перенаправление `>`/`>>` работает только для встроенных команд.
- Шрифт содержит только ASCII 32..126 (остальные символы отображаются рамкой).

# COS — операционная система для x86_64 на Rust, написанная с нуля

UEFI-загрузчик, ядро в верхней половине адресного пространства, вытесняющая многозадачность,
системные вызовы, собственный драйвер FAT16/FAT32 поверх ATA PIO, оболочка, ELF-программы в ring 3
и графическая оболочка: окна, композитор, панель задач, меню, иконки рабочего стола, рантайм-тема.
Внешних крейтов нет: только `core` и `alloc` из поставки Rust. Все `unsafe`-блоки снабжены комментарием `// SAFETY:`.

## Архитектура

| Компонент | Что делает |
|---|---|
| `uefi-stub` | UEFI-приложение `BOOTX64.EFI`. Вручную описанные `repr(C)`-структуры UEFI 2.10 (System/Boot/Runtime Services, GOP, Block I/O, Simple FS, File, Loaded Image). Выбирает режим GOP (1024x768), читает `\kernel.elf`, загружает сегменты ELF, строит временные таблицы страниц (identity + HHDM + ядро), `GetMemoryMap` → `ExitBootServices`, прыгает в ядро с `BootInfo` |
| `abi` | Общие контракты: `BootInfo`, разбор ELF64, номера системных вызовов (30), флаги, errno, виды событий окна |
| `kernel` | GDT/TSS (IST для #DF/NMI/#MC), IDT с 256 asm-заглушками, разбор исключений (CR2, регистры, backtrace), per-CPU через GS; bitmap-аллокатор фреймов, собственный PML4 с HHDM и W^X, куча (bump → free-list с realloc и выравниванием), стеки с guard-страницами; ACPI (MADT, FADT, `_S5_`), PIC + LAPIC (таймер откалиброван по PIT ch2), IOAPIC маскирован; PS/2-клавиатура IRQ1 и мышь IRQ12 (IntelliMouse, колесо), COM1, RTC; ATA PIO (LBA28/48); планировщик (round-robin, кванты 30 мс при 100 Гц); процессы (ELF, argv, fork, exec, wait, kill, Ctrl+C); 30 системных вызовов `int 0x80` с проверкой указателей пользователя; VFS + tty; оболочка (PID 1) |
| GUI (в ядре) | `window` (реестр окон, z-порядок, hit-test, события), `compositor` (единственный владелец фреймбуфера после хэндовера; частичная пересборка + dirty-rect + окклюзия; курсор-overlay), `desktop` (обои, панель задач, меню, контекстные меню, заголовки), `icons`/`deskicons` (иконки 16x16 и сетка иконок рабочего стола), `theme` (рантайм-палитра), `clipboard`, `console` (окно-консоль со scrollback), `input` (inputd: drag/resize/меню/колесо) |
| `fat` | Драйвер FAT16/FAT32 (`no_std` + `alloc`): MBR и «суперфлоппи», длинные имена (LFN) на чтение и запись, создание/удаление файлов и каталогов, FSInfo, кэш метаданных |
| `userland` | Рантайм ring 3 (syscalls, `print!`, argv, panic) и программы: `hello`, `greet`, `spin`, `fault`, `filetest`, `guidemo`, `eventdemo`, `paint`, `notes`, `sysinfo`, `files`, `settings` |
| `tools/mkimage` | Host-утилита: копирует файлы в FAT-образ тем же драйвером `fat`, что и ядро |
| `tools/smoketest.py` | Автопрогон `make test`: загрузка, команды shell, ring 3, снимок экрана |

Раскладка памяти: ядро `0xFFFFFFFF80000000`, HHDM `0xFFFF800000000000`, куча `0xFFFFC00000000000`,
стеки ядра `0xFFFFE00000000000`. Процессы загружаются с `0x400000`, стек вниз от `0x7FFFFFFF0000`,
у каждого процесса собственный PML4.

## Графическая оболочка

- **Композитор** владеет фреймбуфером после хэндовера; backbuffer/обои/панель — локальные поверхности
  задачи. Кадр пересобирается при изменении генерации реестра/темы/иконок или тике часов; частичная
  пересборка blit'ит только изменившиеся окна и перекрывающие их верхние (dirty-rect + окклюзия),
  поэтому рисование в окне не роняет PS/2. Курсор рисуется overlay-патчем на 100 Гц независимо от кадров.
- **Окна**: заголовок 24 px с кнопками ─ □ ×, грип resize в нижнем правом углу, outline-resize (контур
  будущего размера во время тяги, коммит по отпусканию), drag за заголовок, minimize/maximize/restore,
  двойной клик по заголовку = maximize, Alt+Tab = цикл фокуса, правый клик = контекстное меню
  (окно: Minimize/Maximize/Close; рабочий стол: New Folder/Paste/Settings/Sysinfo; иконка: Open/Delete).
- **Панель задач** 48 px: кнопка «пуск» (знак COS), кнопки окон 160x32, трей (диск/динамик), часы.
  Меню «пуск»: notes, files, paint, sysinfo, settings, shutdown.
- **Иконки рабочего стола**: сетка содержимого «/», обновляется задачей `deskd` (2 с); двойной клик
  открывает каталог в `files`, `.txt` в `notes`, `.elf` запускает.
- **Консоль** — окно с заголовком; шрифт 8x16, ANSI/VT100 (16/256/24-бит цвета, курсор, очистка);
  scrollback на 256 строк (колесо листает, метка `[SCROLL]` в строке состояния, ввод возвращает к живому
  выводу); resize/maximize пересчитывает сетку без потери текста; глобальная строка состояния поверх окон.
- **Тема** — рантайм-палитра (8 цветов) с generation; меняется окном `settings` (6 пресетов) или
  командой `theme <1..6>`; композитор перерисовывает обои/панель при смене generation.
- **Clipboard** — системный буфер 64 КиБ (`SYS_CLIPBOARD_SET/GET`), используется в `notes` (Ctrl+C/V/X).

## Системные вызовы (`int 0x80`, номер в rax, аргументы rdi/rsi/rdx/r10)

```
 0 exit          1 write         2 read          3 open          4 close
 5 yield         6 fork          7 getpid        8 getppid       9 sleep
10 wait         11 uptime       12 exec         13 unlink       14 seek
15 set_tls      16 kill         17 create_window 18 window_fill 19 destroy_window
20 get_event    21 window_text  22 sysinfo      23 window_resize 24 clipboard_set
25 clipboard_get 26 readdir     27 spawn        28 settings_set 29 settings_get
```

Результат в rax; отрицательное значение = `-errno`. Указатели пользователя проверяются по таблицам
страниц текущего процесса (диапазон, бит USER, для записи — WRITABLE) до обращения.

## События окна (упакованный u64, bits 56..63 = kind)

```
1 EV_MOTION   bits 32..47 x, 16..31 y (локальные), 0..7 buttons
2 EV_BUTTON   bits 8..15 buttons, bit 0 pressed
3 EV_RESIZED  bits 32..47 w, 16..31 h
4 EV_CLOSED   окно уничтожено
5 EV_KEY      bits 0..7 ASCII, bit 8 pressed, bit 9 Ctrl, bit 10 Shift, bit 11 Alt, 16..23 scancode
6 EV_SCROLL   bits 0..7 дельта i8 (вверх положительно)
```

## Дерево проекта

```
Cargo.toml  rust-toolchain.toml  Makefile  README.md  .cargo/config.toml
abi/        src/{lib.rs, boot.rs, elf.rs, sys.rs}
uefi-stub/  src/{main.rs, efi.rs, con.rs, paging.rs}
kernel/     x86_64-cos-kernel.json  linker.ld  build.rs
            src/{main, acpi, ahci, ata, clipboard, compositor, console, crashdump, desktop,
                 window, font, framebuffer, gfx, icons, deskicons, input, theme, keyboard,
                 ld, livepatch, lkm, mouse, panic, process, rtc, scheduler, serial, shell,
                 signal, sysinfo, status, sync, syscall, time, tlb, tty, vfs, vma,
                 volatile, smp}.rs
            src/arch/{mod, cpu, exceptions, gdt, idt, pci, percpu, port, ap_trampoline}.rs
            src/interrupts/{mod, apic, msi, pic, pit}.rs
            src/memory/{mod, frame, heap, kstack, paging}.rs
            src/net/{mod, e1000, arp, ipv4, icmp, udp, socket}.rs
            modules/{hello, badimport, lpfix}.rs    (модули ядра -> /lib/modules/*.ko)
fat/        src/lib.rs
userland/   build.rs  user.ld  src/lib.rs
            src/bin/{hello, greet, spin, fault, filetest, guidemo, eventdemo,
                     paint, notes, sysinfo, files, settings, netdemo, sigtest,
                     mmaptest, dynload}.rs
            so/libdemo.rs                        (разделяемая библиотека -> /lib/libdemo.so)
tools/      mkimage/src/main.rs  smoketest.py  backup.sh
disk/       файлы, попадающие на диск (readme.txt, hello.txt, docs/...)
```

## Сборка и запуск

Toolchain задан в `rust-toolchain.toml` (`nightly-2026-11-14`, компоненты `rust-src` и `llvm-tools`,
цели `x86_64-unknown-uefi` и `x86_64-unknown-none`). Rustup устанавливает его сам при первой сборке.

```bash
# 1. Зависимости (Arch / Omarchy)
sudo pacman -S --needed rustup qemu-system-x86 edk2-ovmf dosfstools python
#    Debian/Ubuntu: sudo apt install rustup qemu-system-x86 ovmf dosfstools python3
#    Fedora:        sudo dnf install rustup qemu-system-x86 edk2-ovmf dosfstools python3

# 2. Сборка: загрузчик, ядро (build-std под свой target JSON), программы, образ build/disk.img
make

# 3. Запуск: окно QEMU, журнал COM1 в терминале
make run            # то же с ускорением: make run KVM=1
make run-nographic  # без окна: ввод и вывод через COM1 (выход: Ctrl+A, X)

# 4. Автотест: загрузка, проверки shell и ring 3, снимок экрана (перед прогоном делается бэкап)
make test           # или make test KVM=1; make test SMP=4 — проверки на 4 CPU
```

Остальные цели: `make debug` + `make gdb` (GDB через `-s -S`), `make addr2line ADDR=0x…`,
`make inspect DIR=/bin`, `make fsck`, `make snapshot` (рабочая сборка в `dist/`),
`make backup LABEL=метка`, `make image FAT=16`, `make clean`.
Путь к OVMF Makefile ищет сам; иначе `make run OVMF=/путь/OVMF.fd`.
Образ пересобирается только при изменении исходников, поэтому файлы, созданные внутри ОС,
переживают повторный `make run`.

## Что вы увидите

1. Текстовую консоль UEFI с журналом загрузчика: прошивка, загрузочный диск, режим GOP, адреса ядра,
   карта памяти, таблицы страниц.
2. Рабочий стол: обои с точечной сеткой, иконки содержимого «/», панель задач с часами и треем,
   глобальная строка состояния сверху и окно консоли с журналом инициализации `[ OK ]`.
3. Приглашение оболочки `cos:/$` с мигающим курсором. Команды для начала:
   - `help`, `ls /`, `ls /bin`, `cat /readme.txt`;
   - `write note.txt hello`, затем `cat note.txt`, `echo text > f.txt`, `rm`, `mkdir`, `cd`;
   - `notes`, `files`, `paint`, `sysinfo`, `settings` — графические приложения;
   - `hello a b`, `greet`, `filetest`, `spin 10 &`, `ps`, `kill <pid>`, `fault pf`, `demo`;
   - `screenshot shot.bmp`, `mouse 150`, `theme 2`, `meminfo`, `uptime`, `date`, `df`, `cpuinfo`,
     `colors`, `history`, `reboot`, `shutdown`.

## Управление

- **Оболочка**: ←/→, Home/End, Backspace/Delete, история ↑/↓, Tab-автодополнение, Ctrl+C/L/U/A/E;
  перенаправление вывода встроенных команд `> file` / `>> file`; фоновый запуск `&`.
- **Глобально**: Alt+Tab — цикл окон; двойной клик по заголовку — maximize; правый клик — контекстное
  меню; колесо над консолью — scrollback.
- **notes**: drag — выделение; Ctrl+A/C/V/X — выделить всё/копировать/вставить/вырезать;
  Ctrl+S/Ctrl+O — сохранить/открыть (`/docs/` по умолчанию); стрелки/Home/End/Del; колесо; Esc — выход.
- **paint**: ЛКМ-drag — рисование; 1..9 — палитра; `[` / `]` — размер кисти; C — очистить;
  Ctrl+S — сохранить `/paint.bmp`; Q/Esc — выход. Рисунок переживает resize.
- **files**: двойной клик/Enter — открыть (каталог → войти, `.txt` → notes, `.elf` → запуск);
  Backspace — вверх; колесо — прокрутка; Q/Esc — выход.
- **settings**: ↑/↓ — строка, ←/→ — изменить; 1..6 — пресет темы; клик по образцу/[-]/[+]; Q/Esc — выход.

## Известные ограничения

- SMP: прикладные процессоры (AP) запускаются по INIT-SIPI-SIPI через ICR, поднимают свой
  LAPIC, принимают IPI и участвуют в TLB shootdown. **Задач они пока не исполняют:**
  планировщик работает только на BSP (один глобальный `SCHED.current`), AP паркуются
  в `sti; hlt`. Задачи на AP — этап WP1.1f-d.
- Блокировки: `SpinLock` — ticket-замок (FIFO) с запретом прерываний на время владения;
  бюджет ожидания `SPIN_LIMIT` пока однопроцессорный.
- Нет вытеснения FPU/SSE-состояния: ядро и программы собираются как soft-float.
- fork копирует память целиком (без copy-on-write). Нет `mmap`/`brk`, кучи в userland и динамической
  линковки (только статические ET_EXEC).
- IOAPIC маскируется, IRQ ISA идут через 8259A и LINT0 (virtual wire). Нет MSI и PCI-перечисления.
- Диск: только ATA PIO на каналах IDE (машина QEMU `pc`/i440fx). AHCI, NVMe, virtio и DMA не поддерживаются.
- FAT: короткие имена создаются по схеме `NAME~N`; метки времени из RTC без часового пояса.
- Оболочка: нет конвейеров (`|`); перенаправление `>`/`>>` работает только для встроенных команд.
- Шрифт содержит только ASCII 32..126 (остальные символы отображаются рамкой).
- Тема и настройки мыши живут до ребута (не персистятся); буфер notes — 2 КиБ, холст paint — до 1024x768,
  clipboard — 64 КиБ.
- Сборка `core` через `build-std` выдаёт предупреждение future-incompat из кода самой стандартной
  библиотеки (portable-simd, `target_feature(avx2)` на soft-float цели). К коду COS оно не относится.
