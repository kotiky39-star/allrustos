"""WP15.5 «нижняя панель: закрепление» — гостевые шаги pin/unpin.

Фаза A (основной гость, после эталонов WP15.12, чтобы кадры не
сдвигались): файл /pinprobe.txt и папка /pinfolder создаются из shell,
их значки находятся дифференциально по кадрам (консоль свёрнута, сетка
deskicons 72x72 от (8,32); папка отличается от файла плотностью значка),
закрепляются пунктом «Pin to panel» контекстного меню значка, приложение
Notes — ПКМ по пункту открытого лаунчера. Хранилище /etc/pins.txt
подтверждается строками `pins: saved N` (запись + sync в госте).

Фаза B (перезапуск гостя на том же образе, как crash-фазы): загрузка
читает хранилище (`pins: loaded 3`), клики по плиткам запускают
приложение, файл и папку (`pins: launched ...`, `source=pin`), ПКМ по
плитке -> Unpin снимает все три, клик по бывшей плитке ничего не
запускает, хранилище пусто, фикстуры убраны.

Геометрия зеркалит desktop.rs на 1024x768: ядро (40,728), остров
закреплённых с x=76, плитка i — центр (102+48i,728), остров задач после
трёх плиток — плитка консоли (266,728), Notes в лаунчере (40,523),
контекстное меню 160x28 на пункт с прижимом к краям экрана.
"""
from pathlib import Path
import tempfile
import time

from shell_prompt import ROOT_PROMPT_EXPECT
from wp124_visual import capture

WIDTH, HEIGHT = 1024, 768
PARK = (60, 660)
CORE = (40, 728)
LAUNCHER_NOTES = (40, 523)
CONSOLE_MIN = (871, 61)
CONSOLE_TITLE = (300, 60)
NOTES_CLOSE = (579, 121)
FILES_CLOSE = (619, 101)
ELEVATED = (0x1C, 0x20, 0x30)
SURFACE = (0x14, 0x17, 0x22)
ACCENT = (0x4F, 0xD1, 0xB5)
NOTES_READY = "notes: drag=select, Ctrl+A/C/V/X, Ctrl+S/O, wheel, Esc quits"

STEP_PIN = "wp155 gui: pin app, file and folder to bottom panel"
STEPS = {
    STEP_PIN: "pins: pinned file/dir/app (3 total) + saved 3 + pins island frame",
}
RESTART_STEPS = {
    "wp155 gui: pins survive guest restart":
        "pins: loaded 3 from /etc/pins.txt + pins island frame after reboot",
    "wp155 gui: pinned click launches app, file and folder":
        "pins: launched app/file/dir via tile clicks, windows open and close",
    "wp155 gui: unpin removes tiles and storage":
        "pins: unpinned x3 (0 total), dead tile click launches nothing, store empty",
}


def pin_tile(i):
    return (102 + 48 * i, 728)


def console_tile(pin_count):
    # tasks_x(n) + 4 + 22; без закреплений плитка консоли — (102,728).
    if pin_count == 0:
        return (102, 728)
    return (76 + (8 + 48 * pin_count) + 12 + 26, 728)


def pixel(frame, x, y):
    i = 3 * (y * WIDTH + x)
    return tuple(frame[i:i + 3])


def rect_diff(a, b, rect):
    x, y, w, h = rect
    diff = 0
    for yy in range(y, y + h):
        row = 3 * (yy * WIDTH + x)
        diff += sum(1 for xx in range(w)
                    if a[row + 3 * xx:row + 3 * xx + 3]
                    != b[row + 3 * xx:row + 3 * xx + 3])
    return diff


def count_color(frame, rect, color):
    x, y, w, h = rect
    return sum(1 for yy in range(y, y + h) for xx in range(x, x + w)
               if pixel(frame, xx, yy) == color)


class Pointer:
    """Относительная мышь HMP с зажимом в (0,0) на старте, как WP15.4."""

    def __init__(self, machine):
        self.machine = machine
        machine.mouse_move(-1200, -900)
        self.pos = [0, 0]

    def move(self, point):
        self.machine.mouse_move(point[0] - self.pos[0], point[1] - self.pos[1])
        self.pos = [point[0], point[1]]

    def click(self, point, park=True):
        self.move(point)
        self.machine.mouse_click()
        if park:
            self.move(PARK)

    def right_click(self, point):
        self.move(point)
        self.machine.monitor("mouse_button 2")
        self.machine.monitor("mouse_button 0")
        self.move(PARK)


def wait_frame(machine, predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    frame, detail = None, "no frame"
    while time.monotonic() < deadline:
        frame = capture(machine, WIDTH, HEIGHT)
        ok, detail = predicate(frame)
        if ok:
            return frame, True, detail
        time.sleep(0.3)
    return frame, False, detail


def changed_icon_cells(baseline, frame):
    """Ячейки значков, изменившиеся против baseline, в порядке чтения.

    Новые записи корня встают перед псевдокаталогами dev/proc (vfs::list
    добавляет их в конец), поэтому изменившихся ячеек четыре: файл,
    папка и сдвинувшиеся dev/proc. Фикстуры — первые две.
    """
    cells = []
    for row in range(9):
        for col in range(14):
            x, y = 8 + 72 * col, 32 + 72 * row
            # Верх ячейки пропускаем: статус-полоса и часы живут выше y=40.
            if rect_diff(baseline, frame, (x, y + 8, 64, 52)) > 80:
                cells.append((x + 32, y + 30))
    return cells


def icon_white_px(frame, cell_center):
    """Светлые пиксели значка 16x16: папка — сплошной силуэт (~130),
    текстовый файл — контур (~64)."""
    x, y = cell_center[0] - 8, cell_center[1] - 26
    return sum(1 for yy in range(y, y + 16) for xx in range(x, x + 16)
               if sum(pixel(frame, xx, yy)) > 600)


def ctx_item_point(click_point, item_index, item_count):
    """Центр пункта контекстного меню: 160x28, прижим к краям (desktop.rs)."""
    mx = min(click_point[0], WIDTH - 160)
    my = min(click_point[1], HEIGHT - 28 * item_count)
    return (mx + 80, my + 28 * item_index + 14)


def check_guest(machine, report):
    """Фаза A: pin файла и папки из меню значков, приложения — из лаунчера."""
    evidence = Path(tempfile.mkdtemp(prefix="wp155-pinning-", dir="build")).resolve()
    ok, detail = False, ""
    pin_count = 0
    launcher_open = False
    ptr = Pointer(machine)
    try:
        # Filler-файлы занимают свободные слоты корневого каталога FAT
        # (от удалённых ранее файлов смоука): иначе фикстуры встанут в
        # середину каталога и сдвинут соседние значки, а не добавятся
        # в конец сетки, и дифференциальный поиск не сработает.
        machine.mark()
        machine.type("".join(f"echo f > /wp155f{i}.txt\n" for i in range(8)))
        if not machine.wait_for(ROOT_PROMPT_EXPECT, 15):
            raise ValueError("filler files not created")
        # Baseline стола без фикстур: консоль свёрнута, курсор в PARK.
        # deskd перечитывает корень раз в 2 с — ждём значки filler-файлов.
        ptr.click(CONSOLE_MIN)
        time.sleep(3.0)
        baseline, minimized, detail = wait_frame(
            machine,
            lambda f: (count_color(f, (200, 45, 400, 30), SURFACE) < 100,
                       f"console titlebar surface px "
                       f"{count_color(f, (200, 45, 400, 30), SURFACE)}"))
        if not minimized:
            raise ValueError(f"console did not minimize: {detail}")
        (evidence / "baseline.ppm").write_bytes(
            f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + baseline)

        ptr.click(console_tile(0))
        ptr.click(CONSOLE_TITLE)
        machine.mark()
        machine.type("echo pinprobe > /pinprobe.txt\nmkdir /pinfolder\n")
        if not machine.wait_for(ROOT_PROMPT_EXPECT, 15):
            raise ValueError("fixtures not created")

        ptr.click(CONSOLE_MIN)
        cells = []

        def fixture_cells(frame):
            nonlocal cells
            cells = changed_icon_cells(baseline, frame)
            if len(cells) not in (2, 4):
                return False, f"changed icon cells {cells}"
            file_px = icon_white_px(frame, cells[0])
            folder_px = icon_white_px(frame, cells[1])
            return (file_px < 90 and folder_px > 110,
                    f"changed {cells} file icon {file_px}px "
                    f"folder icon {folder_px}px")

        frame, found, detail = wait_frame(machine, fixture_cells, timeout=12)
        if frame is not None:
            (evidence / "fixtures.ppm").write_bytes(
                f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)
        if not found:
            raise ValueError(f"fixture icons not located: {detail}")
        file_cell, folder_cell = cells[0], cells[1]

        for cell, expect in (
            (file_cell, "pins: pinned file /pinprobe.txt (1 total)"),
            (folder_cell, "pins: pinned dir /pinfolder (2 total)"),
        ):
            ptr.right_click(cell)
            time.sleep(0.4)
            machine.mark()
            ptr.click(ctx_item_point(cell, 1, 3))  # Open / Pin to panel / Delete
            if not machine.wait_for(expect, 10):
                raise ValueError(f"missing {expect!r}")
            pin_count += 1
            saved = f"pins: saved {pin_count} to /etc/pins.txt"
            if not machine.wait_for(saved, 15):
                raise ValueError(f"missing {saved!r}")

        # Приложение: ПКМ по пункту Notes открытого лаунчера.
        ptr.click(CORE)
        launcher_open = True
        time.sleep(0.4)
        machine.mark()
        ptr.right_click(LAUNCHER_NOTES)
        launcher_open = False
        expect = "pins: pinned app /bin/notes.elf (3 total)"
        if not machine.wait_for(expect, 10):
            raise ValueError(f"missing {expect!r}")
        pin_count = 3
        if not machine.wait_for("pins: saved 3 to /etc/pins.txt", 15):
            raise ValueError("missing 'pins: saved 3 to /etc/pins.txt'")

        ptr.move(PARK)
        frame, island, detail = wait_frame(
            machine,
            lambda f: (pixel(f, 78, 728) == ELEVATED
                       and pixel(f, 242, 728) == ELEVATED
                       and rect_diff(baseline, f, (76, 704, 152, 48)) > 2000,
                       f"pins island px {pixel(f, 78, 728)} "
                       f"tasks island px {pixel(f, 242, 728)} "
                       f"panel diff {rect_diff(baseline, f, (76, 704, 152, 48))}"))
        (evidence / "pinned.ppm").write_bytes(
            f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)
        ok = island
        detail = f"file {file_cell} folder {folder_cell}; {detail}"
    except (OSError, ValueError) as exc:
        detail = str(exc)
    finally:
        # Вернуть гостя следующим шагам: лаунчер закрыт, консоль в фокусе.
        try:
            if launcher_open:
                ptr.click(PARK)
            ptr.click(console_tile(pin_count))
            ptr.click(CONSOLE_TITLE)
        except OSError:
            pass
        print(f"WP15.5 capture evidence: {evidence}")
    report(STEP_PIN, ok, detail or STEPS[STEP_PIN])


def check_restart(args, machine_cls, record, selected):
    """Фаза B: перезапуск гостя на том же образе — хранение, запуск, unpin."""
    names = list(RESTART_STEPS)
    if selected is not None and "gui" not in selected:
        for name in names:
            record(name, True, "gui", RESTART_STEPS[name], skip=True, elapsed=0.0)
        return
    done = [False] * len(names)
    details = [""] * len(names)
    machine = machine_cls(args, tempfile.mkdtemp(prefix="cos-wp155-"))
    try:
        booted = machine.wait_for(ROOT_PROMPT_EXPECT, 90)
        loaded = machine.wait_for("pins: loaded 3 from /etc/pins.txt", 15)
        ptr = Pointer(machine)
        ptr.move(PARK)
        frame, island, detail = wait_frame(
            machine,
            lambda f: (pixel(f, 78, 728) == ELEVATED
                       and pixel(f, 242, 728) == ELEVATED,
                       f"pins island px {pixel(f, 78, 728)} "
                       f"tasks island px {pixel(f, 242, 728)}"))
        done[0] = bool(booted and loaded and island)
        details[0] = f"booted={booted} loaded={loaded}; {detail}"
        if not done[0]:
            raise ValueError(details[0])

        launches = []
        # Плитки в порядке закрепления: 0 файл, 1 папка, 2 приложение.
        machine.mark()
        ptr.click(pin_tile(2))
        launches.append(
            machine.wait_for("pins: launched app /bin/notes.elf via /bin/notes.elf", 10)
            and machine.wait_for(r're:^wp116-gui: launched source=pin pid=[1-9][0-9]* '
                                 r'image="/bin/notes\.elf"$', 10)
            and machine.wait_for(NOTES_READY, 15))
        ptr.click(NOTES_CLOSE)
        launches.append(machine.wait_for("notes: done", 10))

        machine.mark()
        ptr.click(pin_tile(0))
        launches.append(
            machine.wait_for("pins: launched file /pinprobe.txt via /bin/notes.elf", 10)
            and machine.wait_for(NOTES_READY, 15))
        ptr.click(NOTES_CLOSE)
        launches.append(machine.wait_for("notes: done", 10))

        machine.mark()
        ptr.click(pin_tile(1))
        launches.append(
            machine.wait_for("pins: launched dir /pinfolder via /bin/files.elf", 10)
            and machine.wait_for("files: opening /pinfolder", 15))
        ptr.click(FILES_CLOSE)
        launches.append(machine.wait_for("files: done", 10))
        done[1] = all(launches)
        details[1] = f"launch checks {launches}"
        if not done[1]:
            raise ValueError(details[1])

        unpins = []
        for i, what in ((2, "app /bin/notes.elf"), (1, "dir /pinfolder"),
                        (0, "file /pinprobe.txt")):
            ptr.right_click(pin_tile(i))
            time.sleep(0.4)
            machine.mark()
            ptr.click(ctx_item_point(pin_tile(i), 1, 2))  # Open / Unpin
            remaining = i  # снимаем справа налево: 2, затем 1, затем 0
            unpins.append(
                machine.wait_for(f"pins: unpinned {what} ({remaining} total)", 10)
                and machine.wait_for(f"pins: saved {remaining} to /etc/pins.txt", 15))
        # Бывшая плитка приложения мертва: клик ничего не запускает.
        machine.mark()
        ptr.click(pin_tile(2))
        time.sleep(1.2)
        dead = "pins: launched" not in machine.text()[machine.offset:]
        ptr.click(console_tile(0))
        ptr.click(CONSOLE_TITLE)
        frame, gone, detail = wait_frame(
            machine,
            lambda f: (pixel(f, 200, 728) != ELEVATED
                       and pixel(f, 102, 711) == ACCENT,
                       f"former pins px {pixel(f, 200, 728)} "
                       f"console tile beam {pixel(f, 102, 711)}"))
        machine.mark()
        machine.type("rm /pinprobe.txt /pinfolder "
                     + " ".join(f"/wp155f{i}.txt" for i in range(8))
                     + "\ncat /etc/pins.txt\necho wp155-clean\n")
        cleaned = machine.wait_for("wp155-clean", 15)
        store_empty = "app\t" not in machine.text()[machine.offset:]
        done[2] = bool(all(unpins) and dead and gone and cleaned and store_empty)
        details[2] = (f"unpins={unpins} dead_click={dead} cleaned={cleaned} "
                      f"store_empty={store_empty}; {detail}")
    except (OSError, ValueError) as exc:
        details = [d or str(exc) for d in details]
    finally:
        machine.stop()
    for name, ok, detail in zip(names, done, details):
        record(name, ok, "gui", detail or RESTART_STEPS[name])
