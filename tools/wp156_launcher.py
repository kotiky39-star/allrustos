"""WP15.6 «запуск приложений»: гостевые клики лаунчера и кадр подписей.

Геометрия зеркалит kernel/src/desktop.rs на кадре 1024x768 (тёмная тема,
акцент aurora): кнопка «Ядро» — центр (40,728), панель лаунчера
16..256 x 460..680, пункты «Заметки»/«Рисование»/«Файлы»/«Сведения»
строками y 506..540/540..574/574..608/608..642. Центры пунктов кликаем
при x=136 — это поверх окна консоли (80..944 x 40..688): лаунчер оверлей,
клик обязан попасть в пункт, а не в окно под панелью. Клик мимо тоже
делаем по консоли (500,200) и проверяем, что панель закрылась и ничего
не запустилось; Esc закрывает панель, не уходя окну/shell.

Окна приложений и их кнопки Close (центры): Notes (200,100,400,300) ->
(579,121), Paint (140,90,400,300) -> (519,111), Files (160,80,480,420)
-> (619,101), Sysinfo (544,300,440,400) -> (963,321).
"""
from pathlib import Path
import tempfile
import time

from wp124_visual import capture

WIDTH, HEIGHT = 1024, 768
CORE = (40, 728)                 # кнопка «Ядро» на нижней панели
PANEL = (16, 460, 240, 220)
ITEM_CENTERS = ((136, 523), (136, 557), (136, 591), (136, 625))
AWAY = (500, 200)                # клик мимо: поверх окна консоли
PARK = (60, 660)                 # курсор в подложке панели, вне пунктов

ELEVATED_DARK = (0x1C, 0x20, 0x30)
ACCENT_AURORA = (0x4F, 0xD1, 0xB5)

# (пункт, образ, строка готовности окна, строка завершения, кнопка Close)
APPS = (
    (0, "/bin/notes.elf",
     "notes: drag=select, Ctrl+A/C/V/X, Ctrl+S/O, wheel, Esc quits",
     "notes: done", (579, 121)),
    (1, "/bin/paint.elf", "paint: drag to draw", "paint: done", (519, 111)),
    (2, "/bin/files.elf", "files: opening /", "files: done", (619, 101)),
    (3, "/bin/sysinfo.elf", "sysinfo: creating window",
     "sysinfo: done", (963, 321)),
)

STEPS = {
    "wp156 gui: launcher frame with russian labels":
        "panel fill, accent icon and bright label pixels in all 4 rows",
    "wp156 gui: launcher notes item opens and closes window":
        "wp116-gui notes launch + ready line + notes: done",
    "wp156 gui: launcher paint item opens and closes window":
        "wp116-gui paint launch + ready line + paint: done",
    "wp156 gui: launcher files item opens and closes window":
        "wp116-gui files launch + files: opening / + files: done",
    "wp156 gui: launcher sysinfo item opens and closes window":
        "wp116-gui sysinfo launch + creating window + sysinfo: done",
    "wp156 gui: launcher click away closes without launch":
        "click over console closes panel, no wp116-gui launch",
    "wp156 gui: launcher esc closes without launch":
        "Esc closes panel, no wp116-gui launch",
}


def pixel(frame, x, y):
    i = 3 * (y * WIDTH + x)
    return tuple(frame[i:i + 3])


def count_color(frame, rect, color):
    x, y, w, h = rect
    return sum(1 for yy in range(y, y + h) for xx in range(x, x + w)
               if pixel(frame, xx, yy) == color)


def panel_ok(frame):
    """Открытый лаунчер: заливка панели, значок и подпись в каждой строке."""
    fill = pixel(frame, PANEL[0] + 20, PANEL[1] + 8)
    if fill != ELEVATED_DARK:
        return False, f"panel fill {fill}"
    rows = []
    for i, (_, cy) in enumerate(ITEM_CENTERS):
        icon = count_color(frame, (PANEL[0] + 16, cy - 8, 24, 16),
                           ACCENT_AURORA)
        label = sum(1 for y in range(cy - 8, cy + 8)
                    for x in range(PANEL[0] + 52, PANEL[0] + 220)
                    if sum(pixel(frame, x, y)) > 3 * 150)
        rows.append(f"item{i} icon {icon} label {label}")
        if icon < 5 or label < 20:
            return False, "; ".join(rows)
    return True, "; ".join(rows)


def panel_gone(frame):
    fill = pixel(frame, PANEL[0] + 20, PANEL[1] + 8)
    return fill != ELEVATED_DARK, f"panel fill {fill}"


def wait_frame(machine, predicate, timeout=6.0):
    """Кадр мог ещё не предъявиться: опрашиваем, но проверяем настоящий RGB."""
    deadline = time.monotonic() + timeout
    frame, detail = None, "no frame"
    while time.monotonic() < deadline:
        frame = capture(machine, WIDTH, HEIGHT)
        ok, detail = predicate(frame)
        if ok:
            return frame, True, detail
        time.sleep(0.3)
    return frame, False, detail


def check_guest(machine, report):
    evidence = Path(tempfile.mkdtemp(prefix="wp156-visual-",
                                     dir="build")).resolve()
    names = list(STEPS)
    done = [False] * len(names)
    details = [""] * len(names)
    try:
        # Курсор в известный угол: PS/2 позиция зажимается краем экрана,
        # дальше ведём её сами, не полагаясь на предыдущие шаги.
        machine.mouse_move(-1200, -900)
        pos = [0, 0]

        def move(point):
            machine.mouse_move(point[0] - pos[0], point[1] - pos[1])
            pos[0], pos[1] = point

        def save(name, frame):
            if frame is not None:
                (evidence / f"{name}.ppm").write_bytes(
                    f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)

        def open_launcher(tag):
            move(CORE)
            machine.mouse_click()
            move(PARK)
            frame, ok, detail = wait_frame(machine, panel_ok)
            save(f"launcher-open-{tag}", frame)
            return ok, detail

        # 1. Кадр открытого лаунчера с русскими подписями.
        ok, detail = open_launcher("labels")
        done[0], details[0] = ok, detail
        if ok:
            # Закрываем повторным кликом по кнопке, чтобы каждый запуск
            # ниже открывал панель заново сам.
            move(CORE)
            machine.mouse_click()
            _, gone, gone_detail = wait_frame(machine, panel_gone)
            done[0] = gone
            details[0] = f"{detail}; core click closes: {gone_detail}"

        # 2-5. Каждый пункт: запуск кликом поверх консоли, окно готово,
        # панель закрылась, окно закрывается кнопкой Close.
        for step, (item, image, opened_marker, done_marker, close) in \
                enumerate(APPS, start=1):
            panel, detail = open_launcher(image.split("/")[-1])
            launched = opened = closed = gone = False
            if panel:
                move(ITEM_CENTERS[item])
                machine.mark()
                machine.mouse_click()
                launched = machine.wait_for(
                    r're:^wp116-gui: launched source=menu pid=[1-9][0-9]* '
                    r'image="' + image.replace("/", r"\/") + r'"$', 15)
                opened = launched and machine.wait_for(opened_marker, 15)
                if opened:
                    _, gone, gone_detail = wait_frame(machine, panel_gone)
                    detail += "; " + gone_detail
                    move(close)
                    machine.mark()
                    machine.mouse_click()
                    closed = machine.wait_for(done_marker, 10)
            done[step] = bool(panel and launched and opened and gone
                              and closed)
            details[step] = (f"{detail}; launched={launched} "
                             f"opened={opened} panel_gone={gone} "
                             f"closed={closed}")
            move(PARK)

        # 6. Клик мимо (по окну консоли): панель закрывается, запуска нет.
        panel, detail = open_launcher("away")
        gone = no_launch = False
        if panel:
            move(AWAY)
            machine.mark()
            machine.mouse_click()
            _, gone, gone_detail = wait_frame(machine, panel_gone)
            no_launch = not machine.matches("wp116-gui: launched")
            detail += "; " + gone_detail
        done[5] = bool(panel and gone and no_launch)
        details[5] = f"{detail}; gone={gone} no_launch={no_launch}"

        # 7. Esc: панель закрывается, запуска нет, Esc не уходит дальше.
        panel, detail = open_launcher("esc")
        gone = no_launch = False
        if panel:
            machine.mark()
            machine.chord("esc")
            _, gone, gone_detail = wait_frame(machine, panel_gone)
            no_launch = not machine.matches("wp116-gui: launched")
            detail += "; " + gone_detail
        done[6] = bool(panel and gone and no_launch)
        details[6] = f"{detail}; gone={gone} no_launch={no_launch}"
        move(PARK)
    except (OSError, ValueError) as exc:
        details = [d or str(exc) for d in details]
    finally:
        print(f"WP15.6 capture evidence: {evidence}")
    for name, ok, detail in zip(names, done, details):
        report(name, ok, detail or STEPS[name])
