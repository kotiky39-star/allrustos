"""WP15.7+WP14.3 «верх стола»: гостевые кадры и клики Пульта.

Геометрия зеркалит kernel/src/desktop.rs на кадре 1024x768:
часы 492..532 x 20..36 (центр 512), кнопка «Пульт» 544..620 x 17..39,
панель 380..620 x 47..173, пункты «Настройки» y 93..127 и «Сведения»
y 127..161. Трея и регулятора-динамика справа внизу больше нет.
"""
from pathlib import Path
import tempfile
import time

from wp124_visual import capture

WIDTH, HEIGHT = 1024, 768
CLOCK = (492, 20, 40, 16)
BUTTON = (544, 17, 76, 22)
BUTTON_CENTER = (582, 28)
PANEL = (380, 47, 240, 126)
ITEM_CENTERS = ((500, 110), (500, 144))  # «Настройки», «Сведения»
SETTINGS_CLOSE = (939, 141)  # окно (500,120,460,340), кнопка Close
SYSINFO_CLOSE = (963, 321)   # окно (544,300,440,400), кнопка Close
PARK = (60, 660)             # курсор вне проверяемых областей

# ink.rs: штрих чёрный/белый по яркости фона, мешающие точки гасятся в
# #757575/#101010. Обои и тема таких чистых цветов не дают.
INK = {(0, 0, 0), (255, 255, 255), (0x75, 0x75, 0x75), (0x10, 0x10, 0x10)}
ELEVATED_DARK = (0x1C, 0x20, 0x30)
ACCENT_AURORA = (0x4F, 0xD1, 0xB5)

STEPS = {
    "wp157 gui: clock centered top, pulser button, no tray regulator":
        "clock ink bbox centered at x=512, button by clock, tray/regulator gone",
    "wp157 gui: pulser opens, settings item opens and closes window":
        "panel frame + wp116-gui settings launch + settings: done",
    "wp157 gui: pulser sysinfo item opens and closes window":
        "panel frame + wp116-gui sysinfo launch + sysinfo: done",
}


def pixel(frame, x, y):
    i = 3 * (y * WIDTH + x)
    return tuple(frame[i:i + 3])


def count_color(frame, rect, color):
    x, y, w, h = rect
    return sum(1 for yy in range(y, y + h) for xx in range(x, x + w)
               if pixel(frame, xx, yy) == color)


def clock_ok(frame):
    """Штрихи часов: плотные, обе половины, bbox и центроид у центра экрана."""
    points = [(x, y) for y in range(16, 40) for x in range(480, 544)
              if pixel(frame, x, y) in INK]
    if len(points) < 40:
        return False, f"clock ink {len(points)}"
    xs = [p[0] for p in points]
    centroid = sum(xs) / len(xs)
    ok = (488 <= min(xs) and max(xs) <= 536
          and abs(centroid - WIDTH / 2) <= 8
          and any(x < WIDTH / 2 for x in xs)
          and any(x >= WIDTH / 2 for x in xs))
    return ok, f"clock ink {len(points)} bbox x {min(xs)}..{max(xs)} centroid {centroid:.1f}"


def button_ok(frame):
    """Кнопка «Пульт» справа от часов: заливка острова и светлая подпись."""
    fill = pixel(frame, BUTTON[0] + 4, BUTTON_CENTER[1])
    if fill not in (ELEVATED_DARK, (0x26, 0x2B, 0x3D)):  # elevated / raised(hover)
        return False, f"button fill {fill}"
    label = sum(1 for y in range(BUTTON[1] + 3, BUTTON[1] + BUTTON[3] - 3)
                for x in range(BUTTON[0] + 8, BUTTON[0] + BUTTON[2] - 8)
                if max(abs(a - b) for a, b in zip(pixel(frame, x, y), fill)) > 60)
    return label >= 15, f"button fill {fill} label px {label}"


def no_tray_ok(frame):
    """Бывшие трей и регулятор: чёрный фон панели, акцентного динамика нет."""
    tray = pixel(frame, 850, 728)
    regulator = pixel(frame, 980, 728)
    accent = count_color(frame, (760, 688, WIDTH - 760, 80), ACCENT_AURORA)
    ok = tray == (0, 0, 0) and regulator == (0, 0, 0) and accent == 0
    return ok, f"tray {tray} regulator {regulator} accent px {accent}"


def panel_ok(frame):
    """Открытый Пульт: заливка панели, акцентные значки и подписи пунктов."""
    fill = pixel(frame, PANEL[0] + 20, PANEL[1] + 8)
    if fill != ELEVATED_DARK:
        return False, f"panel fill {fill}"
    rows = []
    for i, (_, cy) in enumerate(ITEM_CENTERS):
        icon = count_color(frame, (PANEL[0] + 16, cy - 8, 24, 16), ACCENT_AURORA)
        label = sum(1 for y in range(cy - 8, cy + 8)
                    for x in range(PANEL[0] + 60, PANEL[0] + 200)
                    if sum(pixel(frame, x, y)) > 3 * 150)
        rows.append(f"item{i} icon {icon} label {label}")
        if icon < 5 or label < 20:
            return False, "; ".join(rows)
    return True, "; ".join(rows)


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
    evidence = Path(tempfile.mkdtemp(prefix="wp157-visual-", dir="build")).resolve()
    names = list(STEPS)
    done = [False, False, False]
    details = ["", "", ""]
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

        move(PARK)
        frame, ok, detail = wait_frame(
            machine, lambda f: (clock_ok(f)[0] and button_ok(f)[0]
                                and no_tray_ok(f)[0],
                                "; ".join((clock_ok(f)[1], button_ok(f)[1],
                                           no_tray_ok(f)[1]))))
        save("desktop-top", frame)
        done[0], details[0] = ok, detail

        for step, (item, close, image, opened_marker, done_marker) in enumerate((
                (ITEM_CENTERS[0], SETTINGS_CLOSE, "/bin/settings.elf",
                 "settings: opening", "settings: done"),
                (ITEM_CENTERS[1], SYSINFO_CLOSE, "/bin/sysinfo.elf",
                 "sysinfo: creating window", "sysinfo: done")), start=1):
            move(BUTTON_CENTER)
            machine.mouse_click()
            frame, panel, detail = wait_frame(machine, panel_ok)
            save(f"pulser-open-{step}", frame)
            launched = opened = closed = panel_gone = False
            if panel:
                move(item)
                machine.mark()
                machine.mouse_click()
                launched = machine.wait_for(
                    r're:^wp116-gui: launched source=menu pid=[1-9][0-9]* '
                    r'image="' + image.replace("/", r"\/") + r'"$', 15)
                opened = launched and machine.wait_for(opened_marker, 15)
                if opened:
                    frame, panel_gone, gone_detail = wait_frame(
                        machine,
                        lambda f: (pixel(f, PANEL[0] + 20, PANEL[1] + 8)
                                   != ELEVATED_DARK,
                                   f"panel fill after launch "
                                   f"{pixel(f, PANEL[0] + 20, PANEL[1] + 8)}"))
                    detail += "; " + gone_detail
                    move(close)
                    machine.mark()
                    machine.mouse_click()
                    closed = machine.wait_for(done_marker, 10)
            done[step] = bool(panel and launched and opened and panel_gone and closed)
            details[step] = (f"{detail}; launched={launched} opened={opened} "
                             f"panel_gone={panel_gone} closed={closed}")
            move(PARK)
    except (OSError, ValueError) as exc:
        details = [d or str(exc) for d in details]
    finally:
        print(f"WP15.7 capture evidence: {evidence}")
    for name, ok, detail in zip(names, done, details):
        report(name, ok, detail or STEPS[name])
