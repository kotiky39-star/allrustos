"""15.5 строки 19-22: рабочий стол на размерах экрана, отличных от 1024x768.

Эталоны WP15.12 и клики WP15.4-15.7 доказаны только на 1024x768.
Здесь тот же стол в госте на 1280x720 (полный сценарий: часы по
центру, Пульт -> «Настройки» кликом и закрытие окна, лаунчер по
кнопке «Ядро» и Esc, светлая тема) и на 800x600 (стол, Пульт,
лаунчер, светлая тема; окно «Настроек» фиксированной геометрии на
800 px не влезает целиком, его запуск здесь не заявляется).
Размер задаётся маркером \\QAH-FB на загрузочном томе (stub), фаза в
smoketest.py готовит образ; геометрия зеркалит kernel/src/desktop.rs:
часы 40x16 по центру y 20..36, кнопка «Пульт» 76x22 справа с зазором
12, панель 240x126 правым краем по кнопке, лаунчер 240x220 над
панелью задач (80 px), остров «Ядро» x 16..64.
"""
import tempfile
import time
from pathlib import Path

from wp124_visual import capture

INK = {(0, 0, 0), (255, 255, 255), (0x75, 0x75, 0x75), (0x10, 0x10, 0x10)}
ELEVATED = {False: (0x1C, 0x20, 0x30), True: (0xFF, 0xFF, 0xFF)}
RAISED_DARK = (0x26, 0x2B, 0x3D)
ACCENT = (0x4F, 0xD1, 0xB5)
SETTINGS_CLOSE = (939, 141)  # окно (500,120,460,340), как wp157


def geometry(w, h):
    clock_x = (w - 40) // 2
    btn = (clock_x + 40 + 12, 17, 76, 22)
    panel = (btn[0] + btn[2] - 240, 47, 240, 126)
    bar_top = h - 80
    return {
        "clock_x": clock_x,
        "button": btn,
        "button_center": (btn[0] + 38, 28),
        "panel": panel,
        "settings_item": (panel[0] + 120, 110),
        "core_center": (40, bar_top + 40),
        "core_probe": (23, bar_top + 40),
        "launcher": (16, bar_top - 228, 240, 220),
        "launcher_probe": (36, bar_top - 220),
        "tray_probe": (w - 80, bar_top + 40),
        "park": (w - 40, h - 120),
    }


def pixel(frame, w, x, y):
    i = 3 * (y * w + x)
    return tuple(frame[i:i + 3])


def clock_ok(frame, w):
    points = [(x, y) for y in range(16, 40)
              for x in range(w // 2 - 32, w // 2 + 32)
              if pixel(frame, w, x, y) in INK]
    if len(points) < 40:
        return False, f"clock ink {len(points)}"
    xs = [p[0] for p in points]
    centroid = sum(xs) / len(xs)
    ok = (abs(centroid - w / 2) <= 8
          and any(x < w / 2 for x in xs) and any(x >= w / 2 for x in xs))
    return ok, f"clock ink {len(points)} bbox x {min(xs)}..{max(xs)} centroid {centroid:.1f} center {w / 2}"


def desktop_ok(frame, w, h, light):
    g = geometry(w, h)
    clock, detail = clock_ok(frame, w)
    btn_fill = pixel(frame, w, g["button"][0] + 4, 28)
    btn_ok = btn_fill == ELEVATED[light] or (not light and btn_fill == RAISED_DARK)
    core = pixel(frame, w, *g["core_probe"])
    core_ok = core == ELEVATED[light]
    tray = pixel(frame, w, *g["tray_probe"])
    tray_ok = tray == (0, 0, 0)
    ok = clock and btn_ok and core_ok and tray_ok
    return ok, f"{detail}; button {btn_fill}; core island {core}; tray {tray}"


def panel_ok(frame, w, h):
    g = geometry(w, h)
    fill = pixel(frame, w, g["panel"][0] + 20, 55)
    icon = sum(1 for y in range(102, 118)
               for x in range(g["panel"][0] + 16, g["panel"][0] + 40)
               if pixel(frame, w, x, y) == ACCENT)
    return fill == ELEVATED[False] and icon >= 5, f"panel fill {fill} settings icon accent px {icon}"


def wait_frame(machine, w, h, predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    frame, detail = None, "no frame"
    while time.monotonic() < deadline:
        frame = capture(machine, w, h)
        ok, detail = predicate(frame)
        if ok:
            return frame, True, detail
        time.sleep(0.3)
    return frame, False, detail


def check_guest(machine, report, w, h, full):
    """full=True: ещё и запуск «Настроек» из Пульта с закрытием окна."""
    label = f"{w}x{h}"
    evidence = Path(tempfile.mkdtemp(
        prefix=f"wp155r19-{label}-", dir="build")).resolve()
    g = geometry(w, h)
    machine.mouse_move(-2000, -1200)
    pos = [0, 0]

    def move(point):
        machine.mouse_move(point[0] - pos[0], point[1] - pos[1])
        pos[0], pos[1] = point

    def save(name, frame):
        if frame is not None:
            (evidence / f"{name}.ppm").write_bytes(
                f"P6\n{w} {h}\n255\n".encode() + frame)

    try:
        move(g["park"])
        frame, ok, detail = wait_frame(
            machine, w, h, lambda f: desktop_ok(f, w, h, False))
        save("desktop-dark", frame)
        report(f"wp155r19 gui {label}: desktop dark, clock centered, taskbar",
               ok, detail)

        # Пульт открывается кликом по кнопке у часов на этом размере.
        move(g["button_center"])
        machine.mouse_click()
        move(g["park"])
        frame, ok, detail = wait_frame(
            machine, w, h, lambda f: panel_ok(f, w, h))
        save("pulser-dark", frame)
        if full and ok:
            move(g["settings_item"])
            machine.mark()
            machine.mouse_click()
            launched = machine.wait_for(
                r're:^wp116-gui: launched source=menu pid=[1-9][0-9]* '
                r'image="/bin/settings\.elf"$', 15)
            opened = launched and machine.wait_for("settings: opening", 15)
            closed = False
            if opened:
                move(SETTINGS_CLOSE)
                machine.mark()
                machine.mouse_click()
                closed = machine.wait_for("settings: done", 10)
            ok = bool(launched and opened and closed)
            detail += f"; settings launched={launched} opened={opened} closed={closed}"
            move(g["park"])
        elif ok:
            # Узкий размер: закрываем Пульт повторным кликом по кнопке.
            move(g["button_center"])
            machine.mouse_click()
            move(g["park"])
            frame, gone, gone_detail = wait_frame(
                machine, w, h,
                lambda f: (pixel(f, w, g["panel"][0] + 20, 55) != ELEVATED[False],
                           f"panel fill after close {pixel(f, w, g['panel'][0] + 20, 55)}"))
            ok = gone
            detail += "; " + gone_detail
        report(f"wp155r19 gui {label}: pulser click zones"
               + (" open settings, close window" if full else " open and close"),
               ok, detail)

        # Лаунчер по кнопке «Ядро», закрытие Esc.
        move(g["core_center"])
        machine.mouse_click()
        move(g["park"])
        frame, opened, detail = wait_frame(
            machine, w, h,
            lambda f: (pixel(f, w, *g["launcher_probe"]) == ELEVATED[False],
                       f"launcher fill {pixel(f, w, *g['launcher_probe'])}"))
        save("launcher-dark", frame)
        closed = False
        if opened:
            machine.chord("esc")
            frame, closed, gone_detail = wait_frame(
                machine, w, h,
                lambda f: (pixel(f, w, *g["launcher_probe"]) != ELEVATED[False],
                           f"launcher fill after Esc {pixel(f, w, *g['launcher_probe'])}"))
            detail += "; " + gone_detail
        report(f"wp155r19 gui {label}: launcher opens by core button, Esc closes",
               bool(opened and closed), detail)

        # Светлая тема на этом размере: консоль фокусируем кликом по
        # её заголовку (окно консоли центрируется, заголовок y 40..80).
        move((w // 2, 60))
        machine.mouse_click()
        move(g["park"])
        machine.mark()
        machine.type("theme light\n")
        applied = machine.wait_for("theme light applied", 15)
        frame, ok, detail = (None, False, "theme not applied")
        if applied:
            frame, ok, detail = wait_frame(
                machine, w, h, lambda f: desktop_ok(f, w, h, True))
        save("desktop-light", frame)
        report(f"wp155r19 gui {label}: desktop light theme frame",
               bool(applied and ok), detail)
        machine.mark()
        machine.type("theme dark\n")
        machine.wait_for("theme dark applied", 15)
    except (OSError, ValueError) as exc:
        report(f"wp155r19 gui {label}: capture error", False, str(exc))
    finally:
        print(f"WP155R19 {label} capture evidence: {evidence}")
