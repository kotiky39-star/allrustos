"""WP15.4 «окна без теней»: гостевые клики и пиксельная проверка кадра.

Геометрия зеркалит ядро на кадре 1024x768 (тёмная тема, акцент aurora):
консоль (80,40,864,648), Notes (200,100,400,300), кнопки заголовка
min/max/close — центры (527,121)/(553,121)/(579,121), плитка Notes на
нижней панели — вторая, центр (150,728). Рамка окна нейтральная:
фокус — border_strong #676F8A, без фокуса — border #2A3044; акцента
#4FD1B5 и прежней акцентной рамки 45% (#3A7776) в окне быть не должно.

Тень проверяется дифференциально: кадр очищенной консоли до открытия
Notes сравнивается с кадром сфокусированного Notes в полосах вокруг
окна (слева/справа/снизу, в пределах прежнего разлёта lg-тени).
Тень затемняла бы пиксели к чёрному, поэтому считаются только
потемневшие пиксели: текст консоли, появившийся между кадрами справа
от окна (строка Notes «...quits» при сдвиге журнала загрузки), ярче
фона и тенью не является. Часы, панель и курсор полосы не задевают
(курсор паркуется в одной точке на обоих кадрах).

KVM-прогон 2026-12-24 (145075d, SMP=4 и SMP=8): diff ровно 49 px в
обоих, на TCG — 0. Перерисовка GUI-консоли отстаёт от serial: строка
Notes в кадре сфокусированного окна появляется позже serial-ack
(видно и на TCG evidence), значит и `clear` может ещё не перерисоваться
к базовому кадру — тогда в полосах остаются глифы доочистки, а в
сфокусированном кадре их уже нет, и они считаются «потемневшими».
Поэтому базовый кадр обязан доказать очистку: полосы целиком равны
фону консоли (DEFAULT_BG), а оба сравниваемых кадра — быть стабильными
в полосах между двумя снимками. Порог diff==0 не меняется. При diff!=0
координаты потемневших пикселей пишутся в detail и в evidence
(shadow-band-diff.txt), чтобы следующий прогон дал точную картину.
"""
from pathlib import Path
import tempfile
import time

from shell_prompt import ROOT_PROMPT_EXPECT
from wp124_visual import capture

WIDTH, HEIGHT = 1024, 768
PARK = (60, 660)
NOTES_TITLE = (300, 120)
NOTES_MIN = (527, 121)
NOTES_MAX = (553, 121)
NOTES_TILE = (150, 728)
MAXIMIZED_MAX = (977, 37)      # окно (0,16,1024,704), кнопка Maximize
RESIZE_GRAB = (595, 395)       # правый нижний угол Notes (зона 14 px)
RESIZE_DROP = (655, 445)       # итог: окно 455x345, рамка x=654, y=444
RESIZED_CLOSE = (634, 121)     # кнопка Close окна шириной 455

BORDER = (0x2A, 0x30, 0x44)
BORDER_STRONG = (0x67, 0x6F, 0x8A)
SURFACE = (0x14, 0x17, 0x22)
CONSOLE_BG = (0x0C, 0x0F, 0x16)  # kernel console DEFAULT_BG
ACCENT = (0x4F, 0xD1, 0xB5)
OLD_ACTIVE_BORDER = (0x3A, 0x77, 0x76)  # accent 45% поверх border (было)

# Полосы вокруг Notes (200,100,400,300) в пределах прежней lg-тени
# (pad 25 + offset_y 18): слева, справа и снизу от тела окна.
SHADOW_BANDS = ((172, 140, 26, 240), (602, 120, 30, 260), (220, 402, 360, 30))

STEPS = {
    "wp154 gui: no window shadow or accent frame":
        "bands around focused Notes identical to baseline, no accent/old frame",
    "wp154 gui: click focuses second window":
        "Notes frame border->border_strong, console frame border_strong->border",
    "wp154 gui: minimize then taskbar tile restores":
        "Notes titlebar gone after minimize, back focused after tile click",
    "wp154 gui: maximize then restore":
        "frame at screen edges when maximized, back to 400x300 after restore",
    "wp154 gui: resize by corner":
        "frame moves to x=654/y=444 after corner drag, window closes",
}


def pixel(frame, x, y):
    i = 3 * (y * WIDTH + x)
    return tuple(frame[i:i + 3])


def count_color(frame, rect, color):
    x, y, w, h = rect
    return sum(1 for yy in range(y, y + h) for xx in range(x, x + w)
               if pixel(frame, xx, yy) == color)


def band_diff_points(baseline, frame):
    """Потемневшие пиксели полос: [(x, y, baseline_rgb, frame_rgb)].

    Яркие пиксели нового текста консоли тенью не считаются: тень
    только затемняет фон к чёрному.
    """
    points = []
    for x, y, w, h in SHADOW_BANDS:
        for yy in range(y, y + h):
            row = 3 * (yy * WIDTH + x)
            for xx in range(w):
                i = row + 3 * xx
                if sum(frame[i:i + 3]) < sum(baseline[i:i + 3]):
                    points.append((x + xx, yy, tuple(baseline[i:i + 3]),
                                   tuple(frame[i:i + 3])))
    return points


def band_diff(baseline, frame):
    """Число потемневших пикселей в полосах вокруг окна (тень)."""
    return len(band_diff_points(baseline, frame))


def bands_identical(a, b):
    """Полосы двух кадров попиксельно равны (кадр дорисовался/устоялся)."""
    for x, y, w, h in SHADOW_BANDS:
        for yy in range(y, y + h):
            row = 3 * (yy * WIDTH + x)
            if a[row:row + 3 * w] != b[row:row + 3 * w]:
                return False
    return True


def band_non_bg(frame):
    """Пиксели полос, не равные фону консоли: [(x, y, rgb)].

    После `clear` полосы (внутри консоли, ниже строки приглашения)
    обязаны быть чистым фоном; не-фон — ещё не перерисованный текст.
    """
    points = []
    for x, y, w, h in SHADOW_BANDS:
        for yy in range(y, y + h):
            for xx in range(x, x + w):
                rgb = pixel(frame, xx, yy)
                if rgb != CONSOLE_BG:
                    points.append((xx, yy, rgb))
    return points


def describe_points(points, limit=12):
    """Краткая диагностика точек для detail: число, bbox, первые координаты."""
    if not points:
        return "none"
    xs = [pt[0] for pt in points]
    ys = [pt[1] for pt in points]
    head = " ".join(f"({pt[0]},{pt[1]})" for pt in points[:limit])
    return (f"{len(points)} px bbox x{min(xs)}..{max(xs)} "
            f"y{min(ys)}..{max(ys)} first: {head}")


def notes_frame(frame):
    return pixel(frame, 400, 100)


def console_frame(frame):
    return pixel(frame, 80, 500)


def wait_frame(machine, predicate, timeout=8.0):
    deadline = time.monotonic() + timeout
    frame, detail = None, "no frame"
    while time.monotonic() < deadline:
        frame = capture(machine, WIDTH, HEIGHT)
        ok, detail = predicate(frame)
        if ok:
            return frame, True, detail
        time.sleep(0.3)
    return frame, False, detail


def wait_stable_frame(machine, predicate, timeout=10.0):
    """Predicate выполнен и полосы не меняются между двумя снимками.

    Один снимок может застать перерисовку GUI-консоли на полпути
    (serial уже ответил, кадр ещё нет — KVM diff 49 px 2026-12-24);
    стабильность в полосах доказывает, что сравнивается устоявшийся
    кадр. Часы/курсор/мигание текстового курсора полос не задевают.
    """
    deadline = time.monotonic() + timeout
    previous, frame, detail = None, None, "no frame"
    while time.monotonic() < deadline:
        frame = capture(machine, WIDTH, HEIGHT)
        ok, detail = predicate(frame)
        if ok and previous is not None and bands_identical(previous, frame):
            return frame, True, detail
        previous = frame if ok else None
        time.sleep(0.3)
    return frame, False, detail + "; bands not stable"


def check_guest(machine, report):
    evidence = Path(tempfile.mkdtemp(prefix="wp154-windows-", dir="build")).resolve()
    names = list(STEPS)
    done = [False] * len(names)
    details = [""] * len(names)
    notes_open = False
    try:
        machine.mouse_move(-1200, -900)
        pos = [0, 0]

        def move(point):
            machine.mouse_move(point[0] - pos[0], point[1] - pos[1])
            pos[0], pos[1] = point

        def click(point):
            move(point)
            machine.mouse_click()
            move(PARK)

        def save(name, frame):
            if frame is not None:
                (evidence / f"{name}.ppm").write_bytes(
                    f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)

        # Базовый кадр: очищенная консоль в фокусе, второго окна нет.
        move(PARK)
        machine.mark()
        machine.type("clear\n")
        cleared = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
        def baseline_ready(f):
            # Полосы целиком фон консоли: `clear` реально перерисовался,
            # а не только ответил по serial (иначе глифы доочистки в
            # полосах позже посчитаются «потемневшими», KVM 49 px).
            non_bg = band_non_bg(f)
            return (console_frame(f) == BORDER_STRONG
                    and notes_frame(f) != BORDER and not non_bg,
                    f"console frame {console_frame(f)} "
                    f"band non-bg {describe_points(non_bg)}")

        baseline, base_ok, base_detail = wait_stable_frame(
            machine, baseline_ready)
        save("baseline-console", baseline)
        if not (cleared and base_ok):
            raise ValueError(f"baseline not ready: cleared={cleared} {base_detail}")

        machine.mark()
        machine.type("/bin/notes.elf &\n")
        opened = machine.wait_for(
            "notes: drag=select, Ctrl+A/C/V/X, Ctrl+S/O, wheel, Esc quits", 20)
        notes_open = opened
        frame, unfocused, detail = wait_frame(
            machine, lambda f: (notes_frame(f) == BORDER
                                and console_frame(f) == BORDER_STRONG,
                                f"notes frame {notes_frame(f)} "
                                f"console frame {console_frame(f)}"))
        save("notes-unfocused", frame)
        if not (opened and unfocused):
            raise ValueError(f"notes not open unfocused: opened={opened} {detail}")

        # Фокус кликом по заголовку второго окна.
        click(NOTES_TITLE)
        frame, focused, detail = wait_stable_frame(
            machine, lambda f: (notes_frame(f) == BORDER_STRONG
                                and console_frame(f) == BORDER,
                                f"notes frame {notes_frame(f)} "
                                f"console frame {console_frame(f)}"))
        save("notes-focused", frame)
        done[1], details[1] = focused, detail

        # Кадр без тени и яркой рамки — на сфокусированном окне (прежде
        # у него была самая большая тень lg и акцентная рамка 45%).
        if focused:
            points = band_diff_points(baseline, frame)
            diff = len(points)
            accent = (count_color(frame, (200, 100, 400, 300), ACCENT)
                      + count_color(frame, (80, 40, 864, 40), ACCENT))
            old = count_color(frame, (200, 100, 400, 300), OLD_ACTIVE_BORDER)
            done[0] = diff == 0 and accent == 0 and old == 0
            details[0] = (f"shadow band diff {diff} px, accent px {accent}, "
                          f"old active-border px {old}")
            if points:
                details[0] += f"; darkened {describe_points(points)}"
                (evidence / "shadow-band-diff.txt").write_text(
                    "".join(f"{x} {y} baseline{base} frame{rgb}\n"
                            for x, y, base, rgb in points))
        else:
            details[0] = "no focused frame to check"

        # Minimize кнопкой, восстановление плиткой нижней панели.
        if done[1]:
            click(NOTES_MIN)
            frame, minimized, detail = wait_frame(
                machine,
                lambda f: (count_color(f, (200, 100, 400, 40), SURFACE) < 50,
                           f"titlebar surface px "
                           f"{count_color(f, (200, 100, 400, 40), SURFACE)}"))
            save("notes-minimized", frame)
            restored = False
            if minimized:
                click(NOTES_TILE)
                frame, restored, detail2 = wait_frame(
                    machine, lambda f: (notes_frame(f) == BORDER_STRONG,
                                        f"notes frame {notes_frame(f)}"))
                save("notes-restored", frame)
                detail += "; " + detail2
            done[2] = bool(minimized and restored)
            details[2] = f"minimized={minimized} restored={restored}; {detail}"

        # Maximize кнопкой, restore той же кнопкой развёрнутого окна.
        if done[2]:
            click(NOTES_MAX)
            frame, maximized, detail = wait_frame(
                machine,
                # Нижняя рамка развёрнутого окна (y=719) закрыта панелью
                # задач (рисуется поверх окон), поэтому проверяем верх,
                # левый/правый края и заголовок у левого края экрана.
                lambda f: (pixel(f, 512, 16) == BORDER_STRONG
                           and pixel(f, 0, 300) == BORDER_STRONG
                           and pixel(f, 1023, 300) == BORDER_STRONG
                           and pixel(f, 100, 30) == SURFACE,
                           f"max frame top {pixel(f, 512, 16)} "
                           f"left {pixel(f, 0, 300)} right {pixel(f, 1023, 300)} "
                           f"titlebar {pixel(f, 100, 30)}"))
            save("notes-maximized", frame)
            restored = False
            if maximized:
                click(MAXIMIZED_MAX)
                frame, restored, detail2 = wait_frame(
                    machine,
                    lambda f: (notes_frame(f) == BORDER_STRONG
                               and pixel(f, 0, 300) != BORDER_STRONG
                               and pixel(f, 599, 250) == BORDER_STRONG,
                               f"notes frame {notes_frame(f)} "
                               f"right {pixel(f, 599, 250)}"))
                save("notes-unmaximized", frame)
                detail += "; " + detail2
            done[3] = bool(maximized and restored)
            details[3] = f"maximized={maximized} restored={restored}; {detail}"

        # Resize тягой за правый нижний угол: press, move, release.
        if done[3]:
            move(RESIZE_GRAB)
            machine.monitor("mouse_button 1")
            move(RESIZE_DROP)
            time.sleep(0.5)
            machine.monitor("mouse_button 0")
            move(PARK)
            frame, resized, detail = wait_frame(
                machine,
                lambda f: (pixel(f, 654, 250) == BORDER_STRONG
                           and pixel(f, 400, 444) == BORDER_STRONG
                           and pixel(f, 400, 399) != BORDER_STRONG,
                           f"right {pixel(f, 654, 250)} "
                           f"bottom {pixel(f, 400, 444)} "
                           f"old bottom {pixel(f, 400, 399)}"))
            save("notes-resized", frame)
            closed = False
            if resized:
                move(RESIZED_CLOSE)
                machine.mark()
                machine.mouse_click()
                closed = machine.wait_for("notes: done", 10)
                notes_open = not closed
                move(PARK)
            done[4] = bool(resized and closed)
            details[4] = f"resized={resized} closed={closed}; {detail}"
    except (OSError, ValueError) as exc:
        details = [d or str(exc) for d in details]
    finally:
        # Не оставляем Notes сфокусированным: дальше WP12.4 печатает в shell.
        if notes_open:
            try:
                # Esc закрывает сфокусированный Notes в любой геометрии
                # (normal/maximized/resized); кнопка Close у них разная.
                machine.mark()
                machine.chord("esc")
                machine.wait_for("notes: done", 5)
                machine.mouse_move(-1200, -900)
                machine.mouse_move(PARK[0], PARK[1])
            except OSError:
                pass
        print(f"WP15.4 capture evidence: {evidence}")
    for name, ok, detail in zip(names, done, details):
        report(name, ok, detail or STEPS[name])
