"""WP15.12 «реальные кадры/эталоны» + пиксельная проверка WP12.1.

Эталоны — настоящие кадры гостя 1024x768 (консоль свёрнута): рабочий
стол и открытый Пульт, тёмная и светлая темы. Лежат в
tools/reference-frames/*.ppm.gz.b64 — base64-текст (перенос 76) от
PPM под gzip (mtime=0: сырой кадр 2,3 МБ, сжатый — на порядок меньше,
а читается стандартной библиотекой без PNG-декодера). Только текст:
бинарные .ppm.gz не проходят через GitHub-коннектор (UTF-8 only), и
клон без них падал FileNotFound на всех шагах WP15.12 (KVM-прогон
2026-12-24); .b64 — единственный источник истины, .ppm.gz в репозитории
нет. Сравнение попиксельное с допуском 1 на канал, как
WP12.4, но с масками областей, которые законно меняются между
прогонами:

- верхняя статус-полоса (дата, время, uptime, память, число задач)
  и часы по центру сверху (время);
- ячейки значков корня: сетка deskicons 72x72 от (8,32), маскируются
  первые два ряда ячеек 64x60 — состав корня меняется от смоуков и
  будущих файлов; в кадре Пульта из маски вырезается сама панель
  (она непрозрачна и значки под ней не видны);
- в кадре Пульта — кольцо обводки кнопки «Пульт»: сглаживание углов
  смешивает акцент с содержимым backbuffer под кнопкой, и 8 угловых
  пикселей законно различаются между прогонами (сама панель и заливка
  кнопки проверяются полностью).

Курсор паркуется в одной точке (60,660) на всех кадрах, hover нет.

Обновление эталонов одной командой (после осознанного изменения вида):

    QAH_UPDATE_REFERENCE_FRAMES=1 make test

Отрицательный контроль в том же прогоне: кадр, сдвинутый на 8 px, и
кадр чужой темы обязаны НЕ совпасть с эталоном; кадр Пульта обязан не
совпасть с эталоном стола той же темы.

WP12.1: перед кадрами в консоль печатается `echo Привет` (кириллица
физическими клавишами, как WP12.2), и слово ищется на снимке по точным
битмапам глифов из kernel/src/fonts/cyrillic_8x16.rs — рамка
UNKNOWN_GLYPH такой рисунок не даст.
"""
import base64
import gzip
import io
import os
import re
import tempfile
import time
from pathlib import Path

from shell_prompt import ROOT_PROMPT_EXPECT
from wp124_visual import capture

WIDTH, HEIGHT = 1024, 768
TOLERANCE = 1  # на канал, как WP12.4; пикселей за допуском — ноль
REF_DIR = Path(__file__).resolve().parent / "reference-frames"
UPDATE = os.environ.get("QAH_UPDATE_REFERENCE_FRAMES") == "1"

STATUS_MASK = (0, 0, WIDTH, 16)         # статус-полоса: дата/время/uptime/память
CLOCK_MASK = (484, 12, 56, 32)          # часы 492..532 x 20..36 + запас
PANEL = (380, 47, 240, 126)             # панель Пульта (wp157)
BUTTON_CENTER = (582, 28)               # кнопка «Пульт»
BUTTON_TOP = (582, 17)                  # её верхняя кромка: accent, когда открыт
CONSOLE_MIN = (871, 61)                 # minimize консоли (80,40,864,648)
CONSOLE_TILE = (102, 728)               # первая плитка панели задач
CONSOLE_TITLE = (300, 60)
TILE_BEAM = (102, 711)                  # акцентный «луч» активной плитки
PARK = (60, 660)
ELEVATED = {False: (0x1C, 0x20, 0x30), True: (0xFF, 0xFF, 0xFF)}
ACCENT = {False: (0x4F, 0xD1, 0xB5), True: (0x0B, 0x85, 0x70)}

STEPS = {
    "wp121 gui: cyrillic echo glyphs, not unknown boxes":
        "echo Privet found on screen by exact 8x16 glyph bitmaps",
    "wp1512 gui: desktop reference frame dark":
        "masked pixel compare vs tools/reference-frames/desktop-dark.ppm.gz.b64",
    "wp1512 gui: pulser reference frame dark":
        "masked pixel compare vs tools/reference-frames/pulser-dark.ppm.gz.b64",
    "wp1512 gui: desktop reference frame light":
        "masked pixel compare vs tools/reference-frames/desktop-light.ppm.gz.b64",
    "wp1512 gui: pulser reference frame light":
        "masked pixel compare vs tools/reference-frames/pulser-light.ppm.gz.b64",
    "wp1512 gui: negative controls reject shifted and cross-theme frames":
        "shifted/cross-theme/pulser-vs-desktop frames must not match",
}


def icon_masks():
    """Ячейки значков корня: deskicons CELL=72, ROW=72, BOX 64x60 от (8,32)."""
    return [(8 + 72 * col, 32 + 72 * row, 64, 60)
            for row in range(2) for col in range(14)]


# Кольцо + угловые квадраты: сглаживание скругления смешивает акцент с
# backbuffer не только на 2-пиксельной кромке, но и внутри углов
# (наблюдалось: (545,21), (548,18), (615,18), Δ=2 между прогонами).
BUTTON_RING = ((543, 16, 78, 2), (543, 38, 78, 2),
               (543, 16, 2, 24), (618, 16, 2, 24),
               (543, 16, 10, 10), (611, 16, 10, 10),
               (543, 30, 10, 10), (611, 30, 10, 10))


def masks_for(kind):
    """Маски кадра: статус/часы/значки; у Пульта панель вырезана, кольцо кнопки замаскировано."""
    # Кольцо кнопки маскируется в обоих кадрах: сглаживание углов
    # кнопки Пульта недетерминированно и на закрытом столе
    # (наблюдалось Δ=2 на (545,21)/(615,18) в light).
    masks = [STATUS_MASK, CLOCK_MASK, *BUTTON_RING]
    if kind == "pulser":
        # Углы панели Пульта: то же сглаживание (Δ=4 на (612,47)).
        px, py, pw, ph = PANEL
        masks.extend(((px, py, 10, 10), (px + pw - 10, py, 10, 10),
                      (px, py + ph - 10, 10, 10),
                      (px + pw - 10, py + ph - 10, 10, 10)))
    for x, y, w, h in icon_masks():
        if kind != "pulser":
            masks.append((x, y, w, h))
            continue
        # Вычитаем прямоугольник панели из ячейки (до 4 остатков).
        px, py, pw, ph = PANEL
        ix, iy = max(x, px), max(y, py)
        ix2, iy2 = min(x + w, px + pw), min(y + h, py + ph)
        if ix >= ix2 or iy >= iy2:
            masks.append((x, y, w, h))
            continue
        for rect in ((x, y, ix - x, h), (ix2, y, x + w - ix2, h),
                     (ix, y, ix2 - ix, iy - y), (ix, iy2, ix2 - ix, y + h - iy2)):
            if rect[2] > 0 and rect[3] > 0:
                masks.append(rect)
    return masks


def masked_rows(width, height, masks):
    """Для каждой строки — отсортированные непересекающиеся маски x-интервалы."""
    rows = [[] for _ in range(height)]
    for x, y, w, h in masks:
        for yy in range(max(0, y), min(height, y + h)):
            rows[yy].append((max(0, x), min(width, x + w)))
    for intervals in rows:
        intervals.sort()
    return rows


def compare(reference, frame, masks, width=WIDTH, height=HEIGHT):
    """(пикселей за допуском, проверено пикселей, пиковая Δ канала)."""
    if len(reference) != width * height * 3 or len(frame) != len(reference):
        raise ValueError("incompatible RGB buffers")
    rows = masked_rows(width, height, masks)
    diff = checked = peak = 0
    for yy in range(height):
        base = 3 * yy * width
        spans, start = [], 0
        for mx, mx2 in rows[yy]:
            if mx > start:
                spans.append((start, mx))
            start = max(start, mx2)
        if start < width:
            spans.append((start, width))
        for x0, x1 in spans:
            checked += x1 - x0
            a = reference[base + 3 * x0:base + 3 * x1]
            b = frame[base + 3 * x0:base + 3 * x1]
            if a == b:
                continue
            for i in range(0, len(a), 3):
                delta = max(abs(a[i + c] - b[i + c]) for c in range(3))
                peak = max(peak, delta)
                if delta > TOLERANCE:
                    diff += 1
    return diff, checked, peak


def reference_path(name):
    return REF_DIR / f"{name}.ppm.gz.b64"


def write_reference(name, frame):
    REF_DIR.mkdir(exist_ok=True)
    ppm = f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame
    packed = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", compresslevel=9,
                       fileobj=packed, mtime=0) as gz:
        gz.write(ppm)
    text = base64.encodebytes(packed.getvalue()).decode("ascii")
    reference_path(name).write_text(text, encoding="ascii")


def read_reference(name):
    text = "".join(reference_path(name).read_text(encoding="ascii").split())
    packed = base64.b64decode(text, validate=True)
    data = gzip.decompress(packed)
    header, _, pixels = data.partition(b"255\n")
    if header != f"P6\n{WIDTH} {HEIGHT}\n".encode() or len(pixels) != WIDTH * HEIGHT * 3:
        raise ValueError(f"{name}: bad reference frame")
    return pixels


def shifted(frame, dx=8):
    """Кадр, сдвинутый вправо на dx (левый край — повтор первой колонки)."""
    out = bytearray(len(frame))
    for yy in range(HEIGHT):
        base = 3 * yy * WIDTH
        row = frame[base:base + 3 * WIDTH]
        out[base:base + 3 * WIDTH] = row[:3] * dx + row[:3 * (WIDTH - dx)]
    return bytes(out)


# ---- WP12.1: глифы кириллицы на экране ----

def cyrillic_glyphs():
    """66 битмапов 8x16 из исходника шрифта: U+0410..U+044F, U+0401, U+0451."""
    source = (Path(__file__).resolve().parent.parent
              / "kernel/src/fonts/cyrillic_8x16.rs").read_text()
    glyphs = []
    for match in re.finditer(r"\[((?:0x[0-9A-Fa-f]+,?\s*){16})\]", source):
        glyphs.append([int(v, 16) for v in re.findall(r"0x[0-9A-Fa-f]+", match[1])])
        if len(glyphs) == 66:
            break
    if len(glyphs) != 66:
        raise ValueError(f"cyrillic glyph table: {len(glyphs)} glyphs")
    return glyphs


def glyph_for(glyphs, char):
    code = ord(char)
    if 0x0410 <= code <= 0x044F:
        return glyphs[code - 0x0410]
    if code == 0x0401:
        return glyphs[64]
    if code == 0x0451:
        return glyphs[65]
    raise ValueError(f"no cyrillic glyph for {char!r}")


def find_word(frame, word, bg):
    """Точное совпадение битмапов слова на кадре; фон bg, штрих — не bg.

    Возвращает (x, y) левого верхнего угла или None. Рамки UNKNOWN_GLYPH
    и любой другой рисунок совпадения не дают.
    """
    glyphs = cyrillic_glyphs()
    rows = []
    for r in range(16):
        bits = []
        for char in word:
            byte = glyph_for(glyphs, char)[r]
            bits.extend(1 if byte & (0x80 >> c) else 0 for c in range(8))
        rows.append(bytes(bits))
    ink = bytearray(WIDTH * HEIGHT)
    for i in range(WIDTH * HEIGHT):
        ink[i] = frame[3 * i:3 * i + 3] != bg
    anchor = max(range(16), key=lambda r: sum(rows[r]))
    word_w = 8 * len(word)
    for yy in range(HEIGHT - 16):
        row = bytes(ink[(yy + anchor) * WIDTH:(yy + anchor + 1) * WIDTH])
        start = 0
        while True:
            xx = row.find(rows[anchor], start)
            if xx < 0 or xx + word_w > WIDTH:
                break
            if all(bytes(ink[(yy + r) * WIDTH + xx:(yy + r) * WIDTH + xx + word_w])
                   == rows[r] for r in range(16)):
                return xx, yy
            start = xx + 1
    return None


def wait_word(capture_frame, word, bg_at, timeout=10.0, sleep=time.sleep,
              clock=time.monotonic):
    """Кадр со словом по точным глифам, с ожиданием предъявления.

    Serial-echo «Привет» приходит раньше, чем композитор предъявит
    кадр с глифами: один снимок сразу после echo флачит под TCG
    (лог flake-full-smp2-3: cleared=True echoed=True, глифов нет).
    Критерий тот же — точные битмапы find_word; ждём предъявления
    повторными снимками в пределах окна, как wait_stable ниже.
    Возвращает (frame, found, bg) последнего снимка.
    """
    deadline = clock() + timeout
    while True:
        frame = capture_frame()
        bg = bg_at(frame)
        found = find_word(frame, word, bg) if frame else None
        if found or clock() >= deadline:
            return frame, found, bg
        sleep(0.3)


# ---- гостевой сценарий ----

def pixel(frame, x, y):
    i = 3 * (y * WIDTH + x)
    return tuple(frame[i:i + 3])


def check_guest(machine, report, record, selected):
    if selected is not None and "gui" not in selected:
        for name, marker in STEPS.items():
            record(name, True, "gui", marker, skip=True, elapsed=0.0)
        return
    evidence = Path(tempfile.mkdtemp(prefix="wp1512-frames-", dir="build")).resolve()
    names = list(STEPS)
    done = [False] * len(names)
    details = [""] * len(names)
    frames = {}
    try:
        machine.mouse_move(-1200, -900)
        pos = [0, 0]

        def move(point):
            machine.mouse_move(point[0] - pos[0], point[1] - pos[1])
            pos[0], pos[1] = point

        def click(point, park=True):
            move(point)
            machine.mouse_click()
            if park:
                move(PARK)

        def save(name, frame):
            if frame is not None:
                (evidence / f"{name}.ppm").write_bytes(
                    f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)

        def wait_stable(predicate, masks, timeout=10.0):
            """Кадр предъявлен (predicate) и не меняется вне масок."""
            deadline = time.monotonic() + timeout
            previous, frame, detail = None, None, "no frame"
            while time.monotonic() < deadline:
                frame = capture(machine, WIDTH, HEIGHT)
                ok, detail = predicate(frame)
                if ok and previous is not None \
                        and compare(previous, frame, masks)[0] == 0:
                    return frame, True, detail
                previous = frame if ok else None
                time.sleep(0.3)
            return frame, False, detail

        # WP12.1: echo «Привет» физическими клавишами, слово ищем глифами.
        machine.mark()
        machine.type("clear\n")
        cleared = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
        machine.mark()
        # Два пробела перед словом: вывод не встаёт вплотную к рамке
        # консоли (x=80), чей столбец ломает точное совпадение глифов,
        # когда DHCP-лог вклинивается в команду и меняет перенос строки
        # (CI 2026-12-31 SMP4: слово на кадре есть, find_word — None).
        machine.type("echo '  ")
        machine.chord("alt-shift")
        machine.type("Ghbdtn")  # ЙЦУКЕН: «Привет»
        machine.chord("alt-shift")
        machine.type("'\n")
        echoed = machine.wait_for(r"re:^  Привет$", 15)
        if echoed:
            frame, found, bg = wait_word(
                lambda: capture(machine, WIDTH, HEIGHT), "Привет",
                lambda f: f[3 * (650 * WIDTH + 900):3 * (650 * WIDTH + 900) + 3])
        else:
            frame, found, bg = capture(machine, WIDTH, HEIGHT), None, b""
        save("cyrillic-echo", frame)
        done[0] = bool(cleared and echoed and found)
        details[0] = (f"echo glyphs at {found}, console bg {tuple(bg)}"
                      if found else f"cleared={cleared} echoed={echoed} glyphs not found")

        def desktop_frame(light):
            """Свернуть консоль и снять устойчивый кадр стола."""
            click(CONSOLE_MIN)
            frame, ok, detail = wait_stable(
                lambda f: (pixel(f, 23, 730) == ELEVATED[light]
                           and pixel(f, *TILE_BEAM) != ACCENT[light]
                           and pixel(f, *BUTTON_TOP) != ACCENT[light],
                           f"island {pixel(f, 23, 730)} tile beam "
                           f"{pixel(f, *TILE_BEAM)}"),
                masks_for("desktop"))
            return frame, ok, detail

        def pulser_frame(light):
            click(BUTTON_CENTER)
            frame, ok, detail = wait_stable(
                lambda f: (pixel(f, PANEL[0] + 20, PANEL[1] + 8) == ELEVATED[light]
                           and pixel(f, *BUTTON_TOP) == ACCENT[light],
                           f"panel fill {pixel(f, PANEL[0] + 20, PANEL[1] + 8)}"),
                masks_for("pulser"))
            click(BUTTON_CENTER)  # закрыть Пульт тем же переключателем
            _, closed, _ = wait_stable(
                lambda f: (pixel(f, *BUTTON_TOP) != ACCENT[light],
                           f"button top {pixel(f, *BUTTON_TOP)}"),
                masks_for("desktop"))
            return frame, ok and closed, f"{detail}; closed={closed}"

        def restore_console():
            click(CONSOLE_TILE, park=False)
            click(CONSOLE_TITLE)

        def settle(name, kind, frame, ok, detail):
            """Сравнить кадр с эталоном или (UPDATE) перезаписать эталон."""
            frames[name] = frame
            save(name, frame)
            if not ok:
                return False, detail
            if UPDATE:
                write_reference(name, frame)
                size = reference_path(name).stat().st_size
                return True, f"reference updated, {size} bytes b64; {detail}"
            diff, checked, peak = compare(read_reference(name), frame,
                                          masks_for(kind))
            return diff == 0, (f"diff {diff}/{checked} px outside masks, "
                               f"peak delta {peak}; {detail}")

        # Тёмная тема — состояние входа после WP15.4 (accent aurora).
        machine.mark()
        machine.type("clear\n")
        machine.wait_for(ROOT_PROMPT_EXPECT, 15)
        frame, ok, detail = desktop_frame(False)
        done[1], details[1] = settle("desktop-dark", "desktop", frame, ok, detail)
        frame, ok, detail = pulser_frame(False)
        done[2], details[2] = settle("pulser-dark", "pulser", frame, ok, detail)

        restore_console()
        machine.mark()
        machine.type("theme light\n")
        light_ack = machine.wait_for("theme light applied, palette generation ", 10)
        frame, ok, detail = desktop_frame(True)
        done[3], details[3] = settle("desktop-light", "desktop", frame,
                                     ok and light_ack, detail)
        frame, ok, detail = pulser_frame(True)
        done[4], details[4] = settle("pulser-light", "pulser", frame, ok, detail)

        # Отрицательные контроли против эталонов (в UPDATE — свежезаписанных).
        if all(frames.get(n) for n in
               ("desktop-dark", "desktop-light", "pulser-dark")):
            ref_dark = read_reference("desktop-dark")
            shift_diff = compare(ref_dark, shifted(frames["desktop-dark"]),
                                 masks_for("desktop"))[0]
            cross_diff = compare(ref_dark, frames["desktop-light"],
                                 masks_for("desktop"))[0]
            pulser_diff = compare(ref_dark, frames["pulser-dark"],
                                  masks_for("desktop"))[0]
            done[5] = shift_diff > 1000 and cross_diff > 1000 and pulser_diff > 100
            details[5] = (f"shifted diff {shift_diff} px, cross-theme diff "
                          f"{cross_diff} px, pulser-vs-desktop diff {pulser_diff} px")
        else:
            details[5] = "frames missing for negative controls"

        # Вернуть гостя WP12.4: консоль развёрнута и в фокусе, тема тёмная.
        restore_console()
        machine.mark()
        machine.type("theme dark\n")
        machine.wait_for("theme dark applied, palette generation ", 10)
    except (OSError, ValueError) as exc:
        details = [d or str(exc) for d in details]
    finally:
        print(f"WP15.12 capture evidence: {evidence}")
    for name, ok, detail in zip(names, done, details):
        report(name, ok, detail or STEPS[name])
