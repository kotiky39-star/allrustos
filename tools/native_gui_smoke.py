"""WP12.3/12.4: PS/2 и RGB приёмка нативной полки без предположений о числе окон."""
from pathlib import Path
import re
import tempfile
import time

from wp124_visual import (WIDTH, HEIGHT, LIGHT_MIN_DELTA, TOLERANCE, capture,
                          check_guest, crop, difference)

# 16×16 внутри native 20px значка. Каналы сравниваются без порога
# и без коррекции кадров. Число окон/закреплений меняет координаты, но не маску.
LAUNCHER = (
    "11101110", "11101110", "11101110", "00000000",
    "11101110", "11101110", "11101110", "00000000",
)
NOTES = (
    "01111111", "11000001", "01011101", "11000001",
    "01011101", "11000001", "01000001", "01111111",
)
WHITE, BLACK = b"\xff" * 3, b"\0" * 3
LAUNCHER_MATTE = bytes.fromhex("211e19")
DARK_MENU = bytes.fromhex("1c2030")
RESTORED_CROPS = (
    ("title", 80, 40, 864, 40),
    ("left desktop", 0, 688, 76, 80),
    ("right desktop", 944, 688, 80, 80),
)


def stencil(grid, ink, matte):
    return b"".join(ink if grid[y // 2][x // 2] == "1" else matte
                    for y in range(16) for x in range(16))


def launcher_center(frame, width, height):
    """Найти единственный видимый Launcher в реально предъявленном кадре."""
    if len(frame) != width * height * 3 or width < 640 or height < 480:
        raise ValueError("invalid framebuffer for the native shelf")
    y = height - 56  # shelf Layout: top H−69, 42px slot, centered 20px icon, +2
    row = frame[3 * width * y:3 * width * (y + 1)]
    expected = stencil(LAUNCHER, WHITE, LAUNCHER_MATTE)
    hits = []
    for x in range(width - 15):
        if row[x * 3:x * 3 + 18] == WHITE * 6 and crop(frame, width, height, x, y, 16, 16) == expected:
            hits.append((x + 8, y + 8))
    if len(hits) != 1:
        raise ValueError(f"expected exactly one presented Launcher, found {len(hits)}")
    return hits[0]


def launcher_menu(frame, width, height, core):
    """Проверить нарисованный Notes в первой строке, затем вернуть point in hitbox."""
    # Shelf has a 46px slot at W≥800 and a 36px slot below. desktop launcher
    # anchors to the last presented shelf slot, clamped to width−240.
    slot_width = 46 if width >= 800 else 36
    x = min(core[0] - slot_width // 2, width - 240)
    y = height - 80 - 220 - 8
    sample = crop(frame, width, height, x + 224, y + 62, 1, 1)
    if sample not in (WHITE, DARK_MENU):
        return None
    ink = BLACK if sample == WHITE else WHITE
    if crop(frame, width, height, x + 22, y + 55, 16, 16) != stencil(NOTES, ink, sample):
        return None
    return x + 64, y + 46 + 17


def observe(machine, width, height, output, recognize):
    """Сохранять именно захваченный кадр, без перерисовки и без новых событий."""
    deadline = time.monotonic() + 6
    detail = "not presented"
    while time.monotonic() < deadline:
        try:
            frame = capture(machine, width, height)
            if point := recognize(frame):
                output.write_bytes(f"P6\n{width} {height}\n255\n".encode() + frame)
                return point
        except ValueError as exc:
            detail = str(exc)
    raise ValueError(f"{output.stem}: {detail}")


def mouse_launcher_notes(machine, notes_ready):
    """Два исходных реальных mouse действия и Close; не заменять их командой shell."""
    fb = re.search(r"\bFramebuffer (\d+)x(\d+) stride ", machine.text())
    if not fb:
        raise ValueError("нет размеров фреймбуфера в логе")
    width, height = map(int, fb.groups())
    if not 640 <= width <= 4096 or not 480 <= height <= 4096:
        raise ValueError(f"неподдерживаемая геометрия WP12.3: {width}x{height}")
    evidence = Path(tempfile.mkdtemp(prefix="wp123-launcher-", dir="build")).resolve()
    core = observe(machine, width, height, evidence / "closed.ppm",
                   lambda frame: launcher_center(frame, width, height))
    machine.mouse_move(*core)
    machine.mouse_click()
    notes = observe(machine, width, height, evidence / "launcher.ppm",
                    lambda frame: launcher_menu(frame, width, height, core))
    machine.mouse_move(notes[0] - core[0], notes[1] - core[1])
    machine.mark()
    machine.mouse_click()
    # Как и прежде, маркер готовности идёт только после create_window + redraw.
    if not machine.wait_for(notes_ready, 15):
        return False
    # Та же кнопка Close стандартных Заметок 200,100,400×300.
    close = (579, 121)
    machine.mouse_move(close[0] - notes[0], close[1] - notes[1])
    machine.mark()
    machine.mouse_click()
    return machine.wait_for("notes: done", 10)


def current_palette(frame, light):
    """Только свидетель предъявления: реальные нейтральный заголовок и обои."""
    caption = bytes.fromhex("ffffff" if light else "171717")
    wallpaper = bytes.fromhex("f6f6f6" if light else "090909")
    return all(crop(frame, WIDTH, HEIGHT, x, y, 1, 1) == rgb for x, y, rgb in
               ((400, 60, caption), (23, 730, wallpaper), (964, 726, wallpaper)))


def compare_current(baseline, frame, *, light):
    """Полные RGB crop, старые границы/допуски плюс реальный центр Launcher."""
    passed = current_palette(frame, light)
    try:
        x, y = anchor = launcher_center(baseline, WIDTH, HEIGHT)
        if launcher_center(frame, WIDTH, HEIGHT) != anchor:
            return False, ["presented Launcher moved between identical desktop scenes"]
    except ValueError as exc:
        return False, [str(exc)]
    regions = RESTORED_CROPS + (("launcher", x - 24, y - 26, 48, 52),)
    rows = []
    min_delta = LIGHT_MIN_DELTA if light else TOLERANCE + 1
    for name, x, y, w, h in regions:
        rect = (WIDTH, HEIGHT, x, y, w, h)
        count, peak, first = difference(crop(baseline, *rect), crop(frame, *rect), min_delta=min_delta)
        point = "-" if first is None else f"{x + first % w},{y + first // w}"
        rows.append(f"{name}: delta>={min_delta} {count}/{w*h}; peak={peak}; first={point}")
        # Как в WP12.4 ранее: ≥25% заметно меняются; восстановление ±1 на канал.
        passed &= count * 4 >= w*h if light else count == 0
    return passed, rows


def check_native_visual(machine, report):
    check_guest(machine, report, palette=current_palette, compare=compare_current,
                baseline_check=lambda frame: launcher_center(frame, WIDTH, HEIGHT))
