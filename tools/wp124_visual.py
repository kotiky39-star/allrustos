"""WP12.4. Сравнение полного RGB каждого выбранного компонента, без масок."""
from pathlib import Path
import tempfile
import time

WIDTH, HEIGHT = 1024, 768
# Не подгоняем размеры и положение под текущий кадр — сдвиг тоже регрессия.
SCENES = (("title", 80, 40, 864, 40),
          ("core", 0, 688, 76, 80),
          ("regulator", 944, 688, 80, 80))
TOLERANCE = 1  # на канал, ни одного выброса за пределы
LIGHT_MIN_DELTA = 32  # на канал для пикселей, доказывающих смену темы


def read_ppm(path, width, height):
    """Формат screendump QEMU: P6, по байту на канал. Не обрезать первый пиксель."""
    with open(path, "rb") as f:
        if f.readline().strip() != b"P6":
            raise ValueError(f"{path}: expected P6")
        dims = f.readline()
        while dims.startswith(b"#"):
            dims = f.readline()
        if dims.split() != [str(width).encode(), str(height).encode()]:
            raise ValueError(f"{path}: expected {width}x{height}, got {dims!r}")
        if f.readline().strip() != b"255":
            raise ValueError(f"{path}: expected 8 bits per channel")
        count = width * height * 3
        data = f.read(count + 1)
        if len(data) != count:
            raise ValueError(f"{path}: expected {count} bytes, got {len(data)}")
        return data


def capture(machine, width, height):
    """Каждый запрос получает новый путь, чтобы не принять устаревший снимок."""
    with tempfile.TemporaryDirectory(dir="build") as root:
        path = Path(root).resolve() / "frame.ppm"
        machine.monitor(f"screendump {path}")
        return read_ppm(path, width, height)


def crop(frame, width, height, x, y, w, h):
    if (len(frame) != width * height * 3 or min(x, y) < 0 or min(w, h) <= 0
            or x + w > width or y + h > height):
        raise ValueError("invalid RGB buffer or comparison rectangle")
    return b"".join(frame[3*(r*width+x):3*(r*width+x+w)] for r in range(y, y+h))


def difference(expected, actual, *, min_delta=TOLERANCE + 1):
    """Число пикселей с Δ >= min_delta, максимальная ошибка канала, первый пиксель."""
    if not expected or len(expected) != len(actual) or len(actual) % 3:
        raise ValueError("incompatible RGB buffers")
    count, peak, first = 0, 0, None
    for i in range(0, len(actual), 3):
        delta = max(abs(expected[j] - actual[j]) for j in range(i, i+3))
        peak = max(peak, delta)
        if delta >= min_delta:
            if first is None:
                first = i // 3
            count += 1
    return count, peak, first


def palette_ready(frame, light):
    """Три точки заливки, а не утверждение о корректности картинки."""
    surface = bytes.fromhex("ffffff" if light else "141722")
    elevated = bytes.fromhex("ffffff" if light else "1c2030")
    for x, y, color in ((400, 60, surface), (23, 730, elevated), (964, 726, elevated)):
        if crop(frame, 1024, 768, x, y, 1, 1) != color:
            return False
    return True


def presented_frame(machine, light, palette=palette_ready):
    # Строка «theme applied» подтверждает изменение палитры, не предъявление
    # GOP-кадра. Монитор может ещё вернуть предыдущую тему. Не ждать совпадения
    # с эталоном: первый кадр с новой палитрой проверяется сразу и без повторов.
    deadline = time.monotonic() + 6
    probes = 0
    while time.monotonic() < deadline:
        frame = capture(machine, 1024, 768)
        probes += 1
        if palette(frame, light):
            print(f"visual: palette presented after {probes} capture(s)")
            return frame
    raise ValueError(f"palette not presented after {probes} captures")


def check_frame(baseline, frame, *, light):
    """Compare every RGB pixel in three static controls, never text or tray clock."""
    passed = palette_ready(frame, light)
    rows = []
    min_delta = LIGHT_MIN_DELTA if light else TOLERANCE + 1
    for name, x, y, w, h in SCENES:
        rect = (WIDTH, HEIGHT, x, y, w, h)
        count, peak, first = difference(crop(baseline, *rect), crop(frame, *rect), min_delta=min_delta)
        point = "-" if first is None else f"{x + first % w},{y + first // w}"
        rows.append(f"{name}: delta>={min_delta} {count}/{w*h}; peak={peak}; first={point}")
        passed &= count * 4 >= w*h if light else count == 0
    return passed, rows


def check_guest(machine, report, *, palette=palette_ready, compare=check_frame, baseline_check=None):
    """Perform the stock shell action and capture newly presented GOP RGB in each phase."""
    evidence = Path(tempfile.mkdtemp(prefix="wp124-visual-", dir="build")).resolve()

    def grab(phase, light):
        theme = "light" if light else "dark"
        machine.mark()
        machine.type(f"theme {theme}\n")
        if not machine.wait_for(f"theme {theme} applied, palette generation ", 10):
            raise ValueError(f"{phase}: no fresh theme acknowledgement")
        frame = presented_frame(machine, light, palette)
        (evidence / f"{phase}.ppm").write_bytes(f"P6\n{WIDTH} {HEIGHT}\n255\n".encode() + frame)
        return frame

    phase = "dark baseline"
    try:
        # Force a known starting accent before the baseline; do not touch it between phases.
        machine.mark()
        machine.type("accent aurora\n")
        if not machine.wait_for("accent aurora applied, palette generation ", 10):
            raise ValueError("no fresh accent acknowledgement")
        baseline = grab("dark", False)
        if baseline_check is not None:
            baseline_check(baseline)
        report(f"WP12.4 {phase}", True, str(evidence))
        phase = "light contrast"
        light = grab("light", True)
        ok, rows = compare(baseline, light, light=True)
        report(f"WP12.4 {phase}", ok, "; ".join(rows))
        phase = "dark restored"
        restored = grab("restored", False)
        ok, rows = compare(baseline, restored, light=False)
        report(f"WP12.4 {phase}", ok, "; ".join(rows))
    except (OSError, ValueError) as exc:
        report(f"WP12.4 {phase}", False, str(exc))
    finally:
        print(f"WP12.4 capture evidence: {evidence}")
