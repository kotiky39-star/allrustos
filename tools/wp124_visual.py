"""WP12.4. Сравнение полного RGB каждого выбранного компонента, без масок."""
from pathlib import Path
import tempfile
import time

WIDTH, HEIGHT = 1024, 768
# Не подгоняем размеры и положение под текущий кадр — сдвиг тоже регрессия.
# WP15.7: регулятора-динамика справа внизу больше нет; третья сцена —
# полоса обоев справа от консоли, та же строгость сравнения.
SCENES = (("title", 80, 40, 864, 40),
          ("core", 0, 688, 76, 80),
          ("wallpaper-right", 944, 480, 80, 208))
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


def _ppm_total_size(path):
    """Полный размер файла по его заголовку или None, пока заголовок не дописан."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return None
    offset = 0
    fields = []
    while len(fields) < 3:
        end = head.find(b"\n", offset)
        if end < 0:
            return None
        line = head[offset:end].strip()
        offset = end + 1
        if line.startswith(b"#"):
            continue
        fields.append(line)
    if fields[0] != b"P6" or fields[2] != b"255":
        return None
    try:
        w, h = (int(v) for v in fields[1].split())
    except ValueError:
        return None
    if w <= 0 or h <= 0:
        return None
    return offset + w * h * 3


def capture(machine, width, height, timeout=10):
    """Каждый запрос получает новый путь, чтобы не принять устаревший снимок.

    HMP screendump асинхронен: приглашение монитора возвращается до того, как
    QEMU допишет PPM (корутина ждёт обновления консоли и пишет файл по
    частям). Под нагрузкой KVM SMP=8 файл успевал содержать лишь часть строк
    (608256 из 2359296 байт) к моменту чтения, и строгий read_ppm падал.
    Ждём именно завершённости записи: размер файла достиг полного размера,
    объявленного его собственным заголовком. Проверка формата и размеров
    остаётся за read_ppm и не ослабляется; по истечении timeout он же даёт
    точную диагностику усечённого/неверного файла.
    """
    with tempfile.TemporaryDirectory(dir="build") as root:
        path = Path(root).resolve() / "frame.ppm"
        machine.monitor(f"screendump {path}")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            total = _ppm_total_size(path)
            if total is not None:
                try:
                    if path.stat().st_size >= total:
                        break
                except OSError:
                    pass
            time.sleep(0.02)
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
    # Третья точка — заливка острова задач (бывший регулятор убран в WP15.7).
    for x, y, color in ((400, 60, surface), (23, 730, elevated), (128, 730, elevated)):
        if crop(frame, 1024, 768, x, y, 1, 1) != color:
            return False
    return True


def presented_frame(machine, light):
    # Строка «theme applied» подтверждает изменение палитры, не предъявление
    # GOP-кадра. Монитор может ещё вернуть предыдущую тему. Не ждать совпадения
    # с эталоном: первый кадр с новой палитрой проверяется сразу и без повторов.
    deadline = time.monotonic() + 6
    probes = 0
    last_error = None
    while time.monotonic() < deadline:
        probes += 1
        try:
            frame = capture(machine, 1024, 768,
                            timeout=max(0.1, deadline - time.monotonic()))
        except (OSError, ValueError) as err:
            # Транзиентный сбой захвата (усечённый screendump) — не доказательство
            # отсутствия палитры; повторяем до дедлайна, критерии не меняются.
            last_error = err
            time.sleep(0.08)
            continue
        if palette_ready(frame, light):
            print(f"visual: palette presented after {probes} capture(s)")
            return frame
    raise ValueError(f"palette not presented after {probes} captures"
                     + (f"; last capture error: {last_error}" if last_error else ""))


def check_frame(baseline, frame, *, light):
    """Compare every RGB pixel in three static controls, never text or the top clock."""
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


def check_guest(machine, report):
    """Perform the stock shell action and capture newly presented GOP RGB in each phase."""
    evidence = Path(tempfile.mkdtemp(prefix="wp124-visual-", dir="build")).resolve()

    def grab(phase, light):
        theme = "light" if light else "dark"
        machine.mark()
        machine.type(f"theme {theme}\n")
        if not machine.wait_for(f"theme {theme} applied, palette generation ", 10):
            raise ValueError(f"{phase}: no fresh theme acknowledgement")
        frame = presented_frame(machine, light)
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
        report(f"WP12.4 {phase}", True, str(evidence))
        phase = "light contrast"
        light = grab("light", True)
        ok, rows = check_frame(baseline, light, light=True)
        report(f"WP12.4 {phase}", ok, "; ".join(rows))
        phase = "dark restored"
        restored = grab("restored", False)
        ok, rows = check_frame(baseline, restored, light=False)
        report(f"WP12.4 {phase}", ok, "; ".join(rows))
    except (OSError, ValueError) as exc:
        report(f"WP12.4 {phase}", False, str(exc))
    finally:
        print(f"WP12.4 capture evidence: {evidence}")
