"""Хост-тест WP15.12: маски, сравнение, отрицательные контроли, глифы WP12.1."""
import tempfile
from pathlib import Path

import wp1512_frames as frames


def synthetic():
    """Детерминированный «кадр»: градиент, чувствительный к сдвигу и теме."""
    data = bytearray(frames.WIDTH * frames.HEIGHT * 3)
    for y in range(frames.HEIGHT):
        for x in range(frames.WIDTH):
            i = 3 * (y * frames.WIDTH + x)
            data[i] = (x * 7 + y) % 256
            data[i + 1] = (y * 5 + x // 3) % 256
            data[i + 2] = (x + y * 11) % 256
    return bytes(data)


def paint(frame, rect, color):
    data = bytearray(frame)
    x, y, w, h = rect
    for yy in range(y, y + h):
        for xx in range(x, x + w):
            i = 3 * (yy * frames.WIDTH + xx)
            data[i:i + 3] = bytes(color)
    return bytes(data)


def main():
    base = synthetic()
    masks = frames.masks_for("desktop")

    diff, checked, _ = frames.compare(base, base, masks)
    assert diff == 0 and 0 < checked < frames.WIDTH * frames.HEIGHT, (diff, checked)

    # Часы и значки корня маскируются: их изменение — не регрессия.
    changed = paint(base, frames.STATUS_MASK, (255, 0, 0))
    changed = paint(changed, frames.CLOCK_MASK, (255, 0, 0))
    changed = paint(changed, frames.icon_masks()[0], (0, 255, 0))
    changed = paint(changed, frames.icon_masks()[-1], (0, 0, 255))
    assert frames.compare(base, changed, masks)[0] == 0

    # Панель Пульта из маски значков вырезана: её пиксели проверяются.
    changed = paint(base, (390, 50, 30, 30), (255, 255, 255))
    assert frames.compare(base, changed, frames.masks_for("pulser"))[0] > 0
    assert frames.compare(base, changed, masks)[0] == 0  # под значками стола

    # Кольцо обводки кнопки маскируется в обоих кадрах: сглаживание
    # углов недетерминированно и на закрытом столе (light Δ=2).
    changed = paint(base, frames.BUTTON_RING[0], (255, 0, 255))
    assert frames.compare(base, changed, frames.masks_for("pulser"))[0] == 0
    assert frames.compare(base, changed, masks)[0] == 0

    # Отрицательные контроли: сдвиг и «чужая тема» (инверсия) не проходят.
    assert frames.compare(base, frames.shifted(base), masks)[0] > 1000
    inverted = bytes(255 - b for b in base)
    assert frames.compare(base, inverted, masks)[0] > 1000

    # Допуск 1 на канал: +1 проходит, +2 — нет.
    one = bytearray(base)
    one[3 * (400 * frames.WIDTH + 512)] += 1
    assert frames.compare(base, bytes(one), masks)[0] == 0
    one[3 * (400 * frames.WIDTH + 512)] += 1
    assert frames.compare(base, bytes(one), masks)[0] == 1

    # Эталон пишется и читается обратно байт в байт, gzip детерминирован.
    # В репозитории только base64-текст: бинарный .ppm.gz не проходит
    # через GitHub-коннектор (UTF-8 only) и в клоне отсутствовал.
    with tempfile.TemporaryDirectory() as root:
        frames.REF_DIR = Path(root)
        frames.write_reference("probe", base)
        first = frames.reference_path("probe").read_bytes()
        frames.write_reference("probe", base)
        assert frames.reference_path("probe").read_bytes() == first
        assert frames.read_reference("probe") == base
        assert frames.reference_path("probe").name == "probe.ppm.gz.b64"
        assert not (Path(root) / "probe.ppm.gz").exists()
        lines = first.decode("ascii").splitlines()
        assert lines and all(0 < len(line) <= 76 for line in lines)

    # WP12.1: слово находится по глифам, рамки UNKNOWN — нет.
    glyphs = frames.cyrillic_glyphs()
    assert len(glyphs) == 66
    bg = bytes((0x14, 0x17, 0x22))
    frame = bytearray(bg * (frames.WIDTH * frames.HEIGHT))
    word = "Привет"
    for n, char in enumerate(word):
        for r, byte in enumerate(frames.glyph_for(glyphs, char)):
            for c in range(8):
                if byte & (0x80 >> c):
                    i = 3 * ((100 + r) * frames.WIDTH + 88 + 8 * n + c)
                    frame[i:i + 3] = b"\xff\xff\xff"
    assert frames.find_word(bytes(frame), word, bg) == (88, 100)
    unknown = [0x00, 0x00, 0x7E, 0x42, 0x42, 0x42, 0x42, 0x42,
               0x42, 0x42, 0x42, 0x42, 0x7E, 0x00, 0x00, 0x00]
    frame = bytearray(bg * (frames.WIDTH * frames.HEIGHT))
    for n in range(len(word)):
        for r, byte in enumerate(unknown):
            for c in range(8):
                if byte & (0x80 >> c):
                    i = 3 * ((100 + r) * frames.WIDTH + 88 + 8 * n + c)
                    frame[i:i + 3] = b"\xff\xff\xff"
    assert frames.find_word(bytes(frame), word, bg) is None

    # wait_word: глифы предъявлены не первым кадром (композитор позже
    # serial-echo) — ожидание находит их; без глифов честно None.
    good = bytearray(bg * (frames.WIDTH * frames.HEIGHT))
    for n, char in enumerate(word):
        for r, byte in enumerate(frames.glyph_for(glyphs, char)):
            for c in range(8):
                if byte & (0x80 >> c):
                    i = 3 * ((100 + r) * frames.WIDTH + 88 + 8 * n + c)
                    good[i:i + 3] = b"\xff\xff\xff"
    blank = bytes(bg * (frames.WIDTH * frames.HEIGHT))
    shots = iter([blank, blank, bytes(good)])
    now = [0.0]
    frame, found, got_bg = frames.wait_word(
        lambda: next(shots), word, lambda f: bg, timeout=5,
        sleep=lambda dt: now.__setitem__(0, now[0] + dt),
        clock=lambda: now[0])
    assert found == (88, 100) and got_bg == bg, (found, got_bg)
    now[0] = 0.0
    frame, found, _ = frames.wait_word(
        lambda: blank, word, lambda f: bg, timeout=0.5,
        sleep=lambda dt: now.__setitem__(0, now[0] + dt),
        clock=lambda: now[0])
    assert found is None
    print("wp1512 frames host test: ok")


if __name__ == "__main__":
    main()
