"""Хост-тест WP15.4: полосы тени, стабильность кадра, диагностика diff."""
import wp154_windows as win


def blank(color=win.CONSOLE_BG):
    return bytes(color) * (win.WIDTH * win.HEIGHT)


def paint(frame, x, y, color):
    data = bytearray(frame)
    i = 3 * (y * win.WIDTH + x)
    data[i:i + 3] = bytes(color)
    return bytes(data)


def main():
    base = blank()
    # Чистый фон консоли: не-фона в полосах нет, diff ноль, стабилен.
    assert win.band_non_bg(base) == []
    assert win.band_diff(base, base) == 0
    assert win.bands_identical(base, base)

    # Глиф в левой полосе (172..197, 140..379) — не-фон базового кадра:
    # именно он позже дал бы ложный «потемневший» пиксель (KVM 49 px).
    stale = paint(base, 180, 150, (208, 208, 208))
    assert win.band_non_bg(stale) == [(180, 150, (208, 208, 208))]
    assert not win.bands_identical(stale, base)
    points = win.band_diff_points(stale, base)
    assert points == [(180, 150, (208, 208, 208), win.CONSOLE_BG)]
    assert win.band_diff(stale, base) == 1
    text = win.describe_points(points)
    assert "1 px" in text and "(180,150)" in text, text

    # Новый яркий текст между кадрами тенью не считается.
    assert win.band_diff(base, stale) == 0

    # Затемнение к чёрному в каждой полосе считается и локализуется.
    shadowed = base
    for x, y in ((180, 150), (610, 200), (300, 410)):
        shadowed = paint(shadowed, x, y, (0, 0, 0))
    points = win.band_diff_points(base, shadowed)
    assert [(x, y) for x, y, _, _ in points] == [(180, 150), (610, 200),
                                                 (300, 410)]
    assert "bbox x180..610 y150..410" in win.describe_points(points)

    # Вне полос (тело окна, курсор-парковка, часы) diff не видит.
    outside = paint(base, 400, 250, (0, 0, 0))
    outside = paint(outside, 60, 660, (0, 0, 0))
    assert win.band_diff(base, outside) == 0
    assert win.bands_identical(base, outside)
    print("wp154 windows host test: ok")


if __name__ == "__main__":
    main()
