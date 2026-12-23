"""Хостовые проверки координат, формата кадров и запрета ложного PASS."""
from pathlib import Path
import unittest
from native_gui_smoke import (compare_current, current_palette, launcher_center,
                              launcher_menu, stencil, LAUNCHER, LAUNCHER_MATTE,
                              NOTES, DARK_MENU, WHITE, BLACK)

W, H = 1024, 768


def rect(data, w, x, y, cols, rows, payload):
    for i in range(rows):
        offset = 3 * ((y + i) * w + x)
        data[offset:offset+cols*3] = payload[i*cols*3:(i+1)*cols*3]


def flat(w, h, light=False):
    b = bytearray((b"\xf6" if light else b"\x09") * (w * h * 3))
    if (w, h) == (W, H):
        rect(b, w, 80, 40, 864, 40, (WHITE if light else b"\x17" * 3) * (864 * 40))
    return b


def draw_icon(b, w, h, x):
    rect(b, w, x - 8, h - 56, 16, 16, stencil(LAUNCHER, WHITE, LAUNCHER_MATTE))


def pair():
    dark, light = flat(W, H), flat(W, H, True)
    for frame in dark, light:
        draw_icon(frame, W, H, 394)
    return dark, light


class NativeGuiHost(unittest.TestCase):
    def test_exact_anchor_for_different_visible_shelf_locations_and_widths(self):
        for w, x in [(640, 210), (799, 330), (800, 360), (1024, 316), (1024, 394)]:
            b = flat(w, H)
            draw_icon(b, w, H, x)
            self.assertEqual(launcher_center(b, w, H), (x, 720))

    def test_no_guess_for_unpainted_duplicate_or_corrupted(self):
        b = flat(W, H)
        with self.assertRaisesRegex(ValueError, "found 0"):
            launcher_center(b, W, H)
        draw_icon(b, W, H, 394)
        b[3 * (712 * W + 386)] ^= 1
        with self.assertRaisesRegex(ValueError, "found 0"):
            launcher_center(b, W, H)
        draw_icon(b, W, H, 394)
        draw_icon(b, W, H, 342)
        with self.assertRaisesRegex(ValueError, "found 2"):
            launcher_center(b, W, H)

    def test_only_real_notes_glyph_inside_correctly_anchored_menu(self):
        for w, cx, light in [(640, 210, True), (1024, 394, False), (1024, 985, False)]:
            b = flat(w, H, light)
            self.assertIsNone(launcher_menu(b, w, H, (cx, 720)))
            x, y = min(cx-(46 if w >= 800 else 36)//2, w-240), 460
            fill = WHITE if light else DARK_MENU
            rect(b, w, x, y, 240, 220, fill * (240*220))
            self.assertIsNone(launcher_menu(b, w, H, (cx, 720)))
            rect(b, w, x+22, y+55, 16, 16, stencil(NOTES, BLACK if light else WHITE, fill))
            self.assertEqual(launcher_menu(b, w, H, (cx, 720)), (x+64, 523))
            self.assertIsNone(launcher_menu(b, w, H, (x-60, 720)))

    def test_full_dark_light_restored_current_scene(self):
        dark, light = pair()
        self.assertTrue(current_palette(dark, False))
        self.assertFalse(current_palette(dark, True))
        ok, rows = compare_current(dark, light, light=True)
        self.assertTrue(ok, rows)
        self.assertEqual(len(rows), 4)
        self.assertTrue(compare_current(dark, dark, light=False)[0])

    def test_reject_stale_light_and_three_changed_palette_samples(self):
        dark, light = pair()
        self.assertFalse(compare_current(dark, dark, light=True)[0])
        partial = dark.copy()
        for x, y in ((400, 60), (23, 730), (964, 726)):
            i = 3*(y*W+x)
            partial[i:i+3] = light[i:i+3]
        self.assertTrue(current_palette(partial, True))
        self.assertFalse(compare_current(dark, partial, light=True)[0])

    def test_one_outlier_in_each_full_crop_and_moving_launcher(self):
        dark, light = pair()
        for x, y in ((401, 57), (12, 731), (988, 701), (404, 740)):
            b = dark.copy()
            b[3 * (W * y + x)] ^= 4
            self.assertFalse(compare_current(dark, b, light=False)[0], (x, y))
        moved = flat(W, H, True)
        draw_icon(moved, W, H, 342)
        self.assertFalse(compare_current(dark, moved, light=True)[0])
        self.assertTrue(compare_current(dark, light, light=True)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
