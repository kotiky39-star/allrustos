"""Offline regression controls using genuine historical screenshots as input only."""
from pathlib import Path
import tempfile
import unittest
import sys
from wp124_visual import WIDTH, HEIGHT, check_frame, read_ppm, difference
ARCHIVE = Path(sys.argv.pop(1))

def screenshot(name):
    return read_ppm(ARCHIVE / f"console-{name}.ppm", WIDTH, HEIGHT)

class VisualReplay(unittest.TestCase):
    def test_real_archived_light(self):
        passed, rows = check_frame(screenshot("dark"), screenshot("light"), light=True)
        print("actual historical frame, dark -> light:", *rows, sep="\n")
        self.assertTrue(passed)
    def test_real_archived_dark_pair(self):
        passed, rows = check_frame(screenshot("dark"), screenshot("blink-1"), light=False)
        print("actual historical dark pair:", *rows, sep="\n")
        self.assertTrue(passed)
    def test_reject_stale_light_and_partial_change(self):
        dark = screenshot("dark")
        self.assertFalse(check_frame(dark, dark, light=True)[0])
        modified = bytearray((v+2 if v <= 253 else v-2 for v in dark))
        for x, y in ((400, 60), (23, 730), (128, 730)):
            i = (WIDTH*y+x)*3
            modified[i:i+3]=b"\xff\xff\xff"
        self.assertFalse(check_frame(dark, modified, light=True)[0])
    def test_tolerance_and_single_restored_regression(self):
        self.assertEqual(difference(b"\x20\x20\x20", b"\x21\x1f\x20"), (0, 1, None))
        dark = screenshot("dark")
        modified = bytearray(dark)
        modified[(40*WIDTH+80)*3] ^= 128
        self.assertFalse(check_frame(dark, modified, light=False)[0])
    def test_p6_exact_payload(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "frame"
            sample = b"P6\n# QEMU\n1 1\n255\n\x0a\x20\x23"
            p.write_bytes(sample)
            self.assertEqual(read_ppm(p, 1, 1), b"\x0a\x20\x23")
            for bad in (sample[:-1], sample+b"x", sample.replace(b"1 1", b"1 2")):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    read_ppm(p, 1, 1)

if __name__ == "__main__":
    unittest.main(verbosity=2)
