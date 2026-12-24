"""WP8.8: capture() обязан дожидаться завершения асинхронного screendump.

Регрессия SMP=8 KVM: HMP screendump возвращает приглашение до окончания
записи PPM, файл содержал 608256 из 2359296 байт, и строгий read_ppm ронял
assistant-preview при исправном госте. Фейковый монитор пишет кадр по частям
с паузами, как QEMU под нагрузкой; критерии формата не ослабляются.
"""
import os
import threading
import time
import unittest

from wp124_visual import capture

HEADER = b"P6\n1024 768\n255\n"
PAYLOAD = b"\x1c\x20\x30" * (1024 * 768)


class SlowScreendump:
    """Пишет PPM частями: сначала ровно объём из упавшего лога SMP=8."""

    def __init__(self, chunks):
        self.chunks = chunks

    def monitor(self, command):
        path = command.split()[1]
        data = HEADER + PAYLOAD

        def write():
            with open(path, "wb") as f:
                pos = 0
                for size, pause in self.chunks:
                    f.write(data[pos:pos + size])
                    f.flush()
                    pos += size
                    time.sleep(pause)
                f.write(data[pos:])
                f.flush()

        threading.Thread(target=write, daemon=True).start()
        time.sleep(0.02)  # как Machine.monitor: приглашение уже вернулось


class CaptureCompletion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs("build", exist_ok=True)  # capture() пишет в build/

    def test_waits_for_partial_screendump(self):
        machine = SlowScreendump([(len(HEADER) + 608256, 0.4), (700000, 0.4)])
        self.assertEqual(capture(machine, 1024, 768), PAYLOAD)

    def test_truncated_forever_still_fails_strict(self):
        machine = SlowScreendump([(len(HEADER) + 608256, 60)])
        with self.assertRaisesRegex(ValueError, "expected 2359296 bytes"):
            capture(machine, 1024, 768, timeout=0.3)

    def test_wrong_dimensions_fail_fast(self):
        class WrongDims:
            def monitor(self, command):
                path = command.split()[1]
                with open(path, "wb") as f:
                    f.write(b"P6\n640 480\n255\n" + b"\x00" * (640 * 480 * 3))

        with self.assertRaisesRegex(ValueError, "expected 1024x768"):
            capture(WrongDims(), 1024, 768, timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
