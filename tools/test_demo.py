"""Хост-тесты проверки журнала demo. Гостевой запуск выполняет tools/smoketest.py."""
import unittest

from smoketest import demo_error


def sample(count):
    # Потоки перемежаются, меняют CPU, после Z идут числовые имена.
    rows = []
    for step in (1, 2, 3, 4):
        for i in reversed(range(count)):
            label = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[i] if i < 26 else str(i + 1)
            rows.append(f"  [thread {label} pid {10+i} cpu {step % 2}] step {step} at tick {step+10}")
    rows.append(f"all demo threads finished: {count}")
    return "\n".join(rows)


class DemoTest(unittest.TestCase):
    def test_complete(self):
        for cpus, threads in ((2, 3), (4, 4), (8, 8), (9, 9), (27, 27), (32, 32)):
            with self.subTest(cpus=cpus):
                self.assertIsNone(demo_error(sample(threads), cpus))

    def test_old_cap_even_with_success_message(self):
        self.assertIsNotNone(demo_error(sample(8).replace("finished: 8", "finished: 9"), 9))

    def test_malformed(self):
        good = sample(8)
        bad = [
            good.replace("cpu 1", "cpu 0"),
            good.replace("cpu 1", "cpu 8", 1),
            good.replace("pid 11", "pid 10"),
            good.replace("pid 11", "pid 30", 1),
            good.replace("pid 11", "pid 0"),
            good.replace("thread A ", "thread G "),
            good.replace("step 2", "step 3", 1),
            good.replace("step 4", "step 5", 1),
            good.replace("finished: 8", "finished: 7"),
            good.replace("at tick", "?", 1),
            "demo: wait failed\n" + good,
            "\n".join(good.splitlines()[1:]),
            "\n".join(good.splitlines()[:-1]),
            good.splitlines()[0] + "\n" + good,
        ]
        for i, text in enumerate(bad):
            with self.subTest(case=i):
                self.assertIsNotNone(demo_error(text, 8))


if __name__ == "__main__":
    unittest.main()
