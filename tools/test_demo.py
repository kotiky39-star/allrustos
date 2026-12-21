"""Хост-тесты журналов demo и приглашения shell; без запуска гостя."""
from types import SimpleNamespace
import unittest

from boot_health_smoke import READY as HEALTH_READY, ROOT as HEALTH_ROOT, TIMEOUT as HEALTH_TIMEOUT, _finished
from shell_prompt import ROOT_PROMPT_EXPECT, root_prompt_after, starts_root_prompt
from smoketest import ANSI, DUMP_TAIL_PROMPT, Machine, demo_error
from wp166_preview_smoke import BAD as PREVIEW_BAD, _expect_return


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


class Transcript:
    """Реальные методы проверки журнала без создания Machine и запуска QEMU."""
    proc = SimpleNamespace(poll=lambda: 0)
    wp86_slow_profile = 0
    offset = 0
    wait_for = Machine.wait_for
    matches = Machine.matches

    def __init__(self, data):
        self.data = data

    def text(self):
        return ANSI.sub(b"", self.data).decode("utf-8", "replace")


class ShellPromptTest(unittest.TestCase):
    def test_root_prompt_in_plain_and_ansi_logs(self):
        for name in (b"qah", b"cos"):
            for prompt in (name + b":/$ ", b"\x1b[1;32m" + name + b"\x1b[0m:\x1b[1;34m/\x1b[0m$ "):
                with self.subTest(prompt=prompt):
                    log = Transcript(b"boot\r\n" + prompt)
                    self.assertTrue(log.wait_for(ROOT_PROMPT_EXPECT, 1))
                    self.assertTrue(starts_root_prompt(log.text().splitlines()[-1]))

    def test_root_prompt_is_not_a_substring_or_another_directory(self):
        for row in (b"myqah:/$ ", b"not-cos:/$ ", b"qah:/docs$ ", b"cos:/docs$ ",
                    b"qah:/$not-a-prompt", b"cos:/$not-a-prompt"):
            with self.subTest(row=row):
                log = Transcript(b"boot\n" + row)
                self.assertFalse(log.wait_for(ROOT_PROMPT_EXPECT, 1))
                self.assertFalse(starts_root_prompt(log.text().splitlines()[-1]))

    def test_prompt_must_follow_result_and_keep_requested_anchor(self):
        strict = root_prompt_after("re:^exact result$", at_line_start=True)
        pipeline = root_prompt_after(r"re:^hello\.elf$")
        for name in (b"qah", b"cos"):
            root = name + b":/$ "
            with self.subTest(name=name):
                self.assertTrue(Transcript(b"exact result\n" + root).matches(strict))
                self.assertFalse(Transcript(root + b"\nexact result").matches(strict))
                self.assertFalse(Transcript(b"exact result\ninline " + root).matches(strict))
                self.assertTrue(Transcript(b"hello.elf\n" + root).matches(pipeline))
                self.assertFalse(Transcript(root + b"\nhello.elf\n").matches(pipeline))

    def test_boot_health_return_for_both_names(self):
        prefix = (HEALTH_ROOT + "\n" + HEALTH_READY + "\n" + HEALTH_TIMEOUT + "\n").encode()
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(_finished(Transcript(prefix + b"[exit code 3]\n" + root), HEALTH_TIMEOUT, 3))
                self.assertFalse(_finished(Transcript(prefix + b"[exit code 2]\n" + root), HEALTH_TIMEOUT, 3))
                self.assertFalse(_finished(Transcript(root + b"\n" + prefix + b"[exit code 3]\n"), HEALTH_TIMEOUT, 3))

    def test_assistant_preview_return_for_both_names(self):
        prefix = (PREVIEW_BAD + "\n").encode()
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(_expect_return(Transcript(prefix + b"[exit code 2]\n" + root), PREVIEW_BAD, 2))
                self.assertFalse(_expect_return(Transcript(prefix + b"[exit code 3]\n" + root), PREVIEW_BAD, 2))
                self.assertFalse(_expect_return(Transcript(root + b"\n" + prefix + b"[exit code 2]\n"), PREVIEW_BAD, 2))

    def test_dump_tail_distinguishes_the_recorded_command(self):
        for root in (b"qah:/$ ", b"cos:/$ "):
            with self.subTest(root=root):
                self.assertTrue(Transcript(b"    | " + root + b"crash panic\n").matches(DUMP_TAIL_PROMPT))
                self.assertFalse(Transcript(root + b"crash panic\n").matches(DUMP_TAIL_PROMPT))
                self.assertFalse(Transcript(b"    | " + root + b"another command\n").matches(DUMP_TAIL_PROMPT))


if __name__ == "__main__":
    unittest.main()
