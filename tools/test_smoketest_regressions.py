"""Реестр 15.5 строка 9: воспроизводимые регрессии известных флаков смоука.

dumpcat tail: шаг `dumpcat: console tail` ищет в журнале строку хвоста
консоли из дампа (`    | qah:/$ crash panic`). Если паттерн ослабить до
голого приглашения с командой, шаг начнёт матчиться на исходное эхо
команды `crash panic` из предыдущей загрузки и перестанет доказывать,
что dumpcat реально напечатал хвост. Этот тест фиксирует различие на
хосте, без QEMU.

screendump: асинхронное завершение кадра покрыто test_wp124_capture.py
(в make unit); здесь только строгий read_ppm на усечённом кадре.
"""
import re
import tempfile
import unittest
from pathlib import Path

from smoketest import (DUMP_TAIL_PROMPT, cpuinfo_counters, idle_timer_quiet,
                       mark_offset, netd_blocked, poll_netd_blocked)
from wp124_visual import read_ppm


def search(expect, text):
    """Как smoketest: префикс re: — регулярка, поиск по журналу."""
    assert expect.startswith("re:")
    return re.search(expect[3:], text, re.MULTILINE)


class DumpcatTail(unittest.TestCase):
    def test_matches_dump_tail_line(self):
        journal = (
            "crash dump #1: kernel panic on cpu 0\n"
            "  console tail (4096 bytes saved, last 12 lines):\n"
            "    | qah:/$ crash panic\n"
            "    | KERNEL PANIC: deliberate panic\n"
        )
        self.assertIsNotNone(search(DUMP_TAIL_PROMPT, journal))

    def test_does_not_match_original_command_echo(self):
        # Эхо команды в исходной загрузке — не доказательство dumpcat.
        journal = "qah:/$ crash panic\nKERNEL PANIC: deliberate panic\n"
        self.assertIsNone(search(DUMP_TAIL_PROMPT, journal))

    def test_does_not_match_bare_prompt_or_other_command(self):
        self.assertIsNone(search(DUMP_TAIL_PROMPT, "    | qah:/$ ls\n"))
        self.assertIsNone(search(DUMP_TAIL_PROMPT, "    | qah:/$\n"))


class ScreendumpStrict(unittest.TestCase):
    def test_truncated_ppm_rejected(self):
        # 608256 байт — объём из упавшего лога SMP=8 KVM (см.
        # test_wp124_capture.py): строгий критерий не ослабляется.
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "frame.ppm"
            path.write_bytes(b"P6\n1024 768\n255\n" + b"\x00" * 608256)
            with self.assertRaises(ValueError):
                read_ppm(path, 1024, 768)


class IdleApTimerQuiet(unittest.TestCase):
    """15.5 строка 17: парсер cpuinfo и критерий тихого простоя AP."""

    SNAPSHOT = (
        "interrupts 5000, syscalls 10, context switches 20\n"
        "scale: cpu slots 256, apic mode x2apic, unremapped irq dest limit 254 (ioapic/msi 8-bit), online 2\n"
        "cpu 0: apic 0 timer-ap 0 irqs 4000 ipi 3 switches 20\n"
        "cpu 1: apic 1 timer-ap 42 irqs 9 ipi 7 switches 11\n"
    )

    def test_parse_snapshot(self):
        self.assertEqual(cpuinfo_counters(self.SNAPSHOT), (5000, {0: 0, 1: 42}))

    def test_parse_takes_last_snapshot(self):
        later = self.SNAPSHOT.replace("interrupts 5000", "interrupts 5200").replace(
            "timer-ap 42", "timer-ap 43")
        self.assertEqual(cpuinfo_counters(self.SNAPSHOT + later), (5200, {0: 0, 1: 43}))

    def test_quiet_window_passes(self):
        self.assertTrue(idle_timer_quiet((5000, {0: 0, 1: 42}), (5150, {0: 0, 1: 44})))

    def test_periodic_ap_tick_fails(self):
        # Поведение до строки 17: ~100 AP-тиков за то же окно.
        self.assertFalse(idle_timer_quiet((5000, {0: 0, 1: 42}), (5150, {0: 0, 1: 142})))

    def test_short_window_fails(self):
        self.assertFalse(idle_timer_quiet((5000, {0: 0, 1: 42}), (5050, {0: 0, 1: 42})))

    def test_missing_snapshot_fails(self):
        self.assertIsNone(cpuinfo_counters("no counters here\n"))
        self.assertFalse(idle_timer_quiet(None, (5150, {0: 0, 1: 44})))


class MarkOffset(unittest.TestCase):
    """mark() посреди ANSI-последовательности не съедает следующий вывод."""

    def test_partial_escape_tail_excluded(self):
        raw = b"JOBCHILD: START\r\n\x1b[1;3"
        offset = mark_offset(raw)
        later = raw + b"2mqah\x1b[0m:/$ ^Z\r\n[%2] sigtest stopped (signal 20)\r\n"
        import re as _re
        from smoketest import ANSI
        text = ANSI.sub(b"", later).decode("utf-8", "replace")
        self.assertIn("^Z", text[offset:])
        self.assertIsNotNone(_re.search(
            r"\^Z[\s\S]*\[%\d+\] sigtest stopped \(signal 20\)", text[offset:]))

    def test_complete_escape_and_plain_text_unchanged(self):
        self.assertEqual(mark_offset(b"abc\r\n"), 4)
        self.assertEqual(mark_offset(b"\x1b[1;32mqah\x1b[0m:/$ "), len("qah:/$ "))

    def test_lone_escape_byte_excluded(self):
        self.assertEqual(mark_offset(b"abc\x1b"), 3)


class NetdWaits(unittest.TestCase):
    """netd block ищется повторными снимками ps, критерий тот же."""

    READY = "   9    0     0     0     9  kernel ready       0   0:00:00    0K    0K    0  netd\n"
    BLOCK = "   9    0     0     0     9  kernel block       0   0:00:00    0K    0K    0  netd\n"

    def test_blocked_only_when_block(self):
        self.assertTrue(netd_blocked(self.BLOCK))
        self.assertFalse(netd_blocked(self.READY))
        self.assertFalse(netd_blocked("kernel block shell\n"))

    def test_poll_survives_dhcp_wakeup_snapshot(self):
        # Первый снимок — пробуждение продлением DHCP (ready),
        # второй — сон: шаг обязан пройти без ослабления критерия.
        class FakeMachine:
            offset = 0
            def __init__(self, snapshots):
                self.snapshots = snapshots
                self.current = ""
            def mark(self):
                self.offset = 0
            def type(self, keys):
                assert keys == "ps\n"
                self.current = self.snapshots.pop(0)
            def wait_for(self, pattern, timeout):
                return True
            def text(self):
                return self.current
        machine = FakeMachine([self.READY, self.BLOCK])
        self.assertTrue(poll_netd_blocked(machine, timeout=5))

    def test_poll_spinner_never_passes(self):
        class FakeMachine:
            offset = 0
            def mark(self): self.offset = 0
            def type(self, keys): pass
            def wait_for(self, pattern, timeout): return True
            def text(self): return NetdWaits.READY
        self.assertFalse(poll_netd_blocked(FakeMachine(), timeout=0.2))


class StatusdFeatureAppend(unittest.TestCase):
    def test_makefile_appends_statusd_with_override(self):
        # KERNEL_FEATURES=... в командной строке make перекрывает обычное
        # присваивание в Makefile: без override добавка wp116-statusd-restart
        # терялась и профиль wp94-heap-witness шёл без statusd-user
        # (FAIL wp116 statusd restart + row8 gui, KVM-архив 2027-01-01).
        makefile = (Path(__file__).parent.parent / "Makefile").read_text()
        self.assertIn(
            "override KERNEL_FEATURES := "
            "$(strip $(KERNEL_FEATURES) wp116-statusd-restart)",
            makefile,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
