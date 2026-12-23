"""Хост-проверки парсера. Синтетическая стенограмма никогда не считается гостевой."""
from copy import deepcopy
import re
import unittest

import wp94_module_smoke as smoke


# Пример формата уже существующих shell/COM1 строк, не журнал запуска.
HEADER = "MODULE         RANGE                                 PAGES RELOCS IMPORTS USERS HEAP_BYTES"
EMPTY = f"{HEADER}\n0 module(s), 0 frames held by modules\n"
BASE = "0xffffd00000000000"
SPAN = BASE + "-0xffffd00000004000"
LOADED = f"lkm: wp94_leakcheck loaded at {SPAN}: 4 pages, 2 relocations, 2 kernel symbols, 1 RELRO page(s)\n"
LIVE = f"{HEADER}\nwp94_leakcheck {SPAN}     4      2       2     0         74\n1 module(s), 5 frames held by modules\n"
CALL = "modcall: wp94_leakcheck.cos_module_call_heap_v1() = 63\n"
UNLOAD = ("lkm: wp94_leakcheck unloaded: freed 5 frames (4 pages + 1 page table), "
          "0 frames leaked, slot clear; module frames in use: 0\n"
          "lkm: wp94_leakcheck leaked 63 bytes, reclaimed 63 bytes\n")
FAILED = ("\x1b[31minsmod: /lib/modules/wp94_initfail.ko: I/O error "
          "(cos_module_init_heap_v1 returned 9; reclaimed 87 requested bytes)\x1b[0m\n"
          "\x1b[31minsmod: rolled back, module frames in use: 0\x1b[0m\n")
OUTPUTS = [smoke.BEGIN+"\n", EMPTY, LOADED, LIVE, CALL, LIVE, UNLOAD, EMPTY,
           FAILED, EMPTY, LOADED, LIVE, CALL, UNLOAD, EMPTY, smoke.END+"\n"]


def archive(outputs=OUTPUTS, *, finish=True):
    assert len(outputs) == len(smoke.STEPS)
    prompt = "\x1b[1;32mcos\x1b[0m:\x1b[1;34m/\x1b[0m$ "
    # Чужие команды до/после блока, цвет и CRLF как у настоящей COM1.
    before, after = f"banner\n{prompt}lsmod\nlegacy output\n", f"{prompt}help\ncommands\n{prompt}"
    middle = "".join(f"{prompt}{test[1]}\n{out}" for test, out in zip(smoke.STEPS, outputs))
    return (before + middle + (after if finish else "")).replace("\n", "\r\n").encode()


def altered(index, output):
    result = list(OUTPUTS)
    result[index] = output
    return archive(result)


def report_for_control(raw):
    steps = [{"name": smoke.label(s), "status": "PASS"} for s in smoke.STEPS]
    steps += [{"name": smoke.REPLAY, "status": "PASS"}, {"name": "ordinary test", "status": "PASS"}]
    return {"ok": True, "failed": 0, "failures": 0, "only": "", "steps": steps,
            "total": len(steps), "passed": len(steps), "skipped": 0,
            "wp94_module_heap": smoke.verify_serial(raw)}


class SerialModel:
    """Устройство COM1 для проверки самого тестового драйвера, не гостевой ОС."""
    def __init__(self, outputs=OUTPUTS):
        self.offset = 0
        self.commands = []
        self.outputs = outputs
        self.content = "старое сообщение\n" + smoke.PROMPT

    def text(self):
        return self.content

    def wait_for(self, expression, _timeout):
        assert expression.startswith("re:")
        return bool(re.search(expression[3:], self.content[self.offset:], re.M))

    def mark(self):
        self.offset = len(self.content)

    def type(self, keys):
        index = len(self.commands)
        assert keys == smoke.STEPS[index][1] + "\n"
        self.commands.append(keys)
        self.content += keys + smoke.ANSI.sub(b"", self.outputs[index].encode()).decode() + smoke.PROMPT


class WP94Parser(unittest.TestCase):
    def test_complete_commands_strict_serial_round_trip(self):
        raw = archive()
        result = smoke.verify_report(raw, report_for_control(raw))
        self.assertEqual((result["steps"], result["live_requested_bytes"], result["frame_baseline"]), (16, 74, 0))

    def test_wrong_live_heap_or_count_or_table_header(self):
        for value in (LIVE.replace("74", "73"), LIVE.replace("5 frames", "6 frames"), LIVE.replace("HEAP_BYTES", "BYTES")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(3, value))

    def test_empty_after_failure_requires_no_module_or_extra_row(self):
        for value in (LIVE, EMPTY.replace("0 frames", "1 frames"), EMPTY.replace("0 module", "1 module"),
                      EMPTY.replace("0 module", "wp94_initfail ghost\n0 module")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(9, value))

    def test_stale_or_echo_only_is_not_a_real_call(self):
        for value in ("", "modcall wp94_leakcheck cos_module_call_heap_v1\n",
                      CALL + CALL, CALL.replace("63", "0")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(4, value))

    def test_unload_requires_exact_reclaim_and_page_table_restoration(self):
        for value in (UNLOAD.replace("reclaimed 63", "reclaimed 62"),
                      UNLOAD.replace("slot clear", "slot NOT CLEAR"),
                      UNLOAD.replace("in use: 0", "in use: 1"),
                      UNLOAD + "lkm: wp94_leakcheck leaked 2 bytes, reclaimed 1 bytes\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(6, value))

    def test_init_failure_and_reload_same_slot(self):
        for value in (FAILED.replace("returned 9", "returned 8"), FAILED.replace("87", "86"),
                      FAILED.replace("rolled back", "slot retained"),
                      FAILED + "[INFO] notification: lkm: wp94_initfail loaded\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(8, value))
        with self.assertRaises(ValueError):
            smoke.verify_serial(altered(10, LOADED.replace(BASE, "0xffffd00000200000")))

    def test_serial_block_has_one_begin_one_end_and_final_prompt(self):
        raw = archive()
        for value in (archive(finish=False), raw + raw, raw.replace(b"wp94-module-heap-end", b"no-end"),
                      raw + b"\nKERNEL PANIC\n"):
            with self.subTest(size=len(value)), self.assertRaises(ValueError):
                smoke.verify_serial(value)

    def test_report_bound_to_raw_bytes_and_full_success(self):
        raw = archive()
        good = report_for_control(raw)
        with self.assertRaises(ValueError):
            smoke.verify_report(raw + b"\r\n", good)
        for key, value in (("only", "lkm"), ("failed", 1), ("failures", 1), ("passed", 0), ("wp94_module_heap", None)):
            diff = deepcopy(good)
            diff[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                smoke.verify_report(raw, diff)
        incomplete = deepcopy(good)
        incomplete["steps"][4]["name"] = incomplete["steps"][3]["name"]
        with self.assertRaises(ValueError):
            smoke.verify_report(raw, incomplete)

    def test_driver_verifies_each_command_and_restores_offset(self):
        machine = SerialModel()
        records = []
        smoke.check_guest(machine, lambda *args: records.append(args))
        self.assertEqual(len(machine.commands), len(smoke.STEPS))
        self.assertEqual(len(records), len(smoke.STEPS))
        self.assertTrue(all(ok for _name, ok, _group, _detail in records))
        self.assertEqual(machine.offset, 0)

    def test_driver_stops_input_on_first_bad_native_response(self):
        outputs = list(OUTPUTS)
        outputs[3] = LIVE.replace("74", "8")
        machine = SerialModel(outputs)
        records = []
        smoke.check_guest(machine, lambda *args: records.append(args))
        self.assertEqual(len(machine.commands), 4)
        self.assertEqual([r[1] for r in records], [True] * 3 + [False] * 13)


if __name__ == "__main__":
    unittest.main()
