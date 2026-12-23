"""Хост-проверки парсера. Синтетическая стенограмма никогда не считается гостевой."""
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
# Эти строки набраны независимо от native Rust и проверяющего парсера.
UNLOAD_WITNESS = (
    "id=1 phase=init op=alloc requested=63 charged=64 used_delta=64 op_delta=1 free_span=absent",
    "id=2 phase=init op=alloc requested=29 charged=32 used_delta=32 op_delta=1 free_span=absent",
    "id=2 phase=init op=free requested=29 charged=32 used_delta=32 op_delta=1 free_span=whole",
    "id=3 phase=init op=alloc requested=11 charged=16 used_delta=16 op_delta=1 free_span=absent",
    "id=4 phase=call op=alloc requested=17 charged=32 used_delta=32 op_delta=1 free_span=absent",
    "id=4 phase=call op=free requested=17 charged=32 used_delta=32 op_delta=1 free_span=whole",
    "id=3 phase=exit op=free requested=11 charged=16 used_delta=16 op_delta=1 free_span=whole",
    "id=1 phase=reclaim op=free requested=63 charged=64 used_delta=64 op_delta=1 free_span=whole",
    "boundary=before-unmap path=unload events=8 verdict=observed",
)
FAILED_WITNESS = (
    "id=1 phase=init op=alloc requested=87 charged=96 used_delta=96 op_delta=1 free_span=absent",
    "id=1 phase=rollback op=free requested=87 charged=96 used_delta=96 op_delta=1 free_span=whole",
    "boundary=before-unmap path=init-rollback events=2 verdict=observed",
)


def witness(case, run, fields):
    return "".join(f"WP94 backing: case={case} run={run} {row}\n" for row in fields)


FIRST = witness("wp94_leakcheck", 1, UNLOAD_WITNESS)
SECOND = witness("wp94_initfail", 2, FAILED_WITNESS)
THIRD = witness("wp94_leakcheck", 3, UNLOAD_WITNESS)
LEDGER = [smoke.BEGIN+"\n", EMPTY, LOADED, LIVE, CALL, LIVE, UNLOAD, EMPTY,
          FAILED, EMPTY, LOADED, LIVE, CALL, UNLOAD, EMPTY, smoke.END+"\n"]
OUTPUTS = list(LEDGER)
for i, proof in ((6, FIRST), (8, SECOND), (13, THIRD)):
    OUTPUTS[i] = proof + OUTPUTS[i]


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
        result = smoke.verify_serial(archive())
        self.assertEqual((result["steps"], result["live_requested_bytes"], result["frame_baseline"]), (16, 74, 0))
        groups = result["native_backing"]["groups"]
        self.assertEqual([(g["run"], g["path"], g["event_count"]) for g in groups],
                         [(1, "unload", 8), (2, "init-rollback", 2), (3, "unload", 8)])
        self.assertEqual([(g["last_return"]["requested_bytes"], g["last_return"]["charged_bytes"])
                          for g in groups], [(63, 64), (87, 96), (63, 64)])
        self.assertEqual(len({g["lines_sha256"] for g in groups}), 3)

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
                smoke.verify_serial(altered(6, FIRST + value))

    def test_init_failure_and_reload_same_slot(self):
        for value in (FAILED.replace("returned 9", "returned 8"), FAILED.replace("87", "86"),
                      FAILED.replace("rolled back", "slot retained"),
                      FAILED + "[INFO] notification: lkm: wp94_initfail loaded\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                smoke.verify_serial(altered(8, SECOND + value))
        with self.assertRaises(ValueError):
            smoke.verify_serial(altered(10, LOADED.replace(BASE, "0xffffd00000200000")))

    def test_ledger_only_diagnostic_cannot_replace_or_smuggle_native_evidence(self):
        raw = archive(LEDGER)
        with self.assertRaisesRegex(ValueError, "наблюдение native backing"):
            smoke.verify_serial(raw)
        self.assertNotIn("native_backing", smoke.verify_serial(raw, require_backing=False))
        with self.assertRaisesRegex(ValueError, "режима наблюдения"):
            smoke.verify_serial(archive(), require_backing=False)
        machine = SerialModel(LEDGER)
        records = []
        smoke.check_guest(machine, lambda *args: records.append(args))
        self.assertEqual(len(machine.commands), 7)
        self.assertEqual([r[1] for r in records], [True] * 6 + [False] * 10)
        diag = SerialModel(LEDGER)
        records.clear()
        smoke.check_guest(diag, lambda *args: records.append(args), require_backing=False)
        self.assertTrue(all(ok for _name, ok, _group, _detail in records))

    def test_missing_or_false_event_and_boundary_are_rejected(self):
        cases = (
            (6, "".join(FIRST.splitlines(keepends=True)[1:]) + UNLOAD),
            (6, FIRST.replace("events=8", "events=7") + UNLOAD),
            (6, FIRST.replace("verdict=observed", "verdict=counter-delta") + UNLOAD),
            (6, FIRST.replace("used_delta=64", "used_delta=63") + UNLOAD),
            (6, FIRST.replace("op_delta=1", "op_delta=0") + UNLOAD),
            (6, FIRST.replace("free_span=whole", "free_span=absent") + UNLOAD),
            (6, FIRST.replace("id=1 phase=reclaim", "id=2 phase=reclaim") + UNLOAD),
            (8, SECOND.replace("charged=96", "charged=87") + FAILED),
            (8, SECOND.replace("path=init-rollback", "path=unload") + FAILED),
            (13, THIRD.replace("boundary=before-unmap", "boundary=after-unmap") + UNLOAD),
            (13, THIRD.replace("WP94 backing:", "wrong WP94 backing:", 1) + UNLOAD),
        )
        for i, bad in cases:
            with self.subTest(step=i, first=bad[:100]), self.assertRaisesRegex(ValueError, "наблюдение native backing"):
                smoke.verify_serial(altered(i, bad))

    def test_groups_cannot_be_moved_past_actual_command_result_or_to_other_steps(self):
        for i, missed_deadline in ((6, UNLOAD + FIRST), (8, FAILED + SECOND), (13, UNLOAD + THIRD)):
            with self.subTest(step=i), self.assertRaisesRegex(ValueError, "предшествовать результату"):
                smoke.verify_serial(altered(i, missed_deadline))
        for i, wrong_command in ((4, FIRST + CALL), (9, SECOND + EMPTY), (15, THIRD + smoke.END + "\n")):
            with self.subTest(step=i), self.assertRaisesRegex(ValueError, "вне нужной команды"):
                smoke.verify_serial(altered(i, wrong_command))
        for bad in (FIRST.encode() + archive(), archive() + b"\n" + THIRD.encode()):
            with self.assertRaisesRegex(ValueError, "вне архивного блока"):
                smoke.verify_serial(bad)

    def test_stale_replayed_duplicate_and_reordered_group_are_rejected(self):
        lines = FIRST.splitlines(keepends=True)
        for i, bad in ((6, "".join([lines[1], lines[0], *lines[2:]]) + UNLOAD),
                       (6, FIRST + FIRST + UNLOAD),
                       (8, SECOND.replace("run=2", "run=1") + FAILED),
                       (13, FIRST + UNLOAD),
                       (13, THIRD.replace("run=3", "run=4") + UNLOAD)):
            with self.subTest(step=i), self.assertRaisesRegex(ValueError, "наблюдение native backing"):
                smoke.verify_serial(altered(i, bad))

    def test_live_driver_refuses_late_proof_even_if_both_ledger_and_boundary_are_present(self):
        outputs = list(OUTPUTS)
        outputs[8] = FAILED + SECOND
        machine = SerialModel(outputs)
        records = []
        smoke.check_guest(machine, lambda *args: records.append(args))
        self.assertEqual(len(machine.commands), 9)
        self.assertEqual(len(records), 16)
        self.assertEqual([r[1] for r in records], [True] * 8 + [False] * 8)
        self.assertIn("предшествовать результату", records[8][3])

    def test_serial_block_has_one_begin_one_end_and_final_prompt(self):
        raw = archive()
        for value in (archive(finish=False), raw + raw, raw.replace(b"wp94-module-heap-end", b"no-end"),
                      raw + b"\nKERNEL PANIC\n"):
            with self.subTest(size=len(value)), self.assertRaises(ValueError):
                smoke.verify_serial(value)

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
