"""Host-only checks: no complete synthetic COM1 nor any guest launch."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import smoketest
import wp94_live_hook as hook
import wp94_module_smoke as protocol

BASE = Path(__file__).absolute().parent.parent
OPT = ("--wp94-module-heap", "--wp94-heap-witness")
AGE = ("--firmware", "not-a-live-firmware", "--extra", "")


def cli(*flags, env=None):
    e = dict(os.environ)
    for k in hook.EXPERIMENTS:
        e.pop(k, None)
    if env:
        e.update(env)
    return subprocess.run(
        [sys.executable, "-B", "tools/smoketest.py", "--qemu", "/usr/bin/false", *AGE, *flags],
        env=e, cwd=BASE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5,
        check=False,
    )


class CliScope(unittest.TestCase):
    def test_actual_cli_positive_plans_supported_smp2_smp4(self):
        for smp in (2, 4):
            for args in ((), OPT):
                with self.subTest(smp=smp, args=args):
                    r = cli("--wp94-host-plan", "--smp", str(smp), *args)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stderr, "")
                    obj = json.loads(r.stdout)
                    self.assertEqual(obj["scope"], "HOST_PLAN_ONLY_NOT_EXECUTED")
                    self.assertEqual(obj["smp"], smp)
                    self.assertEqual(obj["mode"], "witness" if args else "ordinary-off")
                    self.assertEqual(obj["commands"], [s[1] for s in protocol.STEPS] if args else [])
                    self.assertEqual(obj["after_stock_step"], hook.ANCHOR if args else None)
                    self.assertFalse(obj["launch_allowed"])
                    self.assertFalse(obj["native_receipt"])
                    self.assertFalse(obj["make_test_executed"])
                    self.assertEqual(obj["guest_runs"], 0)
                    self.assertIsNone(obj["stock_counts"])
                    self.assertNotIn("RESULT:", r.stdout)

    def test_actual_cli_rejects_bad_qualification_flags_before_any_launch(self):
        cases = [
            (("--wp94-module-heap",), "both"),
            (("--wp94-heap-witness",), "both"),
            ((*OPT, "--only", "lkm"), "without filters"),
            ((*OPT, "--smp", "3"), "only full ordinary"),
            ((*OPT, "--volume-inventory"), "without filters"),
            ((*OPT, "--extra=-enable-kvm"), "overrides"),
            ((*OPT, "--keep-log", "history.log.build.log"), "unambiguous"),
        ]
        for args, why in cases:
            with self.subTest(args=args):
                r = cli(*args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(why, r.stderr)
                self.assertEqual(r.stdout, "")

    def test_stock_typed_kvm_and_strict_witness_entry(self):
        for smp in (2, 4):
            with self.subTest(smp=smp):
                r = cli("--wp94-host-plan", "--smp", str(smp), "--kvm", *OPT)
                self.assertEqual(r.returncode, 0, r.stderr)
                plan = json.loads(r.stdout)
                self.assertEqual(plan["mode"], "witness")
                self.assertEqual(plan["smp"], smp)
                self.assertFalse(plan["launch_allowed"])
                ordinary = cli("--wp94-host-plan", "--smp", str(smp), "--extra=-enable-kvm -cpu host")
                self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
                ordinary_plan = json.loads(ordinary.stdout)
                self.assertEqual(ordinary_plan["mode"], "ordinary-off")
                self.assertEqual(ordinary_plan["smp"], smp)
                self.assertFalse(ordinary_plan["launch_allowed"])
        missing = cli(*OPT)
        self.assertEqual(missing.returncode, 2, missing.stderr)
        self.assertIn("stock typed --kvm", missing.stderr)
        mixed = cli("--kvm", "--extra=-accel tcg", *OPT)
        self.assertEqual(mixed.returncode, 2, mixed.stderr)
        self.assertIn("external --extra", mixed.stderr)

    def test_stock_accelerator_argument_builder(self):
        self.assertEqual(smoketest.qemu_extra_args(SimpleNamespace(kvm=False, extra="")), [])
        self.assertEqual(smoketest.qemu_extra_args(SimpleNamespace(kvm=True, extra="")),
                         ["-enable-kvm", "-cpu", "host"])
        self.assertEqual(smoketest.qemu_extra_args(SimpleNamespace(kvm=False, extra="-display none")),
                         ["-display", "none"])
        with self.assertRaisesRegex(ValueError, "external --extra"):
            smoketest.qemu_extra_args(SimpleNamespace(kvm=True, extra="-accel tcg"))

    def test_actual_cli_experiment_env_is_not_witness_qualification(self):
        for variable in hook.EXPERIMENTS:
            with self.subTest(variable=variable):
                r = cli(*OPT, env={variable:"1"})
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("without filters or experiments", r.stderr)

    def test_off_host_plan_contains_no_witness_steps_or_marker(self):
        r = cli("--wp94-host-plan")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("WP94 backing:", r.stdout)
        self.assertEqual(json.loads(r.stdout)["commands"], [])


class TimingAndRanges(unittest.TestCase):
    def setUp(self):
        # Deliberately *not* guest text or a WP9.4 transcript. A positive
        # test only exercises the host boundary/clock primitive, not replay().
        self.host_text = "calibration A\ncalibration B\n"
        split = self.host_text.index("calibration B")
        self.expected = [("fixture A", 0, split), ("fixture B", split, len(self.host_text))]
        self.windows = [hook.window_receipt(c, lo, self.host_text[lo:hi], 20+4*i, 21+4*i)
                        for i,(c,lo,hi) in enumerate(self.expected)]

    def test_host_time_primitive_accepts_two_ordered_host_fixture_windows(self):
        hook.confirm_windows(self.host_text, self.expected, self.windows)

    def test_observed_before_submit_is_rejected(self):
        self.windows[0]["host_observed_ns"] = self.windows[0]["host_submit_ns"] - 1
        with self.assertRaisesRegex(ValueError, "non-monotonic"):
            hook.confirm_windows(self.host_text, self.expected, self.windows)

    def test_postdated_first_command_overlaps_next_and_is_rejected(self):
        self.windows[0]["host_observed_ns"] = self.windows[1]["host_submit_ns"]
        with self.assertRaisesRegex(ValueError, "overlapping"):
            hook.confirm_windows(self.host_text, self.expected, self.windows)

    def test_same_size_raw_normalized_substitution_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "text/range"):
            hook.confirm_windows(self.host_text.replace("calibration A","calibration Z"),
                                 self.expected, self.windows)

    def test_same_slot_with_different_module_range_is_rejected(self):
        ref = protocol.Transcript()
        ref.module = ("0x1000", "0x2000", 1, 2, 2, 1)
        # One model-only line for the negative branch; not a guest transcript.
        thought = "lkm: wp94_leakcheck loaded at 0x1000-0x3000: 1 pages, 2 relocations, 2 kernel symbols, 1 RELRO page(s)"
        with self.assertRaisesRegex(ValueError, "исходный диапазон"):
            ref.prove("reload", thought)

    def test_marker_outside_own_command_or_absent_is_not_acceptance(self):
        ref = protocol.Transcript()
        with self.assertRaisesRegex(ValueError, "вне нужной команды"):
            ref.prove("load", "WP94 backing: incomplete host negative text")
        with self.assertRaisesRegex(ValueError, "неполное или неверное наблюдение"):
            ref.prove_backing("unload", [], 0)
        with self.assertRaisesRegex(ValueError, "полного блока"):
            protocol.verify_serial(b"ordinary host-only negative text\n")

    def test_host_archive_never_overwrites_an_existing_same_byte_destination(self):
        with tempfile.TemporaryDirectory(prefix="wp94-host-copy-fixture-") as work:
            folder = Path(work)
            data = b"fixture only: not a native transcript\n"
            source = folder / "test-input.txt"
            archive = folder / "test-output.txt"
            source.write_bytes(data)
            archive.write_bytes(data)
            worker = hook.LiveHook()
            fixture = SimpleNamespace(log_path=source)
            with self.assertRaises(FileExistsError):
                worker.archive(fixture, archive)
            self.assertEqual(archive.read_bytes(), data)
            self.assertIsNone(worker.archive_written)
            fresh = folder / "new-test-output.txt"
            worker.archive(fixture, fresh)
            self.assertEqual(fresh.read_bytes(), data)
            self.assertIsNotNone(worker.archive_written)

    def test_never_gates_a_partial_raw_session_as_native(self):
        worker = hook.LiveHook()
        # The real replay method must refuse incomplete/absent in-memory
        # observations before touching this deliberately nonexistent path.
        rows = []
        self.assertIsNone(worker.replay(None, "/not-a-guest-log", lambda *row: rows.append(row)))
        self.assertEqual(len(rows), len(protocol.STEPS) + 1)
        self.assertTrue(all(not row[1] for row in rows))
        self.assertEqual(rows[-1][0], protocol.REPLAY)


if __name__ == "__main__":
    unittest.main()
