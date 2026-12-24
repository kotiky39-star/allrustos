"""Исполняем код сбора событий из ядра в детерминированной модели, без QEMU."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from test_wp87_trace import replay, simulated_boot
from wp87_trace import Invalid, admission


class KernelRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="wp87-instrument-")
        cls.addClassCleanup(temp.cleanup)
        d = Path(temp.name)
        root = Path(__file__).resolve().parents[1]
        time = root / "kernel/src/time"
        for name in ("sys.rs", "cpuset.rs", "pm_sleep_plan.rs"):
            shutil.copyfile(root / "abi/src" / name, d / name)
        for name in ("reference.rs", "audit.rs"):
            shutil.copyfile(time / name, d / name)
        shutil.copytree(time / "audit", d / "audit")
        shutil.copyfile(root / "tools/wp87_observer_fixture.rs", d / "host.rs")
        # Открываем только модуль в одноразовой копии. Вводим переходы
        # тестового CPU в idle извне. Настоящие note_irq, endpoint, wake,
        # worker, trap_in/out, expired и текстовые записи остаются целыми.
        src = d / "audit.rs"
        text = src.read_text()
        if text.count("mod idle;") != 1:
            raise ValueError("unexpected module layout")
        src.write_text(text.replace("mod idle;", "pub(crate) mod idle;"))
        with (d / "audit/idle.rs").open("a") as f:
            f.write("""
pub(crate) fn model_rip() -> u64 { &raw const wp87_after_hlt as u64 }
pub(crate) fn model_halt(slot:u32, disarmed:bool) {
    let m = &S[slot as usize];
    let last = m.entered.load(Acquire);
    m.exited.store(last, Release);
    m.disarmed.store(disarmed, Release);
    m.entered.store(last+1,Release);
}
""")
        cls.exe = d / "observe"
        cls.late_exe = d / "observe-late"
        for exe, cfg in ((cls.exe, []), (cls.late_exe, ["--cfg", 'feature="wp87-edge-late"'])):
            subprocess.run(["rustc", "--edition=2024", "-D", "warnings", "--test",
                            *cfg, str(d / "host.rs"), "-o", str(exe)], check=True)

    def simulate(self, profile="exact", n=2, fault="healthy", late_kernel=False):
        raw = simulated_boot(profile, n)
        boot = admission(raw, n, profile)
        value = f"{profile}/{n}/{boot['epoch']}/{boot.get('bsp', 360)}/{fault}"
        text = subprocess.check_output([self.late_exe if late_kernel else self.exe, "--nocapture", "--exact", "instrument"],
                                       env={**os.environ, "WP87_FIXTURE": value}, timeout=6)
        self.assertIn(b"1 passed", text, text[-350:])
        commands = re.findall(rb"(?ms)^wp87begin: .*?^wp87end: [^\n]+\n", text)
        return raw, commands, text

    def test_six_serialization_paths(self):
        for p in ("periodic", "exact", "rollback"):
            for n in (2, 4):
                with self.subTest(p=p, n=n):
                    raw, commands, text = self.simulate(p, n)
                    self.assertIn(b"MODEL_COMPLETE", text, text[-460:])
                    self.assertEqual(len(replay(raw, commands, n, p)), 3 * n - 2)

    def test_parser_refuses_wrong_disarmed_bit_in_producer_record(self):
        for profile in ("periodic", "exact", "rollback"):
            for n in (2, 4):
                with self.subTest(profile=profile, n=n):
                    raw, commands, text = self.simulate(profile, n)
                    self.assertIn(b"MODEL_COMPLETE", text)
                    expected = int(profile == "exact")
                    replacement = str(1 - expected).encode("ascii")
                    pattern = rb"(?m)^(wp87idle: [^\n]*? disarmed=)" + str(expected).encode("ascii") + rb"(?= )"
                    corrupted = list(commands)
                    hits = 0
                    for i, record in enumerate(corrupted):
                        corrupted[i], hits = re.subn(pattern, lambda marker: marker[1] + replacement, record, count=1)
                        if hits:
                            break
                    self.assertEqual(hits, 1)
                    with self.assertRaisesRegex(Invalid, f"disarmed: got {1 - expected}, expected {expected}"):
                        replay(raw, corrupted, n, profile)

    def test_unobserved_path_is_latched(self):
        for fault in ("no-switch", "no-publish", "ring0", "eintr", "unarmed",
                      "no-irq", "wrong-cpu", "wrong-rip", "different-stack",
                      "no-reentry", "exit", "armed-idle", "stray", "multiple",
                      "no-hlt-return", "wrong-worker"):
            with self.subTest(fault=fault):
                _, _, text = self.simulate(fault=fault)
                self.assertIn(b"MODEL_REJECTION ", text, text[-450:])
                self.assertNotIn(b"MODEL_COMPLETE", text)

    def test_late_user_return_is_refused_by_offline_checker(self):
        raw, commands, text = self.simulate(fault="no-return")
        self.assertIn(b"MODEL_COMPLETE", text)
        with self.assertRaises(Invalid):
            replay(raw, commands)

    def test_outside_wide_and_inside_late_are_distinct(self):
        for fault, late_kernel, expected in (
                ("outside-wide-edge", False, "wide/reversed PM edge"),
                ("healthy", True, "'outcome': 'Late'"),
        ):
            with self.subTest(fault=fault, late_kernel=late_kernel):
                raw, commands, text = self.simulate(n=4, fault=fault, late_kernel=late_kernel)
                self.assertIn(b"MODEL_COMPLETE", text)
                with self.assertRaisesRegex(Invalid, expected):
                    replay(raw, commands, n=4)

    def test_all_twelve_raw_reads_are_bound_before_acceptance(self):
        from test_wp87_trace import mutation
        from wp87_trace import evidence

        raw, commands, _ = self.simulate(n=4)
        sample = next(row for tag, row in evidence(commands[0]) if tag == "sleep")
        probes = [
            ("a", sample["a0"], "a: got"),
            ("b", sample["b2"], "b: got"),
            ("c", sample["c0"], "c: got"),
            ("d", sample["d2"], "d: got"),
            ("a1", (sample["a0"]-1) % (1 << sample["bits0"]), "invalid raw PM sleep order"),
        ]
        for key, value, reason in probes:
            with self.subTest(key=key):
                damaged = [mutation(commands[0], key, value), *commands[1:]]
                with self.assertRaisesRegex(Invalid, reason):
                    replay(raw, damaged, n=4)

    def test_owner_lifetime_and_cpu_binding(self):
        raw, commands, text = self.simulate(n=4, fault="unrelated-user")
        self.assertIn(b"MODEL_COMPLETE", text)
        self.assertEqual(len(replay(raw, commands, n=4)), 10)
        _, _, migrated = self.simulate(n=4, fault="migrated-owner-frame")
        self.assertIn(b"MODEL_REJECTION incomplete syscall path", migrated)
        self.assertNotIn(b"MODEL_COMPLETE", migrated)
