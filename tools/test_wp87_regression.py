"""Только изолированные данные для проверки отказов разбора. Не гостевые журналы."""
from copy import deepcopy
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_wp87_trace import simulated_boot
from wp87_archive import digest, load, store
from wp87_qualify import ALL, BUILDS, archived_hashes, build_key, common_make, run_full
from wp87_regression import (ATTEST, FEATURES, MAIN, MINIMUM, PHASES, REPORT, before_smoke,
                             full_report, inspect_image, phases, smoke_steps, source_index, tree_id)
from wp87_trace import Invalid, admission


def tiny_report(n, p):
    names = ["boot to shell prompt", "demo threads", "sigtest signals", "sigtest v2 delivery",
             "sigtest v2 alarm and EINTR", "sigtest v2 SA_RESTART", "sigtest v2 SA_NODEFER",
             "pipes after migration", "dumpcat after clear", "irq timer remains on bsp"]
    for i in range(1, n):
        for suffix in ("online", "tables", "gs self_ptr", "ipi ack"):
            names.append(f"smp ap {i} {suffix}")
    names.extend(f"synthetic-only {i}" for i in range(len(names), MINIMUM[n]))
    names += list(smoke_steps(n, p))
    report = dict(only="", ok=True, total=len(names), passed=len(names), skipped=0,
                  failed=0, failures=0, steps=[{"name": name, "status": "PASS"} for name in names])
    return report, "".join(f"[PASS] {name}\n" for name in names) + "RESULT: OK\n"


class RegressionTest(unittest.TestCase):
    def test_build_matrix(self):
        for n in (2, 4):
            for p in ALL:
                self.assertIn(build_key(p), BUILDS)
                self.assertEqual(FEATURES[build_key(p)], FEATURES[p])
                self.assertEqual(len(full_report(*tiny_report(n, p), n, p)), MINIMUM[n])
        self.assertEqual(len(set(FEATURES[p] for p in BUILDS)), 4)
        args = type("Args", (), dict(qemu="/qemu", firmware="/firmware"))
        self.assertIn("QEMU_EXTRA=-enable-kvm -cpu host,+invtsc,-tsc-deadline",
                      common_make(args, "periodic"))

    def test_reject_weak_summaries(self):
        good, text = tiny_report(4, "exact")
        for update in (dict(only="boot"), dict(total=10), dict(passed=1), dict(skipped=1),
                       dict(failed=1), dict(failures=1), dict(ok=False)):
            with self.assertRaises(Invalid):
                full_report({**good, **update}, text, 4, "exact")
        for key, value in [("name", "omitted"), ("status", "SKIP"), ("status", "FAIL")]:
            altered = deepcopy(good)
            altered["steps"][10][key] = value
            with self.assertRaises(Invalid):
                full_report(altered, text, 4, "exact")
        for mutant in (text + "RESULT: OK\n", text + "[FAIL] panic\n",
                       text.replace("[PASS]", "[SKIP]", 1), text.replace("RESULT: OK", "")):
            with self.assertRaises(Invalid):
                full_report(good, mutant, 4, "exact")
        with self.assertRaises(Invalid):
            full_report(good, text, 4, "rollback")

    def test_production_receipts(self):
        for n in (2, 4):
            raw = b"\n".join(line for line in simulated_boot("exact", n).splitlines()
                             if line.startswith((b"wp87boot:", b"wp87cpu:", b"wp87watch:", b"SMP:")))
            self.assertGreater(admission(raw, n, "production")["epoch"], 0)
            with self.assertRaises(Invalid):
                admission(raw, n, "exact")

    def test_all_phases_and_crash_order(self):
        prefix = (b"LAPIC timer: 100 Hz periodic, vector 0x30\nIPI self-test: OK\n"
                  b"AP 1 online (parked)\nreschedule IPI: AP ack OK\n")
        base = prefix + simulated_boot("exact", 2) + b"cos:/$ "
        def serial(path):
            if "-crash-panic" in path.name:
                return base + b"\n KERNEL PANIC deliberate\n"
            if "-crash-dumpcat" in path.name:
                return base + b"\n CPU EXCEPTION deliberate\n"
            return base
        with patch.object(Path, "read_bytes", serial):
            self.assertEqual(len(phases(Path("."), 2, "exact")), len(PHASES))
            with self.assertRaises(Invalid):
                phases(Path("."), 2, "periodic")
            with self.assertRaises(Invalid):
                phases(Path("."), 4, "exact")
        with patch.object(Path, "read_bytes", lambda p: base):
            with self.assertRaises(Invalid):
                phases(Path("."), 2, "exact")
        with patch.object(Path, "read_bytes", lambda p: serial(p) + b"\n KERNEL PANIC\n"):
            with self.assertRaises(Invalid):
                phases(Path("."), 2, "exact")

    def test_source_change_never_reuses_a_run(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            script = root / "subject"
            script.write_bytes(b"old")
            before = tree_id(source_index(root))
            (root / "target").mkdir()
            (root / "target" / "temp").write_bytes(b"ignored")
            self.assertEqual(tree_id(source_index(root)), before)
            script.write_bytes(b"new")
            self.assertNotEqual(tree_id(source_index(root)), before)

    def test_sequential_full_archives_outside_source(self):
        # Настоящие make, mkimage, readback и обе проверки исходников.
        # Стенд пишет синтетический вывод вместо запуска какой-либо ВМ.
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix="wp87-two-full-") as directory:
            tmp = Path(directory)
            out = tmp / "accept"
            stage = out / "stages/default"
            stage.mkdir(parents=True)
            source = stage / "kernel/src/alarm.rs"
            source.parent.mkdir(parents=True)
            shutil.copyfile(root / "kernel/src/alarm.rs", source)
            script = shlex.join([sys.executable, "-B", str(Path(__file__).resolve()),
                                 "--host-matrix-fixture"])
            (stage / "Makefile").write_text(
                ".PHONY: test\ntest:\n"
                f'\t@{script} "$(SMP)" "$(QEMU)" "$(OVMF)" "$(QEMU_EXTRA)"\n')
            qemu = tmp / "never-run-qemu"
            qemu.write_bytes(b"Must not be executed; not an executable.")
            firmware = tmp / "host-fixture-fw"
            firmware.write_bytes(b"Host-only fixture.")
            args = SimpleNamespace(qemu=qemu, firmware=firmware)
            build = stage / "build"
            (build / "root/EFI/BOOT").mkdir(parents=True)
            (build / "root/EFI/BOOT/BOOTX64.EFI").write_bytes(b"Host-only EFI placeholder.")
            (build / "kernel.elf").write_bytes(b"Host-only kernel placeholder.")
            shutil.copyfile(build / "kernel.elf", build / "root/kernel.elf")
            command = ["cargo", "build", "--locked", "--offline", "-p", "mkimage", "--release",
                       "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(stage / "target")]
            subprocess.run(command, cwd=root, check=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
            env.pop("WP87_HOST_TEST_SOURCE_DRIFT", None)
            print("Хостовый стенд архива: строки PASS ниже не являются гостевыми результатами.", flush=True)
            make_fixture_image(stage)
            pinned = source_index(stage)
            artifacts = inspect_image(stage, build / "test.img", False)
            artifacts.update(source_sha256=tree_id(pinned), qemu_sha256=digest(qemu),
                             firmware_sha256=digest(firmware))
            # Сторонняя ВМ не может помешать стенду: вместо эмулятора файл без права запуска.
            with patch("wp87_qualify.check_exclusive"):
                run_full(args, out, env, "default", 2, artifacts)
                previous = out / "full/default-2"
                names = {ATTEST, REPORT, *(f"test-serial{s}.log" for s in PHASES)}
                raw = {name: (previous / name).read_bytes() for name in names}
                self.assertEqual(len(raw), 10)
                try:
                    run_full(args, out, env, "default", 4, artifacts)
                except Invalid as exc:
                    self.fail(f"{exc}\n{(out / 'full/default-4/test.log').read_text()}")
                current = out / "full/default-4"
                retained = current / "previous-build-logs"
                self.assertEqual({p.name for p in retained.iterdir()}, names)
                self.assertEqual({name: (retained / name).read_bytes() for name in names}, raw)
                self.assertEqual({name: (previous / name).read_bytes() for name in names}, raw)
                self.assertEqual((load(previous / ATTEST)["smp"], load(current / ATTEST)["smp"]), (2, 4))
                self.assertEqual(source_index(stage), pinned)
                self.assertFalse((stage / "old").exists())
                for name in ("source.json", "host.log", "host.status.json", "machine.json"):
                    (out / name).write_bytes(b"Host-only archive index fixture.")
                sealed = archived_hashes(out)
                for name in names:
                    key = f"full/default-4/previous-build-logs/{name}"
                    self.assertEqual(sealed[key], digest(retained / name))
                (retained / MAIN).write_bytes(b"Tampered historical bytes.")
                self.assertNotEqual(sealed, archived_hashes(out))
                negative = tmp / "source-drift"
                shutil.copytree(stage, negative / "stages/default")
                with self.assertRaises(Invalid):
                    run_full(args, negative, {**env, "WP87_HOST_TEST_SOURCE_DRIFT": "1"},
                             "default", 4, artifacts)
                self.assertIn("staged source changed",
                              (negative / "full/default-4/test.log").read_text())
                self.assertFalse((negative / "full/default-4" / ATTEST).exists())


def make_fixture_image(stage):
    build = stage / "build"
    image = build / "test.img"
    image.unlink(missing_ok=True)
    subprocess.run(["mkfs.fat", "-F", "16", "-C", image, "16384"], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    pack = stage / "target/x86_64-unknown-linux-gnu/release/mkimage"
    subprocess.run([pack, "put", image, build / "root"], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def write_host_matrix_fixture(n, qemu, firmware, extra):
    stage = Path.cwd()
    config = Path(os.environ["QAH_WP87_MATRIX"]).resolve(strict=True)
    out = config.parents[2]
    assert out.parent.name.startswith("wp87-two-full-") and stage == out / "stages/default"
    assert config == out / "full" / f"default-{n}" / "config.json"
    assert Path(qemu) == out.parent / "never-run-qemu" and not os.access(qemu, os.X_OK)
    make_fixture_image(stage)
    if os.getenv("WP87_HOST_TEST_SOURCE_DRIFT") == "1":
        path = stage / "kernel/src/alarm.rs"
        old = path.read_text()
        assert old.count("Self(None);") == 1
        path.write_text(old.replace("Self(None);", "Self(Some(1));"))
    args = SimpleNamespace(smp=n, only="", volume_inventory=False, mem="256M",
                           image="build/test.img", keep_log=f"build/{MAIN}", report=f"build/{REPORT}",
                           extra=extra, firmware=shlex.join(["-bios", firmware]), qemu=qemu)
    # Вызываем тот же барьер, что и smoketest перед первым запуском гостя.
    before_smoke(args, config)
    summary, transcript = tiny_report(n, "default")
    store(stage / "build" / REPORT, summary)
    base = "LAPIC timer: 100 Hz periodic, vector 0x30\nIPI self-test: OK\n"
    base += "".join(f"AP {i} online (parked)\n" for i in range(1, n))
    base += f"SMP: {n} CPUs online\nreschedule IPI: AP ack OK\ncos:/$ "
    for phase in PHASES:
        crash = {"-crash-panic": "\n KERNEL PANIC синтетический\n",
                 "-crash-dumpcat": "\n CPU EXCEPTION синтетический\n"}.get(phase, "")
        (stage / "build" / f"test-serial{phase}.log").write_text(base + crash)
    print(transcript, end="")


if __name__ == "__main__":
    assert len(sys.argv) == 6 and sys.argv[1] == "--host-matrix-fixture"
    write_host_matrix_fixture(int(sys.argv[2]), *sys.argv[3:])
