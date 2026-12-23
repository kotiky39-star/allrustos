"""Синтетические проверки полноты архива; не запуск и не приёмка гостя."""
from contextlib import redirect_stderr
from copy import deepcopy
import io
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_wp94_module_smoke import archive, altered, FIRST, LEDGER, LIVE
import smoketest
import wp94_full_archive as full
import wp94_inventory_source as inventory
import wp94_module_smoke as smoke


# Эти примеры лишь упражняют AST/сверку профиля, никакие старые прогоны не заимствуются.
REGEX_SAMPLE = {
    r"irq: external NMIs [1-9][0-9]*": "irq: external NMIs 1",
    r"^  #\d+ +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\+0x":
        "  #1 0xffe <kernel::shell::Shell>::cmd_crash+0x2",
    r"fsck: \d+ lost cluster\(s\) freed": "fsck: 2 lost cluster(s) freed",
    r"crash time: [0-9 :-]{19} \(RTC\)": "  crash time: 2026-01-01 02:03:06 (RTC)",
    r"build-id: [0-9a-f]{16} \(match\)": "  build-id: 0123456789abcdef (match)",
    r"^    #\d+ +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\+0x":
        "    #1 0xffe <kernel::shell::Shell>::cmd_crash+0x2",
    r"^    #0 +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\+0x":
        "    #0 0xffe <kernel::shell::Shell>::cmd_crash+0x2",
    "^wp161-virtio-bytes$": "wp161-virtio-bytes",
    "^wp161-nvme-bytes$": "wp161-nvme-bytes",
}
HEAP_NAMES = [smoke.label(step) for step in smoke.STEPS]


def cpu_marker(n):
    return f"\x1b[32m[ OK ]\x1b[0m SMP: {n} CPUs online\r\n"


def happy(n, pid=44):
    data, _hash = full.spec(n)
    main = (cpu_marker(n) + f"[{pid}] spin started in background\r\nkill: sent to {pid}\r\n"
            + "nslookup: example.com -> 192.0.2.9\r\nnetdemo: UDP reply\r\n").encode() + archive()
    phases = {}
    for p in data["phases"]:
        phase = p["name"]
        rows = [REGEX_SAMPLE[x[3:]] if x.startswith("re:") else x for x in p["witness"]]
        if phase == "crash-panic":
            rows += [" KERNEL PANIC  deliberate panic from the shell"]
        if phase == "crash-dumpcat":
            t = rows.index(REGEX_SAMPLE[r"crash time: [0-9 :-]{19} \(RTC\)"])
            rows.insert(t, "  booted 2026-01-01 02:03:05 (RTC); other CPUs halted: 1/1")
            rows += [" CPU EXCEPTION  #14"]
        phases[phase] = (cpu_marker(n) + "\r\n".join(rows) + "\r\n").encode()
    names = full.expected_rows(data, full.clean(main), HEAP_NAMES, smoke.REPLAY)
    records = [{"name": name, "status": "PASS"} for name in names]
    full_profile = full.prove(n, records, main, phases, HEAP_NAMES, smoke.REPLAY)
    report = {"ok": True, "failed": 0, "failures": 0, "only": "", "steps": records,
              "total": len(records), "passed": len(records), "skipped": 0,
              "wp94_module_heap": smoke.verify_serial(main), "wp94_full_profile": full_profile}
    stdout = make_log(records)
    return main, report, phases, stdout


def make_log(records):
    return ("test suite startup\n" + "\n".join(f"[{s['status']}] {s['name']}" for s in records)
            + "\nRESULT: OK\ntest report: build/test-report.json\n").encode()


def verify(test, smp=2):
    raw, report, phases, stdout = test
    return smoke.verify_report(raw, report, smp=smp, stdout=stdout, phase_logs=phases)


def sync_counts(report):
    records = report["steps"]
    report["total"] = len(records)
    report["passed"] = sum(s["status"] == "PASS" for s in records)
    report["skipped"] = sum(s["status"] == "SKIP" for s in records)
    report["failed"] = report["failures"] = sum(s["status"] == "FAIL" for s in records)


class WP94Full(unittest.TestCase):
    def test_both_exact_profiles_and_plan_source(self):
        self.assertEqual(json.loads(full.PLAN.read_text()), inventory.extract(full.HERE))
        for smp, ordinary in ((2, 239), (4, 247)):
            with self.subTest(smp=smp):
                result = verify(happy(smp), smp)
                self.assertEqual(result["full_profile"]["ordinary_steps"], ordinary)
                self.assertEqual(result["full_profile"]["total_steps"], ordinary + 17)

    def test_seventeen_wp94_rows_with_zero_or_fake_stock_rejected(self):
        raw, report, phases, _stdout = happy(2)
        for fake_stock in ([], [{"name": "ordinary test", "status": "PASS"}]):
            with self.subTest(fake=fake_stock):
                new = deepcopy(report)
                new["steps"] = [s for s in new["steps"] if s["name"].startswith("WP9.4: ")] + fake_stock
                self.assertEqual(sum(r["name"].startswith("WP9.4: ") for r in new["steps"]), 17)
                sync_counts(new)
                with self.assertRaises(ValueError):
                    verify((raw, new, phases, make_log(new["steps"])))

    def test_omitted_duplicated_reordered_renamed_legacy_and_phase_step(self):
        raw, report, phases, _stdout = happy(4)
        for op in ("omit", "duplicate", "reorder", "rename", "phase"):
            new = deepcopy(report)
            rows = new["steps"]
            if op == "omit":
                rows.pop(37)
            elif op == "duplicate":
                rows.insert(37, deepcopy(rows[36]))
            elif op == "reorder":
                rows[35], rows[36] = rows[36], rows[35]
            elif op == "rename":
                rows[37]["name"] = "ordinary fake"
            else:
                rows.remove(next(r for r in rows if r["name"] == "dumpcat: later than boot"))
            sync_counts(new)
            with self.subTest(op=op), self.assertRaises(ValueError):
                verify((raw, new, phases, make_log(rows)), 4)

    def test_ordinary_skip_or_fail_is_not_full_pass(self):
        raw, report, phases, _stdout = happy(2)
        for status in ("SKIP", "FAIL"):
            r = deepcopy(report)
            next(x for x in r["steps"] if x["name"] == "nslookup")["status"] = status
            sync_counts(r)
            with self.subTest(status=status), self.assertRaises(ValueError):
                verify((raw, r, phases, make_log(r["steps"])))

    def test_wrong_smp_or_dynamic_pid(self):
        raw, report, phases, stdout = happy(2)
        with self.assertRaises(ValueError):
            verify((raw, report, phases, stdout), 4)
        for changed in (raw.replace(b"SMP: 2 CPUs online", b"SMP: 4 CPUs online"),
                        raw.replace(b"kill: sent to 44", b"kill: sent to 45"),
                        raw.replace(b"[44] spin started", b"[45] spin started").replace(b"kill: sent to 44", b"kill: sent to 45"),
                        raw.replace(b"nslookup: example.com -> 192.0.2.9", b"dns: no answer")):
            with self.subTest(version=changed[:92]), self.assertRaises(ValueError):
                verify((changed, report, phases, stdout))

    def test_unbound_missing_or_inconsistent_separate_phases(self):
        raw, report, phases, stdout = happy(2)
        for op in ("missing", "modified", "wrong SMP", "missing witness", "extra fatal", "stale time"):
            p = deepcopy(phases)
            if op == "missing":
                del p["nvme"]
            elif op == "modified":
                p["tcp"] += b"\r\nmore log"
            elif op == "wrong SMP":
                p["tcp"] = p["tcp"].replace(b"SMP: 2 CPUs online", b"SMP: 4 CPUs online")
            elif op == "missing witness":
                p["virtio"] = p["virtio"].replace(b"sync: done (device flush)", b"flush not supported")
            elif op == "extra fatal":
                p["virtio-net"] += b"\r\n KERNEL PANIC \r\n"
            else:
                p["crash-dumpcat"] = p["crash-dumpcat"].replace(b"02:03:06", b"02:03:04")
            with self.subTest(op=op), self.assertRaises(ValueError):
                verify((raw, report, p, stdout))

    def test_stdout_requires_order_and_final_result(self):
        raw, report, phases, stdout = happy(2)
        for modified in (stdout.replace(b"RESULT: OK\n", b""),
                         stdout.replace(b"RESULT: OK\n", b"RESULT: OK\nRESULT: OK\n"),
                         stdout.replace(b"[PASS] gui: sysinfo quit\n", b""),
                         stdout.replace(b"[PASS] gui: sysinfo quit\n", b"[SKIP] gui: sysinfo quit\n"),
                         stdout.replace(b"test report:", b"no report:"),
                         stdout.replace(b"[PASS] gui: sysinfo quit\n", b"").replace(
                            b"RESULT: OK", b"RESULT: OK\n[PASS] gui: sysinfo quit")):
            with self.subTest(size=len(modified)), self.assertRaises(ValueError):
                verify((raw, report, phases, modified))

    def test_filtered_summary_and_ledger_transcript_still_rejected(self):
        raw, report, phases, stdout = happy(2)
        with self.assertRaises(ValueError):
            verify((raw, dict(report, only="lkm"), phases, stdout))
        bad_wp94 = raw.split(archive(), 1)[0] + altered(3, LIVE.replace("74", "73"))
        with self.assertRaises(ValueError):
            verify((bad_wp94, report, phases, stdout))

    def test_full_archive_rejects_complete_ledger_and_forged_receipt_without_same_com1_proof(self):
        raw, report, phases, stdout = happy(2)
        ledger_raw = raw.replace(archive(), archive(LEDGER))
        self.assertNotEqual(ledger_raw, raw)
        fake = deepcopy(report)
        fake["wp94_full_profile"]["main_serial_sha256"] = full.sha(ledger_raw)
        fake["wp94_module_heap"] = smoke.verify_serial(ledger_raw, require_backing=False)
        with self.assertRaisesRegex(ValueError, "наблюдение native backing"):
            verify((ledger_raw, fake, phases, stdout))
        bad = deepcopy(report)
        bad["wp94_module_heap"]["native_backing"]["groups"][0]["run"] = True
        with self.assertRaisesRegex(ValueError, "не связан"):
            verify((raw, bad, phases, stdout))
        a = dict(phases)
        a["virtio"] += FIRST.encode()
        bad = deepcopy(report)
        bad["wp94_full_profile"]["phase_serial_sha256"]["virtio"] = full.sha(a["virtio"])
        with self.assertRaisesRegex(ValueError, "только в основном COM1 своего гостя"):
            verify((raw, bad, a, stdout))

    def test_incomplete_or_orphaned_feature_is_rejected_before_machine_construction(self):
        for flags, problem in ((["--wp94-module-heap"], "полный WP9.4 требует --wp94-heap-witness"),
                               (["--wp94-heap-witness"], "--wp94-heap-witness требует --wp94-module-heap")):
            err = io.StringIO()
            with self.subTest(flags=flags), redirect_stderr(err), \
                 patch.object(sys, "argv", ["smoketest", "--firmware", "not-used", *flags]), \
                 patch.object(smoketest, "Machine", side_effect=AssertionError("machine must not be constructed")):
                with self.assertRaises(SystemExit) as caught:
                    smoketest.main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn(problem, err.getvalue())

    def test_cli_reads_all_archives_without_omitting_any_phase(self):
        main, report, phases, stdout = happy(4)
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            first = folder / "test-serial.log"
            first.write_bytes(main)
            for phase, path in full.phase_files(first).items():
                path.write_bytes(phases[phase])
            (folder / "test-report.json").write_text(json.dumps(report))
            (folder / "make-test.raw.log").write_bytes(stdout)
            argv = [sys.executable, "-B", str(full.HERE / "wp94_module_smoke.py"), "--smp", "4",
                    "--verify-log", first, "--report", folder / "test-report.json",
                    "--make-log", folder / "make-test.raw.log"]
            ok = subprocess.run(argv, capture_output=True, check=True, timeout=5)
            self.assertEqual(json.loads(ok.stdout)["full_profile"]["total_steps"], 264)
            full.phase_files(first)["nvme"].unlink()  # only this synthetic temporary directory
            missing = subprocess.run(argv, capture_output=True, check=False, timeout=5)
            self.assertEqual(missing.returncode, 1)
            self.assertIn(b"test-serial-nvme.log", missing.stderr)

    def test_damaged_source_manifest_is_rejected(self):
        original = full.PLAN
        try:
            with tempfile.TemporaryDirectory() as work:
                substitute = Path(work) / "manifest.json"
                changed = json.loads(original.read_text())
                changed["source"]["smoketest.py"] = "0" * 64
                substitute.write_text(json.dumps(changed))
                full.PLAN = substitute
                with self.assertRaises(ValueError):
                    full.spec(2)
        finally:
            full.PLAN = original


if __name__ == "__main__":
    unittest.main()
