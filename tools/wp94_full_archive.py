"""Приёмка полного профиля WP9.4 по штатному плану, stdout и восьми COM1."""
import hashlib
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
PLAN = HERE / "wp94_full_plan.json"
PLAN_SHA256 = "3cb16999d4119ae85a896969f1e477a4c4f1ca9162ac937275f96812cc627d89"
SOURCE_FILES = {"smoketest.py", "wp124_visual.py", "boot_health_smoke.py", "wp166_preview_smoke.py"}
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
CPUS = re.compile(r"^\[\s*OK\s*\][ \t]+SMP: ([0-9]+) CPUs online$", re.M)
SPIN = re.compile(r"^\[([1-9][0-9]*)\] spin started in background$", re.M)
FATAL = re.compile(r"^ ?(KERNEL PANIC|CPU EXCEPTION|\*\*\* nested kernel panic)\b", re.M)
EXPECTED_PHASES = ("crash-panic", "crash-dumpcat", "crash-exception", "virtio", "nvme", "tcp", "virtio-net")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def clean(raw):
    return ANSI.sub(b"", raw).decode("utf-8", "replace")


def spec(smp):
    require(type(smp) is int and smp in {2, 4}, "разрешены только полные профили SMP2 и SMP4")
    raw = PLAN.read_bytes()
    require(sha(raw) == PLAN_SHA256, "байты штатного плана изменились")
    manifest = json.loads(raw)
    require(manifest.get("format") == "qah-wp94-full-plan-v1", "неизвестный формат полного плана")
    source = manifest.get("source", {})
    require(set(source) == SOURCE_FILES, "состав файлов штатного плана изменён")
    for name in sorted(SOURCE_FILES):
        require(sha((HERE / name).read_bytes()) == source[name], f"штатный план не соответствует {name}")
    require(set(manifest.get("profiles", {})) == {"2", "4"}, "план не содержит ровно два профиля")
    profile = manifest["profiles"][str(smp)]
    require(profile["ordinary"] == {2: 239, 4: 247}[smp], "неверный размер штатного профиля")
    require(tuple(phase["name"] for phase in profile["phases"]) == EXPECTED_PHASES, "состав либо порядок фаз нарушен")
    return profile, sha(raw)


def phase_files(main_log):
    main_log = Path(main_log)
    require(main_log.suffix == ".log" and str(main_log).count(".log") == 1, "неоднозначный путь отдельного COM1")
    return {phase: main_log.with_name(f"{main_log.stem}-{phase}.log") for phase in EXPECTED_PHASES}


def read_phases(main_log):
    return {label: path.read_bytes() for label, path in phase_files(main_log).items()}


def same_profile(text, smp, phase):
    observed = CPUS.findall(text)
    require(observed == [str(smp)], f"{phase}: ожидалось ровно одно наблюдение SMP{smp}, прочитано {observed!r}")


def expected_rows(profile, main, wp94_rows, replay):
    pids = SPIN.findall(main)
    require(pids and re.search(rf"^kill: sent to {pids[-1]}$", main, re.M),
            "PID фоновой задачи не подтверждён собственной строкой COM1")
    core = list(profile["core"])
    cut = core.index("insmod non-module") + 1
    tail = [name.replace("{background_pid}", pids[-1]) for name in profile["tail"]]
    require(sum(name.startswith("kill background process ") for name in tail) == 1,
            "в плане нет единственного динамического PID")
    stock = len(core) + len(tail) + sum(len(phase["ids"]) for phase in profile["phases"])
    require(stock == profile["ordinary"], "счётчик штатного плана не совпадает с перечнем")
    output = core[:cut] + list(wp94_rows) + core[cut:] + tail + [replay]
    for phase in profile["phases"]:
        output.extend(phase["ids"])
    require(len(output) == len(set(output)) == stock + len(wp94_rows) + 1, "повтор имени в полном плане")
    return output


def compare_names(observed, expected, location):
    for i, (actual, want) in enumerate(zip(observed, expected), start=1):
        require(actual == want, f"{location}: шаг {i} {actual!r}, ожидался {want!r}")
    require(len(observed) == len(expected), f"{location}: {len(observed)} шагов, ожидалось {len(expected)}")


def witnesses_bytes(phase, raw, smp):
    require(isinstance(raw, bytes) and raw, f"{phase['name']}: отсутствует байтовый COM1")
    text = clean(raw)
    name = phase["name"]
    same_profile(text, smp, name)
    require("WP94 backing" not in text, f"{name}: native backing допустим только в основном COM1 своего гостя")
    fatal = FATAL.findall(text)
    expected_fatal = {"crash-panic": ["KERNEL PANIC"], "crash-dumpcat": ["CPU EXCEPTION"]}.get(name, [])
    require(fatal == expected_fatal, f"{name}: неожиданное завершение {fatal!r}")
    for want in phase["witness"]:
        found = (re.search(want[3:], text, re.M) is not None if want.startswith("re:") else want in text)
        require(found, f"{name}: отсутствует свидетельство COM1 {want!r}")
    if name == "crash-dumpcat":
        stamps = re.search(r"booted ([0-9 :-]{19}) \(RTC\).*\n\s*crash time: ([0-9 :-]{19}) \(RTC\)", text)
        require(stamps is not None and stamps[2] > stamps[1], "crash-dumpcat: время сбоя не позже загрузки")
    return sha(raw)


def prove(smp, records, main, phases, wp94_rows, replay):
    profile, digest = spec(smp)
    text = clean(main)
    same_profile(text, smp, "основной COM1")
    require(not FATAL.search(text), "авария в основном COM1")
    require(re.search(r"^nslookup: example\.com -> (?:[0-9]{1,3}\.){3}[0-9]{1,3}$", text, re.M)
            and "netdemo: UDP reply" in text, "нет положительного гостевого свидетельства DNS/UDP")
    expected = expected_rows(profile, text, wp94_rows, replay)
    require(isinstance(records, list) and all(isinstance(step, dict) for step in records),
            "некорректный список шагов в отчёте")
    require(all(step.get("status") == "PASS" for step in records), "штатный полный профиль не допускает SKIP/FAIL")
    compare_names([step.get("name") for step in records], expected, "отчёт")
    require(set(phases) == set(EXPECTED_PHASES), "отсутствуют отдельные фазы COM1 или есть лишние")
    return {"smp": smp, "ordinary_steps": profile["ordinary"], "total_steps": len(expected),
            "manifest_sha256": digest, "main_serial_sha256": sha(main),
            "phase_serial_sha256": {p["name"]: witnesses_bytes(p, phases[p["name"]], smp)
                                    for p in profile["phases"]}}


def confirm_stdout(stdout, records):
    require(isinstance(stdout, bytes) and stdout, "нет исходного stdout make test")
    text = clean(stdout)
    result = list(re.finditer(r"^RESULT: (.*)$", text, re.M))
    require(len(result) == 1 and result[0][1] == "OK", "нет единственной успешной строки RESULT: OK")
    rows = list(re.finditer(r"^\[(PASS|FAIL|SKIP)\] (.*)$", text, re.M))
    require(len(rows) == len(records) and all(row[1] == "PASS" and row.start() < result[0].start() for row in rows),
            "stdout не содержит все PASS до строки RESULT")
    compare_names([row[2] for row in rows], [r["name"] for r in records], "stdout")
    paths = list(re.finditer(r"^test report: .+$", text, re.M))
    require(len(paths) == 1 and paths[0].start() > result[0].start(), "stdout не подтверждает сохранение отчёта")
