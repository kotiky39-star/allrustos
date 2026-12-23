"""Проверка WP9.4 по штатному shell и полному журналу COM1, без подмены вывода."""
import argparse
import hashlib
import json
from pathlib import Path
import re


MODULE = "wp94_leakcheck"
FAILED = "wp94_initfail"
CALL = "cos_module_call_heap_v1"
BEGIN = "wp94-module-heap-start"
END = "wp94-module-heap-end"
HEAP_HEADER = ["MODULE", "RANGE", "PAGES", "RELOCS", "IMPORTS", "USERS", "HEAP_BYTES"]
PROMPT = "cos:/$ "
READY = r"re:^cos:/[$] \Z"
PROMPT_LINE = re.compile(r"^cos:/[$] ([^\n]*)(?:\n|\Z)", re.M)
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
FATAL = re.compile(r"KERNEL PANIC|CPU EXCEPTION|nested kernel panic")
LOAD = re.compile(
    rf"lkm: {MODULE} loaded at (0x[0-9a-f]+)-(0x[0-9a-f]+): "
    r"([0-9]+) pages, ([0-9]+) relocations, ([0-9]+) kernel symbols, ([0-9]+) RELRO page\(s\)"
)
COUNTS = re.compile(r"([0-9]+) module\(s\), ([0-9]+) frames held by modules")
REPLAY = "WP9.4: raw serial replay"
BACKING_TOKEN = "WP94 backing"
# Порядок трёх новых поколений на чистой основной COM1. Записи отчёта
# сверяются, а не определяют ожидаемые размеры или путь возврата.
BACKING_ORDER = ("unload", "failed", "unload")
BACKING_PROTOCOL = {
    "unload": (MODULE, "unload", (
        (1, "init", "alloc", 63, 64),
        (2, "init", "alloc", 29, 32),
        (2, "init", "free", 29, 32),
        (3, "init", "alloc", 11, 16),
        (4, "call", "alloc", 17, 32),
        (4, "call", "free", 17, 32),
        (3, "exit", "free", 11, 16),
        (1, "reclaim", "free", 63, 64),
    )),
    "failed": (FAILED, "init-rollback", (
        (1, "init", "alloc", 87, 96),
        (1, "rollback", "free", 87, 96),
    )),
}

# Каждый шаг — обычная команда оболочки. Метки echo только связывают два конца
# стенограммы; успех между ними подтверждают полные строки вывода ядра.
STEPS = (
    ("begin", f"echo {BEGIN}", "начальная метка оболочки", "begin"),
    ("baseline", "lsmod", "отчёт HEAP_BYTES, ни одного модуля и 0 фреймов", "baseline"),
    ("load", f"insmod /lib/modules/{MODULE}.ko", "загружена собранная .ko с двумя импортами", "load"),
    ("live heap", "lsmod", "живой модуль: 74 байта, точный диапазон и счётчик фреймов", "live"),
    ("ordinary call", f"modcall {MODULE} {CALL}", "настоящий вызов вернул 63", "call"),
    ("heap after call", "lsmod", "после временного блока в вызове всё ещё 74 байта", "live"),
    ("unload reclaim", f"rmmod {MODULE}", "63 байта возвращены, слот очищен, фреймы на исходном уровне", "unload"),
    ("after unload", "lsmod", "модуль отсутствует, общий счётчик снова нулевой", "empty"),
    ("failed init reclaim", f"insmod /lib/modules/{FAILED}.ko", "код init 9, возврат 87 байтов, штатный откат", "failed"),
    ("after failed init", "lsmod", "не осталось ни записи, ни фреймов после неудачного init", "empty"),
    ("reload same slot", f"insmod /lib/modules/{MODULE}.ko", "новая загрузка использует тот же диапазон", "reload"),
    ("reloaded heap", "lsmod", "новая загрузка: ровно 74 байта", "live"),
    ("reloaded call", f"modcall {MODULE} {CALL}", "вызов после неудачного init снова вернул 63", "call"),
    ("reloaded unload", f"rmmod {MODULE}", "повторная выгрузка вернула 63 байта и очистила слот", "unload"),
    ("final baseline", "lsmod", "финальный отчёт равен исходному", "empty"),
    ("end", f"echo {END}", "конечная метка оболочки", "end"),
)


def label(step):
    return f"WP9.4: {step[0]}"


def need(ok, problem):
    if not ok:
        raise ValueError(problem)


def unique(lines, pattern, subject):
    matches = [(index, m) for index, line in enumerate(lines) if (m := pattern.fullmatch(line))]
    need(len(matches) == 1, f"{subject}: ожидается ровно одна строка, найдено {len(matches)}")
    return matches[0]


def exactly(lines, line):
    need(lines.count(line) == 1, f"ожидается ровно одна строка: {line}")
    return lines.index(line)


def table(lines):
    headers = [i for i, line in enumerate(lines) if line.split() == HEAP_HEADER]
    need(len(headers) == 1, "нет однозначного заголовка HEAP_BYTES")
    end, total = unique(lines, COUNTS, "итог lsmod")
    need(headers[0] < end, "итог lsmod появился до заголовка")
    rows = [line.split() for line in lines[headers[0] + 1:end] if line.strip()]
    count, frames = map(int, total.groups())
    need(count == len(rows), "число строк lsmod не совпало с итогом")
    # Строка модуля не должна появляться до заголовка или после итога.
    outside = lines[:headers[0]] + lines[end + 1:]
    need(not any(line.startswith((MODULE + " ", FAILED + " ")) for line in outside),
         "строка модуля вне таблицы lsmod")
    return rows, frames


class Transcript:
    def __init__(self, *, require_backing=True):
        self.baseline = None
        self.module = None
        self.require_backing = require_backing
        self.backing = []

    def prove_backing(self, kind, lines, result_at=None):
        markers = [(i, s) for i, s in enumerate(lines) if BACKING_TOKEN in s]
        if not self.require_backing or kind not in BACKING_PROTOCOL:
            need(not markers, "строка native backing вне нужной команды или без режима наблюдения")
            return
        run = len(self.backing) + 1
        need(run <= len(BACKING_ORDER) and BACKING_ORDER[run - 1] == kind,
             "неверный порядок поколений native backing")
        fixture, path, operations = BACKING_PROTOCOL[kind]
        prefix = f"{BACKING_TOKEN}: case={fixture} run={run} "
        expected = []
        for block, phase, op, requested, charged in operations:
            span = "whole" if op == "free" else "absent"
            expected.append(prefix + f"id={block} phase={phase} op={op} requested={requested} "
                            f"charged={charged} used_delta={charged} op_delta=1 free_span={span}")
        expected.append(prefix + f"boundary=before-unmap path={path} events={len(operations)} verdict=observed")
        seen = [s for _, s in markers]
        need(seen == expected, f"{fixture} run={run}: неполное или неверное наблюдение native backing")
        need(result_at is not None and markers[-1][0] < result_at,
             f"{fixture} run={run}: граница native backing должна предшествовать результату команды")
        block, phase, _op, requested, charged = operations[-1]
        self.backing.append({
            "fixture": fixture, "run": run, "path": path, "event_count": len(operations),
            "boundary": "before-unmap", "last_return": {
                "id": block, "phase": phase, "requested_bytes": requested, "charged_bytes": charged,
                "used_delta": charged, "op_delta": 1, "free_span": "whole",
            },
            "lines_sha256": hashlib.sha256(("\n".join(seen) + "\n").encode()).hexdigest(),
        })

    def prove(self, kind, output):
        lines = output.splitlines()
        need(not FATAL.search(output), "авария ядра в стенограмме шага")
        need(not any(line.startswith("[exit code ") for line in lines), "неожиданный код выхода программы")
        if kind not in BACKING_PROTOCOL:
            self.prove_backing(kind, lines)
        if kind in {"begin", "end"}:
            exactly(lines, BEGIN if kind == "begin" else END)
            if self.require_backing and kind == "end":
                need(len(self.backing) == len(BACKING_ORDER), "в COM1 нет трёх завершённых поколений native backing")
        elif kind in {"baseline", "empty"}:
            rows, frames = table(lines)
            need(not rows and frames == 0, f"ожидался пустой lsmod с 0 фреймов, получено {rows!r}, {frames}")
            if kind == "baseline":
                self.baseline = frames
            else:
                need(frames == self.baseline, "фреймы не вернулись к исходному счётчику")
        elif kind in {"load", "reload"}:
            need(not any(line.startswith("insmod:") for line in lines), "insmod сообщил ошибку загрузки")
            _, match = unique(lines, LOAD, "успешная загрузка wp94_leakcheck")
            lo, hi, pages, relocs, imports, relro = match.groups()
            need(int(lo, 16) < int(hi, 16) and int(pages) > 0 and int(imports) == 2,
                 "неверный диапазон либо импорты рабочего модуля")
            module = (lo, hi, int(pages), int(relocs), int(imports), int(relro))
            if kind == "load":
                self.module = module
            else:
                need(module == self.module, "повторная загрузка не вернула исходный диапазон и параметры")
        elif kind == "live":
            rows, frames = table(lines)
            lo, hi, pages, relocs, imports, _relro = self.module
            want = [[MODULE, f"{lo}-{hi}", str(pages), str(relocs), str(imports), "0", "74"]]
            need(rows == want and frames == self.baseline + pages + 1,
                 f"неверная куча или фреймы живого модуля: {rows!r}, {frames}")
        elif kind == "call":
            need([s for s in lines if s.startswith("modcall:")] ==
                 [f"modcall: {MODULE}.{CALL}() = 63"], "modcall не выдал единственный результат 63")
        elif kind == "unload":
            _lo, _hi, pages, _relocs, _imports, _relro = self.module
            no_errors = not any(line.startswith("rmmod:") for line in lines)
            frame_line = (f"lkm: {MODULE} unloaded: freed {pages + 1} frames ({pages} pages + 1 page table), "
                          f"0 frames leaked, slot clear; module frames in use: {self.baseline}")
            frame_at = exactly(lines, frame_line)
            heap_at = exactly(lines, f"lkm: {MODULE} leaked 63 bytes, reclaimed 63 bytes")
            need(no_errors and frame_at < heap_at, "неоднозначный отчёт выгрузки")
            need(sum(line.startswith((f"lkm: {MODULE} unloaded:", f"lkm: {MODULE} leaked ")) for line in lines) == 2,
                 "лишнее или противоречивое сообщение выгрузки")
            self.prove_backing(kind, lines, frame_at)
        elif kind == "failed":
            error = (f"insmod: /lib/modules/{FAILED}.ko: I/O error "
                     "(cos_module_init_heap_v1 returned 9; reclaimed 87 requested bytes)")
            rollback = f"insmod: rolled back, module frames in use: {self.baseline}"
            need([s for s in lines if s.startswith("insmod:")] == [error, rollback],
                 "ожидаются код init 9, возврат 87 байтов и штатный откат в этом порядке")
            need(not any(line.startswith((f"lkm: {FAILED} loaded", f"[INFO] notification: lkm: {FAILED} loaded"))
                         for line in lines), "модуль объявлен загруженным после ошибки init")
            self.prove_backing(kind, lines, lines.index(error))
        else:
            raise ValueError(f"неизвестный шаг WP9.4: {kind}")


def command(machine, text):
    # Начинаем только после всей строки prompt, до ввода метим свежий хвост.
    # Эхо команды отделено от вывода; ожидание захватывает следующий prompt.
    need(machine.wait_for(READY, 12), "перед командой нет приглашения cos:/$")
    machine.mark()
    machine.type(text + "\n")
    need(machine.wait_for(READY, 28), "не вернулось приглашение cos:/$ после команды")
    captured = machine.text()[machine.offset:]
    echo = text + "\n"
    need(captured.startswith(echo) and captured.endswith(PROMPT), "неполное или неверное эхо команды")
    output = captured[len(echo):-len(PROMPT)]
    need(not PROMPT_LINE.search(output), "между вводом и результатом есть лишняя команда")
    return output


def unavailable(record, why):
    for step in STEPS:
        record(label(step), False, "lkm", why)


def check_guest(machine, record, *, require_backing=True):
    proof = Transcript(require_backing=require_backing)
    problem = None
    mark_before = machine.offset
    try:
        for step in STEPS:
            _name, text, expect, kind = step
            if problem is not None:
                record(label(step), False, "lkm", f"не выполнено после ошибки: {problem}")
                continue
            try:
                proof.prove(kind, command(machine, text))
            except (OSError, ValueError) as error:
                problem = f"{text}: {error}"
                record(label(step), False, "lkm", problem)
            else:
                record(label(step), True, "lkm", expect)
    finally:
        machine.offset = mark_before


def verify_serial(raw, *, require_backing=True):
    """Перечитать ровно те же завершённые команды из архивного COM1."""
    serial = ANSI.sub(b"", raw).decode("utf-8", "replace")
    need(not FATAL.search(serial), "авария ядра в основном журнале COM1")
    matches = list(PROMPT_LINE.finditer(serial))
    begin = [i for i, m in enumerate(matches) if m[1] == f"echo {BEGIN}"]
    end = [i for i, m in enumerate(matches) if m[1] == f"echo {END}"]
    need(len(begin) == len(end) == 1 and end[0] == begin[0] + len(STEPS) - 1,
         "в COM1 нет единственного полного блока команд WP9.4")
    start = begin[0]
    need(end[0] + 1 < len(matches), "после последней команды WP9.4 нет приглашения")
    outside = serial[:matches[start].start()] + serial[matches[end[0] + 1].start():]
    need(BACKING_TOKEN not in outside, "строка native backing вне архивного блока WP9.4")
    proof = Transcript(require_backing=require_backing)
    for i, step in enumerate(STEPS, start):
        _name, text, _expect, kind = step
        need(matches[i][1] == text, f"неожиданная команда в COM1 вместо {text}")
        try:
            proof.prove(kind, serial[matches[i].end():matches[i + 1].start()])
        except ValueError as error:
            raise ValueError(f"{text}: {error}") from error
    receipt = {"serial_sha256": hashlib.sha256(raw).hexdigest(),
               "steps": len(STEPS), "frame_baseline": proof.baseline,
               "module_range": [*proof.module[:2]], "live_requested_bytes": 74,
               "unload_reclaimed_bytes": 63, "init_failure_reclaimed_bytes": 87}
    if require_backing:
        receipt["native_backing"] = {"format": "wp94-free-list-v1", "groups": proof.backing}
    return receipt


def verify_report(raw, report, *, smp, stdout, phase_logs):
    from wp94_full_archive import confirm_stdout, prove
    need(isinstance(report, dict) and report.get("ok") is True
         and report.get("failed") == 0 and report.get("only") == "",
         "нужен успешный полный make test, не фильтрованный диагностический прогон")
    records = report.get("steps", [])
    archive = prove(smp, records, raw, phase_logs, [label(step) for step in STEPS], REPLAY)
    need(report.get("failures") == 0 and report.get("skipped") == 0
         and report.get("total") == report.get("passed") == len(records),
         "расхождение счётчиков полного отчёта")
    confirm_stdout(stdout, records)
    evidence = verify_serial(raw, require_backing=True)
    need(json.dumps(report.get("wp94_module_heap"), sort_keys=True) == json.dumps(evidence, sort_keys=True),
         "отчёт не связан с этими байтами COM1 и группами native backing")
    need(report.get("wp94_full_profile") == archive, "профиль или байты хотя бы одного COM1 не совпали с отчётом")
    return {"module_heap": evidence, "full_profile": archive}


def main():
    from wp94_full_archive import read_phases
    parser = argparse.ArgumentParser(description="Сверить полный WP9.4 с планом, stdout и всеми COM1.")
    parser.add_argument("--verify-log", type=Path, required=True, help="основной COM1; остальные фазы по соседству")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--make-log", type=Path, required=True)
    parser.add_argument("--smp", type=int, choices=(2, 4), required=True)
    args = parser.parse_args()
    try:
        result = verify_report(args.verify_log.read_bytes(), json.loads(args.report.read_text()),
                               smp=args.smp, stdout=args.make_log.read_bytes(),
                               phase_logs=read_phases(args.verify_log))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(1, f"WP9.4: {error}\n")
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
