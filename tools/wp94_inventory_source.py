#!/usr/bin/env python3
"""Извлекает порядок штатных проверок из точного дерева, не исполняя smoketest."""
import ast
import hashlib
import json
from pathlib import Path


DIR = Path(__file__).resolve().parent
SOURCES = ("smoketest.py", "wp124_visual.py", "boot_health_smoke.py", "wp166_preview_smoke.py")


def only(seq):
    (value,) = seq
    return value


def function(tree, name):
    return only(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)


def assignment(tree, name):
    return only(n.value for n in ast.walk(tree) if isinstance(n, ast.Assign)
                and any(isinstance(k, ast.Name) and k.id == name for k in n.targets))


def calls(tree, names, only_within=None):
    rows = (n for n in ast.walk(tree) if isinstance(n, ast.Call) and
            isinstance(n.func, ast.Name) and n.func.id in names and
            (only_within is None or only_within[0] <= n.lineno <= only_within[1]))
    return sorted(rows, key=lambda n: (n.lineno, n.col_offset))


def value(node, env):
    # Интерпретируем только константы и простые выражения расписания,
    # не импортируя smoketest и не исполняя ни одну функцию сценария.
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return env[node.id]
    if isinstance(node, ast.Attribute) and ast.unparse(node) == "args.volume_inventory":
        return False
    if isinstance(node, ast.List):
        out = []
        for child in node.elts:
            if isinstance(child, ast.Starred):
                out.extend(value(child.value, env))
            else:
                out.append(value(child, env))
        return out
    if isinstance(node, ast.Tuple):
        return tuple(value(child, env) for child in node.elts)
    if isinstance(node, ast.FormattedValue) and node.conversion == -1 and node.format_spec is None:
        return str(value(node.value, env))
    if isinstance(node, ast.JoinedStr):
        return "".join(value(child, env) for child in node.values)
    if isinstance(node, ast.IfExp):
        return value(node.body if value(node.test, env) else node.orelse, env)
    if isinstance(node, ast.BinOp):
        lhs, rhs = value(node.left, env), value(node.right, env)
        if isinstance(node.op, ast.Add):
            return lhs + rhs
        if isinstance(node.op, ast.Sub):
            return lhs - rhs
        if isinstance(node.op, ast.Mult):
            return lhs * rhs
        if isinstance(node.op, ast.Mod):
            return lhs % rhs
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id in {"min", "max"} and not node.keywords):
        items = [value(arg, env) for arg in node.args]
        if items and all(type(item) is int for item in items):
            return (min if node.func.id == "min" else max)(items)
    if isinstance(node, ast.Compare) and len(node.ops) == 1:
        lhs, rhs = value(node.left, env), value(node.comparators[0], env)
        if isinstance(node.ops[0], ast.Gt):
            return lhs > rhs
        if isinstance(node.ops[0], ast.IsNot):
            return lhs is not rhs
    raise ValueError(f"неподдержанное выражение расписания: {ast.dump(node)}")


def names(steps):
    assert isinstance(steps, list) and all(len(row) == 4 and isinstance(row[0], str) for row in steps)
    return [step[0] for step in steps]


def profile(trees, n):
    stock = trees["smoketest.py"]
    main = function(stock, "main")
    stock_ap = only(node.value for node in ast.walk(main) if isinstance(node, ast.AugAssign)
                    and isinstance(node.target, ast.Name) and node.target.id == "ap_steps")
    ap_steps = [row for i in range(1, n) for row in value(stock_ap, {"i": i})]
    core = names(value(assignment(main, "steps"), {"ap_steps": ap_steps, "n": n, "wp86_seed": None}))

    notes = function(stock, "notes_save_smoke")
    ctrl = [value(k.args[0], {}) for k in calls(main, {"record"})
            if isinstance(k.args[0], ast.Constant) and k.args[0].value in
            {"ctrl-c interrupts the foreground process", "kill kernel task (shell) refused",
             "orphan adopted and reaped by the shell"}]
    dynamic = only(k.args[0] for k in calls(main, {"record"}) if isinstance(k.args[0], ast.JoinedStr)
                   and len(k.args[0].values) == 2 and isinstance(k.args[0].values[0], ast.Constant)
                   and k.args[0].values[0].value == "kill background process ")
    assert isinstance(dynamic.values[1], ast.FormattedValue) and ast.unparse(dynamic.values[1].value) == "pids[-1]"
    ctrl.insert(1, "kill background process {background_pid}")
    note_rows = [value(k.args[0], {}) for k in calls(notes, {"report"})]

    first_gui = only(k.lineno for k in calls(main, {"notes_save_smoke"}))
    after_gui = only(k.lineno for k in calls(main, {"check_wp124_guest"}))
    gui = [value(k.args[0], {}) for k in calls(main, {"gui", "report"}, (first_gui + 1, after_gui - 1))
           if isinstance(k.args[0], ast.Constant)]
    gui.append(value(assignment(main, "mouse_step"), {}))
    visual = function(trees["wp124_visual.py"], "check_guest")
    visual_phases = [n.value.value for n in sorted(ast.walk(visual), key=lambda x: getattr(x, "lineno", 0))
                     if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                     and n.targets[0].id == "phase" and isinstance(n.value, ast.Constant)]
    visual_rows = [f"WP12.4 {phase}" for phase in visual_phases]
    helpers = [list(ast.literal_eval(k) for k in assignment(trees[source], "STEPS").keys)
               for source in SOURCES[2:]]
    secondary = []
    for c in calls(main, {"crash_phase"}):
        phase = value(c.args[0], {})
        script = value(c.args[1], {"n": n})
        rows = value(assignment(function(main, "crash_phase"), "steps_all"), {"label": phase, "script": script})
        labels = names(rows)
        if "dumpcat: panic time" in labels:
            labels.insert(labels.index("dumpcat: panic time") + 1, "dumpcat: later than boot")
        secondary.append({"name": phase, "ids": labels, "witness": [row[2] for row in rows]})
    for phase, helper, ledger in (("virtio", "virtio_phase", "steps_v"), ("nvme", "nvme_phase", "steps_n"),
                                   ("tcp", "tcp_phase", "step_boot"), ("virtio-net", "virtio_net_phase", "steps_vn")):
        func = function(main, helper)
        data = value(assignment(func, ledger), {})
        if phase == "tcp":
            rs = [k for k in calls(func, {"record"}) if not isinstance(k.args[0], ast.JoinedStr)]
            labels = [data[0] if isinstance(k.args[0], ast.Subscript) else value(k.args[0], {}) for k in rs
                      if not (isinstance(k.args[0], ast.Constant) and "unexpected" in k.args[0].value)]
            markers = [data[2]] + [value(c.args[0], {}) for owner, c in
                       ((node.func.value.id, node) for node in ast.walk(func) if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.attr == "wait_for")
                       if owner == "m" and isinstance(c.args[0], ast.Constant)]
        else:
            labels, markers = names(data), [row[2] for row in data]
        secondary.append({"name": phase, "ids": labels, "witness": markers})

    tail = ctrl + note_rows + gui + visual_rows + [name for group in helpers for name in group]
    divisions = [len(core), len(ctrl), len(note_rows), len(gui), len(visual_rows),
                 *map(len, helpers), *[len(s["ids"]) for s in secondary]]
    # Второй независимый разбор текущего штатного кода даёт эти границы.
    # При любом изменении состав профиля перечитывают и обновляют явно.
    assert divisions == [151 if n == 2 else 159, 4, 3, 15, 3, 3, 3, 7, 17, 7, 8, 8, 5, 5], divisions
    legacy = core + tail + [v for phase in secondary for v in phase["ids"]]
    assert len(legacy) == len(set(legacy)) == (239 if n == 2 else 247)
    return {"core": core, "tail": tail, "phases": secondary, "ordinary": len(legacy)}


def extract(dir):
    inputs = {source: (dir / source).read_bytes() for source in SOURCES}
    trees = {source: ast.parse(raw.decode(), filename=source) for source, raw in inputs.items()}
    return {"format": "qah-wp94-full-plan-v1",
            "source": {key: hashlib.sha256(raw).hexdigest() for key, raw in inputs.items()},
            "profiles": {str(n): profile(trees, n) for n in (2, 4)}}


if __name__ == "__main__":
    print(json.dumps(extract(DIR), ensure_ascii=False, indent=2))
