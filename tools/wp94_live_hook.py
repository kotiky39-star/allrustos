"""Opt-in WP9.4 command and raw COM1 continuity check, not a launch authority."""
from __future__ import annotations

import hashlib
import os
import stat
import time

import wp94_module_smoke as protocol

ANCHOR = "insmod non-module"
REPLAY = protocol.REPLAY
MAX_SERIAL = 16 * 1024 * 1024
EXPERIMENTS = ("QAH_WP86_WORK_SEED", "QAH_WP86_OBSERVE_POWEROFF", "QAH_WP87_MATRIX")


def need(ok, problem):
    if not ok:
        raise ValueError(problem)


def mode(args):
    active = bool(args.wp94_module_heap or args.wp94_heap_witness)
    if active:
        need(args.wp94_module_heap and args.wp94_heap_witness,
             "WP9.4: both --wp94-module-heap and --wp94-heap-witness are required")
        need(args.smp in (2, 4) and not args.only and not args.volume_inventory
             and not any(os.environ.get(k) for k in EXPERIMENTS),
             "WP9.4: only full ordinary SMP2/SMP4 profiles, without filters or experiments")
        need(not args.extra, "WP9.4: external emulator overrides are not qualification")
        need(args.keep_log.endswith(".log") and args.keep_log.count(".log") == 1,
             "WP9.4: single unambiguous .log archive basename")
        need(getattr(args, "wp94_host_plan", False) or getattr(args, "kvm", False),
             "WP9.4: stock typed --kvm is required for a native witness run")
    return active


def host_plan(active, smp):
    need(smp in (2, 4), "WP9.4 host plan: only SMP2/SMP4")
    return {"scope": "HOST_PLAN_ONLY_NOT_EXECUTED", "make_test_executed": False,
            "guest_runs": 0, "native_receipt": False, "launch_allowed": False,
            "mode": "witness" if active else "ordinary-off", "smp": smp,
            "after_stock_step": ANCHOR if active else None,
            "commands": [step[1] for step in protocol.STEPS] if active else [],
            "require_native_backing": active, "stock_counts": None}


def hexd(data):
    return hashlib.sha256(data).hexdigest()


def alive_identity(machine):
    need(machine.proc.poll() is None and machine.proc.pid > 0,
         "WP9.4: main smoke QEMU process was not alive during observation")
    state = os.stat(machine.log_path, follow_symlinks=False)
    need(stat.S_ISREG(state.st_mode) and state.st_nlink == 1,
         "WP9.4: main raw COM1 must be an ordinary private file")
    return machine.proc.pid, state.st_dev, state.st_ino


def raw_tuple(st):
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= MAX_SERIAL,
         "WP9.4: missing, irregular or oversized main raw COM1")
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def window_receipt(command, normalized_start, capture, sent_ns, observed_ns):
    return {"command": command, "text_start": normalized_start,
            "text_end": normalized_start + len(capture),
            "text_sha256": hexd(capture.encode("utf-8")),
            "host_submit_ns": sent_ns, "host_observed_ns": observed_ns}


def confirm_windows(serial, expected, seen):
    """Match normalized text, never infer guest time from host stamps."""
    need(len(seen) == len(expected) and bool(seen), "WP9.4: missing or extra command windows")
    prev_time = 0
    prev_offset = -1
    for (command, lo, hi), row in zip(expected, seen, strict=True):
        need(isinstance(row, dict) and set(row) ==
             {"command", "text_start", "text_end", "text_sha256", "host_submit_ns", "host_observed_ns"},
             "WP9.4: invalid command window fields")
        sent, observed = row["host_submit_ns"], row["host_observed_ns"]
        need(type(sent) is int and type(observed) is int and prev_time < sent < observed,
             "WP9.4: non-monotonic or overlapping host observation time")
        want = window_receipt(command, lo, serial[lo:hi], sent, observed)
        need(row == want and 0 <= lo < hi <= len(serial) and lo >= prev_offset,
             "WP9.4: command text/range or archive byte order changed")
        prev_time, prev_offset = observed, hi


def exact_spans(serial):
    matches = list(protocol.PROMPT_LINE.finditer(serial))
    start = [i for i,m in enumerate(matches) if m[1] == f"echo {protocol.BEGIN}"]
    stop = [i for i,m in enumerate(matches) if m[1] == f"echo {protocol.END}"]
    need(len(start) == len(stop) == 1 and stop[0] == start[0] + len(protocol.STEPS) - 1
         and stop[0]+1 < len(matches), "WP9.4: menu or duplicate windows are not a complete raw block")
    return [(step[1], matches[i].start()+len(protocol.PROMPT),
            matches[i+1].start()+len(protocol.PROMPT))
            for i,step in enumerate(protocol.STEPS, start[0])]


class LiveHook:
    def __init__(self):
        self.identity = None
        self.windows = []
        self.started = False
        self.archive_written = None
        self.archive_failure = None

    def capture(self, machine, record):
        need(not self.started, "WP9.4: duplicate stock LKM seam")
        self.started = True
        reference = protocol.Transcript(require_backing=True)
        failed = None
        original_offset = machine.offset
        try:
            self.identity = alive_identity(machine)
        except (OSError, ValueError) as error:
            failed = str(error)
        try:
            for step in protocol.STEPS:
                _, command, expected, kind = step
                if failed is None:
                    try:
                        need(alive_identity(machine) == self.identity, "WP9.4: COM1/process identity changed")
                        need(machine.wait_for(protocol.READY, 12), "before command: missing full shell prompt")
                        machine.mark()
                        sent = time.monotonic_ns()
                        machine.type(command + "\n")
                        need(machine.wait_for(protocol.READY, 28), "after command: missing full shell prompt")
                        archive = machine.text()
                        seen = time.monotonic_ns()
                        need(alive_identity(machine) == self.identity, "WP9.4: COM1/process identity changed")
                        offset = machine.offset
                        capture = archive[offset:]
                        echo = command + "\n"
                        need(capture.startswith(echo) and capture.endswith(protocol.PROMPT),
                             "wrong or partial command echo")
                        output = capture[len(echo):-len(protocol.PROMPT)]
                        need(not protocol.PROMPT_LINE.search(output), "intervening shell command")
                        reference.prove(kind, output)
                        self.windows.append(window_receipt(command, offset, capture, sent, seen))
                    except (OSError, ValueError) as error:
                        failed = f"{command}: {error}"
                if failed is None:
                    record(protocol.label(step), True, "lkm", expected)
                else:
                    record(protocol.label(step), False, "lkm", failed)
        finally:
            machine.offset = original_offset

    def archive(self, machine, archive_path):
        # A witness attempt never overwrites a previous archive, even when
        # its text happens to look identical. Incomplete copies remain failed.
        need(self.archive_written is None, "WP9.4: duplicate archive capture")
        fd = os.open(machine.log_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            st = raw_tuple(os.fstat(source.fileno()))
            raw = source.read(MAX_SERIAL+1)
            need(len(raw) == st[2] and raw_tuple(os.fstat(source.fileno())) == st
                 and raw_tuple(os.stat(machine.log_path, follow_symlinks=False)) == st,
                 "WP9.4: main COM1 changed while archiving")
        fd = os.open(archive_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            target.write(raw)
            target.flush()
            os.fsync(target.fileno())
            observed = raw_tuple(os.fstat(target.fileno()))
        need(raw_tuple(os.stat(archive_path, follow_symlinks=False)) == observed,
             "WP9.4: archive path no longer resolves to the newly captured file")
        self.archive_written = observed

    def replay(self, machine, archive_path, record):
        if not self.started:
            for step in protocol.STEPS:
                record(protocol.label(step), False, "lkm", "stock LKM seam not reached")
        try:
            need(self.identity is not None and len(self.windows) == len(protocol.STEPS),
                 "WP9.4: complete live windows absent")
            need(machine.proc.pid == self.identity[0], "WP9.4: wrong main smoke process")
            need(self.archive_written is not None, self.archive_failure or "WP9.4: no freshly written COM1 archive")
            opened = os.open(machine.log_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(opened, "rb") as source:
                st = raw_tuple(os.fstat(source.fileno()))
                need(st[:2] == self.identity[1:], "WP9.4: original main COM1 inode changed")
                raw = source.read(MAX_SERIAL+1)
                need(len(raw) == st[2] and raw_tuple(os.fstat(source.fileno())) == st
                     and raw_tuple(os.stat(machine.log_path, follow_symlinks=False)) == st,
                     "WP9.4: main COM1 changed after final copy")
            fd = os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as archive:
                a = raw_tuple(os.fstat(archive.fileno()))
                need(a == self.archive_written and a[2] == st[2]
                     and archive.read(MAX_SERIAL+1) == raw
                     and raw_tuple(os.fstat(archive.fileno())) == a
                     and raw_tuple(os.stat(archive_path, follow_symlinks=False)) == a,
                     "WP9.4: archive differs from fresh main COM1")
            evidence = protocol.verify_serial(raw, require_backing=True)
            serial = protocol.ANSI.sub(b"", raw).decode("utf-8", "replace")
            confirm_windows(serial, exact_spans(serial), self.windows)
        except (OSError, ValueError) as error:
            record(REPLAY, False, "lkm", str(error))
            return None
        record(REPLAY, True, "lkm", "fresh main COM1 + ordered live command windows + native free-list ranges")
        evidence["main_serial_identity"] = {"smoke_child_pid": self.identity[0],
                                            "device": self.identity[1], "inode": self.identity[2]}
        evidence["command_window_units"] = "normalized-text codepoint offsets; host monotonic ns, not guest time"
        evidence["ordered_command_windows"] = self.windows
        return evidence
