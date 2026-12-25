#!/usr/bin/env python3
"""WP11.6 dedicated GUI smoke. Default and --plan never start a guest."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess as sp
from types import SimpleNamespace


BOOT = r"^\[ OK \] WP11\.6 GUI init registered pid ([1-9][0-9]*)$"
READY = r"^wp116-init: ready pid=([1-9][0-9]*) ppid=([1-9][0-9]*)$"
LAUNCH = r'^wp116-gui: launched source=(menu|icon) pid=([1-9][0-9]*) image="(/bin/(?:paint|notes)\.elf)"$'
REAP = r"^wp116-init: reaped init=([1-9][0-9]*) pid=([1-9][0-9]*) status=(-?[0-9]+)$"
REFUSAL = r'^\[WARN\] desktop launch "/bin/paint\.elf" refused: GUI init unavailable$'
PROMPT = r"^(?:qah|cos):/.+\$|^(?:qah|cos):/\$"
PS_HEADER = r"^\s*PID\s+PPID\s+UID\s+GID\s+PGID\s+TYPE\s+STATE\s+CPU%\s+TIME\s+RSS\s+PEAK\s+HOME\s+NAME$"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def exact(pattern, serial):
    rows = re.findall(pattern, serial, re.M)
    require(len(rows) == 1, f"expected one receipt for {pattern}; got {len(rows)}")
    return rows[0]


def session_identity(serial):
    owner = int(exact(BOOT, serial))
    ready, shell = map(int, exact(READY, serial))
    require(shell != owner == ready, "kernel registration and ring-3 init identity differ")
    return owner, shell


def launched(serial, source, image):
    observed, pid, path = exact(LAUNCH, serial)
    require((observed, path) == (source, image), "not the intended desktop route/image")
    return int(pid)


def check_reap(serial, owner, pid):
    rows = [tuple(map(int, row)) for row in re.findall(REAP, serial, re.M)]
    require(rows == [(owner, pid, 0)], f"wrong reaping receipt: {rows}")


def ps_table(serial):
    h = list(re.finditer(PS_HEADER, serial, re.M))
    require(len(h) == 1, "missing or repeated ps header")
    rows = {}
    for line in serial[h[0].end():].splitlines():
        if line.startswith(("qah:/", "cos:/")):
            break
        fields = line.split(maxsplit=12)
        if not fields or not fields[0].isdigit():
            continue
        require(len(fields) == 13 and fields[1].isdigit()
                and fields[5] in ("kernel", "user"), f"invalid ps row: {line!r}")
        pid = int(fields[0])
        require(pid not in rows, f"duplicate task PID {pid}")
        rows[pid] = (int(fields[1]), fields[5], fields[6], fields[12])
    require(rows, "empty ps snapshot")
    return rows


def icon_index(listing):
    # mkimage ls and deskicons both consume FAT directory order. Shell ls
    # sorts directory-first, which is not the icon order on screen.
    pattern = r"^([d-])\s+[0-9]+\s+\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+\S+\s+(.+)$"
    rows = re.findall(pattern, listing, re.M)
    hits = [i for i, (kind, name) in enumerate(rows) if kind == "-" and name.casefold() == "hello.txt"]
    require(len(hits) == 1 and hits[0] < 60, "root catalog lacks a unique visible hello.txt icon")
    return hits[0]


def geometry(serial, rank):
    width, height = map(int, exact(r"\bFramebuffer (\d+)x(\d+) stride ", serial))
    require(640 <= width <= 4096 and 480 <= height <= 4096, "unsupported WP11.6 display geometry")
    # Console starts at y=40. A first-row icon can be selected at y=36 before it.
    cols = (width - 8) // 72
    require(0 <= rank < cols, "hello.txt not on the visible first icon row")
    icon = (8 + rank * 72 + 18, 36)
    context = (min(icon[0], width - 160) + 32, min(icon[1], height - 56) + 14)
    core = (40, height - 40)
    paint = (40, height - 80 - 220 - 8 + 46 + 34 + 17)
    # First click within the real title-bar close buttons, not a shell command.
    return core, paint, (519, 111), icon, context, (579, 121)


def wait(machine, regex, why, timeout=30):
    require(machine.wait_for("re:" + regex, timeout), why)


def ps(machine):
    machine.mark()
    machine.type("ps\n")
    wait(machine, PS_HEADER, "ps did not emit a snapshot")
    wait(machine, PROMPT, "ps did not return to shell")
    return ps_table(machine.text()[machine.offset:])


def run_cases(machine, rank):
    wait(machine, BOOT, "kernel GUI reaper did not register", 90)
    wait(machine, READY, "init.elf did not run in userspace", 30)
    wait(machine, PROMPT, "shell did not reach its prompt", 30)
    owner, shell = session_identity(machine.text())
    rows = ps(machine)
    require(rows.get(owner) == (shell, "user", "wait", "init"), "init did not block waiting for its first child")
    require(rows.get(shell, (0, "", "", ""))[1] == "kernel", "shell ownership changed")
    core, paint, paint_close, icon, context, notes_close = geometry(machine.text(), rank)
    position = (0, 0)  # fresh PS/2 pointer, no previous mouse commands

    def move(point):
        nonlocal position
        machine.mouse_move(point[0] - position[0], point[1] - position[1])
        position = point

    def menu():
        move(core)
        machine.mouse_click()
        move(paint)
        machine.mouse_click()

    def from_icon():
        move(icon)
        machine.monitor("mouse_button 2")
        machine.monitor("mouse_button 0")
        move(context)
        machine.mouse_click()

    proved = []
    for source, app_path, opened, closed, start, close in (
        ("menu", "/bin/paint.elf", "paint: drag to draw", "paint: done", menu, paint_close),
        ("icon", "/bin/notes.elf", "notes: drag=select", "notes: done", from_icon, notes_close),
    ):
        machine.mark()
        start()
        wait(machine, LAUNCH, f"{source} did not launch a child")
        wait(machine, re.escape(opened), f"{source} window did not finish opening")
        pid = launched(machine.text()[machine.offset:], source, app_path)
        require(pid not in (owner, shell) and all(pid != x["pid"] for x in proved), "nonunique child PID")
        machine.mark()
        move(close)
        machine.mouse_click()
        wait(machine, re.escape(closed), f"{source} application did not exit after GUI close")
        wait(machine, REAP, f"init did not reap {source} child without shell input")
        check_reap(machine.text()[machine.offset:], owner, pid)
        # Reaping must already be evidenced before pressing a key in the shell.
        require(pid not in ps(machine), f"{source} child still in native ps (even a zombie is a failure)")
        proved.append({"source": source, "image": app_path, "pid": pid, "status": 0, "init": owner})

    # Safely exercise the no-owner route only after both GUI children are gone.
    machine.mark()
    machine.type(f"kill {owner}\n")
    wait(machine, rf"^kill: sent to {owner}$", "could not terminate the user-mode reaper")
    for _ in range(3):
        if owner not in ps(machine):
            break
    else:
        raise ValueError("the shell did not retire the terminated init")
    machine.mark()
    menu()
    wait(machine, REFUSAL, "desktop launch did not fail explicitly after loss of init")
    tail = machine.text()[machine.offset:]
    require(not re.search(LAUNCH, tail, re.M) and "paint: creating window" not in tail,
            "desktop started a new child without an owner")
    return {"init": owner, "shell": shell, "gui_children": proved, "no_init_gui_launch_refused": True}


def stop_own(machine):
    proc = getattr(machine, "proc", None)
    if proc is None:
        return None
    if proc.poll() is None and hasattr(machine, "mon"):
        try:
            machine.stop()
        except (OSError, sp.SubprocessError):
            pass
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
    if hasattr(machine, "mon"):
        machine.mon.close()
    with proc.stderr:
        (Path(machine.log_path).parent / "qemu.stderr").write_bytes(proc.stderr.read())
    return proc.returncode


def run_guest(args):
    from smoketest import Machine
    require(args.image and args.output and args.firmware and args.smp and args.image_sha,
            "explicit --image, --image-sha, --firmware, --smp and --output required")
    require(re.fullmatch(r"[a-f0-9]{64}", args.image_sha) and sha(args.image) == args.image_sha,
            "wrong boot image SHA-256")
    target = args.output.resolve()
    require("," not in str(target) and len(os.fsencode(target / "monitor.sock")) < 106,
            "use a short private output path without commas")
    lease = Path.home() / "Projects/.qah-guest-b79.lock"
    require(stat.S_ISREG(lease.lstat().st_mode), "missing global QAH lease")
    fd = os.open(lease, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lease_stat, held_stat = lease.lstat(), os.fstat(lock.fileno())
        require((lease_stat.st_dev, lease_stat.st_ino) == (held_stat.st_dev, held_stat.st_ino),
                "global lease path changed")
        active = sp.check_output(["ps", "-eo", "comm="], text=True)
        require(not re.search(r"^\s*(qemu-system\S*|qemu-kvm|kvm)\s*$", active, re.M),
                "another QEMU is running")
        target.mkdir(mode=0o700, exist_ok=False)
        image = target / "gui-test.img"
        shutil.copyfile(args.image, image)
        require(sha(image) == args.image_sha, "copy of boot input differs")
        listing = sp.check_output([str(args.mkimage.resolve()), "ls", str(image), "/"], text=True)
        (target / "fat-root.txt").write_text(listing)
        tier = icon_index(listing)
        require(sha(image) == args.image_sha, "listing changed the disposable FAT input")
        q = SimpleNamespace(
            qemu=str(args.qemu.resolve()), firmware="-bios " + shlex.quote(str(args.firmware.resolve())),
            mem="256M", smp=args.smp, image=str(image), extra="-enable-kvm -cpu host" if args.kvm else "",
        )
        m = Machine.__new__(Machine)
        result = {"scope": "WP11.6 GUI reaping only", "input_sha256": args.image_sha,
                  "smp": args.smp, "no_nic": True, "pass": False}
        try:
            Machine.__init__(m, q, str(target), netdev=None)
            result.update(run_cases(m, tier), cases_verified=True)
        except (OSError, ValueError, sp.SubprocessError) as err:
            result["failure"] = str(err)
        finally:
            try:
                result["qemu_returncode"] = stop_own(m)
            except (OSError, sp.SubprocessError) as err:
                result["shutdown_failure"] = str(err)
            result["pass"] = bool(result.get("cases_verified") and result.get("qemu_returncode") == 0)
            raw = target / "serial.log"
            if raw.is_file():
                result["raw_serial_sha256"] = sha(raw)
            (target / "RESULT.json").write_text(json.dumps(result, indent=2) + "\n")
        print(target / "RESULT.json")
        return 0 if result["pass"] and result["qemu_returncode"] == 0 else 1


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--plan", action="store_true")
    mode.add_argument("--run", action="store_true")
    cli.add_argument("--image", type=Path)
    cli.add_argument("--image-sha")
    cli.add_argument("--output", type=Path)
    cli.add_argument("--smp", type=int, choices=(2, 4))
    cli.add_argument("--firmware", type=Path)
    cli.add_argument("--qemu", type=Path, default=Path("/usr/bin/qemu-system-x86_64"))
    cli.add_argument("--mkimage", type=Path, default=Path("target/x86_64-unknown-linux-gnu/release/mkimage"))
    cli.add_argument("--kvm", action="store_true")
    args = cli.parse_args()
    if not args.run:
        print("PLAN ONLY; no VM: SMP2 or SMP4, menu Paint and desktop-icon Notes,")
        print("GUI closes -> exact init wait statuses -> no PID in ps; kill init -> explicit launch refusal.")
        return 0
    try:
        return run_guest(args)
    except (OSError, ValueError, sp.SubprocessError) as err:
        print(f"WP11.6 smoke refused: {err}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
