#!/usr/bin/env python3
"""Автоматический прогон COS в QEMU (make test).

Загружает образ без окна, печатает команды через монитор QEMU (`sendkey` —
это настоящие скан-коды PS/2, т.е. проверяется путь IRQ1 -> драйвер -> shell),
ждёт ожидаемый текст в журнале COM1 и в конце снимает экран.
Только стандартная библиотека Python.
"""
import argparse
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import json

from wp86_observer import Observer
from wp86_wide_verify import work_receipt
from native_gui_smoke import check_native_visual as check_wp124_guest, mouse_launcher_notes
from boot_health_smoke import STEPS as BOOT_HEALTH_STEPS, check_guest as check_boot_health_guest
from wp166_preview_smoke import STEPS as ASSISTANT_PREVIEW_STEPS, check_guest as check_assistant_preview

KEYS = {
    " ": "spc", "\n": "ret", "-": "minus", "=": "equal", ".": "dot", "/": "slash", ",": "comma",
    ";": "semicolon", "'": "apostrophe", "[": "bracket_left", "]": "bracket_right", "\\": "backslash",
    "`": "grave_accent", "\t": "tab",
}
SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
    "_": "minus", "+": "equal", ">": "dot", "<": "comma", "?": "slash", ":": "semicolon", '"': "apostrophe",
    "{": "bracket_left", "}": "bracket_right", "|": "backslash", "~": "grave_accent",
}
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")


def demo_error(text, n):
    """Проверяем все потоки команды demo, допуская миграцию и любой порядок между потоками."""
    count = max(3, n)
    expected = {chr(ord("A") + i) if i < 26 else str(i + 1) for i in range(count)}
    pids = {}
    steps = {}
    ran_on_ap = False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("demo:"):
            return line
        if line.startswith("all demo threads finished"):
            break
        if "[thread " not in line:
            continue
        match = re.fullmatch(r"\[thread (\S+) pid (\d+) cpu (\d+)\] step (\d+) at tick \d+", line)
        if not match:
            return f"invalid demo output: {line}"
        label, pid, cpu, step = match.groups()
        if int(cpu) >= n or int(pid) == 0:
            return f"invalid CPU or PID: {line}"
        ran_on_ap |= int(cpu) != 0
        if pids.setdefault(label, int(pid)) != int(pid):
            return f"PID changed for thread {label}"
        steps.setdefault(label, []).append(int(step))
    else:
        return "missing demo completion"
    if pids.keys() != expected or len(set(pids.values())) != count:
        return f"expected {count} distinct demo threads, got {pids}"
    for label, sequence in steps.items():
        if sequence != [1, 2, 3, 4]:
            return f"thread {label} steps: {sequence}"
    if not ran_on_ap:
        return "no demo thread ran on an AP"
    if line != f"all demo threads finished: {count}":
        return f"wrong demo completion: {line}"
    return None


def qemu_extra_args(args):
    """Use a fixed stock argv for the typed KVM request; never mix overrides."""
    if getattr(args, "kvm", False):
        if args.extra:
            raise ValueError("--kvm cannot be combined with external --extra")
        return ["-enable-kvm", "-cpu", "host"]
    return shlex.split(args.extra)


class WP94MonitorBlocked(RuntimeError):
    """The opt-in main monitor did not bind to its owned child."""


def reap_unbound_monitor(proc, mon):
    """Close the untrusted stream and reap only the launcher's Popen child."""
    try:
        if mon is not None:
            mon.close()
    finally:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)


class Machine:
    def __init__(self, args, workdir, disk="ahci", hostfwd=None, netdev="e1000",
                 *, wp94_monitor_peer=False):
        self.log_path = os.path.join(workdir, "serial.log")
        self.sock_path = os.path.join(workdir, "monitor.sock")
        # WP6.3: диск можно подключить через AHCI (по умолчанию), virtio-blk или NVMe.
        # При смене контроллера OVMF может помнить прежний диск и выбрать EFI Shell.
        if disk == "virtio":
            disk_args = [
                "-drive", f"file={args.image},format=raw,if=none,id=virtio0",
                "-device", "virtio-blk-pci,drive=virtio0,bootindex=1",
            ]
        elif disk == "nvme":
            disk_args = [
                "-drive", f"file={args.image},format=raw,if=none,id=nvme0",
                "-device", "nvme,drive=nvme0,serial=cos0,bootindex=1",
            ]
        else:
            disk_args = [
                "-device", "ich9-ahci,id=ahci",
                "-drive", f"file={args.image},format=raw,if=none,id=sata0",
                "-device", "ide-hd,bus=ahci.0,drive=sata0,bootindex=1",
            ]
        # WP10.1: SMEP/SMAP в TCG включаются явно; типовой --kvm выбирает host CPU.
        # WP7.1: hostfwd пробрасывает TCP-порт хоста в гостевой (эхо tcpdemo на 7).
        # WP7.6: сетевой адаптер можно заменить на virtio-net.
        netdev_str = "user,id=net0" + (f",hostfwd=tcp:127.0.0.1:{hostfwd}-:7" if hostfwd else "")
        net_args = (["-netdev", netdev_str, "-device", "virtio-net-pci,netdev=net0"]
                    if netdev == "virtio" else ["-netdev", netdev_str, "-device", "e1000,netdev=net0"])
        cmd = [args.qemu, "-machine", "pc", "-m", args.mem, "-smp", str(args.smp),
               "-cpu", "qemu64,+smep,+smap"] + shlex.split(args.firmware) + disk_args + net_args + [
            "-no-reboot", "-display", "none",
            "-serial", f"file:{self.log_path}",
            "-monitor", f"unix:{self.sock_path},server,nowait",
        ] + qemu_extra_args(args)
        self.wp86_qmp = None
        if disk == "virtio" and os.environ.get("QAH_WP86_OBSERVE_POWEROFF") == "1":
            qp = os.path.join(workdir, "poweroff-qmp.sock")
            cmd += ["-qmp", f"unix:{qp},server=on,wait=off"]
        else:
            qp = None
        self._wp94_runtime = getattr(args, "_wp94_runtime", None)
        if self._wp94_runtime is not None:
            from wp94_runtime_observation import phase_name
            self._wp94_phase = phase_name(workdir,disk,netdev,hostfwd)
        if wp94_monitor_peer or self._wp94_runtime is not None:
            if qp is not None or (self._wp94_runtime is None and (not getattr(args,"kvm",False) or args.extra)):
                raise WP94MonitorBlocked("expected the stock typed-KVM main monitor")
            self._open_wp94_monitor(cmd)
        else:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            if qp:
                try:
                    self.wp86_qmp = Observer(qp)
                except Exception:
                    self.proc.terminate()
                    self.proc.wait(timeout=5)
                    raise
            self._connect_monitor()
        self.offset = 0
        self.wp86_slow_profile = args.smp if args.smp in (33, 256) and os.getenv("QAH_WP86_WORK_SEED") else 0

    def _open_wp94_monitor(self, cmd):
        child = self.mon = None
        try:
            import wp94_peer_binding as peer
            runtime = self._wp94_runtime
            if runtime is not None and runtime.image is not None:
                self.wp94_image_pre = runtime.image.before_spawn(self._wp94_phase)
            child = self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            birth = peer.record_child(child)
            self._connect_monitor(peer, birth)
        except (ImportError, OSError, ValueError, AttributeError) as error:
            try:
                reap_unbound_monitor(child, self.mon)
            except (OSError, subprocess.TimeoutExpired) as cleanup_error:
                raise WP94MonitorBlocked(f"{error}; own-child cleanup unconfirmed: {cleanup_error}") from error
            raise WP94MonitorBlocked(str(error)) from error

    def _connect_monitor(self, peer=None, birth=None):
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.05)
        self.mon = socket.socket(socket.AF_UNIX)
        self.mon.connect(self.sock_path)
        if peer is not None:
            self.wp94_main_monitor_peer = peer.check_connected_peer(self.mon, self.proc, birth)
        self.mon.settimeout(0.5)
        if self._wp94_runtime is not None:
            self._wp94_runtime.begin(self,birth,self._wp94_phase)
        else:
            self._drain()

    def _drain(self):
        try:
            while self.mon.recv(65536):
                pass
        except (socket.timeout, BlockingIOError):
            pass

    def monitor(self, command):
        self.mon.sendall((command + "\n").encode())
        time.sleep(0.02)
        self._drain()

    def mouse_move(self, dx, dy):
        """Относительные дельты HMP, в безопасном диапазоне PS/2 за пакет."""
        while dx or dy:
            x = max(-100, min(100, dx))
            y = max(-100, min(100, dy))
            self.monitor(f"mouse_move {x} {y}")
            dx -= x
            dy -= y

    def mouse_click(self):
        # monitor ждёт и вычитывает ответ между нажатием и отпусканием.
        self.monitor("mouse_button 1")
        self.monitor("mouse_button 0")

    def text(self):
        try:
            with open(self.log_path, "rb") as f:
                return ANSI.sub(b"", f.read()).decode("utf-8", "replace")
        except FileNotFoundError:
            return ""

    def type(self, text, delay=0.025):
        for ch in text:
            if ch.isalpha() and ch.isupper():
                key = "shift-" + ch.lower()
            elif ch in SHIFTED:
                key = "shift-" + SHIFTED[ch]
            else:
                key = KEYS.get(ch, ch)
            self.mon.sendall(f"sendkey {key}\n".encode())
            time.sleep(delay)
        self._drain()

    def chord(self, combo, delay=0.06):
        """Комбинация клавиш через монитор QEMU (alt-tab, ctrl-s, esc...)."""
        self.mon.sendall(f"sendkey {combo}\n".encode())
        time.sleep(delay)
        self._drain()

    def mark(self):
        self.offset = len(self.text())

    def wait_for(self, pattern, timeout=15.0):
        if self.wp86_slow_profile and timeout >= 30:
            timeout = max(timeout, 4 * self.wp86_slow_profile)
        """Ждёт подстроку; с префиксом `re:` — регулярное выражение (многострочное)."""
        regex = re.compile(pattern[3:], re.M) if pattern.startswith("re:") else None
        deadline = time.time() + timeout
        while time.time() < deadline:
            text = self.text()[self.offset:]
            if (regex.search(text) if regex else pattern in text):
                return True
            if self.proc.poll() is not None:
                return False
            time.sleep(0.1)
        return False

    def matches(self, pattern):
        """Совпал ли шаблон в логе с позиции последнего mark() (без ожидания)."""
        text = self.text()[self.offset:]
        return bool(re.search(pattern[3:], text, re.M)) if pattern.startswith("re:") else pattern in text

    def screenshot(self, path):
        ppm = path + ".ppm"
        self.monitor(f"screendump {ppm}")
        time.sleep(0.5)
        if os.path.exists(ppm):
            try:
                subprocess.run(["magick", ppm, path], check=True, capture_output=True)
                os.remove(ppm)
                return path
            except (OSError, subprocess.CalledProcessError):
                return ppm
        return None

    def stop(self):
        if self.wp86_qmp is not None:
            self.wp86_qmp.close()
        try:
            self.monitor("quit")
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        if self._wp94_runtime is not None:
            self._wp94_runtime.seal(self)


def notes_save_smoke(machine, report):
    """Проверка настоящего окна, фокуса, сохранения и чтения из shell."""
    contents = "gui regression line"
    ready = "notes: drag=select"
    dialog = "notes: smoke save dialog ready"
    completion = f"notes: smoke save complete ({len(contents)} bytes)"
    machine.mark()
    machine.type("/bin/notes.elf --smoke-save &\n")
    opened = machine.wait_for(ready, 20)
    report("gui: notes window", opened, ready)
    dialog_ready = saved = closed = readback = False
    if opened:
        machine.chord("alt-tab")
        machine.type(contents)
        machine.mark()
        machine.chord("ctrl-s")
        dialog_ready = machine.wait_for(dialog, 10)
        if dialog_ready:
            machine.mark()
            machine.type("gtest.txt\n")
            saved = machine.wait_for(completion, 15)
        # Не переключаем фокус между подтверждением диалога и Esc. После
        # отказа не повторяем ввод и не пишем файл через shell.
        machine.mark()
        machine.chord("esc")
        closed = machine.wait_for("notes: done", 10)
        if saved and closed:
            machine.mark()
            machine.type("cat /docs/gtest.txt\n")
            readback = machine.wait_for("re:^" + re.escape(contents) + "$", 15)
    missing = (ready if not opened else dialog if not dialog_ready
               else completion if not saved else "notes: done" if not closed else contents)
    report("gui: notes save + shell read-back", readback, missing)
    report("gui: notes quit", closed, "notes: done")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--image", default="build/disk.img")
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--screenshot", default="build/test-screen.png")
    ap.add_argument("--keep-log", default="build/test-serial.log")
    ap.add_argument("--kvm", action="store_true", help="use the stock KVM accelerator and host CPU")
    ap.add_argument("--extra", default="", help="arbitrary QEMU options for direct ordinary runs only")
    ap.add_argument("--smp", type=int, default=2, help="number of CPUs (>= 2: SMP checks for every AP)")
    ap.add_argument("--only", default="", help="запустить только наборы: boot,smp,fs,ring3,net,tcp,dynlink,lkm,livepatch,crashdump,gui,virtio,nvme,netvirtio (набор boot всегда включается)")
    ap.add_argument("--report", default="build/test-report.json", help="путь к JSON-отчёту, по умолчанию build/test-report.json")
    ap.add_argument("--volume-inventory", action="store_true")
    ap.add_argument("--wp94-module-heap", action="store_true")
    ap.add_argument("--wp94-heap-witness", action="store_true")
    ap.add_argument("--wp94-host-plan", action="store_true",
                    help="print scoped WP9.4 planning metadata and exit without starting QEMU")
    args = ap.parse_args()
    if args.kvm and args.extra:
        ap.error("--kvm cannot be combined with external --extra")
    ready_image = False
    if os.environ.get("QAH_WP94_IMAGE_READY_HMP",""):
        from wp94_runtime_observation import image_ready_enabled
        try:
            ready_image = image_ready_enabled(args)
        except ValueError as error:
            ap.error(str(error))
    wp94 = None
    wp94_evidence = None
    wp94_bind_peer = False
    if args.wp94_module_heap or args.wp94_heap_witness or args.wp94_host_plan:
        import wp94_live_hook
        try:
            opted_in = wp94_live_hook.mode(args)
            if args.wp94_host_plan:
                plan=wp94_live_hook.host_plan(opted_in,args.smp)
                if ready_image:
                    plan["image_open_order_proposal"]="same-peer exact HMP banner -> original same-inode RDWR -> single info kvm"
                print(json.dumps(plan,ensure_ascii=False))
                return
        except ValueError as error:
            ap.error(str(error))
        if opted_in:
            peer_mode = os.getenv("QAH_WP94_MONITOR_PEER", "")
            if peer_mode not in ("", "1"):
                ap.error("WP9.4: QAH_WP94_MONITOR_PEER must be unset or 1")
            wp94_bind_peer = peer_mode == "1"
            wp94 = wp94_live_hook.LiveHook()
    n = args.smp
    if n < 2:
        ap.error("SMP tests require at least two CPUs")
    wp86_seed = None
    wp86_seed_raw = os.getenv("QAH_WP86_WORK_SEED")
    if wp86_seed_raw is not None:
        try:
            wp86_seed = int(wp86_seed_raw)
            if args.only or n not in (33, 256) or not 1 <= wp86_seed < 2**32:
                raise ValueError()
        except ValueError:
            ap.error("WP8.6 wide work requires full suite, 33/256 CPU and a nonzero uint32 seed")
    aps = range(1, n)
    # Проверки каждого прикладного CPU (раньше был захардкожен только AP 1).
    ap_steps = []
    for i in aps:
        ap_steps += [
            (f"smp ap {i} online", None, f"AP {i} online (parked)", 10),
            (f"smp ap {i} tables", None, f"AP {i} per-CPU tables OK", 5),
            (f"smp ap {i} gs self_ptr", None, f"AP {i} GS/self_ptr OK", 5),
            (f"smp ap {i} ipi ack", None, f"AP {i} IPI ack OK", 5),
        ]
    # WP8.2: отдельной проверки «поток на каждом AP» больше нет: demo создаёт
    # задачи без привязки, а балансировщик распределяет их недетерминированно.
    # Что задачи исполняются на AP, проверяет шаг `demo threads` (cpu != 0).

    STEP_SETS = {
        "boot to shell prompt": {"boot"},
        # WP6.3: отдельная фаза на virtio-blk (свой запуск QEMU).
        "virtio": {"virtio"},
        # WP6.4: отдельная фаза на NVMe (свой запуск QEMU).
        "nvme": {"nvme"},
        # WP7.1: отдельная фаза TCP-эха (свой запуск QEMU с hostfwd).
        "tcp": {"tcp"},
        # WP7.6: отдельная фаза с virtio-net вместо e1000.
        "virtio-net": {"netvirtio"},
        "sync mcs lock": {"smp"},
        "gfx rounded self-test": {"boot"},
        "gfx shadow self-test": {"boot"},
        "theme self-test": {"boot"},
        "ipi self-test": {"smp"},
        "cpu smep+smap": {"boot"},
        "tlb sync self-test": {"smp"},
        "affinity mask": {"smp"},
        "lockbench mcs vs ticket": {"smp"},
        "irq routed to AP": {"smp"},
        "irq timer remains on bsp": {"smp"},
        "irq ahci msi on ap": {"smp"},
        "msi route active": {"boot"},
        "smap self-test": {"boot"},
        "ioapic routing": {"boot"},
        "msi message format": {"boot"},
        "lkm region": {"lkm"},
        "crashdump reserved": {"crashdump"},
        "kallsyms embedded": {"boot"},
        "ahci controller": {"boot"},
        "ahci volume": {"boot"},
        "ahci msi enabled": {"boot"},
        "e1000 link": {"net"},
        "dhcp lease": {"net"},
        "net config applied": {"net"},
        "e1000 irq delivery": {"net"},
        "net icmp self-test": {"net"},
        "net ping command": {"net"},
        "netdemo udp": {"net"},
        "netd waits without spinning": {"net"},
        "nslookup": {"net"},
        "release preflight matching pin": {"ring3"},
        "release preflight rejects altered bytes": {"ring3"},
        "release preflight rejects wrong pin": {"ring3"},
        "release preflight rejects rollback": {"ring3"},
        "release preflight rejects wrong base": {"ring3"},
        "release preflight rejects short package": {"ring3"},
        "sigtest signals": {"ring3"},
        "slot preview exact capacity B": {"ring3"},
        "slot preview exact geometry A": {"ring3"},
        "slot preview capacity shortage": {"ring3"},
        "slot preview overlap rejected": {"ring3"},
        "slot preview missing data rejected": {"ring3"},
        "slot preview GPT mismatch rejected": {"ring3"},
        "cert inspect exact DNS metadata": {"ring3"},
        "cert inspect one wildcard label": {"ring3"},
        "cert inspect deep wildcard mismatch": {"ring3"},
        "cert inspect CN is not identity": {"ring3"},
        "cert inspect URI is not DNS identity": {"ring3"},
        "cert inspect invalid validity field": {"ring3"},
        "sigtest v2 delivery": {"ring3"},
        "sigtest v2 alarm and EINTR": {"ring3"},
        "sigtest v2 SA_RESTART": {"ring3"},
        "sigtest v2 SA_NODEFER": {"ring3"},
        "mmap/munmap/mprotect": {"ring3"},
        "mmap kernel range rejected": {"ring3"},
        "mmap vma split": {"ring3"},
        "mmap independent shared files": {"ring3"},
        "userland heap": {"ring3"},
        "pipes and dup2": {"ring3"},
        "shell pipeline": {"ring3"},
        "shell nested pipeline": {"ring3"},
        "shell pipeline no match": {"ring3"},
        "shell export inheritance": {"ring3"},
        "environment through pipe": {"ring3"},
        "shell unset": {"ring3"},
        "shell expanded pipeline argument": {"ring3"},
        "shell expansion quoting": {"ring3"},
        "shell expanded destination": {"ring3"},
        "pipes after migration": {"ring3", "smp"},
        "cow fork": {"ring3"},
        "mem limit": {"ring3"},
        "elf dynamic linking": {"dynlink"},
        "insmod hello.ko": {"lkm"},
        "notification appears on insmod": {"lkm"},
        "insmod linked": {"lkm"},
        "lsmod": {"lkm"},
        "modcall": {"lkm"},
        "modcall count": {"lkm"},
        "ktest all": {"smp"},
        "ktest heap": {"smp"},
        "ring 3 abi": {"ring3"},
        "rmmod exit hook": {"lkm"},
        "rmmod no leaks": {"lkm"},
        "insmod unresolved symbol": {"lkm"},
        "insmod rollback": {"lkm"},
        "insmod non-module": {"lkm"},
        "livepatch self-test": {"livepatch"},
        "livepatch stops all other CPUs": {"livepatch"},
        "livepatch wp restored": {"livepatch"},
        "livepatch hotfix module": {"livepatch"},
        "livepatch apply from module": {"livepatch"},
        "livepatch via thunk": {"livepatch"},
        "livepatch status": {"livepatch"},
        "livepatch pins module": {"livepatch"},
        "livepatch revert": {"livepatch"},
        "livepatch apply non-demo target": {"livepatch"},
        "livepatch non-demo patched": {"livepatch"},
        "livepatch revert non-demo target": {"livepatch"},
        "livepatch non-demo restored": {"livepatch"},
        "livepatch unpinned rmmod": {"livepatch"},
        "dumpcat (no dump yet)": {"crashdump"},
        "help": {"fs"},
        "echo": {"fs"},
        "ls /": {"fs"},
        "ls /bin": {"fs"},
        "cat": {"fs"},
        "long file name": {"fs"},
        "write + cat": {"fs"},
        "redirect": {"fs"},
        "rm": {"fs"},
        "mkdir + cd": {"fs"},
        "cd ..": {"fs"},
        "meminfo": {"ring3"},
        "ring 3 hello": {"ring3"},
        "hello CPL 3": {"ring3"},
        "hello file read": {"ring3"},
        "hello fork/wait": {"ring3"},
        "greet (stdin)": {"ring3"},
        "greet reply": {"ring3"},
        "filetest": {"ring3"},
        "spin: zero seconds parsed": {"ring3"},
        "user page fault": {"ring3"},
        "fault isolated": {"ring3"},
        "user #GP": {"ring3"},
        "background spin": {"ring3"},
        "ps": {"ring3"},
        "demo threads": {"ring3", "smp"},
        "WP8.6: pinned work and reap on every CPU": {"smp"},
        "tlb runtime shootdown": {"smp"},
        "ahci msi interrupts": {"boot"},
        "disk bench": {"fs", "smp"},
        "disk irq completion": {"fs"},
        "data cache": {"fs"},
        "fsck clean volume": {"fs"},
        "sync command": {"fs"},
        "ahci: synced bytes": {"fs"},
        "devfs": {"fs"},
        "procfs meminfo": {"fs"},
        "procfs tasks": {"fs"},
        "volume read-only inventory root": {"fs"},
        "volume read-only inventory write refused": {"fs"},
        "volume read-only inventory remove refused": {"fs"},
        "volume read-only inventory stable": {"fs"},
        "ctrl-c": {"ring3"},
    }

    def step_sets(name):
        if name in STEP_SETS:
            return STEP_SETS[name]
        sets = set()
        if name.startswith("smp ap "):
            sets.add("smp")
        return sets

    def pattern_body(pattern):
        return pattern[3:] if pattern.startswith("re:") else re.escape(pattern)

    def alt_pattern(pass_pattern, skip_pattern):
        """Регулярное выражение, совпадающее с любой из двух альтернатив."""
        return "re:(?:" + pattern_body(pass_pattern) + ")|(?:" + pattern_body(skip_pattern) + ")"

    selected = {s.strip() for s in args.only.split(",") if s.strip()} if args.only else None

    def should_run(name):
        if selected is None:
            return True
        sets = step_sets(name)
        return "boot" in sets or bool(sets & selected)

    results = []

    # Общий журнал всех фаз. Время интерактивного шага включает ввод
    # и ожидание результата с момента предыдущей проверки.
    last_step = time.monotonic()

    def record(name, ok, group, expect=None, *, skip=False, elapsed=None):
        nonlocal last_step
        now = time.monotonic()
        dt = now - last_step if elapsed is None else elapsed
        last_step = now
        status = "SKIP" if skip else "PASS" if ok else "FAIL"
        groups = [group] if group else sorted(step_sets(name))
        results.append({"name": name, "sets": groups, "status": status,
                        "duration": round(dt, 3), "expect": expect})
        suffix = f" (expected {expect!r})" if not ok and expect is not None else ""
        print(f"[{status}] {name}{suffix}")

    steps = [
    ("boot to shell prompt", None, "cos:/$", 90),
        ("sync mcs lock", None, "force-unlock + waiters OK", 1),
        # WP15.2: скруглённая растеризация (coverage/blend/rect_rounded/capsule)
        # и токены «Орбиты» — оба self-теста на загрузке.
        ("gfx rounded self-test", None, "gfx rounded: Rounded self-test passed", 1),
        # WP15.3: маска тени (blur по сырым покрытиям + смешивание).
        ("gfx shadow self-test", None, "gfx shadow: Shadow self-test passed", 1),
        ("theme self-test", None, "theme: Theme self-test passed", 1),
        ("ipi self-test", None, "IPI self-test: OK", 1),
        # WP10.1: SMEP и SMAP включены; ядро читает страницы ring 3 только в окне STAC.
        ("cpu smep+smap", None, "SMEP true SMAP true", 1),
        ("smap self-test", None, "SMAP: on (kernel read of a user page faults without stac", 1),
    ] + ap_steps + [
        ("smp cpus online", None, f"SMP: {n} CPUs online", 5),
        ("tlb shootdown coherent", None, "shootdown coherent", 10),
        ("reschedule ipi ack", None, "reschedule IPI: AP ack OK", 5),
        ("tlb sync self-test", None, "fresh no-op", 5),
        # WP1.2: ISA IRQ маршрутизируются через IOAPIC вместо virtual wire.
        ("ioapic routing", None, "re:IOAPIC: (15|16) ISA IRQs routed to BSP LAPIC", 5),
        # WP1.2: формат MSI/MSI-X сообщения (вычислительный самотест).
        ("msi message format", None, "msi: xAPIC MSI/MSI-X message", 5),
        # WP3.1: область модулей ядра подготовлена при загрузке.
        ("lkm region", None, "LKM: module region", 5),
        # WP3.3: файл дампа зарезервирован, LBA секторов известны до любой паники.
        ("crashdump reserved", None, "crashdump: /crash.dmp reserved: 128 sectors", 5),
        # WP4.8: таблица символов встроена tools/kallsyms.py и прошла проверку.
        ("kallsyms embedded", None, "(names in backtraces)", 5),
        # WP1.3: AHCI-контроллер найден по PCI, порт с диском активен.
        ("ahci controller", None, "AHCI: ABAR", 5),
        ("ahci volume", None, "Storage: ahci0", 5),
        # WP8.1: AHCI на MSI (вектор 0x46 на BSP).
        ("ahci msi enabled", None, "msi: AHCI", 5),
        ("msi route active", None, "msi: ahci vector 0x46 -> APIC 1", 5),
        # WP1.4: E1000, ARP/IPv4/ICMP и UDP-сокеты из ring 3.
        ("e1000 link", None, "e1000: MAC", 5),
        # WP7.2: адрес, маска, шлюз и DNS получены по DHCP (QEMU slirp).
        ("dhcp lease", None, "dhcp: lease 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3", 10),
        ("net icmp self-test", None, "net: ICMP echo reply from 10.0.2.2", 20),
        ("net config applied", "net\n", "net: IP 10.0.2.15 netmask 255.255.255.0 gateway 10.0.2.2 DNS 10.0.2.3", 10),
        ("net ping command", "ping\n", "3 received", 15),
        # WP7.7: IPv6/NDP/ICMPv6 echo до шлюза slirp (fec0::2).
        ("net ping6 command", "ping6\n", "3 received", 15),
        # WP7.3: DNS-резолвер; без сети/DNS на хосте шаг пропускается (SKIP, не PASS).
        ("nslookup", "nslookup example.com\n",
         ("re:nslookup: example\\.com -> \\d+\\.\\d+\\.\\d+\\.\\d+", "re:dns: (no answer|no server|send failed)"), 15),
        ("netdemo udp", "netdemo\n", "re:netdemo: poll ->1 readable[\\s\\S]*netdemo: UDP reply", 20),
        # WP7.5: netd ждёт пакета во сне на прерывании, а не в цикле опроса.
        ("netd waits without spinning", "ps\n", "re:kernel\\s+block[^\\n]*netd", 10),
        # WP7.4: RX/TX обслуживаются по прерыванию (netd спит до IRQ).
        ("e1000 irq delivery", "cpuinfo\n", "re:e1000 (msi|irq): .*[1-9][0-9]* interrupts", 10),
        # WP2.1: POSIX-подобные сигналы (sigaction, sigprocmask, sigreturn, kill_sig).
        ("sigtest signals", "sigtest\n", "SIGTEST: ALL OK", 15),
        # WP16.2 prototype: only SHA-256 pin and integrity preflight, no signing/staging.
        ("release preflight matching pin", "release-preflight /relcheck/good.qrf /relcheck/good.chk\n", "release preflight: integrity matched (sequence 42); not authorized for install", 15),
        ("release preflight rejects altered bytes", "release-preflight /relcheck/change.qrf /relcheck/good.chk\n", "release preflight: rejected: ComponentDigest(3)", 15),
        ("release preflight rejects wrong pin", "release-preflight /relcheck/good.qrf /relcheck/wrong.chk\n", "release preflight: rejected: ManifestPin", 15),
        ("release preflight rejects rollback", "release-preflight /relcheck/old.qrf /relcheck/old.chk\n", "release preflight: rejected: Rollback", 15),
        ("release preflight rejects wrong base", "release-preflight /relcheck/good.qrf /relcheck/base.chk\n", "release preflight: rejected: Base", 15),
        ("release preflight rejects short package", "release-preflight /relcheck/short.qrf /relcheck/good.chk\n", "release preflight: rejected: Short", 15),
        # WP16.3 isolated capacity preview: regular GPT fixture file, never a target disk.
        ("slot preview exact capacity B", 'slot-preview /slotimg/layout.img A 42 30720\n', 'slot-preview: raw-fit surplus=0; not filesystem free space; read-only; no install', 15),
        ("slot preview exact geometry A", 'slot-preview /slotimg/layout.img B 42 27000\n', 'slot-preview: raw-fit surplus=1672; not filesystem free space; read-only; no install', 15),
        ("slot preview capacity shortage", 'slot-preview /slotimg/layout.img A 42 30721\n', 'slot-preview: insufficient raw capacity; not filesystem free space; read-only; no install', 15),
        ("slot preview overlap rejected", 'slot-preview /slotimg/overlap.img A 42 1\n', 'slot-preview: refused partition-overlap; read-only; no install', 15),
        ("slot preview missing data rejected", 'slot-preview /slotimg/missing.img A 42 1\n', 'slot-preview: refused slot-roles; read-only; no install', 15),
        ("slot preview GPT mismatch rejected", 'slot-preview /slotimg/copybad.img A 42 1\n', 'slot-preview: refused gpt-copy-mismatch; read-only; no install', 15),
        # WP16.5 offline diagnostic; only real DER regular files, never TLS authority.
        ("cert inspect exact DNS metadata", 'cert-inspect api.example.test /certcheck/dns.der\n', 'cert-inspect: host=api.example.test DNS SAN matches; metadata only; not authenticated; no network', 15),
        ("cert inspect one wildcard label", 'cert-inspect p.wild.example.test /certcheck/dns.der\n', 'cert-inspect: host=p.wild.example.test DNS SAN matches; metadata only; not authenticated; no network', 15),
        ("cert inspect deep wildcard mismatch", 'cert-inspect q.p.wild.example.test /certcheck/dns.der\n', 'cert-inspect: host=q.p.wild.example.test DNS SAN does not match; metadata only; not authenticated; no network', 15),
        ("cert inspect CN is not identity", 'cert-inspect cn-only.test /certcheck/cn.der\n', 'cert-inspect: host=cn-only.test no DNS SAN (CN not used); metadata only; not authenticated; no network', 15),
        ("cert inspect URI is not DNS identity", 'cert-inspect uri-only.test /certcheck/other.der\n', 'cert-inspect: host=uri-only.test no DNS SAN (CN not used); metadata only; not authenticated; no network', 15),
        ("cert inspect invalid validity field", 'cert-inspect api.example.test /certcheck/badtime.der\n', 'cert-inspect: refused invalid-validity-fields; not authenticated; no network', 15),
        # WP11.5: полный make test требует все четыре ring-3 сценария.
        ("sigtest v2 delivery", "sigtest delivery\n", "SIGTEST DELIVERY: ALL OK", 25),
        ("sigtest v2 alarm and EINTR", "sigtest alarm\n", "SIGTEST ALARM: ALL OK", 25),
        ("sigtest v2 SA_RESTART", "sigtest restart\n", "SIGTEST RESTART: ALL OK", 25),
        ("sigtest v2 SA_NODEFER", "sigtest nodefer\n", "SIGTEST NODEFER: ALL OK", 25),
        # WP2.2: mmap/munmap/mprotect (анонимная и файловая память).
        ("mmap/munmap/mprotect", "mmaptest\n", "MMAPTEST: ALL OK", 15),
        # WP2.2-fix: адреса ядра в mmap/munmap/mprotect отвергаются.
        ("mmap kernel range rejected", None, "kernel range rejected: OK", 1),
        # WP5.3: частичные munmap/mprotect режут VMA; MAP_FIXED заменяет; PROT_NONE.
        ("mmap vma split", None, "vma split: OK", 1),
        ("mmap independent shared files", None, "independent shared file mappings: OK", 1),
        # WP5.5: куча процесса (alloc) поверх mmap: рост, переиспользование, возврат ядру.
        ("userland heap", "heaptest\n", "HEAPTEST: ALL OK", 15),
        # WP6.6: каналы (блокировка без опроса, EOF, EPIPE) и dup2.
        ("pipes and dup2", "pipetest\n", "PIPETEST: ALL OK", 15),
        # Match exactly one standalone filename, not the serial echo of the command.
        ("shell pipeline", "ls /bin | grep hello\n", r"re:^hello\.elf\r?$", 15),
        ("shell nested pipeline", "ls /bin|grep hello|grep elf\n", r"re:^hello\.elf\r?$", 15),
        ("shell pipeline no match", "ls /bin|grep hello|grep never\n", r"re:\[exit code 1\]", 15),
        ("shell export inheritance", 'export WP113_ENV="QAH with spaces&"\nexport WP113_EMPTY=\ngetenv --wp113-check\n',
         r"re:^WP113 ENV: INHERITED$", 15),
        ("environment through pipe", "getenv WP113_ENV | grep spaces\n",
         r"re:^QAH with spaces&$", 15),
        ("shell unset", "unset WP113_ENV\nunset WP113_EMPTY\ngetenv WP113_ENV\n",
         r"re:^getenv: WP113_ENV is not set$", 15),
        ("shell expanded pipeline argument",
         'export WP113_LITERAL="literal | > &"\ngetenv WP113_LITERAL | grep "$WP113_LITERAL"\n',
         r"re:^literal \| > &$", 20),
        ("shell expansion quoting",
         "export WP113_WORD=solid\nexport WP113_OP='>'\necho before $WP113_OP \"${WP113_WORD}-after\" '$WP113_WORD' \\$WP113_WORD [${WP113_MISSING}]\n",
         r"re:^before > solid-after \$WP113_WORD \$WP113_WORD \[\]$", 20),
        ("shell expanded destination",
         "export WP113_FILE=wp113exp.txt\necho wp113 expanded redirect>$WP113_FILE\ncat $WP113_FILE\n",
         r"re:^wp113 expanded redirect$", 20),
        ("cow fork", "cowtest\n", "COWTEST: ALL OK", 15),
        ("mem limit", "memlimit\n", "MEMLIMIT: ALL OK", 15),
        # WP2.3: загрузка .so, все типы релокаций, RELRO, наследование при fork.
        ("hexdump so", "hexdump /lib/libdemo.so 32\n", "7f 45 4c 46", 10),
        ("hexdump ko", "hexdump /lib/modules/hello.ko 32\n", "7f 45 4c 46", 10),
        ("elf dynamic linking", "dynload\n", "DYNLOAD: ALL OK", 15),
        # WP3.1: модули ядра — загрузка, импорт экспортов ядра, вызов, выгрузка без утечек.
        ("insmod hello.ko", "insmod /lib/modules/hello.ko\n", "hello.ko: init (kernel symbols", 15),
        # WP15.8: уведомление-капсула при загрузке модуля — строка в журнале + капсула на экране.
        ("notification appears on insmod", None, "notification: lkm: hello loaded", 5),
        ("insmod linked", None, "3 kernel symbols, 1 RELRO page", 5),
        ("lsmod", "lsmod\n", "1 module(s)", 10),
        ("modcall", "modcall hello hello_answer\n", "hello.hello_answer() = 42", 10),
        ("modcall count", "modcall hello hello_calls\n", "hello.hello_calls() = 1", 10),
        ("rmmod exit hook", "rmmod hello\n", "hello.ko: exit after calls = 1", 10),
        ("rmmod no leaks", None, "0 frames leaked, slot clear; module frames in use: 0", 5),
        ("insmod unresolved symbol", "insmod /lib/modules/badimport.ko\n", "unresolved symbol 'cos_not_exported'", 10),
        ("insmod rollback", None, "rolled back, module frames in use: 0", 5),
        ("insmod non-module", "insmod /lib/libdemo.so\n", "no cos_module_init export", 10),
        # WP3.2: live patching — stop_machine + text_poke (CR0.WP) + cpuid на всех CPU.
        ("livepatch self-test", "livepatch test\n", f"livepatch: self-test OK: lp_demo_answer(20) 41 -> 42 -> 41 on {n} CPU(s)", 15),
        ("livepatch stops all other CPUs", None, f"stop_machine stopped {n - 1} CPU(s)", 1),
        ("livepatch wp restored", None, "CR0.WP restored", 5),
        ("livepatch hotfix module", "insmod /lib/modules/lpfix.ko\n", "lpfix.ko: hotfix", 15),
        ("livepatch apply from module", "livepatch apply lp_demo_answer lpfix:lp_demo_answer_v2\n", "lp_demo_answer -> lpfix:lp_demo_answer_v2", 15),
        ("livepatch via thunk", None, "lpfix:lp_demo_answer_v2 (thunk 0 at 0xffffffff8", 1),
        ("livepatch status", "livepatch status\n", "PATCHED -> lpfix:lp_demo_answer_v2", 10),
        ("livepatch pins module", "rmmod lpfix\n", "active calls or live patches", 10),
        ("livepatch revert", "livepatch revert lp_demo_answer\n", f"entry byte 0x0f on {n} CPU(s)", 15),
        # WP9.1: цель вне демо-функции находится по имени в kallsyms, а не в реестре.
        ("livepatch apply non-demo target", "livepatch apply mouse::sensitivity lpfix:lp_mouse_sensitivity_v2\n", "mouse::sensitivity -> lpfix:lp_mouse_sensitivity_v2", 15),
        ("livepatch non-demo patched", "mouse\n", "mouse sensitivity: 250%", 10),
        ("livepatch revert non-demo target", "livepatch revert mouse::sensitivity\n", "kernel::mouse::sensitivity reverted", 15),
        ("livepatch non-demo restored", "mouse\n", "mouse sensitivity: 100%", 10),
        ("livepatch unpinned rmmod", "rmmod lpfix\n", "lpfix unloaded: freed", 10),
        ("dumpcat (no dump yet)", "dumpcat\n", "crash dump: none recorded", 10),
        ("help", "help\n", "Built-in commands", 10),
        ("echo", "echo Hello COS 123\n", "Hello COS 123", 10),
        ("ls /", "ls /\n", "readme.txt", 10),
        ("ls /bin", "ls /bin\n", "hello.elf", 10),
        ("cat", "cat /hello.txt\n", "Hello from FAT", 10),
        ("long file name", "cat \"/docs/A long file name example.txt\"\n", "VFAT LFN", 10),
        ("write + cat", "write note.txt it works\ncat note.txt\n", "it works", 10),
        ("redirect", "echo redirected line > red.txt\ncat red.txt\n", "redirected line", 10),
        ("rm", "rm note.txt red.txt\ncat note.txt\n", "no such file", 10),
        ("mkdir + cd", "mkdir tmpdir\ncd tmpdir\npwd\n", "/tmpdir", 10),
        ("cd ..", "cd ..\nrm tmpdir\nuptime\n", "since boot", 10),
        ("meminfo", "meminfo\n", "kernel heap", 10),
        # WP6.7: ручная проверка тома и сброс кэша (до фоновой нагрузки).
        ("fsck clean volume", "fsck\n", "fsck: 0 lost cluster(s) freed", 15),
        ("sync command", "write /bahci.txt wp161-ahci-bytes\nsync\n", "sync: done (device flush)", 15),
        ("ahci: synced bytes", "cat /bahci.txt\n", r"re:^wp161-ahci-bytes$", 15),
        # WP6.5: псевдофайловые системы /dev и /proc поверх VFS.
        ("devfs", "ls /dev\n", "null", 10),
        ("procfs meminfo", "cat /proc/meminfo\n", "MemTotal:", 10),
        ("procfs tasks", "cat /proc/tasks\n", "pid ppid", 10),
    ] + ([
        ("volume read-only inventory root", 'cat /proc/volumes\n', 'Layout: whole-disk; secondary=none-in-root-view', 10),
        ("volume read-only inventory write refused", 'write /PROC/VOLUMES never-write\n', 'write: /PROC/VOLUMES: operation not permitted', 10),
        ("volume read-only inventory remove refused", 'rm /proc/volumes\n', 'rm: /proc/volumes: operation not permitted', 10),
        ("volume read-only inventory stable", 'cat /proc/volumes\n', 'Layout: whole-disk; secondary=none-in-root-view', 10),
    ] if args.volume_inventory else []) + [
        ("ktest all", "ktest all\n", "ktest: 15/15 OK", 45),
        ("ktest heap", "ktest heap\n", "ktest: heap OK (heap self-test passed)", 10),
        ("ring 3 abi", "hello abi\n", "notification: ABI: ALL OK", 15),
        ("ring 3 hello", "hello a1 b2\n", "Bye!", 10),
        ("hello CPL 3", None, "CPL 3", 1),
        ("hello file read", None, "Hello from FAT", 1),
        ("hello fork/wait", None, "exited with 7", 1),
        ("greet (stdin)", "greet\n", "What is your name?", 15),
        ("greet reply", "Tester\n", "Nice to meet you, Tester", 10),
        ("filetest", "filetest\n", "filetest: OK", 20),
        # WP11.4: десятичный аргумент "000" должен дать ноль, а не 10 секунд по умолчанию.
        ("spin: zero seconds parsed", "spin 000\n",
         r"re:^\[spin (\d+)\] busy loop for 0 s[^\n]*\n\[spin \1\] done\n", 10),
        ("user page fault", "fault pf\n", "Page Fault", 15),
        ("fault isolated", None, "system keeps running", 5),
        ("user #GP", "fault gp\n", "General Protection", 15),
        # Нагрузка остаётся активной до kill. Периодический вывод портил общий журнал COM1.
        ("background spin", "spin 300 --quiet &\n", "started in background", 15),
        ("ps", "ps\n", "spin", 10),
        # WP8.2: задачи, созданные на BSP без привязки, балансировщик переносит на AP.
        # Дождаться перевода строки: число завершившихся потоков печатается после текста.
        ("demo threads", "demo\n", rf"re:\[thread (?:[A-Z]|[1-9]\d*) pid \d+ cpu [1-9]\d*\][\s\S]*^all demo threads finished: {max(3, n)}\n", 30),
        # Повторный обмен после нагрузки на планировщик.
        ("pipes after migration", "pipetest\n", "PIPETEST: ALL OK", 15),
        ("affinity mask", "affinity\n", "re:affinity: pid \\d+ mask 0x[0-9a-f]+", 10),
        # WP8.3: MCS-замок под нагрузкой не хуже ticket-замка.
        ("lockbench mcs vs ticket", "lockbench\n", "re:lockbench: \\d+ CPU x \\d+ iters: mcs \\d+ ticks, ticket \\d+ ticks \\(mcs <= ticket: (yes|no)\\)", 180),
        # WP8.4: QEMU нумерует AP последовательно. Требуем счётчик
        # конкретного вектора на CPU назначения, а не любой IRQ на любом AP.
        ("irq routed to AP", "irq\n", rf"re:irq\s+1 -> apic {1 + 1 % (n-1)} vector 0x21 cpu {1 + 1 % (n-1)} handled [1-9]\d*", 10),
        ("irq timer remains on bsp", None, "re:irq\\s+0 -> apic 0 vector 0x20 cpu 0 handled", 5),
    ] + [
        *([("WP8.6: pinned work and reap on every CPU", f"wp86check {wp86_seed}\n",
             f"WP86 WORK END seed={wp86_seed} slots={n}", min(650, max(90, n * 3)))] if wp86_seed is not None else []),
        ("tlb runtime shootdown", "cpuinfo\n", "re:tlb: AP shootdown active", 15),
        ("ahci msi interrupts", "cpuinfo\n", "re:ahci msi: vector 0x46, [1-9][0-9]* interrupts", 5),
        # WP6.2: многосекторное чтение и завершение команд по прерыванию (без опроса).
        ("disk bench", "diskbench\n", "disk bench: 512 KiB in", 60),
        ("disk irq completion", None, "re:[1-9][0-9]* irq-completed commands", 15),
        ("irq ahci msi on ap", "irq\n", r"re:msi ahci -> apic 1 vector 0x46 cpu 1 handled [1-9]\d*", 10),
        # WP6.1: повторное чтение файла попадает в кэш секторов данных (счётчик df).
        ("data cache", "cat /readme.txt\ncat /readme.txt\ndf\n", "re:data cache: [1-9][0-9]* hits", 15),
        ("ctrl-c", "spin 30\n", "busy loop", 20),
    ]

    if should_run("tcp"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                with socket.create_connection(listener.getsockname(), timeout=2):
                    pass
        except OSError as error:
            reason = f"loopback TCP unavailable before QEMU: {error}"
            os.makedirs(os.path.dirname(args.report) or ".", exist_ok=True)
            with open(args.report, "w", encoding="utf-8") as report:
                json.dump(dict(ok=False, status="BLOCKED", reason=reason, smp=n, only=args.only,
                               total=0, passed=0, failed=0, failures=0, skipped=0, steps=[]), report, indent=2)
            sys.exit(f"BLOCKED: {reason}")

    runtime_switch = os.environ.get("QAH_WP94_RUNTIME_AUDIT","")
    if runtime_switch not in ("","1"):
        sys.exit("BLOCKED: WP9.4 runtime observation switch is invalid")
    image_switch = os.environ.get("QAH_WP94_IMAGE_BIND", "")
    if image_switch not in ("", "1") or (image_switch == "1" and runtime_switch != "1"):
        sys.exit("BLOCKED: WP9.4 FAT observation requires exact runtime audit")
    first_pin = os.environ.get("QAH_WP94_ORDINARY2_PIN_V3", "")
    if first_pin not in ("", "1") or (first_pin == "1" and (image_switch != "1" or runtime_switch != "1")):
        sys.exit("BLOCKED: proposed ordinary2 policy requires both observation gates")
    if runtime_switch == "1":
        from wp94_runtime_observation import Audit
        args._wp94_runtime = Audit(args)
    workdir = tempfile.mkdtemp(prefix="cos-test-")
    if wp94_bind_peer:
        try:
            machine = Machine(args, workdir, wp94_monitor_peer=True)
        except WP94MonitorBlocked as error:
            sys.exit(f"BLOCKED: WP9.4 main monitor peer: {error}")
    else:
        machine = Machine(args, workdir)
    try:
        for name, keys, expect, timeout in steps:
            if not should_run(name):
                record(name, True, None, expect, skip=True, elapsed=0.0)
                continue
            # expect может быть парой (успех, пропуск): вторая альтернатива даёт SKIP.
            skip_expect = None
            if isinstance(expect, tuple):
                expect, skip_expect = expect
            t0 = time.monotonic()
            if keys is not None:
                machine.mark()
                machine.type(keys)
            ok = machine.wait_for(expect if skip_expect is None else alt_pattern(expect, skip_expect), timeout)
            if name.startswith("slot preview ") and ok:
                shown = machine.wait_for("cos:/$", 10)
                exits = re.findall(r"^\[exit code (\d+)\]$", machine.text()[machine.offset:], re.M)
                expected_exits = (["3"] if name == "slot preview capacity shortage" else
                                  [] if name in {"slot preview exact capacity B", "slot preview exact geometry A"}
                                  else ["2"])
                ok = shown and exits == expected_exits
            if name.startswith("cert inspect ") and ok:
                shown = machine.wait_for("cos:/$", 10)
                exits = re.findall(r"^\[exit code (\d+)\]$", machine.text()[machine.offset:], re.M)
                expected_exits = (["2"] if name == "cert inspect invalid validity field" else
                                  [] if name in {"cert inspect exact DNS metadata", "cert inspect one wildcard label"}
                                  else ["3"])
                ok = shown and exits == expected_exits
            if name == "demo threads" and ok:
                # WP8.8: одного сообщения с AP недостаточно. Проверяем каждый PID и все шаги.
                problem = demo_error(machine.text()[machine.offset:], n)
                if problem:
                    print(f"demo: {problem}")
                    ok = False
            if name == "WP8.6: pinned work and reap on every CPU" and ok:
                try:
                    current = machine.text()
                    pairs = re.findall(r"(?m)^(?:\[ OK \] )?WP86 MODE slot=(\d+) apic_id=(\d+) mode=x2apic apic_base=0x[0-9a-fA-F]+$", current)
                    if len(pairs) != n:
                        raise ValueError("per-CPU x2APIC mode receipts missing/duplicated")
                    work_receipt(current[machine.offset:], n, wp86_seed, dict((int(a), int(b)) for a,b in pairs))
                except ValueError as exc:
                    print(f"WP8.6 pinned work: {exc}")
                    ok = False
            if ok and name.startswith("release preflight "):
                # Await program completion, not just its printed result; the
                # input command echo cannot stand in for the exact result line.
                ok = machine.wait_for("re:^" + re.escape(expect) + r"$[\s\S]*^cos:/[$]", 5)
                output = machine.text()[machine.offset:]
                exits = re.findall(r"^\[exit code (\d+)\]$", output, re.M)
                ok = ok and exits == ([] if name == "release preflight matching pin" else ["1"])
            if ok and name in {"shell pipeline", "shell nested pipeline", "shell pipeline no match"}:
                # Ignore a preceding shell prompt (the previous test may have just finished).
                ok = machine.wait_for(expect + r"[\s\S]*cos:/[$]", 5)
                output = machine.text()[machine.offset:]
                names = re.findall(r"^([^\r\n]+\.elf)\r?$", output, re.M)
                if name == "shell pipeline no match":
                    ok = ok and not names and re.findall(r"\[exit code (\d+)\]", output) == ["1"]
                else:
                    ok = ok and names == ["hello.elf"] and "[exit code " not in output
            dt = time.monotonic() - t0
            skip = ok and skip_expect is not None and machine.matches(skip_expect)
            record(name, ok, None, expect, skip=skip, elapsed=dt)
            if wp94 is not None and name == wp94_live_hook.ANCHOR and ok and not skip:
                wp94.capture(machine, record)
            if name == "boot to shell prompt" and not ok:
                break
        if should_run("ctrl-c"):
            # Ctrl+C прерывает процесс переднего плана; затем убиваем фоновый spin.
            machine.mark()
            machine.monitor("sendkey ctrl-c")
            ok = machine.wait_for("^C", 10) and machine.wait_for("cos:/$", 10)
            record("ctrl-c interrupts the foreground process", ok, "ring3")
            text = machine.text()
            pids = re.findall(r"\[(\d+)\] spin started in background", text)
            if not pids:
                record("kill background process", False, "ring3", "background spin PID")
            else:
                machine.mark()
                machine.type(f"kill {pids[-1]}\nps\n")
                ok = machine.wait_for(f"kill: sent to {pids[-1]}", 10)
                record(f"kill background process {pids[-1]}", ok, "ring3")
            # WP0.4-fix: оболочка — задача ядра, kill её не трогает; сирота
            # усыновляется именно оболочкой, и она собирает его код возврата.
            found = re.search(r"Shell started \(pid (\d+)\)", machine.text())
            shell_pid = found.group(1) if found else "?"
            machine.mark()
            machine.type(f"kill {shell_pid}\n")
            ok = machine.wait_for(f"kill: {shell_pid}: operation not permitted", 10)
            record("kill kernel task (shell) refused", ok, "ring3")
            machine.mark()
            machine.type("orphan\n")
            ok = machine.wait_for("orphan: parent", 15)
            machine.type("sleep 600\n")
            ok = ok and machine.wait_for("done, exit code 42", 15)
            record("orphan adopted and reaped by the shell", ok, "ring3")
        # ============ C1: GUI-регрессия, клавиатура и мышь HMP ============
        # Клавиатурные сценарии ниже по-прежнему headless. Фокус на окно, созданное
        # из shell, переводится Alt+Tab (E4 cycle_focus) — это тоже проверка.
        # Сколько нажатий нужно:
        #   1 — если фокус на консоли (цикл из 2 окон: console -> app);
        #   2 — если фокуса нет (после destroy окна): cycle_focus при
        #       focused_id()==None берёт pos=len-1, т.е. сначала консоль.
        def report(name, ok, expect=None):
            record(name, ok, "gui", expect)

        def gui(name, keys, expect, timeout=20):
            machine.mark()
            machine.type(keys)
            report(name, machine.wait_for(expect, timeout), expect)

        def focus(presses):
            for _ in range(presses):
                machine.chord("alt-tab")
                time.sleep(0.4)

        # Notes: состояние подтверждает само окно; байты независимо читает shell.
        notes_save_smoke(machine, report)

        # settings: пресет темы с клавиатуры (проверяет SYS_SETTINGS_SET).
        gui("gui: settings window", "settings\n", "settings: opening")
        focus(2)
        machine.mark()
        machine.type("3")
        report("gui: settings preset from keyboard",
               machine.wait_for("settings: preset 3 applied", 10), "settings: preset 3 applied")
        machine.mark()
        machine.type("q")
        report("gui: settings quit", machine.wait_for("settings: done", 10), "settings: done")
        gui("shell: theme reset", "theme light\n", "theme light applied", 10)
        gui("shell: theme dark", "theme dark\n", "theme dark applied", 10)
        gui("shell: accent ochre", "accent ochre\n", "accent ochre applied", 10)
        gui("shell: accent aurora", "accent aurora\n", "accent aurora applied", 10)

        # paint: Ctrl+S -> BMP на диск (проверяет файловые syscall'ы из GUI).
        gui("gui: paint window", "paint\n", "paint: creating window")
        focus(2)
        machine.type("2]")
        machine.mark()
        machine.chord("ctrl-s")
        report("gui: paint save BMP", machine.wait_for("paint: saved /paint.bmp", 20), "paint: saved /paint.bmp")
        machine.mark()
        machine.type("q")
        report("gui: paint quit", machine.wait_for("paint: done", 10), "paint: done")

        # files и sysinfo: жизненный цикл окна + выход по клавише.
        gui("gui: files window", "files\n", "files: opening /")
        focus(2)
        machine.mark()
        machine.type("q")
        report("gui: files quit", machine.wait_for("files: done", 10), "files: done")

        gui("gui: sysinfo window", "sysinfo\n", "sysinfo: creating window")
        focus(2)
        machine.mark()
        machine.type("q")
        report("gui: sysinfo quit", machine.wait_for("sysinfo: done", 10), "sysinfo: done")

        # Убираем артефакты GUI-теста с образа.
        machine.type("rm /docs/gtest.txt /paint.bmp\n")
        time.sleep(0.5)

        # WP12.3: первые события мыши с начала этой headless-фазы, без
        # USB-tablet; PS/2 начинает с (0,0) и чувствительности 100%.
        # Успех только после успешного create_window и первой отрисовки,
        # а не по сообщению Notes, напечатанному до создания окна.
        mouse_step = "gui: mouse launcher opens Notes window"
        notes_ready = "notes: drag=select, Ctrl+A/C/V/X, Ctrl+S/O, wheel, Esc quits"
        if selected is not None and "gui" not in selected:
            record(mouse_step, True, "gui", notes_ready, skip=True, elapsed=0.0)
        else:
            try:
                report(mouse_step, mouse_launcher_notes(machine, notes_ready),
                       notes_ready + "; notes: done")
            except (OSError, ValueError) as error:
                print(f"WP12.3 HMP: {error}")
                report(mouse_step, False, notes_ready)

        time.sleep(1.0)
        shot = machine.screenshot(os.path.abspath(args.screenshot))
        if shot:
            print(f"screenshot: {shot}")

        check_wp124_guest(machine, report)
        if selected is None or "gui" in selected:
            check_boot_health_guest(machine, report)
        else:
            for name, marker in BOOT_HEALTH_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)
        if selected is None or "gui" in selected:
            check_assistant_preview(machine, report)
        else:
            for name, marker in ASSISTANT_PREVIEW_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)
    finally:
        machine.stop()
        if wp94 is None:
            try:
                with open(machine.log_path, "rb") as src, open(args.keep_log, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {args.keep_log}")
            except OSError:
                pass
        else:
            try:
                wp94.archive(machine, args.keep_log)
                print(f"serial log: {args.keep_log}")
            except (OSError, ValueError) as error:
                wp94.archive_failure = str(error)
    if wp94 is not None:
        wp94_evidence = wp94.replay(machine, args.keep_log, record)
    if re.search(r"KERNEL PANIC|CPU EXCEPTION|nested kernel panic", machine.text()):
        record("kernel panic or kernel-mode exception in the log", False, "boot")

    # ============ WP3.3: crash dump через перезагрузки ============
    # Тот же образ загружается ещё трижды: паника пишет дамп сырыми секторами
    # (B), следующая загрузка читает его dumpcat и роняет ядро исключением (C),
    # третья проверяет дамп исключения и очищает его (D). Свой журнал у каждой фазы.
    fatal = re.compile(r"^ ?(?:KERNEL PANIC|CPU EXCEPTION|\*\*\* nested kernel panic)", re.M)

    def crash_phase(label, script, expect_fatal):
        log_keep = args.keep_log.replace(".log", f"-{label}.log")
        m = Machine(args, tempfile.mkdtemp(prefix=f"cos-{label}-"))
        try:
            steps_all = [(f"{label}: boot to shell prompt", None, "cos:/$", 90)] + script
            for name, keys, expect, timeout in steps_all:
                if keys == "crash panic\n":
                    time.sleep(2)
                if keys is not None:
                    if name == "external NMI: kernel stays live":
                        m.monitor("nmi")
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "crashdump", expect)
                if name == "dumpcat: panic time":
                    stamps = re.search(r"booted ([0-9 :-]{19}) \(RTC\).*\n\s*crash time: ([0-9 :-]{19}) \(RTC\)",
                                       m.text()[m.offset:])
                    record("dumpcat: later than boot", bool(stamps and stamps[2] > stamps[1]), "crashdump")
                if not ok and keys is None and expect == "cos:/$":
                    break
            time.sleep(0.5)
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if not expect_fatal and fatal.search(m.text()):
            record(f"{label}: unexpected kernel panic or exception", False, "crashdump")

    def virtio_phase():
        """WP6.3: отдельный запуск QEMU с -device virtio-blk-pci вместо AHCI."""
        log_keep = args.keep_log.replace(".log", "-virtio.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-virtio-"), disk="virtio")
        try:
            steps_v = [
                ("virtio: boot to shell prompt", None, "cos:/$", 90),
                ("virtio: controller", None, "virtio-blk: IO", 10),
                ("virtio: volume", None, "Storage: virtio0", 10),
                ("virtio: ls /", "ls /\n", "readme.txt", 15),
                ("virtio: read file", "cat /hello.txt\n", "Hello from FAT", 15),
                ("virtio: sync device", "write /bvirtio.txt wp161-virtio-bytes\nsync\n", "sync: done (device flush)", 15),
                ("virtio: synced bytes", "cat /bvirtio.txt\n", r"re:^wp161-virtio-bytes$", 15),
                ("virtio: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps_v:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "virtio", expect)
                if name == "virtio: shutdown" and m.wp86_qmp is not None:
                    try:
                        if not ok:
                            raise ValueError("serial shutdown request did not complete")
                        receipt = os.path.join(os.path.dirname(args.keep_log), "wp86-poweroff.json")
                        m.wp86_qmp.finish(m.proc, m.log_path, receipt)
                        natural_exit = True
                    except (OSError, ValueError, TimeoutError, subprocess.TimeoutExpired) as error:
                        print(f"WP8.6: {error}")
                        natural_exit = False
                    record("WP8.6: guest shutdown and natural process exit", natural_exit, "virtio")
                if not ok and keys is None and expect == "cos:/$":
                    break
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if fatal.search(m.text()):
            record("virtio: unexpected kernel panic or exception", False, "virtio")

    def nvme_phase():
        """WP6.4: отдельный запуск QEMU с -device nvme вместо AHCI."""
        log_keep = args.keep_log.replace(".log", "-nvme.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-nvme-"), disk="nvme")
        try:
            steps_n = [
                ("nvme: boot to shell prompt", None, "cos:/$", 90),
                ("nvme: controller", None, "nvme: BAR", 10),
                ("nvme: volume", None, "Storage: nvme0", 10),
                ("nvme: ls /", "ls /\n", "readme.txt", 15),
                ("nvme: read file", "cat /hello.txt\n", "Hello from FAT", 15),
                ("nvme: sync device", "write /bnvme.txt wp161-nvme-bytes\nsync\n", "sync: done (device flush)", 15),
                ("nvme: synced bytes", "cat /bnvme.txt\n", r"re:^wp161-nvme-bytes$", 15),
                ("nvme: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps_n:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "nvme", expect)
                if not ok and keys is None and expect == "cos:/$":
                    break
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if fatal.search(m.text()):
            record("nvme: unexpected kernel panic or exception", False, "nvme")

    def tcp_phase():
        """WP7.1: отдельный запуск QEMU с hostfwd и TCP-эхо tcpdemo на порту 7."""
        # Свободный порт хоста для hostfwd.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        host_port = probe.getsockname()[1]
        probe.close()
        log_keep = args.keep_log.replace(".log", "-tcp.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-tcp-"), hostfwd=host_port)
        try:
            step_boot = ("tcp: boot to shell prompt", None, "cos:/$", 90)
            ok = m.wait_for(step_boot[2], step_boot[3])
            record(step_boot[0], ok, "tcp", step_boot[2])
            if not ok:
                return
            m.mark()
            m.type("tcpdemo\n")
            ok = m.wait_for("tcpdemo: listening on port 7", 20)
            record("tcp: server listening", ok, "tcp")
            # Клиент на хосте: hostfwd ведёт в гостевой порт 7.
            echoed = None
            if ok:
                try:
                    client = socket.create_connection(("127.0.0.1", host_port), timeout=10)
                    payload = b"hello over tcp"
                    client.sendall(payload)
                    echoed = b""
                    while len(echoed) < len(payload):
                        chunk = client.recv(1024)
                        if not chunk:
                            break
                        echoed += chunk
                    client.close()
                except OSError as e:
                    print(f"tcp: client error: {e}")
            ok = echoed == b"hello over tcp"
            record("tcp: echo through hostfwd", ok, "tcp")
            ok = m.wait_for("tcpdemo: echoed 14 bytes", 10)
            record("tcp: server echoed", ok, "tcp")
            m.mark()
            m.type("shutdown\n")
            ok = m.wait_for("Powering off...", 15)
            record("tcp: shutdown", ok, "tcp")
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if fatal.search(m.text()):
            record("tcp: unexpected kernel panic or exception", False, "tcp")

    def virtio_net_phase():
        """WP7.6: отдельный запуск QEMU с virtio-net-pci вместо e1000."""
        log_keep = args.keep_log.replace(".log", "-virtio-net.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-virtio-net-"), netdev="virtio")
        try:
            steps_vn = [
                ("virtio-net: boot to shell prompt", None, "cos:/$", 90),
                ("virtio-net: driver", None, "virtio-net: IO", 10),
                ("virtio-net: icmp self-test", None, "net: ICMP echo reply from 10.0.2.2", 20),
                ("virtio-net: ping", "ping\n", "3 received", 15),
                ("virtio-net: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps_vn:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "netvirtio", expect)
                if not ok and keys is None and expect == "cos:/$":
                    break
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if fatal.search(m.text()):
            record("virtio-net: unexpected kernel panic or exception", False, "netvirtio")

    if should_run("crashdump"):
        crash_phase("crash-panic", [
        ("external NMI: kernel stays live", "irq\n", "re:irq: external NMIs [1-9][0-9]*", 5),
        *([("crash NMI: arm IF=0 check", "crash hang-ap\n", "IF=0 test armed for next fatal stop", 5)] if n > 1 else []),
        ("crash panic: dump saved", "crash panic\n", "crash dump: saved #1 to /crash.dmp", 30),
        *([("crash NMI: target had IF=0", None, "crash NMI: parked test peer with IF=0", 5)] if n > 1 else []),
        ("crash panic: other CPUs halted, flushed", None, f"flush ok, {n - 1}/{n - 1} other CPU(s) halted", 5),
        ("panic backtrace symbolized", None, "re:^  #\\d+ +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\\+0x", 5),
    ], expect_fatal=True)
        crash_phase("crash-dumpcat", [
        # WP6.7: после паники том не закрыт чисто — загрузка проверяет его.
        ("volume checked after panic", None, "volume dirty: checking FAT", 5),
        ("volume fsck report", None, "re:fsck: \\d+ lost cluster\\(s\\) freed", 5),
        ("dump survives reboot", None, "previous crash dump #1 found (kernel panic)", 5),
        ("dumpcat: panic dump", "dumpcat\n", "crash dump #1: kernel panic on cpu", 15),
        ("dumpcat: checksum", None, "checksum OK", 5),
        ("dumpcat: panic time", None, r"re:crash time: [0-9 :-]{19} \(RTC\)", 5),
        ("dumpcat: matching kernel", None, r"re:build-id: [0-9a-f]{16} \(match\)", 5),
        ("dumpcat: halted CPUs recorded", None, f"other CPUs halted: {n - 1}/{n - 1}", 5),
        ("dumpcat: message", None, "message: deliberate panic from the shell (crash panic)", 5),
        ("dumpcat: location", None, "location: kernel/src/shell.rs:", 5),
        ("dumpcat: backtrace", None, "backtrace (", 5),
        # Свой трейс dumpcat (отступ 4), а не те же строки в хвосте журнала ("    | ").
        ("dumpcat: symbolized backtrace", None, "re:^    #\\d+ +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\\+0x", 5),
        ("dumpcat: stack memory", None, "bytes saved (first 64 shown)", 5),
        ("dumpcat: console tail", None, "| cos:/$ crash panic", 5),
        ("crash pf: dump saved", "crash pf\n", "crash dump: saved #2 to /crash.dmp", 30),
        ], expect_fatal=True)
        crash_phase("crash-exception", [
        ("dumpcat: exception dump", "dumpcat\n", "crash dump #2: CPU exception on cpu", 15),
        ("dumpcat: page fault vector", None, "#14 Page Fault (#PF), CR2 0xffff9000dead0000", 5),
        ("dumpcat: fault RIP symbolized", None, "re:^    #0 +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\\+0x", 5),
        ("dumpcat: full registers", None, "RFLAGS", 5),
        ("dumpcat clear", "dumpcat clear\n", "crash dump cleared", 10),
        ("dumpcat after clear", "dumpcat\n", "crash dump: none recorded", 10),
        ], expect_fatal=False)

    if should_run("virtio"):
        virtio_phase()
    if should_run("nvme"):
        nvme_phase()
    if should_run("tcp"):
        tcp_phase()
    if should_run("virtio-net"):
        virtio_net_phase()

    if wp94 is not None and any(r["status"] == "SKIP" for r in results):
        record("WP9.4: full qualification forbids skipped steps", False, "lkm")
    failures = sum(r["status"] == "FAIL" for r in results)
    print("RESULT:", "OK" if failures == 0 else f"{failures} failure(s)")
    report_path = args.report
    os.makedirs(os.path.dirname(report_path) or ".", exist_ok=True)
    summary = {
        "ok": failures == 0,
        "failures": failures,
        "only": args.only,
        "total": len(results),
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": failures,
        "skipped": sum(1 for r in results if r["status"] == "SKIP"),
        "steps": results,
    }
    if wp94 is not None:
        summary["wp94_module_heap"] = wp94_evidence
    if wp94_bind_peer:
        summary["wp94_main_monitor_peer"] = machine.wp94_main_monitor_peer
    if getattr(args, "_wp94_runtime", None) is not None:
        summary["wp94_runtime"] = args._wp94_runtime.review(summary)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"test report: {report_path}")
    sys.exit(0 if failures == 0 else 1)


if __name__ == "__main__":
    main()
