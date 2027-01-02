#!/usr/bin/env python3
"""Автоматический прогон COS в QEMU (make test).

Загружает образ без окна, печатает команды через монитор QEMU (`sendkey` —
это настоящие скан-коды PS/2, т.е. проверяется путь IRQ1 -> драйвер -> shell),
ждёт ожидаемый текст в журнале COM1 и в конце снимает экран.
Только стандартная библиотека Python.
"""
import argparse
import glob
import hashlib
import shutil
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
import json

from shell_prompt import ROOT_PROMPT_EXPECT, ROOT_PROMPT_REGEX, root_prompt_after
from wp86_observer import Observer
from wp86_wide_verify import work_receipt
from wp124_visual import check_guest as check_wp124_guest
from wp157_desktop_top import STEPS as WP157_STEPS, check_guest as check_wp157_guest
from wp154_windows import STEPS as WP154_STEPS, check_guest as check_wp154_guest
from wp156_launcher import STEPS as WP156_STEPS, check_guest as check_wp156_guest
from wp1512_frames import capture, check_guest as check_wp1512_guest, find_word
from wp155_pinning import STEPS as WP155_STEPS, check_guest as check_wp155_guest, check_restart as check_wp155_restart
from boot_health_smoke import STEPS as BOOT_HEALTH_STEPS, check_guest as check_boot_health_guest
from wp166_preview_smoke import STEPS as ASSISTANT_PREVIEW_STEPS, check_guest as check_assistant_preview

KEYS = {
    " ": "spc", "\n": "ret", "-": "minus", "=": "equal", ".": "dot", "/": "slash", ",": "comma",
    ";": "semicolon", "'": "apostrophe", "[": "bracket_left", "]": "bracket_right", "\\": "backslash",
    "`": "grave_accent", "\t": "tab", "\x1a": "ctrl-z",
}
SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
    "_": "minus", "+": "equal", ">": "dot", "<": "comma", "?": "slash", ":": "semicolon", '"': "apostrophe",
    "{": "bracket_left", "}": "bracket_right", "|": "backslash", "~": "grave_accent",
}
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[78c]|\r")
_PARTIAL_ANSI_TAIL = re.compile(rb"\x1b(?:\[[0-9;?]*|)$")


def mark_offset(raw):
    """Позиция mark() в очищенном от ANSI тексте.

    Гость пишет serial побайтно, поэтому файл может закончиться посреди
    escape-последовательности (например, цветного prompt). Такая частичная
    последовательность пока считается обычным текстом, а после дописывания
    финальной буквы целиком вырезается ANSI-регуляркой: очищенный текст
    укорачивается, и offset, взятый по его длине, съедает начало следующего
    вывода. Частичный хвост в offset не включаем.
    """
    text = ANSI.sub(b"", raw).decode("utf-8", "replace")
    partial = _PARTIAL_ANSI_TAIL.search(raw)
    return len(text) - (len(partial.group(0)) if partial else 0)
DUMP_TAIL_PROMPT = r"re:\| " + ROOT_PROMPT_REGEX + " crash panic"

# Локальная сеть главной фазы (DHCP/ARP/ICMP/NDP/DNS на кадрах Ethernet,
# tools/local_net.py): make test не зависит от внешнего DNS и UDP-сокетов
# хоста. Фазы tcp/virtio-net остаются на slirp.
from local_net import DHCP6_ADDR, SLAAC_PREFIX6, LocalNet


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


def netd_blocked(text):
    """netd в снимке ps именно block (ждёт IRQ), а не ready/running."""
    return re.search(r"kernel\s+block[^\n]*netd", text) is not None


def poll_netd_blocked(machine, timeout=20.0):
    """WP7.5: netd ждёт пакета во сне, а не в цикле опроса.

    Один снимок ps флачит: продление DHCP-аренды (T1 8 с) будит netd
    ровно в момент снимка, и строка честно показывает ready при CPU% 0
    (лог flake-merge-smp2: ready + три «dhcp: lease renewed» следом).
    Критерий не ослабляется — та же строка kernel block ... netd, но
    ищем её повторными снимками ps в пределах окна: спиннер в block
    не попадёт никогда, спящий netd — между пробуждениями.
    """
    deadline = time.monotonic() + timeout
    while True:
        machine.mark()
        machine.type("ps\n")
        if not machine.wait_for(ROOT_PROMPT_EXPECT, 10):
            return False
        if netd_blocked(machine.text()[machine.offset:]):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)


def cpuinfo_counters(text):
    """15.5 строка 17: счётчики из вывода cpuinfo (BSP interrupts + per-CPU).

    Возвращает (bsp_interrupts, {slot: timer_ap}) по последнему полному
    снимку в тексте или None, если снимка нет.
    """
    bsp = re.findall(r"(?m)^interrupts (\d+), syscalls \d+, context switches \d+$", text)
    cpus = re.findall(r"(?m)^cpu (\d+): apic \d+ timer-ap (\d+) irqs \d+ ipi \d+ switches \d+$", text)
    if not bsp or not cpus:
        return None
    # Последний снимок: строки cpu идут после строки interrupts того же вызова.
    tail = text.rsplit(f"interrupts {bsp[-1]},", 1)[-1]
    last = re.findall(r"(?m)^cpu (\d+): apic \d+ timer-ap (\d+) irqs \d+ ipi \d+ switches \d+$", tail)
    if not last:
        return None
    return int(bsp[-1]), {int(slot): int(timer) for slot, timer in last}


def idle_timer_quiet(before, after, min_bsp_delta=100, max_ap_delta=10):
    """Простой AP без лишних IRQ: за окно, где BSP принял >=100 прерываний
    (системный тик 100 Гц — окно ~1 с гостевого времени), таймер каждого
    AP вырос не больше чем на max_ap_delta. До строки 17 периодический
    AP-таймер давал ~100 за то же окно."""
    if before is None or after is None:
        return False
    bsp_before, ap_before = before
    bsp_after, ap_after = after
    if bsp_after - bsp_before < min_bsp_delta:
        return False
    aps = [slot for slot in ap_after if slot != 0]
    if not aps or any(slot not in ap_before for slot in aps):
        return False
    return all(ap_after[slot] - ap_before[slot] <= max_ap_delta for slot in aps)


def launcher_notes_mouse_points(log):
    """Точки WP12.3 по текущей геометрии панели, лаунчера и Notes."""
    fb = re.search(r"\bFramebuffer (\d+)x(\d+) stride ", log)
    if not fb:
        raise ValueError("нет размеров фреймбуфера в логе")
    width, height = map(int, fb.groups())
    if not 640 <= width <= 4096 or not 480 <= height <= 4096:
        raise ValueError(f"неподдерживаемая геометрия WP12.3: {width}x{height}")

    # desktop.rs: CORE_X=16, CORE_W=48, TASKBAR_HEIGHT=80,
    # ISLAND_Y=16, ISLAND_H=48, LAUNCHER_H=220, зазор=8,
    # первая строка Notes на +46 высотой 34. x=40 вне консоли (x>=80).
    core = (40, height - 40)
    notes = (40, height - 80 - 220 - 8 + 46 + 17)
    # notes.rs: окно (200, 100, 400, 300). window.rs: кнопка Close,
    # локально x=367..390, y=9..32; посылаем в середину.
    close = (579, 121)
    return core, notes, close


class Machine:
    def __init__(self, args, workdir, disk="ahci", hostfwd=None, netdev="e1000", local_net=None, usb=False, image=None, extra_args=None, usb_image=None):
        image = image or args.image
        self.log_path = os.path.join(workdir, "serial.log")
        self.sock_path = os.path.join(workdir, "monitor.sock")
        # WP6.3: диск можно подключить через AHCI (по умолчанию), virtio-blk или NVMe.
        # При смене контроллера OVMF может помнить прежний диск и выбрать EFI Shell.
        if disk == "virtio":
            disk_args = [
                "-drive", f"file={image},format=raw,if=none,id=virtio0",
                "-device", "virtio-blk-pci,drive=virtio0,bootindex=1",
            ]
        elif disk == "nvme":
            disk_args = [
                "-drive", f"file={image},format=raw,if=none,id=nvme0",
                "-device", "nvme,drive=nvme0,serial=cos0,bootindex=1",
            ]
        else:
            disk_args = [
                "-device", "ich9-ahci,id=ahci",
                "-drive", f"file={image},format=raw,if=none,id=sata0",
                "-device", "ide-hd,bus=ahci.0,drive=sata0,bootindex=1",
            ]
        # WP10.1: SMEP/SMAP в TCG включаются явно; --extra '-cpu host' (KVM) их переопределяет.
        # WP10.5: +rdrand — источник канарейки стека ядра и процессов в TCG.
        # WP7.1: hostfwd пробрасывает TCP-порт хоста в гостевой (эхо tcpdemo на 7).
        # WP7.6: сетевой адаптер можно заменить на virtio-net.
        # Главная фаза: локальная сеть на кадрах Ethernet (local_net,
        # -netdev dgram на unix-сокете) вместо slirp — без внешнего DNS.
        # Отдельной консоли WP8.7 не нужны виртуальная сеть и порты хоста.
        if local_net is not None:
            net_args = ["-netdev", local_net.netdev, "-device", "e1000,netdev=net0"]
        elif netdev is None:
            net_args = ["-nic", "none"]
        else:
            netdev_str = "user,id=net0" + (f",hostfwd=tcp:127.0.0.1:{hostfwd}-:7" if hostfwd else "")
            net_args = (["-netdev", netdev_str, "-device", "virtio-net-pci,netdev=net0"]
                        if netdev == "virtio" else ["-netdev", netdev_str, "-device", "e1000,netdev=net0"])
        # WP13.2: фаза usb добавляет qemu-xhci и, при usb=True, USB-клавиатуру
        # на его шине. При usb="xhci" только контроллер: sendkey QEMU уводит
        # в usb-kbd вместо PS/2, поэтому shell-команды до HID (13.2.3)
        # печатаются во второй загрузке без клавиатуры. При usb="storage"
        # (13.2.4) на шине сменный образ usb-storage, клавиатура — PS/2.
        # WP13.2.5: usb="multi" — клавиатура и storage одновременно с
        # загрузки; usb="hotplug" — только контроллер и свободный drive
        # usbstick, устройства добавляет/убирает monitor (device_add/del).
        # WP13.2.6: usb="hub" — usb-hub на root-порту 1, за ним
        # usb-kbd (port=1.1) и usb-storage (port=1.2).
        usb_args = (["-device", "qemu-xhci,id=xhci"] +
                    (["-device", "usb-kbd,bus=xhci.0"]
                     if usb is True or usb == "multi" else []) +
                    (["-device", "usb-hub,bus=xhci.0,port=1,id=hub",
                      "-device", "usb-kbd,bus=xhci.0,port=1.1,id=hubkbd"]
                     if usb == "hub" else []) +
                    (["-drive", f"file={usb_image},format=raw,if=none,id=usbstick"] +
                     (["-device", "usb-storage,bus=xhci.0,drive=usbstick,removable=true"]
                      if usb in ("storage", "multi") else
                      ["-device", "usb-storage,bus=xhci.0,port=1.2,drive=usbstick,id=hubstick,removable=true"]
                      if usb == "hub" else [])
                     if usb in ("storage", "multi", "hotplug", "hub") else [])
                    if usb else [])
        cmd = [args.qemu, "-machine", "pc", "-m", args.mem, "-smp", str(args.smp),
               "-cpu", "qemu64,+smep,+smap,+rdrand"] + shlex.split(args.firmware) + disk_args + (extra_args or []) + net_args + usb_args + [
            "-no-reboot", "-display", "none",
            "-serial", f"file:{self.log_path}",
            "-monitor", f"unix:{self.sock_path},server,nowait",
        ] + shlex.split(args.extra)
        self.wp86_qmp = None
        if disk == "virtio" and os.environ.get("QAH_WP86_OBSERVE_POWEROFF") == "1":
            qp = os.path.join(workdir, "poweroff-qmp.sock")
            cmd += ["-qmp", f"unix:{qp},server=on,wait=off"]
        else:
            qp = None
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if qp:
            try:
                self.wp86_qmp = Observer(qp)
            except Exception:
                self.proc.terminate()
                self.proc.wait(timeout=5)
                raise
        for _ in range(100):
            if os.path.exists(self.sock_path):
                break
            time.sleep(0.05)
        self.mon = socket.socket(socket.AF_UNIX)
        self.mon.connect(self.sock_path)
        self.mon.settimeout(0.5)
        self._drain()
        self.offset = 0
        self.wp86_slow_profile = args.smp if args.smp in (33, 256) and os.getenv("QAH_WP86_WORK_SEED") else 0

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
        try:
            with open(self.log_path, "rb") as f:
                self.offset = mark_offset(f.read())
        except FileNotFoundError:
            self.offset = 0

    def wait_for(self, pattern, timeout=15.0):
        # Harness timing only: slow TCG hosts need longer waits; the
        # expected output assertions themselves are unchanged.
        timeout = timeout * float(os.environ.get("QAH_SMOKE_TIMEOUT_SCALE", "3"))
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
    dialog_ready = saved = closed = readback = rejected = False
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
        # WP16.1 create-only: повторное сохранение под тем же именем в том же
        # окне (без переключения фокуса) обязано отказать (EEXIST); исходные
        # байты проверит read-back ниже. Notes больше не перезаписывает файл.
        if saved:
            machine.mark()
            machine.chord("ctrl-s")
            if machine.wait_for(dialog, 10):
                machine.mark()
                machine.type("gtest.txt\n")
                rejected = machine.wait_for(
                    "notes: smoke save failed (name exists; pick new)", 15)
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
    report("gui: notes create-only rejects existing name",
           bool(opened and rejected and readback),
           "name exists; pick new + original bytes")


def cyrillic_shell_smoke(machine, report):
    """WP12.2: Alt+Shift, кириллица физическими клавишами PS/2, файл и cat.

    Физические клавиши ЙЦУКЕН: Ghbdtn = «Привет», ntcn = «тест». Текст и
    имя файла вводятся только переключением раскладки, без готового UTF-8.
    """
    machine.mark()
    machine.type("echo ")
    machine.chord("alt-shift")
    machine.type("Ghbdtn")
    machine.chord("alt-shift")
    machine.type(" > /docs/")
    machine.chord("alt-shift")
    machine.type("ntcn")
    machine.chord("alt-shift")
    machine.type(".txt\n")
    written = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
    readback = False
    if written:
        machine.mark()
        machine.type("cat /docs/")
        machine.chord("alt-shift")
        machine.type("ntcn")
        machine.chord("alt-shift")
        machine.type(".txt\n")
        readback = machine.wait_for("re:^Привет$", 15)
    report("shell: cyrillic input, file save + read-back", readback,
           "Привет in /docs/тест.txt")


def type_ru(machine, physical):
    """Физические клавиши ЙЦУКЕН одной фразой: Alt+Shift туда и обратно."""
    machine.chord("alt-shift")
    machine.type(physical)
    machine.chord("alt-shift")


def click_window(machine, x, y):
    """Фокус кликом по окну; указатель до этого в (0,0) и туда же возвращается,
    чтобы WP12.3 ниже по-прежнему начинался с (0,0). Alt+Tab здесь не годится:
    после destroy фокусного окна число нажатий зависит от прошлого состояния."""
    machine.mouse_move(x, y)
    machine.mouse_click()
    machine.mouse_move(-1200, -900)
    time.sleep(0.3)


def notes_cyrillic_smoke(machine, report):
    """15.5/5: кириллица в окне Notes — ввод, имя файла в диалоге, чтение.

    pfvtnrf = «заметка» физическими клавишами; содержимое «Привет» (12 байт).
    """
    machine.mark()
    machine.type("/bin/notes.elf --smoke-save &\n")
    opened = machine.wait_for("notes: drag=select", 20)
    saved = closed = readback = False
    if opened:
        click_window(machine, 400, 250)  # центр окна Notes (200,100,400,300)
        type_ru(machine, "Ghbdtn")
        machine.mark()
        machine.chord("ctrl-s")
        if machine.wait_for("notes: smoke save dialog ready", 10):
            machine.mark()
            type_ru(machine, "pfvtnrf")
            machine.type(".txt\n")
            saved = machine.wait_for("notes: smoke save complete (12 bytes)", 15)
        machine.mark()
        machine.chord("esc")
        closed = machine.wait_for("notes: done", 10)
        if saved and closed:
            machine.mark()
            machine.type("cat /docs/")
            type_ru(machine, "pfvtnrf")
            machine.type(".txt\n")
            readback = machine.wait_for(r"re:^Привет$", 15)
    report("gui: notes cyrillic input, save заметка.txt, read-back",
           bool(opened and saved and closed and readback),
           "Привет in /docs/заметка.txt via Notes window")


def files_cyrillic_frame_smoke(machine, report, focus):
    """15.5/5: окно Files показывает кириллические имена — глифы на кадре."""
    machine.mark()
    machine.type("files /docs\n")
    opened = machine.wait_for("files: opening /docs", 20)
    found = None
    closed = False
    if opened:
        focus(2)
        time.sleep(0.5)
        try:
            frame = capture(machine, 1024, 768)
            # Фон окна Files в точке ниже строк каталога (окно 160,80,480,420).
            bg = frame[3 * (480 * 1024 + 620):3 * (480 * 1024 + 620) + 3]
            found = find_word(frame, "тест", bg) or find_word(frame, "заметка", bg)
        except Exception as error:  # кадр не снялся — честный FAIL шага
            print(f"files cyrillic frame: {error}")
        machine.mark()
        machine.type("q")
        closed = machine.wait_for("files: done", 10)
    report("gui: files window shows cyrillic names (frame glyphs)",
           bool(opened and found and closed),
           f"тест/заметка glyphs at {found}")


def invalid_utf8_notes_smoke(machine, report):
    """15.5/5: файл с невалидным UTF-8 (texttest) открывается в Notes и
    печатается cat с заменой, shell и окно не ломаются."""
    machine.mark()
    machine.type("notes /docs/bad-utf8.txt &\n")
    opened = machine.wait_for("notes: drag=select", 20)
    closed = printed = False
    if opened:
        click_window(machine, 400, 250)
        machine.mark()
        machine.chord("esc")
        closed = machine.wait_for("notes: done", 10)
    if closed:
        machine.mark()
        machine.type("cat /docs/bad-utf8.txt\n")
        if machine.wait_for(ROOT_PROMPT_EXPECT, 15):
            out = machine.text()[machine.offset:]
            printed = "bad " in out and "�" in out
    report("gui: invalid utf8 file opens in Notes, cat replaces bytes",
           bool(opened and closed and printed),
           "notes done + cat bad � + prompt")


def shell_cyrillic_cleanup_smoke(machine, report):
    """15.5/5: ls видит кириллицу, cat по верхнему регистру, rm удаляет."""
    machine.mark()
    machine.type("ls /docs\n")
    listed = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
    out = machine.text()[machine.offset:] if listed else ""
    listed = listed and "тест.txt" in out and "заметка.txt" in out
    report("shell: ls lists cyrillic names", listed, "тест.txt + заметка.txt in ls /docs")

    machine.mark()
    machine.type("cat /docs/")
    type_ru(machine, "NTCN")  # ТЕСТ
    machine.type(".txt\n")
    upper = machine.wait_for(r"re:^Привет$", 15)
    report("shell: cat by uppercase cyrillic name", upper, "Привет via /docs/ТЕСТ.txt")

    machine.mark()
    machine.type("rm /docs/")
    type_ru(machine, "ntcn")
    machine.type(".txt /docs/")
    type_ru(machine, "pfvtnrf")
    machine.type(".txt /docs/bad-utf8.txt\n")
    removed = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
    gone = False
    if removed:
        machine.mark()
        machine.type("ls /docs\n")
        if machine.wait_for(ROOT_PROMPT_EXPECT, 15):
            out = machine.text()[machine.offset:]
            gone = "тест.txt" not in out and "заметка.txt" not in out
        machine.mark()
        machine.type("cat /docs/")
        type_ru(machine, "ntcn")
        machine.type(".txt\n")
        gone = gone and machine.wait_for("cat: /docs/тест.txt:", 15)
    report("shell: rm cyrillic names, gone from ls and cat",
           bool(removed and gone), "тест.txt/заметка.txt removed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--image", default="build/disk.img")
    ap.add_argument("--mem", default="256M")
    ap.add_argument("--screenshot", default="build/test-screen.png")
    ap.add_argument("--keep-log", default="build/test-serial.log")
    ap.add_argument("--extra", default="", help="extra QEMU arguments, e.g. '-enable-kvm -cpu host'")
    ap.add_argument("--smp", type=int, default=2, help="number of CPUs (>= 2: SMP checks for every AP)")
    ap.add_argument("--only", default="", help="запустить только наборы: boot,smp,fs,ring3,net,tcp,dynlink,lkm,livepatch,crashdump,gui,virtio,nvme,netvirtio,usb,liveram,acpi,desktopsize,bootrecovery (набор boot всегда включается)")
    ap.add_argument("--report", default="build/test-report.json", help="путь к JSON-отчёту, по умолчанию build/test-report.json")
    ap.add_argument("--volume-inventory", action="store_true")
    ap.add_argument("--wp163-root-observation", action="store_true",
                    help="image built with KERNEL_FEATURES=wp163-root-observation")
    args = ap.parse_args()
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
        "theme self-test": {"boot"},
        "ipi self-test": {"smp"},
        "cpu smep+smap": {"boot"},
        "stack protector canary": {"boot"},
        "aslr source": {"boot"},
        "aslr mmap base": {"ring3"},
        "aslr stack": {"ring3"},
        "aslr so base": {"dynlink"},
        "aslr pie base": {"dynlink"},
        "tlb sync self-test": {"smp"},
        "affinity mask": {"smp"},
        "lockbench mcs vs ticket": {"smp"},
        "irq routed to AP": {"smp"},
        "irq timer remains on bsp": {"smp"},
        "irq ahci msi on ap": {"smp"},
        "irq affinity userland": {"smp"},
        "irq proc routes ring3": {"smp"},
        "irq affinity migration": {"smp"},
        "irq affinity eperm": {"smp"},
        "irq retarget ahci to bsp": {"smp"},
        "irq balance restores ahci": {"smp"},
        "proc interrupts snapshot": {"smp"},
        "msi route active": {"boot"},
        "smap self-test": {"boot"},
        "protect bits bsp ap": {"smp"},
        "process permissions": {"ring3"},
        "qasm assemble hello": {"ring3"},
        "qasm hello output": {"ring3"},
        "qasm hello exit code": {"ring3"},
        "qasm unknown instruction": {"ring3"},
        "qasm bad elf not created": {"ring3"},
        "qasm undefined label": {"ring3"},
        "qasm undef elf not created": {"ring3"},
        "qasm cleanup": {"ring3"},
        "qobj assemble main": {"ring3"},
        "qobj assemble lib": {"ring3"},
        "qobj archive lib": {"ring3"},
        "qobj link hello": {"ring3"},
        "qobj hello output": {"ring3"},
        "qobj hello exit code": {"ring3"},
        "qobj duplicate symbol": {"ring3"},
        "qobj unresolved symbol": {"ring3"},
        "qobj unresolved elf not created": {"ring3"},
        "qobj cleanup": {"ring3"},
        "qcc compile wc": {"ring3"},
        "qcc assemble wc": {"ring3"},
        "qcc wc output": {"ring3"},
        "qcc wc usage": {"ring3"},
        "qcc wc usage exit code": {"ring3"},
        "qcc syntax error line": {"ring3"},
        "qcc bad s not created": {"ring3"},
        "qcc type error line": {"ring3"},
        "qcc cleanup": {"ring3"},
        "mkimage build candidate": {"ring3"},
        "mkimage check candidate": {"ring3"},
        "mkimage manifest kernel": {"ring3"},
        "mkimage build small": {"ring3"},
        "mkimage pack unsigned": {"ring3"},
        "mkimage verify unsigned rejected": {"ring3"},
        "mkimage verify signed fixture": {"ring3"},
        "mkimage geometry rejected": {"ring3"},
        "mkimage cleanup": {"ring3"},
        "native build run": {"ring3"},
        "native log chain": {"ring3"},
        "native report unsigned": {"ring3"},
        "native asm run exit": {"ring3"},
        "native broken blocks pack": {"ring3"},
        "native broken no image": {"ring3"},
        "native broken no elf": {"ring3"},
        "native candidate image": {"ring3"},
        "native candidate manifest app": {"ring3"},
        "native verify ok": {"ring3"},
        "native verify hash blocked": {"ring3"},
        "native cleanup": {"ring3"},
        "crash dump file denied to non-root": {"ring3"},
        "copy user fault-safe": {"ring3"},
        "copy lazy fault-in": {"ring3"},
        "copy cow copy_to": {"ring3"},
        "copy thread munmap race": {"ring3"},
        "ioapic routing": {"boot"},
        "msi message format": {"boot"},
        "lkm region": {"lkm"},
        "crashdump reserved": {"crashdump"},
        "kallsyms embedded": {"boot"},
        "kallsyms offset format": {"boot"},
        "ahci controller": {"boot"},
        "ahci volume": {"boot"},
        "ahci msi enabled": {"boot"},
        "e1000 link": {"net"},
        "dhcp lease": {"net"},
        "dhcp nak rediscovery": {"net"},
        "dhcp lease renewed": {"net"},
        "ipv6 slaac live ra": {"net"},
        "ipv6 dhcpv6 live ia-na": {"net"},
        "ipv6 ra repeat keeps dhcpv6": {"net"},
        "net ipv6 diag dhcpv6": {"net"},
        "nslookup fallback retry": {"net"},
        "nslookup aaaa": {"net"},
        "nslookup cache": {"net"},
        "tcp client loss reorder": {"net"},
        "net config applied": {"net"},
        "e1000 irq delivery": {"net"},
        "net backend registered": {"net"},
        "net icmp self-test": {"net"},
        "net ping command": {"net"},
        "e1000 stop quiesce": {"net"},
        "ping refused while e1000 stopped": {"net"},
        "e1000 restart": {"net"},
        "net config preserved after e1000 restart": {"net"},
        "ping after e1000 restart": {"net"},
        "netdemo udp": {"net"},
        "netd waits without spinning": {"net"},
        "nslookup": {"net"},
        "release preflight matching pin": {"ring3"},
        "release preflight rejects altered bytes": {"ring3"},
        "release preflight rejects wrong pin": {"ring3"},
        "release preflight rejects rollback": {"ring3"},
        "release preflight rejects wrong base": {"ring3"},
        "release preflight rejects short package": {"ring3"},
        "release verify selftest": {"ring3"},
        "release verify signed good": {"ring3"},
        "release verify rejects wrong key": {"ring3"},
        "release verify rejects revoked key": {"ring3"},
        "release verify rejects rollback": {"ring3"},
        "release verify rejects wrong base": {"ring3"},
        "sigtest signals": {"ring3"},
        "slot preview exact capacity B": {"ring3"},
        "slot preview exact geometry A": {"ring3"},
        "slot preview capacity shortage": {"ring3"},
        "slot preview overlap rejected": {"ring3"},
        "slot preview missing data rejected": {"ring3"},
        "slot preview GPT mismatch rejected": {"ring3"},
        "workspace update status no live ci": {"ring3"},
        "workspace update verified": {"ring3"},
        "stage-ab check initial": {"ring3"},
        "stage-ab stage trial B": {"ring3"},
        "stage-ab check trial armed": {"ring3"},
        "stage-ab insufficient space": {"ring3"},
        "stage-ab check trial survives shortage": {"ring3"},
        "stage-ab wrong digest disarms": {"ring3"},
        "stage-ab check unfinished B not selected": {"ring3"},
        "stage-ab restage trial B": {"ring3"},
        "stage-ab check restaged trial": {"ring3"},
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
        "sigtest stop/cont": {"ring3"},
        "sigtest waitpid": {"ring3"},
        "sigtest posix groups": {"ring3"},
        "shell job start": {"ring3"},
        "shell job stop": {"ring3"},
        "shell job stop again": {"ring3"},
        "shell jobs stopped": {"ring3"},
        "shell bg resumes": {"ring3"},
        "shell jobs running": {"ring3"},
        "shell fg completes": {"ring3"},
        "shell fg no such job": {"ring3"},
        "shell ctrl-z at prompt": {"ring3"},
        "shell ctrl-z foreground start": {"ring3"},
        "shell ctrl-z stops foreground": {"ring3"},
        "shell ctrl-z jobs stopped": {"ring3"},
        "shell ctrl-z bg resumes": {"ring3"},
        "shell ctrl-z fg running job": {"ring3"},
        "shell ctrl-z stops again": {"ring3"},
        "shell ctrl-z fg completes": {"ring3"},
        "mmap/munmap/mprotect": {"ring3"},
        "mmap kernel range rejected": {"ring3"},
        "mmap vma split": {"ring3"},
        "mmap independent shared files": {"ring3"},
        "mmap pseudo ENODEV": {"ring3"},
        "mmap unlink mapped": {"ring3"},
        "mmap truncate SIGBUS regrow": {"ring3"},
        "mmap threads shared map": {"ring3"},
        "userland heap": {"ring3"},
        "pipes and dup2": {"ring3"},
        "poll multi-fd and ipv6 loopback": {"ring3"},
        "poll second socket wake": {"ring3"},
        "poll pipe hup": {"ring3"},
        "udp ipv6 loopback": {"ring3"},
        "tcp ipv6 loopback hup": {"ring3"},
        "poll stdin waiting": {"ring3"},
        "poll stdin keyboard wake": {"ring3"},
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
        "thread clone futex": {"ring3"},
        "vm 15.5 row2": {"ring3"},
        "vm stack growth": {"ring3"},
        "vm cow mprotect isolation": {"ring3"},
        "vm frames pt pd freed": {"ring3"},
        "vm demand cow in thread": {"ring3"},
        "mem limit": {"ring3"},
        "elf dynamic linking": {"dynlink"},
        "insmod hello.ko": {"lkm"},
        "modabi": {"lkm"},
        "modabi heap profile": {"lkm"},
        "modsym hello_answer": {"lkm"},
        "modsym offset": {"lkm"},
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
        "wp94 insmod leakcheck": {"lkm"},
        "wp94 lsmod heap bytes": {"lkm"},
        "wp94 modcall": {"lkm"},
        "wp94 rmmod leaked bytes": {"lkm"},
        "wp94 lsmod after rmmod": {"lkm"},
        "wp94 initfail rollback": {"lkm"},
        "wp94 reload same slot": {"lkm"},
        "wp94 reloaded heap": {"lkm"},
        "wp94 reloaded modcall": {"lkm"},
        "wp94 reloaded rmmod": {"lkm"},
        "wp95 insmod user without base": {"lkm"},
        "wp95 insmod base": {"lkm"},
        "wp95 failuser init rollback": {"lkm"},
        "wp95 rollback unpins base": {"lkm"},
        "wp95 insmod user": {"lkm"},
        "wp95 user resolved base symbol": {"lkm"},
        "wp95 insmod user deps": {"lkm"},
        "wp95 modcall through dependency": {"lkm"},
        "wp95 lsmod base pinned": {"lkm"},
        "wp95 lsmod user deps": {"lkm"},
        "wp95 rmmod base busy": {"lkm"},
        "wp95 rmmod user": {"lkm"},
        "wp95 rmmod user unloaded": {"lkm"},
        "wp95 rmmod base after user": {"lkm"},
        "wp95 frames back to zero": {"lkm"},
        "wp95 insmod heap base": {"lkm"},
        "wp95 heap dependency refused": {"lkm"},
        "wp95 rmmod heap base": {"lkm"},
        "wp95 journal load base": {"lkm"},
        "wp95 journal load user deps": {"lkm"},
        "wp95 journal unload user deps": {"lkm"},
        "wp95 rmmod user released deps": {"lkm"},
        "wp95 journal unload base": {"lkm"},
        "wp104 modsig status warn": {"lkm"},
        "wp104 modsig keys test only": {"lkm"},
        "wp104 unsigned warn allowed": {"lkm"},
        "wp104 unsigned warn loaded": {"lkm"},
        "wp104 warn rmmod": {"lkm"},
        "wp104 mode enforce": {"lkm"},
        "wp104 unsigned enforce denied": {"lkm"},
        "wp104 enforce rollback": {"lkm"},
        "wp104 signed enforce verified": {"lkm"},
        "wp104 signed enforce loaded": {"lkm"},
        "wp104 signed rmmod": {"lkm"},
        "wp104 tampered enforce denied": {"lkm"},
        "wp104 tampered rollback": {"lkm"},
        "wp104 modsig journal": {"lkm"},
        "wp104 mode warn restored": {"lkm"},
        "livepatch self-test": {"livepatch"},
        "livepatch stops all other CPUs": {"livepatch"},
        "livepatch wp restored": {"livepatch"},
        "livepatch bad-sig module": {"livepatch"},
        "livepatch bad-sig refused": {"livepatch"},
        "livepatch bad-sig target unchanged": {"livepatch"},
        "livepatch bad-sig demo intact": {"livepatch"},
        "livepatch bad-sig no active patches": {"livepatch"},
        "livepatch bad-sig rmmod unpinned": {"livepatch"},
        "livepatch unknown-target module": {"livepatch"},
        "livepatch unknown-target refused": {"livepatch"},
        "livepatch unknown-target rmmod": {"livepatch"},
        "livepatch stale-build module": {"livepatch"},
        "livepatch stale-build refused": {"livepatch"},
        "livepatch stale-build rmmod": {"livepatch"},
        "livepatch no-metadata module": {"livepatch"},
        "livepatch no-metadata refused": {"livepatch"},
        "livepatch no-metadata rmmod": {"livepatch"},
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
        "livepatch alias module": {"livepatch"},
        "livepatch alias mismatch refused": {"livepatch"},
        "livepatch alias apply": {"livepatch"},
        "livepatch alias revert": {"livepatch"},
        "livepatch alias rmmod": {"livepatch"},
        "livepatch sleeper module": {"livepatch"},
        "livepatch sleeper spawn blocked": {"livepatch"},
        "livepatch stacks old target sees sleeper": {"livepatch"},
        "livepatch sleeper apply": {"livepatch"},
        "livepatch sleeper new call": {"livepatch"},
        "livepatch sleeper wake old value": {"livepatch"},
        "livepatch sleeper revert": {"livepatch"},
        "livepatch sleeper rmmod": {"livepatch"},
        "livepatch stacks module": {"livepatch"},
        "livepatch stacks empty": {"livepatch"},
        "livepatch stacks apply": {"livepatch"},
        "livepatch stacks spawn in replacement": {"livepatch"},
        "livepatch stacks sees sleeper": {"livepatch"},
        "livepatch stacks old target empty": {"livepatch"},
        "livepatch stacks wake replacement": {"livepatch"},
        "livepatch stacks clean after wake": {"livepatch"},
        "livepatch stacks revert": {"livepatch"},
        "livepatch stacks rmmod": {"livepatch"},
        "livepatch drain module": {"livepatch"},
        "livepatch drain apply": {"livepatch"},
        "livepatch drain spawn in replacement": {"livepatch"},
        "livepatch drain revert blocked": {"livepatch"},
        "livepatch drain rmmod ebusy": {"livepatch"},
        "livepatch drain status": {"livepatch"},
        "livepatch drain wake replacement": {"livepatch"},
        "livepatch drain complete": {"livepatch"},
        "livepatch drain rmmod clean": {"livepatch"},
        "livepatch hard module": {"livepatch"},
        "livepatch hard apply": {"livepatch"},
        "livepatch hard spawn in replacement": {"livepatch"},
        "livepatch hard revert blocked": {"livepatch"},
        "livepatch hard apply during drain ebusy": {"livepatch"},
        "livepatch hard revert during drain ebusy": {"livepatch"},
        "livepatch hard kill blocker": {"livepatch"},
        "livepatch hard drain complete after kill": {"livepatch"},
        "livepatch hard rmmod clean": {"livepatch"},
        "livepatch zombie module": {"livepatch"},
        "livepatch zombie apply": {"livepatch"},
        "livepatch zombie spawn in replacement": {"livepatch"},
        "livepatch zombie kill in replacement": {"livepatch"},
        "livepatch zombie stacks empty": {"livepatch"},
        "livepatch zombie revert instant drain": {"livepatch"},
        "livepatch zombie rmmod clean": {"livepatch"},
        "livepatch oldsleep module": {"livepatch"},
        "livepatch oldsleep spawn in old": {"livepatch"},
        "livepatch oldsleep apply": {"livepatch"},
        "livepatch oldsleep revert instant drain": {"livepatch"},
        "livepatch oldsleep rmmod while sleeping": {"livepatch"},
        "livepatch oldsleep wake old value": {"livepatch"},
        "kexec check kernel ok": {"kexec"},
        "kexec check text refused": {"kexec"},
        "kexec check truncated refused": {"kexec"},
        "kexec usage no args": {"kexec"},
        "kexec usage bad flag": {"kexec"},
        "kexec stage kernel ok": {"kexec"},
        "kexec stage text refused": {"kexec"},
        "kexec stage missing refused": {"kexec"},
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
        "user stack smash": {"ring3"},
        "user stack smash exit": {"ring3"},
        "background spin": {"ring3"},
        "ps": {"ring3"},
        "demo threads": {"ring3", "smp"},
        "WP8.6: pinned work and reap on every CPU": {"smp"},
        "tlb runtime shootdown": {"smp"},
        "ahci msi interrupts": {"boot"},
        "cpuinfo idle mode": {"boot", "smp"},
        "scale cpu slots 256": {"boot", "smp"},
        "idle ap timer quiet": {"smp"},
        "disk bench": {"fs", "smp"},
        "disk irq completion": {"fs"},
        "storage ahci diag": {"fs"},
        "storage test ahci": {"fs"},
        "storage check ahci": {"fs"},
        "data cache": {"fs"},
        "fsck clean volume": {"fs"},
        "sync command": {"fs"},
        "ahci: synced bytes": {"fs"},
        "devfs": {"fs"},
        "procfs meminfo": {"fs"},
        "procfs tasks": {"fs"},
        "mounts two ram volumes": {"fs"},
        "mounts distinct data": {"fs"},
        "mounts fsck mounted": {"fs"},
        "dev boundary and proc mounts": {"fs"},
        "mounts umount one keeps other": {"fs"},
        "mounts umount last root intact": {"fs"},
        "ktest mounts": {"fs"},
        "kaslr relocations applied": {"boot"},
        "kaslr shell measurement": {"fs"},
        "kaslr proc redacted": {"fs"},
        "kaslr proc slots": {"fs"},
        "kaslr proc source": {"fs"},
        "volume read-only inventory root": {"fs"},
        "volume read-only inventory write refused": {"fs"},
        "volume read-only inventory remove refused": {"fs"},
        "volume read-only inventory stable": {"fs"},
        "wp163 root observation": {"fs"},
        "ctrl-c": {"ring3"},
        "wp116 statusd restart": {"ring3"},
        "row8 gui: files reaps notes child": {"gui"},
        "row8 gui: every menu launch reaped by init, no zombie": {"gui"},
        # WP11.2.1/WP11.2.2: PIE и зависимости/COPY — набор dynlink для ONLY-прогонов.
        "pie exec from shell": {"dynlink"},
        "pie loaded in window": {"dynlink"},
        "pie relative data": {"dynlink"},
        "pie got counter": {"dynlink"},
        "pie all ok": {"dynlink"},
        "pie deps exec from shell": {"dynlink"},
        "pie deps imports": {"dynlink"},
        "pie deps missing dependency": {"dynlink"},
        "pie deps dependency cycle": {"dynlink"},
        "pie deps all ok": {"dynlink"},
        "pie copy reloc": {"dynlink"},
        "pie copy all ok": {"dynlink"},
        # WP11.1.3: PT_TLS главный образ/зависимости, clone/fork, негативы.
        "dynload tls initial-exec": {"dynlink"},
        "dynload tls global-dynamic": {"dynlink"},
        "dynload tls clone thread": {"dynlink"},
        "dynload tls fork": {"dynlink"},
        "dynload broken pt_tls": {"dynlink"},
        # WP11.1.4: DT_FINI/FINI_ARRAY, выгрузка каскадом, refcount.
        "dynload fini at exit": {"dynlink"},
        "dynload fini recurse ebusy": {"dynlink"},
        "dynload exit fini child": {"dynlink"},
        "dynload finib via finia": {"dynlink"},
        "dynload unload held by dependent": {"dynlink"},
        "dynload fini order dependent first": {"dynlink"},
        "dynload fini array reverse": {"dynlink"},
        "dynload dlsym after unload": {"dynlink"},
        "dynload double unload": {"dynlink"},
        "dynload reload after unload": {"dynlink"},
        "dynload unload liba held": {"dynlink"},
        "dynload tls unload": {"dynlink"},
        "dynload tls reload template": {"dynlink"},
        "dynload demo reload fresh": {"dynlink"},
        "pie tls exec from shell": {"dynlink"},
        "pie tls clone thread": {"dynlink"},
        "pie tls all ok": {"dynlink"},
        # 15.5 строка 7: ELF — режимы связывания, слабые символы, IFUNC,
        # неподдерживаемый ABI.
        "dynload lazy plt fork": {"dynlink"},
        "dynload lazy plt parent": {"dynlink"},
        "dynload weak missing": {"dynlink"},
        "dynload weak override": {"dynlink"},
        "dynload bind now missing": {"dynlink"},
        "dynload bind lazy missing loads": {"dynlink"},
        "dynload bind lazy missing call faults": {"dynlink"},
        "dynload ifunc": {"dynlink"},
        "dynload ifunc before ctor": {"dynlink"},
        "dynload unsupported abi": {"dynlink"},
        "dynload hidden symbol": {"dynlink"},
        "pie lazy exec from shell": {"dynlink"},
        "pie lazy plt": {"dynlink"},
        "pie lazy weak missing": {"dynlink"},
        "pie lazy all ok": {"dynlink"},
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
        # Гейты фаз зовут should_run именем набора ("crashdump", "virtio", ...).
        return name in selected or "boot" in sets or bool(sets & selected)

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

    # Локальная сеть главной фазы (см. LocalNet): DHCP выдаёт ту же аренду,
    # что slirp (dns 10.0.2.3), а nslookup/netdemo ходят на DNS 10.0.2.100.
    local_net = LocalNet().start()
    print("local network: dgram/unix, DHCP 10.0.2.15/24 gw 10.0.2.2 "
          "dns 10.0.2.3, DNS server 10.0.2.100:53")


    def record_init_ready(machine, label, group):
        """WP11.6: ring-3 init registered by kernel and ready, same PID."""
        text = machine.text()
        reg = re.findall(r"^\[ OK \] WP11\.6 GUI init registered pid ([1-9][0-9]*)$", text, re.M)
        ready = re.findall(r"^wp116-init: ready pid=([1-9][0-9]*) ppid=([1-9][0-9]*)$", text, re.M)
        ok = len(reg) == 1 and len(ready) == 1 and reg[0] == ready[0][0] and ready[0][1] != reg[0]
        record(f"wp116 init-ready: {label}", ok, group,
               "WP11.6 GUI init registered + wp116-init ready, same pid")

    steps = [
    ("boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
        ("sync mcs lock", None, "MCS lock: FIFO(40) + guard + force-unlock + waiters + recursive-diag OK", 1),
        # WP15.2: скруглённая растеризация (coverage/blend/rect_rounded/capsule)
        # и токены «Орбиты» — оба self-теста на загрузке.
        ("gfx rounded self-test", None, "gfx rounded: Rounded self-test passed", 1),
        # WP15.4: теней у окон нет (docs/DESIGN.md), самотеста тени нет.
        ("theme self-test", None, "theme: Theme self-test passed", 1),
        ("ipi self-test", None, "IPI self-test: OK", 1),
        # WP10.1: SMEP и SMAP включены; ядро читает страницы ring 3 только в окне STAC.
        ("cpu smep+smap", None, "SMEP true SMAP true", 1),
        # WP10.5: канарейка поставлена до kernel_main; источник назван честно
        # (rdrand в TCG, на KVM-хосте без него допустим tsc-mix).
        # WP10.3.2/10.3.4: перемещаемый образ ядра; загрузчик применил
        # RELATIVE-релокации при случайном slide, ядро сверило каждый
        # слот с addend+slide. Точный slide в журнал не печатается;
        # без rdrand/rdseed допустима только громкая DISABLED-строка.
        ("kaslr relocations applied", None,
         r"re:kaslr: (enabled \((rdrand|rdseed)\), relocations [1-9][0-9]* applied, slots [1-9][0-9]* entropy [0-9]+ bits|DISABLED \(no rdrand/rdseed entropy\), relocations [1-9][0-9]* applied, fixed base|FORCED slide \(test build\), relocations [1-9][0-9]* applied, slots [1-9][0-9]* entropy [0-9]+ bits)", 1),
        ("stack protector canary", None,
         r"re:stack protector: strong \(canary: (rdrand|rdseed|tsc-mix), kernel\+modules\+userland\)", 1),
        # WP10.2: ASLR userland включён, источник назван честно.
        ("aslr source", None,
         r"re:aslr: userland PIE/\.so/mmap/stack bases randomized \(source: (rdrand|tsc-mix)\)", 1),
        ("smap self-test", None, "SMAP: on (kernel read of a user page faults without stac", 1),
    ] + ap_steps + [
        ("smp cpus online", None, f"SMP: {n} CPUs online", 5),
        # 15.5 строка 18: биты WP/SMEP/SMAP подтверждены чтением CR0/CR4
        # на BSP и каждом AP (раньше самотест SMAP был только на BSP).
        ("protect bits bsp ap", None,
         r"re:protect: WP/SMEP/SMAP bits verified on [1-9][0-9]* CPUs \(BSP\+AP\)", 5),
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
        ("crashdump reserved", None, "crashdump: /crash.dmp reserved: 65536 sectors", 5),
        # WP4.8: таблица символов встроена tools/kallsyms.py и прошла проверку.
        ("kallsyms embedded", None, "(names in backtraces)", 5),
        # WP10.3.3: таблица хранит offset от link-base (KSYMTAB3), имена
        # бэктрейсов/livepatch/dumpcat прибавляют фактическую базу.
        ("kallsyms offset format", None,
         r"re:kallsyms: [1-9][0-9]* symbols, \d+ KiB, KSYMTAB3 offsets", 5),
        # WP1.3: AHCI-контроллер найден по PCI, порт с диском активен.
        ("ahci controller", None, "AHCI: ABAR", 5),
        ("ahci volume", None, "Storage: ahci0", 5),
        # WP8.1: AHCI на MSI (вектор 0x46 на BSP).
        ("ahci msi enabled", None, "msi: AHCI", 5),
        ("msi route active", None, "msi: ahci vector 0x46 -> APIC 1", 5),
        # WP1.4: E1000, ARP/IPv4/ICMP и UDP-сокеты из ring 3.
        ("e1000 link", None, "e1000: MAC", 5),
        # Строка 14: первый REQUEST локальная сеть отклоняет NAK-ом, гость
        # начинает выбор заново и получает аренду (следующий шаг).
        ("dhcp nak rediscovery", None, "dhcp: NAK, rediscovering", 10),
        # WP7.2: адрес, маска, шлюз и DNS получены по DHCP (локальная сеть).
        ("dhcp lease", None, "dhcp: lease 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3", 10),
        ("net backend registered", None, "net: backend e1000 (builtin)", 20),
        ("net icmp self-test", None, "net: ICMP echo reply from 10.0.2.2", 20),
        # Строка 15: живой RA локальной сети (M-флаг + fec0::/64) —
        # SLAAC-адрес EUI-64 применён ядром, а не только разобран парсером.
        ("ipv6 slaac live ra", None,
         r"re:ipv6: SLAAC address fec0:0:0:0:[0-9a-f]+:ff:fe[0-9a-f]+:[0-9a-f]+ \(valid 3600s\)", 20),
        # Строка 15: по M-флагу гость сам ходит в DHCPv6 (Solicit/Request
        # IA_NA) и получает fec0::99; статистику пира проверяет блок ниже.
        ("ipv6 dhcpv6 live ia-na", None,
         "ipv6: DHCPv6 address fec0:0:0:0:0:0:0:99", 20),
        # Повторный периодический RA того же префикса сразу после DHCPv6
        # Reply (local_net шлёт его unsolicited на ff02::1): ядро обязано
        # сохранить адрес DHCPv6, а не откатиться на SLAAC — DHCPv6 после
        # Reply терминален и сам адрес не вернёт. Статистику пира
        # (ra_repeat) проверяет блок ниже.
        ("ipv6 ra repeat keeps dhcpv6", None,
         "ipv6: RA refresh, keeping DHCPv6 address fec0:0:0:0:0:0:0:99 (SLAAC valid 3600s)", 20),
        ("net config applied", "net\n", "net: IP 10.0.2.15 netmask 255.255.255.0 gateway 10.0.2.2 DNS 10.0.2.3 DNS2 10.0.2.100", 10),
        # Строка 15: адрес DHCPv6 и его источник видны в диагностике сети
        # уже после повторного RA (шаг выше доказал, что RA обработан).
        ("net ipv6 diag dhcpv6", "net\n",
         r"re:net: IPv6 fec0:0:0:0:0:0:0:99 link-local fe80:0:0:0:[0-9a-f:]+ source dhcpv6", 10),
        ("net ping command", "ping\n", "3 received", 15),
        # WP7.7: IPv6/NDP/ICMPv6 echo до шлюза локальной сети (fec0::2)
        # уже с адреса DHCPv6 fec0::99.
        ("net ping6 command", "ping6\n", "3 received", 15),
        # WP7.3: DNS-резолвер против локального ответчика хоста: точный
        # документационный адрес 192.0.2.123, без SKIP и внешнего DNS.
        ("nslookup", "nslookup example.com 10.0.2.100 53\n",
         "nslookup: example.com -> 192.0.2.123", 15),
        ("netdemo udp", "netdemo 10.0.2.100 53\n",
         "re:netdemo: poll ->1 readable[\\s\\S]*netdemo: UDP reply \\d+ bytes "
         "from 10\\.0\\.2\\.100:53[\\s\\S]*"
         "netdemo: DNS A example\\.com -> 192\\.0\\.2\\.123", 20),
        # Строка 14: основной DNS из DHCP (10.0.2.3) молчит, первый запрос
        # резервному (10.0.2.100) локальная сеть теряет — гость обязан
        # перейти на резервный и повторить, а не зависнуть.
        ("nslookup fallback retry", "nslookup example.net\n",
         "nslookup: example.net -> 192.0.2.124", 20),
        # Строка 14: AAAA через те же серверы из DHCP.
        ("nslookup aaaa", "nslookup -6 example.com\n",
         "nslookup: example.com -> 2001:db8::123", 20),
        # Строка 14: повторный запрос того же имени — из кэша по TTL
        # (первый был шагом nslookup выше, явный сервер).
        ("nslookup cache", "nslookup example.com 10.0.2.100 53\n",
         "nslookup: example.com -> 192.0.2.123 (cached)", 15),
        # Строка 14: короткая аренда (16 с, T1 8 с) продлевается unicast
        # REQUEST-ом без нового DISCOVER.
        ("dhcp lease renewed", None, "dhcp: lease renewed 10.0.2.15/24", 30),
        # Строка 14: TCP против пира локальной сети — потеря первого
        # сегмента, SACK/fast retransmit, MSS 512 пира, window scaling,
        # ответ с перестановкой сегментов, TIME_WAIT re-ACK. Статистику
        # пира проверяет отдельный блок ниже по имени шага.
        ("tcp client loss reorder", "tcpdemo client 10.0.2.100 8080\n",
         "tcpdemo: client ok sent 8192 received 4096", 40),
        # WP7.5: netd ждёт пакета во сне на прерывании, а не в цикле опроса.
        ("netd waits without spinning", "ps\n", "re:kernel\\s+block[^\\n]*netd", 20),
        # WP7.4: RX/TX обслуживаются по прерыванию (netd спит до IRQ).
        ("e1000 irq delivery", "cpuinfo\n", "re:e1000 (msi|irq): .*[1-9][0-9]* interrupts", 10),
        # WP13.2.1: без -device qemu-xhci главная фаза честно без USB.
        # Шаг после net-шагов: печатаемый шаг сдвигает mark за boot-строку
        # "net: backend e1000", которую проверяет шаг выше по журналу.
        ("xhci absent without device", "usb\n", "usb: no xHCI controller", 10),
        # WP9.6.2: stop/start встроенного e1000 (quiesce DMA): ping работает
        # выше, после stop честно отказывает, после start снова 3 received.
        # Линк после сброса поднимается ~1 с, ARP-резолв ждёт до 1.5 с на
        # попытку — таймаут шага с запасом, порог 3 received не ослаблен.
        ("e1000 stop quiesce", "net stop\n", "e1000: stopped, DMA quiesced", 15),
        ("ping refused while e1000 stopped", "ping\n", "ping: no network device", 10),
        ("e1000 restart", "net start\n", "e1000: restarted", 15),
        ("net config preserved after e1000 restart", "net\n",
         "net: IP 10.0.2.15 netmask 255.255.255.0 gateway 10.0.2.2 DNS 10.0.2.3 DNS2 10.0.2.100", 10),
        ("ping after e1000 restart", "ping\n", "3 received", 25),
        # WP2.1: POSIX-подобные сигналы (sigaction, sigprocmask, sigreturn, kill_sig).
        ("sigtest signals", "sigtest\n", "SIGTEST: ALL OK", 15),
        # WP16.2 prototype: only SHA-256 pin and integrity preflight, no signing/staging.
        ("release preflight matching pin", "release-preflight /relcheck/good.qrf /relcheck/good.chk\n", "release preflight: integrity matched (sequence 42); not authorized for install", 45),
        ("release preflight rejects altered bytes", "release-preflight /relcheck/change.qrf /relcheck/good.chk\n", "release preflight: rejected: ComponentDigest(3)", 45),
        ("release preflight rejects wrong pin", "release-preflight /relcheck/good.qrf /relcheck/wrong.chk\n", "release preflight: rejected: ManifestPin", 45),
        ("release preflight rejects rollback", "release-preflight /relcheck/old.qrf /relcheck/old.chk\n", "release preflight: rejected: Rollback", 45),
        ("release preflight rejects wrong base", "release-preflight /relcheck/good.qrf /relcheck/base.chk\n", "release preflight: rejected: Base", 45),
        ("release preflight rejects short package", "release-preflight /relcheck/short.qrf /relcheck/good.chk\n", "release preflight: rejected: Short", 45),
        # WP16.2 signed package: Ed25519 verify, rotation/revocation, anti-downgrade.
        ("release verify selftest", "release-verify --selftest\n", "release: invalid packages rejected", 45),
        ("release verify signed good", "release-verify /relcheck/signed-good.qrp /relcheck/signed-good.rtp\n", "release: accepted sequence 42 version 0.16.2 key 1; not installed", 45),
        ("release verify rejects wrong key", "release-verify /relcheck/signed-wrongkey.qrp /relcheck/signed-good.rtp\n", "release: rejected: Signature", 45),
        ("release verify rejects revoked key", "release-verify /relcheck/signed-good.qrp /relcheck/signed-revoked.rtp\n", "release: rejected: RevokedKey", 45),
        ("release verify rejects rollback", "release-verify /relcheck/signed-old.qrp /relcheck/signed-good.rtp\n", "release: rejected: Rollback", 45),
        ("release verify rejects wrong base", "release-verify /relcheck/signed-good.qrp /relcheck/signed-base.rtp\n", "release: rejected: Base", 45),
        # WP16.3 isolated capacity preview: regular GPT fixture file, never a target disk.
        ("slot preview exact capacity B", 'slot-preview /slotimg/layout.img A 42 30720\n', 'slot-preview: raw-fit surplus=0; not filesystem free space; read-only; no install', 15),
        ("slot preview exact geometry A", 'slot-preview /slotimg/layout.img B 42 27000\n', 'slot-preview: raw-fit surplus=1672; not filesystem free space; read-only; no install', 15),
        ("slot preview capacity shortage", 'slot-preview /slotimg/layout.img A 42 30721\n', 'slot-preview: insufficient raw capacity; not filesystem free space; read-only; no install', 15),
        ("slot preview overlap rejected", 'slot-preview /slotimg/overlap.img A 42 1\n', 'slot-preview: refused partition-overlap; read-only; no install', 15),
        ("slot preview missing data rejected", 'slot-preview /slotimg/missing.img A 42 1\n', 'slot-preview: refused slot-roles; read-only; no install', 15),
        ("slot preview GPT mismatch rejected", 'slot-preview /slotimg/copybad.img A 42 1\n', 'slot-preview: refused gpt-copy-mismatch; read-only; no install', 15),
        # WP16.8 workspace-update: оба сценария на копиях/стенде (стенд не
        # CI, подпись ядра только проверка WP16.2), блокировки красного
        # теста/хэша/отмены. До stage-ab шагов: копия disk.img pristine.
        ("workspace update status no live ci", 'workspace-update status\n', 'workspace-update: no live CI transport configured', 15),
        ("workspace update verified", 'workspace-update selftest\n', 'workspace: update verified', 30),
        # WP16.3 stage-ab writer on a disposable GPT image file (fixtures/
        # stageimg, regenerated by tools/stage_ab_fixtures.py; the payload
        # digest below is asserted by tools/stage_ab_test.rs). Sequence:
        # arm trial B, shortage refuses before any write, a wrong digest
        # disarms the trial and leaves B unselected, restage re-arms it.
        ("stage-ab check initial", 'stage-ab --check /stageimg/disk.img\n', 'stage-ab: boot-control generation=1 active=A active-sequence=41 trial=none trial-sequence=0 selected=A', 15),
        ("stage-ab stage trial B", 'stage-ab /stageimg/disk.img A 42 /stageimg/payload.bin 1c64f512d33dc329d5630f2166ea02cec7f25db05837b87f662a31be13aa99a5\n', 'stage: active slot intact', 20),
        ("stage-ab check trial armed", 'stage-ab --check /stageimg/disk.img\n', 'stage-ab: boot-control generation=2 active=A active-sequence=41 trial=B trial-sequence=42 selected=B', 15),
        # big.bin (40000 bytes) exceeds slot B; a two-component command
        # would overflow the shell line buffer, so shortage uses one file.
        ("stage-ab insufficient space", 'stage-ab /stageimg/disk.img A 43 /stageimg/big.bin ab7d1eb85e7bff477d9f4230ea692d4f14d680eedf01ccbd547e8199c1e4108a\n', 'stage-ab: refused insufficient-space; no trial committed', 15),
        ("stage-ab check trial survives shortage", 'stage-ab --check /stageimg/disk.img\n', 'stage-ab: boot-control generation=2 active=A active-sequence=41 trial=B trial-sequence=42 selected=B', 15),
        ("stage-ab wrong digest disarms", 'stage-ab /stageimg/disk.img A 43 /stageimg/payload.bin 1111111111111111111111111111111111111111111111111111111111111111\n', 'stage-ab: refused source-digest component=1; no trial committed', 20),
        ("stage-ab check unfinished B not selected", 'stage-ab --check /stageimg/disk.img\n', 'stage-ab: boot-control generation=3 active=A active-sequence=41 trial=none trial-sequence=0 selected=A', 15),
        ("stage-ab restage trial B", 'stage-ab /stageimg/disk.img A 43 /stageimg/payload.bin 1c64f512d33dc329d5630f2166ea02cec7f25db05837b87f662a31be13aa99a5\n', 'stage: active slot intact', 20),
        ("stage-ab check restaged trial", 'stage-ab --check /stageimg/disk.img\n', 'stage-ab: boot-control generation=4 active=A active-sequence=41 trial=B trial-sequence=43 selected=B', 15),
        # WP16.5 offline diagnostic; only real DER regular files, never TLS authority.
        ("cert inspect exact DNS metadata", 'cert-inspect api.example.test /certcheck/dns.der\n', 'cert-inspect: host=api.example.test DNS SAN matches; metadata only; not authenticated; no network', 15),
        ("cert inspect one wildcard label", 'cert-inspect p.wild.example.test /certcheck/dns.der\n', 'cert-inspect: host=p.wild.example.test DNS SAN matches; metadata only; not authenticated; no network', 15),
        ("cert inspect deep wildcard mismatch", 'cert-inspect q.p.wild.example.test /certcheck/dns.der\n', 'cert-inspect: host=q.p.wild.example.test DNS SAN does not match; metadata only; not authenticated; no network', 15),
        ("cert inspect CN is not identity", 'cert-inspect cn-only.test /certcheck/cn.der\n', 'cert-inspect: host=cn-only.test no DNS SAN (CN not used); metadata only; not authenticated; no network', 15),
        ("cert inspect URI is not DNS identity", 'cert-inspect uri-only.test /certcheck/other.der\n', 'cert-inspect: host=uri-only.test no DNS SAN (CN not used); metadata only; not authenticated; no network', 15),
        ("cert inspect invalid validity field", 'cert-inspect api.example.test /certcheck/badtime.der\n', 'cert-inspect: refused invalid-validity-fields; not authenticated; no network', 15),
        # WP16.6/16.7 PARTIAL: opt-in каркас без живого API (TLS — WP16.5,
        # ключ Максима ещё нужен) и изолированная копия проекта. Живой
        # запрос не имитируется: ask без opt-in отказывает, selftest честно
        # офлайн, правки только в копии, выход за папку запрещён.
        # WP16.5.4: диагностика доверия без секретов; боевых источников
        # в госте нет, гейт TLS честно закрыт.
        ("trust status gate refused", 'trust-status\n', 'trust: tls-gate=refused (nothing sent)', 15),
        ("trust status roots none", 'trust-status\n', 'trust: roots=none', 15),
        # WP16.5.8a: энтропия закрыта (CSPRNG + getrandom, seed только
        # RDSEED/RDRAND; в TCG +rdrand), но время недостоверно и корней
        # нет — гейт выше остаётся refused.
        ("trust status entropy os-csprng", 'trust-status\n', r're:trust: entropy=os-csprng source=(rdseed|rdrand) getrandom=present seeded=yes', 15),
        ("trust status time rtc-unverified", 'trust-status\n', 'trust: time=rtc-unverified', 15),
        ("getrandom entropy", 'randtest\n', 'RANDTEST: ALL OK', 15),
        ("assistant disabled by default", 'assistant status\n', 'assistant: disabled (opt-in required); nothing sent', 15),
        ("assistant ask refused without opt-in", 'assistant ask /askpreview/short.txt\n', 'assistant: refused assistant is off (opt-in required); nothing sent', 15),
        ("assistant selftest cancel timeout offline", 'assistant selftest\n', 'assistant selftest: opt-in, no-key, insecure, cancel, timeout, parse ok; offline only, live API not verified', 15),
        ("assistant enable shows disclosure", 'assistant enable\n', 'assistant: enabled; no key stored', 15),
        ("assistant disable revokes opt-in", 'assistant disable\n', 'assistant: disabled; opt-in revoked; nothing sent', 15),
        ("assistant copy isolated", 'assistant copy /askpreview/proj /askpreview/copy\n', r're:assistant: isolated copy /askpreview/copy files=2 base=[0-9a-f]{16}; original untouched', 15),
        ("assistant edit in copy only", 'assistant put /askpreview/copy main.txt /askpreview/edited.txt\n', 'assistant: edit applied in copy only: main.txt', 15),
        ("assistant escape refused", 'assistant put /askpreview/copy ../evil.txt /askpreview/edited.txt\n', 'assistant: refused path escapes the selected folder; refused, nothing changed', 15),
        ("assistant system path refused", 'assistant copy /askpreview/proj /etc/askpreview/copy\n', 'assistant: refused system folder is not allowed; refused, nothing changed', 15),
        ("assistant diff shows change", 'assistant diff /askpreview/proj /askpreview/copy\n', r're:-line two[\s\S]*\+line 2 changed[\s\S]*assistant: diff changed=1; original untouched', 15),
        ("assistant apply needs confirm", 'assistant apply /askpreview/proj /askpreview/copy\n', 'assistant: refused apply needs explicit --confirm after reviewing diff; original untouched', 15),
        ("assistant original untouched before apply", 'cat /askpreview/proj/main.txt\n', 'line two', 15),
        ("assistant apply with confirm", 'assistant apply /askpreview/proj /askpreview/copy --confirm\n', 'assistant: applied to original changed=1', 15),
        ("assistant original updated after confirm", 'cat /askpreview/proj/main.txt\n', 'line 2 changed', 15),
        ("assistant revoke removes copy", 'assistant revoke /askpreview/copy\n', 'assistant: copy revoked and removed: /askpreview/copy', 15),
        ("assistant revoked copy gone", 'assistant diff /askpreview/proj /askpreview/copy\n', 'assistant: refused no assistant copy marker; refusing to touch a foreign folder', 15),
        # WP11.5: полный make test требует все четыре ring-3 сценария.
        ("sigtest v2 delivery", "sigtest delivery\n", "SIGTEST DELIVERY: ALL OK", 25),
        ("sigtest v2 alarm and EINTR", "sigtest alarm\n", "SIGTEST ALARM: ALL OK", 25),
        ("sigtest v2 SA_RESTART", "sigtest restart\n", "SIGTEST RESTART: ALL OK", 25),
        ("sigtest v2 SA_NODEFER", "sigtest nodefer\n", "SIGTEST NODEFER: ALL OK", 25),
        # WP11.3.1: stopped-состояние: SIGSTOP/SIGTSTP замораживают ребёнка,
        # SIGCONT возобновляет (и зовёт обработчик), SIGKILL добивает остановленного.
        ("sigtest stop/cont", "sigtest stop\n", "STOPTEST: ALL OK", 25),
        # WP11.3.2: waitpid WUNTRACED/WCONTINUED/WNOHANG, POSIX-статусы,
        # SIGCHLD при остановке и продолжении, EINVAL/ECHILD.
        ("sigtest waitpid", "sigtest waitpid\n", "WAITTEST: ALL OK", 25),
        # 15.5 строка 6: группы процессов (setpgid/kill(-pgid)/waitpid по
        # группе), SIGPIPE в конвейере, SIGTTIN/SIGTTOU, SA_RESETHAND/
        # SA_NOCLDSTOP, дубликаты сокетов переживают закрытие оригинала.
        ("sigtest posix groups", "sigtest posix\n", "POSIXTEST: ALL OK", 40),
        # WP11.3.2: job control в shell: фон -> SIGSTOP -> jobs stopped ->
        # bg -> jobs running -> снова STOP -> fg доводит до выхода с кодом 7.
        ("shell job start", "sigtest jobchild &\n", "sigtest started in background", 15),
        ("shell job stop", "kill -STOP %+\n", r"re:kill: signal 19 sent to \d+", 15),
        ("shell jobs stopped", "jobs\n", r"re:%\d+ pid=\d+ stopped sigtest", 15),
        ("shell bg resumes", "bg\n", r"re:bg: %\d+ sigtest running in background", 15),
        ("shell jobs running", "jobs\n", r"re:%\d+ pid=\d+ running sigtest", 15),
        ("shell job stop again", "kill -STOP %+\n", r"re:kill: signal 19 sent to \d+", 15),
        ("shell fg completes", "fg\n", r"re:JOBCHILD: DONE[\s\S]*\[%\d+\] sigtest done, exit code 7", 30),
        ("shell fg no such job", "fg %999\nbg %999\n", "bg: %999: no such job", 15),
        # WP11.3.3: Ctrl-Z (PS/2 sendkey ctrl-z) -> SIGTSTP foreground-задаче.
        # Без foreground Ctrl-Z посреди строки ввод shell не ломает; затем
        # долгая foreground-программа останавливается в stopped job,
        # bg продолжает в фоне, fg возвращает на передний план, повторный
        # Ctrl-Z снова останавливает, fg доводит до выхода с кодом 7.
        ("shell ctrl-z at prompt", "echo ctrlz\x1a-ok\n", r"re:^ctrlz-ok$", 15),
        ("shell ctrl-z foreground start", "sigtest jobchild\n", "JOBCHILD: START", 15),
        ("shell ctrl-z stops foreground", "\x1a",
         r"re:\^Z[\s\S]*\[%\d+\] sigtest stopped \(signal 20\)", 15),
        ("shell ctrl-z jobs stopped", "jobs\n", r"re:%\d+ pid=\d+ stopped sigtest", 15),
        ("shell ctrl-z bg resumes", "bg\n", r"re:bg: %\d+ sigtest running in background", 15),
        ("shell ctrl-z fg running job", "fg\n", r"re:fg: %\d+ sigtest", 15),
        ("shell ctrl-z stops again", "\x1a",
         r"re:\^Z[\s\S]*\[%\d+\] sigtest stopped \(signal 20\)", 15),
        ("shell ctrl-z fg completes", "fg\n",
         r"re:JOBCHILD: DONE[\s\S]*\[%\d+\] sigtest done, exit code 7", 30),
        # WP2.2: mmap/munmap/mprotect (анонимная и файловая память).
        ("mmap/munmap/mprotect", "mmaptest\n", "MMAPTEST: ALL OK", 15),
        # WP2.2-fix: адреса ядра в mmap/munmap/mprotect отвергаются.
        ("mmap kernel range rejected", None, "kernel range rejected: OK", 1),
        # WP5.3: частичные munmap/mprotect режут VMA; MAP_FIXED заменяет; PROT_NONE.
        ("mmap vma split", None, "vma split: OK", 1),
        ("mmap independent shared files", None, "independent shared file mappings: OK", 1),
        # 15.5 строка 3: псевдофайлы без фиктивных данных, unlink/truncate
        # открытых отображений, SIGBUS за EOF, общая карта потоков.
        ("mmap pseudo ENODEV", None, "pseudo mmap ENODEV: OK", 1),
        ("mmap unlink mapped", None, "unlink mapped keeps object: OK", 1),
        ("mmap truncate SIGBUS regrow", None, "truncate mapped + SIGBUS + regrow: OK", 1),
        ("mmap threads shared map", None, "threads shared map + parallel mmap: OK", 1),
        # WP10.2: mmaptest exec-ит себя: базы mmap без подсказки и стека у
        # двух запусков разные и в своих окнах (проверяет гость, не парсинг).
        ("aslr mmap base", None, "ASLR mmap base different in window: OK", 1),
        ("aslr stack", None, "ASLR stack different in window: OK", 1),
        # WP5.5: куча процесса (alloc) поверх mmap: рост, переиспользование, возврат ядру.
        ("userland heap", "heaptest\n", "HEAPTEST: ALL OK", 15),
        # 15.5 строка 4 (WP5.5/5.6/5.8): RSS/возврат арен и крупных блоков,
        # выравнивание > страницы, параллельное выделение из потоков clone,
        # сигнал на предвыделенном резерве без зависания.
        ("allocator row4", "alloctest\n", "ALLOCTEST: ALL OK", 60),
        ("allocator rss return", None, r"re:large RSS \d+ -> \d+ -> \d+ pages \(16 MiB load returned\): OK", 1),
        ("allocator arena return", None, r"re:arenas \d+ -> \d+ -> \d+ KiB, RSS \d+ -> \d+ -> \d+ pages, returned \+\d+ KiB: OK", 1),
        ("allocator big alignment", None, "alignment 8 KiB..1 MiB alloc/realloc/zeroed: OK", 1),
        ("allocator threads", None, r"re:4 threads x 20000 parallel alloc/free \(done=4, errors=0, sums nonzero=4\): OK", 1),
        ("allocator signal reserve", None, r"re:signal during heap load: handled=\d+ lost=0 reserve_free=16 iterations=\d+: OK", 1),
        # WP6.6: каналы (блокировка без опроса, EOF, EPIPE) и dup2.
        ("pipes and dup2", "pipetest\n", "PIPETEST: ALL OK", 15),
        # 15.5 row15: poll двух сокетов+канала независимо, HUP/POLLOUT,
        # UDP/TCP loopback IPv4 и IPv6.
        ("poll multi-fd and ipv6 loopback", "poll6test\n", "POLL6TEST: ALL OK", 20),
        ("poll second socket wake", None, "poll wakes on second socket only: OK", 1),
        ("poll pipe hup", None, "poll pipe POLLHUP without writers: OK", 1),
        ("udp ipv6 loopback", None, "udp ipv6 loopback: OK", 1),
        ("tcp ipv6 loopback hup", None, "tcp POLLHUP and EOF after peer close: OK", 1),
        # poll(stdin): программа ждёт, смоук печатает строку с клавиатуры.
        ("poll stdin waiting", "poll6test stdin\n", "poll6test: waiting stdin", 15),
        ("poll stdin keyboard wake", "hello-poll\n", "POLL6TEST STDIN: ALL OK", 15),
        # WP11.4: стандартная библиотека userland (env/process/time/directory/io).
        ("userland stdlib", 'export WP114_ENV="stdlib ok"\nstdlibtest\n',
         "STDLIBTEST: ALL OK", 15),
        ("userland stdlib signal status", None, "STDLIBTEST: wait_status signal PASS", 1),
        # WP11.4.2: fs/net/args обёртки того же гостевого stdlibtest.
        ("userland stdlib fs", None, "STDLIBTEST: fs write/read/remove PASS", 1),
        ("userland stdlib net", None, "STDLIBTEST: net addr parse/pack PASS", 1),
        ("userland stdlib args", None, "STDLIBTEST: args flag/value_after PASS", 1),
        # 15.5 строка 8: неблокирующее пожинание детей в общей библиотеке.
        ("userland stdlib try_reap", None,
         "STDLIBTEST: try_reap_any nohang PASS", 1),
        # WP11.7.1: ассемблер qasm внутри гостя собирает hello из
        # /docs/qasm-hello.s в ELF, shell запускает его существующим exec:
        # вывод и код выхода 7 (сумма цикла 1..7 минус 21).
        ("qasm assemble hello", "qasm /docs/qasm-hello.s -o /qasm-hello.elf\n",
         r"re:^qasm: /docs/qasm-hello\.s -> /qasm-hello\.elf \([0-9]+ bytes\)$", 15),
        ("qasm hello output", "/qasm-hello.elf\n", "qasm hello from ring 3", 15),
        ("qasm hello exit code", None, r"re:\[exit code 7\]", 15),
        # Негативы: неизвестная инструкция и неизвестная метка — ошибка
        # с номером строки, выходной ELF не создаётся (shell его не находит).
        ("qasm unknown instruction",
         "write /qasm-bad.s _start:\nappend /qasm-bad.s frobnicate rax\n"
         "qasm /qasm-bad.s -o /qasm-bad.elf\n",
         "qasm: /qasm-bad.s: line 2: unknown instruction 'frobnicate'", 15),
        ("qasm bad elf not created", "/qasm-bad.elf\n",
         "/qasm-bad.elf: command not found", 15),
        ("qasm undefined label",
         "write /qasm-undef.s _start:\nappend /qasm-undef.s jmp nowhere\n"
         "qasm /qasm-undef.s -o /qasm-undef.elf\n",
         "qasm: /qasm-undef.s: line 2: undefined label 'nowhere'", 15),
        ("qasm undef elf not created", "/qasm-undef.elf\n",
         "/qasm-undef.elf: command not found", 15),
        # Уборка за собой: файлы в корне меняют значки рабочего стола
        # и ломают эталонные кадры WP15.12.
        ("qasm cleanup",
         "rm /qasm-hello.elf /qasm-bad.s /qasm-undef.s\nls / | grep qasm\n",
         r"re:\[exit code 1\]", 15),
        # WP11.7.2: hello из двух объектов внутри гостя: qasm -c main и
        # lib, qar собирает архив, qasld подтягивает lib по символу
        # print_hello и линкует ELF, shell запускает его обычным exec.
        ("qobj assemble main", "qasm -c /docs/qasm-main.s -o /qobj-main.qo\n",
         r"re:^qasm: /docs/qasm-main\.s -> /qobj-main\.qo \([0-9]+ bytes\)$", 15),
        ("qobj assemble lib", "qasm -c /docs/qasm-lib.s -o /qobj-lib.qo\n",
         r"re:^qasm: /docs/qasm-lib\.s -> /qobj-lib\.qo \([0-9]+ bytes\)$", 15),
        ("qobj archive lib", "qar -c /qobj-lib.qa /qobj-lib.qo\n",
         r"re:^qar: created /qobj-lib\.qa \(1 member\(s\), [0-9]+ bytes\)$", 15),
        ("qobj link hello", "qasld /qobj-main.qo /qobj-lib.qa -o /qobj-hello.elf\n",
         r"re:^qasld: 2 input\(s\) -> /qobj-hello\.elf \([0-9]+ bytes\)$", 15),
        ("qobj hello output", "/qobj-hello.elf\n",
         "qasm hello from two objects", 15),
        ("qobj hello exit code", None, r"re:\[exit code 7\]", 15),
        # Негативы линкера: дубль глобального символа и отсутствующий
        # символ — ошибки с именами, выходной ELF не создаётся.
        ("qobj duplicate symbol",
         "write /qobj-dup-a.s .globl f\nappend /qobj-dup-a.s f: ret\n"
         "write /qobj-dup-b.s .globl f\nappend /qobj-dup-b.s f: ret\n"
         "qasm -c /qobj-dup-a.s -o /qobj-dup-a.qo\n"
         "qasm -c /qobj-dup-b.s -o /qobj-dup-b.qo\n"
         "qasld /qobj-dup-a.qo /qobj-dup-b.qo -o /qobj-dup.elf\n",
         "qasld: duplicate symbol 'f' in /qobj-dup-b.qo "
         "(already defined in /qobj-dup-a.qo)", 15),
        ("qobj unresolved symbol",
         "write /qobj-undef.s .globl _start\n"
         "append /qobj-undef.s _start: call missing_fn\n"
         "qasm -c /qobj-undef.s -o /qobj-undef.qo\n"
         "qasld /qobj-undef.qo -o /qobj-undef.elf\n",
         "qasld: unresolved symbol 'missing_fn' referenced by /qobj-undef.qo", 15),
        ("qobj unresolved elf not created", "/qobj-undef.elf\n",
         "/qobj-undef.elf: command not found", 15),
        # Уборка за собой: файлы в корне меняют значки рабочего стола
        # и ломают эталонные кадры WP15.12.
        ("qobj cleanup",
         "rm /qobj-main.qo /qobj-lib.qo /qobj-lib.qa /qobj-hello.elf "
         "/qobj-dup-a.s /qobj-dup-b.s /qobj-dup-a.qo /qobj-dup-b.qo "
         "/qobj-undef.s /qobj-undef.qo\nls / | grep qobj\n",
         r"re:\[exit code 1\]", 15),
        # WP11.7.3: мини-компилятор qcc внутри гостя: wc на языке qcc
        # из /docs/qcc-wc.qc компилируется в ассемблер .s, qasm собирает
        # его в ELF, shell запускает результат обычным exec.
        ("qcc compile wc", "qcc /docs/qcc-wc.qc -o /qcc-wc.s\n",
         r"re:^qcc: /docs/qcc-wc\.qc -> /qcc-wc\.s \([0-9]+ bytes\)$", 15),
        ("qcc assemble wc", "qasm /qcc-wc.s -o /qcc-wc.elf\n",
         r"re:^qasm: /qcc-wc\.s -> /qcc-wc\.elf \([0-9]+ bytes\)$", 15),
        ("qcc wc output",
         "write /qcc-in.txt one two three\n"
         "append /qcc-in.txt four five\n"
         "/qcc-wc.elf /qcc-in.txt\n",
         r"re:^2 5 24 /qcc-in\.txt$", 15),
        ("qcc wc usage", "/qcc-wc.elf\n", "usage: wc <file>", 15),
        ("qcc wc usage exit code", None, r"re:\[exit code 2\]", 15),
        # Негативы: синтаксис и типы — ошибка с номером строки,
        # выходной .s не создаётся.
        ("qcc syntax error line",
         "write /qcc-bad.qc i64 main() {\n"
         "append /qcc-bad.qc return 1 +;\n"
         "append /qcc-bad.qc }\n"
         "qcc /qcc-bad.qc -o /qcc-bad-out.s\n",
         "qcc: /qcc-bad.qc: line 2: expected an expression", 15),
        ("qcc bad s not created", "ls / | grep qcc-bad-out\n",
         r"re:\[exit code 1\]", 15),
        ("qcc type error line",
         "write /qcc-type.qc i64 main() {\n"
         "append /qcc-type.qc u8* p = 5;\n"
         "append /qcc-type.qc return 0;\n"
         "append /qcc-type.qc }\n"
         "qcc /qcc-type.qc -o /qcc-type.s\n",
         "qcc: /qcc-type.qc: line 2: type mismatch in initializer: "
         "cannot use i64 as u8*", 15),
        # Уборка за собой: файлы в корне меняют значки рабочего стола
        # и ломают эталонные кадры WP15.12.
        ("qcc cleanup",
         "rm /qcc-wc.s /qcc-wc.elf /qcc-in.txt /qcc-bad.qc /qcc-type.qc\n"
         "ls / | grep qcc\n",
         r"re:\[exit code 1\]", 15),
        # WP11.7.4: инструменты образа внутри гостя. mkimage собирает
        # загрузочный FAT16-образ из компонентов на диске (ядро,
        # BOOTX64.EFI, /bin, /lib) с воспроизводимостью WP16.1 и
        # проверяет его чтением обратно по sha256-манифесту; pack
        # делает неподписанный кандидат WP16.2 (подпись внешняя, ключа
        # выпуска в госте нет), verify отклоняет его по подписи и
        # принимает подписанную фикстуру /relcheck. Загрузка кандидата
        # отдельным QEMU — tools/wp1174_boot_check.py (точечно).
        ("mkimage build candidate",
         "mkimage build / -o /cand.img --size-mib 16 --manifest /cand.manifest\n",
         r"re:^mkimage: built /cand\.img \(FAT16, 16 MiB, [0-9]+ files, [0-9]+ dirs\)$", 180),
        ("mkimage check candidate",
         "mkimage check /cand.img --manifest /cand.manifest\n",
         r"re:^mkimage: check ok /cand\.img \(FAT16, [0-9]+ files, [0-9]+ dirs\)$", 90),
        ("mkimage manifest kernel", "mkimage check /cand.img | grep kernel.elf\n",
         r"re:^[0-9a-f]{64} [0-9]+ /kernel\.elf$", 60),
        # Полный кандидат + пакет на 64-МиБ диске не помещаются рядом
        # с резервом crash.dmp (32 МиБ): кандидат удаляется, пакет
        # собирается из маленького образа с приложением.
        ("mkimage build small",
         "rm /cand.img\n"
         "mkimage build / -o /small.img --size-mib 4 bin/hello.elf\n",
         r"re:^mkimage: built /small\.img \(FAT16, 4 MiB, 1 files, 1 dirs\)$", 90),
        ("mkimage pack unsigned",
         "write /cand.meta key-id=1\n"
         "append /cand.meta sequence=43\n"
         "append /cand.meta version=0.11.7\n"
         "append /cand.meta source-rev=c19d7cb000000000000000000000000000000000\n"
         "append /cand.meta abi-digest=c562434025c5c9a3f29291f3082d9c85e3f6a0f4595e68493459c6f1afaffd3b\n"
         "append /cand.meta base-digest=e5bbc983c38678c0d81a8aa96489d9b78aad3504303f0add152924040b2ffeb7\n"
         "append /cand.meta dep=7:4\n"
         "append /cand.meta dep=19:9\n"
         "mkimage pack /EFI/BOOT/BOOTX64.EFI /bin/hello.elf /small.img "
         "-o /cand.qrp --meta /cand.meta\n",
         "mkimage: signature slot is zero; sign externally, no release key in guest", 180),
        ("mkimage verify unsigned rejected",
         "mkimage verify /cand.qrp /relcheck/signed-good.rtp\n",
         "mkimage: package rejected: Signature", 15),
        ("mkimage verify signed fixture",
         "mkimage verify /relcheck/signed-good.qrp /relcheck/signed-good.rtp\n",
         "mkimage: package accepted sequence 42 version 0.16.2 key 1; not installed", 15),
        ("mkimage geometry rejected",
         "mkimage build / -o /cand-bad.img --size-mib 32 kernel.elf\n",
         "image size 32 MiB unsupported", 15),
        # Уборка за собой: файлы в корне меняют значки рабочего стола
        # и ломают эталонные кадры WP15.12.
        ("mkimage cleanup",
         "rm /small.img /cand.manifest /cand.qrp /cand.meta\nls / | grep cand\n",
         r"re:\[exit code 1\]", 15),
        # WP16.9.1/16.9.2: native-build собирает приложение из
        # исходников на диске цепочкой qcc -> qasm -c -> qasld,
        # запускает результат и упаковывает образ-кандидат через
        # mkimage; битый исходник блокирует упаковку (ни ELF, ни
        # образа), кандидат неподписан и не установлен. Загрузка
        # кандидата отдельным QEMU - tools/wp169_candidate_check.py.
        ("native build run",
         "native-build build /docs/native-hello.qc /docs/native-lib.s "
         "-o /bin/nbapp.elf --run --log /nb.log --report /nb.report\n",
         "native: hello from qcc", 60),
        ("native log chain", "cat /nb.log\n",
         r"re:^native-build: qasld native-hello\.qo native-lib\.qo -> "
         r"/bin/nbapp\.elf \([0-9]+ bytes\)$", 15),
        ("native report unsigned", "cat /nb.report\n",
         "unsigned: yes (no release key in guest; signing is external)", 15),
        ("native asm run exit",
         "native-build build /docs/qasm-hello.s -o /nb-asm.elf "
         "--run --expect-exit 7\n",
         "native-build: run /nb-asm.elf exit 7", 60),
        ("native broken blocks pack",
         "write /nb-bad.qc i64 main() {\n"
         "append /nb-bad.qc return 1 +;\n"
         "append /nb-bad.qc }\n"
         "native-build build /nb-bad.qc -o /bin/nbbad.elf "
         "--pack-image /nbbad.img\n",
         "native-build: /nb-bad.qc: line 2: expected an expression", 60),
        ("native broken no image", "ls / | grep nbbad\n",
         r"re:\[exit code 1\]", 15),
        ("native broken no elf", "ls /bin | grep nbbad\n",
         r"re:\[exit code 1\]", 15),
        ("native candidate image",
         "native-build candidate --app /bin/nbapp.elf -o /nbcand.img "
         "--size-mib 16 --manifest /nbcand.manifest "
         "--report /nbcand.report\n",
         r"re:^native-build: candidate image /nbcand\.img \(16 MiB, "
         r"[0-9]+ files, sha256 [0-9a-f]{64}\)$", 240),
        ("native candidate manifest app",
         "cat /nbcand.manifest\n",
         r"re:^[0-9a-f]{64} [0-9]+ /bin/nbapp\.elf$", 15),
        ("native verify ok",
         "native-build verify /nbcand.img --manifest /nbcand.manifest\n",
         r"re:^native-build: verify ok /nbcand\.img sha256 [0-9a-f]{64}$",
         120),
        ("native verify hash blocked",
         "native-build verify /nbcand.img --expect-sha256 "
         "0000000000000000000000000000000000000000000000000000000000000000\n",
         "native-build: BLOCKED sha256 mismatch for /nbcand.img", 60),
        # Уборка за собой: файлы в корне меняют значки рабочего стола
        # и ломают эталонные кадры WP15.12.
        # Ожидание привязано к эху своей второй команды: голый
        # [exit code 1] совпадает с хвостом native verify (exit 1),
        # напечатанным уже после mark(), и шаг завершается до уборки.
        ("native cleanup",
         "rm /bin/nbapp.elf /nb-asm.elf /nb-bad.qc /nb.log /nb.report "
         "/nbcand.img /nbcand.manifest /nbcand.report\n"
         "ls / | grep nb\n",
         r"re:grep nb[\s\S]{0,200}?\[exit code 1\]", 15),
        # Match exactly one standalone filename, not the serial echo of the command.
        ("shell pipeline", "ls /bin | grep hello\n", r"re:^hello\.elf\r?$", 45),
        ("shell nested pipeline", "ls /bin|grep hello|grep elf\n", r"re:^hello\.elf\r?$", 45),
        ("shell pipeline no match", "ls /bin|grep hello|grep never\n", r"re:\[exit code 1\]", 45),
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
        # WP5.6 clone+futex: раньше threadtest в смоук не входил и аудит
        # 2026-12-29 нашёл его падающим на SMP (гонка в самом тесте).
        ("thread clone futex", "threadtest\n", "THREADTEST: ALL OK", 15),
        # 15.5/2: виртуальная память — рост стека, COW против mprotect,
        # demand в потоке, MAP_FIXED поверх двух VMA, сверка фреймов.
        ("vm 15.5 row2", "vmtest\n", "VMTEST: ALL OK", 20),
        ("vm stack growth", None, "stack grows past 64KiB (deep recursion): OK", 1),
        ("vm cow mprotect isolation", None, "cow+mprotect RW child writes own copy: OK", 1),
        ("vm frames pt pd freed", None, "PT/PD/PDPT freed over 16 cycles: OK", 1),
        ("vm demand cow in thread", None, "demand+COW fault in thread: OK", 1),
        ("mem limit", "memlimit\n", "MEMLIMIT: ALL OK", 15),
        # WP10.6.1: идентичность процесса. Shell — root; uidtest проверяет
        # наследование spawn/fork, сохранение при exec, сброс в 1000 и
        # отказ не-root вернуться (EPERM). Прав на файлы ещё нет.
        ("shell id root", "id\n", r"re:^uid=0\(root\) gid=0\(root\) groups=0\(root\)$", 15),
        ("shell whoami root", "whoami\n", r"re:^root$", 15),
        ("uid/gid identity", "uidtest\n", "UIDTEST: ALL OK", 15),
        # WP10.6.2: права между процессами. Актёр uid 1000 не убивает
        # root и чужого 1001 (EPERM на kill/sigsend/sig=0), не пишет
        # системные настройки, не видит clipboard root, своих потомков
        # убивает; root убивает любого.
        ("process permissions", "permtest\n", "PERMTEST: ALL OK", 15),
        # 15.5 строка 11: актёр uid 1000 не открывает и не удаляет
        # /crash.dmp напрямую (сырая RAM), а не только через dumpcat.
        ("crash dump file denied to non-root", None, "PERMTEST: crash dump file denied to non-root", 5),
        ("negative rights setuid proc", None,
         "PERMTEST: negative rights (setuid/proc) denied", 1),
        # 15.5 строка 18: copy_from/to_user с перехватом #PF — fault-in
        # ленивого и COW-буфера, -EFAULT на плохих указателях, гонка
        # munmap/mmap соседнего потока против копии (не падение ядра).
        ("copy user fault-safe", "copytest\n", "COPYTEST: ALL OK", 20),
        ("copy lazy fault-in", None, "COPYTEST lazy fault-in: OK", 1),
        ("copy cow copy_to", None, "COPYTEST cow copy_to: OK", 1),
        ("copy thread munmap race", None,
         r"re:COPYTEST thread munmap race: OK \(ok=[0-9]+ efault=[0-9]+\)", 1),
        # 15.5 строка 18: W^X (RWX/неизвестный prot — EINVAL, RW не
        # исполняется, RX не пишется) и guard-страница под стеком.
        ("wx mmap mprotect", None, "COPYTEST wx: OK", 1),
        ("stack guard page", None, "COPYTEST guard page: OK", 1),
        ("ps shows uid", "ps\n", r"re:PID\s+PPID\s+UID\s+GID\s+PGID\s+TYPE", 15),
        # WP2.3: загрузка .so, все типы релокаций, RELRO, наследование при fork.
        ("hexdump so", "hexdump /lib/libdemo.so 32\n", "7f 45 4c 46", 10),
        ("hexdump ko", "hexdump /lib/modules/hello.ko 32\n", "7f 45 4c 46", 10),
        # WP11.1.1: libb→liba по DT_NEEDED, конструкторы liba (DT_INIT +
        # INIT_ARRAY = 11) раньше libb, отсутствующая зависимость -ENOENT,
        # цикл -ELOOP; строки идут в порядке вывода dynload.
        ("elf dynamic linking", "dynload\n", "libb_answer() via liba = 42: OK", 15),
        # WP10.2 приёмка: два запуска dynload (exec себя) — разные базы
        # libdemo.so, обе в окне .so; сравнивает сам dynload.
        ("aslr so base", None, "ASLR so base different in window: OK", 5),
        ("dynload ctor order liba before libb", None, "libb ctor saw liba ctors = 11: OK", 5),
        ("dynload missing dependency", None, "load_so(missing dependency) = -2: OK", 5),
        ("dynload dependency cycle", None, "load_so(dependency cycle) = -40: OK", 5),
        # WP11.1.2: libgnu только с DT_GNU_HASH (символ найден и вызван),
        # libgnubad с битой корзиной .gnu.hash — ENOEXEC (-8), не паника.
        ("dynload gnu hash only", None, "gnu_answer() (DT_GNU_HASH only) = 42: OK", 5),
        ("dynload broken gnu hash", None, "load_so(broken GNU hash) = -8: OK", 5),
        # WP11.1.3: libtls initial-exec (шаблон 41/.tbss 0), libtlsuser
        # global-dynamic через __tls_get_addr (своя 7 и чужая TLS_VAL),
        # clone-поток с шаблонов и изоляция родителя, fork COW, битый
        # PT_TLS (filesz > memsz и align не степень двойки) — ENOEXEC.
        ("dynload tls initial-exec", None, "tls_inc() (initial-exec) = 42: OK", 5),
        ("dynload tls global-dynamic", None, "tlsuser_ext_add(1) = 43: OK", 5),
        ("dynload tls clone thread", None, "parent tls_get after clone = 44: OK", 5),
        ("dynload tls fork", None, "fork child: TLS values inherited = 42: OK", 5),
        ("dynload broken pt_tls", None, "load_so(broken PT_TLS align) = -8: OK", 5),
        # 15.5 строка 7: ленивый PLT (первый вызов в потомке — COW GOT и
        # сохранение аргументов, затем первый вызов родителя), слабые
        # символы, режимы lazy/now на отсутствующем сильном символе,
        # IFUNC/IRELATIVE до конструкторов, неподдерживаемый ABI — ENOEXEC,
        # hidden-символ не экспортируется.
        ("dynload lazy plt fork", None, "lazy PLT first call in fork child (args preserved) = 21: OK", 5),
        ("dynload lazy plt parent", None, "lazy_answer() again (filled GOT) = 42: OK", 5),
        ("dynload weak missing", None, "weak missing fn+data pointers are null = 3: OK", 5),
        ("dynload weak override", None, "weak defined yields to strong liba = 42: OK", 5),
        ("dynload bind now missing", None, "load_so(now missing symbol) = -8: OK", 5),
        ("dynload bind lazy missing loads", None, "lazy missing: bind_answer() without missing symbol = 42: OK", 5),
        ("dynload bind lazy missing call faults", None, "lazy missing: parent alive after child fault = 42: OK", 5),
        ("dynload ifunc", None, "ifunc resolver called once per slot = 2: OK", 5),
        ("dynload ifunc before ctor", None, "ifunc resolved before ctor = 42: OK", 5),
        ("dynload unsupported abi", None, "load_so(unsupported ABI execstack) = -8: OK", 5),
        ("dynload hidden symbol", None, "hidden lib cos_twice_add(20, 1) = 42: OK", 5),
        # WP11.1.4: fini при выходе потомка (FINI_ARRAY обратный порядок,
        # рекурсия из DT_FINI — EBUSY), каскад libfinib->libfinia
        # (зависимые раньше зависимостей), refcount живых зависимых,
        # двойная выгрузка/dlsym после выгрузки — EINVAL, повторная
        # загрузка и TLS-выгрузка с чистого листа.
        ("dynload fini at exit", None, "FINI libfinia array2", 5),
        ("dynload fini recurse ebusy", None, "FINI libfinia recurse EBUSY", 5),
        ("dynload exit fini child", None, "exit fini child code = 42: OK", 5),
        ("dynload finib via finia", None, "finib_answer() via finia = 42: OK", 5),
        ("dynload unload held by dependent", None, "unload finia held by finib = 0: OK", 5),
        ("dynload fini order dependent first", None, "FINI libfinib dt_fini", 5),
        ("dynload fini array reverse", None, "FINI libfinia array2", 5),
        ("dynload dlsym after unload", None, "dlsym after unload = -22: OK", 5),
        ("dynload double unload", None, "double unload = -22: OK", 5),
        ("dynload reload after unload", None, "finia ctors after reload = 1: OK", 5),
        ("dynload unload liba held", None, "unload liba held by libb = 0: OK", 5),
        ("dynload tls unload", None, "dlsym TLS_VAL after unload = -3: OK", 5),
        ("dynload tls reload template", None, "tls_get() template after unload reload = 41: OK", 5),
        ("dynload demo reload fresh", None, "cos_inc() fresh after unload reload = 1: OK", 5),
        ("dynload all ok", None, "DYNLOAD: ALL OK", 15),
        # WP11.2.1/WP10.2: PIE (ET_DYN без зависимостей) из shell по
        # случайной базе окна PIE; внутри — exec битого ET_DYN (piebad, битый
        # DT_RELA) обязан дать -ENOEXEC, RELATIVE-таблица/данные и GOT
        # счётчик проверяют релокации главного образа.
        ("pie exec from shell", "pietest\n", "PIETEST: broken ET_DYN exec = -8 OK", 15),
        ("pie loaded in window", None, r"re:^PIETEST: loaded at 0x[0-9a-f]{8}$", 5),
        # WP10.2: pietest exec-ит себя со своим адресом — база второго
        # запуска другая, обе в окне PIE (проверяет гость).
        ("aslr pie base", None, "PIETEST: ASLR base different in window OK", 5),
        ("pie relative data", None, "PIETEST: RELATIVE data OK", 5),
        ("pie got counter", None, "PIETEST: GOT counter OK", 5),
        ("pie all ok", None, "PIETEST: ALL OK", 5),
        # WP11.2.2: PIE с DT_NEEDED libb+liba и PT_INTERP /lib/ld-qah.so из
        # shell; конструкторы liba(11) -> libb(видел 11) -> главный образ
        # (DT_INIT видел 11/1, INIT_ARRAY видел 10) до entry трамплином,
        # импорты JUMP_SLOT/GLOB_DAT/R_X86_64_64; негативы exec внутри:
        # отсутствующая зависимость -ENOEXEC, цикл -ELOOP, процесс жив.
        ("pie deps exec from shell", "piedep\n", "PIEDEP: ctor order liba libb main OK", 15),
        ("pie deps imports", None, "PIEDEP: imports libb_answer=42 liba_value=40 LIBB_DATA=7 OK", 5),
        ("pie deps missing dependency", None, "PIEDEP: missing dependency exec = -8 OK", 5),
        ("pie deps dependency cycle", None, "PIEDEP: dependency cycle exec = -40 OK", 5),
        ("pie deps all ok", None, "PIEDEP: ALL OK", 5),
        # WP11.2.2: piecopy (static-модель) — R_X86_64_COPY данных libb.
        ("pie copy reloc", "piecopy\n", "PIECOPY: COPY LIBB_DATA=7 libb_answer=42 OK", 15),
        ("pie copy all ok", None, "PIECOPY: ALL OK", 5),
        # WP11.1.3: PIE с собственным PT_TLS (local-exec, конструктор видит
        # шаблон) и зависимостью libtls (initial-exec); clone-поток с
        # шаблонов, родитель изолирован.
        ("pie tls exec from shell", "pietls\n", "PIETLS: main local-exec template and ctor OK", 15),
        ("pie tls clone thread", None, "PIETLS: clone thread templates OK", 5),
        ("pie tls all ok", None, "PIETLS: ALL OK", 5),
        # 15.5 строка 7: PIE с ленивым PLT главного образа, IFUNC до
        # конструктора и слабым неопределённым указателем.
        ("pie lazy exec from shell", "pielazy\n", "PIELAZY: ifunc resolved before ctor OK", 15),
        ("pie lazy plt", None, "PIELAZY: lazy PLT liba_value=40 OK", 5),
        ("pie lazy weak missing", None, "PIELAZY: weak missing OK", 5),
        ("pie lazy all ok", None, "PIELAZY: ALL OK", 5),
        # WP3.1: модули ядра — загрузка, импорт экспортов ядра, вызов, выгрузка без утечек.
        ("insmod hello.ko", "insmod /lib/modules/hello.ko\n", "hello.ko: init (kernel symbols", 15),
        # WP15.8: уведомление-капсула при загрузке модуля — строка в журнале + капсула на экране.
        ("notification appears on insmod", None, "notification: lkm: hello loaded", 5),
        # WP10.5: 3 cos_* + __stack_chk_guard/__stack_chk_fail (канарейка модуля).
        ("insmod linked", None, "5 imported symbols, 1 RELRO page(s); dependencies: none", 5),
        # 15.5 строка 10: явный ABI модулей и символизация экспорта тем же
        # снимком, что бэктрейс паники/dumpcat.
        ("modabi", "modabi\n", "module ABI v1: kernel exports: cos_log cos_log_u64 cos_uptime_ms cos_lp_sleeper_wait", 10),
        ("modabi heap profile", None, "module ABI v1: heap profile exports: cos_alloc cos_free", 5),
        ("modsym hello_answer", "modsym hello hello_answer\n", r"re:modsym: hello\.hello_answer at 0x[0-9a-f]+ symbolizes as hello:hello_answer\+0x0;", 10),
        ("modsym offset", None, "hello:hello_answer+0x4", 5),
        ("lsmod", "lsmod\n", "1 module(s)", 10),
        ("modcall", "modcall hello hello_answer\n", "hello.hello_answer() = 42", 10),
        ("modcall count", "modcall hello hello_calls\n", "hello.hello_calls() = 1", 10),
        ("rmmod exit hook", "rmmod hello\n", "hello.ko: exit after calls = 1", 10),
        ("rmmod no leaks", None, "0 frames leaked, slot clear; module frames in use: 0", 5),
        ("insmod unresolved symbol", "insmod /lib/modules/badimport.ko\n", "unresolved symbol 'cos_not_exported'", 10),
        ("insmod rollback", None, "rolled back, module frames in use: 0", 5),
        ("insmod non-module", "insmod /lib/libdemo.so\n", "no cos_module_init export", 10),
        # WP9.4: учёт памяти модуля — утечка видна при rmmod и возвращается;
        # отказ init откатывает выделение; повторная загрузка — тот же слот.
        ("wp94 insmod leakcheck", "insmod /lib/modules/wp94_leakcheck.ko\n", "wp94_leakcheck loaded at 0xffffd00000000000-", 15),
        # WP10.5: импортов 4 = cos_alloc/cos_free + пара __stack_chk_*.
        ("wp94 lsmod heap bytes", "lsmod\n", r"re:^wp94_leakcheck\s+0x[0-9a-f]+-0x[0-9a-f]+\s+\d+\s+\d+\s+4\s+0\s+74\s+-$", 10),
        ("wp94 modcall", "modcall wp94_leakcheck cos_module_call_heap_v1\n", "wp94_leakcheck.cos_module_call_heap_v1() = 63", 10),
        ("wp94 rmmod leaked bytes", "rmmod wp94_leakcheck\n", "lkm: wp94_leakcheck leaked 63 bytes, reclaimed 63 bytes", 10),
        ("wp94 lsmod after rmmod", "lsmod\n", "0 module(s), 0 frames held by modules", 10),
        ("wp94 initfail rollback", "insmod /lib/modules/wp94_initfail.ko\n", "cos_module_init_heap_v1 returned 9; reclaimed 87 requested bytes", 15),
        ("wp94 reload same slot", "insmod /lib/modules/wp94_leakcheck.ko\n", "(slot 0):", 15),
        ("wp94 reloaded heap", "lsmod\n", r"re:^wp94_leakcheck\s+0x[0-9a-f]+-0x[0-9a-f]+\s+\d+\s+\d+\s+4\s+0\s+74\s+-$", 10),
        ("wp94 reloaded modcall", "modcall wp94_leakcheck cos_module_call_heap_v1\n", "wp94_leakcheck.cos_module_call_heap_v1() = 63", 10),
        ("wp94 reloaded rmmod", "rmmod wp94_leakcheck\n", "lkm: wp94_leakcheck leaked 63 bytes, reclaimed 63 bytes", 10),
        # WP9.5: зависимости модулей по DT_NEEDED — без базового отказ с именем,
        # откат init зависимого снимает pin, живой зависимый держит базовый
        # (rmmod -> EBUSY), порядок выгрузки зависимый -> базовый чистый,
        # heap-модуль зависимостью быть не может (контракт WP9.4).
        ("wp95 insmod user without base", "insmod /lib/modules/wp95_user.ko\n", "missing dependency 'wp95_base' (DT_NEEDED wp95_base.ko)", 10),
        ("wp95 insmod base", "insmod /lib/modules/wp95_base.ko\n", "wp95_base.ko: init (exports wp95_answer)", 15),
        ("wp95 journal load base", None, r"re:lkm journal #\d+: load wp95_base deps=\[\]", 5),
        ("wp95 failuser init rollback", "insmod /lib/modules/wp95_failuser.ko\n", "cos_module_init returned 7", 10),
        ("wp95 rollback unpins base", "lsmod\n", r"re:^wp95_base\s+0x[0-9a-f]+-0x[0-9a-f]+\s+\d+\s+\d+\s+1\s+0\s+—\s+-$", 10),
        ("wp95 insmod user", "insmod /lib/modules/wp95_user.ko\n", "wp95_user.ko: init (dependency wp95_base resolved)", 15),
        ("wp95 user resolved base symbol", None, "wp95_user.ko: wp95_answer() = 90", 5),
        ("wp95 insmod user deps", None, "dependencies: wp95_base", 5),
        ("wp95 journal load user deps", None, r"re:lkm journal #\d+: load wp95_user deps=\[wp95_base\]", 5),
        ("wp95 modcall through dependency", "modcall wp95_user wp95_user_answer\n", "wp95_user.wp95_user_answer() = 95", 10),
        ("wp95 lsmod base pinned", "lsmod\n", r"re:^wp95_base\s+0x[0-9a-f]+-0x[0-9a-f]+\s+\d+\s+\d+\s+1\s+1\s+—\s+-$", 10),
        ("wp95 lsmod user deps", None, r"re:^wp95_user\s+0x[0-9a-f]+-0x[0-9a-f]+\s+\d+\s+\d+\s+3\s+0\s+—\s+wp95_base$", 10),
        ("wp95 rmmod base busy", "rmmod wp95_base\n", "device or resource busy (1 user(s): active calls, live patches or dependent modules)", 10),
        ("wp95 rmmod user", "rmmod wp95_user\n", "wp95_user.ko: exit", 10),
        ("wp95 rmmod user unloaded", None, "wp95_user unloaded: freed", 5),
        ("wp95 journal unload user deps", None, r"re:lkm journal #\d+: unload wp95_user deps=\[wp95_base\]", 5),
        ("wp95 rmmod user released deps", None, "released dependencies: wp95_base", 5),
        ("wp95 rmmod base after user", "rmmod wp95_base\n", "wp95_base unloaded: freed", 10),
        ("wp95 frames back to zero", None, "0 frames leaked, slot clear; module frames in use: 0", 5),
        ("wp95 journal unload base", None, r"re:lkm journal #\d+: unload wp95_base deps=\[\]", 5),
        ("wp95 insmod heap base", "insmod /lib/modules/wp94_leakcheck.ko\n", "wp94_leakcheck loaded at", 15),
        ("wp95 heap dependency refused", "insmod /lib/modules/wp95_heapdep.ko\n", "operation not permitted (dependency 'wp94_leakcheck' is a heap module", 10),
        ("wp95 rmmod heap base", "rmmod wp94_leakcheck\n", "lkm: wp94_leakcheck leaked 63 bytes, reclaimed 63 bytes", 10),
        # WP10.4: подпись модулей. warn по умолчанию (неподписанный грузится
        # с предупреждением), enforce отклоняет неподписанный и подменённый,
        # подписанный TEST ONLY ключом грузится; журнал решений; в конце
        # warn возвращается для остальных смоуков.
        ("wp104 modsig status warn", "modsig\n", "modsig: mode=warn trusted_keys=1 config=/lib/modules/module-signing.conf", 10),
        ("wp104 modsig keys test only", "modsig keys\n", "modsig key 104 f94166181cde345b... TEST ONLY", 10),
        ("wp104 unsigned warn allowed", "insmod /lib/modules/hello.ko\n", "hello unsigned key=- mode=warn decision=allow-warn (WARNING: untrusted module loaded)", 15),
        ("wp104 unsigned warn loaded", None, "lkm: hello loaded at", 10),
        ("wp104 warn rmmod", "rmmod hello\n", "hello unloaded: freed", 10),
        ("wp104 mode enforce", "modsig mode enforce\n", "mode warn -> enforce (shell, root)", 10),
        ("wp104 unsigned enforce denied", "insmod /lib/modules/hello.ko\n", "module signature policy (enforce): unsigned", 15),
        ("wp104 enforce rollback", None, "insmod: rolled back, module frames in use: 0", 10),
        ("wp104 signed enforce verified", "insmod /lib/modules/hello_signed.ko\n", "hello_signed valid signature key=104 (TEST ONLY) mode=enforce decision=allow", 15),
        ("wp104 signed enforce loaded", None, "lkm: hello_signed loaded at", 10),
        ("wp104 signed rmmod", "rmmod hello_signed\n", "hello_signed unloaded: freed", 10),
        ("wp104 tampered enforce denied", "insmod /lib/modules/hello_tampered.ko\n", "module signature policy (enforce): sha256 mismatch", 15),
        ("wp104 tampered rollback", None, "insmod: rolled back, module frames in use: 0", 10),
        ("wp104 modsig journal", "modsig journal\n", "hello_tampered sha256 mismatch", 10),
        ("wp104 mode warn restored", "modsig mode warn\n", "mode enforce -> warn (shell, root)", 10),
        # WP3.2: live patching — stop_machine + text_poke (CR0.WP) + cpuid на всех CPU.
        ("livepatch self-test", "livepatch test\n", f"livepatch: self-test OK: lp_demo_answer(20) 41 -> 42 -> 41 on {n} CPU(s)", 15),
        ("livepatch stops all other CPUs", None, f"stop_machine stopped {n - 1} CPU(s)", 1),
        ("livepatch wp restored", None, "CR0.WP restored", 5),
        # WP9.2: неверная сигнатура -> ABI mismatch, код цели не изменён,
        # модуль не закреплён (rmmod проходит сразу).
        ("livepatch bad-sig module", "insmod /lib/modules/lpbad.ko\n", "lpbad.ko: patch with wrong signature", 15),
        ("livepatch bad-sig refused", "livepatch apply lpbad\n", "livepatch: ABI mismatch: kernel::livepatch::lp_demo_answer signature hash", 15),
        ("livepatch bad-sig target unchanged", "mouse\n", "mouse sensitivity: 100%", 10),
        ("livepatch bad-sig demo intact", "livepatch test\n", f"livepatch: self-test OK: lp_demo_answer(20) 41 -> 42 -> 41 on {n} CPU(s)", 15),
        ("livepatch bad-sig no active patches", "livepatch status\n", "livepatch: no active patches", 10),
        ("livepatch bad-sig rmmod unpinned", "rmmod lpbad\n", "lpbad unloaded: freed", 10),
        # WP9.2: цель вне реестра сигнатур -> отказ, не патчим вслепую.
        ("livepatch unknown-target module", "insmod /lib/modules/lpunknown.ko\n", "lpunknown.ko: patch for unregistered target", 15),
        ("livepatch unknown-target refused", "livepatch apply lpunknown\n", "livepatch: ABI mismatch: target kernel::mouse::set_sensitivity is not in the signature registry", 15),
        ("livepatch unknown-target rmmod", "rmmod lpunknown\n", "lpunknown unloaded: freed", 10),
        # WP9.2: чужой build-id (lpstale не штампуется) -> отказ.
        ("livepatch stale-build module", "insmod /lib/modules/lpstale.ko\n", "lpstale.ko: patch for another kernel build", 15),
        ("livepatch stale-build refused", "livepatch apply lpstale\n", "livepatch: ABI mismatch: kernel::livepatch::lp_demo_answer build-id deadbeefdeadbeef != kernel build-id", 15),
        ("livepatch stale-build rmmod", "rmmod lpstale\n", "lpstale unloaded: freed", 10),
        # WP9.2: модуль без .cos_patch для livepatch отклоняется.
        ("livepatch no-metadata module", "insmod /lib/modules/hello.ko\n", "hello.ko: init", 15),
        ("livepatch no-metadata refused", "livepatch apply hello\n", "livepatch: ABI mismatch: module 'hello' has no .cos_patch metadata", 15),
        ("livepatch no-metadata rmmod", "rmmod hello\n", "hello unloaded: freed", 10),
        # WP9.2 основной путь: цели и замены из метаданных, обе записи lpfix.
        ("livepatch hotfix module", "insmod /lib/modules/lpfix.ko\n", "lpfix.ko: hotfix", 15),
        ("livepatch apply from module", "livepatch apply lpfix\n", "lp_demo_answer -> lpfix:lp_demo_answer_v2", 15),
        # WP10.3.4: адрес thunk — в окне ядра при случайном slide, не link-base.
        ("livepatch via thunk", None, r"re:lpfix:lp_demo_answer_v2 \(thunk 0 at 0xffffffff[89a-f][0-9a-f]{7}", 1),
        # WP9.1: цель вне демо-функции; теперь вторая запись метаданных lpfix.
        ("livepatch apply non-demo target", None, "mouse::sensitivity -> lpfix:lp_mouse_sensitivity_v2", 5),
        ("livepatch status", "livepatch status\n", "PATCHED -> lpfix:lp_demo_answer_v2", 10),
        ("livepatch non-demo patched", "mouse\n", "mouse sensitivity: 250%", 10),
        ("livepatch pins module", "rmmod lpfix\n", "active calls, live patches or dependent modules", 10),
        ("livepatch revert", "livepatch revert lp_demo_answer\n", f"entry byte 0x0f on {n} CPU(s)", 15),
        ("livepatch revert non-demo target", "livepatch revert mouse::sensitivity\n", "kernel::mouse::sensitivity reverted", 15),
        ("livepatch non-demo restored", "mouse\n", "mouse sensitivity: 100%", 10),
        ("livepatch unpinned rmmod", "rmmod lpfix\n", "lpfix unloaded: freed", 10),
        # WP9.2: старая форма — валидируемый алиас: чужая пара цель/замена
        # отвергается по метаданным, верная пара применяется как раньше.
        ("livepatch alias module", "insmod /lib/modules/lpfix.ko\n", "lpfix.ko: hotfix", 15),
        ("livepatch alias mismatch refused", "livepatch apply mouse::sensitivity lpfix:lp_demo_answer_v2\n", "livepatch: ABI mismatch: module 'lpfix' metadata has no record kernel::mouse::sensitivity -> lp_demo_answer_v2", 15),
        ("livepatch alias apply", "livepatch apply lp_demo_answer lpfix:lp_demo_answer_v2\n", "lp_demo_answer -> lpfix:lp_demo_answer_v2", 15),
        ("livepatch alias revert", "livepatch revert lp_demo_answer\n", f"entry byte 0x0f on {n} CPU(s)", 15),
        ("livepatch alias rmmod", "rmmod lpfix\n", "lpfix unloaded: freed", 10),
        # WP9.3.1: спящий внутри старой lp_demo_wait; apply переключает
        # новые вызовы на замену (42), разбуженный спящий заканчивает
        # старую версию (41). Фиксация семантики до drain (9.3.3).
        ("livepatch sleeper module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch sleeper spawn blocked", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        # WP9.3.2: диапазон старой цели по kallsyms — спящий в старом
        # теле виден сканером как блокер lp_demo_wait.
        ("livepatch stacks old target sees sleeper", "livepatch stacks lp_demo_wait\n", r"re:livepatch: stacks: 1 task\(s\) inside lp_demo_wait \(pid \d+, block\)", 15),
        ("livepatch sleeper apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch sleeper new call", "livepatch sleep-call\n", "livepatch: new call lp_demo_wait(20) = 42, sleeper still blocked in old code", 15),
        ("livepatch sleeper wake old value", "livepatch sleep-wake\n", "livepatch: sleeper in old lp_demo_wait returned 41, new call 42", 15),
        ("livepatch sleeper revert", "livepatch revert lp_demo_wait\n", f"entry byte 0x0f on {n} CPU(s)", 15),
        ("livepatch sleeper rmmod", "rmmod lpsleep\n", "lpsleep unloaded: freed", 10),
        # WP9.3.2: сканер стеков всех задач. Спящий внутри ЗАМЕНЫ
        # (spawn при применённом патче, замена блокируется через
        # стендовый экспорт) виден как единственный блокер образа
        # модуля; до spawn и после пробуждения блокеров нет, старая
        # цель блокеров не показывает (спящий не в ней).
        ("livepatch stacks module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch stacks empty", "livepatch stacks lpsleep\n", "livepatch: stacks: 0 task(s) inside lpsleep", 15),
        ("livepatch stacks apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch stacks spawn in replacement", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        ("livepatch stacks sees sleeper", "livepatch stacks lpsleep\n", r"re:livepatch: stacks: 1 task\(s\) inside lpsleep \(pid \d+, block\)", 15),
        ("livepatch stacks old target empty", "livepatch stacks lp_demo_wait\n", "livepatch: stacks: 0 task(s) inside lp_demo_wait", 15),
        ("livepatch stacks wake replacement", "livepatch sleep-wake\n", "livepatch: sleeper in replacement returned 42", 15),
        ("livepatch stacks clean after wake", "livepatch stacks lpsleep\n", "livepatch: stacks: 0 task(s) inside lpsleep", 15),
        ("livepatch stacks revert", "livepatch revert lp_demo_wait\n", f"entry byte 0x0f on {n} CPU(s)", 15),
        ("livepatch stacks rmmod", "rmmod lpsleep\n", "lpsleep unloaded: freed", 10),
        # WP9.3.3: приёмка карточки WP9.3 — drain при откате. Спящий
        # внутри замены; revert возвращает NOP, но pin удерживается:
        # rmmod -> EBUSY, status показывает DRAINING с блокером; после
        # пробуждения фоновая задача завершает drain сама (строка в
        # журнале без команды), rmmod проходит чисто.
        ("livepatch drain module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch drain apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch drain spawn in replacement", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        ("livepatch drain revert blocked", "livepatch revert lp_demo_wait\n", r"re:draining, blocked by pid \d+", 15),
        ("livepatch drain rmmod ebusy", "rmmod lpsleep\n", "active calls, live patches or dependent modules", 10),
        ("livepatch drain status", "livepatch status\n", r"re:DRAINING \(was -> lpsleep:lp_demo_wait_v2\).*blocked by pid \d+", 10),
        ("livepatch drain wake replacement", "livepatch sleep-wake\n", "livepatch: sleeper in replacement returned 42", 15),
        ("livepatch drain complete", None, "livepatch: drain complete for lpsleep, module unpinned", 15),
        ("livepatch drain rmmod clean", "rmmod lpsleep\n", r"re:lpsleep unloaded: freed \d+ frames.*0 frames leaked.*module frames in use: 0", 10),
        # WP9.3.4 hardening, случаи 1-3: повторный apply во время drain
        # — EBUSY с причиной и блокером; повторный revert во время
        # drain — EBUSY со статусом; kill задачи-блокера завершает
        # drain сам (фоновая задача), rmmod после этого чистый.
        ("livepatch hard module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch hard apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch hard spawn in replacement", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        ("livepatch hard revert blocked", "livepatch revert lp_demo_wait\n", r"re:draining, blocked by pid \d+", 15),
        ("livepatch hard apply during drain ebusy", "livepatch apply lpsleep\n", r"re:livepatch: apply: device or resource busy \(kernel::livepatch::lp_demo_wait is draining after revert; apply again after drain completes \(blocked by pid \d+\)\)", 15),
        ("livepatch hard revert during drain ebusy", "livepatch revert lp_demo_wait\n", r"re:livepatch: reverted: device or resource busy \(kernel::livepatch::lp_demo_wait is already reverted and draining \(blocked by pid \d+\)\)", 15),
        ("livepatch hard kill blocker", "livepatch sleep-kill\n", r"re:livepatch: sleeper pid \d+ killed inside replacement; zombie stack dead, 0 blocker\(s\) inside lpsleep", 15),
        ("livepatch hard drain complete after kill", None, "livepatch: drain complete for lpsleep, module unpinned", 15),
        ("livepatch hard rmmod clean", "rmmod lpsleep\n", r"re:lpsleep unloaded: freed \d+ frames.*0 frames leaked.*module frames in use: 0", 10),
        # WP9.3.4, случай 4: задача убита внутри замены до revert —
        # зомби с кадром модуля на мёртвом стеке не блокер: скан
        # внутри sleep-kill (зомби ещё не забран оболочкой) и stacks
        # после показывают 0, revert завершает drain мгновенно.
        ("livepatch zombie module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch zombie apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch zombie spawn in replacement", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        ("livepatch zombie kill in replacement", "livepatch sleep-kill\n", r"re:livepatch: sleeper pid \d+ killed inside replacement; zombie stack dead, 0 blocker\(s\) inside lpsleep", 15),
        ("livepatch zombie stacks empty", "livepatch stacks lpsleep\n", "livepatch: stacks: 0 task(s) inside lpsleep", 15),
        ("livepatch zombie revert instant drain", "livepatch revert lp_demo_wait\n", "original 5-byte NOP restored; drain complete, module unpinned", 15),
        ("livepatch zombie rmmod clean", "rmmod lpsleep\n", r"re:lpsleep unloaded: freed \d+ frames.*0 frames leaked.*module frames in use: 0", 10),
        # WP9.3.4, случай 5: спящий в старой функции, apply и revert до
        # его пробуждения — модуля ни на чьём стеке нет, drain
        # мгновенный, rmmod проходит при ещё спящем в старом коде,
        # пробуждённый возвращает старое значение.
        ("livepatch oldsleep module", "insmod /lib/modules/lpsleep.ko\n", "lpsleep.ko: hotfix for lp_demo_wait ready", 15),
        ("livepatch oldsleep spawn in old", "livepatch sleep-spawn\n", r"re:livepatch: sleeper pid \d+ blocked inside lp_demo_wait", 15),
        ("livepatch oldsleep apply", "livepatch apply lpsleep\n", "lp_demo_wait -> lpsleep:lp_demo_wait_v2", 15),
        ("livepatch oldsleep revert instant drain", "livepatch revert lp_demo_wait\n", "original 5-byte NOP restored; drain complete, module unpinned", 15),
        ("livepatch oldsleep rmmod while sleeping", "rmmod lpsleep\n", r"re:lpsleep unloaded: freed \d+ frames.*0 frames leaked.*module frames in use: 0", 10),
        ("livepatch oldsleep wake old value", "livepatch sleep-wake\n", "livepatch: sleeper in old lp_demo_wait returned 41", 15),
        # WP9.7.1: kexec --check валидирует образ без перехода: настоящий
        # /kernel.elf проходит с build-id, текстовый файл и обрезанный
        # образ (фикстура Makefile) получают честный отказ, система
        # продолжает работу (следующие шаги), usage — без аргумента и
        # с неверным флагом.
        ("kexec check kernel ok", "kexec --check /kernel.elf\n",
         r"re:kexec: /kernel\.elf ok, \d+ bytes, entry 0xffffffff8[0-9a-f]+, \d+ page\(s\) image \(\d+ segment\(s\), span 0xffffffff8[0-9a-f]+-0xffffffff8[0-9a-f]+\), [1-9][0-9]* relocations, slide 0x0, build-id [0-9a-f]{16} \(check only, no transition\)", 30),
        ("kexec check text refused", "kexec --check /hello.txt\n",
         "kexec: /hello.txt: refused: bad ELF magic", 15),
        ("kexec check truncated refused", "kexec --check /kernel-trunc.elf\n",
         "kexec: /kernel-trunc.elf: refused: segment outside of file", 15),
        ("kexec usage no args", "kexec\n", "usage: kexec --check <path> | kexec --stage <path>", 10),
        ("kexec usage bad flag", "kexec --bogus /kernel.elf\n", "usage: kexec --check <path> | kexec --stage <path>", 10),
        # WP9.7.2: kexec --stage строит staging перехода (образ, BootInfo,
        # синтезированная карта с LoaderData, таблицы, трамплин) и полностью
        # откатывает его: свободные фреймы до и после равны (backreference),
        # перехода нет, система продолжает работу. Негативы: мусор и
        # отсутствующий файл — отказ без утечки фреймов.
        ("kexec stage kernel ok", "kexec --stage /kernel.elf\n",
         r"re:kexec: staged image phys 0x[0-9a-f]+-0x[0-9a-f]+, slide 0x[0-9a-f]+, bootinfo 0x[0-9a-f]+, memmap \d+ descriptors, tables \d+ page\(s\) pml4 0x[0-9a-f]+, trampoline 0x[0-9a-f]+, bitmap 0x[0-9a-f]+, rolled back, frames free (\d+) -> \1 \(stage only, no transition\)", 60),
        ("kexec stage text refused", "kexec --stage /hello.txt\n",
         r"re:kexec: /hello\.txt: refused: bad ELF magic \(stage rolled back, frames free (\d+) -> \1\)", 15),
        ("kexec stage missing refused", "kexec --stage /no-such-kernel.elf\n",
         r"re:kexec: /no-such-kernel\.elf: no such file or directory \(stage rolled back, frames free (\d+) -> \1\)", 15),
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
        # Реестр 15.5, строка 13: таблица монтирования — корень и два RAM-тома
        # одновременно, разные данные по одному имени, fsck смонтированного,
        # граничное чтение бесконечного источника и безопасное размонтирование.
        ("mounts two ram volumes", "mkdir /mnt /mnt2\nmount ram /mnt\nmount ram /mnt2\nmount\n",
         r"re:/mnt ram fat16 rw[\s\S]*/mnt2 ram fat16 rw", 15),
        ("mounts distinct data",
         "write /mnt/hello.txt ram-one\nwrite /mnt2/hello.txt ram-two\ncat /mnt/hello.txt /mnt2/hello.txt /hello.txt\n",
         r"re:ram-one\s+ram-two\s+Hello from FAT", 15),
        ("mounts fsck mounted", "fsck /mnt\n",
         "fsck: 0 lost cluster(s) freed, 0 cross-link(s) repaired, 0 directory repair(s)", 15),
        ("dev boundary and proc mounts", "ls /dev\ncat /dev/zero\ncat /proc/mounts\n",
         r"re:urandom[\s\S]*cat: /dev/zero: invalid argument[\s\S]*/ root fat rw[\s\S]*/mnt ram fat16 rw", 15),
        ("mounts umount one keeps other", "umount /mnt2\ncat /mnt2/hello.txt\ncat /mnt/hello.txt\n",
         r"re:umount: /mnt2 unmounted \(synced, clean\)[\s\S]*no such file[\s\S]*ram-one", 15),
        ("mounts umount last root intact", "umount /mnt\ncat /mnt/hello.txt\ncat /hello.txt\nrm /mnt /mnt2\n",
         r"re:umount: /mnt unmounted \(synced, clean\)[\s\S]*no such file[\s\S]*Hello from FAT", 15),
        ("ktest mounts", "ktest mounts\n",
         "ktest: mounts OK (root+ram volumes, EBUSY umount, dev/proc bounds, fsck copy lost=3 cross=1 dir=2 reread ok)", 30),
        # WP10.3.4: случайный slide включён (в TCG +rdrand — enabled: yes;
        # на хосте без rdrand/rdseed честно enabled: no source: none);
        # база в окне верхних 2 ГиБ, slide кратен 64 КиБ (младшие 4 hex
        # цифры — нули), база в /proc скрыта.
        ("kaslr shell measurement", "kaslr\n", r"re:kaslr: base 0xffffffff[89a-f][0-9a-f]{7} slide (0x0|0x[0-9a-f]+0000) span \d+ slots \d+ entropy \d+ bits enabled: (yes|no) source: (rdrand|rdseed|none) forced: (yes|no)", 10),
        ("kaslr proc redacted", "cat /proc/kaslr\n", "slide: redacted", 10),
        ("kaslr proc slots", "cat /proc/kaslr\n", "entropy_bits:", 10),
        ("kaslr proc source", "cat /proc/kaslr\n", r"re:enabled: (yes|no)[\s\S]*source: (rdrand|rdseed|none)", 10),
    ] + ([
        ("volume read-only inventory root", 'cat /proc/volumes\n', 'Layout: whole-disk; secondary=none-in-root-view', 10),
        ("volume read-only inventory write refused", 'write /PROC/VOLUMES never-write\n', 'write: /PROC/VOLUMES: operation not permitted', 10),
        ("volume read-only inventory remove refused", 'rm /proc/volumes\n', 'rm: /proc/volumes: operation not permitted', 10),
        ("volume read-only inventory stable", 'cat /proc/volumes\n', 'Layout: whole-disk; secondary=none-in-root-view', 10),
    ] if args.volume_inventory else []) + ([
        # WP16.3 PARTIAL: addressed root route only; not an active A/B slot.
        ("wp163 root observation", 'cat /proc/volumes\n',
         r're:^QAHROOT/1 transport=(ahci|virtio|nvme|ata) address=[0-9a-f]+ unit=\d+ .*data=not-mounted efi=unbound$', 10),
    ] if args.wp163_root_observation else []) + [
        ("ktest all", "ktest all\n", "ktest: 16/16 OK", 45),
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
        # WP10.5: канарейка ring 3 ловит переполнение буфера, процесс
        # завершается с кодом 101, ядро и shell продолжают работу.
        ("user stack smash", "fault smash\n", "stack smashing detected", 15),
        ("user stack smash exit", None, "[exit code 101]", 5),
        # Нагрузка остаётся активной до kill. Периодический вывод портил общий журнал COM1.
        ("background spin", "spin 300 --quiet &\n", "started in background", 15),
        ("ps", "ps\n", "spin", 10),
        # WP8.2: задачи, созданные на BSP без привязки, балансировщик переносит на AP.
        # Дождаться перевода строки: число завершившихся потоков печатается после текста.
        ("demo threads", "demo\n", rf"re:\[thread (?:[A-Z]|[1-9]\d*) pid \d+ cpu [1-9]\d*\][\s\S]*^all demo threads finished: {max(3, n)}\n", 30),
        # Повторный обмен после нагрузки на планировщик.
        ("pipes after migration", "pipetest\n", "PIPETEST: ALL OK", 15),
        ("affinity mask", "affinity\n", "re:affinity: pid \\d+ mask 0x[0-9a-f]+", 10),
        # 15.5 строка 16: userland affinity API (syscall 71) с миграцией,
        # EINVAL/ESRCH/EPERM и маршруты IRQ из /proc/interrupts в ring 3.
        ("irq affinity userland", "irqtest\n", "IRQTEST: ALL OK", 30),
        ("irq proc routes ring3", None, "proc interrupts routes visible (irq 0, msi ahci, cpu totals): OK", 1),
        ("irq affinity migration", None, "set_cpu_affinity cpu1 only migrates task: OK", 1),
        ("irq affinity eperm", None, "affinity inherited by fork, foreign uid EPERM, own ok: OK", 1),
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
        # WP13.4: режим простоя виден в cpuinfo; обе ветки честные —
        # mwait при MONITOR/MWAIT, иначе честный hlt (mwait unsupported).
        ("cpuinfo idle mode", "cpuinfo\n",
         r"re:idle: (mwait \(monitor line [0-9]+B, C1\)|hlt \(mwait unsupported\)) entries mwait=[0-9]+ hlt=[0-9]+", 5),
        # 15.5 строка 17: штатный профиль — 256 слотов без wp86-scale,
        # рядом честный предел адресата внешних IRQ без remapping.
        ("scale cpu slots 256", "cpuinfo\n",
         rf"re:scale: cpu slots 256, apic mode (x2apic|xapic), unremapped irq dest limit 254 \(ioapic/msi 8-bit\), online {n}", 5),
        # WP6.2: многосекторное чтение и завершение команд по прерыванию (без опроса).
        ("disk bench", "diskbench\n", "disk bench: 512 KiB in", 60),
        ("disk irq completion", None, "re:[1-9][0-9]* irq-completed commands", 15),
        # 15.5 row12: матрица накопителя — 1 МиБ файл, FLUSH, холодное сырое
        # чтение мимо кэша FAT, ошибки за концом диска; check удаляет файл.
        ("storage ahci diag", "storage\n",
         r"re:storage: ahci0 port [0-9]+ sectors [1-9][0-9]* cmds [1-9][0-9]* .*max-sectors-per-cmd [1-9][0-9]* flushes [0-9]+ errors [0-9]+ irq-waits [1-9][0-9]*", 15),
        ("storage test ahci", "storage test\n",
         r"re:storage test: ahci 1048576 bytes write\+flush\+read\+cold-raw ok fnv 0x[0-9a-f]+ max-sectors-per-req (3[2-9]|[4-9][0-9]|[0-9]{3,}) irq-waits-delta [1-9][0-9]* flushes-delta [1-9][0-9]* errors-delta 2 out-of-range read/write rejected", 60),
        ("storage check ahci", "storage check\n",
         r"re:storage check: ahci cold-boot file ok fnv 0x[0-9a-f]+", 60),
        ("irq ahci msi on ap", "irq\n", r"re:msi ahci -> apic 1 vector 0x46 cpu 1 handled [1-9]\d*", 10),
        # 15.5 строка 16: переназначение маршрута на BSP и балансировка
        # обратно на AP, оба с проверкой чтением в железе; машинный снимок.
        ("irq retarget ahci to bsp", "irq set ahci 0\n", "re:irq: msi ahci -> apic 0 vector 0x46 cpu 0", 10),
        ("irq balance restores ahci", "irq balance\nirq\n", r"re:msi ahci -> apic 1 vector 0x46 cpu 1 handled [1-9]\d*", 10),
        ("proc interrupts snapshot", "cat /proc/interrupts\n", r"re:^msi ahci 0x46 1 1 [1-9]\d*$", 10),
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

    # WP8.7 дополняет только запрошенную полную матрицу. Обычный прогон без
    # переменной окружения сохраняет исходные фазы и исходные критерии.
    wp87 = None
    if config := os.getenv("QAH_WP87_MATRIX"):
        from wp87_regression import before_smoke
        wp87 = before_smoke(args, config)

    workdir = tempfile.mkdtemp(prefix="cos-test-")
    machine = Machine(args, workdir, local_net=local_net)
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
            if name == "netd waits without spinning":
                # Повторные снимки ps: один снимок ловит пробуждение
                # netd продлением DHCP (см. poll_netd_blocked).
                ok = poll_netd_blocked(machine, timeout)
            else:
                if keys is not None:
                    machine.mark()
                    machine.type(keys)
                ok = machine.wait_for(expect if skip_expect is None else alt_pattern(expect, skip_expect), timeout)
            if name.startswith("slot preview ") and ok:
                shown = machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                exits = re.findall(r"^\[exit code (\d+)\]$", machine.text()[machine.offset:], re.M)
                expected_exits = (["3"] if name == "slot preview capacity shortage" else
                                  [] if name in {"slot preview exact capacity B", "slot preview exact geometry A"}
                                  else ["2"])
                ok = shown and exits == expected_exits
            if name.startswith("stage-ab ") and ok:
                shown = machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                exits = re.findall(r"^\[exit code (\d+)\]$", machine.text()[machine.offset:], re.M)
                expected_exits = (["3"] if name == "stage-ab insufficient space" else
                                  ["2"] if name == "stage-ab wrong digest disarms" else [])
                ok = shown and exits == expected_exits
            if name.startswith("cert inspect ") and ok:
                shown = machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                exits = re.findall(r"^\[exit code (\d+)\]$", machine.text()[machine.offset:], re.M)
                expected_exits = (["2"] if name == "cert inspect invalid validity field" else
                                  [] if name in {"cert inspect exact DNS metadata", "cert inspect one wildcard label"}
                                  else ["3"])
                ok = shown and exits == expected_exits
            if name in {"nslookup", "netdemo udp"}:
                # Запрос обязан дойти до локального ответчика и быть валидным:
                # nslookup — ID ядра 0x434F, netdemo — ID ring 3 0x1234.
                want_id = 0x434F if name == "nslookup" else 0x1234
                if local_net.errors or want_id not in local_net.seen_ids:
                    print(f"local network DNS: seen={local_net.seen_ids} "
                          f"errors={local_net.errors}")
                    ok = False
            if name == "tcp client loss reorder" and ok:
                # Пир обязан увидеть: опции гостя (MSS/WS/SACK-permitted),
                # сегменты не больше его MSS 512, ретрансмиссию потерянного
                # сегмента, SACK гостя по переставленному ответу, точный
                # паттерн и повторный ACK FIN из TIME_WAIT. Re-ACK может
                # прийти чуть позже строки приложения — ждём до 5 с.
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if local_net.tcp.get("timewait_reack"):
                        break
                    time.sleep(0.1)
                tcp = local_net.tcp
                checks = {
                    "guest_mss": tcp.get("guest_mss") == 1460,
                    "guest_wscale": tcp.get("guest_wscale") == 2,
                    "guest_sack_perm": tcp.get("guest_sack_perm") is True,
                    "max_seg<=512": 0 < tcp.get("max_seg", 9999) <= 512,
                    "retransmit_seen": tcp.get("retransmit_seen") is True,
                    "sack_from_guest": tcp.get("sack_from_guest") is True,
                    "pattern_ok": tcp.get("pattern_ok") is True,
                    "timewait_reack": tcp.get("timewait_reack") is True,
                    "no_errors": not local_net.errors,
                }
                if not all(checks.values()):
                    print(f"local network TCP peer: {checks} "
                          f"errors={local_net.errors}")
                    ok = False
            if name == "ipv6 dhcpv6 live ia-na" and ok:
                # Пир обязан увидеть весь живой обмен строки 15: RS гостя,
                # Solicit и Request с предложенным адресом, DAD-пробы обоих
                # адресов (SLAAC EUI-64 и fec0::99). DAD после Reply может
                # прийти чуть позже строки ядра — ждём до 5 с.
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if DHCP6_ADDR in local_net.ipv6["dad"]:
                        break
                    time.sleep(0.1)
                stats = local_net.ipv6
                checks = {
                    "rs>=1": stats["rs"] >= 1,
                    "ra>=1": stats["ra"] >= 1,
                    "solicit>=1": stats["solicit"] >= 1,
                    "request>=1": stats["request"] >= 1,
                    "request_addr_ok": stats["request_addr_ok"] is True,
                    "dad_slaac": any(
                        t[:8] == SLAAC_PREFIX6[:8] and t != DHCP6_ADDR
                        for t in stats["dad"]),
                    "dad_dhcp6": DHCP6_ADDR in stats["dad"],
                    "no_errors": not local_net.errors,
                }
                if not all(checks.values()):
                    print(f"local network RA/DHCPv6: {checks} "
                          f"stats={stats} errors={local_net.errors}")
                    ok = False
            if name == "ipv6 ra repeat keeps dhcpv6" and ok:
                # Пир обязан был отправить повторный RA после Reply:
                # строка ядра выше без него не появилась бы, но счётчик
                # пира доказывает отправку независимо от журнала гостя.
                stats = local_net.ipv6
                checks = {
                    "ra_repeat>=1": stats["ra_repeat"] >= 1,
                    "ra>=2": stats["ra"] >= 2,
                    "request_addr_ok": stats["request_addr_ok"] is True,
                    "no_errors": not local_net.errors,
                }
                if not all(checks.values()):
                    print(f"local network RA repeat: {checks} "
                          f"stats={stats} errors={local_net.errors}")
                    ok = False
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
            if ok and name.startswith(("release preflight ", "release verify ")):
                # Await program completion, not just its printed result; the
                # input command echo cannot stand in for the exact result line.
                ok = machine.wait_for(root_prompt_after("re:^" + re.escape(expect) + "$", at_line_start=True), 5)
                output = machine.text()[machine.offset:]
                exits = re.findall(r"^\[exit code (\d+)\]$", output, re.M)
                ok = ok and exits == ([] if name in {
                    "release preflight matching pin",
                    "release verify selftest",
                    "release verify signed good",
                } else ["1"])
            if ok and name in {"shell pipeline", "shell nested pipeline", "shell pipeline no match"}:
                # Ignore a preceding shell prompt (the previous test may have just finished).
                ok = machine.wait_for(root_prompt_after(expect), 5)
                output = machine.text()[machine.offset:]
                # Срез с mark() может содержать хвост предыдущего шага:
                # native cleanup завершается по [exit code 1], который мог
                # совпасть с выходом native verify, и тогда его собственная
                # команда ещё исполняется при вводе конвейера (флак
                # 2026-12-30: вывод конвейера верный, но в срезе чужой
                # [exit code 1]). Проверяем только вывод после эха своей
                # команды; утверждение о самом конвейере не ослабляется.
                echo = "grep never" if name == "shell pipeline no match" else "grep hello"
                at = output.rfind(echo)
                if at >= 0:
                    output = output[at:]
                names = re.findall(r"^([^\r\n]+\.elf)\r?$", output, re.M)
                if name == "shell pipeline no match":
                    ok = ok and not names and re.findall(r"\[exit code (\d+)\]", output) == ["1"]
                else:
                    ok = ok and names == ["hello.elf"] and "[exit code " not in output
            dt = time.monotonic() - t0
            skip = ok and skip_expect is not None and machine.matches(skip_expect)
            record(name, ok, None, expect, skip=skip, elapsed=dt)
            if not ok:
                # Диагностика флаков: что гость реально напечатал с mark().
                # Без этого serial-лог следующего прогона затирает доказательство.
                tail = machine.text()[machine.offset:][-2000:]
                print(f"--- output since mark for FAIL {name!r} ---\n{tail}\n--- end ---")
            if name == "boot to shell prompt" and not ok:
                break
        if should_run("ctrl-c"):
            # Ctrl+C прерывает процесс переднего плана; затем убиваем фоновый spin.
            machine.mark()
            machine.monitor("sendkey ctrl-c")
            ok = machine.wait_for("^C", 10) and machine.wait_for(ROOT_PROMPT_EXPECT, 10)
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
        # 15.5 строка 8 (WP11.6): ring-3 служба statusd-user штатно под
        # init; убитая служба пожинается init и перезапускается супервизором
        # с новым PID и тем же родителем-init. Раньше это доказывал только
        # opt-in focused-профиль вне штатного make test.
        if should_run("wp116 statusd restart"):
            def ps_rows():
                machine.mark()
                machine.type("ps\n")
                if not machine.wait_for(ROOT_PROMPT_EXPECT, 15):
                    return {}
                rows = {}
                for line in machine.text()[machine.offset:].splitlines():
                    # ps: PID PPID UID GID PGID TYPE STATE CPU% TIME RSS PEAK HOME NAME
                    f = line.split(maxsplit=12)
                    if len(f) == 13 and f[0].isdigit():
                        rows[f[12]] = (int(f[0]), int(f[1]), f[6])
                return rows

            first = None
            for _ in range(10):
                rows = ps_rows()
                if "statusd-user" in rows and "init" in rows:
                    first = (rows["statusd-user"], rows["init"][0])
                    break
                time.sleep(1)
            restarted = reaped_svc = False
            detail = f"first={first}"
            if first:
                (pid1, ppid1, _state), init_pid = first
                machine.mark()
                machine.type(f"kill {pid1}\n")
                killed = machine.wait_for(f"kill: sent to {pid1}", 10)
                reaped_svc = killed and machine.wait_for(
                    rf"re:^wp116-init: reaped init={init_pid} pid={pid1} status=137$",
                    15)
                for _ in range(15):
                    rows = ps_rows()
                    cur = rows.get("statusd-user")
                    if cur and cur[0] != pid1:
                        restarted = cur[1] == init_pid and ppid1 == init_pid
                        detail = f"pid {pid1} -> {cur[0]}, ppid {ppid1} -> {cur[1]}, init {init_pid}"
                        break
                    time.sleep(1)
            record("wp116 statusd restart", bool(reaped_svc and restarted),
                   "ring3", detail)
        # 15.5 строка 17 (WP8.7): простой AP без лишних IRQ. Фоновый spin
        # уже убит выше (в ONLY=smp его и не было); снимаем cpuinfo,
        # ждём окно >=100 BSP-прерываний (~1 с системного тика) и требуем,
        # чтобы таймер каждого AP почти не вырос: периодический AP-тик
        # в простое остановлен, работа будит AP через IPI/IRQ.
        if should_run("idle ap timer quiet"):
            def cpuinfo_snapshot():
                machine.mark()
                machine.type("cpuinfo\n")
                if not machine.wait_for(r"re:^cpu \d+: apic \d+ timer-ap \d+ irqs \d+ ipi \d+ switches \d+$", 15):
                    return None
                machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                return cpuinfo_counters(machine.text()[machine.offset:])
            before = cpuinfo_snapshot()
            after = None
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                time.sleep(0.5)
                after = cpuinfo_snapshot()
                if before is not None and after is not None and after[0] - before[0] >= 100:
                    break
            ok = idle_timer_quiet(before, after)
            print(f"idle ap timer: before={before} after={after}")
            record("idle ap timer quiet", ok, "smp",
                   "AP timer-ap delta <=10 over >=100 BSP interrupts")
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

        # WP12.2: раскладка EN/RU в shell, кириллический файл и чтение обратно.
        cyrillic_shell_smoke(machine, report)

        # 15.5 строка 5: кириллица в окнах Notes/Files, LFN и невалидный
        # UTF-8 из ring 3 (texttest), ls/верхний регистр/rm из shell.
        notes_cyrillic_smoke(machine, report)
        files_cyrillic_frame_smoke(machine, report, focus)
        gui("text: cyrillic LFN, invalid utf8, window text (texttest)",
            "texttest\n", "TEXTTEST: ALL OK", 25)
        invalid_utf8_notes_smoke(machine, report)
        shell_cyrillic_cleanup_smoke(machine, report)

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
        # WP15.10: F5 перечитывает каталог целиком (READDIR_COMPLETE);
        # число записей в логе доказывает обновление списка: probe-файл
        # есть в первом снимке и отсутствует после rm и повторного F5.
        machine.mark()
        machine.type("echo wp1510probe > /wp1510probe.txt\n")
        machine.wait_for(ROOT_PROMPT_EXPECT, 10)
        gui("gui: files window", "files\n", "files: opening /")
        focus(2)

        def files_f5_count():
            machine.mark()
            machine.chord("f5")
            if not machine.wait_for(r"re:files: refreshed / \(\d+ entries\)", 10):
                return None
            found = re.search(r"files: refreshed / \((\d+) entries\)",
                              machine.text()[machine.offset:])
            return int(found.group(1)) if found else None

        entries_with_probe = files_f5_count()
        report("gui: files F5 refresh",
               entries_with_probe is not None and entries_with_probe > 0,
               "files: refreshed / (N entries), N > 0")
        machine.mark()
        machine.type("q")
        report("gui: files quit", machine.wait_for("files: done", 10), "files: done")
        machine.mark()
        machine.type("rm /wp1510probe.txt\n")
        machine.wait_for(ROOT_PROMPT_EXPECT, 10)
        machine.mark()
        machine.type("files\n")
        reopened = machine.wait_for("files: opening /", 20)
        focus(2)
        entries_without_probe = files_f5_count() if reopened else None
        machine.mark()
        machine.type("q")
        quit_again = machine.wait_for("files: done", 10)
        report("gui: files F5 list update",
               entries_with_probe is not None
               and entries_without_probe == entries_with_probe - 1
               and quit_again,
               "F5 count drops by 1 after rm /wp1510probe.txt")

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
                core, notes, close = launcher_notes_mouse_points(machine.text())
                machine.mouse_move(*core)
                machine.mouse_click()
                machine.mouse_move(notes[0] - core[0], notes[1] - core[1])
                machine.mark()
                machine.mouse_click()
                opened = machine.wait_for(notes_ready, 15)
                closed = False
                if opened:
                    machine.mouse_move(close[0] - notes[0], close[1] - notes[1])
                    machine.mark()
                    machine.mouse_click()
                    closed = machine.wait_for("notes: done", 10)
                report(mouse_step, opened and closed, notes_ready + "; notes: done")
            except (OSError, ValueError) as error:
                print(f"WP12.3 HMP: {error}")
                report(mouse_step, False, notes_ready)

        # WP11.6: Paint из меню лаунчера закрывается кнопкой окна; init
        # собирает код, в ps не остаётся ни zombie, ни самого PID.
        paint_step = "wp116 gui: paint from menu reaped, no zombie in ps"
        if selected is not None and "gui" not in selected:
            record(paint_step, True, "gui", "wp116-init reaped paint", skip=True, elapsed=0.0)
        else:
            try:
                core, notes, _close = launcher_notes_mouse_points(machine.text())
                paint_row = (notes[0], notes[1] + 34)
                paint_close = (519, 111)
                # Указатель после Notes стоит на (579, 121).
                machine.mouse_move(core[0] - 579, core[1] - 121)
                machine.mouse_click()
                machine.mouse_move(paint_row[0] - core[0], paint_row[1] - core[1])
                machine.mark()
                machine.mouse_click()
                launched = machine.wait_for(
                    r're:^wp116-gui: launched source=menu pid=([1-9][0-9]*) image="/bin/paint\.elf"$', 15)
                opened = launched and machine.wait_for("paint: drag to draw", 15)
                pid = None
                if opened:
                    found = re.search(
                        r'^wp116-gui: launched source=menu pid=([1-9][0-9]*) image="/bin/paint\.elf"$',
                        machine.text()[machine.offset:], re.M)
                    pid = int(found.group(1)) if found else None
                closed = reaped = absent = False
                if pid is not None:
                    machine.mouse_move(paint_close[0] - paint_row[0], paint_close[1] - paint_row[1])
                    machine.mark()
                    machine.mouse_click()
                    closed = machine.wait_for("paint: done", 10)
                    reaped = closed and machine.wait_for(
                        rf"re:^wp116-init: reaped init=[1-9][0-9]* pid={pid} status=0$", 10)
                    if reaped:
                        machine.mark()
                        machine.type("ps\n")
                        if machine.wait_for(ROOT_PROMPT_EXPECT, 15):
                            rows = machine.text()[machine.offset:]
                            absent = not re.search(rf"^\s*{pid}\s", rows, re.M) \
                                and "zombie" not in rows
                report(paint_step, bool(opened and closed and reaped and absent),
                       "paint menu launch -> close -> init reap -> pid absent from ps")
            except (OSError, ValueError) as error:
                print(f"WP11.6 HMP: {error}")
                report(paint_step, False, "paint menu launch/reap")

        # 15.5 строка 5: клик открывает именно новое окно поверх уже
        # открытого, а его кнопка Close закрывает только его: Files из
        # лаунчера, поверх него Notes из лаунчера, Close Notes — Files
        # жив и закрывается своей кнопкой.
        click_step = "gui: click opens new Notes over Files, close hits only Notes"
        if selected is not None and "gui" not in selected:
            record(click_step, True, "gui", "files survives notes close", skip=True, elapsed=0.0)
        else:
            try:
                core, _notes_row, notes_close = launcher_notes_mouse_points(machine.text())
                files_row = (136, 591)   # wp156: строка Files лаунчера
                notes_row = (136, 523)   # wp156: строка Notes лаунчера
                files_close = (619, 101)  # wp156: Close окна Files
                machine.mouse_move(-1200, -900)  # указатель в (0,0) зажимом
                pos = [0, 0]

                def move(point):
                    machine.mouse_move(point[0] - pos[0], point[1] - pos[1])
                    pos[0], pos[1] = point

                move(core)
                machine.mouse_click()
                move(files_row)
                machine.mark()
                machine.mouse_click()
                files_opened = machine.wait_for(
                    r're:^wp116-gui: launched source=menu pid=[1-9][0-9]* image="/bin/files\.elf"$',
                    15) and machine.wait_for("files: opening /", 15)
                notes_opened = notes_closed = files_survived = files_closed = False
                if files_opened:
                    move(core)
                    machine.mouse_click()
                    move(notes_row)
                    machine.mark()
                    machine.mouse_click()
                    notes_opened = machine.wait_for(
                        r're:^wp116-gui: launched source=menu pid=[1-9][0-9]* image="/bin/notes\.elf"$',
                        15) and machine.wait_for(notes_ready, 15)
                if notes_opened:
                    move(notes_close)
                    machine.mark()
                    machine.mouse_click()
                    notes_closed = machine.wait_for("notes: done", 10)
                    files_survived = "files: done" not in machine.text()[machine.offset:]
                if notes_closed and files_survived:
                    move(files_close)
                    machine.mark()
                    machine.mouse_click()
                    files_closed = machine.wait_for("files: done", 10)
                report(click_step,
                       bool(files_opened and notes_opened and notes_closed
                            and files_survived and files_closed),
                       "launcher Files -> launcher Notes -> Close Notes only -> Close Files")
            except (OSError, ValueError) as error:
                print(f"15.5 row5 click: {error}")
                report(click_step, False, "files survives notes close")

        # WP15.7+WP14.3: часы по центру сверху, Пульт рядом, пункты
        # «Настройки»/«Сведения» кликами мыши; кадры доказывают геометрию.
        if selected is None or "gui" in selected:
            check_wp157_guest(machine, report)
        else:
            for name, marker in WP157_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)

        # WP15.4: окна без теней и яркой рамки; фокус кликом, minimize ->
        # плитка панели, maximize/restore, resize за угол — кликами и кадрами.
        if selected is None or "gui" in selected:
            check_wp154_guest(machine, report)
        else:
            for name, marker in WP154_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)

        # WP15.6: лаунчер — русские подписи кадром, все 4 пункта кликами
        # поверх консоли открывают и закрывают окна, клик мимо и Esc
        # закрывают панель без запуска.
        if selected is None or "gui" in selected:
            check_wp156_guest(machine, report)
        else:
            for name, marker in WP156_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)

        # WP15.12+WP12.1: эталонные кадры стола/Пульта обеих тем с масками
        # часов и значков, отрицательный контроль, глифы echo «Привет».
        check_wp1512_guest(machine, report, record, selected)

        # WP15.5: закрепление файла/папки из меню значков и приложения из
        # лаунчера; хранение и unpin докажет перезапуск гостя ниже.
        if selected is None or "gui" in selected:
            check_wp155_guest(machine, report)
        else:
            for name, marker in WP155_STEPS.items():
                record(name, True, "gui", marker, skip=True, elapsed=0.0)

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
        # 15.5 строка 8: ребёнок Files (notes по Enter) пожинается самим
        # Files, а не остаётся zombie до смерти родителя; затем аудит всего
        # журнала фазы: каждый GUI-запуск из меню (лаунчер/Пульт) пожат init.
        files_step = "row8 gui: files reaps notes child"
        audit_step = "row8 gui: every menu launch reaped by init, no zombie"
        if selected is not None and "gui" not in selected:
            record(files_step, True, "gui", "files: reaped", skip=True, elapsed=0.0)
            record(audit_step, True, "gui", "launched subset of reaped",
                   skip=True, elapsed=0.0)
        else:
            try:
                machine.mark()
                machine.type("mkdir /r8probe\n")
                machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                machine.type("echo row8 > /r8probe/a.txt\n")
                machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                machine.mark()
                machine.type("files /r8probe\n")
                opened_files = machine.wait_for("files: opening /r8probe", 15)
                focus(2)
                machine.mark()
                machine.type("\n")
                opened_notes = opened_files and machine.wait_for(
                    "notes: drag=select", 15)
                # Курсор в угол (зажим краем), затем Close окна Notes
                # (200,100,400x300; кнопка в (579,121), как WP12.3).
                machine.mouse_move(-1200, -900)
                machine.mouse_move(579, 121)
                machine.mark()
                machine.mouse_click()
                closed_notes = opened_notes and machine.wait_for("notes: done", 10)
                reaped_child = closed_notes and machine.wait_for(
                    r"re:^files: reaped pid=[1-9][0-9]* status=0$", 10)
                # Close окна Files (160,80,480x420; кнопка в (619,101)).
                machine.mouse_move(-1200, -900)
                machine.mouse_move(619, 101)
                machine.mark()
                machine.mouse_click()
                closed_files = machine.wait_for("files: done", 10)
                report(files_step,
                       bool(opened_notes and reaped_child and closed_files),
                       "files Enter -> notes -> close -> files: reaped -> files: done")
                machine.type("rm /r8probe/a.txt\n")
                machine.wait_for(ROOT_PROMPT_EXPECT, 10)
                machine.type("rm /r8probe\n")
                machine.wait_for(ROOT_PROMPT_EXPECT, 10)
            except (OSError, ValueError) as error:
                print(f"row8 files HMP: {error}")
                report(files_step, False, "files reaps notes child")
            # Аудит журнала: все запуски меню этой фазы пожати init, все
            # пять GUI-приложений встречались, в ps нет zombie, а
            # перезапущенная служба statusd-user жива.
            text = machine.text()
            launched = re.findall(
                r'^wp116-gui: launched source=(?:menu|icon|pin) '
                r'pid=([1-9][0-9]*) image="(/bin/[a-z]+\.elf)"$', text, re.M)
            reaped = set(re.findall(
                r"^wp116-init: reaped init=[1-9][0-9]* pid=([1-9][0-9]*) status=",
                text, re.M))
            images = {image for _pid, image in launched}
            machine.mark()
            machine.type("ps\n")
            ps_ok = machine.wait_for(ROOT_PROMPT_EXPECT, 15)
            rows = machine.text()[machine.offset:] if ps_ok else ""
            audit_ok = (
                len(launched) >= 8
                and all(pid in reaped for pid, _image in launched)
                and {"/bin/notes.elf", "/bin/paint.elf", "/bin/files.elf",
                     "/bin/sysinfo.elf", "/bin/settings.elf"} <= images
                and "zombie" not in rows
                and "statusd-user" in rows)
            report(audit_step, audit_ok,
                   f"launched={len(launched)} images={sorted(images)} "
                   f"reaped={len(reaped)} zombie={'zombie' in rows}")
    finally:
        machine.stop()
        local_net.stop()
        try:
            with open(machine.log_path, "rb") as src, open(args.keep_log, "wb") as dst:
                dst.write(src.read())
            print(f"serial log: {args.keep_log}")
        except OSError:
            pass
    if re.search(r"KERNEL PANIC|CPU EXCEPTION|nested kernel panic", machine.text()):
        record("kernel panic or kernel-mode exception in the log", False, "boot")
    record_init_ready(machine, "main", "boot")

    # WP15.5: перезапуск гостя на том же образе — закрепления пережили,
    # клики запускают, unpin убирает плитки и очищает хранилище.
    check_wp155_restart(args, Machine, record, selected)

    # ============ WP3.3: crash dump через перезагрузки ============
    # Тот же образ загружается ещё трижды: паника пишет дамп сырыми секторами
    # (B), следующая загрузка читает его dumpcat и роняет ядро исключением (C),
    # третья проверяет дамп исключения и очищает его (D). Свой журнал у каждой фазы.
    fatal = re.compile(r"^ ?(?:KERNEL PANIC|CPU EXCEPTION|\*\*\* nested kernel panic)", re.M)
    marker_phys = {}

    def crash_phase(label, script, expect_fatal):
        log_keep = args.keep_log.replace(".log", f"-{label}.log")
        m = Machine(args, tempfile.mkdtemp(prefix=f"cos-{label}-"))
        try:
            steps_all = [(f"{label}: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90)] + script
            for name, keys, expect, timeout in steps_all:
                if keys is not None and "{marker_phys}" in keys:
                    keys = keys.replace("{marker_phys}", marker_phys.get("phys", "0x0"))
                if keys == "crash panic\n":
                    time.sleep(2)
                if keys is not None:
                    if name == "external NMI: kernel stays live":
                        m.monitor("nmi")
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "crashdump", expect)
                if name == "crash marker: heap page armed":
                    found = re.search(r"crash marker: heap page phys (0x[0-9a-f]+) magic QAH-WP98-MARKER",
                                      m.text()[m.offset:])
                    if found:
                        marker_phys["phys"] = found[1]
                    record("crash marker: phys captured", bool(found), "crashdump")
                if name == "dumpcat: panic time":
                    stamps = re.search(r"booted ([0-9 :-]{19}) \(RTC\).*\n\s*crash time: ([0-9 :-]{19}) \(RTC\)",
                                       m.text()[m.offset:])
                    record("dumpcat: later than boot", bool(stamps and stamps[2] > stamps[1]), "crashdump")
                if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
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
        record_init_ready(m, label, "crashdump")

    def storage_cold_phase(disk, label):
        """15.5 row12: холодная перезагрузка того же образа: файл storage
        test обязан читаться целиком (FLUSH реально сохранил данные)."""
        m = Machine(args, tempfile.mkdtemp(prefix=f"cos-{label}-cold-"), disk=disk)
        try:
            steps = [
                (f"{label} cold: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                (f"{label} cold: storage check", "storage check\n",
                 rf"re:storage check: {disk} cold-boot file ok fnv 0x[0-9a-f]+", 60),
                (f"{label} cold: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, label, expect)
                if not ok and keys is None:
                    break
        finally:
            m.stop()
        if fatal.search(m.text()):
            record(f"{label} cold: unexpected kernel panic or exception", False, label)

    def virtio_phase():
        """WP6.3: отдельный запуск QEMU с -device virtio-blk-pci вместо AHCI."""
        log_keep = args.keep_log.replace(".log", "-virtio.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-virtio-"), disk="virtio")
        try:
            steps_v = [
                ("virtio: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("virtio: controller", None, "virtio-blk: IO", 10),
                ("virtio: volume", None, "Storage: virtio0", 10),
                ("virtio: ls /", "ls /\n", "readme.txt", 15),
                ("virtio: read file", "cat /hello.txt\n", "Hello from FAT", 15),
                ("virtio: sync device", "write /bvirtio.txt wp161-virtio-bytes\nsync\n", "sync: done (device flush)", 15),
                ("virtio: synced bytes", "cat /bvirtio.txt\n", r"re:^wp161-virtio-bytes$", 15),
                # 15.5 row12: матрица + диагностика; файл переживает shutdown,
                # вторая загрузка ниже проверяет его холодно (storage check).
                ("virtio: storage diag", "storage\n",
                 r"re:storage: virtio0 legacy queue [1-9][0-9]* sectors [1-9][0-9]* reqs [1-9][0-9]* .*flush-feature true irq (msi-x|polling) host-features 0x[0-9a-f]+", 15),
                ("virtio: storage test 1MiB", "storage test\n",
                 r"re:storage test: virtio 1048576 bytes write\+flush\+read\+cold-raw ok fnv 0x[0-9a-f]+ max-sectors-per-req (3[2-9]|[4-9][0-9]|[0-9]{3,}) irq-waits-delta [0-9]+ flushes-delta [1-9][0-9]* errors-delta 2 out-of-range read/write rejected", 60),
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
                if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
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
        record_init_ready(m, "virtio", "virtio")
        storage_cold_phase("virtio", "virtio")

    def nvme_phase():
        """WP6.4: отдельный запуск QEMU с -device nvme вместо AHCI."""
        log_keep = args.keep_log.replace(".log", "-nvme.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-nvme-"), disk="nvme")
        try:
            steps_n = [
                ("nvme: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("nvme: controller", None, "nvme: BAR", 10),
                ("nvme: volume", None, "Storage: nvme0", 10),
                ("nvme: ls /", "ls /\n", "readme.txt", 15),
                ("nvme: read file", "cat /hello.txt\n", "Hello from FAT", 15),
                ("nvme: sync device", "write /bnvme.txt wp161-nvme-bytes\nsync\n", "sync: done (device flush)", 15),
                ("nvme: synced bytes", "cat /bnvme.txt\n", r"re:^wp161-nvme-bytes$", 15),
                ("nvme: storage diag", "storage\n",
                 r"re:storage: nvme0 ns1 sectors [1-9][0-9]* cmds [1-9][0-9]* .*irq (msi-x|polling) model '[^']+' serial '[^']*' fw '[^']*' vid 0x[0-9a-f]+ mdts [0-9]+ oacs 0x[0-9a-f]+ sqes 0x[0-9a-f]+ cqes 0x[0-9a-f]+ namespaces [1-9][0-9]* ns1-capacity [1-9][0-9]*", 15),
                ("nvme: storage test 1MiB", "storage test\n",
                 r"re:storage test: nvme 1048576 bytes write\+flush\+read\+cold-raw ok fnv 0x[0-9a-f]+ max-sectors-per-req (1[6-9]|[2-9][0-9]|[0-9]{3,}) irq-waits-delta [1-9][0-9]* flushes-delta [1-9][0-9]* errors-delta 2 out-of-range read/write rejected", 60),
                ("nvme: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps_n:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "nvme", expect)
                if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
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
        record_init_ready(m, "nvme", "nvme")
        storage_cold_phase("nvme", "nvme")

    def usb_phase():
        """WP13.2.1: qemu-xhci + usb-kbd, затем qemu-xhci без клавиатуры.

        Приёмка подэтапа: контроллер найден по PCI, поднят (halt/reset/
        кольца/старт), No-Op команда завершилась событием из кольца,
        порт с usb-kbd виден connected, устройство перечислено, ввод
        с USB-клавиатуры работает (13.2.3: sendkey QEMU при живом
        usb-kbd идёт в него, а не в PS/2). Shell `usb` без устройства
        проверяется второй загрузкой с одним контроллером.
        """
        ctrl = (r"re:xhci: [0-9a-f]{4}:[0-9a-f]{4} BAR 0x[0-9a-f]+ version "
                r"[0-9]+\.[0-9a-f]{2} slots [1-9][0-9]*/[1-9][0-9]* ports "
                r"[1-9][0-9]* intrs [1-9][0-9]* ctx (32|64)B, running, NoOp OK")
        boots = [
            ("usb", True, [
                ("usb: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb: xhci controller running, noop ok", None, ctrl, 10),
                ("usb: kbd port connected at boot", None,
                 r"re:xhci: port [1-9][0-9]* connected speed=(full|low|high|super)", 10),
                # WP13.2.2: перечисление — слот, VID:PID, EP0, конфигурация.
                ("usb: device enumerated", None,
                 r"re:xhci: device slot [1-9][0-9]* port [1-9][0-9]* speed=(full|low|high|super) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} usb=[0-9]+\.[0-9a-f]{2} class=[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{2} ep0=[0-9]+ config=[1-9][0-9]* interfaces=[1-9][0-9]*", 10),
                ("usb: hid boot keyboard found", None,
                 r"re:xhci: hid boot keyboard interface [0-9]+ ep 0x8[0-9a-f] maxpacket=[0-9]+ interval=[0-9]+ active", 10),
                ("usb: usbkbd task started", None, "usbkbd started (pid", 10),
                # WP13.2.3: sendkey QEMU при живом usb-kbd идёт в него, а не
                # в PS/2 (проверено негативом 13.2.1: shell молчал), поэтому
                # исполненная команда доказывает ввод именно через USB HID.
                ("usb: hid echo typed via usb-kbd", "echo usb-hid-ok\n",
                 r"re:^usb-hid-ok$", 20),
                ("usb: hid shift typed via usb-kbd", "echo USB-HID-OK\n",
                 r"re:^USB-HID-OK$", 20),
                ("usb: hid shell status reports", "usb\n",
                 r"re:usb: hid boot keyboard interface [0-9]+ ep 0x8[0-9a-f] maxpacket=[0-9]+ interval=[0-9]+ active reports=[1-9][0-9]*", 20),
            ]),
            ("usb-xhci", "xhci", [
                ("usb-xhci: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb-xhci: controller running, noop ok", None, ctrl, 10),
                ("usb-xhci: no ports connected", None,
                 "xhci: ports: none connected", 10),
                ("usb-xhci: shell status", "usb\n",
                 r"re:usb: xHCI [0-9a-f]{4}:[0-9a-f]{4} version .* running noop=ok events=[1-9][0-9]*", 15),
                ("usb-xhci: shell zero connected, pending honest", None,
                 r"re:usb: 0 of [1-9][0-9]* ports connected; 0 device\(s\) enumerated; hotplug attach=0 detach=0", 10),
                ("usb-xhci: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
            # WP13.2.4: сменный образ FAT16 с известным файлом на
            # usb-storage; гость читает его по BOT/SCSI READ(10)
            # (usb ls/cat), основной диск остаётся смонтированным.
            ("usb-storage", "storage", [
                ("usb-storage: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb-storage: xhci controller running, noop ok", None, ctrl, 10),
                ("usb-storage: device enumerated", None,
                 r"re:xhci: device slot [1-9][0-9]* port [1-9][0-9]* speed=(full|low|high|super) vid:pid=[0-9a-f]{4}:[0-9a-f]{4}", 10),
                ("usb-storage: BOT active with capacity", None,
                 r"re:xhci: mass storage BOT interface [0-9]+ ep-in 0x8[0-9a-f] ep-out 0x0[0-9a-f] maxpacket=[0-9]+/[0-9]+ active .* blocks=[1-9][0-9]* block-size=512 read-only", 10),
                ("usb-storage: usb ls lists known file", "usb ls\n",
                 r"re:usb: USBHELLO\.TXT 24", 20),
                ("usb-storage: usb cat reads known content",
                 "usb cat /USBHELLO.TXT\n", r"re:^usb-storage-ok WP13\.2\.4$", 20),
                ("usb-storage: shell status counts reads", "usb\n",
                 r"re:usb: mass storage BOT interface [0-9]+ ep-in 0x8[0-9a-f] ep-out 0x0[0-9a-f] active .* blocks=[1-9][0-9]* block-size=512 reads=[1-9][0-9]* read-only", 20),
                ("usb-storage: main disk untouched", "df\n",
                 r"re:FAT(16|32) 'COSDISK':", 20),
                ("usb-storage: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
            # WP13.2.5: HID и mass storage одновременно на разных портах
            # с загрузки; команды печатаются через usb-kbd (sendkey идёт
            # в него), файл читается с usb-storage по BOT.
            ("usb-multi", "multi", [
                ("usb-multi: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb-multi: xhci controller running, noop ok", None, ctrl, 10),
                ("usb-multi: hid active", None,
                 r"re:xhci: hid boot keyboard interface [0-9]+ ep 0x8[0-9a-f] maxpacket=[0-9]+ interval=[0-9]+ active", 10),
                ("usb-multi: BOT active", None,
                 r"re:xhci: mass storage BOT interface [0-9]+ ep-in 0x8[0-9a-f] ep-out 0x0[0-9a-f] maxpacket=[0-9]+/[0-9]+ active .* blocks=[1-9][0-9]* block-size=512 read-only", 10),
                ("usb-multi: two devices enumerated", "usb\n",
                 r"re:usb: 2 of [1-9][0-9]* ports connected; 2 device\(s\) enumerated; hotplug attach=0 detach=0", 20),
                ("usb-multi: cat via usb-kbd typed command", "usb cat /USBHELLO.TXT\n",
                 r"re:^usb-storage-ok WP13\.2\.4$", 20),
                ("usb-multi: echo via usb-kbd still works", "echo multi-ok\n",
                 r"re:^multi-ok$", 20),
                ("usb-multi: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
            # WP13.2.5: hotplug через QEMU monitor. Загрузка только с
            # контроллером (PS/2), затем device_add usb-kbd (sendkey
            # уходит в него), device_add usb-storage рядом с клавиатурой,
            # device_del обоих без паники, повторное подключение kbd.
            ("usb-hotplug", "hotplug", [
                ("usb-hotplug: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb-hotplug: xhci controller running, noop ok", None, ctrl, 10),
                ("usb-hotplug: no ports at boot", None,
                 "xhci: ports: none connected", 10),
                ("usb-hotplug: monitor add kbd", "monitor:device_add usb-kbd,bus=xhci.0,id=hotkbd",
                 r"re:xhci: hotplug attach port [1-9][0-9]* slot [1-9][0-9]* speed=(full|low|high|super) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} class=[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{2} hid active", 20),
                ("usb-hotplug: echo typed via hotplugged kbd", "echo hotplug-kbd-ok\n",
                 r"re:^hotplug-kbd-ok$", 20),
                ("usb-hotplug: monitor add storage", "monitor:device_add usb-storage,bus=xhci.0,drive=usbstick,id=hotstick,removable=true",
                 r"re:xhci: hotplug attach port [1-9][0-9]* slot [1-9][0-9]* speed=(full|low|high|super) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} class=[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{2} mass storage active", 20),
                ("usb-hotplug: two devices after adds", "usb\n",
                 r"re:usb: 2 of [1-9][0-9]* ports connected; 2 device\(s\) enumerated; hotplug attach=2 detach=0", 20),
                ("usb-hotplug: cat hotplugged storage", "usb cat /USBHELLO.TXT\n",
                 r"re:^usb-storage-ok WP13\.2\.4$", 20),
                ("usb-hotplug: monitor del storage", "monitor:device_del hotstick",
                 r"re:xhci: hotplug detach port [1-9][0-9]* slot [1-9][0-9]* vid:pid=[0-9a-f]{4}:[0-9a-f]{4} slot disabled", 20),
                ("usb-hotplug: storage gone honestly", "usb ls\n",
                 "usb: no active mass storage device", 20),
                ("usb-hotplug: kbd survives storage detach", "echo after-detach-ok\n",
                 r"re:^after-detach-ok$", 20),
                ("usb-hotplug: monitor del kbd", "monitor:device_del hotkbd",
                 r"re:xhci: hotplug detach port [1-9][0-9]* slot [1-9][0-9]* vid:pid=[0-9a-f]{4}:[0-9a-f]{4} slot disabled", 20),
                ("usb-hotplug: ps2 back after kbd detach", "echo ps2-back-ok\n",
                 r"re:^ps2-back-ok$", 20),
                ("usb-hotplug: monitor re-add kbd", "monitor:device_add usb-kbd,bus=xhci.0,id=hotkbd2",
                 r"re:xhci: hotplug attach port [1-9][0-9]* slot [1-9][0-9]* .* hid active", 20),
                ("usb-hotplug: echo via reattached kbd", "echo reattached-ok\n",
                 r"re:^reattached-ok$", 20),
                ("usb-hotplug: monitor del reattached kbd", "monitor:device_del hotkbd2",
                 r"re:xhci: hotplug detach port [1-9][0-9]* slot [1-9][0-9]* vid:pid=[0-9a-f]{4}:[0-9a-f]{4} slot disabled", 20),
                ("usb-hotplug: counters final", "usb\n",
                 r"re:usb: 0 of [1-9][0-9]* ports connected; 0 device\(s\) enumerated; hotplug attach=3 detach=3 irq=msi(-x)? irqs=[1-9][0-9]*", 20),
                ("usb-hotplug: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
            # WP13.2.6: хаб на root-порту, за ним клавиатура и storage.
            # Ввод идёт через usb-kbd за хабом (sendkey уводит в него),
            # файл читается с usb-storage за хабом; hotplug downstream
            # через monitor: device_del/add клавиатуры за хабом.
            ("usb-hub", "hub", [
                ("usb-hub: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("usb-hub: xhci controller running, noop ok", None, ctrl, 10),
                ("usb-hub: hub enumerated on root port", None,
                 r"re:xhci: device slot [1-9][0-9]* port [1-9][0-9]* speed=(full|high) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} usb=[0-9]+\.[0-9a-f]{2} class=09/[0-9a-f]{2}/[0-9a-f]{2} .* route=0x0 parent-slot=0 hub-port=0", 10),
                ("usb-hub: hub active with downstream", None,
                 r"re:xhci: hub interface [0-9]+ ports=[1-9][0-9]* ep 0x8[0-9a-f] active downstream=2", 10),
                ("usb-hub: kbd downstream enumerated", None,
                 r"re:xhci: downstream attach root-port [1-9][0-9]* hub-slot [1-9][0-9]* hub-port 1 slot [1-9][0-9]* speed=(full|low|high) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} class=[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{2} route=0x1 hid active", 10),
                ("usb-hub: storage downstream enumerated", None,
                 r"re:xhci: downstream attach root-port [1-9][0-9]* hub-slot [1-9][0-9]* hub-port 2 slot [1-9][0-9]* speed=(full|low|high) vid:pid=[0-9a-f]{4}:[0-9a-f]{4} class=[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{2} route=0x2 mass storage active", 10),
                ("usb-hub: echo typed via kbd behind hub", "echo hub-kbd-ok\n",
                 r"re:^hub-kbd-ok$", 20),
                ("usb-hub: cat storage behind hub", "usb cat /USBHELLO.TXT\n",
                 r"re:^usb-storage-ok WP13\.2\.4$", 20),
                ("usb-hub: shell counts hub tree", "usb\n",
                 r"re:usb: 1 of [1-9][0-9]* ports connected; 3 device\(s\) enumerated; hotplug attach=0 detach=0", 20),
                ("usb-hub: shell hub line", None,
                 r"re:usb: hub ports=[1-9][0-9]* active downstream=2", 10),
                ("usb-hub: monitor del kbd behind hub", "monitor:device_del hubkbd",
                 r"re:xhci: hotplug detach port [1-9][0-9]* slot [1-9][0-9]* vid:pid=[0-9a-f]{4}:[0-9a-f]{4} slot disabled route=0x1 parent-slot=[1-9][0-9]* hub-port=1", 20),
                ("usb-hub: storage survives kbd detach", "usb cat /USBHELLO.TXT\n",
                 r"re:^usb-storage-ok WP13\.2\.4$", 20),
                ("usb-hub: monitor re-add kbd behind hub", "monitor:device_add usb-kbd,bus=xhci.0,port=1.1,id=hubkbd2",
                 r"re:xhci: downstream attach root-port [1-9][0-9]* hub-slot [1-9][0-9]* hub-port 1 slot [1-9][0-9]* .* route=0x1 hid active", 20),
                ("usb-hub: echo via reattached hub kbd", "echo hub-reattached-ok\n",
                 r"re:^hub-reattached-ok$", 20),
                ("usb-hub: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
        ]
        # WP13.2.4: образ сменного носителя собирается хостом: FAT16,
        # один файл с известным содержимым (24 байта) через mkimage.
        stick_dir = tempfile.mkdtemp(prefix="cos-usbstick-")
        stick_img = os.path.join(stick_dir, "usbstick.img")
        stick_root = os.path.join(stick_dir, "root")
        os.mkdir(stick_root)
        with open(os.path.join(stick_root, "USBHELLO.TXT"), "w") as f:
            f.write("usb-storage-ok WP13.2.4\n")
        subprocess.run(["mkfs.fat", "-F", "16", "-n", "USBSTICK", "-C", stick_img, "16384"],
                       check=True, stdout=subprocess.DEVNULL)
        repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        mkimage = None
        for cand in sorted(os.listdir(os.path.join(repo, "target"))):
            # WP11.7.4: гостевой /bin/mkimage.elf собирается в
            # target/x86_64-unknown-none/release/mkimage и не является
            # хостовым инструментом; брать только хостовый mkimage.
            if cand == "x86_64-unknown-none":
                continue
            path = os.path.join(repo, "target", cand, "release", "mkimage")
            if os.path.isfile(path) and os.access(path, os.X_OK):
                mkimage = path
        if mkimage is None:
            record("usb-storage: mkimage tool available", False, "usb")
            return
        subprocess.run([mkimage, "put", stick_img, stick_root],
                       check=True, stdout=subprocess.DEVNULL)
        for label, usb, steps_u in boots:
            log_keep = args.keep_log.replace(".log", f"-{label}.log")
            m = Machine(args, tempfile.mkdtemp(prefix=f"cos-{label}-"), usb=usb,
                        usb_image=stick_img if usb in ("storage", "multi", "hotplug", "hub") else None)
            try:
                for name, keys, expect, timeout in steps_u:
                    if keys is not None:
                        m.mark()
                        # WP13.2.5: шаг monitor: — команда QEMU monitor
                        # (device_add/device_del), а не ввод в shell.
                        if keys.startswith("monitor:"):
                            m.monitor(keys[len("monitor:"):])
                        else:
                            m.type(keys)
                    ok = m.wait_for(expect, timeout)
                    record(name, ok, "usb", expect)
                    if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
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
                record(f"{label}: unexpected kernel panic or exception", False, "usb")
            record_init_ready(m, label, "usb")

    def acpi_phase():
        """WP13.3: AML namespace из DSDT/SSDT, _S5/_PTS, shutdown через AML.

        Приёмка 13.3.1: namespace разобран (объекты/методы > 0), _S5_
        взят из namespace, shutdown завершает QEMU сам (процесс выходит
        без monitor quit), а не только печатает Powering off.
        """
        log_keep = args.keep_log.replace(".log", "-acpi.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-acpi-"))
        try:
            steps_a = [
                ("acpi: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("acpi: aml namespace parsed at boot", None,
                 r"re:ACPI rev [0-9]+: .* S5 found, AML [1-9][0-9]* objects/[1-9][0-9]* methods, _PTS (method|missing), parse errors 0", 10),
                ("acpi: SCI enabled at boot", None,
                 r"re:acpi: SCI IRQ9 enabled, ACPI mode .*, power button fixed, GPE0 enable 0x0006", 10),
                ("acpi: shell status", "acpi\n",
                 r"re:acpi: aml objects=[1-9][0-9]* methods=[1-9][0-9]* devices=[0-9]+ regions=[0-9]+ fields=[0-9]+ parse-errors=[0-9]+", 15),
                ("acpi: _S5_ from namespace", None,
                 r"re:acpi: _S5_ slp-typa=[0-7] slp-typb=[0-7] \(namespace\)", 10),
                # QEMU DSDT не определяет _PTS (проверено по дампу таблицы):
                # честно принимаем method|missing, исполнение — 13.3.2.
                ("acpi: _PTS presence reported", None,
                 r"re:acpi: _PTS (method|missing) _GTS (method|missing)", 10),
            ]
            for name, keys, expect, timeout in steps_a:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "acpi", expect)
                if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
                    return
            # WP13.3.2: метод реальной DSDT исполняется интерпретатором
            # (\_GPE._E02 -> CSCN: Acquire/While/поля SystemIO/Notify).
            m.mark()
            m.type("acpi call \\\\_GPE._E02\n")  # shell: \\ -> один бэкслеш пути
            called = m.wait_for(r"re:acpi: call \\_GPE\._E02 -> [0-9]+", 15)
            record("acpi: AML method executed in guest", called, "acpi",
                   "acpi: call \\_GPE._E02 -> <int>")
            # WP13.3.3 приёмка: кнопка питания QEMU (system_powerdown) ->
            # SCI IRQ9 -> acpid -> чистое выключение, процесс QEMU выходит.
            m.mark()
            m.monitor("system_powerdown")
            pressed = m.wait_for("acpi: power button pressed, shutting down", 15)
            record("acpi: system_powerdown handled via SCI", pressed, "acpi",
                   "acpi: power button pressed, shutting down")
            announced = m.wait_for("Powering off...", 15)
            record("acpi: shutdown announced", announced, "acpi", "Powering off...")
            pts = m.wait_for(r"re:acpi: \\_PTS (absent, skipping|\(5\) executed via AML interpreter)", 10)
            record("acpi: _PTS evaluated or honestly absent", pts, "acpi",
                   "acpi: \\_PTS absent/executed")
            exited = False
            deadline = time.time() + 20
            while time.time() < deadline:
                if m.proc.poll() is not None:
                    exited = True
                    break
                time.sleep(0.1)
            record("acpi: powerdown via AML exits QEMU", exited, "acpi",
                   "QEMU process exit after shutdown")
        finally:
            m.stop()
            try:
                with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                    dst.write(src.read())
                print(f"serial log: {log_keep}")
            except OSError:
                pass
        if fatal.search(m.text()):
            record("acpi: unexpected kernel panic or exception", False, "acpi")
        record_init_ready(m, "acpi", "acpi")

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
            step_boot = ("tcp: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90)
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
        record_init_ready(m, "tcp", "tcp")

    def virtio_net_phase():
        """WP7.6: отдельный запуск QEMU с virtio-net-pci вместо e1000."""
        log_keep = args.keep_log.replace(".log", "-virtio-net.log")
        m = Machine(args, tempfile.mkdtemp(prefix="cos-virtio-net-"), netdev="virtio")
        try:
            steps_vn = [
                ("virtio-net: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("virtio-net: driver", None, "virtio-net: IO", 10),
                ("virtio-net: backend registered", None, "net: backend virtio-net (builtin)", 10),
                ("virtio-net: irq line", None, "re:irq: virtio-net -> IOAPIC GSI \d+ \(INTx\)", 10),
                ("virtio-net: icmp self-test", None, "net: ICMP echo reply from 10.0.2.2", 20),
                ("virtio-net: ping", "ping\n", "3 received", 15),
                # WP9.6.2: stop/start только для e1000; на virtio-net честный
                # отказ и сеть продолжает работать.
                ("virtio-net: net stop refused", "net stop\n",
                 "net: stop refused: backend is virtio-net", 10),
                ("virtio-net: ping after refused stop", "ping\n", "3 received", 15),
                ("virtio-net: irq counters", "net\n",
                 r"re:net: backend virtio-net irq on [1-9][0-9]* interrupts", 10),
                ("virtio-net: poll6 loopback", "poll6test\n", "POLL6TEST: ALL OK", 20),
                ("virtio-net: shutdown", "shutdown\n", "Powering off...", 15),
            ]
            for name, keys, expect, timeout in steps_vn:
                if keys is not None:
                    m.mark()
                    m.type(keys)
                ok = m.wait_for(expect, timeout)
                record(name, ok, "netvirtio", expect)
                if not ok and keys is None and expect == ROOT_PROMPT_EXPECT:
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
        record_init_ready(m, "virtio-net", "netvirtio")

    if should_run("crashdump"):
        crash_phase("crash-panic", [
        ("external NMI: kernel stays live", "irq\n", "re:irq: external NMIs [1-9][0-9]*", 5),
        *([("crash NMI: arm IF=0 check", "crash hang-ap\n", "IF=0 test armed for next fatal stop", 5)] if n > 1 else []),
        # 15.5 строка 11: модуль загружен к моменту паники — его точная
        # идентичность (имя+хэш образа) обязана попасть в дамп.
        ("crash module loaded before panic", "insmod /lib/modules/hello.ko\n", "hello.ko: init (kernel symbols", 15),
        ("crash marker: heap page armed", "crash marker\n", "re:crash marker: heap page phys 0x[0-9a-f]+ magic QAH-WP98-MARKER", 10),
        ("crash panic: dump saved", "crash panic\n", "crash dump: saved #1 to /crash.dmp", 30),
        *([("crash NMI: target had IF=0", None, "crash NMI: parked test peer with IF=0", 5)] if n > 1 else []),
        ("crash panic: other CPUs halted, flushed", None, f"flush ok, {n - 1}/{n - 1} other CPU(s) halted", 5),
        ("crash panic: mem image saved", None, r"re:crash dump: mem \d+ regions, \d+ chunks \(\d+ zero pages\), \d+/\d+ MiB RAM saved", 5),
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
        # WP10.3.3/10.3.4: заголовок дампа несёт slide загрузки краша
        # (случайный, кратен 64 КиБ).
        ("dumpcat: kaslr slide", None, r"re:kaslr slide: (0x0|0x[0-9a-f]+0000) \(dump boot\)", 5),
        ("dumpcat: halted CPUs recorded", None, f"other CPUs halted: {n - 1}/{n - 1}", 5),
        # 15.5 строка 11: секция диагностики v4 — стеки всех CPU (не
        # только упавшего), задачи и идентичность модуля. Модуль в этой
        # загрузке ещё не загружен: символы не подставляются.
        ("dumpcat: cpu stacks captured", None, f"cpus: {n} captured ({n - 1} other halted)", 5),
        *([("dumpcat: other cpu stack symbolized", None,
            r"re:cpu 1: pid [0-9]+ via (stop-ipi|nmi) rip 0x[0-9a-f]+ \S+\+0x[0-9a-f]+ rsp", 5)] if n > 1 else []),
        ("dumpcat: tasks captured", None, r"re:tasks: [1-9][0-9]* captured", 5),
        ("dumpcat: shell task recorded", None, r"re:task pid [0-9]+ ppid [0-9]+ uid 0 gid 0 cpu [0-9]+ \S+ shell", 5),
        ("dumpcat: module identity recorded", None,
         r"re:module hello: 0x[0-9a-f]+\.\.0x[0-9a-f]+ image fnv1a64:[0-9a-f]{16} not loaded \(symbols not substituted\)", 5),
        ("dumpcat: message", None, "message: deliberate panic from the shell (crash panic)", 5),
        ("dumpcat: location", None, "location: kernel/src/shell.rs:", 5),
        ("dumpcat: backtrace", None, "backtrace (", 5),
        # Свой трейс dumpcat (отступ 4), а не те же строки в хвосте журнала ("    | ").
        ("dumpcat: symbolized backtrace", None, "re:^    #\\d+ +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\\+0x", 5),
        ("dumpcat: stack memory", None, "bytes saved (first 64 shown)", 5),
        ("dumpcat: console tail", None, DUMP_TAIL_PROMPT, 5),
        ("dumpcat: sensitive data warning", None, "WARNING: crash dump contains raw RAM", 5),
        ("dumpcat: mem summary", None, r"re:mem: \d+ regions, \d+ chunks \(\d+ zero pages skipped\)", 5),
        ("dumpcat mem: marker magic", "dumpcat mem {marker_phys} 64\n", "QAH-WP98-MARKER", 15),
        ("dumpcat mem: sensitive data warning", None, "WARNING: crash dump contains raw RAM", 5),
        ("dumpcat mem: outside RAM regions", "dumpcat mem 0x40000000 16\n", "is not in a saved RAM region", 10),
        # Та же сборка модуля загружена в читающей загрузке: идентичность
        # совпала точно (имя+хэш), а не по имени одному.
        ("dumpcat: module reload for identity", "insmod /lib/modules/hello.ko\n", "hello.ko: init (kernel symbols", 15),
        ("dumpcat: module identity match", "dumpcat\n",
         r"re:module hello: 0x[0-9a-f]+\.\.0x[0-9a-f]+ image fnv1a64:[0-9a-f]{16} identity match \(loaded\)", 15),
        ("crash pf: dump saved", "crash pf\n", "crash dump: saved #2 to /crash.dmp", 30),
        ], expect_fatal=True)
        crash_phase("crash-exception", [
        ("dumpcat: exception dump", "dumpcat\n", "crash dump #2: CPU exception on cpu", 15),
        ("dumpcat: page fault vector", None, "#14 Page Fault (#PF), CR2 0xffff9000dead0000", 5),
        ("dumpcat: fault RIP symbolized", None, "re:^    #0 +0x[0-9a-f]+ <kernel::shell::Shell>::cmd_crash\\+0x", 5),
        ("dumpcat: full registers", None, "RFLAGS", 5),
        ("dumpcat clear", "dumpcat clear\n", "crash dump cleared", 10),
        ("dumpcat after clear", "dumpcat\n", "crash dump: none recorded", 10),
        # WP10.5 (приёмка карточки): переполнение буфера в ядре портит
        # канарейку, эпилог уходит в __stack_chk_fail -> паника и дамп.
        ("crash stack-smash: panic", "crash stack-smash\n", "stack smashing detected", 30),
        ("crash stack-smash: dump saved", None, "crash dump: saved #", 30),
        ], expect_fatal=True)
        # 15.5 строка 10: #PF внутри модуля — кадр бэктрейса символизируется
        # снимком экспортов модуля, а секция дампа несёт таблицу символов
        # через перезагрузку (в следующей фазе модуля в памяти нет).
        crash_phase("crash-module", [
        ("crash module: insmod hello", "insmod /lib/modules/hello.ko\n", "hello.ko: init", 15),
        ("crash module: modsym crash export", "modsym hello hello_crash\n", "symbolizes as hello:hello_crash+0x0", 10),
        ("crash module: fault in module", "modcall hello hello_crash\n", "hello.ko: crashing on purpose", 15),
        ("crash module: frame symbolized", None, r"re:^  #0 +0x[0-9a-f]+ hello:hello_crash\+0x", 5),
        ("crash module: dump saved", None, "crash dump: saved #", 30),
        ], expect_fatal=True)
        crash_phase("crash-module-dumpcat", [
        ("dumpcat module: modules at crash", "dumpcat\n", "modules at crash: hello 0xffffd00000000000-", 15),
        ("dumpcat module: frame symbolized", None, r"re:^    #0 +0x[0-9a-f]+ hello:hello_crash\+0x", 5),
        ("dumpcat module: clear", "dumpcat clear\n", "crash dump cleared", 10),
        ("dumpcat module: after clear", "dumpcat\n", "crash dump: none recorded", 10),
        ], expect_fatal=False)

    if should_run("virtio"):
        virtio_phase()
    if should_run("nvme"):
        nvme_phase()
    if should_run("tcp"):
        tcp_phase()
    if should_run("virtio-net"):
        virtio_net_phase()

    def liveram_phase():
        """WP13.1: Live/RAM барьер нуля записей (только ВМ).

        Топология намеренно опасная: загрузочный образ на virtio-blk,
        «внутренний» диск на AHCI. Ядро выбирает корень по приоритету
        транспорта (AHCI первым), а не по загрузочному устройству,
        поэтому без барьера оно монтирует внутренний диск и пишет на
        него (dirty-метка, резерв дампа, файлы shell/Notes, clean при
        shutdown). Контрольная загрузка без маркера обязана изменить
        хэш внутреннего диска; загрузка с маркером QAH-LIVE на
        загрузочном томе обязана оставить оба образа байт-в-байт.
        """
        import subprocess as sp

        def sha256(path):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            return h.hexdigest()

        def run_boot(label, live):
            workdir = tempfile.mkdtemp(prefix=f"cos-{label}-")
            boot_img = os.path.join(workdir, "boot.img")
            internal_img = os.path.join(workdir, "internal.img")
            shutil.copyfile(args.image, boot_img)
            shutil.copyfile(args.image, internal_img)
            if live:
                marker_dir = os.path.join(workdir, "marker")
                os.makedirs(marker_dir)
                with open(os.path.join(marker_dir, "QAH-LIVE"), "w") as f:
                    f.write("qah live/ram: kernel must not write to any disk\n")
                mkimage = sorted(glob.glob("target/*/release/mkimage"))
                if not mkimage:
                    record("liveram: mkimage found for marker", False, "liveram",
                           "target/*/release/mkimage")
                    return None
                sp.run([mkimage[0], "put", boot_img, marker_dir],
                       check=True, capture_output=True)
            before = (sha256(boot_img), sha256(internal_img))
            m = Machine(args, workdir, disk="virtio", image=boot_img, extra_args=[
                "-device", "ich9-ahci,id=ahci",
                "-drive", f"file={internal_img},format=raw,if=none,id=internal0",
                "-device", "ide-hd,bus=ahci.0,drive=internal0",
            ])
            try:
                steps = [
                    (f"{label}: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                    (f"{label}: root is internal AHCI disk (transport priority)",
                     None, "Storage: ahci0", 10),
                ]
                if live:
                    steps += [
                        ("liveram: barrier announced at boot", None,
                         "live-ram: ON", 10),
                        ("liveram: crashdump disabled", None,
                         "crashdump: disabled in live-ram", 10),
                        ("liveram: status command", "liveram\n",
                         r"re:liveram: on \(root read-only, writes denied=\d+, EROFS\)", 15),
                        ("liveram: read internal disk works", "cat /hello.txt\n",
                         "Hello from FAT", 15),
                        ("liveram: shell write denied EROFS",
                         "write /live-probe.txt must-not-land\n",
                         "write: /live-probe.txt: read-only file system", 15),
                        ("liveram: write denial logged", None,
                         "live-ram: write denied", 10),
                        ("liveram: denied file does not appear",
                         "cat /live-probe.txt\n",
                         "cat: /live-probe.txt: no such file or directory", 15),
                        ("liveram: sync denied EROFS", "sync\n",
                         "read-only file system", 15),
                    ]
                else:
                    steps += [
                        ("liveram-control: barrier off", "liveram\n",
                         "liveram: off (normal read-write boot)", 15),
                        ("liveram-control: shell write lands",
                         "write /live-probe.txt control-write\n",
                         "write: 14 bytes -> /live-probe.txt", 15),
                    ]
                for name, keys, expect, timeout in steps:
                    if keys is not None:
                        m.mark()
                        m.type(keys)
                    ok = m.wait_for(expect, timeout)
                    record(name, ok, "liveram", expect)
                    if not ok and expect == ROOT_PROMPT_EXPECT:
                        return None
                if live:
                    # Notes: настоящее окно и попытка сохранения (тот же
                    # create-only путь, что gui-фаза), обязана отказать.
                    m.mark()
                    m.type("/bin/notes.elf --smoke-save &\n")
                    opened = m.wait_for("notes: drag=select", 20)
                    record("liveram: notes window opens", opened, "liveram",
                           "notes: drag=select")
                    saved_denied = False
                    if opened:
                        m.chord("alt-tab")
                        m.type("live ram note")
                        m.mark()
                        m.chord("ctrl-s")
                        if m.wait_for("notes: smoke save dialog ready", 10):
                            m.mark()
                            m.type("livenote.txt\n")
                            saved_denied = m.wait_for(
                                "notes: smoke save failed (read-only (live/ram))", 15)
                        m.mark()
                        m.chord("esc")
                        m.wait_for("notes: done", 10)
                    record("liveram: notes save denied read-only", saved_denied,
                           "liveram", "notes: smoke save failed (read-only (live/ram))")
                m.mark()
                m.type("shutdown\n")
                ok = m.wait_for("Powering off...", 15)
                record(f"{label}: shutdown", ok, "liveram", "Powering off...")
                if live:
                    record("liveram: shutdown without touching disk",
                           m.matches("live-ram: shutdown without touching disk"),
                           "liveram", "live-ram: shutdown without touching disk")
            finally:
                m.stop()
                log_keep = args.keep_log.replace(".log", f"-{label}.log")
                try:
                    with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                        dst.write(src.read())
                    print(f"serial log: {log_keep}")
                except OSError:
                    pass
            if fatal.search(m.text()):
                record(f"{label}: unexpected kernel panic or exception", False, "liveram")
            record_init_ready(m, label, "liveram")
            after = (sha256(boot_img), sha256(internal_img))
            shutil.rmtree(workdir, ignore_errors=True)
            print(f"{label}: boot sha256 {before[0]} -> {after[0]}")
            print(f"{label}: internal sha256 {before[1]} -> {after[1]}")
            return before, after

        control = run_boot("liveram-control", live=False)
        if control is not None:
            record("liveram-control: internal disk WAS written without barrier",
                   control[0][1] != control[1][1], "liveram",
                   "internal sha256 changes in control boot")
        live = run_boot("liveram", live=True)
        if live is not None:
            record("liveram: internal disk byte-identical after live boot",
                   live[0][1] == live[1][1], "liveram",
                   "internal sha256 unchanged")
            # Загрузочный образ ядром не открывается (корень — внутренний
            # AHCI, virtio в vfs::init не инициализируется), но прошивка
            # OVMF (-bios) до ExitBootServices сама пишет FSInfo/FAT на
            # загрузочный ESP: хэш boot-образа поэтому только печатается.
            # Барьер WP13.1 — про внутренний диск; загрузочный носитель
            # по задаче из read-only исключён.
            print("liveram: boot image hash change (if any) is firmware-side, "
                  "kernel root was the internal disk")


    def desktopsize_phase():
        """15.5 строки 19-22: стол на 1280x720 и 800x600 (маркер QAH-FB).

        Эталоны/клики WP15.x доказаны на 1024x768; здесь размер задаётся
        файлом-маркером на загрузочном томе, stub выбирает GOP-режим, а
        ядро обязано напечатать фактический framebuffer и держать зоны
        клика (часы/Пульт/лаунчер/панель) на обоих размерах и темах.
        """
        import subprocess as sp

        from wp155r19_desktop_size import check_guest

        for (w, h, full) in ((1280, 720, True), (800, 600, False)):
            label = f"desktopsize-{w}x{h}"
            workdir = tempfile.mkdtemp(prefix=f"cos-{label}-")
            img = os.path.join(workdir, "boot.img")
            shutil.copyfile(args.image, img)
            marker_dir = os.path.join(workdir, "marker")
            os.makedirs(marker_dir)
            with open(os.path.join(marker_dir, "QAH-FB"), "w") as f:
                f.write(f"{w}x{h}\n")
            mkimage = sorted(glob.glob("target/*/release/mkimage"))
            if not mkimage:
                record(f"{label}: mkimage found for marker", False,
                       "desktopsize", "target/*/release/mkimage")
                shutil.rmtree(workdir, ignore_errors=True)
                continue
            sp.run([mkimage[0], "put", img, marker_dir],
                   check=True, capture_output=True)
            m = Machine(args, workdir, image=img)
            try:
                ok = m.wait_for(ROOT_PROMPT_EXPECT, 90)
                record(f"{label}: boot to shell prompt", ok, "desktopsize",
                       ROOT_PROMPT_EXPECT)
                fb = m.matches(f"Framebuffer {w}x{h} stride")
                record(f"{label}: kernel framebuffer is {w}x{h}", fb,
                       "desktopsize", f"Framebuffer {w}x{h} stride")
                if ok and fb:
                    check_guest(
                        m,
                        lambda name, passed, detail: record(
                            name, passed, "desktopsize", detail),
                        w, h, full)
                m.mark()
                m.type("shutdown\n")
                ok = m.wait_for("Powering off...", 15)
                record(f"{label}: shutdown", ok, "desktopsize",
                       "Powering off...")
            finally:
                m.stop()
                log_keep = args.keep_log.replace(".log", f"-{label}.log")
                try:
                    with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                        dst.write(src.read())
                    print(f"serial log: {log_keep}")
                except OSError:
                    pass
            if fatal.search(m.text()):
                record(f"{label}: unexpected kernel panic or exception",
                       False, "desktopsize")
            record_init_ready(m, label, "desktopsize")
            shutil.rmtree(workdir, ignore_errors=True)

    def bootrecovery_phase():
        """WP16.4: подтверждение загрузки и откат на одноразовой копии.

        Семь загрузок одного образа: stage B -> пробная загрузка B,
        файл, boot-confirm -> известная B -> ручной откат в A, файл цел
        -> stage B с одной попыткой -> пробная загрузка без
        подтверждения -> автоматический откат в A с причиной -> ещё
        загрузка A без цикла. Выбор слота загрузчиком этим не доказан
        (WP16.3 writer/loader), доказан автомат состояния через реальные
        перезагрузки и персистентный том.
        """
        workdir = tempfile.mkdtemp(prefix="cos-bootrecovery-")
        img = os.path.join(workdir, "boot.img")
        shutil.copyfile(args.image, img)
        boots = [
            ("stage", [
                ("bootrecovery stage: uninitialized at first",
                 "boot-status\n",
                 "boot-status: uninitialized (no boot control state)", 15),
                ("bootrecovery stage: arm candidate B",
                 "boot-stage B 2\n",
                 "boot-stage: pending=B tries=2 confirmed=A (trial on next boot)", 15),
            ]),
            ("trial-confirm", [
                ("bootrecovery trial: candidate B boot consumes a try",
                 None,
                 "boot-control: trial boot slot B tries-left=1 confirmed=A", 10),
                ("bootrecovery trial: save file under B",
                 "write /wp164-data.txt saved-in-b\n",
                 "write: 11 bytes -> /wp164-data.txt", 15),
                ("bootrecovery confirm: health checks pass, B known-good",
                 "boot-confirm\n",
                 "boot-confirm: slot B confirmed known-good previous=A", 20),
                ("bootrecovery confirm: checks reported",
                 None,
                 "boot-confirm: checks volumes=ok input=ok shell=ok application=ok", 5),
            ]),
            ("known-good-b", [
                ("bootrecovery: confirmed B boots as known-good",
                 None, "boot-control: known-good slot B reason=none", 10),
                ("bootrecovery: file readable in B",
                 "cat /wp164-data.txt\n", "saved-in-b", 15),
                ("bootrecovery: manual rollback to A",
                 "boot-rollback\n",
                 "boot-rollback: known-good slot A restored reason=manual", 15),
            ]),
            ("back-in-a", [
                ("bootrecovery: A boots after manual rollback",
                 None, "boot-control: known-good slot A reason=manual", 10),
                ("bootrecovery: data intact in A after rollback",
                 "cat /wp164-data.txt\n", "saved-in-b", 15),
                ("bootrecovery: status shows previous B and manual reason",
                 "boot-status\n",
                 r"re:boot-status: confirmed=A pending=none tries-left=0 previous=B reason=manual generation=\d+", 15),
                ("bootrecovery: stage B with a single try",
                 "boot-stage B 1\n",
                 "boot-stage: pending=B tries=1 confirmed=A (trial on next boot)", 15),
            ]),
            ("trial-abort", [
                ("bootrecovery abort: last trial boot of B, no confirm",
                 None,
                 "boot-control: trial boot slot B tries-left=0 confirmed=A", 10),
            ]),
            ("auto-rollback", [
                ("bootrecovery auto: known good restored without network",
                 None, "recovery: known good restored", 10),
                ("bootrecovery auto: rollback line with reason",
                 None,
                 "boot-control: rolled back B -> A reason=trial-exhausted", 5),
                ("bootrecovery auto: status pending cleared, reason kept",
                 "boot-status\n",
                 r"re:boot-status: confirmed=A pending=none tries-left=0 previous=B reason=trial-exhausted generation=\d+", 15),
                ("bootrecovery auto: data still intact",
                 "cat /wp164-data.txt\n", "saved-in-b", 15),
            ]),
            ("no-loop", [
                ("bootrecovery: next boot is plain known-good A, no loop",
                 None, "boot-control: known-good slot A reason=trial-exhausted", 10),
            ]),
        ]
        try:
            for label, script in boots:
                m = Machine(args, tempfile.mkdtemp(
                    prefix=f"cos-bootrecovery-{label}-"), image=img)
                try:
                    ok = m.wait_for(ROOT_PROMPT_EXPECT, 90)
                    record(f"bootrecovery {label}: boot to shell prompt", ok,
                           "bootrecovery", ROOT_PROMPT_EXPECT)
                    if ok:
                        for name, keys, expect, timeout in script:
                            if keys is not None:
                                m.mark()
                                m.type(keys)
                            record(name, m.wait_for(expect, timeout),
                                   "bootrecovery", expect)
                    m.mark()
                    m.type("shutdown\n")
                    record(f"bootrecovery {label}: shutdown",
                           m.wait_for("Powering off...", 15),
                           "bootrecovery", "Powering off...")
                finally:
                    m.stop()
                    log_keep = args.keep_log.replace(
                        ".log", f"-bootrecovery-{label}.log")
                    try:
                        with open(m.log_path, "rb") as src, \
                                open(log_keep, "wb") as dst:
                            dst.write(src.read())
                        print(f"serial log: {log_keep}")
                    except OSError:
                        pass
                if fatal.search(m.text()):
                    record(f"bootrecovery {label}: unexpected kernel panic",
                           False, "bootrecovery")
                record_init_ready(m, f"bootrecovery-{label}", "bootrecovery")
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    if should_run("bootrecovery"):
        bootrecovery_phase()
    if should_run("desktopsize"):
        desktopsize_phase()
    if should_run("liveram"):
        liveram_phase()
    if should_run("usb"):
        usb_phase()

    def perm_storage_phase():
        """WP10.6.3+10.6.4: владелец/mode и проверки прав в VFS.

        Отдельная копия образа: фаза намеренно портит базу владельцев,
        общий образ остальных фаз трогать нельзя. Загрузка 1 создаёт
        файлы от uid 1000/root; загрузка 2 того же образа читает те же
        записи, проверяет отсутствие наследования после
        удаления+пересоздания чужим uid и fail-safe битой базы.
        """
        workdir = tempfile.mkdtemp(prefix="cos-perm-storage-")
        image = os.path.join(workdir, "perm.img")
        shutil.copyfile(args.image, image)
        boots = [
            ("boot1", [
                ("perm-storage boot1: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("perm-storage: owntest setup", "owntest setup\n", "OWNTEST SETUP OK", 30),
                ("perm-storage: perm db denied to non-root", None,
                 "OWNTEST: perm db denied to non-root", 5),
                ("perm-storage: owner recorded uid 1000", "permstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt uid=1000 gid=1000 mode=0644", 15),
                ("perm-storage: owner recorded root", "permstat /own-b.txt\n",
                 "perm: /own-b.txt uid=0 gid=0 mode=0644", 15),
                ("perm-storage: dir owner and mode", "permstat /tmp/own-dir\n",
                 "perm: /tmp/own-dir uid=1000 gid=1000 mode=0755", 15),
                ("perm-storage: image file has no record", "permstat /hello.txt\n",
                 "perm: /hello.txt no record", 15),
                ("perm-checks: owntest checks", "owntest checks\n",
                 "OWNTEST CHECKS OK", 30),
                ("perm-checks: sticky unlink denied", None,
                 "OWNTEST: sticky unlink denied", 5),
                ("perm-checks: foreign write denied read allowed", None,
                 "OWNTEST: foreign write denied read allowed", 5),
                ("perm-checks: create root denied tmp allowed", None,
                 "OWNTEST: create root denied tmp allowed", 5),
                ("perm-checks: owner deletes own in sticky", None,
                 "OWNTEST: owner deletes own in sticky", 5),
                ("perm-checks: root deletes foreign", None,
                 "OWNTEST: root deletes foreign", 5),
                ("perm-checks: 0600 closed to foreign", None,
                 "OWNTEST: 0600 closed to foreign", 5),
                ("perm-checks: group write by gid", None,
                 "OWNTEST: group write by gid", 5),
                ("perm-checks: foreign dir create denied", None,
                 "OWNTEST: foreign dir create denied", 5),
                ("perm-checks: dir owner deletes foreign", None,
                 "OWNTEST: dir owner deletes foreign", 5),
                ("perm-checks: image file protected", None,
                 "OWNTEST: image file protected", 5),
                ("perm-storage boot1: sync", "sync\n", "sync: done (device flush)", 15),
                ("perm-storage boot1: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
            ("boot2", [
                ("perm-storage boot2: boot to shell prompt", None, ROOT_PROMPT_EXPECT, 90),
                ("perm-storage: owner survives reboot", "permstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt uid=1000 gid=1000 mode=0644", 15),
                ("perm-storage: owntest recreate", "owntest recreate\n",
                 "OWNTEST RECREATE OK", 30),
                ("perm-storage: recreated file not inherit owner",
                 "permstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt uid=1001 gid=1001 mode=0644", 15),
                ("perm-storage: corrupt db by root write",
                 "write /.qah-perm garbage\n", "write: 8 bytes -> /.qah-perm", 15),
                ("perm-storage: corrupt db honors no record",
                 "permstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt db corrupt (no record honored)", 15),
                ("perm-storage: create refused with corrupt db",
                 "write /own-c.txt x\n", "write: /own-c.txt: I/O error", 15),
                ("perm-storage: unlink refused with corrupt db",
                 "rm /tmp/own-a.txt\n", "rm: /tmp/own-a.txt: I/O error", 15),
                ("perm-storage: file kept after refused unlink",
                 "permstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt db corrupt (no record honored)", 15),
                ("perm-storage: root resets db records gone",
                 "rm /.qah-perm\npermstat /tmp/own-a.txt\n",
                 "perm: /tmp/own-a.txt no record", 15),
                ("perm-storage: create works after reset",
                 "write /own-c.txt x\n", "write: 2 bytes -> /own-c.txt", 15),
                ("perm-storage: new record after reset", "permstat /own-c.txt\n",
                 "perm: /own-c.txt uid=0 gid=0 mode=0644", 15),
                ("perm-storage: db status", "permstat\n",
                 r"re:perm: db /\.qah-perm records=[1-9][0-9]*", 15),
                ("perm-storage boot2: shutdown", "shutdown\n", "Powering off...", 15),
            ]),
        ]
        for label, steps in boots:
            m = Machine(args, tempfile.mkdtemp(prefix=f"cos-perm-{label}-"), image=image)
            try:
                for name, keys, expect, timeout in steps:
                    if keys is not None:
                        m.mark()
                        m.type(keys)
                    ok = m.wait_for(expect, timeout)
                    record(name, ok, "perm-storage", expect)
                    if not ok and keys is None:
                        break
            finally:
                m.stop()
                log_keep = args.keep_log.replace(".log", f"-perm-{label}.log")
                try:
                    with open(m.log_path, "rb") as src, open(log_keep, "wb") as dst:
                        dst.write(src.read())
                    print(f"serial log: {log_keep}")
                except OSError:
                    pass
            if fatal.search(m.text()):
                record(f"perm-storage {label}: unexpected kernel panic or exception",
                       False, "perm-storage")
            record_init_ready(m, f"perm-{label}", "perm-storage")

    if should_run("perm-storage"):
        perm_storage_phase()
    if should_run("acpi"):
        acpi_phase()

    if wp87 is not None:
        from wp87_regression import after_smoke
        try:
            after_smoke(wp87, record)
        except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
            record("WP8.7 evidence incomplete", False, "smp", str(error))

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
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"test report: {report_path}")
    sys.exit(0 if failures == 0 else 1)


if __name__ == "__main__":
    main()
