#!/usr/bin/env python3
"""WP11.6 opt-in statusd restart focused guest check.

Boots an image built with KERNEL_FEATURES=wp116-statusd-restart, kills the
ring-3 statusd-user, and requires init to reap it and the supervisor to
restart it under a new PID. Example:
  KERNEL_FEATURES=wp116-statusd-restart make image
  python3 tools/wp116_statusd_focused.py --image build/disk.img \
      --firmware "-bios /usr/share/ovmf/OVMF.fd" --smp 4 \
      --extra "-enable-kvm -cpu host" --disk nvme
"""
import argparse
import os
import re
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
from smoketest import Machine, ROOT_PROMPT_EXPECT


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="build/disk.img")
    ap.add_argument("--firmware", required=True)
    ap.add_argument("--qemu", default="qemu-system-x86_64")
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--extra", default="")
    ap.add_argument("--disk", choices=("ahci", "nvme", "virtio"), default="ahci")
    ap.add_argument("--keep-log", default="build/wp116-statusd-focused-serial.log")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="cos-wp116-statusd-")
    image = os.path.join(work, "disk.img")
    shutil.copyfile(args.image, image)
    q = SimpleNamespace(qemu=args.qemu, firmware=args.firmware, mem="256M",
                        smp=args.smp, image=image, extra=args.extra)
    m = Machine(q, work, disk=args.disk)

    def ps_rows():
        m.mark()
        m.type("ps\n")
        assert m.wait_for(ROOT_PROMPT_EXPECT, 20), "ps did not return to shell"
        rows = {}
        for line in m.text()[m.offset:].splitlines():
            # ps: PID PPID UID GID PGID TYPE STATE CPU% TIME RSS PEAK HOME NAME
            # (UID/GID by WP10.6.1, PGID by 15.5 row 6; name is 13th column).
            f = line.split(maxsplit=12)
            if len(f) == 13 and f[0].isdigit():
                rows[f[12]] = (int(f[0]), int(f[1]), f[6])
        return rows

    try:
        assert m.wait_for(ROOT_PROMPT_EXPECT, 90), "boot to shell prompt"
        assert m.wait_for(r"re:^wp116-init: ready pid=[1-9][0-9]* ppid=", 20), \
            "wp116-init ready"
        first = None
        for _ in range(10):
            rows = ps_rows()
            if "statusd-user" in rows:
                first = rows["statusd-user"]
                break
            time.sleep(1)
        print("ps before kill:", rows)
        assert first, "statusd-user not running (feature image?)"
        pid1, ppid1, _ = first
        m.mark()
        m.type(f"kill {pid1}\n")
        assert m.wait_for(rf"re:^kill: sent to {pid1}$", 15), "kill sent"
        second = None
        for _ in range(15):
            rows = ps_rows()
            cur = rows.get("statusd-user")
            if cur and cur[0] != pid1:
                second = cur
                break
            time.sleep(1)
        print("ps after kill:", rows)
        assert second, "statusd-user did not restart with a new pid"
        reap = re.findall(
            r"^wp116-init: reaped init=(\d+) pid=(\d+) status=(-?\d+)$",
            m.text(), re.M)
        print("init reap receipts:", reap)
        assert any(int(p) == pid1 for _, p, _ in reap), "init did not reap killed statusd"
        print(f"WP116-STATUSD-RESTART PASS disk={args.disk} smp={args.smp} "
              f"pid {pid1} -> {second[0]} ppid {ppid1} -> {second[1]}")
        m.type("shutdown\n")
        m.wait_for("Powering off...", 15)
    finally:
        m.stop()
        os.makedirs(os.path.dirname(os.path.abspath(args.keep_log)), exist_ok=True)
        shutil.copyfile(m.log_path, args.keep_log)
        print(f"serial log: {args.keep_log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
