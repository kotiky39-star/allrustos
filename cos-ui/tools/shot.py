#!/usr/bin/env python3
"""Скриншоты экранов COS через Playwright (headless Chromium).

    python3 tools/shot.py                      # все страницы
    python3 tools/shot.py --file screens.html  # только одна страница

Каждый блок .screen снимается точно 1024x768.
"""
from __future__ import annotations

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "shots"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default=None)
    ap.add_argument("--scale", type=int, default=1)
    args = ap.parse_args()

    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # noqa: BLE001
        print("playwright недоступен: %s" % exc)
        return 2

    OUT.mkdir(exist_ok=True)
    files = [args.file] if args.file else ["screens.html", "screens-light.html", "concepts.html",
                                          "components.html", "icons.html", "dock.html"]
    with sync_playwright() as pw:
        browser = pw.chromium.launch(args=["--force-device-scale-factor=1"])
        for name in files:
            path = ROOT / name
            if not path.exists():
                print("нет файла: %s" % name)
                continue
            page = browser.new_page(viewport={"width": 1200, "height": 900},
                                    device_scale_factor=args.scale)
            errors = []
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto("file://%s" % path)
            page.wait_for_timeout(400)
            screens = page.query_selector_all(".screen")
            stem = path.stem
            for i, el in enumerate(screens, 1):
                out = OUT / ("%s-%02d.png" % (stem, i))
                el.screenshot(path=str(out))
            page.screenshot(path=str(OUT / ("%s-full.png" % stem)), full_page=True)
            print("%s: %d экранов, ошибок в консоли: %d" % (name, len(screens), len(errors)))
            for e in errors[:6]:
                print("   ! " + e)
            page.close()
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
