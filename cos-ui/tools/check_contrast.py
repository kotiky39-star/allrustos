#!/usr/bin/env python3
"""Проверка контраста токенов COS по WCAG 2.1.

Правила:
  * текст (text, textMuted, textFaint, статусные цвета) >= 4.5:1 к каждой
    поверхности, на которой он может лежать;
  * границы интерактивных элементов и заливка акцентных элементов >= 3:1;
  * текст на заливке акцентом >= 4.5:1.

Запуск:  python3 tools/check_contrast.py
Результат пишется в tokens.json -> "contrast" (измеренные значения).
"""
from __future__ import annotations

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOKENS = ROOT / "tokens.json"


def srgb(v: float) -> float:
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    return 0.2126 * srgb(r) + 0.7152 * srgb(g) + 0.0722 * srgb(b)


def ratio(a: str, b: str) -> float:
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def main() -> int:
    data = json.loads(TOKENS.read_text(encoding="utf-8"))
    rules = data["contrastRules"]
    t_min, n_min = rules["text"], rules["nonText"]

    surfaces = ("bg", "surface", "elevated", "raised")
    text_tokens = ("text", "textMuted", "textFaint")
    status_tokens = ("danger", "success", "warning")

    failures = []
    measured = {}

    for theme_name, base in data["themes"].items():
        acc = next(a for a in data["accents"] if a.get("default"))
        th = dict(base)
        th["accent"] = acc[theme_name]
        th["accentOn"] = acc[theme_name + "On"]

        block = measured.setdefault(theme_name, {})

        for tok in text_tokens:
            for surf in surfaces:
                r = ratio(th[tok], th[surf])
                block[tok + "|" + surf] = round(r, 2)
                if r < t_min:
                    failures.append("[%s] текст %s на %s: %.2f < %s" % (theme_name, tok, surf, r, t_min))

        for tok in status_tokens:
            for surf in ("bg", "surface", "elevated"):
                r = ratio(th[tok], th[surf])
                block[tok + "|" + surf] = round(r, 2)
                if r < t_min:
                    failures.append("[%s] %s на %s: %.2f < %s" % (theme_name, tok, surf, r, t_min))

        for surf in ("bg", "surface", "elevated", "raised"):
            r = ratio(th["accent"], th[surf])
            block["accent|" + surf] = round(r, 2)
            if r < n_min:
                failures.append("[%s] акцент на %s: %.2f < %s (элемент)" % (theme_name, surf, r, n_min))

        r = ratio(th["accentOn"], th["accent"])
        block["accentOn|accent"] = round(r, 2)
        if r < t_min:
            failures.append("[%s] текст на акценте: %.2f < %s" % (theme_name, r, t_min))

        for surf in ("bg", "surface", "elevated"):
            r = ratio(th["borderStrong"], th[surf])
            block["borderStrong|" + surf] = round(r, 2)
            if r < n_min:
                failures.append("[%s] граница контрола на %s: %.2f < %s" % (theme_name, surf, r, n_min))

        for a in data["accents"]:
            av = a[theme_name]
            r = ratio(av, th["surface"])
            block["accent:" + a["id"] + "|surface"] = round(r, 2)
            if r < n_min:
                failures.append("[%s] акцент %s на surface: %.2f < %s" % (theme_name, a["id"], r, n_min))
            r2 = ratio(a[theme_name + "On"], av)
            block["accent:" + a["id"] + "|on"] = round(r2, 2)
            if r2 < t_min:
                failures.append("[%s] текст на акценте %s: %.2f < %s" % (theme_name, a["id"], r2, t_min))

    if failures:
        print("ПРОВАЛЫ:")
        for f in failures:
            print("  " + f)
        print("")
        print("всего провалов: %d" % len(failures))
        return 1

    data["contrast"] = {
        "method": "WCAG 2.1, относительная яркость по sRGB",
        "rules": {"text": t_min, "nonText": n_min},
        "measured": measured,
    }
    TOKENS.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("все проверки пройдены")
    for theme, block in measured.items():
        worst = min(block.items(), key=lambda kv: kv[1])
        print("  %s: %d пар, худшая — %s = %s:1" % (theme, len(block), worst[0], worst[1]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
