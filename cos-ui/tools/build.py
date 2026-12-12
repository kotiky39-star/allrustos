#!/usr/bin/env python3
"""Сборка COS UI: css/tokens.css из tokens.json + внедрение спрайта иконок.

    python3 tools/build.py

1. читает tokens.json -> пишет css/tokens.css (CSS-переменные тем и акцентов);
2. читает icons.svg -> подставляет спрайт во все HTML с маркером <!--ICONS-->.

HTML остаётся самодостаточным: внешних библиотек и внешних файлов нет.
"""
from __future__ import annotations

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
TOKENS = ROOT / "tokens.json"
ICONS = ROOT / "icons.svg"
CSS_OUT = ROOT / "css" / "tokens.css"


def hex_to_rgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def rgba(h: str, a: float) -> str:
    r, g, b = hex_to_rgb(h)
    return "rgba(%d, %d, %d, %s)" % (r, g, b, ("%.3f" % a).rstrip("0").rstrip("."))


def build_tokens_css(data: dict) -> str:
    m = data["meta"]
    out = []
    out.append("/* СГЕНЕРИРОВАНО tools/build.py из tokens.json — не редактировать руками. */")
    out.append(":root {")
    out.append("  --r-xs: %dpx; --r-sm: %dpx; --r-md: %dpx; --r-lg: %dpx; --r-xl: %dpx; --r-pill: 999px;"
               % (m["radius"]["xs"], m["radius"]["sm"], m["radius"]["md"],
                  m["radius"]["lg"], m["radius"]["xl"]))
    out.append("  --grid: %dpx;" % m["grid"])
    for k, v in m["size"].items():
        name = re.sub(r"(?<!^)(?=[A-Z])", "-", k).lower()
        out.append("  --s-%s: %dpx;" % (name, v))
    out.append("}")

    for theme_name, th in data["themes"].items():
        out.append("")
        out.append('[data-theme="%s"] {' % theme_name)
        out.append("  --bg: %s;" % th["bg"])
        out.append("  --surface: %s;" % th["surface"])
        out.append("  --elevated: %s;" % th["elevated"])
        out.append("  --raised: %s;" % th["raised"])
        out.append("  --border: %s;" % th["border"])
        out.append("  --border-strong: %s;" % th["borderStrong"])
        out.append("  --text: %s;" % th["text"])
        out.append("  --text-muted: %s;" % th["textMuted"])
        out.append("  --text-faint: %s;" % th["textFaint"])
        out.append("  --danger: %s;" % th["danger"])
        out.append("  --success: %s;" % th["success"])
        out.append("  --warning: %s;" % th["warning"])
        out.append("  --shadow-color: %s;" % th["shadowColor"])
        # дополнительные токены темы (slabShadow, draftLine, ...) -> kebab-case
        for key, value in th.items():
            if key in ("bg", "surface", "elevated", "raised", "border", "borderStrong",
                       "text", "textMuted", "textFaint", "danger", "success", "warning",
                       "shadowColor", "wallpaper", "wallpaperDot", "wallpaperDotAlpha",
                       "label"):
                continue
            name = re.sub(r"(?<!^)(?=[A-Z])", "-", key).lower()
            out.append("  --%s: %s;" % (name, value))
        wp = th["wallpaper"]
        out.append("  --wallpaper: linear-gradient(180deg, %s 0%%, %s 55%%, %s 100%%);" % (wp[0], wp[1], wp[2]))
        out.append("  --wallpaper-dot: %s;" % rgba(th["wallpaperDot"], th["wallpaperDotAlpha"]))
        for key, s in m["shadow"].items():
            alpha = s["alphaDark"] if theme_name == "dark" else s["alphaLight"]
            out.append("  --shadow-%s: %dpx %dpx %dpx %s;" % (key, s["x"], s["y"], s["blur"],
                                                              rgba(th["shadowColor"], alpha)))
        out.append("}")

    # акценты: вариант + hover + wash
    for a in data["accents"]:
        for theme_name in ("light", "dark"):
            out.append("")
            out.append('[data-theme="%s"][data-accent="%s"] {' % (theme_name, a["id"]))
            out.append("  --accent: %s;" % a[theme_name])
            out.append("  --accent-hover: %s;" % a[theme_name + "Hover"])
            out.append("  --accent-on: %s;" % a[theme_name + "On"])
            out.append("  --accent-wash: %s;" % rgba(a[theme_name], 0.16))
            out.append("  --accent-wash-strong: %s;" % rgba(a[theme_name], 0.28))
            out.append("}")

    out.append("")
    out.append(":root {")
    out.append("  --font-ui: %s;" % m["font"]["family"]["ui"])
    out.append("  --font-mono: %s;" % m["font"]["family"]["mono"])
    out.append("  --fs-ui: %dpx; --lh-ui: %dpx;" % (m["font"]["raster"]["ui"], m["font"]["lineHeight"]["ui"]))
    out.append("  --fs-sm: %dpx; --lh-sm: %dpx;" % (m["font"]["raster"]["uiSmall"], m["font"]["lineHeight"]["uiSmall"]))
    out.append("  --fs-lg: %dpx; --lh-lg: %dpx;" % (m["font"]["raster"]["uiLarge"], m["font"]["lineHeight"]["uiLarge"]))
    out.append("  --fs-mono: %dpx; --lh-mono: %dpx;" % (m["font"]["raster"]["monoCell"][0],
                                                       m["font"]["raster"]["monoCell"][1]))
    out.append("  --dur-state: %dms; --dur-enter: %dms; --dur-exit: %dms;" % (m["motion"]["state"],
                                                                               m["motion"]["enter"],
                                                                               m["motion"]["exit"]))
    out.append("  --ease: %s;" % m["motion"]["ease"])
    out.append("}")
    out.append("")
    return "\n".join(out)


SPRITE_RE = re.compile(
    r'<svg xmlns="http://www\.w3\.org/2000/svg" style="display:none" aria-hidden="true">.*?</svg>',
    re.S)


def inject_icons(root: pathlib.Path, sprite: str) -> list[str]:
    """Подставляет спрайт иконок: и по маркеру, и поверх уже вставленного."""
    touched = []
    for path in sorted(root.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        if "<!--ICONS-->" in text:
            new = re.sub(r"[ 	]*<!--ICONS-->", sprite.rstrip(), text)
        elif SPRITE_RE.search(text):
            new = SPRITE_RE.sub(sprite.rstrip(), text)
        else:
            continue
        path.write_text(new, encoding="utf-8")
        touched.append(path.name)
    return touched


def make_light(root: pathlib.Path) -> None:
    src = root / "screens.html"
    if not src.exists():
        return
    light = src.read_text(encoding="utf-8").replace('data-theme="dark"', 'data-theme="light"')
    light = light.replace("COS — «Орбита-2», тёмная тема", "COS — «Орбита-2», светлая тема")
    light = light.replace("экраны, тёмная тема", "экраны, светлая тема")
    (root / "screens-light.html").write_text(light, encoding="utf-8")


def main() -> None:
    data = json.loads(TOKENS.read_text(encoding="utf-8"))
    CSS_OUT.parent.mkdir(parents=True, exist_ok=True)
    CSS_OUT.write_text(build_tokens_css(data), encoding="utf-8")
    sprite = ICONS.read_text(encoding="utf-8")
    touched = inject_icons(ROOT, sprite)
    make_light(ROOT)
    print("css/tokens.css: %d строк" % len(CSS_OUT.read_text(encoding="utf-8").splitlines()))
    print("иконки внедрены: %s" % (", ".join(touched) if touched else "нет маркеров"))
    print("screens-light.html: сгенерирован")


if __name__ == "__main__":
    main()
