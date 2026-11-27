#!/usr/bin/env python3
"""Export each chart on a page built by build.py as its own PNG.

setup (once):  .venv/bin/pip install playwright && .venv/bin/python -m playwright install chromium
usage:         .venv/bin/python -I viz/png.py viz/<name>.html [-o viz/png/<name>] [--dark]

Writes 01-<title>.png, 02-<title>.png, ... at 2x scale, without the table toggles.
"""
import argparse
import os
import re

from playwright.sync_api import sync_playwright


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:50]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("page")
    ap.add_argument("-o", "--out")
    ap.add_argument("--dark", action="store_true")
    ap.add_argument("--width", type=int, default=1000)
    a = ap.parse_args()

    name = os.path.splitext(os.path.basename(a.page))[0]
    out = a.out or os.path.join(os.path.dirname(os.path.abspath(__file__)), "png", name)
    os.makedirs(out, exist_ok=True)
    theme = "dark" if a.dark else "light"

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": a.width, "height": 900}, device_scale_factor=2,
                                color_scheme=theme)
        page.goto("file://" + os.path.abspath(a.page))
        page.evaluate(f"""() => {{
            document.documentElement.dataset.theme = "{theme}";
            document.querySelectorAll("details").forEach(d => d.remove());
        }}""")
        page.wait_for_timeout(200)

        shots = [("summary", page.locator("#tiles"))]
        for card in page.locator("section.card").all():
            if not card.is_visible():
                continue
            shots.append((card.locator("h2").inner_text(), card))
        for i, (title, loc) in enumerate(shots, 1):
            path = os.path.join(out, f"{i:02d}-{slug(title)}.png")
            loc.screenshot(path=path)
            print(path)
        browser.close()


if __name__ == "__main__":
    main()
