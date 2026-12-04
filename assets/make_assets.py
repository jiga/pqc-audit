#!/usr/bin/env python3
"""Rebuild the repository's brand assets from the engine's mark (skills/pqc-audit/scripts/pqcaudit/reports/brand.py).

    python3 assets/make_assets.py            # write logo.svg, banner.svg, social-preview.svg
    python3 assets/make_assets.py --png      # also render banner.png, social-preview.png and logo.png with headless Chrome
    python3 assets/make_assets.py --check    # exit 1 if a committed SVG differs from what this script writes

The PNGs are what README and GitHub show: an SVG served as an image renders its text in the viewer's fonts.
"""
from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "skills" / "pqc-audit" / "scripts"))

from pqcaudit.reports import brand  # noqa: E402
from pqcaudit.reports.pdf import find_browser  # noqa: E402

SANS = "'Avenir Next','Segoe UI','Helvetica Neue',Arial,sans-serif"
STEPS = ("Inventory", "Assess risk", "Triage", "Implement")


def _arrow(x1: float, y1: float, x2: float, y2: float, color: str, width: float, head: float) -> str:
    ang = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
    s, c = math.sin(ang) * head * 0.55, math.cos(ang) * head * 0.55
    return (f'<line x1="{x1}" y1="{y1}" x2="{bx:.1f}" y2="{by:.1f}" stroke="{color}" stroke-width="{width}" '
            f'stroke-linecap="round"/><path d="M{x2},{y2} L{bx + s:.1f},{by - c:.1f} L{bx - s:.1f},{by + c:.1f} Z" '
            f'fill="{color}"/>')


def _text(x: float, y: float, s: str, size: int, fill: str, weight: int = 400, spacing: float = 0) -> str:
    return (f'<text x="{x}" y="{y}" font-family="{SANS}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'letter-spacing="{spacing:g}">{s}</text>')


def _steps() -> str:
    return f' <tspan fill="{brand.AMBER}">→</tspan> '.join(STEPS)


def card(w: int, h: int, mark_xy: tuple, mark_scale: float, title_xy: tuple, title_size: int, vec_origin: tuple) -> str:
    body: List[str] = [f'<rect width="{w}" height="{h}" fill="{brand.NAVY}"/>',
                       brand.dots(brand.lattice_points(w, h, (40, 8), (10, 40), pad=4), 2, brand.GRID, 0.9)]
    ox, oy = vec_origin
    body += [_arrow(ox, oy, ox + 130, oy - 26, brand.AMBER, 5, 16), _arrow(ox, oy, ox + 32, oy - 70, brand.TEAL, 5, 16),
             f'<circle cx="{ox}" cy="{oy}" r="6" fill="{brand.WHITE}"/>',
             f'<g transform="translate({mark_xy[0]},{mark_xy[1]}) scale({mark_scale:g})">{brand.glyph()}</g>']
    tx, ty = title_xy
    body += [_text(tx, ty, "pqc-audit", title_size, brand.WHITE, 700, -1),
             _text(tx + 4, ty + title_size * 0.6, brand.TAGLINE, round(title_size * 0.29), "#CBD5E1"),
             _text(tx + 4, ty + title_size * 1.3, _steps(), round(title_size * 0.25), brand.TEAL, 600)]
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" '
            f'aria-label="pqc-audit: {brand.TAGLINE}">' + "".join(body) + "</svg>\n")


def build() -> dict:
    return {
        "logo.svg": brand.logo_svg(),
        "banner.svg": card(1280, 400, (72, 72), 2.0, (392, 190), 96, (1070, 356)),
        "social-preview.svg": card(1280, 640, (76, 176), 2.4, (416, 300), 104, (1060, 580)),
    }


def render_png(browser: str, svg_path: Path, png_path: Path, w: int, h: int) -> None:
    with tempfile.TemporaryDirectory(prefix="pqc-assets-") as prof:
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={prof}",
                        "--force-device-scale-factor=2", "--default-background-color=00000000",
                        f"--window-size={w},{h}", f"--screenshot={png_path}", svg_path.as_uri()],
                       check=True, capture_output=True, timeout=60)


def render_logo_png(browser: str, png_path: Path) -> None:
    """512 x 512 with transparent corners: the plugin icon Codex shows (its manifests take PNG logos)."""
    with tempfile.TemporaryDirectory(prefix="pqc-logo-") as d:
        svg = Path(d) / "logo.svg"
        svg.write_text(brand.mark(size=256))
        render_png(browser, svg, png_path, 256, 256)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--png", action="store_true", help="also render the PNGs (needs Chrome/Chromium)")
    ap.add_argument("--check", action="store_true", help="only compare the committed SVGs")
    a = ap.parse_args()
    files = build()
    if a.check:
        stale = [n for n, t in files.items() if not (HERE / n).is_file() or (HERE / n).read_text() != t]
        print("stale: " + ", ".join(stale) if stale else "assets up to date")
        return 1 if stale else 0
    for name, text in files.items():
        (HERE / name).write_text(text)
    if a.png:
        browser = find_browser()
        if not browser:
            print("no Chrome/Chromium found; SVGs written, PNGs not rendered", file=sys.stderr)
            return 1
        render_png(browser, HERE / "banner.svg", HERE / "banner.png", 1280, 400)
        render_png(browser, HERE / "social-preview.svg", HERE / "social-preview.png", 1280, 640)
        render_logo_png(browser, HERE / "logo.png")
    print("wrote " + ", ".join(sorted(files) + (["banner.png", "logo.png", "social-preview.png"] if a.png else [])))
    return 0


if __name__ == "__main__":
    os.umask(0o022)
    sys.exit(main())
