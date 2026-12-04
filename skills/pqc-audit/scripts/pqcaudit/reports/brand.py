"""The pqc-audit mark ("Lattice Lock"): a padlock whose body is a lattice, on a lattice ground.

One source for the reports (cover, favicon) and the repository's assets/logo.svg. Colours are brand tokens, not chart
colours: chart palettes live in charts.py and are validated separately.
"""
from __future__ import annotations

import html
from typing import List, Tuple
from urllib.parse import quote

NAVY = "#0B1426"      # ground
NAVY2 = "#13233D"     # lock body
GRID = "#22406A"      # lattice dots on navy
BLUE = "#4FA3FF"      # lock outline and body lattice
TEAL = "#2DD4BF"      # shackle
AMBER = "#FBBF24"     # keyhole
WHITE = "#F8FAFC"

TAGLINE = "Post-quantum readiness audits for code and infrastructure"


def lattice_points(w: float, h: float, b1: Tuple[float, float], b2: Tuple[float, float],
                   pad: float = 0.0) -> List[Tuple[float, float]]:
    """Points of the lattice spanned by b1, b2 that fall inside [−pad, w+pad] × [−pad, h+pad], in a stable order."""
    n = int(max(w, h) / max(1.0, min(abs(b1[0]) or 1.0, abs(b2[1]) or 1.0))) + 4
    seen, out = set(), []
    for i in range(-n, n + 1):
        for j in range(-n, n + 1):
            x, y = i * b1[0] + j * b2[0], i * b1[1] + j * b2[1]
            key = (round(x, 1), round(y, 1))
            if -pad <= x <= w + pad and -pad <= y <= h + pad and key not in seen:
                seen.add(key)
                out.append(key)
    return sorted(out, key=lambda p: (p[1], p[0]))


def dots(points: List[Tuple[float, float]], r: float, fill: str, opacity: float = 1.0) -> str:
    op = "" if opacity == 1.0 else f' opacity="{opacity:g}"'
    return "".join(f'<circle cx="{x:g}" cy="{y:g}" r="{r:g}" fill="{fill}"{op}/>' for x, y in points)


def glyph() -> str:
    """The padlock alone, in a 128×128 box: for use on a navy ground."""
    body = []
    for i in range(4):
        for j in range(3):
            if (i, j) not in ((1, 1), (2, 1)):            # keyhole sits in the middle of the body lattice
                body.append((40 + i * 16, 68 + j * 15))
    return (f'<path d="M44 60 V45 a20 20 0 0 1 40 0 V60" fill="none" stroke="{TEAL}" stroke-width="9" '
            f'stroke-linecap="round"/>'
            f'<rect x="28" y="56" width="72" height="54" rx="12" fill="{NAVY2}" stroke="{BLUE}" stroke-width="3"/>'
            + dots(body, 2.6, BLUE)
            + f'<circle cx="64" cy="80" r="6.5" fill="{AMBER}"/><rect x="61" y="82" width="6" height="14" rx="3" '
              f'fill="{AMBER}"/>')


def mark(uid: str = "pqm", size: int = 128, label: str = "pqc-audit") -> str:
    """The app-icon mark: rounded navy tile, lattice ground, padlock. `uid` keeps the clip id unique in a page."""
    ground = dots(lattice_points(128, 128, (16, 4), (5, 16), pad=2), 1.5, GRID)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="{size}" height="{size}" '
            f'role="img" aria-label="{html.escape(label)}"><defs><clipPath id="{uid}-c"><rect width="128" height="128" rx="28"/>'
            f'</clipPath></defs><rect width="128" height="128" rx="28" fill="{NAVY}"/>'
            f'<g clip-path="url(#{uid}-c)">{ground}</g>{glyph()}</svg>')


def logo_svg() -> str:
    """assets/logo.svg, byte for byte."""
    return mark() + "\n"


def favicon_href() -> str:
    """A data: URI for <link rel="icon">: no network, no extra file."""
    return "data:image/svg+xml," + quote(mark(uid="fav", size=64), safe="")


__all__ = ["NAVY", "NAVY2", "GRID", "BLUE", "TEAL", "AMBER", "WHITE", "TAGLINE", "lattice_points", "dots", "glyph",
           "mark", "logo_svg", "favicon_href"]
