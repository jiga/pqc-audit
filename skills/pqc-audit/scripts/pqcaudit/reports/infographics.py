"""Explainer diagrams for the reports: inline SVG, no dependencies, every label escaped.

Two families, sharing the chart CSS in charts.py:
  light system diagrams  action_pipeline, milestone_ribbon, migration_map (labelled boxes and arrows)
  dark explainers        mosca, quantum_impact, readiness_ring (navy ground, few colours, one idea each)
Each builder is pure: the same input gives the same bytes, and empty input gives a valid, labelled SVG.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import date
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .charts import _count, _e, _fit, _svg, _trunc

# reference categorical slots 1-6 (validated on white, see charts.py); identity only, every card is also numbered
STEP_HUES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"]
INK, INK2, RULE, PAPER = "#0F172A", "#475569", "#CBD5E1", "#FBFAF7"


def _tint(hexcol: str, k: float = 0.1) -> str:
    """hexcol mixed with white: k of the colour, 1-k of white."""
    r, g, b = (int(hexcol[i:i + 2], 16) for i in (1, 3, 5))
    return "#{:02x}{:02x}{:02x}".format(*(round(255 - (255 - c) * k) for c in (r, g, b)))


def wrap(text: str, width: int, max_lines: int) -> List[str]:
    """Greedy word wrap to `width` characters; the last kept line gets an ellipsis if text was cut."""
    words, lines, cur = str(text).split(), [], ""
    for w in words:
        if len(w) > width:
            w = _trunc(w, width)
        if not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= width:
            cur += " " + w
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = _trunc(lines[-1] + " …", width) if len(lines[-1]) + 2 > width else lines[-1] + " …"
    return lines or [""]


def _lines(x: float, y: float, lines: Sequence[str], lh: float, cls: str = "", anchor: str = "start",
           size: Optional[float] = None) -> str:
    c = f' class="{cls}"' if cls else ""
    fs = f' font-size="{size:g}"' if size else ""
    return "".join(f'<text{c}{fs} x="{x:.1f}" y="{y + k * lh:.1f}" text-anchor="{anchor}">{_e(s)}</text>'
                   for k, s in enumerate(lines))


def _arrow(x1: float, y1: float, x2: float, y2: float, color: str = INK2, width: float = 2.0,
           head: float = 9.0) -> str:
    ang = math.atan2(y2 - y1, x2 - x1)
    bx, by = x2 - head * math.cos(ang), y2 - head * math.sin(ang)
    s, c = math.sin(ang) * head * 0.55, math.cos(ang) * head * 0.55
    return (f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{bx:.1f}" y2="{by:.1f}" stroke="{color}" stroke-width="{width}" '
            f'stroke-linecap="round"/><path d="M{x2:.1f},{y2:.1f} L{bx + s:.1f},{by - c:.1f} '
            f'L{bx - s:.1f},{by + c:.1f} Z" fill="{color}"/>')


# ------------------------------------------------------------------ cover pieces

def basis_vectors() -> str:
    """A lattice cell: two basis vectors, the parallelogram they span and the points around it (cover decoration;
    the caller marks it aria-hidden)."""
    o, b1, b2 = (40.0, 190.0), (150.0, -34.0), (38.0, -130.0)
    pts = [(o[0] + i * b1[0] + j * b2[0], o[1] + i * b1[1] + j * b2[1]) for i in range(-1, 3) for j in range(-1, 3)]
    dots = "".join(f'<circle cx="{x:.0f}" cy="{y:.0f}" r="4" fill="#4FA3FF" opacity=".75"/>'
                   for x, y in pts if 0 <= x <= 300 and 0 <= y <= 220)
    c1, c2 = (o[0] + b1[0], o[1] + b1[1]), (o[0] + b2[0], o[1] + b2[1])
    c3 = (c1[0] + b2[0], c1[1] + b2[1])
    cell = (f'<path d="M{o[0]:.0f},{o[1]:.0f} L{c1[0]:.0f},{c1[1]:.0f} L{c3[0]:.0f},{c3[1]:.0f} '
            f'L{c2[0]:.0f},{c2[1]:.0f} Z" fill="#2DD4BF" fill-opacity=".10" stroke="#2DD4BF" stroke-opacity=".5" '
            f'stroke-dasharray="5 5"/>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 300 220" width="300" height="220" focusable="false">'
            + dots + cell + _arrow(o[0], o[1], c1[0], c1[1], "#FBBF24", 4, 15)
            + _arrow(o[0], o[1], c2[0], c2[1], "#2DD4BF", 4, 15)
            + f'<circle cx="{o[0]:.0f}" cy="{o[1]:.0f}" r="6" fill="#F8FAFC"/></svg>')


# ------------------------------------------------------------------ readiness ring (cover hero)

def readiness_ring(value: float, *, size: int = 176, label: str = "PQC readiness") -> str:
    v = max(0.0, min(100.0, float(value)))
    r = size / 2 - 12
    circ = 2 * math.pi * r
    c = size / 2
    arc = (f'<circle cx="{c:g}" cy="{c:g}" r="{r:g}" fill="none" stroke="#2DD4BF" stroke-width="14" '
           f'stroke-linecap="round" stroke-dasharray="{circ * v / 100:.1f} {circ:.1f}" '
           f'transform="rotate(-90 {c:g} {c:g})"/>') if v > 0 else ""
    body = [f"<title>{_e(f'{label}: {v:.0f} / 100')}</title>",
            f'<circle cx="{c:g}" cy="{c:g}" r="{r:g}" fill="none" stroke="#22406A" stroke-width="14"/>', arc,
            f'<text x="{c:g}" y="{c + size * 0.09:.1f}" text-anchor="middle" font-size="{size * 0.3:.0f}" '
            f'font-weight="700">{v:.0f}</text>',
            f'<text class="ink2" x="{c:g}" y="{c + size * 0.23:.1f}" text-anchor="middle" font-size="{size * 0.085:.0f}">'
            f'of 100</text>']
    return _svg(size, size, body, f"{label} {v:.0f} of 100", "pq-dark ring")


# ------------------------------------------------------------------ NSA six actions as a pipeline

def _icon(n: int, col: str) -> str:
    st = f'fill="none" stroke="{col}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"'
    return {
        1: f'<path {st} d="M8 6h14M8 12h14M8 18h14"/><circle cx="3" cy="6" r="1.6" fill="{col}"/>'
           f'<circle cx="3" cy="12" r="1.6" fill="{col}"/><circle cx="3" cy="18" r="1.6" fill="{col}"/>',
        2: f'<path {st} d="M2 8h18l-4-4M22 16H4l4 4"/>',
        3: f'<path {st} d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z"/><path {st} d="M8.5 12l2.5 2.5 4.5-5"/>',
        4: f'<path {st} d="M5 2h10l4 4v16H5z"/><path {st} d="M8 11h8M8 15h5"/><circle cx="16" cy="18" r="2.2" {st}/>',
        5: f'<path {st} d="M12 2l9 5v10l-9 5-9-5V7z"/><path {st} d="M3 7l9 5 9-5M12 12v10"/>',
        6: f'<path {st} d="M1.5 12S5.5 5 12 5s10.5 7 10.5 7-4 7-10.5 7S1.5 12 1.5 12z"/><circle cx="12" cy="12" r="3" '
           f'{st}/>',
    }.get(n, "")


def action_pipeline(acts: Dict[int, Dict[str, Any]], *, label: str = "NSA's six actions") -> str:
    """Six numbered step cards in reading order (1-3 across, then 4-6), each with its readiness ring and open-issue
    count. acts: {n: {name, short?, readiness (None = no usages), issues, context_coverage?}}."""
    cw, chh, gx, gy, x0, y0 = 284, 164, 54, 56, 4, 4
    w, h = x0 * 2 + 3 * cw + 2 * gx, y0 * 2 + 2 * chh + gy
    pos = {n: (x0 + ((n - 1) % 3) * (cw + gx), y0 + ((n - 1) // 3) * (chh + gy)) for n in range(1, 7)}
    b: List[str] = []
    for n in range(1, 4):                                   # connectors first, so cards sit on top
        if n < 3:
            x, y = pos[n]
            b.append(_arrow(x + cw + 6, y + chh / 2, x + cw + gx - 6, y + chh / 2))
        x, y = pos[n + 3]
        if n < 3:
            b.append(_arrow(x + cw + 6, y + chh / 2, x + cw + gx - 6, y + chh / 2))
    x3, y3 = pos[3]
    x4, y4 = pos[4]
    mid = y3 + chh + gy / 2
    b.append(f'<path d="M{x3 + cw / 2:.1f},{y3 + chh + 4:.1f} V{mid:.1f} H{x4 + cw / 2:.1f}" fill="none" '
             f'stroke="{INK2}" stroke-width="2" stroke-linejoin="round"/>')
    b.append(_arrow(x4 + cw / 2, mid, x4 + cw / 2, y4 - 4))
    for n in range(1, 7):
        a = acts.get(n) or {"name": f"Action {n}", "readiness": None, "issues": 0}
        hue = STEP_HUES[n - 1]
        x, y = pos[n]
        ready = a.get("readiness")
        name = str(a.get("short") or a.get("name") or f"Action {n}")
        tip = (f"Action {n}: {a.get('name', name)} - "
               + (f"{ready:.0f}% ready" if ready is not None else "no usages in scope")
               + f", {a.get('issues', 0)} open issues")
        b.append(f'<g><title>{_e(tip)}</title>'
                 f'<rect x="{x}" y="{y}" width="{cw}" height="{chh}" rx="14" fill="{_tint(hue, 0.1)}" stroke="{hue}" '
                 f'stroke-width="2"/>'
                 f'<circle cx="{x + 30}" cy="{y + 30}" r="16" fill="#ffffff" stroke="{hue}" stroke-width="2.5"/>'
                 f'<text x="{x + 30}" y="{y + 35.5}" text-anchor="middle" font-size="15" class="strong">{n}</text>'
                 f'<g transform="translate({x + cw - 40},{y + 18})">{_icon(n, hue)}</g>'
                 + _lines(x + 56, y + 29, wrap(name, 19, 2), 20, "strong", size=16.5))
        rc, rr = (x + 52, y + chh - 48), 30
        circ = 2 * math.pi * rr
        b.append(f'<circle cx="{rc[0]}" cy="{rc[1]}" r="{rr}" fill="#ffffff" stroke="#E2E8F0" stroke-width="8"/>')
        if ready:
            b.append(f'<circle cx="{rc[0]}" cy="{rc[1]}" r="{rr}" fill="none" stroke="#257de0" stroke-width="8" '
                     f'stroke-dasharray="{circ * min(100.0, ready) / 100:.1f} {circ:.1f}" '
                     f'transform="rotate(-90 {rc[0]} {rc[1]})"/>')
        b.append(f'<text x="{rc[0]}" y="{rc[1] + 5}" text-anchor="middle" font-size="15" class="strong">'
                 f'{f"{ready:.0f}%" if ready is not None else "n/a"}</text>')
        iss = int(a.get("issues", 0) or 0)
        b.append(f'<text x="{x + 98}" y="{rc[1] - 1}" font-size="28" class="strong">{iss}</text>'
                 f'<text class="ink2" x="{x + 98}" y="{rc[1] + 18}" font-size="13.5">'
                 f'open issue{"" if iss == 1 else "s"}</text>')
        cov = a.get("context_coverage")
        if n == 1 and cov is not None:
            b.append(f'<text class="ink2" x="{x + 98}" y="{rc[1] + 35}" font-size="13">'
                     f'owner context {float(cov):.0f}% complete</text>')
        b.append("</g>")
    return _svg(w, h, b, label)


# ------------------------------------------------------------------ Mosca's inequality (dark explainer)

def mosca(x: float, y: float, z: float, *, crqc_year: int, as_of: str, illustrative: bool,
          label: str = "Mosca's inequality") -> str:
    """x = years the data must stay secret, y = years to migrate, z = years from `as_of` to the CRQC planning year.
    Row 1 is migration then secrecy (x + y) for data sent today; row 2 is z. The overhang past z is the exposure.
    The axis starts at `as_of`; its ticks sit on 1 January of each calendar year."""
    w, h = 600, 240
    left, right = 24, 24
    span = max(x + y, z, 1.0) * 1.12
    step = 1 if span <= 8 else 2 if span <= 16 else 5
    sx = (w - left - right) / span
    X = lambda t: left + t * sx  # noqa: E731
    r1, r2, bh = 96, 170, 30
    halo = 'stroke="#0B1426" stroke-width="5" paint-order="stroke" stroke-linejoin="round"'
    b: List[str] = ['<defs><pattern id="pq-hatch" width="7" height="7" patternUnits="userSpaceOnUse" '
                    'patternTransform="rotate(45)"><rect width="7" height="7" fill="#0B1426"/>'
                    '<rect width="3" height="7" fill="#eb6263"/></pattern></defs>',
                    f'<rect class="bg" width="{w}" height="{h}"/>']
    exposed = x + y > z
    sym = "&gt;" if exposed else "≤"
    b.append(f'<text x="{left}" y="40" font-size="26" font-family="Iowan Old Style,Charter,Georgia,serif" '
             f'font-style="italic">x + y {sym} z</text>'
             f'<text class="ink2" x="{left + 150}" y="40" font-size="14">'
             f'{_e(f"{x:g} + {y:g} {chr(62) if exposed else chr(8804)} {z:.1f} years")}</text>')
    start = date.fromisoformat(as_of)
    for yr in range(start.year + 1, start.year + int(span) + 2):
        t = (date(yr, 1, 1) - start).days / 365.25
        if t > span or yr % step:
            continue
        gx = X(t)
        b.append(f'<line class="grid" x1="{gx:.1f}" y1="{r1 - 26}" x2="{gx:.1f}" y2="{r2 + bh + 8}"/>'
                 f'<text class="ink2" x="{gx:.1f}" y="{r2 + bh + 26}" text-anchor="middle" font-size="11">'
                 f'{yr}</text>')
    # row 1: migration (y) then secrecy (x)
    b.append(f'<g><title>{_e(f"y: {y:g} years to migrate")}</title><rect class="d2" x="{X(0):.1f}" y="{r1}" '
             f'width="{max(2.0, y * sx - 2):.1f}" height="{bh}" rx="4"/>'
             + (f'<text class="ink-on" x="{X(0) + 8:.1f}" y="{r1 + 20}" font-size="12">y {y:g}</text>'
                if y * sx > 44 else "") + "</g>")
    b.append(f'<g><title>{_e(f"x: {x:g} years of required secrecy")}</title><rect class="d1" x="{X(y):.1f}" '
             f'y="{r1}" width="{max(2.0, x * sx):.1f}" height="{bh}" rx="4"/>'
             + (f'<text class="ink-on" x="{X(y) + 8:.1f}" y="{r1 + 20}" font-size="12">x {x:g}</text>'
                if x * sx > 44 else "") + "</g>")
    # row 2: time to CRQC (z)
    b.append(f'<g><title>{_e(f"z: {z:.1f} years until {crqc_year}")}</title><rect class="d3" x="{X(0):.1f}" '
             f'y="{r2}" width="{max(2.0, z * sx):.1f}" height="{bh}" rx="4"/>'
             + (f'<text class="ink-on" x="{X(0) + 8:.1f}" y="{r2 + 20}" font-size="12">z {z:.1f}</text>'
                if z * sx > 50 else "") + "</g>")
    zx = X(z)
    b.append(f'<line class="crqc" x1="{zx:.1f}" y1="{r1 - 26}" x2="{zx:.1f}" y2="{r2 + bh + 8}" stroke="#E2E8F0" '
             f'stroke-width="1.5" stroke-dasharray="4 4"/>')
    # labels last: their halo masks the grid and the CRQC line
    b.append(f'<text {halo} x="{min(zx + 6, w - right - 80):.1f}" y="{r1 - 30}" font-size="12" class="strong">'
             f'CRQC {crqc_year}</text>'
             f'<text class="ink2" {halo} x="{left}" y="{r1 - 10}" font-size="12">Data sent today: migrate (y), then '
             f'it must stay secret (x)</text>'
             f'<text class="ink2" {halo} x="{left}" y="{r2 - 10}" font-size="12">Time until the CRQC planning year (z)'
             f'</text>')
    if exposed:
        ex = x + y - z
        b.append(f'<g><title>{_e(f"Exposed: {ex:.1f} years past {crqc_year}")}</title>'
                 f'<rect class="hatch" x="{zx:.1f}" y="{r1 - 4}" width="{ex * sx:.1f}" height="{bh + 8}" rx="3" '
                 f'stroke="#eb6263" stroke-width="1.5"/></g>')
        lx = min(zx + ex * sx / 2, w - right - 60)
        b.append(f'<text {halo} x="{lx:.1f}" y="{r1 + bh + 24}" text-anchor="middle" font-size="12" class="strong">'
                 f'✕ exposed {ex:.1f} y</text>')
    else:
        b.append(f'<text x="{X(x + y) + 6:.1f}" y="{r1 + 20}" font-size="12">✓ {z - x - y:.1f} y margin</text>')
    if illustrative:
        b.append(f'<text class="ink2" x="{w - right}" y="40" text-anchor="end" font-size="11">illustrative values'
                 f'</text>')
    return _svg(w, h, b, label, "pq-dark")


# ------------------------------------------------------------------ what quantum breaks (dark explainer)

def quantum_impact(profile: str, *, label: str = "What a quantum computer breaks") -> str:
    w, h = 640, 270
    # RFC 9958 section 3.1: Grover's search runs serially, so AES-128 holds in practice; AES-256 is CNSA 2.0 compliance
    keep = "AES-256 and SHA-384 or larger (CNSA 2.0)" if profile == "cnsa2" else "AES-128 or larger, SHA-256 or larger"
    cols = [
        ("crit", "✕", "Broken by Shor's algorithm", "Public-key cryptography",
         ["RSA encryption and signatures", "Diffie-Hellman, ECDH, X25519", "ECDSA, EdDSA, DSA"],
         "Replace with ML-KEM, ML-DSA, SLH-DSA"),
        ("good", "✓", "Not broken by Grover's search", "Symmetric ciphers and hashes",
         ["AES (Grover cannot run in parallel)", "SHA-2 and SHA-3 hashes", "HMAC and KDFs built on them"],
         f"Keep: {keep}"),
    ]
    b: List[str] = [f'<rect class="bg" width="{w}" height="{h}"/>']
    pw, gap = (w - 16 - 16) / 2, 16
    for k, (cls, icon, head, sub, items, act) in enumerate(cols):
        x = k * (pw + gap)
        b.append(f'<rect class="panel" x="{x + 1:.1f}" y="1" width="{pw - 2:.1f}" height="{h - 2}" rx="12" '
                 f'stroke-width="1"/>'
                 f'<circle class="{cls}" cx="{x + 30:.1f}" cy="34" r="14"/>'
                 f'<text x="{x + 30:.1f}" y="39.5" text-anchor="middle" font-size="16" class="ink-on">{icon}</text>'
                 f'<text x="{x + 54:.1f}" y="31" font-size="13.5" class="strong">{_e(_trunc(head, 32))}</text>'
                 f'<text class="ink2" x="{x + 54:.1f}" y="49" font-size="12">{_e(sub)}</text>')
        for n, it in enumerate(items):
            yy = 92 + n * 34
            b.append(f'<circle class="{cls}" cx="{x + 26:.1f}" cy="{yy - 4}" r="4"/>'
                     f'<text x="{x + 40:.1f}" y="{yy}" font-size="13">{_e(_trunc(it, 38))}</text>')
        b.append(f'<line class="grid" x1="{x + 18:.1f}" y1="{h - 62}" x2="{x + pw - 18:.1f}" y2="{h - 62}"/>'
                 + _lines(x + 18, h - 38, wrap("→ " + act, 40, 2), 17, size=13))
    return _svg(w, h, b, label, "pq-dark")


# ------------------------------------------------------------------ regulatory milestones as a timeline

def milestone_ribbon(milestones: Sequence[Dict[str, str]], *, today: str,
                     label: str = "Regulatory milestones") -> str:
    w = 760
    ms = sorted(milestones, key=lambda m: m["date"])
    years = [int(m["date"][:4]) for m in ms] + [int(today[:4])]
    y0, y1 = min(years), max(years) + 1
    left, right = 20, 20
    span = (date(y1, 1, 1) - date(y0, 1, 1)).days or 1
    X = lambda d: left + (w - left - right) * ((date.fromisoformat(d) - date(y0, 1, 1)).days / span)  # noqa: E731
    lw, lane_h = 220, 76                                    # label box width; lane pitch
    lanes_end: Dict[int, float] = {}
    placed: List[Tuple[Dict[str, str], float, int]] = []
    order = [-1, 1, -2, 2, -3, 3]                           # above / below, nearest first
    for m in ms:
        x = X(m["date"])
        bx = min(max(x - 8, left), w - right - lw)
        lane = next((ln for ln in order if lanes_end.get(ln, -1e9) < bx - 12), order[-1])
        lanes_end[lane] = bx + lw
        placed.append((m, bx, lane))
    up = max([-ln for _, _, ln in placed if ln < 0] + [0])
    down = max([ln for _, _, ln in placed if ln > 0] + [0])
    axis_y = 24 + up * lane_h + 22
    h = int(axis_y + max(down * lane_h + 40, 44))
    # drawn back to front: stems, axis ticks and labels (haloed so stems pass behind), today, markers, labels
    halo = f'stroke="{PAPER}" stroke-width="4" paint-order="stroke" stroke-linejoin="round"'
    b: List[str] = [f'<line x1="{left}" y1="{axis_y}" x2="{w - right}" y2="{axis_y}" stroke="{INK}" stroke-width="2"/>']
    rows = []
    for m, bx, lane in placed:
        x = X(m["date"])
        above = lane < 0
        ly = axis_y - (abs(lane) * lane_h) + 6 if above else axis_y + 54 + (lane - 1) * lane_h
        b.append(f'<line x1="{x:.1f}" y1="{axis_y}" x2="{x:.1f}" y2="{ly + 52 if above else ly - 14:.1f}" '
                 f'stroke="{RULE}" stroke-width="1.5"/>')
        rows.append((m, x, bx, ly))
    tx = X(today)
    for yr in range(y0, y1 + 1):
        gx = X(f"{yr}-01-01")
        b.append(f'<line class="axis" x1="{gx:.1f}" y1="{axis_y - 5}" x2="{gx:.1f}" y2="{axis_y + 5}"/>')
        if abs(gx - tx) > 32:                               # "today" takes the slot of a year it sits on
            b.append(f'<text class="ink2" {halo} x="{gx:.1f}" y="{axis_y + 19}" text-anchor="middle" '
                     f'font-size="11">{yr}</text>')
    b.append(f'<rect x="{tx - 2:.1f}" y="{axis_y - 13}" width="4" height="26" rx="2" fill="{INK}"/>'
             f'<text {halo} x="{tx:.1f}" y="{axis_y + 19}" text-anchor="middle" font-size="11" class="strong">'
             f'today</text>')
    for m, x, bx, ly in rows:
        past = m["date"] <= today
        b.append(f'<g><title>{_e(m["date"] + ": " + m["label"])}</title>'
                 f'<circle cx="{x:.1f}" cy="{axis_y}" r="6" fill="{"#ffffff" if past else "#d28e05"}" '
                 f'stroke="{INK2 if past else "#d28e05"}" stroke-width="2"/>'
                 f'<text {halo} x="{bx:.1f}" y="{ly:.1f}" font-size="12" class="strong">{_e(m["date"])}</text>'
                 + _lines(bx, ly + 16, wrap(m["label"], _fit(lw, 11.5) + 2, 3), 14.5, "ink2", size=11)
                 + "</g>")
    return _svg(w, h, b, label)


# ------------------------------------------------------------------ algorithms found -> workstreams that fix them

def migration_flows(issues: Sequence[Dict[str, Any]], workstreams: Sequence[Dict[str, Any]],
                    top: int = 8) -> Tuple[List[Tuple[str, int]], List[Tuple[str, int]], Dict[Tuple[str, str], int]]:
    """(left nodes, right nodes, links): algorithm -> workstream counts over the issues the plan assigns.
    Nodes past `top` fold into "Other"."""
    ws_of: Dict[str, str] = {}
    for w in workstreams:
        for iid in w.get("issues", []):
            ws_of.setdefault(iid, str(w.get("short") or w.get("title") or w.get("key")))
    pairs = [(str(i.get("algorithm") or "unknown"), ws_of[i["id"]]) for i in issues if i.get("id") in ws_of]
    lc, rc = Counter(a for a, _ in pairs), Counter(r for _, r in pairs)

    def fold(c: Counter, other: str) -> Dict[str, str]:
        keep = [k for k, _ in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:top]]
        return {k: (k if k in keep or len(c) <= top + 1 else other) for k in c}

    lmap, rmap = fold(lc, "Other algorithms"), fold(rc, "Other workstreams")
    links: Dict[Tuple[str, str], int] = defaultdict(int)
    for a, r in pairs:
        links[(lmap[a], rmap[r])] += 1

    def nodes(m: Dict[str, str], c: Counter) -> List[Tuple[str, int]]:
        agg: Dict[str, int] = defaultdict(int)
        for k, v in c.items():
            agg[m[k]] += v
        return sorted(agg.items(), key=lambda kv: (kv[0].startswith("Other "), -kv[1], kv[0]))

    return nodes(lmap, lc), nodes(rmap, rc), dict(links)


def migration_map(issues: Sequence[Dict[str, Any]], workstreams: Sequence[Dict[str, Any]], *,
                  label: str = "Algorithms found and the workstreams that replace them") -> str:
    left_n, right_n, links = migration_flows(issues, workstreams)
    w = 760
    if not links:
        return _svg(w, 40, ['<text class="ink2" x="0" y="24">No open issues to migrate.</text>'], label)
    total = sum(links.values())
    n = max(len(left_n), len(right_n))
    gap, h_avail = 10, max(220, n * 40)
    lx, rx, bar = 210, 500, 10
    ls = (h_avail - gap * (len(left_n) - 1)) / total
    rs = (h_avail - gap * (len(right_n) - 1)) / total
    s = min(ls, rs)
    top = 30

    def layout(nodes: List[Tuple[str, int]]) -> Dict[str, List[float]]:
        out, y = {}, float(top)
        used = sum(v for _, v in nodes) * s + gap * (len(nodes) - 1)
        y += (h_avail - used) / 2
        for k, v in nodes:
            out[k] = [y, y + v * s, y]                     # top, bottom, next free y for ribbons
            y += v * s + gap
        return out

    L, R = layout(left_n), layout(right_n)
    h = int(top + h_avail + 16)
    b: List[str] = [f'<text class="ink2 strong" x="{lx + bar}" y="14" text-anchor="end" font-size="11">'
                    f'ALGORITHM FOUND</text>'
                    f'<text class="ink2 strong" x="{rx}" y="14" font-size="11">WORKSTREAM THAT FIXES IT</text>']
    lorder = {k: i for i, (k, _) in enumerate(left_n)}
    rorder = {k: i for i, (k, _) in enumerate(right_n)}
    for (a, r), c in sorted(links.items(), key=lambda kv: (lorder[kv[0][0]], rorder[kv[0][1]])):
        t = c * s
        ya, yb = L[a][2], R[r][2]
        L[a][2] += t
        R[r][2] += t
        x1, x2, mx = lx + bar, rx, (lx + bar + rx) / 2
        d = (f"M{x1},{ya:.1f} C{mx},{ya:.1f} {mx},{yb:.1f} {x2},{yb:.1f} V{yb + t:.1f} "
             f"C{mx},{yb + t:.1f} {mx},{ya + t:.1f} {x1},{ya + t:.1f} Z")
        tip = f"{a} → {r}: {_count(c, 'issue')}"
        b.append(f'<g><title>{_e(tip)}</title><path class="ribbon" d="{d}"/></g>')
    for k, v in left_n:
        y_t, y_b, _ = L[k]
        tip = f"{k}: {_count(v, 'issue')}"
        b.append(f'<g><title>{_e(tip)}</title><rect class="s1" x="{lx}" y="{y_t:.1f}" width="{bar}" '
                 f'height="{max(2.0, y_b - y_t):.1f}" rx="2"/>'
                 f'<text x="{lx - 8}" y="{(y_t + y_b) / 2 + 4:.1f}" text-anchor="end">'
                 f'{_e(_trunc(k, _fit(lx - 40)))} <tspan class="ink2">{v}</tspan></text></g>')
    for k, v in right_n:
        y_t, y_b, _ = R[k]
        tip = f"{k}: {_count(v, 'issue')}"
        b.append(f'<g><title>{_e(tip)}</title><rect class="node" x="{rx}" y="{y_t:.1f}" '
                 f'width="{bar}" height="{max(2.0, y_b - y_t):.1f}" rx="2"/>'
                 f'<text x="{rx + bar + 8}" y="{(y_t + y_b) / 2 + 4:.1f}">'
                 f'{_e(_trunc(k, _fit(w - rx - bar - 40)))} <tspan class="ink2">{v}</tspan></text></g>')
    return _svg(w, h, b, label)


__all__ = ["STEP_HUES", "wrap", "basis_vectors", "readiness_ring", "action_pipeline", "mosca", "quantum_impact", "milestone_ribbon",
           "migration_flows", "migration_map"]
