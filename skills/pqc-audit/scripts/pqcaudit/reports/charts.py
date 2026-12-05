"""Dependency-free SVG charts for the reports.

Palettes (checked with the dataviz validator, scripts/validate_palette.py):
  tiers      ordinal red ramp  P0 #7a1718  P1 #b52a2b  P2 #e05253  P3 #f0999a   --ordinal, paper #FBFAF7: all pass
             (always text-labelled)
  heatmap    sequential blue #cce3fd ... #0e3d7e: one hue, light -> dark; the light end may recede (sequential)
  single     slot 1 blue #257de0 (3.95:1 on paper)
  steps      the six NSA action cards, reference categorical slots 1-6 on white: all pass; four sit below 3:1, so every
             card carries its number and name (relief rule)
  dark       explainer panels on navy #0B1426: d1 #338ced  d2 #d28e05  d3 #00a888, --mode dark --pairs all: all pass
  status     critical #eb6263 / good #0aac23 on navy: deutan dE 4.7, so they always ship with a cross / tick icon and a
             label, never colour alone
Charts use CSS classes so the HTML page owns the colours; standalone .svg files embed the same CSS.
Every mark carries a <title> tooltip; every chart has a table twin in the report.
"""
from __future__ import annotations

import html
from datetime import date
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

FONT = 'system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif'
SEQ = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
TIER_CLS = {"P0": "t0", "P1": "t1", "P2": "t2", "P3": "t3"}

CSS = f"""
.pq-chart {{ font-family: {FONT}; font-size: 12px; }}
.pq-chart text {{ fill: #0F172A; }}
.pq-chart .ink2 {{ fill: #475569; }}
.pq-chart .title {{ font-size: 13px; font-weight: 600; }}
.pq-chart .strong {{ font-weight: 700; }}
.pq-chart .inv {{ fill: #ffffff; }}
.pq-chart .grid {{ stroke: #E2E8F0; stroke-width: 1; }}
.pq-chart .axis {{ stroke: #CBD5E1; stroke-width: 1; }}
.pq-chart .today {{ stroke: #0F172A; stroke-width: 1.5; }}
.pq-chart .ms {{ stroke: #64748B; stroke-width: 1; }}
.pq-chart .s1 {{ fill: #257de0; }}
.pq-chart .t0 {{ fill: #7a1718; }} .pq-chart .t1 {{ fill: #b52a2b; }}
.pq-chart .t2 {{ fill: #e05253; }} .pq-chart .t3 {{ fill: #f0999a; }}
.pq-chart .empty {{ fill: #F1F5F9; }}
.pq-chart .track {{ fill: #E2E8F0; }}
.pq-chart .ribbon {{ fill: #257de0; opacity: .26; }}
.pq-chart g:hover > .ribbon {{ opacity: .5; }}
.pq-chart .node {{ fill: #0F172A; }}
.pq-dark text {{ fill: #E2E8F0; }}
.pq-dark .ink2 {{ fill: #94A3B8; }}
.pq-dark .ink-on {{ fill: #0B1426; font-weight: 700; }}
.pq-dark .grid {{ stroke: #22406A; }}
.pq-dark .axis {{ stroke: #3B5B8A; }}
.pq-dark .bg {{ fill: #0B1426; }}
.pq-dark .panel {{ fill: #13233D; stroke: #22406A; }}
.pq-chart .d1 {{ fill: #338ced; }} .pq-chart .d2 {{ fill: #d28e05; }} .pq-chart .d3 {{ fill: #00a888; }}
.pq-chart .crit {{ fill: #eb6263; }} .pq-chart .good {{ fill: #0aac23; }}
.pq-chart .hatch {{ fill: url(#pq-hatch); }}
"""


def _e(s: Any) -> str:
    return html.escape(str(s), quote=True)


def _svg(w: int, h: int, body: List[str], label: str, cls: str = "") -> str:
    return (f'<svg class="pq-chart{" " + cls if cls else ""}" viewBox="0 0 {w} {h}" width="100%" role="img" '
            f'aria-label="{_e(label)}" '
            f'xmlns="http://www.w3.org/2000/svg" preserveAspectRatio="xMinYMin meet" '
            f'style="max-width:{w}px">' + "".join(body) + "</svg>")


def standalone(svg: str) -> str:
    """Make an inline chart a self-contained .svg file (embeds the CSS)."""
    return svg.replace('xmlns="http://www.w3.org/2000/svg"',
                       'xmlns="http://www.w3.org/2000/svg"', 1).replace(
        ">", f"><style>{CSS}</style><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>", 1)


def _hbar_path(x: float, y: float, w: float, h: float, r: float = 4.0) -> str:
    """Bar anchored at x with a rounded data end (right side)."""
    if w <= 0:
        return ""
    r = min(r, w, h / 2)
    return (f"M{x:.1f},{y:.1f}h{w - r:.1f}a{r},{r} 0 0 1 {r},{r}v{h - 2 * r:.1f}"
            f"a{r},{r} 0 0 1 {-r},{r}h{-(w - r):.1f}z")


def _fit(px: float, font: float = 12.0) -> int:
    """Characters that fit in px at the given font size (system sans averages ~0.55em)."""
    return max(4, int((px - 12) / (font * 0.55)))


def _count(n: int, one: str) -> str:
    """'1 issue', '2 issues'."""
    return f"{n} {one}" + ("" if n == 1 else "s")


def _trunc(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


# ------------------------------------------------------------------ bars

def hbar(items: Sequence[Dict[str, Any]], *, label: str, width: int = 640, label_w: int = 190,
         max_value: Optional[float] = None, fmt: Callable[[float], str] = lambda v: f"{v:g}",
         bar_h: int = 16, row_gap: int = 10, default_cls: str = "s1") -> str:
    """Horizontal bars. items: {label, value (None = n/a), cls?, tip?}."""
    vals = [i["value"] for i in items if i.get("value") is not None]
    mx = max_value if max_value is not None else (max(vals) if vals else 1) or 1
    plot_w = width - label_w - 56
    h = len(items) * (bar_h + row_gap) + 8
    b: List[str] = [f'<line class="axis" x1="{label_w}" y1="2" x2="{label_w}" y2="{h - 4}"/>']
    for n, it in enumerate(items):
        y = 4 + n * (bar_h + row_gap)
        tip = it.get("tip") or f"{it['label']}: {fmt(it['value']) if it.get('value') is not None else 'n/a'}"
        b.append(f'<g><title>{_e(tip)}</title>')
        b.append(f'<text x="{label_w - 8}" y="{y + bar_h - 4}" text-anchor="end">'
                 f'{_e(_trunc(str(it["label"]), _fit(label_w)))}</text>')
        v = it.get("value")
        if v is None:
            b.append(f'<text class="ink2" x="{label_w + 6}" y="{y + bar_h - 4}">n/a</text></g>')
            continue
        w = plot_w * (v / mx) if mx else 0
        b.append(f'<path class="{it.get("cls") or default_cls}" d="{_hbar_path(label_w, y, max(w, 1.5 if v else 0), bar_h)}"/>')
        b.append(f'<text x="{label_w + w + 6:.1f}" y="{y + bar_h - 4}">{_e(fmt(v))}</text>')
        b.append("</g>")
    return _svg(width, h, b, label)


def tier_bars(tiers: Dict[str, int], labels: Dict[str, str], *, width: int = 640) -> str:
    items = [{"label": f"{t}  {labels[t]}", "value": tiers.get(t, 0), "cls": TIER_CLS[t],
              "tip": f"{t} ({labels[t]}): {tiers.get(t, 0)} open issues"} for t in ("P0", "P1", "P2", "P3")]
    return hbar(items, label="Open issues by priority tier", width=width, label_w=230)


def legend(entries: Sequence[Tuple[str, str]], x: int = 0, y: int = 0) -> List[str]:
    out, cx = [], x
    for cls, text in entries:
        out.append(f'<rect class="{cls}" x="{cx}" y="{y}" width="10" height="10" rx="2"/>'
                   f'<text class="ink2" x="{cx + 14}" y="{y + 9}">{_e(text)}</text>')
        cx += 22 + 7 * len(text)
    return out


def stacked_tiers(rows: Sequence[Tuple[str, Dict[str, int]]], *, label: str, width: int = 640,
                  label_w: int = 190, bar_h: int = 16, row_gap: int = 10) -> str:
    """One stacked bar per row, segments P0..P3, 2px surface gaps, legend on top."""
    tiers = ("P0", "P1", "P2", "P3")
    mx = max((sum(r[1].get(t, 0) for t in tiers) for r in rows), default=1) or 1
    plot_w = width - label_w - 40
    top = 24
    h = top + len(rows) * (bar_h + row_gap) + 6
    b: List[str] = legend([(TIER_CLS[t], t) for t in tiers], x=label_w, y=2)
    b.append(f'<line class="axis" x1="{label_w}" y1="{top - 2}" x2="{label_w}" y2="{h - 4}"/>')
    for n, (name, counts) in enumerate(rows):
        y = top + n * (bar_h + row_gap)
        total = sum(counts.get(t, 0) for t in tiers)
        b.append(f'<text x="{label_w - 8}" y="{y + bar_h - 4}" text-anchor="end">{_e(_trunc(name, _fit(label_w)))}</text>')
        x = float(label_w)
        segs = [(t, counts.get(t, 0)) for t in tiers if counts.get(t, 0)]
        for k, (t, c) in enumerate(segs):
            w = plot_w * c / mx
            last = k == len(segs) - 1
            seg_w = max(1.0, w - (0 if last else 2))
            d = _hbar_path(x, y, seg_w, bar_h) if last else f"M{x:.1f},{y}h{seg_w:.1f}v{bar_h}h{-seg_w:.1f}z"
            tip = f"{name}: {_count(c, t + ' issue')}"
            b.append(f'<g><title>{_e(tip)}</title><path class="{TIER_CLS[t]}" d="{d}"/>')
            if seg_w >= 18:
                ink = "inv" if t in ("P0", "P1", "P2") else ""
                b.append(f'<text class="{ink}" x="{x + seg_w / 2:.1f}" y="{y + bar_h - 4}" text-anchor="middle">{c}</text>')
            b.append("</g>")
            x += w
        b.append(f'<text class="ink2" x="{x + 6:.1f}" y="{y + bar_h - 4}">{total}</text>')
    return _svg(width, h, b, label)


# --------------------------------------------------------------- heatmap

HEAT_LABEL = {"mission-critical": "mission-crit."}


def heatmap(rows: Sequence[str], cols: Sequence[str], cells: Dict[str, Dict[str, Dict[str, Any]]], *,
            label: str, row_title: str = "Exposure", col_title: str = "Business criticality",
            width: int = 640) -> str:
    left, top = 96, 44
    cw = (width - left - 8) / len(cols)
    ch = 34
    mx = max((cells[r][c]["issues"] for r in rows for c in cols), default=0) or 1
    h = top + ch * len(rows) + 48
    b: List[str] = [f'<text class="ink2" x="{left}" y="14">{_e(col_title)} →</text>']
    for j, c in enumerate(cols):
        b.append(f'<text class="ink2" x="{left + j * cw + cw / 2:.1f}" y="{top - 8}" text-anchor="middle">{_e(c)}</text>')
    b.append(f'<text class="ink2" x="8" y="{top - 8}">{_e(row_title)} ↓</text>')
    for i, r in enumerate(rows):
        y = top + i * ch
        b.append(f'<text x="{left - 8}" y="{y + ch / 2 + 4:.1f}" text-anchor="end">{_e(r)}</text>')
        for j, c in enumerate(cols):
            cell = cells[r][c]
            n = cell["issues"]
            x = left + j * cw
            if n:
                k = min(len(SEQ) - 1, int(round((len(SEQ) - 1) * (n / mx))))
                fill, ink = SEQ[k], ("inv" if k >= 3 else "")
            else:
                fill, ink = None, "ink2"
            tip = f"{r}, {c}: {_count(n, 'open issue')}" + (f", highest score {cell['max']:.0f}" if n else "")
            rect = (f'<rect x="{x + 1:.1f}" y="{y + 1}" width="{cw - 2:.1f}" height="{ch - 2}" rx="3" '
                    + (f'fill="{fill}"' if fill else 'class="empty"') + "/>")
            b.append(f"<g><title>{_e(tip)}</title>{rect}"
                     f'<text class="{ink}" x="{x + cw / 2:.1f}" y="{y + ch / 2 + 4:.1f}" text-anchor="middle">'
                     f'{n if n else "·"}</text></g>')
    ly = top + ch * len(rows) + 18
    b.append(f'<text class="ink2" x="{left}" y="{ly + 9}">fewer</text>')
    for k, col in enumerate(SEQ):
        b.append(f'<rect x="{left + 44 + k * 22}" y="{ly}" width="20" height="10" rx="2" fill="{col}"/>')
    b.append(f'<text class="ink2" x="{left + 44 + len(SEQ) * 22 + 6}" y="{ly + 9}">more open issues</text>')
    return _svg(width, h, b, label)


# ----------------------------------------------------------------- gantt

def _d(s: str) -> date:
    return date.fromisoformat(s)


def gantt(rows: Sequence[Dict[str, Any]], milestones: Sequence[Dict[str, str]], *, start: str, label: str,
          width: int = 900, label_w: int = 236) -> str:
    """rows: {label, segments: [(tier, end_date)], tip?}. Each row runs from `start`; consecutive segments are
    coloured by tier (most urgent first) so a workstream's urgent part and its tail read separately.
    Milestones after `start` are drawn as solid hairlines labelled at the top."""
    ms = sorted((m for m in milestones if m["date"] > start), key=lambda m: m["date"])
    ends = [_d(e) for r in rows for _, e in r["segments"]] + [_d(m["date"]) for m in ms]
    s0 = date(_d(start).year, 1, 1)
    e0 = date(max(ends + [_d(start)]).year + 1, 1, 1)
    span = (e0 - s0).days or 1
    plot_w = width - label_w - 84
    X = lambda d: label_w + plot_w * ((d - s0).days / span)  # noqa: E731
    bar_h, gap = 14, 8
    top = 26 + 3 * 14
    h = top + len(rows) * (bar_h + gap) + 30
    b: List[str] = legend([(TIER_CLS[t], t) for t in ("P0", "P1", "P2", "P3")], x=label_w, y=2)
    for yr in range(s0.year, e0.year + 1):
        x = X(date(yr, 1, 1))
        b.append(f'<line class="grid" x1="{x:.1f}" y1="{top - 4}" x2="{x:.1f}" y2="{h - 22}"/>'
                 f'<text class="ink2" x="{x + 3:.1f}" y="{h - 8}">{yr}</text>')
    tx = X(_d(start))
    b.append(f'<line class="today" x1="{tx:.1f}" y1="{top - 18}" x2="{tx:.1f}" y2="{h - 22}"/>'
             f'<text x="{tx + 3:.1f}" y="{top - 8}" font-size="11">today</text>')
    for k, m in enumerate(ms):
        x = X(_d(m["date"]))
        ty = 30 + (k % 2) * 14
        b.append(f'<g><title>{_e(m["date"] + ": " + m["label"])}</title>'
                 f'<line class="ms" x1="{x:.1f}" y1="{ty + 3}" x2="{x:.1f}" y2="{h - 22}"/>'
                 f'<text class="ink2" x="{x + 3:.1f}" y="{ty}" font-size="11">{_e(m["date"])}</text></g>')
    for n, r in enumerate(rows):
        y = top + n * (bar_h + gap)
        tip = r.get("tip") or r["label"]
        b.append(f'<g><title>{_e(tip)}</title>'
                 f'<text x="{label_w - 8}" y="{y + bar_h - 3}" text-anchor="end">{_e(_trunc(r["label"], _fit(label_w)))}</text>')
        x_prev = X(_d(start))
        last_end = start
        segs = r["segments"]
        for k, (tier, end) in enumerate(segs):
            x2 = max(x_prev + 2.0, X(_d(end)))
            is_last = k == len(segs) - 1
            w = (x2 - x_prev) - (0 if is_last else 2)
            d = _hbar_path(x_prev, y, max(2.0, w), bar_h) if is_last else \
                f"M{x_prev:.1f},{y}h{max(1.0, w):.1f}v{bar_h}h{-max(1.0, w):.1f}z"
            b.append(f'<path class="{TIER_CLS.get(tier, "s1")}" d="{d}"/>')
            x_prev, last_end = x2, end
        b.append(f'<text class="ink2" x="{x_prev + 5:.1f}" y="{y + bar_h - 3}" font-size="11">{_e(last_end)}</text></g>')
    return _svg(width, h, b, label)


# ----------------------------------------------------------------- meter

def meter(value: float, *, width: int = 220, label: str = "PQC readiness") -> str:
    v = max(0.0, min(100.0, value))
    w = (width - 2) * v / 100
    body = [f'<rect class="track" x="0" y="0" width="{width}" height="8" rx="4"/>']
    if w > 0:
        body.append(f'<path class="s1" d="{_hbar_path(0, 0, max(w, 4), 8)}"/>')
    body.insert(0, f"<title>{_e(f'{label}: {v:.0f} / 100')}</title>")
    return _svg(width, 8, body, f"{label} {v:.0f} of 100")
