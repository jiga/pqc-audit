"""Report stylesheet: editorial type, the navy cover, print (A4, Chrome / WeasyPrint) and screen.

System fonts only (the reports are self-contained and must not fetch anything):
  display  heavy humanist sans    headings, numerals
  serif    book serif             lede, deks, narrative
  sans     UI sans                tables, charts, data
"""
from __future__ import annotations

from urllib.parse import quote

from . import brand


def _lattice_tile() -> str:
    """One repeat of the cover's lattice (basis (40,8), (10,40); a 190×152 cell holds 19 points) as a data: URI."""
    pts = [(x, y) for x, y in brand.lattice_points(190, 152, (40, 8), (10, 40)) if x < 190 and y < 152]
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="190" height="152">'
           f'{brand.dots(pts, 1.6, brand.GRID)}</svg>')
    return "data:image/svg+xml," + quote(svg, safe="")


def css_string(s: str) -> str:
    """A CSS string literal that cannot end the string, the rule or the <style> element."""
    return '"' + "".join(c if c.isalnum() or c in " .,-_:/()·" else f"\\{ord(c):x} " for c in str(s)) + '"'


LATTICE = _lattice_tile()

CSS = """
:root { color-scheme: light;
  --paper:#FBFAF7; --sheet:#FFFFFF; --ink:#0F172A; --ink2:#475569; --ink3:#64748B; --rule:#E2E8F0; --rule2:#CBD5E1;
  --navy:#0B1426; --navy2:#13233D; --grid:#22406A; --teal:#0F766E; --tealb:#2DD4BF; --blue:#257de0; --amber:#B45309;
  --t0:#7a1718; --t1:#b52a2b; --t2:#e05253; --t3:#f0999a; --ok:#006c10;
  --display:"Avenir Next","Avenir","Segoe UI Variable Display","Segoe UI","Helvetica Neue",system-ui,sans-serif;
  --serif:"Iowan Old Style","Charter","Bitstream Charter","Sitka Text",Cambria,Georgia,serif;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",sans-serif;
  --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,monospace; }
* { box-sizing: border-box; }
html, body { background: var(--paper); }
body { margin: 0; color: var(--ink); font: 15px/1.6 var(--sans); -webkit-print-color-adjust: exact;
  print-color-adjust: exact; text-rendering: optimizeLegibility; }
main { max-width: 1120px; margin: 0 auto; padding: 8px 40px 80px; }
h1, h2, h3 { font-family: var(--display); color: var(--ink); }
h2 { font-size: 34px; line-height: 1.1; margin: 8px 0 8px; font-weight: 700; letter-spacing: -0.02em;
  max-width: 900px; text-wrap: balance; }
h3 { font-size: 17px; line-height: 1.3; margin: 22px 0 6px; font-weight: 650; letter-spacing: -0.005em; }
p { margin: 6px 0 12px; }
a { color: #1757ac; }
b, strong { font-weight: 650; }

/* ---------- cover */
.cover { position: relative; overflow: hidden; color: #CBD5E1; background-color: var(--navy);
  background-image: url("LATTICE"); background-size: 190px 152px;
  padding: 36px max(40px, calc((100% - 1120px) / 2 + 40px)) 40px; display: flex; flex-direction: column; gap: 22px;
  min-height: 600px; }
.cover .top { display: flex; align-items: center; gap: 14px; }
.cover .top svg { width: 46px; height: 46px; display: block; }
.cover .wordmark { font: 700 21px/1 var(--display); color: #F8FAFC; letter-spacing: -0.01em; }
.cover .doctype { margin-left: auto; font: 700 12px/1.2 var(--sans); letter-spacing: .16em; text-transform: uppercase;
  color: var(--tealb); border: 1px solid #2B4F80; border-radius: 999px; padding: 7px 14px; }
.cover .titles { margin-top: 34px; max-width: min(920px, calc(100% - 330px)); }
.cover .kicker { color: var(--tealb); }
.cover h1 { font: 800 66px/1.0 var(--display); color: #F8FAFC; margin: 14px 0 16px; letter-spacing: -0.035em;
  overflow-wrap: anywhere; text-wrap: balance; }
.cover .deck { font: 400 21px/1.45 var(--serif); color: #CBD5E1; margin: 0; max-width: 780px; }
.cover .meta { color: #94A3B8; font-size: 13px; margin-top: 12px; max-width: 900px; }
.cover .hero { display: grid; grid-template-columns: auto repeat(3, minmax(0, 1fr)); gap: 30px; align-items: center;
  margin-top: auto; border-top: 1px solid #2B4F80; padding-top: 26px; }
.cover .hero .ring svg { width: 168px; height: 168px; display: block; }
.cover .stat .l { font: 700 11.5px/1.3 var(--sans); letter-spacing: .12em; text-transform: uppercase;
  color: var(--tealb); }
.cover .stat .v { font: 700 46px/1.05 var(--display); color: #F8FAFC; margin: 8px 0 6px; letter-spacing: -0.02em; }
.cover .stat .v small { font-size: 18px; color: #94A3B8; font-weight: 600; margin-left: 2px; }
.cover .stat .s { color: #94A3B8; font-size: 13px; line-height: 1.4; }
.cover .vec { position: absolute; right: max(36px, calc((100% - 1120px) / 2 + 36px)); top: 150px; }
.cover .vec svg { width: 300px; height: auto; display: block; }
.cover .colophon { font-size: 12px; color: #64748B; }

/* ---------- editorial sections */
.sec { margin-top: 72px; }
.sec-h { border-top: 3px solid var(--ink); padding-top: 14px; margin-bottom: 24px; }
.kicker { font: 700 12px/1.2 var(--sans); letter-spacing: .16em; text-transform: uppercase; color: var(--teal); }
.kicker .n { color: var(--ink3); margin-right: 10px; font-variant-numeric: tabular-nums; }
.dek { font: 400 19px/1.5 var(--serif); color: var(--ink2); margin: 8px 0 0; max-width: 820px; }
.lede { font: 400 17.5px/1.68 var(--serif); columns: 2 320px; column-gap: 44px; column-rule: 1px solid var(--rule);
  hyphens: auto; }
.lede p { margin: 0 0 12px; text-align: left; }
.lede ul { margin: 0 0 12px; padding-left: 20px; clear: left; }
.lede li { margin: 0 0 6px; break-inside: avoid; }
.lede p:first-child::first-letter { float: left; font: 700 72px/0.8 var(--serif); margin: 7px 10px 0 0;
  color: var(--teal); }
.lede b { font-family: var(--sans); font-size: .92em; }
.notes { font: 400 16.5px/1.65 var(--serif); max-width: 820px; }
.notes code { font-size: 13px; }
aside.risk { margin: 26px 0 0; padding: 18px 22px 14px; background: #EEF6F5; border-top: 3px solid var(--teal);
  display: grid; grid-template-columns: 150px 1fr; gap: 20px; break-inside: avoid; }
aside.risk .kicker { padding-top: 3px; }
aside.risk p { margin: 0; font: 400 16px/1.6 var(--serif); }

/* KPI strip */
.kpis { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); border-top: 1px solid var(--ink);
  border-bottom: 1px solid var(--ink); margin: 0 0 30px; }
.kpi { padding: 16px 18px 14px; border-left: 1px solid var(--rule); }
.kpi:first-child { border-left: 0; padding-left: 0; }
.kpi .l { font: 700 11px/1.3 var(--sans); letter-spacing: .12em; text-transform: uppercase; color: var(--ink3); }
.kpi .v { font: 700 38px/1.05 var(--display); margin: 8px 0 6px; letter-spacing: -0.02em; color: var(--ink); }
.kpi .v small { font-size: 16px; color: var(--ink3); font-weight: 600; margin-left: 2px; }
.kpi .v.date { font-size: 25px; padding-top: 9px; }
.kpi .s { color: var(--ink2); font-size: 12.5px; line-height: 1.4; }

/* figures */
figure.fig { margin: 0 0 30px; break-inside: avoid; }
figure.fig > svg, .chartbox svg { display: block; }
.fig-h { margin: 0 0 12px; font: 400 14px/1.5 var(--sans); color: var(--ink2); max-width: 860px; }
.fig-h b { display: block; font: 700 17px/1.3 var(--display); color: var(--ink); margin-bottom: 2px; }
.src { font: 400 12px/1.45 var(--sans); color: var(--ink3); margin-top: 10px; max-width: 860px; }
.grid2 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 34px 44px; }
.grid2 > .fig { margin: 0; }

/* dark explainer */
.explainer { background-color: var(--navy); background-image: url("LATTICE"); background-size: 190px 152px;
  color: #CBD5E1; border-radius: 18px; padding: 30px 32px 26px; display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 26px 32px; break-inside: avoid; }
.explainer h3 { color: #F8FAFC; margin: 0 0 6px; font-size: 19px; }
.explainer p { font: 400 15px/1.6 var(--serif); color: #CBD5E1; margin: 0 0 14px; }
.explainer .src { color: #94A3B8; }
.explainer svg { border-radius: 10px; max-width: 100% !important; }

/* tables */
table { border-collapse: collapse; width: 100%; font: 13px/1.45 var(--sans); }
th { text-align: left; font: 700 10.5px/1.3 var(--sans); letter-spacing: .1em; text-transform: uppercase;
  color: var(--ink3); border-bottom: 2px solid var(--ink); padding: 8px 10px; vertical-align: bottom; }
td { border-bottom: 1px solid var(--rule); padding: 9px 10px; vertical-align: top; }
tbody tr:last-child td { border-bottom: 1px solid var(--ink); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
td.date { white-space: nowrap; font-variant-numeric: tabular-nums; }
td.rank { font: 700 22px/1 var(--display); color: var(--rule2); width: 44px; padding-top: 10px; }
tr.tP0 td:first-child { box-shadow: inset 4px 0 0 var(--t0); } tr.tP1 td:first-child { box-shadow: inset 4px 0 0 var(--t1); }
tr.tP2 td:first-child { box-shadow: inset 4px 0 0 var(--t2); } tr.tP3 td:first-child { box-shadow: inset 4px 0 0 var(--t3); }
td.title { font-weight: 600; }
tr { break-inside: avoid; }
table.top { table-layout: fixed; }
table.compact { font-size: 12.5px; } table.compact td { padding: 6px 10px; }
.card { background: var(--sheet); border: 1px solid var(--rule); border-radius: 10px; padding: 16px 20px; margin: 14px 0; }
.card.flow { break-inside: auto; }
.card h3:first-child { margin-top: 0; }

/* decisions */
ol.decisions { list-style: none; counter-reset: d; padding: 0; margin: 0; display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 22px 44px; }
ol.decisions li { counter-increment: d; font: 400 16px/1.5 var(--serif); padding-top: 10px;
  border-top: 1px solid var(--rule2); break-inside: avoid; display: grid; grid-template-columns: 46px minmax(0, 1fr);
  gap: 0 8px; }
ol.decisions li::before { content: counter(d, decimal-leading-zero); font: 800 26px/1 var(--display);
  color: var(--teal); letter-spacing: -0.02em; padding-top: 2px; }
.back { columns: 2 300px; column-gap: 40px; font-size: 13px; line-height: 1.6; color: var(--ink2); }
.back p { margin: 0 0 10px; break-inside: avoid; }

/* badges, pills, code */
.badge { display: inline-block; min-width: 28px; text-align: center; padding: 1px 7px; border-radius: 999px;
  font: 700 11px/1.5 var(--sans); color: #fff; }
.b-P0 { background: var(--t0); } .b-P1 { background: var(--t1); } .b-P2 { background: var(--t2); }
.b-P3 { background: var(--t3); color: #191919; }
.pill { display: inline-block; padding: 0 8px; border: 1px solid var(--rule2); border-radius: 999px; font-size: 11px;
  color: var(--ink2); background: var(--sheet); }
code { font-family: var(--mono); font-size: 12px; background: #EEF2F6; padding: 1px 5px; border-radius: 4px;
  overflow-wrap: anywhere; }
td code.key { white-space: nowrap; }
pre { font-family: var(--mono); background: var(--navy); color: #E2E8F0; padding: 12px 14px; border-radius: 8px;
  font-size: 11.5px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; margin: 6px 0 12px; }
ul.tight, ol.tight { margin: 4px 0 10px; padding-left: 20px; } ul.tight li, ol.tight li { margin: 3px 0; }
.muted { color: var(--ink2); }
.small { font-size: 12.5px; }
.callout { border-left: 3px solid var(--teal); background: #EEF6F5; padding: 10px 14px; border-radius: 0 6px 6px 0; }

/* engineering issue cards */
details.issue { background: var(--sheet); border: 1px solid var(--rule); border-left: 5px solid var(--t3);
  border-radius: 8px; margin: 10px 0; padding: 10px 18px; }
details.issue[data-tier="P0"] { border-left-color: var(--t0); } details.issue[data-tier="P1"] { border-left-color: var(--t1); }
details.issue[data-tier="P2"] { border-left-color: var(--t2); }
details.issue > summary { cursor: pointer; list-style: none; display: flex; gap: 10px; align-items: baseline;
  flex-wrap: wrap; }
details.issue > summary::-webkit-details-marker { display: none; }
details.issue[open] > summary { border-bottom: 1px solid var(--rule); padding-bottom: 10px; margin-bottom: 10px; }
.sumtitle { font: 650 15px/1.4 var(--display); flex: 1 1 360px; }
dl.facts { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 8px 18px; margin: 4px 0 12px;
  font-size: 12.5px; }
dl.facts div { border-top: 1px solid var(--rule); padding-top: 5px; }
dl.facts dt { font: 700 10px/1.3 var(--sans); letter-spacing: .1em; text-transform: uppercase; color: var(--ink3); }
dl.facts dd { margin: 2px 0 0; }
details.issue h3 { font-size: 14px; margin: 16px 0 6px; }
.filters { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; background: var(--sheet);
  border: 1px solid var(--rule); border-radius: 10px; padding: 10px 14px; position: sticky; top: 0; z-index: 2;
  margin-bottom: 8px; }
.filters input[type=search] { font: inherit; padding: 5px 9px; border: 1px solid var(--rule2); border-radius: 6px;
  min-width: 260px; }
.filters button { font: inherit; padding: 4px 10px; border: 1px solid var(--rule2); border-radius: 6px;
  background: #fff; cursor: pointer; }
footer { margin-top: 56px; color: var(--ink3); font-size: 12px; border-top: 1px solid var(--ink); padding-top: 10px;
  display: flex; gap: 10px; align-items: center; }
footer svg { width: 20px; height: 20px; flex: none; }

/* ---------- print: A4, full-bleed cover, running footer */
@page { size: A4; margin: 16mm 15mm 17mm;
  @bottom-left { content: RUNNER; font: 7.5pt system-ui, sans-serif; color: #64748B; }
  @bottom-right { content: counter(page); font: 700 8pt system-ui, sans-serif; color: #0F172A; } }
@page cover { margin: 0; @bottom-left { content: none; } @bottom-right { content: none; } }
@media print {
  html, body { background: #fff; }
  body { font-size: 9.6pt; line-height: 1.5; }
  main { max-width: none; padding: 0; }
  .noprint { display: none !important; }
  .cover { page: cover; width: 210mm; height: 296.5mm; min-height: 0; padding: 20mm 17mm 17mm; break-after: page;
    gap: 16px; }
  .cover .vec { right: 15mm; top: 118mm; } .cover .vec svg { width: 74mm; }
  .cover .titles { max-width: none; }
  .cover h1 { font-size: 50pt; }
  .cover .deck { font-size: 15pt; }
  .cover .hero { gap: 18px; }
  .cover .hero .ring svg { width: 132px; height: 132px; }
  .cover .stat .v { font-size: 30pt; }
  .sec { margin-top: 30px; }
  .sec.pb { break-before: page; margin-top: 0; }
  .sec-h { margin-bottom: 14px; break-after: avoid; break-inside: avoid; }
  h2 { font-size: 22pt; }
  h3 { break-after: avoid; }
  .dek { font-size: 12.5pt; }
  .lede { font-size: 10.6pt; line-height: 1.58; column-gap: 9mm; }
  .lede p:first-child::first-letter { font-size: 44pt; }
  .notes { font-size: 10.5pt; }
  aside.risk { grid-template-columns: 34mm 1fr; padding: 10px 16px 8px; margin-top: 14px; }
  aside.risk p { font-size: 10pt; }
  .kpis { margin-bottom: 18px; }
  .kpi { padding: 10px 12px; } .kpi .v { font-size: 22pt; } .kpi .v.date { font-size: 14pt; padding-top: 5px; }
  .grid2 { grid-template-columns: minmax(0, 1fr); gap: 16px; }
  .explainer { grid-template-columns: minmax(0, 1fr); padding: 18px 22px 12px; gap: 12px; }
  .explainer p { font-size: 10pt; }
  table { font-size: 8.6pt; } th { font-size: 6.8pt; } td { padding: 5px 7px; } th { padding: 6px 7px; }
  td.rank { font-size: 15pt; width: 30px; }
  ol.decisions { gap: 12px 9mm; }
  ol.decisions li { font-size: 10.3pt; padding-top: 6px; }
  ol.decisions li { grid-template-columns: 30px minmax(0, 1fr); }
  ol.decisions li::before { font-size: 16pt; }
  .back { font-size: 8.4pt; break-inside: avoid; }   /* the short back matter reads as one block */
  a { color: inherit; text-decoration: none; }
  details.issue { break-inside: auto; padding: 8px 14px; }
  details.issue > summary { break-after: avoid; }
  pre { font-size: 7.8pt; }
  footer { margin-top: 24px; break-before: avoid; break-inside: avoid; }   /* never alone on a last page */
}
@media screen and (max-width: 860px) {
  main { padding: 8px 18px 60px; }
  .cover { padding: 24px 18px 28px; min-height: 0; }
  .cover h1 { font-size: 40px; } .cover .deck { font-size: 17px; }
  .cover .hero { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .cover .vec { display: none; }
  .cover .titles { max-width: none; }
  .cover .wordmark, .cover .doctype { white-space: nowrap; }
  .cover .doctype { font-size: 10px; letter-spacing: .1em; padding: 6px 10px; }
  h2 { font-size: 26px; }
  .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .kpi { border-left: 0; padding-left: 0; }
  .grid2, .explainer, ol.decisions { grid-template-columns: minmax(0, 1fr); }
  aside.risk { grid-template-columns: 1fr; gap: 6px; }
}
""".replace("LATTICE", LATTICE)


def page_css(runner: str) -> str:
    """The stylesheet with this report's running footer."""
    return CSS.replace("RUNNER", css_string(runner))


__all__ = ["CSS", "LATTICE", "css_string", "page_css"]
