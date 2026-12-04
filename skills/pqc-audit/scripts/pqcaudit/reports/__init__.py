"""Report generation: writes every artefact for one scored assessment into an output directory."""
from __future__ import annotations

import json
import os
import shutil
from typing import Any, Dict, List

from ..planner import render_checklist_md, render_plan_md
from . import charts, exports, html
from .pdf import html_to_pdf


def _write(path: str, text: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def write_reports(scored: Dict[str, Any], plan: Dict[str, Any], outdir: str, pdf: bool = False) -> Dict[str, Any]:
    outdir = os.path.abspath(outdir)
    written: List[str] = []
    notes: List[str] = []
    ch = html.build_charts(scored, plan)
    for name, svg in ch.items():
        written.append(_write(os.path.join(outdir, "charts", f"{name}.svg"), charts.standalone(svg)))
    exec_html = html.render_executive(scored, plan, ch)
    eng_html = html.render_engineering(scored, plan, ch)
    written.append(_write(os.path.join(outdir, "executive.html"), exec_html))
    written.append(_write(os.path.join(outdir, "engineering.html"), eng_html))
    written.append(_write(os.path.join(outdir, "PQC_REMEDIATION_PLAN.md"), render_plan_md(scored, plan)))
    written.append(_write(os.path.join(outdir, "checklist.md"), render_checklist_md(scored)))
    written.append(_write(os.path.join(outdir, "EXECUTIVE_SUMMARY.md"), exports.summary_md(scored, plan)))
    written.append(_write(os.path.join(outdir, "findings.csv"), exports.findings_csv(scored)))
    written.append(_write(os.path.join(outdir, "issues.csv"), exports.issues_csv(scored)))
    written.append(_write(os.path.join(outdir, "findings.sarif"), json.dumps(exports.sarif(scored), indent=2)))
    written.append(_write(os.path.join(outdir, "cbom.cdx.json"), json.dumps(exports.cbom(scored), indent=2)))
    if pdf:
        for kind, renderer in (("executive", html.render_executive), ("engineering", html.render_engineering)):
            src = _write(os.path.join(outdir, ".print", f"{kind}.html"), renderer(scored, plan, ch, print_mode=True))
            ok, info = html_to_pdf(src, os.path.join(outdir, f"{kind}.pdf"))
            if ok:
                written.append(os.path.join(outdir, f"{kind}.pdf"))
            else:
                notes.append(f"{kind}.pdf not generated: {info}")
        shutil.rmtree(os.path.join(outdir, ".print"), ignore_errors=True)
    return {"outdir": outdir, "written": written, "notes": notes}


__all__ = ["write_reports"]
