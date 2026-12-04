"""Executive and engineering HTML reports (self-contained, print-ready for PDF)."""
from __future__ import annotations

import html
import re
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

from .. import playbooks
from ..context import DEFAULT_CONTEXT
from ..model import PQ_SAFE, INFO, TOOL_VERSION, target_name
from ..planner import _snippets, platform_of
from ..risk import (MIGRATION_YEARS, NO_WORK_TRIAGE, NSA_ACTIONS, NSA_ACTIONS_SHORT, TIER_LABEL, TIERS, handwritten_in,
                    lead_fix, second_secret_in)
from . import brand, charts, infographics, style

PROFILE_SHORT = {"cnsa2": "CNSA 2.0", "nist": "NIST PQC", "eo14412": "EO 14412"}

JS = """
(function(){
  const q = document.getElementById('q'); if (!q) return;
  const boxes = Array.from(document.querySelectorAll('.tf'));
  const items = Array.from(document.querySelectorAll('details.issue'));
  const shown = document.getElementById('shown');
  function apply(){
    const s = q.value.trim().toLowerCase();
    const on = new Set(boxes.filter(b => b.checked).map(b => b.value));
    let n = 0;
    items.forEach(el => { const ok = on.has(el.dataset.tier) && (!s || el.dataset.text.includes(s));
      el.style.display = ok ? '' : 'none'; if (ok) n++; });
    shown.textContent = n;
  }
  q.addEventListener('input', apply); boxes.forEach(b => b.addEventListener('change', apply));
  document.getElementById('expand').onclick = () => items.forEach(d => d.open = true);
  document.getElementById('collapse').onclick = () => items.forEach(d => d.open = false);
  window.addEventListener('beforeprint', () => items.forEach(d => d.open = true));
  apply();
})();
"""


def _e(s: Any) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def _badge(t: Optional[str]) -> str:
    return f'<span class="badge b-{_e(t)}" title="{_e(TIER_LABEL.get(t or "", ""))}">{_e(t)}</span>' if t else ""


def _table(headers: List[Tuple[str, str]], rows: List[List[str]], cls: str = "") -> str:
    th = "".join(f'<th class="{c}">{_e(h)}</th>' for h, c in headers)
    body = "".join("<tr>" + "".join(f'<td class="{headers[k][1]}">{v}</td>' for k, v in enumerate(r)) + "</tr>"
                   for r in rows)
    return f'<table class="{cls}"><thead><tr>{th}</tr></thead><tbody>{body}</tbody></table>'


def _page(title: str, body: str, print_mode: bool, cover: str = "", runner: str = "pqc-audit") -> str:
    js = "" if print_mode else f"<script>{JS}</script>"
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{_e(title)}</title><link rel="icon" href="{_e(brand.favicon_href())}">'
            f"<style>{style.page_css(runner)}{charts.CSS}</style></head>"
            f"<body>{cover}<main>{body}</main>{js}</body></html>")


def _sec(n: int, kicker: str, headline: str, body: str, dek: str = "", pb: bool = False) -> str:
    """An editorial section: numbered kicker, a headline that states the finding, an optional dek. headline and dek
    are HTML (escape at the call site)."""
    return (f'<section class="sec{" pb" if pb else ""}"><header class="sec-h"><div class="kicker"><span class="n">'
            f'{n:02d}</span>{_e(kicker)}</div><h2>{headline}</h2>' + (f'<p class="dek">{dek}</p>' if dek else "")
            + f"</header>{body}</section>")


def _fig(svg: str, title: str, note: str = "", src: str = "") -> str:
    return (f'<figure class="fig"><figcaption class="fig-h"><b>{_e(title)}</b>{_e(note)}</figcaption>{svg}'
            + (f'<div class="src">{src}</div>' if src else "") + "</figure>")


def _plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else (many or one + 's')}"


def _cover(scored: Dict[str, Any], doctype: str, deck: str, meta: str,
           stats: List[Tuple[str, str, str]]) -> str:
    """The navy cover: a full A4 page in print, a hero band on screen. stats: (label, value HTML, sub) x 3."""
    cells = "".join(f'<div class="stat"><div class="l">{_e(lab)}</div><div class="v">{val}</div>'
                    f'<div class="s">{_e(sub)}</div></div>' for lab, val, sub in stats)
    return (f'<header class="cover"><div class="top">{brand.mark(uid="cv", size=46)}'
            f'<span class="wordmark">pqc-audit</span><span class="doctype">{_e(doctype)}</span></div>'
            f'<div class="vec" aria-hidden="true">{infographics.basis_vectors()}</div>'
            f'<div class="titles"><div class="kicker">Post-quantum cryptography readiness</div>'
            f'<h1>{_e(_target_name(scored))}</h1><p class="deck">{deck}</p><div class="meta">{meta}</div></div>'
            f'<div class="hero"><div class="ring">{infographics.readiness_ring(scored["summary"]["readiness"])}</div>'
            f'{cells}</div><div class="colophon">Prepared with pqc-audit {_e(TOOL_VERSION)} · generated '
            f'{_e(str(scored.get("generated", ""))[:10])}</div></header>')


def _footer(text: str) -> str:
    return f'<footer>{brand.mark(uid="ft", size=20)}<span>{text}</span></footer>'


def _loc(f: Dict[str, Any]) -> str:
    return f"{f['path']}:{f['line']}" if f.get("line") else f.get("path", "")


def _target_name(scored: Dict[str, Any]) -> str:
    return (scored.get("context", {}).get("organization", {}).get("name")
            or target_name(scored["target"]))


_GUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-([0-9a-f]{12})", re.I)


def short_component(c: str) -> str:
    """Display form of a component: subscription GUIDs and *.local host suffixes shortened."""
    c = _GUID.sub(lambda m: "…" + m.group(1)[-4:], c)
    return re.sub(r"\.local\b", "", c)


def _scope_line(scored: Dict[str, Any]) -> str:
    parts = []
    for src in scored.get("sources", []):
        st = src.get("stats") or {}
        if src.get("kind") == "inventory":
            langs = ", ".join(list((src.get("languages") or {}).keys())[:6])
            parts.append(f"{st.get('files_scanned', 0)} files scanned"
                         + (f" ({langs})" if langs else "")
                         + f", {st.get('config_files', 0)} config/IaC files, {st.get('manifests', 0)} manifests")
        elif src.get("kind") == "probe":
            parts.append(f"{st.get('tls_ok', 0)} TLS + {st.get('ssh_ok', 0)} SSH endpoints probed")
        else:
            parts.append(f"{src.get('collector')} collector ({short_component(str(src.get('target', '')))}, "
                         f"{src.get('findings', 0)} findings)")
    if scored.get("assets"):
        parts.append(f"{len(scored['assets'])} assets from inventory CSV")
    return "; ".join(p for p in parts if p) or "repository scan"


def _next_deadline(scored: Dict[str, Any]) -> Tuple[str, str]:
    today = scored["as_of"]
    for m in scored["summary"]["milestones"]:
        if m["date"] > today:
            return m["date"], m["label"]
    m = scored["summary"]["milestones"][-1]
    return m["date"], m["label"]


def _acts(s: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """readiness_by_action keyed by int (JSON round-trips turn keys into strings)."""
    return {int(k): v for k, v in s["readiness_by_action"].items()}


def build_charts(scored: Dict[str, Any], plan: Dict[str, Any]) -> Dict[str, str]:
    s = scored["summary"]
    by_id = {i["id"]: i for i in _to_do(scored)}   # remediation windows: accepted risks are not scheduled
    out: Dict[str, str] = {}
    half = 520  # viewBox width for charts in two-column cards (print stacks them full-width)
    out["tiers"] = charts.tier_bars(s["issues_by_tier"], TIER_LABEL, width=half)
    out["heatmap"] = charts.heatmap(s["heatmap"]["rows"], s["heatmap"]["cols"], s["heatmap"]["cells"],
                                    label="Open issues by exposure and business criticality", width=half)
    acts = _acts(s)
    out["actions"] = charts.hbar(
        [{"label": f"{a}. {acts[a].get('short') or acts[a]['name']}", "value": acts[a]["readiness"],
          "tip": f"Action {a}: {acts[a]['name']} - "
                 + (f"{acts[a]['readiness']:.0f}% ready" if acts[a]["readiness"] is not None else "no usages")
                 + f", {acts[a]['issues']} open issues"} for a in NSA_ACTIONS],
        label="Readiness by NSA action (%)", max_value=100, fmt=lambda v: f"{v:.0f}%", label_w=200, width=half)
    algs = list(s["by_algorithm"].items())[:10]
    out["algorithms"] = charts.hbar([{"label": k, "value": v} for k, v in algs], width=half, label_w=170,
                                    label="Findings needing action by algorithm")
    out["categories"] = charts.hbar([{"label": k, "value": v} for k, v in s["by_category"].items()], width=half,
                                    label_w=170, label="Findings needing action by category")
    comps = list(s["by_component"].items())[:12]
    out["components"] = charts.stacked_tiers([(short_component(c), v) for c, v in comps],
                                             label="Open issues by component and tier",
                                             width=half, label_w=170)
    owners = list(s["effort_by_owner"].items())[:10]
    out["effort"] = charts.hbar([{"label": k, "value": v} for k, v in owners],
                                label="Estimated effort by owner (person-weeks)", fmt=lambda v: f"{v:g} pw",
                                label_w=230, width=half)
    rows = []
    for w in plan["workstreams"][:18]:
        per_tier: Dict[str, str] = {}
        for iid in w["issues"]:
            i = by_id.get(iid)
            if i:
                per_tier[i["tier"]] = max(per_tier.get(i["tier"], ""), i["target_date"])
        if not per_tier:
            continue
        segs, prev = [], ""
        for t in TIERS:
            if t in per_tier:
                prev = max(prev, per_tier[t])
                segs.append((t, prev))
        detail = ", ".join(f"{t} by {e}" for t, e in segs)
        rows.append({"label": w.get("short") or w["title"], "segments": segs,
                     "tip": f"{w['title']}: {len(w['issues'])} issues, ~{w['effort_weeks']} pw; {detail}"})
    out["timeline"] = charts.gantt(rows, s["milestones"], start=scored["as_of"], width=760, label_w=200,
                                   label="Remediation windows by workstream against regulatory milestones")
    out["readiness_meter"] = charts.meter(s["readiness"])
    out["pipeline"] = infographics.action_pipeline(
        {a: dict(acts[a], short=acts[a].get("short") or NSA_ACTIONS_SHORT.get(a)) for a in NSA_ACTIONS},
        label="Readiness and open issues for each of NSA's six actions")
    m = mosca_values(scored)
    out["mosca"] = infographics.mosca(m["x"], m["y"], m["z"], crqc_year=m["crqc"], as_of=scored["as_of"],
                                      illustrative=m["issue"] is None,
                                      label="Mosca's inequality: secrecy plus migration time against time to a CRQC")
    out["quantum"] = infographics.quantum_impact(scored["profile"])
    out["milestones"] = infographics.milestone_ribbon(s["milestones"], today=scored["as_of"],
                                                      label="Regulatory milestones for the selected profile")
    out["migration"] = infographics.migration_map(_to_do(scored), plan["workstreams"])
    return out


def _active(scored: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The issue register: everything not triaged out, accepted risks included."""
    return [i for i in scored["issues"] if i.get("triage") not in ("false_positive", "fixed")]


def _to_do(scored: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The work still to do, as the summary counts it: no accepted risks (they are tracked in the POA&M)."""
    return [i for i in scored["issues"] if i.get("triage") not in NO_WORK_TRIAGE]


def mosca_values(scored: Dict[str, Any]) -> Dict[str, Any]:
    """x, y, z for the Mosca explainer, from the highest-scoring harvest-now-decrypt-later issue: x its data-secrecy
    years (context), y the migration estimate for its fix type or its component's upgradeability, whichever is
    slower (as the score has it), z the years from as_of to the CRQC planning year.
    With no such issue, x is the context default and y the estimate for a code change; `issue` is None
    (the chart says the values are illustrative)."""
    as_of = date.fromisoformat(scored["as_of"])
    crqc = int(scored["summary"]["crqc_planning_year"])
    z = max(0.5, (date(crqc, 1, 1) - as_of).days / 365.25)
    hit = next((i for i in _to_do(scored) if (i.get("context") or {}).get("hndl")), None)
    if hit:
        x = float(hit["context"].get("data_secrecy_years") or 0)
        y = float(MIGRATION_YEARS.get(lead_fix(hit.get("fix_type", ""), hit["context"].get("upgradeability")), 1.0))
    else:
        x, y = float(DEFAULT_CONTEXT["defaults"]["data_secrecy_years"]), float(MIGRATION_YEARS["code"])
    return {"x": x, "y": y, "z": z, "crqc": crqc, "issue": hit}


# ------------------------------------------------------------ executive

def _md_inline(s: str) -> str:
    """**bold** and `code` in analyst text; escaped first, so no other markup gets through."""
    s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", _e(s))
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", s)


def _md_block(text: str) -> str:
    """The analyst's notes: paragraphs and `- ` lists of _md_inline text."""
    out: List[str] = []
    for block in re.split(r"\n\s*\n", text.strip()):
        lines = [ln for ln in block.splitlines() if ln.strip()]
        head = [ln for ln in lines if not ln.lstrip().startswith("- ")]
        items = [ln.lstrip()[2:] for ln in lines if ln.lstrip().startswith("- ")]
        if head:
            out.append(f"<p>{_md_inline(' '.join(head))}</p>")
        if items:
            out.append("<ul>" + "".join(f"<li>{_md_inline(x)}</li>" for x in items) + "</ul>")
    return "".join(out)


# Shown in every executive output, whether or not the agent wrote its own narrative: what a reader most often
# gets wrong about quantum risk, stated calmly.
RISK_CONTEXT = ("Symmetric encryption at AES-256 and SHA-2/SHA-3 hashing are not at risk from quantum computers. "
                "The exposure is in public-key cryptography: key exchange, where recorded traffic can be decrypted "
                "later, and long-lived signatures and trust anchors (CAs, code and firmware signing, SSH keys).")


def exec_narrative(scored: Dict[str, Any], plan: Dict[str, Any]) -> List[str]:
    s = scored["summary"]
    t = s["issues_by_tier"]
    prof = PROFILE_SHORT.get(scored["profile"], scored["profile"])
    comps = len(s["by_component"])
    paras = [
        f"We inventoried the cryptography in <b>{_e(_target_name(scored))}</b> and assessed it against "
        f"{_e(scored['profile_name'])}. We found {s['findings_total']} cryptographic usages. "
        f"{s['findings_risk']} of them need action, grouped into <b>{s['issues_total']} remediation issues</b> "
        f"across {comps} component(s)"
        + (f", plus {s['issues_accepted']} accepted risk(s) tracked in the POA&amp;M" if s.get("issues_accepted") else "")
        + f". Post-quantum readiness is <b>{s['readiness']:.0f}/100</b>."]
    if t["P0"]:
        paras.append(f"<b>{t['P0']} issue(s) need action within 90 days.</b> These are classically weak today "
                     "(legacy TLS, broken hashes or key sizes, exposed private keys) or are the highest-exposure "
                     "quantum risks. Fixing them does not depend on post-quantum tooling.")
    if s["hndl_issues"]:
        paras.append(f"{s['hndl_issues']} issue(s) protect data that adversaries can record now and decrypt once a "
                     f"cryptographically relevant quantum computer exists (harvest-now-decrypt-later). With a "
                     f"planning horizon of {s['crqc_planning_year']}, the data's required secrecy plus the "
                     "migration time already exceeds the time remaining. These are prioritised ahead of signatures.")
    nd, nl = _next_deadline(scored)
    paras.append(f"The full plan is about <b>{s['effort_weeks_total']} person-weeks</b> of engineering effort "
                 f"across {len(plan['workstreams'])} workstreams. The next {prof} milestone is <b>{nd}</b>: "
                 f"{_e(nl)}.")
    return paras


def decisions(scored: Dict[str, Any], plan: Dict[str, Any]) -> List[str]:
    s = scored["summary"]
    keys = {w["key"] for w in plan["workstreams"]}
    # workstreams with work still to do: accepted-risk issues are tracked in the POA&M, not funded again
    open_keys = {w["key"] for w in plan["workstreams"] if len(w.get("issues", [])) > w.get("accepted", 0)}
    out = []
    if s["issues_by_tier"]["P0"]:
        out.append(f"Authorise change windows for the {s['issues_by_tier']['P0']} P0 issue(s) in the next 90 days.")
    if s["issues_total"]:
        out.append(f"Approve the programme: about {s['effort_weeks_total']} person-weeks, with owners named for each "
                   "workstream and tier targets as plan dates.")
    else:
        out.append("No remediation programme is needed for the scanned scope. Keep the inventory current and re-run "
                   "the audit when code, dependencies or the compliance profile change.")
    cov = _acts(s)[1].get("context_coverage", 0)
    if cov < 80:
        out.append(f"Have component owners confirm exposure, criticality and data-retention needs. Only {cov:.0f}% of "
                   "risk findings have them today; the rest are scored on conservative defaults.")
    if not scored.get("assets"):
        out.append("Commission an inventory of hardware, appliances, HSMs, VPNs and SaaS that hold or use keys. "
                   "This report covers code, configuration and any infrastructure scanned, not vendor equipment.")
    if "pki-ca" in open_keys:
        out.append("Fund the post-quantum PKI (ML-DSA-capable HSM firmware, new root and issuing CA, "
                   "trust-store distribution). It is the longest lead-time item.")
    elif "cert-reissue" in open_keys:
        out.append("Re-issue certificates at CNSA 1.0 sizes (P-384 / RSA-3072+) at each renewal as the NSS interim "
                   "rule, with keys in an HSM or KMS, and move to ML-DSA-87 once relying parties accept it."
                   if scored["profile"] == "cnsa2" else
                   "Automate certificate issuance with short lifetimes so every certificate can be replaced by a "
                   "renewal, and move private PKI to ML-DSA. Public CAs do not issue ML-DSA TLS certificates yet, and "
                   "a larger classical key adds no quantum resistance.")
    if keys & {"asset-vendor", "asset-isolate", "runtime-upgrade"} or scored["profile"] in ("cnsa2", "eo14412"):
        out.append("Add CNSA 2.0 / FIPS 203-204 requirements to procurement and renewals now "
                   "(new NSS acquisitions must be CNSA 2.0 compliant from 2027-01-01)." if scored["profile"] == "cnsa2"
                   else "Add FIPS 203/204 support (ML-KEM, ML-DSA, hybrid TLS key exchange) to procurement and "
                        "renewals now." if scored["profile"] == "nist"
                   else "Add FIPS 203/204 requirements to procurement and renewals now (EO 14412: PQC key "
                        "establishment by 2030-12-31 for high-value and high-impact systems).")
    if s.get("issues_accepted"):
        out.append(f"Review and sign the {s['issues_accepted']} accepted-risk POA&M entries.")
    return out


def _exec_headline(s: Dict[str, Any]) -> str:
    t = s["issues_by_tier"]
    if t["P0"]:
        return f"{_plural(t['P0'], 'issue')} need{'s' if t['P0'] == 1 else ''} action within 90 days"
    if s["issues_total"]:
        return f"{_plural(s['issues_total'], 'issue')} to plan, none due within 90 days"
    return "No remediation is needed for the scanned scope"


def render_executive(scored: Dict[str, Any], plan: Dict[str, Any], ch: Dict[str, str],
                     print_mode: bool = False) -> str:
    s = scored["summary"]
    t = s["issues_by_tier"]
    nd, nl = _next_deadline(scored)
    name = _target_name(scored)
    prof = PROFILE_SHORT.get(scored["profile"], scored["profile"])
    narrative = (scored.get("narrative") or {}).get("executive")
    paras = [_md_inline(x) for x in narrative.split("\n\n")] if narrative else exec_narrative(scored, plan)
    top = _to_do(scored)[:10]
    acts = _acts(s)
    n_ws = len(plan["workstreams"])
    cover = _cover(
        scored, "Executive summary",
        f"Assessed against {_e(scored['profile_name'])}, as of {_e(scored['as_of'])}.",
        f"Scope: {_e(_scope_line(scored))}",
        [("Act now · P0", str(t["P0"]), f"+{t['P1']} more within 12 months (P1)"),
         ("Harvest-now-decrypt-later", str(s["hndl_issues"]), "issues protecting long-lived secrets"),
         ("Estimated effort", f'{s["effort_weeks_total"]:g}<small>pw</small>',
          f"{_plural(n_ws, 'workstream')}; next milestone {nd}")])
    B: List[str] = []

    dek = f"Post-quantum readiness is {s['readiness']:.0f}/100 against {_e(prof)}."
    if t["P1"]:
        dek += f" {_plural(t['P1'], 'more issue')} fall{'s' if t['P1'] == 1 else ''} due within 12 months."
    B.append(_sec(1, "The bottom line", _e(_exec_headline(s)),
                  '<div class="lede">' + "".join(f"<p>{p}</p>" for p in paras) + "</div>"
                  f'<aside class="risk"><div class="kicker">What is at risk</div><p>{_e(RISK_CONTEXT)}</p></aside>',
                  dek))

    dec = decisions(scored, plan)
    B.append(_sec(2, "Decisions needed", _e(f"{_plural(len(dec), 'decision')} for leadership"),
                  '<ol class="decisions">' + "".join(f"<li>{_e(d)}</li>" for d in dec) + "</ol>"))

    act_rows = [[str(a), _e(acts[a]["name"]),
                 f"{acts[a]['readiness']:.0f}%" if acts[a]["readiness"] is not None else "n/a",
                 str(acts[a]["issues"])] for a in NSA_ACTIONS]
    B.append(_sec(3, "Where we stand", f"Readiness {s['readiness']:.0f} of 100 across NSA's six actions", (
        _fig(ch["pipeline"], "NSA's six actions, in order",
             " Rings show the share of cryptography already meeting the selected profile; the number is open issues.")
        + _table([("#", "num"), ("NSA action", ""), ("Ready", "num"), ("Open issues", "num")], act_rows,
                 "compact")),
        "NSA PP-26-4956 (2026-12-02) asks organisations to inventory, assess risk, then triage and implement, in "
        "this order. Action 1 also reflects how complete the deployment context is."))

    m = mosca_values(scored)
    if m["issue"] is not None:
        hit = m["issue"]
        fix, upg = hit.get("fix_type", "code"), hit["context"].get("upgradeability")
        lead = lead_fix(fix, upg)
        mig = f"a {fix} change" + ("" if lead == fix else f" in a {upg} component ({lead} lead time)")
        msrc = (f"Values from {_e(hit['id'])} ({_e(hit['title'])}): data secrecy from the deployment context, "
                f"migration estimate for {_e(mig)}, CRQC planning year {m['crqc']}.")
    else:
        msrc = ("Illustrative values: no issue in scope is harvest-now-decrypt-later exposed. Default data secrecy, "
                f"a code-change migration estimate and CRQC planning year {m['crqc']}.")
    why = (_plural(s["hndl_issues"], "issue") + (" protects" if s["hndl_issues"] == 1 else " protect")
           + " data that can be recorded today and decrypted later") if s["hndl_issues"] else \
        "Recorded traffic is the first exposure; signatures and trust anchors follow"
    B.append(_sec(4, "Why now", _e(why), (
        '<div class="explainer"><div><h3>Mosca\'s inequality</h3>'
        "<p>If data must stay secret for <i>x</i> years and moving off classical cryptography takes <i>y</i> years, "
        "then once <i>x</i> + <i>y</i> is more than <i>z</i>, the years left until a cryptographically relevant "
        "quantum computer (CRQC), data sent today is already exposed: it can be recorded now and decrypted then.</p>"
        f'{ch["mosca"]}<div class="src">{msrc}</div></div>'
        "<div><h3>What a quantum computer breaks, and what it doesn't</h3>"
        "<p>Shor's algorithm breaks the public-key schemes used for key exchange and signatures today. Symmetric "
        "ciphers and hashes stay safe: Grover's search has to run serially, so even AES-128 holds in practice "
        "(CNSA 2.0 still requires AES-256).</p>"
        f'{ch["quantum"]}<div class="src">Planning assumption: CRQC by {m["crqc"]}. The date is uncertain; the '
        "order of work is not.</div></div></div>"), pb=True))

    rows = [[str(n + 1), _badge(i["tier"]), _e(i["title"]), _e(short_component(i["component"])),
             _e((i.get("rationale") or [""])[0]), _e(i.get("owner") or i["owner_role"]), _e(i["target_date"])]
            for n, i in enumerate(top)]
    tr = "".join(f'<tr class="t{_e(i["tier"])}">' + "".join(
        f'<td class="{c}">{v}</td>' for v, c in zip(r, ("rank", "", "title", "", "", "", "date"))) + "</tr>"
        for i, r in zip(top, rows))
    top_tbl = ('<table class="top"><colgroup><col style="width:5%"><col style="width:7%"><col style="width:24%">'
               '<col style="width:13%"><col style="width:26%"><col style="width:14%"><col style="width:11%"></colgroup>'
               '<thead><tr><th></th><th>Tier</th><th>Issue</th><th>Component</th><th>Why it matters</th><th>Owner</th>'
               f'<th class="date">Target</th></tr></thead><tbody>{tr}</tbody></table>') if top else '<p class="muted">No open issues.</p>'
    risk_head = (f"{_plural(s['issues_total'], 'open issue')}; {t['P0'] + t['P1']} due within 12 months"
                 if s["issues_total"] else "No open issues")
    B.append(_sec(5, "Risk profile", _e(risk_head), (
        '<div class="grid2">'
        + _fig(ch["tiers"], "Open issues by priority",
               " Accepted risks are tracked in the POA&M, not counted here.")
        + _fig(ch["heatmap"], "Where the risk sits",
               ' Exposure and criticality come from .pqc/context.json; "unknown" means not yet provided.')
        + "</div><h3>Top risks</h3>" + top_tbl),
        "P0 = act within 90 days; P1 = within 12 months; P2 = planned before the profile deadline; P3 = backlog, "
        "before the deadline.", pb=True))

    ms_rows = [[_e(m_["date"]), _e(m_["label"])] for m_ in s["milestones"]]
    ws_rows = [[_badge(w["tier"]), _e(w["title"]), str(w["action"]), str(len(w["issues"])),
                f'{w["effort_weeks"]:g}', _e(", ".join(w["owners"]))] for w in plan["workstreams"]]
    B.append(_sec(6, "Roadmap", f"About {s['effort_weeks_total']:g} person-weeks across {_plural(n_ws, 'workstream')}", (
        _fig(ch["milestones"], "Regulatory milestones", f" {prof} dates; filled markers are still ahead.")
        + _fig(ch["timeline"], "Remediation windows by workstream",
               " Bars run from today to the planned completion of each workstream, coloured by tier. Vertical lines "
               "are the regulatory milestones.")
        + '<div class="grid2"><div><h3>Milestones</h3>'
        + _table([("Date", "date"), ("Milestone", "")], ms_rows, "compact") + "</div>"
        + _fig(ch["effort"], "Effort by owner", " Person-weeks, planning estimate.") + "</div>"
        + "<h3>Workstreams</h3>"
        + _table([("Tier", ""), ("Workstream", ""), ("NSA action", "num"), ("Issues", "num"), ("Effort (pw)", "num"),
                  ("Owner(s)", "")], ws_rows, "compact")),
        f"The next {_e(prof)} milestone is <b>{_e(nd)}</b>: {_e(nl)}."))

    B.append(_sec(7, "Method and assumptions", "How this assessment was made", (
        '<div class="back">'
        f'<p><b>Baseline.</b> NSA PP-26-4956 and press release (2026-12-02), CNSA 2.0, EO 14412 (2026-06-22), '
        f'NIST FIPS 203/204/205 and NIST IR 8547, as of {_e(scored["baseline_as_of"])}. '
        f'Profile: {_e(scored["profile_name"])}.</p>'
        '<p><b>Method.</b> Static analysis of source code, dependencies, configuration, infrastructure-as-code '
        'and key material, plus any live infrastructure collectors that were run. Each finding is scored 0-100 '
        'from algorithm status, cryptographic function, exposure, business criticality, harvest-now-decrypt-later '
        'pressure (Mosca), migration difficulty and deadline proximity. Classically broken protocols, ciphers, '
        'key exchange and signatures are floored at P0; weak hashes with an unconfirmed security use at P2. '
        'Primitives NSA PP-26-4956 names for inventory (curves other than P-384/P-521, X25519, EdDSA, '
        'pairing-based) are treated as at risk now: P1, or P0 for their key exchange on internet- or '
        'partner-facing components'
        + (', unless recorded traffic also needs a secret the recorder never sees (Web Push\'s auth secret)'
           if second_secret_in(scored) else '') + '.'
        + (' Hand-written ML-KEM / ML-DSA arithmetic (not a vetted library) is floored at P2.'
           if handwritten_in(scored) else '') + '</p>'
        f'<p><b>Assumptions.</b> CRQC planning year {s["crqc_planning_year"]}. Effort is a planning estimate in '
        'person-weeks. Static detection can produce false positives; the engineering report shows triage '
        'status for each finding.</p>'
        '<p>Engineering detail, exact remediation steps and verification commands are in '
        '<code>engineering.html</code> and <code>PQC_REMEDIATION_PLAN.md</code>.</p></div>')))
    B.append(_footer(f"Generated by pqc-audit {_e(TOOL_VERSION)} on {_e(scored['generated'])}. Target: "
                     f"<code>{_e(scored['target'])}</code>"))
    return _page(f"PQC readiness - {name} - executive summary", "".join(B), print_mode, cover,
                 f"pqc-audit · {name} · Executive summary")



# ------------------------------------------------------------ engineering

def _issue_block(i: Dict[str, Any], print_mode: bool, max_findings: int = 40) -> str:
    pb = playbooks.get(i["remediation"])
    platforms = sorted({p for p in (platform_of(f) for f in i["findings"]) if p})
    text = " ".join([i["id"], i["title"], i["component"], i["algorithm"], i["remediation"], i["owner_role"], i.get("owner", "")]
                    + [_loc(f) for f in i["findings"]]).lower()
    ctx = i.get("context", {})
    head = (f'<summary>{_badge(i["tier"])}<span class="sumtitle">{_e(i["title"])}</span>'
            f'<span class="pill">{_e(i["id"])}</span><span class="pill" title="{_e(i["component"])}">{_e(short_component(i["component"]))}</span>'
            f'<span class="muted small">score {i["score"]:g} | target {_e(i["target_date"])}'
            f'{" | " + _e(i["triage"]) if i.get("triage") not in (None, "open") else ""}</span></summary>')
    owner = _e(i["owner_role"]) + (" (" + _e(ctx.get("owner")) + ")" if ctx.get("owner") else "")
    facts = '<dl class="facts">' + "".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in (
        ("Algorithm", f'{_e(i["algorithm"])} ({_e(i["primitive"])}, {_e(i["function"])})'),
        ("Status", _e(i["status"])), ("NSA action", str(i["nsa_action"])), ("Owner", owner),
        ("Effort", f'{i["effort_weeks"]:g} pw ({_e(i["effort_size"])})'),
        ("Deadline", f'{_e(i["deadline"])} ({_e(i["deadline_label"])})'))) + "</dl>"
    why = '<ul class="tight small">' + "".join(f"<li>{_e(r)}</li>" for r in i.get("rationale", [])) + "</ul>"
    fx = i.get("factors") or {}
    factors = ('<p class="small muted">Factors: ' + ", ".join(f"{k}={v:g}" for k, v in fx.items()) + "</p>") if fx else ""
    rows = []
    for f in i["findings"][:max_findings]:
        rows.append([f"<code>{_e(_loc(f))}</code>", f"<code>{_e(f.get('snippet', '')[:200])}</code>",
                     _e(f.get("evidence", "")[:200]), _e(f.get("confidence", ""))])
    more = (f'<p class="small muted">+{len(i["findings"]) - max_findings} more locations in findings.csv</p>'
            if len(i["findings"]) > max_findings else "")
    locs = _table([("Location", ""), ("Code / config", ""), ("Evidence", ""), ("Conf.", "")], rows) + more
    steps = '<ol class="tight small">' + "".join(f"<li>{_e(x)}</li>" for x in pb["steps"]) + "</ol>"
    extra = ("<p class=\"small\"><b>Repository-specific steps</b></p><ul class=\"tight small\">"
             + "".join(f"<li>{_e(x)}</li>" for x in i.get("extra_steps", [])) + "</ul>") if i.get("extra_steps") else ""
    snips = "".join(f'<div class="small muted">{_e(p)}</div><pre>{_e(code)}</pre>'
                    for p, code in _snippets(pb, platforms, limit=3))
    verify = ("<p class=\"small\"><b>Verify</b></p><pre>" + _e("\n".join(pb["verify"])) + "</pre>") if pb["verify"] else ""
    note = f'<p class="callout small">{_e(i["note"])}</p>' if i.get("note") else ""
    body = (facts + note + why + factors + "<h3>Locations</h3>" + locs
            + f'<h3>Remediation - {_e(pb["title"])} <span class="pill">{_e(i["remediation"])}</span></h3>'
            + steps + extra + snips + verify)
    return (f'<details class="issue" data-tier="{_e(i["tier"])}" data-text="{_e(text)}"'
            f'{" open" if print_mode else ""}>{head}{body}</details>')


def render_engineering(scored: Dict[str, Any], plan: Dict[str, Any], ch: Dict[str, str],
                       print_mode: bool = False) -> str:
    s = scored["summary"]
    t = s["issues_by_tier"]
    name = _target_name(scored)
    findings = scored["findings"]
    active = _active(scored)
    files = sum((src.get("stats") or {}).get("files_scanned", 0) for src in scored.get("sources", []))
    n_infra = sum(1 for src in scored.get("sources", []) if src.get("kind") == "infra")
    st_probe = [src.get("stats") or {} for src in scored.get("sources", []) if src.get("kind") == "probe"]
    n_ep = sum(x.get("tls_ok", 0) + x.get("ssh_ok", 0) for x in st_probe)
    cov_note = f"files scanned; {s['findings_test']} findings in test code"
    if n_infra or n_ep:
        cov_note = f"files scanned, {n_infra} infra collector{'s' if n_infra != 1 else ''}, {n_ep} endpoints probed"
    cover = _cover(
        scored, "Engineering report",
        f"Assessed against {_e(scored['profile_name'])}, as of {_e(scored['as_of'])}.",
        f"Target <code>{_e(scored['target'])}</code>",
        [("Open issues", str(s["issues_total"]), f"P0 {t['P0']} · P1 {t['P1']} · P2 {t['P2']} · P3 {t['P3']}"),
         ("Findings needing action", str(s["findings_risk"]),
          f"of {s['findings_total']} total; {s['findings_pq_safe']} already PQ-safe"),
         ("Coverage", str(files), cov_note)])
    B: List[str] = []
    notes = (scored.get("narrative") or {}).get("engineering")
    left_n, right_n, _ = infographics.migration_flows(_to_do(scored), plan["workstreams"])
    B.append(_sec(1, "At a glance",
                  _e(f"{_plural(s['issues_total'], 'open issue')} across "
                     f"{_plural(len(s['by_component']), 'component')}"),
                  (f'<h3>Scope, method and caveats</h3><div class="notes">{_md_block(notes)}</div>' if notes else "")
                  + _fig(ch["migration"], "Migration map",
                         " Each ribbon is a set of issues: the algorithm found on the left, the workstream that "
                         "replaces it on the right. Thickness is the number of issues."),
                  _e(playbooks.VERIFY_NOTE)))
    B.append(_sec(2, "Where the findings are",
                  _e(f"{_plural(len(left_n), 'algorithm group')} feed {_plural(len(right_n), 'workstream')}"),
                  '<div class="grid2">'
                  + _fig(ch["components"], "Issues by component", " Stacked by tier.")
                  + _fig(ch["algorithms"], "By algorithm", " Findings needing action.")
                  + _fig(ch["categories"], "By category", " Findings needing action.")
                  + _fig(ch["actions"], "Readiness by NSA action", " Share of usages meeting the profile.")
                  + "</div>"))
    ws_rows = [[_badge(w["tier"]), f'<code class="key">{_e(w["key"])}</code>', _e(w["title"]), str(w["action"]),
                str(len(w["issues"])), f'{w["effort_weeks"]:g}', _e(", ".join(w["platforms"]))]
               for w in plan["workstreams"]]
    B.append(_sec(3, "Workstreams",
                  _e(f"{_plural(len(plan['workstreams']), 'workstream')}, about "
                     f"{s['effort_weeks_total']:g} person-weeks"),
                  _table([("Tier", ""), ("Playbook", ""), ("Workstream", ""), ("Action", "num"), ("Issues", "num"),
                          ("pw", "num"), ("Platforms", "")], ws_rows, "compact"),
                  "Step-by-step instructions, checklists, acceptance criteria and rollback for each workstream are in "
                  "<code>PQC_REMEDIATION_PLAN.md</code> and <code>checklist.md</code>."))
    reg: List[str] = []
    if not print_mode:
        boxes = "".join(f'<label><input type="checkbox" class="tf" value="{x}" checked> {_badge(x)}</label>' for x in TIERS)
        reg.append(f'<div class="filters noprint"><input id="q" type="search" placeholder="Filter by path, algorithm, '
                   f'component, ID...">{boxes}<span class="muted small"><span id="shown"></span> shown</span>'
                   f'<button id="expand" type="button">Expand all</button>'
                   f'<button id="collapse" type="button">Collapse all</button></div>')
    reg.append("".join(_issue_block(i, print_mode) for i in active) or '<p class="muted">No open issues.</p>')
    B.append(_sec(4, "Issue register", _e(f"{_plural(len(active), 'issue')}, most urgent first"), "".join(reg),
                  "Each issue groups the findings of one rule, algorithm and component, with its locations, the "
                  "playbook steps and how to verify the fix.", pb=True))

    n = 5
    safe = [f for f in findings if f["status"] == PQ_SAFE]
    if safe:
        B.append(_sec(n, "Appendix", "Already post-quantum", _table(
            [("Algorithm", ""), ("Where", ""), ("Evidence", "")],
            [[_e(f["algorithm"]), f"<code>{_e(_loc(f))}</code>", _e(f.get("evidence", "")[:160])] for f in safe[:200]],
            "compact")))
        n += 1
    info = [f for f in findings if f["status"] == INFO and not f.get("extra", {}).get("risk", {}).get("active")]
    if info:
        B.append(_sec(n, "Appendix", "Inventory only (no action by itself)", _table(
            [("Item", ""), ("Where", ""), ("Note", "")],
            [[_e(f["title"]), f"<code>{_e(_loc(f))}</code>", _e(f.get("evidence", "")[:160])] for f in info[:300]],
            "compact")))
        n += 1
    out = [f for f in findings if (f.get("extra", {}).get("risk", {}).get("triage") in ("false_positive", "fixed"))]
    tested = [f for f in findings if f.get("in_test") and f.get("extra", {}).get("risk", {}).get("active")]
    if out or tested:
        B.append(_sec(n, "Appendix", "Triaged and test-only findings", _table(
            [("Triage", ""), ("Finding", ""), ("Where", ""), ("Note", "")],
            [[_e(f["extra"]["risk"]["triage"]), _e(f["title"]), f"<code>{_e(_loc(f))}</code>",
              _e(f["extra"]["risk"].get("note", ""))] for f in (out + tested)[:300]], "compact")))
        n += 1
    src_rows, src_errs = [], []
    for src in scored.get("sources", []):
        st = {k: v for k, v in (src.get("stats") or {}).items() if k not in ("findings", "commands")}
        sname = src.get("collector") or src.get("kind")
        src_rows.append([_e(sname), f"<code>{_e(src.get('target'))}</code>", str(src.get("findings", "")),
                         _e(", ".join(f"{k.replace('_', ' ')} {v}" for k, v in st.items())),
                         str(len(src.get("errors") or [])), _e(src.get("generated"))])
        src_errs += [f"<li><b>{_e(sname)}</b> <code>{_e(e.get('command', ''))[:120]}</code>: {_e(e.get('error', ''))[:200]}</li>"
                     for e in (src.get("errors") or [])[:8]]
        src_errs += [f"<li><b>{_e(sname)}</b> {_e(n_)}</li>" for n_ in (src.get("notes") or [])[:4]]
    B.append(_sec(n, "Appendix", "Scan coverage", (
        _table([("Source", ""), ("Target", ""), ("Findings", "num"), ("Inspected", ""), ("Errors", "num"),
                ("Date", "date")], src_rows, "compact")
        + (('<p class="small"><b>Collector errors and notes</b> (missing permissions or services show up here; '
            'the affected resources were not assessed):</p><ul class="small tight">' + "".join(src_errs) + "</ul>")
           if src_errs else "")
        + '<p class="src">Excluded by default: VCS metadata, dependency/vendor directories, build output, '
          'minified bundles and files over the size limit. Use <code>--include-vendored</code> to scan vendored '
          'code.</p>')))
    B.append(_sec(n + 1, "Appendix", "Scoring model", (
        '<div class="back">'
        '<p><code>score = 100 x Q x (0.25F + 0.20E + 0.15C + 0.20H + 0.10U + 0.10D) x confidence x regulatory</code></p>'
        '<p>Q: status severity (broken/quantum-vulnerable 1.0, unknown 0.7, pre-standard 0.6, PQ-not-CNSA 0.35, '
        'below-CNSA symmetric 0.2). F: function (key establishment, transport and firmware signing 1.0 ... '
        'integrity 0.3). E / C: exposure and business criticality from context. H: harvest-now-decrypt-later / '
        'forge-later pressure (Mosca: secrecy or lifetime + migration vs years to '
        f'{s["crqc_planning_year"]}). U: migration difficulty (config 0.2 ... hardware 1.0). D: proximity of the '
        'profile deadline.</p>'
        '<p>Floors: classically broken (high confidence, not integrity-only, or triaged confirmed) = 82 (P0); other '
        'classically broken = 40 (P2) until triaged; private key in source '
        'control = 75 (P1); primitives named by NSA PP-26-4956 (curves other than P-384/P-521, X25519, EdDSA, '
        'pairing-based) = 60 (P1), 82 (P0) for their key exchange on internet/partner-facing components'
        + (' unless recorded traffic also needs a second secret (Web Push\'s auth secret: half the H pressure, '
           'not harvest-now-decrypt-later exposed)' if second_secret_in(scored) else '') + ', 40 (P2) '
        'at low confidence; RSA-2048 CA = 60 (P1)'
        + ('; hand-written ML-KEM / ML-DSA = 40 (P2)' if handwritten_in(scored) else '')
        + '. Test code is capped at P3. '
        'Tiers: P0 >= 80, P1 >= 60, P2 >= 40.</p></div>')))
    B.append(_footer(f"Generated by pqc-audit {_e(TOOL_VERSION)} on {_e(scored['generated'])}."))
    return _page(f"PQC readiness - {name} - engineering report", "".join(B), print_mode, cover,
                 f"pqc-audit · {name} · Engineering report")


__all__ = ["build_charts", "render_executive", "render_engineering", "exec_narrative", "decisions", "mosca_values",
           "RISK_CONTEXT"]
