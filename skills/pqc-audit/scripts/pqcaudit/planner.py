"""Turn scored issues into an implementation-level remediation plan (Markdown + JSON) and checklist."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any, Dict, List, Tuple

from . import playbooks
from .model import envelope
from .risk import NSA_ACTIONS, TIER_LABEL, TIERS, handwritten_in, second_secret_in

INACTIVE = {"false_positive", "fixed"}
PROFILE_SHORT = {"cnsa2": "CNSA 2.0", "nist": "NIST PQC", "eo14412": "EO 14412"}

PHASE0 = [
    "Name an executive sponsor and a post-quantum migration lead. Agree on the tiers and the dates of this plan.",
    "Confirm the compliance profile and the regulatory scope in .pqc/context.json.",
    "Complete the deployment context for each component: exposure, criticality, data-secrecy years and owner.",
    "Export the cryptography inventory of hardware, appliances, HSMs and SaaS products to .pqc/assets.csv. Then run "
    "the score step again.",
    "Add the CNSA 2.0 requirements (FIPS 203 and FIPS 204) to procurement. They apply to new NSS acquisitions from "
    "2027-01-01.",
    "Publish the CBOM (cbom.cdx.json). Generate it again in CI.",
    "Run pqc-audit in CI and upload the SARIF file. This blocks new cryptography that is classical only.",
    "Set up a test environment for post-quantum interoperability. Use an OpenSSL 3.5 or later client and server. Use "
    "browsers that support post-quantum key exchange.",
    "Open a POA&M register for each item that cannot meet its deadline (NSA action 6).",
    "Write a cryptography contingency runbook and do a rehearsal. The runbook is for the case that attacks on ECC and "
    "RSA improve faster than planned. NSA PP-26-4956 cites undisclosed 'Frontier SI' results. The runbook tells you "
    "how to issue each certificate again, rotate SSH keys and signing keys, and turn off classical-only key exchange. "
    "Measure one time how long these actions take.",
    "Require dual control and out-of-band verification for each change to a CA, a signing key, a KMS or a secret. "
    "Treat an urgent 'rotate now' request as possible phishing. An attacker can use the post-quantum news as a "
    "pretext.",
    "Map the recovery path and the break-glass path of each root. The roots are the CA keys, the signing keys, KMS "
    "and HSM administration, the IdP and the secrets manager. Post-quantum cryptography on the main path does not "
    "help if a classical key, a shared password or an SMS reset opens the recovery path. Keep backup keys and "
    "recovery codes outside the system that they unlock. Protect administrator access to each root with "
    "phishing-resistant hardware keys.",
    "Use one key for each service and each environment. Then a leak or an emergency rotation affects one key, not "
    "each system that shares it.",
]


HOST_RUNTIME_PLATFORM = {"OpenSSL": "openssl", "OpenSSH": "ssh", "Go": "go", "Java": "java", "Node.js": "javascript",
                         "Python ssl": "python", ".NET": "csharp"}


def platform_of(f: Dict[str, Any]) -> str:
    rid = f.get("rule_id", "")
    if (f.get("extra") or {}).get("platform"):
        return f["extra"]["platform"]
    if f.get("category") == "code" and f.get("language"):
        return f["language"]
    if rid.startswith("CFG-"):
        tok = rid.split("-")[1].lower()
        return {"min": "yaml", "istio": "envoy"}.get(tok, tok)
    if rid.startswith("TF-"):
        s = (f.get("snippet") or "") + (f.get("evidence") or "")
        return "gcp" if "google_" in s else "azure" if "azurerm_" in s else "aws"
    if rid.startswith("K8S-"):
        return "k8s"
    if rid.startswith("IMAGE-"):
        return "docker"
    if rid.startswith("RUNTIME-"):
        return str(f.get("extra", {}).get("runtime") or f.get("language") or "docker")
    if rid == "KEY-PRIVATE-IN-REPO":
        return "git"
    if rid.startswith(("CERT-", "KEY-", "CSR-")):
        return "openssl"
    if rid == "SSH-PUBKEY":
        return "ssh"
    if rid == "KEYSTORE-OPAQUE":
        return "java" if f.get("path", "").endswith((".jks", ".keystore")) else "openssl"
    if rid.startswith("ASSET-"):
        return "procurement"
    if rid == "HOST-RUNTIME":
        return HOST_RUNTIME_PLATFORM.get(str(f.get("extra", {}).get("runtime")), "os")
    if rid.startswith(("HOST-SSH", "PROBE-SSH")):
        return "ssh"
    if rid == "HOST-TRUST-STORE":
        return "os"
    if rid.startswith("PROBE-TLS"):
        return "openssl"
    if f.get("path", "").startswith(("aws:", "gcp:", "azure:")):
        return f["path"].split(":")[0]
    if f.get("path", "").startswith("endpoint:"):
        return "openssl"
    return f.get("language") or ""


def _loc(f: Dict[str, Any]) -> str:
    p = f.get("path", "")
    return f"{p}:{f['line']}" if f.get("line") else p


def build_plan(scored: Dict[str, Any]) -> Dict[str, Any]:
    issues = [i for i in scored["issues"] if i.get("triage") not in INACTIVE]
    ws: Dict[str, Dict[str, Any]] = {}
    tiers: Dict[str, Tuple[List[str], List[str]]] = defaultdict(lambda: ([], []))   # (to do, accepted)
    for i in issues:
        key = i.get("remediation") or "inventory"
        pb = playbooks.get(key)
        w = ws.setdefault(key, {"key": key, "title": pb["title"], "short": pb["short"], "action": pb["action"],
                                "issues": [],
                                "effort_weeks": 0.0, "owners": set(), "platforms": set(), "tier": "P3",
                                "accepted": 0})
        w["issues"].append(i["id"])
        accepted = i.get("triage") == "accepted_risk"   # tracked in the POA&M, not scheduled as work
        if not accepted:
            w["effort_weeks"] += i.get("effort_weeks", 0.0)
        w["owners"].add(i.get("owner") or i.get("owner_role", ""))
        for f in i.get("findings", []):
            p = platform_of(f)
            if p:
                w["platforms"].add(p)
        tiers[key][accepted].append(i["tier"])
        w["accepted"] += accepted
    out = []
    for w in ws.values():
        # the work still to do sets the tier; a workstream of accepted risks only keeps theirs for the POA&M
        to_do, acc = tiers[w["key"]]
        w["tier"] = min(to_do or acc, key=TIERS.index)
        w["effort_weeks"] = round(w["effort_weeks"], 1)
        w["owners"] = sorted(o for o in w["owners"] if o)
        w["platforms"] = sorted(w["platforms"])
        out.append(w)
    out.sort(key=lambda w: (TIERS.index(w["tier"]), w["action"], -len(w["issues"])))
    return {"workstreams": out, "phase0": PHASE0}


# ---------------------------------------------------------------- rendering

def _snippets(pb: Dict[str, Any], platforms: List[str], limit: int = 6) -> List[tuple]:
    sn = pb.get("snippets", {})
    chosen = [(p, sn[p]) for p in platforms if p in sn]
    if not chosen and sn:
        chosen = list(sn.items())[:3]
    return chosen[:limit]


# Markdown for text the scanned repository controls (paths, component and resource names, owners, notes): it must
# not start a heading or list item, add a link, HTML or a code span, or break a table. Our own playbook text is trusted.
_LINEBREAKS = re.compile(r"[\r\n\u2028\u2029]+")
_MD_PUNCT = re.compile(r"([\\`\[\]])")


def md_text(v: Any) -> str:
    s = _LINEBREAKS.sub(" ", str(v if v is not None else ""))
    s = _MD_PUNCT.sub(r"\\\1", s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return "\\" + s if s[:1] in ("#", "+", "-", "*", "=") else s


def md_code(v: Any) -> str:
    """A code span that a backtick in the value cannot close early."""
    s = _LINEBREAKS.sub(" ", str(v if v is not None else ""))
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence, pad = "`" * (run + 1), (" " if run else "")
    return f"{fence}{pad}{s}{pad}{fence}"


def md_block(v: Any) -> str:
    """Agent-written Markdown (narratives): formatting kept, raw HTML neutralised."""
    return str(v or "").replace("&", "&amp;").replace("<", "&lt;").strip()


def _count(n: int, one: str) -> str:
    return f"{n} {one}" + ("" if n == 1 else "s")


def _md_table(headers: List[str], rows: List[List[Any]]) -> List[str]:
    esc = lambda v: str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")  # noqa: E731
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]
    return out


def render_plan_md(scored: Dict[str, Any], plan: Dict[str, Any], max_locations: int = 5) -> str:
    s = scored["summary"]
    prof = scored["profile"]
    by_id = {i["id"]: i for i in scored["issues"]}
    L: List[str] = []
    L += ["# Post-Quantum Cryptography Remediation Plan", "",
          f"**Target:** {md_code(scored['target'])}  ",
          f"**Profile:** {scored['profile_name']}  ",
          f"**As of:** {scored['as_of']} (baseline {scored['baseline_as_of']}: NSA PP-26-4956, CNSA 2.0, "
          "EO 14412, NIST FIPS 203/204/205, NIST IR 8547)  ",
          f"**Generated by:** pqc-audit {scored['version']}", ""]
    tiers = s["issues_by_tier"]
    L += ["## Summary", "",
          f"- **PQC readiness:** {s['readiness']:.0f}/100 under {PROFILE_SHORT.get(prof, prof)}",
          f"- **Open issues:** {s['issues_total']} (P0 {tiers['P0']}, P1 {tiers['P1']}, P2 {tiers['P2']}, "
          f"P3 {tiers['P3']}). {_count(s['hndl_issues'], 'issue')} {'has' if s['hndl_issues'] == 1 else 'have'} "
          "harvest-now-decrypt-later exposure.",
          f"- **Findings:** {s['findings_total']} total, {s['findings_risk']} need action, "
          f"{s['findings_pq_safe']} already post-quantum, {s['findings_info']} informational",
          f"- **Estimated effort:** {s['effort_weeks_total']} person-weeks "
          f"(P0 {s['effort_by_tier']['P0']}, P1 {s['effort_by_tier']['P1']}, P2 {s['effort_by_tier']['P2']}, "
          f"P3 {s['effort_by_tier']['P3']})",
          f"- **Deployment-context coverage:** {s['readiness_by_action']['1'].get('context_coverage', 0):.0f}% of "
          "risk findings have known exposure and criticality", ""]
    L += ["### Key dates", ""] + _md_table(["Date", "Milestone"], [[m["date"], m["label"]] for m in s["milestones"]])
    L += ["", "### Tiers", ""] + _md_table(
        ["Tier", "Window", "Open issues", "Effort (pw)"],
        [[t, TIER_LABEL[t], tiers[t], s["effort_by_tier"][t]] for t in TIERS])
    L += ["", "## How to use this plan", "",
          "1. Start Phase 0 and the P0 workstreams immediately. They run in parallel.",
          "2. Do the roadmap from the top to the bottom. Each workstream lists the issues that it closes. Then it "
          "gives the prerequisites, the exact steps, the platform snippets, the verification commands, the "
          "acceptance criteria and the rollback.",
          "3. Track the work in `checklist.md`, or import `findings.csv` into your tracker.",
          "4. Do each rollback one time in staging before the production change. This shows that the rollback "
          "works.",
          "5. After each workstream, run `python3 scripts/pqc.py all <repo>` again. The report removes the fixed "
          "issues and the readiness score changes.",
          "6. Record each decision with `pqc.py annotate` (false positive, accepted risk, owner, extra steps). "
          "Then the next run keeps it.", "",
          f"> **Note:** {playbooks.VERIFY_NOTE}", ""]

    L += ["## Roadmap", ""] + _md_table(
        ["Tier", "Workstream", "NSA action", "Issues", "Effort (pw)", "Owners"],
        [[w["tier"], f"[{w['title']}](#ws-{w['key']})", w["action"], len(w["issues"]), w["effort_weeks"],
          ", ".join(md_text(o) for o in w["owners"])] for w in plan["workstreams"]])
    L += ["", "## Phase 0 - Program setup", ""] + [f"- [ ] {x}" for x in plan["phase0"]] + [""]

    for action in sorted(NSA_ACTIONS):
        wss = [w for w in plan["workstreams"] if w["action"] == action]
        if not wss:
            continue
        L += [f"## NSA action {action} - {NSA_ACTIONS[action]}", ""]
        for w in wss:
            pb = playbooks.get(w["key"])
            L += [f'<a id="ws-{w["key"]}"></a>', f"### {pb['title']}", "",
                  f"`{w['key']}` | highest tier **{w['tier']}** | {_count(len(w['issues']), 'issue')} | "
                  f"about {w['effort_weeks']} person-weeks | {', '.join(md_text(o) for o in w['owners'])}", "",
                  pb["why"], ""]
            rows = []
            extra_steps: List[str] = []
            for iid in w["issues"]:
                i = by_id[iid]
                locs = [_loc(f) for f in i["findings"]]
                more = f" (+{len(locs) - max_locations} more)" if len(locs) > max_locations else ""
                rows.append([iid, i["tier"], i["score"], md_text(i["component"]), md_text(i["algorithm"]),
                             ", ".join(md_code(x) for x in locs[:max_locations]) + more, i["target_date"],
                             md_text(i.get("triage", "open"))])
                extra_steps += [f"{iid}: {md_text(x)}" for x in i.get("extra_steps", [])]
            L += ["**Issues closed by this workstream**", ""] + _md_table(
                ["ID", "Tier", "Score", "Component", "Algorithm", "Locations", "Target", "Triage"], rows) + [""]
            if pb["prereqs"]:
                L += ["**Prerequisites**", ""] + [f"- [ ] {x}" for x in pb["prereqs"]] + [""]
            L += ["**Steps**", ""] + [f"{n}. {x}" for n, x in enumerate(pb["steps"], 1)]
            if extra_steps:
                L += ["", "*Repository-specific steps:*", ""] + [f"- [ ] {x}" for x in extra_steps]
            L.append("")
            for plat, code in _snippets(pb, w["platforms"]):
                L += [f"*{plat}*", "", "```", code, "```", ""]
            if pb["verify"]:
                checks = [f"- {md_text(x)}" for x in pb["verify"] if not playbooks.is_command(x)]
                cmds = [x for x in pb["verify"] if playbooks.is_command(x)]
                L += ["**Verification**", ""] + checks + ([""] if checks else []) \
                    + (["```bash"] + cmds + ["```", ""] if cmds else [])
            if pb["acceptance"]:
                L += ["**Acceptance criteria**", ""] + [f"- [ ] {x}" for x in pb["acceptance"]] + [""]
            if pb["rollback"]:
                L += ["**Rollback**", ""] + [f"- {x}" for x in pb["rollback"]] + [""]
            if pb.get("refs"):
                L += ["References: " + "; ".join(pb["refs"]), ""]

    accepted = [i for i in scored["issues"] if i.get("triage") == "accepted_risk"]
    L += ["## Accepted risks / POA&M", ""]
    if accepted:
        L += _md_table(["ID", "Tier", "Component", "Title", "Deadline", "Note"],
                       [[i["id"], i["tier"], md_text(i["component"]), md_text(i["title"]), i["deadline"],
                         md_text(i.get("note", ""))] for i in accepted])
    else:
        L.append("The plan records no accepted risk. For an item that cannot meet its deadline, use "
                 "`pqc.py annotate --issue ID --triage accepted_risk --note ...`. Then manage the item under NSA "
                 "action 6.")
    L += ["", "## Appendix A - Issue register", ""]
    L += _md_table(["ID", "Tier", "Score", "Title", "Component", "Algorithm", "Status", "Owner", "Effort",
                    "Target", "Deadline", "Triage"],
                   [[i["id"], i["tier"], i["score"], md_text(i["title"]), md_text(i["component"]),
                     md_text(i["algorithm"]), i["status"], md_text(i.get("owner") or i["owner_role"]),
                     f"{i['effort_weeks']} ({i['effort_size']})", i["target_date"], i["deadline"],
                     md_text(i.get("triage", "open"))] for i in scored["issues"]])
    L += ["", "## Appendix B - Scoring model and assumptions", "",
          "`score = 100 x Q x (0.25F + 0.20E + 0.15C + 0.20H + 0.10U + 0.10D) x confidence x regulatory`", "",
          "Some findings have a minimum tier:", "",
          "- Classically broken cryptography: P0. A weak hash is P2 until triage confirms a security use.",
          "- A private key in source control: P1.",
          "- The primitives that NSA PP-26-4956 names: P1. They are curves other than P-384 and P-521, X25519, EdDSA "
          "and pairing-based schemes.",
          "- Their key exchange on an internet-facing or partner-facing component: P0."
          + (" An exception applies when the recorded traffic also needs a second secret (the Web Push auth secret)."
             if second_secret_in(scored) else ""),
          "- An RSA-2048 CA: P1."]
    if handwritten_in(scored):
        L.append("- Hand-written ML-KEM or ML-DSA arithmetic: P2.")
    L += ["", "Test code has a maximum tier of P3. The full definitions are in `references/risk-model.md`.", "",
          f"- The planning year for a cryptographically relevant quantum computer (CRQC) is {s['crqc_planning_year']}. "
          "Mosca's inequality compares data secrecy plus migration time with the years to a CRQC.",
          "- Effort is a planning estimate in person-weeks for each issue. It depends on the fix type and the number "
          "of locations.",
          "- Deadlines come from the selected profile. The tier targets are 90 days (P0) and 12 months (P1). A target "
          "is never later than the regulatory deadline.", ""]
    narrative = scored.get("narrative") or {}
    if narrative.get("engineering"):
        L += ["## Analyst notes", "", md_block(narrative["engineering"]), ""]
    return "\n".join(L)


def render_checklist_md(scored: Dict[str, Any], max_locations: int = 8) -> str:
    s = scored["summary"]
    L = ["# PQC Remediation Checklist", "",
         f"{md_code(scored['target'])} | {scored['profile_name']} | as of {scored['as_of']}", "",
         "## Phase 0 - Program setup", ""] + [f"- [ ] {x}" for x in PHASE0] + [""]
    issues = [i for i in scored["issues"] if i.get("triage") not in INACTIVE]
    for t in TIERS:
        group = [i for i in issues if i["tier"] == t]
        if not group:
            continue
        L += [f"## {t} - {TIER_LABEL[t]} ({_count(len(group), 'issue')}, about {s['effort_by_tier'][t]} "
              "person-weeks)", ""]
        for i in group:
            pb = playbooks.get(i["remediation"])
            locs = [_loc(f) for f in i["findings"]]
            more = f" (+{len(locs) - max_locations} more)" if len(locs) > max_locations else ""
            L += [f"- [ ] **{i['id']}** {md_text(i['title'])} - {md_code(i['component'])} | "
                  f"{md_text(i.get('owner') or i['owner_role'])} | target {i['target_date']} | "
                  f"playbook `{i['remediation']}`",
                  "  - Locations: " + ", ".join(md_code(x) for x in locs[:max_locations]) + more]
            L += [f"  - [ ] {x}" for x in pb["steps"]]
            L += [f"  - [ ] {md_text(x)}" for x in i.get("extra_steps", [])]
            if pb["verify"]:
                v = pb["verify"][0]
                L.append(f"  - [ ] Verify: `{v}`" if playbooks.is_command(v) else f"  - [ ] {md_text(v)}")
            L += [f"  - [ ] Accept: {x}" for x in pb["acceptance"][:2]]
        L.append("")
    return "\n".join(L)


def plan_all(scored: Dict[str, Any]) -> Dict[str, Any]:
    plan = build_plan(scored)
    return envelope("plan", scored["target"], {"profile": scored["profile"], **plan}, generated=scored.get("generated"))


__all__ = ["build_plan", "plan_all", "render_plan_md", "render_checklist_md", "platform_of"]
