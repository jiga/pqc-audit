"""Deployment context, asset inventory (CMDB CSV) and agent/human annotations.

Files live in `<repo>/.pqc/` so they can be reviewed and committed:
  context.json      - org/profile/assumptions/defaults + components (paths, hosts, exposure, ...)
  assets.csv        - optional operational inventory (network gear, HSMs, appliances, SaaS, firmware)
  annotations.json  - triage decisions + extra steps + executive narrative
"""
from __future__ import annotations

import csv
import fnmatch
import os
import re
from typing import Any, Dict, List, Optional

from .model import (INFO, PQ_SAFE, QUANTUM_VULNERABLE, UNKNOWN, Finding, read_json, write_json)
from .rules.algorithms import classify, norm_curve
from .rules.infer import infer
from .scanners.common import WalkOptions, make_finding, read_text, walk

EXPOSURE = {"internet": 1.0, "partner": 0.8, "internal": 0.5, "airgapped": 0.25, "unknown": 0.6}
CRITICALITY = {"mission-critical": 1.0, "high": 0.8, "moderate": 0.55, "low": 0.3, "unknown": 0.55}
UPGRADEABILITY = ("software", "firmware-updatable", "vendor-dependent", "hardware-fixed", "unknown")
# who can change the crypto, as the fix type whose lead time that implies (risk.MIGRATION_YEARS). For a component it
# is the floor on every finding's migration time; software and unknown add nothing
UPGRADE_FIX = {"hardware-fixed": "hardware", "vendor-dependent": "vendor", "firmware-updatable": "vendor"}
REGULATORY = ("nss", "federal-hva", "federal-high-impact", "dib-contractor", "critical-infrastructure",
              "fedramp", "pci", "hipaa", "commercial")

DEFAULT_CONTEXT: Dict[str, Any] = {
    "organization": {"name": "", "sector": "", "regulatory": ["commercial"]},
    "profile": "cnsa2",
    "assumptions": {
        "crqc_planning_year": 2030,
        "note": "Planning horizon for a cryptanalytically relevant quantum computer (Mosca X+Y>Z test). "
                "2030 aligns with NSA's legacy phase-out; adjust to your threat model.",
    },
    "defaults": {"exposure": "unknown", "criticality": "unknown", "data_secrecy_years": 5,
                 "asset_lifetime_years": 5, "upgradeability": "software"},
    "components": [],
    "assets_csv": ".pqc/assets.csv",
}

ASSET_COLUMNS = ["name", "type", "vendor", "product", "version", "exposure", "criticality", "data_secrecy_years",
                 "upgradeability", "asset_lifetime_years", "owner", "crypto", "pq_roadmap", "end_of_life", "hosts",
                 "regulatory", "notes"]


def pqc_dir(target: str) -> str:
    return os.path.join(os.path.abspath(target), ".pqc")


def load_context(target: str, path: Optional[str] = None) -> Dict[str, Any]:
    if path and not os.path.isfile(path):
        raise SystemExit(f"--context: no such file: {path}")
    p = path or os.path.join(pqc_dir(target), "context.json")
    user = read_json(p, {})
    if not isinstance(user, dict) or not isinstance(user.get("components", []), list):
        raise SystemExit(f"{p}: expected a JSON object whose \"components\" is a list (see references/context-questionnaire.md)")
    ctx = _deep_merge(DEFAULT_CONTEXT, user)
    ctx["_path"] = p if os.path.exists(p) else None
    return ctx


def _deep_merge(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(a)
    for k, v in b.items():
        out[k] = _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_annotations(target: str, path: Optional[str] = None) -> Dict[str, Any]:
    p = path or os.path.join(pqc_dir(target), "annotations.json")
    data = read_json(p, {})
    if not isinstance(data, dict):
        raise SystemExit(f"{p}: expected a JSON object with findings, issues and narrative")
    for key in ("findings", "issues", "narrative"):
        data.setdefault(key, {})
        if not isinstance(data[key], dict):
            raise SystemExit(f"{p}: \"{key}\" must be a JSON object")
    return data


def save_annotations(target: str, data: Dict[str, Any]) -> str:
    p = os.path.join(pqc_dir(target), "annotations.json")
    write_json(p, data)
    return p


def resolve(ctx: Dict[str, Any], f: Finding) -> Dict[str, Any]:
    """Context attributes for one finding: matching component (by path/host/resource) over defaults."""
    d = dict(ctx.get("defaults", {}))
    d["component"] = f.component or "(root)"
    d["regulatory"] = list(ctx.get("organization", {}).get("regulatory") or ["commercial"])
    if f.extra.get("asset"):
        a = f.extra["asset"]
        for k in ("exposure", "criticality", "data_secrecy_years", "asset_lifetime_years", "upgradeability", "owner"):
            if a.get(k) not in (None, ""):
                d[k] = a[k]
        if a.get("regulatory"):
            d["regulatory"] = [r.strip() for r in str(a["regulatory"]).split(";") if r.strip()]
        d["component"] = f"asset:{a.get('name')}"
        d["matched"] = "asset"
        return _coerce(d)
    # the most specific match wins: the longest pattern that matched, not the component's first pattern
    best, best_len = None, 0
    for comp in ctx.get("components", []):
        n = _match_len(comp, f)
        if n > best_len:
            best, best_len = comp, n
    if best:
        for k, v in best.items():
            if k not in ("paths", "hosts", "resources") and v not in (None, ""):
                d[k] = v
        d["component"] = best.get("name", d["component"])
        d["matched"] = "component"
    if f.extra.get("exposure_hint") and d.get("exposure") in (None, "", "unknown"):
        d["exposure"] = f.extra["exposure_hint"]       # observed by an infra collector (e.g. internet-facing LB)
        d["exposure_source"] = f.extra.get("collector", "infra")
    return _coerce(d)


def _match_len(comp: Dict[str, Any], f: Finding) -> int:
    """Length of the longest path/host/resource pattern of `comp` that matches `f`; 0 when none does."""
    path = f.path or ""
    host = f.extra.get("host") or ""
    hits = [len(g) for g in (p.rstrip("/") for p in comp.get("paths", []))
            if fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path, g + "/*") or path.startswith(g + "/") or path == g]
    hits += [len(h) for h in comp.get("hosts", []) if host and (fnmatch.fnmatch(host, h) or host == h.split(":")[0])]
    hits += [len(r) for r in comp.get("resources", []) if fnmatch.fnmatch(path, r)]
    return max(hits, default=0)


def _coerce(d: Dict[str, Any]) -> Dict[str, Any]:
    for k, dflt in (("data_secrecy_years", 5), ("asset_lifetime_years", 5)):
        try:
            d[k] = float(d.get(k, dflt))
        except (TypeError, ValueError):
            d[k] = float(dflt)
    d["exposure"] = str(d.get("exposure") or "unknown").lower()
    if d["exposure"] not in EXPOSURE:
        d["exposure"] = "unknown"
    d["criticality"] = str(d.get("criticality") or "unknown").lower()
    if d["criticality"] not in CRITICALITY:
        d["criticality"] = "unknown"
    d["upgradeability"] = str(d.get("upgradeability") or "software").lower()
    if isinstance(d.get("regulatory"), str):
        d["regulatory"] = [r.strip() for r in d["regulatory"].split(";") if r.strip()]
    return d


# ------------------------------------------------------------------ assets

_ASSET_FUNCTION = {
    "network-device": ("key-establishment", 5), "vpn": ("key-establishment", 5), "firewall": ("key-establishment", 5),
    "router": ("key-establishment", 5), "load-balancer": ("key-establishment", 2), "server": ("key-establishment", 5),
    "hsm": ("pki-ca", 3), "pki": ("pki-ca", 3), "ca": ("pki-ca", 3), "kms": ("pki-ca", 3),
    "firmware": ("firmware-signing", 4), "iot": ("firmware-signing", 4), "ot": ("firmware-signing", 4),
    "embedded": ("firmware-signing", 4), "saas": ("key-establishment", 5), "cloud-service": ("key-establishment", 5),
    "application": ("authentication", 5), "database": ("key-establishment", 5), "identity": ("authentication", 5),
}


def load_assets(target: str, ctx: Dict[str, Any], override: Optional[str] = None) -> List[Dict[str, Any]]:
    if override:
        if not os.path.isfile(override):
            raise SystemExit(f"--assets: no such file: {override}")
        p = override
    else:
        # context.json travels with the (untrusted) repository: its assets_csv may only name a file inside it
        root = os.path.realpath(target)
        p = os.path.realpath(os.path.join(root, str(ctx.get("assets_csv") or "")))
        if p != root and not p.startswith(root + os.sep):
            raise SystemExit(f"assets_csv in context.json must name a file inside the repository ({ctx['assets_csv']}); "
                             "pass a file kept elsewhere with --assets")
        if not os.path.isfile(p):
            return []
    with open(p, newline="", encoding="utf-8-sig") as fh:
        return [{(k or "").strip().lower(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(fh)]


def asset_findings(assets: List[Dict[str, Any]]) -> List[Finding]:
    out: List[Finding] = []
    for a in assets:
        name = a.get("name") or "unnamed-asset"
        atype = (a.get("type") or "server").lower()
        function, action = _ASSET_FUNCTION.get(atype, ("key-establishment", 5))
        upg = (a.get("upgradeability") or "unknown").lower()
        fix = {**UPGRADE_FIX, "software": "library-upgrade"}.get(upg, "vendor")
        roadmap = (a.get("pq_roadmap") or "unknown").lower()
        crypto = a.get("crypto") or ""
        tokens = [t.strip() for t in re.split(r"[;,|]", crypto) if t.strip()] or [""]
        for occurrence, tok in enumerate(tokens):
            t = infer(tok) if tok else None
            ks = re.search(r"\b(1024|2048|3072|4096)\b", tok)
            cv = re.search(r"(?i)\b(P-?(?:192|224|256|384|521)|secp\d{3}r1|prime256v1)\b", tok)
            curve = norm_curve(cv.group(1)) if cv else None
            func = function
            if t:
                alg, prim = t[0], t[1]
                cls = classify(alg, int(ks.group(1)) if ks else None, curve)
                override = None
                if prim in ("symmetric", "hash"):
                    func = t[2]         # the asset type names a public-key role; a cipher or hash keeps its own
            else:
                alg, prim = (tok or "unknown"), "signature"
                override = {"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False,
                            "note": "Cryptography not documented - request vendor CBOM / PQ roadmap"}
                cls = override
            hardware_stuck = upg == "hardware-fixed" and roadmap in ("no", "unknown", "")
            remediation = "asset-isolate" if hardware_stuck else "asset-vendor"
            if cls["status"] in (PQ_SAFE,):
                remediation = "none"
            f = make_finding(
                rule_id="ASSET-CRYPTO", category="asset",
                title=f"{a.get('vendor', '')} {a.get('product', '')} ({atype}) - {tok or 'crypto unknown'}".strip(),
                algorithm=alg, primitive=prim, function=func, path=f"asset:{name}", line=0,
                snippet=f"{name}: {crypto or 'n/a'}", evidence=f"vendor PQ roadmap: {roadmap}; upgradeability: {upg}",
                key_size=int(ks.group(1)) if t and ks else None, curve=curve if t else None, fix_type=fix, remediation=remediation,
                nsa_action=6 if hardware_stuck else action, status_override=override,
                extra={"asset": a, "pq_roadmap": roadmap, "end_of_life": a.get("end_of_life", "")})
            f.component = f"asset:{name}"
            f.finalize(occurrence)      # one row, several tokens: each needs its own id (same snippet)
            out.append(f)
    return out


# ------------------------------------------------------------ init-context

def infer_context(target: str, inventory: Dict[str, Any]) -> Dict[str, Any]:
    """Prefill components from the repo layout and IaC exposure hints; questions for the human."""
    root = os.path.abspath(target)
    comps: Dict[str, Dict[str, Any]] = {}
    for f in inventory.get("findings", []):
        c = f.get("component") or "(root)"
        if c.startswith("asset:") or ":" in c:
            continue
        comps.setdefault(c, {"name": c, "paths": [c if c != "(root)" else "*"], "exposure": "unknown",
                             "criticality": "unknown", "data_secrecy_years": 5, "asset_lifetime_years": 5,
                             "upgradeability": "software", "owner": "", "hosts": [], "_evidence": []})
    hints = _exposure_hints(root)
    for comp in comps.values():
        for path, why in hints:
            if comp["paths"][0] == "*" or path.startswith(comp["paths"][0] + "/"):
                comp["_evidence"].append(f"{path}: {why}")
        if comp["_evidence"]:
            comp["exposure"] = "internet"
            comp["_evidence"].insert(0, "exposure inferred as internet from IaC/manifests - confirm")
    ctx = dict(DEFAULT_CONTEXT)
    ctx["components"] = sorted(comps.values(), key=lambda c: c["name"])
    ctx["_questions"] = [
        "Which regulatory regimes apply (nss, federal-hva, federal-high-impact, dib-contractor, critical-infrastructure, fedramp, pci, hipaa, commercial)?",
        "Which compliance profile should drive deadlines: cnsa2 (NSA, strict), eo14412 (US federal), or nist (commercial)?",
        "For each component: is it internet-facing, partner-facing, internal or air-gapped?",
        "For each component: mission-critical, high, moderate or low business criticality?",
        "How many years must the data it protects stay confidential (records retention, IP, health/financial data)?",
        "Are there hardware/firmware/appliance assets (HSMs, VPN concentrators, routers, IoT/OT, smart cards) or SaaS with crypto you rely on? Export them to .pqc/assets.csv.",
        "Which hostnames/ports should be probed for live TLS/SSH PQ support?",
        "Who owns each component (team/contact) for the remediation plan?",
    ]
    return ctx


def _exposure_hints(root: str) -> List[tuple]:
    hints = []
    pats = [
        (re.compile(r'internal\s*=\s*false'), "public load balancer (internal = false)"),
        (re.compile(r'resource\s+"aws_cloudfront_distribution"'), "CloudFront distribution"),
        (re.compile(r'resource\s+"aws_api_gateway|resource\s+"aws_apigatewayv2'), "API Gateway"),
        (re.compile(r'(?m)^kind:\s*Ingress\b'), "Kubernetes Ingress"),
        (re.compile(r'type:\s*LoadBalancer'), "Service type LoadBalancer"),
        (re.compile(r'(?m)^[ \t]*listen\s+443\b'), "TLS listener on 443"),
        (re.compile(r'google_compute_global_forwarding_rule|azurerm_public_ip|azurerm_application_gateway'),
         "public cloud endpoint"),
    ]
    for ap, rel in walk(root, WalkOptions(max_file_mb=1)):   # the scanner's walker: no links, FIFOs or devices
        if not rel.endswith((".tf", ".yaml", ".yml", ".conf", ".json")):
            continue
        text = read_text(ap)
        if text is None:
            continue
        for rx, why in pats:
            if rx.search(text):
                hints.append((rel, why))
    return hints


def write_context_template(target: str, ctx: Dict[str, Any], force: bool = False) -> str:
    p = os.path.join(pqc_dir(target), "context.json")
    if os.path.exists(p) and not force:
        return p
    write_json(p, ctx)
    csv_p = os.path.join(pqc_dir(target), "assets.example.csv")
    if not os.path.exists(csv_p):
        with open(csv_p, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(ASSET_COLUMNS)
            w.writerow(["edge-vpn-01", "vpn", "ExampleVendor", "VPN Concentrator", "9.1", "internet", "mission-critical",
                        "10", "firmware-updatable", "8", "netops", "IKEv2 DH group 20; RSA-3072 certs", "unknown",
                        "2031-06-30", "vpn.example.com:500", "", "Remote access VPN"])
            w.writerow(["pki-hsm", "hsm", "ExampleVendor", "Network HSM", "7.4", "internal", "mission-critical", "20",
                        "vendor-dependent", "10", "security", "RSA-4096 root CA; ECDSA P-384 issuing CA", "yes",
                        "2033-12-31", "", "", "Holds root + issuing CA keys"])
    return p


__all__ = ["load_context", "load_annotations", "save_annotations", "resolve", "load_assets", "asset_findings",
           "infer_context", "write_context_template", "EXPOSURE", "CRITICALITY", "INFO", "QUANTUM_VULNERABLE"]
