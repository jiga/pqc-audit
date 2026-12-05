"""Machine-readable exports: findings/issues CSV, SARIF 2.1.0, CycloneDX 1.6 CBOM, Markdown summary."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import uuid
from urllib.parse import quote
from typing import Any, Dict, List, Optional, Tuple

from .. import playbooks
from ..asn1 import OIDS
from ..model import BASELINE_AS_OF, INFO, TOOL_NAME, TOOL_VERSION, target_name
from ..planner import md_block, md_code, md_text
from ..rules.algorithms import math_family
from ..risk import NO_WORK_TRIAGE, TIER_LABEL
from .html import RISK_CONTEXT, decisions

INACTIVE = {"false_positive", "fixed"}
NAME_TO_OID = {v: k for k, v in OIDS.items()}


def _issue_of(scored: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {f["id"]: i for i in scored["issues"] for f in i["findings"]}


def _is_file(path: str) -> bool:
    return bool(path) and not re.match(r"^[a-z0-9]+:", path)


# ------------------------------------------------------------------- CSV

_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _cells(row: List[Any]) -> List[Any]:
    """OWASP CSV-injection guard: a text cell from the scanned repo (path, snippet, component, owner) that starts
    like a formula is prefixed with ' so spreadsheets and trackers show it as text."""
    return ["'" + v if isinstance(v, str) and v.startswith(_FORMULA_START) else v for v in row]


FINDING_COLS = ["issue_id", "finding_id", "tier", "score", "status", "nist_pq_safe", "cnsa2_compliant", "algorithm",
                "key_size", "curve", "primitive", "function", "category", "rule_id", "title", "path", "line",
                "component", "language", "in_test", "triage", "deadline", "remediation", "nsa_action", "confidence",
                "evidence", "snippet"]


def findings_csv(scored: Dict[str, Any]) -> str:
    iss = _issue_of(scored)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(FINDING_COLS)
    for f in scored["findings"]:
        r = f.get("extra", {}).get("risk", {})
        i = iss.get(f["id"], {})
        w.writerow(_cells([i.get("id", ""), f["id"], r.get("tier") or "", r.get("score", 0), f["status"], f["nist_pq_safe"],
                    f["cnsa2_compliant"], f["algorithm"], f.get("key_size") or "", f.get("curve") or "",
                    f["primitive"], f["function"], f["category"], f["rule_id"], f["title"], f["path"], f["line"],
                    f["component"], f.get("language", ""), f["in_test"], r.get("triage", ""), r.get("deadline", ""),
                    f.get("remediation", ""), f["nsa_action"], f["confidence"], f.get("evidence", ""),
                    f.get("snippet", "")]))
    return buf.getvalue()


PRIORITY = {"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}


def issues_csv(scored: Dict[str, Any]) -> str:
    """Tracker import (Jira / Linear / GitHub): one row per issue."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Summary", "Priority", "Tier", "Score", "Component", "Owner role", "Due date", "Deadline",
                "Estimate (person-weeks)", "Labels", "Playbook", "Description"])
    for i in scored["issues"]:
        if i.get("triage") in INACTIVE:
            continue
        pb = playbooks.get(i["remediation"])
        locs = "\n".join(f"- {f['path']}:{f['line']}" if f.get("line") else f"- {f['path']}" for f in i["findings"][:25])
        desc = (f"{i['title']}\n\nWhy: " + " ".join(i.get("rationale", [])) + f"\n\nLocations:\n{locs}"
                + (f"\n(+{len(i['findings']) - 25} more)" if len(i["findings"]) > 25 else "")
                + "\n\nSteps:\n" + "\n".join(f"{n}. {s}" for n, s in enumerate(pb["steps"], 1))
                + ("\n\nVerify:\n" + "\n".join(pb["verify"]) if pb["verify"] else "")
                + f"\n\nPlaybook: {i['remediation']} (PQC_REMEDIATION_PLAN.md)")
        labels = ",".join(["pqc", f"pqc-{i['tier'].lower()}", f"nsa-action-{i['nsa_action']}", i["category"]])
        w.writerow(_cells([i["id"], f"[PQC {i['tier']}] {i['title']} ({i['component']})", PRIORITY.get(i["tier"], "Low"),
                           i["tier"], i["score"], i["component"], i.get("owner") or i["owner_role"], i["target_date"],
                           i["deadline"], i["effort_weeks"], labels, i["remediation"], desc]))
    return buf.getvalue()


# ------------------------------------------------------------------ SARIF

LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}


def sarif(scored: Dict[str, Any]) -> Dict[str, Any]:
    iss = _issue_of(scored)
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for f in scored["findings"]:
        r = f.get("extra", {}).get("risk", {})
        if not r.get("active") or not _is_file(f["path"]):
            continue
        pb = playbooks.get(f.get("remediation") or "inventory")
        if f["rule_id"] not in rules:
            md = (f"**{pb['title']}**\n\n{pb['why']}\n\n" + "\n".join(f"{n}. {s}" for n, s in enumerate(pb["steps"], 1)))
            rules[f["rule_id"]] = {
                "id": f["rule_id"], "name": re.sub(r"[^A-Za-z0-9]", "", f["rule_id"].title()),
                "shortDescription": {"text": f["title"][:120]},
                "fullDescription": {"text": pb["why"]},
                "help": {"text": pb["title"] + ". " + " ".join(pb["steps"]), "markdown": md},
                "properties": {"tags": ["security", "cryptography", "post-quantum", f"nsa-action-{f['nsa_action']}"],
                               "precision": {"high": "high", "medium": "medium", "low": "low"}.get(f["confidence"], "medium")},
            }
        tier = r.get("tier") or "P3"
        msg = f"{f['title']} [{f['algorithm']}{'-' + str(f['key_size']) if f.get('key_size') else ''}] - " \
              f"{tier} ({TIER_LABEL.get(tier, '')}). {(r.get('rationale') or [''])[0].rstrip('.')}. " \
              f"Playbook: {f.get('remediation')}"
        res = {"ruleId": f["rule_id"], "level": LEVEL.get(tier, "note"), "message": {"text": msg},
               # a URI reference: spaces, %, # and ? in repository paths must be percent-encoded
               "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f["path"], safe="/"),
                                                                        "uriBaseId": "%SRCROOT%"},
                                                   **({"region": {"startLine": f["line"]}} if f.get("line") else {})}}],
               "partialFingerprints": {"pqcFindingId": f["id"]},
               "properties": {"security-severity": f"{min(10.0, (r.get('score') or 0) / 10):.1f}", "tier": tier,
                              "score": r.get("score"), "status": f["status"], "issue": iss.get(f["id"], {}).get("id"),
                              "deadline": r.get("deadline")}}
        if r.get("triage") == "accepted_risk":   # SARIF 2.1.0 3.35: an accepted result is suppressed, not dropped
            res["suppressions"] = [{"kind": "external", "status": "accepted",
                                    "justification": r.get("note") or "Risk accepted (POA&M)"}]
        results.append(res)
    for rule in rules.values():  # GitHub uses rule-level security-severity for the alert severity
        scores = [float(x["properties"]["security-severity"]) for x in results if x["ruleId"] == rule["id"]]
        rule["properties"]["security-severity"] = f"{max(scores):.1f}" if scores else "0.0"
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": TOOL_NAME, "version": TOOL_VERSION,
                                          "rules": list(rules.values())}},
                      "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": f"Root of {scored['target']}"}}},
                      "results": results,
                      "properties": {"profile": scored["profile"], "baseline": BASELINE_AS_OF}}]}


# ------------------------------------------------------------------- CBOM

PRIM = {"signature": "signature", "kem": "kem", "key-agreement": "key-agree", "pke": "pke", "hash": "hash",
        "symmetric": "block-cipher", "mac": "mac"}
FUNCS = {"signature": ["sign", "verify"], "kem": ["encapsulate", "decapsulate"], "key-agreement": ["keygen"],
         "pke": ["encrypt", "decrypt"], "hash": ["digest"], "symmetric": ["encrypt", "decrypt"], "mac": ["tag"]}
# NIST PQC security categories (RFC 9958 Table 2; HQC, FrodoKEM and Classic McEliece from their specifications),
# matched after hyphens, underscores and spaces are dropped: ML-KEM-768, MLKEM768 and mlkem768x25519-sha256 all match.
# A hybrid takes its post-quantum part's category; one without a category here (sntrup761x25519) gets none, never its
# hash's
PQ_LEVEL = [(r"MLKEM512", 1), (r"MLKEM768|XWING", 3), (r"MLKEM1024", 5),
            (r"MLDSA44", 2), (r"MLDSA65", 3), (r"MLDSA87", 5),
            (r"(?:FNDSA|FALCON)512", 1), (r"(?:FNDSA|FALCON)1024", 5),
            (r"SLHDSA\w*128", 1), (r"SLHDSA\w*192", 3), (r"SLHDSA\w*256", 5),
            (r"HQC128", 1), (r"HQC192", 3), (r"HQC256", 5),
            (r"FRODOKEM\w*640", 1), (r"FRODOKEM\w*976", 3), (r"FRODOKEM\w*1344", 5),
            (r"MCELIECE348864", 1), (r"MCELIECE460896", 3), (r"MCELIECE(?:6688128|6960119|8192128)", 5)]
# symmetric primitives and hashes (names with no public-key family)
SYMMETRIC_LEVEL = [(r"AES128", 1), (r"AES192", 3), (r"AES256", 5), (r"SHA3?256", 2), (r"SHA3?384", 4), (r"SHA3?512", 5)]
# category 0 ("none met"): every public-key family Shor's algorithm breaks, and hashes with practical collisions
QUANTUM_BROKEN_FAMILIES = {"elliptic-curve", "integer-factorization", "discrete-log", "pairing"}
COLLIDING_HASHES = {"MD2", "MD4", "MD5", "SHA1"}
CURVE_SEC = {"P-192": 96, "P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256, "Curve25519": 128,
             "X25519": 128, "Ed25519": 128, "Ed448": 224, "X448": 224, "secp256k1": 128}
RSA_SEC = [(1024, 80), (2048, 112), (3072, 128), (4096, 152), (7680, 192), (15360, 256)]


def _nist_level(alg: str) -> Optional[int]:
    a = re.sub(r"[-_\s]", "", alg.upper())
    families = set((math_family(alg) or "").split("+")) - {""}
    if a in COLLIDING_HASHES or (families and families <= QUANTUM_BROKEN_FAMILIES):
        return 0
    for rx, lvl in PQ_LEVEL if families else SYMMETRIC_LEVEL:
        if re.search(rx, a):
            return lvl
    return None


def _classical_level(f: Dict[str, Any]) -> Optional[int]:
    alg = f["algorithm"].upper()
    if alg in ("RSA", "DH", "DSA") and f.get("key_size"):
        lvl = None
        for size, sec in RSA_SEC:
            if f["key_size"] >= size:
                lvl = sec
        return lvl
    if f.get("curve") in CURVE_SEC:
        return CURVE_SEC[f["curve"]]
    m = re.search(r"AES-?(128|192|256)", alg)
    return int(m.group(1)) if m else None


def _asset_type(f: Dict[str, Any]) -> str:
    if f["rule_id"].startswith("CERT-") and f["rule_id"] != "CERT-WEAK-SIGNATURE":
        return "certificate"
    if f["category"] == "key" or f["rule_id"].startswith(("KEY-", "CSR-", "SSH-PUBKEY", "JWK-", "KEYSTORE-")):
        return "related-crypto-material"
    if f["primitive"] == "protocol":
        return "protocol"
    return "algorithm"


def _proto_type(f: Dict[str, Any]) -> Tuple[str, str, str]:
    """(CycloneDX 1.6 protocol type, version, display name). SSL is not TLS: it is reported as `other`."""
    a = f["algorithm"].upper()
    m = re.match(r"SSLV?(\d)", a)
    if m:
        return "other", f"{m.group(1)}.0", f"SSL {m.group(1)}.0"
    if a.startswith("TLS"):
        ver = a[3:].lstrip("V ") or "unknown"
        return "tls", ver, f"TLS {ver}"
    if "SSH" in f["rule_id"]:
        return "ssh", "2", "SSH 2"
    if "IKE" in f["rule_id"] or "SWAN" in f["rule_id"]:
        return "ike", "2", "IKEv2"
    return "other", "", "other protocol"


def _datetime(v: Any) -> Optional[str]:
    """CycloneDX certificate validity is a date-time; the DER reader keeps the date."""
    return f"{v}T00:00:00Z" if isinstance(v, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v) else None


def _props(f: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> List[Dict[str, str]]:
    p = {"pqc-audit:status": f["status"], "pqc-audit:nist-pq-safe": str(f["nist_pq_safe"]).lower(),
         "pqc-audit:cnsa2-compliant": str(f["cnsa2_compliant"]).lower(),
         "pqc-audit:math-family": math_family(f["algorithm"])}
    p.update(extra or {})
    return [{"name": k, "value": str(v)} for k, v in p.items() if v not in (None, "")]


def cbom(scored: Dict[str, Any], max_occurrences: int = 500) -> Dict[str, Any]:
    iss = _issue_of(scored)
    comps: Dict[str, Dict[str, Any]] = {}

    def occ(f: Dict[str, Any]) -> Dict[str, Any]:
        o: Dict[str, Any] = {"location": f["path"]}
        if f.get("line"):
            o["line"] = f["line"]
        o["additionalContext"] = f"{f['rule_id']}: {f.get('evidence', '')[:120]}"
        return o

    def algo_component(f: Dict[str, Any]) -> str:
        name = f["algorithm"] + (f"-{f['key_size']}" if f.get("key_size") and f["algorithm"] in ("RSA", "DH", "DSA")
                                 else "") + (f"-{f['curve']}" if f.get("curve") else "")
        ref = "crypto/algorithm/" + re.sub(r"[^a-z0-9.-]+", "-", name.lower()).strip("-")
        if ref not in comps:
            ap: Dict[str, Any] = {"primitive": PRIM.get(f["primitive"], "other"),
                                  "executionEnvironment": "unknown", "implementationPlatform": "unknown",
                                  "certificationLevel": ["unknown"],
                                  "cryptoFunctions": FUNCS.get(f["primitive"], ["unknown"])}
            if f.get("key_size") or f.get("curve"):
                ap["parameterSetIdentifier"] = str(f.get("key_size") or f.get("curve"))
            if f.get("curve"):
                ap["curve"] = f["curve"]
            cl, nl = _classical_level(f), _nist_level(f["algorithm"])
            if cl is not None:
                ap["classicalSecurityLevel"] = cl
            if nl is not None:
                ap["nistQuantumSecurityLevel"] = nl
            cp: Dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": ap}
            oid = NAME_TO_OID.get(f["algorithm"]) or NAME_TO_OID.get(f["algorithm"].upper())
            if oid:
                cp["oid"] = oid
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": cp,
                          "evidence": {"occurrences": []}, "properties": _props(f), "_issues": set()}
        return ref

    for f in scored["findings"]:
        if f["status"] == INFO or f.get("extra", {}).get("risk", {}).get("triage") in INACTIVE:
            continue
        at = _asset_type(f)
        issue = iss.get(f["id"], {}).get("id")
        if at == "algorithm":
            ref = algo_component(f)
        elif at == "protocol":
            ptype, ver, label = _proto_type(f)
            ref = "crypto/protocol/" + re.sub(r"[^a-z0-9.]+", "-", label.lower()).strip("-")
            if ref not in comps:
                pp = {"type": ptype, **({"version": ver} if ver else {})}
                comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": label,
                              "cryptoProperties": {"assetType": "protocol", "protocolProperties": pp},
                              "evidence": {"occurrences": []}, "properties": _props(f), "_issues": set()}
        elif at == "certificate":
            x = f.get("extra", {})
            ref = "crypto/certificate/" + (x.get("fingerprint_sha256") or f["id"]).replace(":", "").lower()[:64]
            if ref not in comps:
                key_ref = algo_component(f)
                comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref,
                              "name": f"certificate {x.get('subject_cn') or f['path']}",
                              "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                                  k: v for k, v in (("subjectName", x.get("subject_cn")),
                                                    ("issuerName", x.get("issuer_cn")),
                                                    ("notValidBefore", _datetime(x.get("not_before"))),
                                                    ("notValidAfter", _datetime(x.get("not_after"))),
                                                    ("certificateFormat", "X.509"),
                                                    ("subjectPublicKeyRef", key_ref)) if v}},
                              "evidence": {"occurrences": []},
                              "properties": _props(f, {"pqc-audit:signature-algorithm": x.get("signature_algorithm"),
                                                       "pqc-audit:is-ca": x.get("is_ca"),
                                                       "pqc-audit:fingerprint-sha256": x.get("fingerprint_sha256")}),
                              "_issues": set()}
        else:
            x = f.get("extra", {})
            kind = ("private-key" if x.get("private") or f["rule_id"] == "KEY-PRIVATE-IN-REPO" else
                    "public-key" if f["rule_id"] in ("KEY-PUBLIC", "KEY-XPUB", "SSH-PUBKEY", "JWK-KEY", "CSR-KEY") else "key")
            ref = f"crypto/key/{f['id'].lower()}"
            rp: Dict[str, Any] = {"type": kind, "algorithmRef": algo_component(f) if f["algorithm"] != "unknown" else None,
                                  "format": "PEM" if "BEGIN" in f.get("snippet", "") else None,
                                  "size": f.get("key_size")}
            comps[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{kind} {f['algorithm']} ({f['path']})",
                          "cryptoProperties": {"assetType": "related-crypto-material",
                                               "relatedCryptoMaterialProperties": {k: v for k, v in rp.items() if v}},
                          "evidence": {"occurrences": []}, "properties": _props(f), "_issues": set()}
        c = comps[ref]
        if len(c["evidence"]["occurrences"]) < max_occurrences:
            c["evidence"]["occurrences"].append(occ(f))
        if issue:
            c["_issues"].add(issue)
    out_comps = []
    for c in comps.values():
        if c["_issues"]:
            c["properties"].append({"name": "pqc-audit:issues", "value": ",".join(sorted(c["_issues"]))})
        c.pop("_issues")
        if not c["evidence"]["occurrences"]:
            c.pop("evidence")
        out_comps.append(c)
    libs = [f for f in scored["findings"] if f["rule_id"] in ("DEP-CRYPTO-LIB", "DEP-PQ-LIB", "DEP-PRESTANDARD-PQ")]
    seen = set()
    for f in libs:
        name = (f.get("extra", {}).get("package") or f["title"]).strip()
        if name in seen:
            continue
        seen.add(name)
        out_comps.append({"type": "library", "bom-ref": f"lib/{re.sub(r'[^a-z0-9.@/-]+', '-', name.lower())}",
                          "name": name, "properties": _props(f, {"pqc-audit:manifest": f["path"]})})
    # the same audit (target, profile, date, content) gets the same serial: --as-of runs reproduce byte for byte
    digest = hashlib.sha256(json.dumps([scored["target"], scored["profile"], scored["generated"], out_comps],
                                       sort_keys=True, default=str).encode()).hexdigest()
    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"urn:pqc-audit:cbom:{digest}")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial}", "version": 1,
            "metadata": {"timestamp": scored["generated"] + "T00:00:00Z",
                         "tools": {"components": [{"type": "application", "name": TOOL_NAME, "version": TOOL_VERSION}]},
                         "component": {"type": "application", "bom-ref": "target",
                                       "name": target_name(scored["target"]),
                                       **({"version": str(scored["target"]).split(" @ ", 1)[1]}
                                          if " @ " in str(scored["target"]) else {})},
                         "properties": [{"name": "pqc-audit:profile", "value": scored["profile"]},
                                        {"name": "pqc-audit:readiness", "value": str(scored["summary"]["readiness"])},
                                        {"name": "pqc-audit:baseline", "value": BASELINE_AS_OF}]},
            "components": out_comps}


# --------------------------------------------------------------- summary

def summary_md(scored: Dict[str, Any], plan: Dict[str, Any]) -> str:
    s = scored["summary"]
    t = s["issues_by_tier"]
    L = ["# PQC readiness - executive summary", "",
         f"**{scored['profile_name']}** | as of {scored['as_of']} | {md_code(scored['target'])}", "",
         "| Readiness | P0 (90 days) | P1 (12 months) | P2 | P3 | HNDL-exposed | Effort |",
         "|---|---|---|---|---|---|---|",
         f"| **{s['readiness']:.0f}/100** | {t['P0']} | {t['P1']} | {t['P2']} | {t['P3']} | {s['hndl_issues']} | "
         f"{s['effort_weeks_total']} person-weeks |", ""]
    narrative = (scored.get("narrative") or {}).get("executive")
    if narrative:
        L += ["## Summary", "", md_block(narrative), ""]
    L += [f"**What is at risk.** {RISK_CONTEXT}", "", "## Top risks", ""]
    for i in [x for x in scored["issues"] if x.get("triage") not in NO_WORK_TRIAGE][:10]:
        L.append(f"- **{i['tier']}** {md_text(i['title'])} ({md_code(i['component'])}), "
                 f"{md_text(i.get('owner') or i['owner_role'])}, target {i['target_date']}")
    L += ["", "## Decisions needed", ""] + [f"{n}. {d}" for n, d in enumerate(decisions(scored, plan), 1)]
    L += ["", "## Key dates", ""] + [f"- {m['date']}: {m['label']}" for m in s["milestones"]]
    L += ["", "The full detail is in `executive.html`, `engineering.html` and `PQC_REMEDIATION_PLAN.md`.", ""]
    return "\n".join(L)


__all__ = ["findings_csv", "issues_csv", "sarif", "cbom", "summary_md"]
