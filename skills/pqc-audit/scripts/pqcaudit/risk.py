"""Risk scoring, tiering, deadlines, effort and readiness.

Formula (documented in references/risk-model.md):

    score = 100 * Q * (0.25F + 0.20E + 0.15C + 0.20H + 0.10U + 0.10D) * conf * reg   [* test cap]

Q status severity, F crypto function, E exposure, C criticality, H harvest-now-decrypt-later /
forge-later pressure (Mosca), U migration difficulty (longer lead time = start sooner),
D proximity of the profile deadline. Floors: classically broken -> P0 (P2 for unconfirmed weak hashes),
private key in repo (PEM, OpenSSH, OpenPGP, or a BIP-32 extended private key: KEY-XPRV-IN-REPO) -> P1,
primitives NSA PP-26-4956 names (curves other than P-384/P-521, X25519, EdDSA,
pairing-based) -> P1, or P0 for their key exchange on internet/partner-facing components when that key exchange
alone protects recorded traffic, RSA-2048 CA -> P1, hand-written ML-KEM / ML-DSA arithmetic (ANY-PQ-HANDWRITTEN:
not HNDL-exposed, the risk is the implementation) -> P2. Storage sized for classical keys or signatures (ANY-PQ-STORAGE:
status info, not cryptography in use) is scored as a prerequisite of the migration: Q 0.7, not HNDL-exposed, no floor
(P3, P2 at most). Key exchange whose key also depends on a secret the recorder never
sees (`extra.hndl_also_needs`, e.g. Web Push's auth secret) is not HNDL-exposed and gets half the Mosca pressure.

Findings group into issues by (rule, component, algorithm, status). Findings that other sources report for the same
resource and problem (IaC, cloud inventory, TLS probe; see links.py) join the issue from the source where the fix is
made, so one root cause is one issue with several pieces of evidence.
"""
from __future__ import annotations

import math
from collections import Counter, defaultdict
from datetime import date, timedelta
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .context import (CRITICALITY, EXPOSURE, UPGRADE_FIX, asset_findings, load_annotations, load_assets, load_context,
                      resolve)
from .links import clusters, source_label, source_of, source_rank
from .model import (CLASSICALLY_BROKEN, INFO, PQ_NONCOMPLIANT, PQ_PRESTANDARD, PQ_SAFE, QUANTUM_VULNERABLE, UNKNOWN,
                    WEAK_SYMMETRIC, Finding, Issue, envelope, issue_id, portable_path, target_label)
from .rules.algorithms import PROFILES, is_risk
from .rules.code_rules import HANDWRITTEN_PQ_RULE, STORAGE_RULE

TIERS = ("P0", "P1", "P2", "P3")
TIER_MIN = {"P0": 80.0, "P1": 60.0, "P2": 40.0, "P3": 0.0}
# P2/P3 targets are the profile deadline (2030 or 2031 for cnsa2/eo14412, 2030 or 2035 for nist): no fixed year here
TIER_LABEL = {"P0": "Act now (0-90 days)", "P1": "Next 12 months", "P2": "Plan before the deadline",
              "P3": "Backlog, before the deadline"}
TIER_DAYS = {"P0": 90, "P1": 365}

STATUS_Q = {CLASSICALLY_BROKEN: 1.0, QUANTUM_VULNERABLE: 1.0, PQ_PRESTANDARD: 0.6, UNKNOWN: 0.7,
            PQ_NONCOMPLIANT: 0.35, WEAK_SYMMETRIC: 0.2}
FUNC_W = {"key-establishment": 1.0, "transport": 1.0, "firmware-signing": 1.0, "pki-ca": 0.95, "code-signing": 0.9,
          "data-at-rest": 0.9, "certificate": 0.8, "authentication": 0.7, "capability": 0.6, "integrity": 0.3}
MIGRATION_YEARS = {"config": 0.25, "library-upgrade": 0.5, "code": 1.0, "cert-reissue": 0.5, "vendor": 2.0,
                   "hardware": 4.0, "process": 0.5}
DIFFICULTY = {"config": 0.2, "library-upgrade": 0.4, "code": 0.5, "cert-reissue": 0.5, "vendor": 0.8, "hardware": 1.0,
              "process": 0.3}
EFFORT_WEEKS = {"config": 0.5, "library-upgrade": 2.0, "code": 1.0, "cert-reissue": 1.0, "vendor": 4.0,
                "hardware": 12.0, "process": 0.5,
                # test-only issues: regenerate keys and fixtures next to the production change, not a migration
                "test-fixtures": 0.25}
CONF = {"high": 1.0, "medium": 0.85, "low": 0.6}
# Mosca weight for key exchange whose key also depends on a secret the recorder never sees (extra.hndl_also_needs):
# recorded traffic needs that secret too, so it is not harvest-now-decrypt-later exposed on its own
SECOND_SECRET_W = 0.5
REG = {"nss": 1.0, "federal-hva": 1.0, "federal-high-impact": 1.0, "dib-contractor": 0.95,
       "critical-infrastructure": 0.95, "fedramp": 0.95, "pci": 0.92, "hipaa": 0.92, "commercial": 0.9}
KE_PRIMITIVES = {"kem", "key-agreement", "pke", "protocol"}
NETWORK_REMEDIATIONS = {"tls-config", "legacy-tls", "cloud-tls-policy", "ssh-kex", "ipsec-ike", "db-tls"}
# private key material in the repository: a PEM / OpenSSH / OpenPGP key, or a BIP-32 extended private key (a wallet).
# Not KEY-XPRV-TESTNET: testnet coins have no value, so that one is scored at low confidence until triage confirms it
HYGIENE_RULES = {"KEY-PRIVATE-IN-REPO", "KEY-XPRV-IN-REPO"}
# a post-quantum algorithm implemented in the application: the risk is the code (side channels, no crypto agility)
HANDWRITTEN_RULES = {HANDWRITTEN_PQ_RULE}
# not cryptography in use (status info) but work the migration needs first: a column too small for post-quantum keys
STORAGE_RULES = {STORAGE_RULE}
STORAGE_Q = 0.7
INACTIVE_TRIAGE = {"false_positive", "fixed"}
# no work to schedule: triaged out, or an accepted risk (tracked in the POA&M). Counts, charts, top risks, effort,
# decisions and workstream tiers cover the rest; the issue register and the POA&M still list accepted risks
NO_WORK_TRIAGE = INACTIVE_TRIAGE | {"accepted_risk"}
# an issue mixing triage states takes the most actionable one: a confirmed or open finding outweighs accepted/test-only
TRIAGE_PRECEDENCE = ("confirmed", "open", "accepted_risk", "test_only")

OWNER_ROLE = {
    "kex-code": "Application engineering", "sig-code": "Application engineering", "tls-code": "Application engineering",
    "web-push": "Application engineering",
    "jwt-signing": "Application engineering / IAM", "weak-hash": "Application engineering",
    "weak-cipher": "Application engineering", "pre-standard-pq": "Application engineering",
    "pq-param-upgrade": "Application engineering", "hand-written-pq": "Application engineering + security review",
    "tls-config": "Platform / SRE", "legacy-tls": "Platform / SRE",
    "cloud-tls-policy": "Cloud platform", "db-tls": "Data platform / DBA", "ssh-kex": "Infrastructure / SRE",
    "ssh-hostkeys": "Infrastructure / SRE", "ssh-keys": "Infrastructure / IAM", "ipsec-ike": "Network engineering",
    "pki-ca": "PKI / Security engineering", "cert-reissue": "PKI / Security engineering",
    "keystore-inventory": "PKI / Security engineering", "private-key-in-repo": "Security engineering",
    "kms": "Cloud security", "runtime-upgrade": "Platform / build engineering",
    "asset-vendor": "Procurement + asset owner", "asset-isolate": "Security operations + asset owner",
    "firmware-signing": "Firmware / release engineering", "inventory": "Security architecture",
    "committed-ciphertext": "Security engineering + secret owners", "release-signing": "Release engineering / security",
    "pq-storage": "Application engineering / DBA", "hd-wallet": "Wallet / custody engineering",
}

MILESTONES = {
    "cnsa2": [
        ("2026-12-02", "NSA PP-26-4956: begin PQC transition immediately"),
        ("2027-01-01", "New NSS acquisitions must be CNSA 2.0 compliant"),
        ("2030-12-31", "Non-CNSA 2.0 equipment and services phased out"),
        ("2031-12-31", "CNSA 2.0 algorithms in use across NSS"),
    ],
    "eo14412": [
        ("2026-06-22", "EO 14412 signed"),
        ("2027-03-19", "CISA CBOM minimum-elements guidance due"),
        ("2030-12-31", "PQC key establishment on HVAs / high-impact systems; contractors on FIPS PQC"),
        ("2031-12-31", "PQC digital signatures on HVAs / high-impact systems"),
    ],
    "nist": [
        ("2024-08-13", "FIPS 203 / 204 / 205 published"),
        ("2026-10-27", "NIST IR 8547 final published"),
        ("2030-12-31", "NIST IR 8547: quantum-vulnerable public key (RSA, ECDSA, EdDSA, ECDH, DH) deprecated"),
        ("2035-12-31", "NIST IR 8547: quantum-vulnerable public key disallowed"),
    ],
}

# readiness credit for a usage under the selected profile (1.0 = compliant)
CREDIT = {PQ_NONCOMPLIANT: 0.6, WEAK_SYMMETRIC: 0.7, PQ_PRESTANDARD: 0.3}

NSA_ACTIONS = {
    1: "Inventory cryptography and owners",
    2: "TLS 1.3 with PQ / hybrid key establishment",
    3: "Post-quantum CAs and roots of trust",
    4: "Replace certificates; re-sign software and firmware",
    5: "Update products: enable PQ, remove non-PQ defaults",
    6: "Isolate and monitor what cannot be upgraded (POA&M)",
}


NSA_ACTIONS_SHORT = {1: "Inventory", 2: "TLS 1.3 + PQ key exchange", 3: "PQ CAs / roots of trust",
                     4: "Certificates & signing", 5: "Update products & code", 6: "Isolate & monitor"}


# ------------------------------------------------------------------ helpers

def _is_ke(f: Finding) -> bool:
    return f.primitive in KE_PRIMITIVES or f.function in ("key-establishment", "transport")


def deadline_for(f: Finding, profile: str, as_of: date) -> Tuple[str, str]:
    soon = (as_of + timedelta(days=90)).isoformat()
    if f.status == CLASSICALLY_BROKEN:
        return soon, "Immediately (classically broken today)"
    if f.rule_id in HYGIENE_RULES:
        return soon, "Immediately (key material in source control)"
    if f.rule_id in HANDWRITTEN_RULES:
        return soon, "Review now (unvetted implementation, to replace with a vetted library or a KMS or HSM API)"
    if f.rule_id in STORAGE_RULES:
        return "2030-12-31", "Before the post-quantum change that needs it, and by the first migration deadline"
    if f.status == UNKNOWN:
        return soon, "Inventory now (NSA action 1)"
    ke = _is_ke(f)
    if profile == "eo14412":
        if ke:
            return "2030-12-31", "EO 14412: post-quantum key establishment by 2030-12-31"
        return "2031-12-31", "EO 14412: post-quantum digital signatures by 2031-12-31"
    if profile == "nist":
        if f.primitive in ("hash", "symmetric", "mac"):
            return "2035-12-31", "NIST IR 8547 transition horizon"
        if f.status == PQ_PRESTANDARD:
            return "2030-12-31", "Replace the pre-standard draft with FIPS 203 or FIPS 204 before the 2030 milestone"
        # IR 8547 final (2026-10-27): RSA, ECDSA, EdDSA, ECDH and DH at 112 bits or more alike - no 128-bit carve-out
        return "2030-12-31", "NIST IR 8547: classical public key deprecated after 2030, disallowed after 2035"
    # cnsa2
    if f.function in ("firmware-signing", "code-signing"):
        return "2030-12-31", "CNSA 2.0: software and firmware signing, legacy equipment phased out by 2030-12-31"
    if (f.category == "asset" or f.fix_type in ("vendor", "hardware") or f.remediation in NETWORK_REMEDIATIONS
            or (ke and f.category in ("config", "endpoint", "infra"))):
        return "2030-12-31", "CNSA 2.0: non-CNSA 2.0 equipment and services phased out by 2030-12-31"
    return "2031-12-31", "CNSA 2.0 in use across NSS by the end of 2031"


def second_secret_in(scored: Dict[str, Any]) -> bool:
    """Whether any issue in a scored result is key exchange whose recorded traffic also needs a second secret: the
    reports then state that exception to the P0 floor (a report without such an issue keeps the plain rule)."""
    return any((f.get("extra") or {}).get("hndl_also_needs") for i in scored.get("issues", [])
               for f in i.get("findings", []))


def handwritten_in(scored: Dict[str, Any]) -> bool:
    """Whether any issue in a scored result is hand-written PQ arithmetic: the reports then state its P2 floor."""
    return any(i.get("rule_id") in HANDWRITTEN_RULES for i in scored.get("issues", []))


def _proximity(deadline: str, as_of: date) -> float:
    try:
        months = (date.fromisoformat(deadline) - as_of).days / 30.44
    except ValueError:
        return 0.5
    return 1.0 if months <= 12 else 0.7 if months <= 36 else 0.5 if months <= 60 else 0.3


def lead_fix(fix_type: str, upgradeability: Optional[str]) -> str:
    """The fix type that sets the migration time: the finding's own, or the slower one its component's
    upgradeability implies. Replacing hardware, waiting on a vendor and recertifying are part of the migration
    (RFC 9958 section 7), so a code change in a hardware-fixed component takes the hardware's lead time."""
    upg = UPGRADE_FIX.get((upgradeability or "").lower())
    if upg and MIGRATION_YEARS[upg] > MIGRATION_YEARS.get(fix_type, 1.0):
        return upg
    return fix_type


def _years(v: float) -> str:
    return f"{v:g} year" + ("" if v == 1 else "s")


def _harvest(f: Finding, attrs: Dict[str, Any], as_of: date, crqc_year: int) -> Tuple[float, bool, str]:
    ytc = max(0.5, (date(crqc_year, 1, 1) - as_of).days / 365.25)
    lead = lead_fix(f.fix_type, attrs.get("upgradeability"))
    mig = MIGRATION_YEARS.get(lead, 1.0)
    migw = _years(mig) + (f" ({attrs['upgradeability']} component)" if lead != f.fix_type else "")
    if f.primitive in ("hash", "symmetric", "mac"):
        return 0.2, False, ""
    if f.status == PQ_PRESTANDARD:
        return 0.3, False, ("This pre-standard post-quantum algorithm has no harvest-now-decrypt-later exposure. "
                            "Move to the FIPS version.")
    if f.rule_id in HANDWRITTEN_RULES:
        return 0.3, False, ("This post-quantum algorithm has no harvest-now-decrypt-later exposure. The risk is "
                            "in the implementation.")
    if f.rule_id in STORAGE_RULES:
        return 0.3, False, "This finding has no harvest-now-decrypt-later exposure."
    if _is_ke(f):
        x = attrs["data_secrecy_years"]
        needs = f.extra.get("hndl_also_needs")
        if needs:
            return (min(1.0, (x + mig) / ytc) * SECOND_SECRET_W, False,
                    "This key exchange alone has no harvest-now-decrypt-later exposure. The key also depends on "
                    f"{needs}. An attacker who breaks only the key exchange cannot read recorded traffic. So the "
                    f"audit uses half of the Mosca pressure (data secrecy {_years(x)} plus migration {migw}, "
                    f"against {ytc:.1f} years to {crqc_year}).")
        hndl = x + mig > ytc
        why = (f"Data secrecy {_years(x)} plus migration {migw} is {'more than' if hndl else 'not more than'} the "
               f"{ytc:.1f} years to the CRQC planning year {crqc_year} (Mosca). "
               + ("An attacker can record traffic today and decrypt it later (harvest-now-decrypt-later)."
                  if hndl else "The data is within the margin."))
        return min(1.0, (x + mig) / ytc), hndl, why
    y = attrs["asset_lifetime_years"]
    weight = 1.0 if f.function in ("firmware-signing", "pki-ca") else 0.8 if f.function == "code-signing" else 0.6
    late = y + mig > ytc
    why = (f"The signatures must stay trusted for the asset life of {_years(y)} plus migration {migw}. That is "
           f"{'more than' if late else 'not more than'} the {ytc:.1f} years to {crqc_year}."
           + (" An attacker can forge signatures before the replacement is complete." if late else ""))
    return min(1.0, (y + mig) / ytc) * weight, False, why


def _tier(score: float) -> str:
    for t in TIERS:
        if score >= TIER_MIN[t]:
            return t
    return "P3"


def _effort(fix_type: str, n_paths: int) -> Tuple[float, str]:
    base = EFFORT_WEEKS.get(fix_type, 1.0)
    weeks = round(base * min(3.0, 1 + 0.1 * max(0, n_paths - 1)), 1)
    size = "S" if weeks <= 1 else "M" if weeks <= 3 else "L" if weeks <= 8 else "XL"
    return weeks, size


# ------------------------------------------------------------------- scoring

def score_finding(f: Finding, attrs: Dict[str, Any], profile: str, as_of: date, crqc_year: int,
                  triage: str = "open") -> Dict[str, Any]:
    hygiene = f.rule_id in HYGIENE_RULES and not f.in_test
    prereq = f.rule_id in STORAGE_RULES and not f.in_test
    active = ((is_risk(f.status, f.nist_pq_safe, f.cnsa2_compliant, profile) or hygiene or prereq)
              and triage not in INACTIVE_TRIAGE)
    deadline, dlabel = deadline_for(f, profile, as_of)
    out: Dict[str, Any] = {"active": active, "triage": triage, "deadline": deadline, "deadline_label": dlabel,
                           "score": 0.0, "tier": None, "factors": {}, "rationale": [], "hndl": False}
    if not active:
        return out
    q = max(STATUS_Q.get(f.status, 0.0), 1.0 if hygiene else STORAGE_Q if prereq else 0.0)
    F = FUNC_W.get(f.function, 0.7)
    E = EXPOSURE.get(attrs["exposure"], 0.6)
    C = CRITICALITY.get(attrs["criticality"], 0.55)
    H, hndl, hwhy = _harvest(f, attrs, as_of, crqc_year)
    U = DIFFICULTY.get(lead_fix(f.fix_type, attrs.get("upgradeability")), 0.5)
    D = _proximity(deadline, as_of)
    conf = CONF.get(f.confidence, 0.85)
    reg = max([REG.get(r, 0.9) for r in attrs.get("regulatory") or ["commercial"]] or [0.9])
    base = 0.25 * F + 0.20 * E + 0.15 * C + 0.20 * H + 0.10 * U + 0.10 * D
    score = 100.0 * q * base * conf * reg
    why: List[str] = []
    if f.status == CLASSICALLY_BROKEN:
        why.append("A classical attack breaks this today. The attack needs no quantum computer.")
        if (f.confidence == "high" and f.function != "integrity") or triage == "confirmed":
            score = max(score, 82.0)
        else:
            # MD5/SHA-1 is often a cache key or ETag: keep it visible (P2) until triage confirms a security use
            score = max(score, TIER_MIN["P2"])
            why.append("The security use is not confirmed, so the minimum tier is P2. "
                       "`annotate --triage confirmed` raises it to P0.")
    elif f.status == QUANTUM_VULNERABLE:
        why.append(f"A quantum computer can break {f.algorithm} ({f.primitive}, {f.function}).")
        flag = f.extra.get("nsa_flagged")
        if flag:
            # NSA PP-26-4956 names these for inventory alongside undisclosed "Frontier SI" results: at risk now.
            # Key exchange first (recorded traffic), then authentication (Valsorda's reading of the advisory). Key
            # exchange whose recorded traffic also needs a second secret is not that act-now case: the P1 floor.
            exposed = attrs["exposure"] in ("internet", "partner")
            second = _is_ke(f) and exposed and bool(f.extra.get("hndl_also_needs"))
            floor = 82.0 if _is_ke(f) and exposed and not second else TIER_MIN["P1"]
            if f.confidence == "low" and triage != "confirmed":
                floor = TIER_MIN["P2"]
            score = max(score, floor)
            why.append(f"NSA PP-26-4956 names {flag}. The audit treats it as a risk today, not only after a quantum "
                       f"computer exists. The minimum tier is {_tier(floor)}."
                       + (" It is not P0, because the recorded traffic also needs a second secret (see below)."
                          if second else ""))
        if (f.function == "pki-ca" and f.algorithm.upper() == "RSA" and f.key_size and f.key_size < 3072):
            score = max(score, TIER_MIN["P1"])
            why.append(f"The CA key is RSA-{f.key_size}. NSA PP-26-4956 asks for RSA-3072 or P-384 as the base size "
                       "for roots (RSA-2048 only where legacy systems require it). The minimum tier is P1.")
    elif f.status == PQ_NONCOMPLIANT:
        why.append(f"{f.algorithm} is a NIST post-quantum algorithm, but its parameters are not CNSA 2.0 "
                   "parameters.")
    elif f.status == PQ_PRESTANDARD:
        why.append(f"{f.algorithm} is a pre-standard post-quantum draft. It does not interoperate with FIPS 203 or "
                   "FIPS 204.")
    elif f.status == WEAK_SYMMETRIC:
        why.append(f"{f.algorithm} is below CNSA 2.0 strength. CNSA 2.0 requires AES-256 and SHA-384 or larger.")
    elif f.status == UNKNOWN and f.rule_id in HANDWRITTEN_RULES:
        # like an unconfirmed weak hash: keep it visible until someone has reviewed and replaced it
        score = max(score, TIER_MIN["P2"])
        why.append(f"Hand-written {f.algorithm} arithmetic is in the application code, not in a vetted library. "
                   "Nobody reviewed it for side channels, and it has no cryptographic agility. The minimum tier is "
                   "P2.")
    elif f.status == UNKNOWN:
        why.append("The audit cannot identify the cryptography. Add it to the inventory.")
    elif prereq:
        why.append("The storage is sized for classical keys or signatures. Widen it before the post-quantum change "
                   "that needs it. The storage itself exposes nothing.")
    if hygiene:
        score = max(score, 75.0)
        why.insert(0, "A private key is committed to source control. Rotate the key and purge it, whatever the "
                      "algorithm.")
    if hwhy:
        why.append(hwhy)
    if attrs["exposure"] != "unknown":
        why.append(f"Exposure: {attrs['exposure']}.")
    else:
        why.append("The exposure is unknown, so the score uses 0.6. Set the exposure in .pqc/context.json.")
    if attrs["criticality"] != "unknown":
        why.append(f"Criticality: {attrs['criticality']}.")
    why.append(f"Deadline {deadline}: {dlabel}.")
    if f.confidence != "high":
        why.append(f"The detection confidence is {f.confidence}. Verify the finding.")
    if f.in_test or triage == "test_only":
        score = min(score * 0.35, TIER_MIN["P2"] - 1)
        hndl = False                                   # test keys protect no recorded production traffic
        why.append("The path holds test, fixture or documentation code. The maximum tier is P3.")
    if triage == "accepted_risk":
        why.append("The risk is accepted. Track it in the POA&M and review it again before the deadline.")
    score = round(min(100.0, score), 1)
    out.update(score=score, tier=_tier(score), hndl=hndl, rationale=why,
               factors={k: round(v, 3) for k, v in
                        dict(Q=q, F=F, E=E, C=C, H=H, U=U, D=D, conf=conf, reg=reg).items()})
    return out


GroupKey = Tuple[str, str, str, str]          # (rule_id, component, algorithm, status): one issue


def _key(f: Finding) -> GroupKey:
    return (f.rule_id, f.component, f.algorithm, f.status)


def _iid(k: GroupKey) -> str:
    return issue_id(f"{k[0]}|{k[2]}|{k[3]}", k[1])


def _receiving_keys(findings: Sequence[Finding]) -> List[GroupKey]:
    """Each finding's issue. A finding that another source reports for the same resource and problem (links.py) joins
    the issue from the source where the fix is made: repository (IaC, code) first, then the cloud inventory, then the
    probe; ties go to the lower issue id. That issue keeps its id; an issue whose findings all moved disappears."""
    keys = [_key(f) for f in findings]
    rank: Dict[GroupKey, int] = {}
    for f, k in zip(findings, keys):
        rank[k] = min(rank.get(k, 9), source_rank(f))
    out = list(keys)
    for members in clusters(findings):
        best = min({keys[i] for i in members}, key=lambda k: (rank[k], _iid(k)))
        for i in members:
            out[i] = best
    return out


def _merged_note(old: GroupKey, moved: List[Finding], survives: bool) -> str:
    locs = sorted({f.path for f in moved})
    shown = ", ".join(locs[:3]) + (f" (+{len(locs) - 3} more)" if len(locs) > 3 else "")
    by = source_label(source_of(moved[0]))
    return (f"{by[:1].upper() + by[1:]} also reports the same resource and problem: {old[0]} at {shown}"
            + (f". Its other locations stay in {_iid(old)}." if survives else f" (merged from {_iid(old)})."))


def _recorded_issue(by_finding: Dict[str, Dict[str, Any]], items: Sequence[Tuple[Any, ...]]) -> Dict[str, Any]:
    """The issue annotation that recorded most of these findings (empty when none did)."""
    hits = Counter(id(by_finding[x[0].id]) for x in items if x[0].id in by_finding)
    if not hits:
        return {}
    best = hits.most_common(1)[0][0]
    return next(by_finding[x[0].id] for x in items if x[0].id in by_finding and id(by_finding[x[0].id]) == best)


def _annotated_target(value: Any, planned: str, deadline: str, rationale: List[str]) -> str:
    """An owner's target date replaces the tier's, but never moves past the regulatory deadline."""
    if not value:
        return planned
    try:
        wanted = date.fromisoformat(str(value)).isoformat()
    except ValueError:
        rationale.append(f"The annotated target date {str(value)[:20]!r} is not in the YYYY-MM-DD format. The audit "
                         "ignores it.")
        return planned
    if wanted > deadline:
        rationale.append(f"The annotated target date {wanted} is after the {deadline} deadline. The plan uses the "
                         "deadline.")
        return deadline
    return wanted


def score_all(target: str, inventories: Sequence[Dict[str, Any]], profile: Optional[str] = None,
              as_of: Optional[str] = None, context_path: Optional[str] = None,
              assets_csv: Optional[str] = None) -> Dict[str, Any]:
    ctx = load_context(target, context_path)
    profile = profile or ctx.get("profile") or "cnsa2"
    if profile not in PROFILES:
        raise SystemExit(f"unknown profile {profile!r}; choose one of {', '.join(PROFILES)}")
    today = date.fromisoformat(as_of) if as_of else date.today()
    crqc = int(ctx.get("assumptions", {}).get("crqc_planning_year") or 2030)
    ann = load_annotations(target)
    assets = load_assets(target, ctx, assets_csv)

    findings: List[Finding] = []
    seen = set()
    for inv in inventories:
        for d in inv.get("findings", []):
            f = Finding.from_dict(d)
            if f.id and f.id in seen:
                continue
            seen.add(f.id)
            findings.append(f)
    findings.extend(f for f in asset_findings(assets) if f.id not in seen)

    # `annotate --issue` records the issue's finding ids too: the issue id hashes the component, so a component
    # added or renamed in context.json would otherwise orphan its triage, owner and steps
    by_finding: Dict[str, Dict[str, Any]] = {}
    for entry in ann["issues"].values():
        for fid in entry.get("findings") or []:
            by_finding.setdefault(fid, entry)

    resolved: List[Dict[str, Any]] = []
    for f in findings:
        attrs = resolve(ctx, f)
        if attrs.get("matched") or not f.component:
            f.component = attrs["component"]
        resolved.append(attrs)
    natural = [_key(f) for f in findings]
    receiving = _receiving_keys(findings)

    groups: Dict[GroupKey, List[Tuple[Finding, Dict[str, Any], Dict[str, Any], GroupKey]]] = defaultdict(list)
    for f, attrs, own_key, key in zip(findings, resolved, natural, receiving):
        fa = ann["findings"].get(f.id, {})
        # an issue's triage applies to each of its findings unless the finding has its own: otherwise an issue marked
        # false_positive or test_only would keep the full score its findings earned. A merged finding takes its new
        # issue's annotation, else the one its old issue had
        ia = ann["issues"].get(_iid(key)) or ann["issues"].get(_iid(own_key)) or by_finding.get(f.id, {})
        triage = fa.get("triage") or ia.get("triage") or ("test_only" if f.in_test else "open")
        r = score_finding(f, attrs, profile, today, crqc, triage)
        r["context"] = {k: attrs.get(k) for k in ("exposure", "criticality", "data_secrecy_years",
                                                  "asset_lifetime_years", "upgradeability", "owner")}
        if fa.get("note"):
            r["note"] = fa["note"]
        f.extra["risk"] = r
        if r["active"]:
            groups[key].append((f, r, attrs, own_key))

    issues: List[Issue] = []
    for key, items in groups.items():
        rule_id, comp, alg, status = key
        items.sort(key=lambda x: -x[1]["score"])
        top, tr, attrs, _k = items[0]
        # the issue's own findings set its title, playbook, location count and effort; findings merged from other
        # sources add evidence (and can raise the score) but are the same locations, so they do not count again
        own = [x for x in items if x[3] == key] or items
        lead = own[0][0]
        iid = _iid(key)
        moved = sorted({x[3] for x in items if x[3] != key}, key=_iid)
        merged = [_iid(k) for k in moved if k not in groups]
        ia = (ann["issues"].get(iid) or next((ann["issues"][m] for m in merged if m in ann["issues"]), None)
              or _recorded_issue(by_finding, items))
        n = len(own)
        score = min(100.0, tr["score"] + (min(5.0, 1.5 * math.log2(n)) if n > 1 else 0.0))
        if all(x[1]["triage"] == "test_only" for x in items):
            score = min(score, TIER_MIN["P2"] - 1)
        # issue triage from its active findings (which already inherit the issue annotation): an issue annotation must
        # not hide a finding someone confirmed, nor turn an open finding into test-only
        triages = {x[1]["triage"] for x in items}
        triage = next((t for t in TRIAGE_PRECEDENCE if t in triages), "open")
        if triage == "confirmed" and status == CLASSICALLY_BROKEN:
            score = max(score, 82.0)
        rationale = list(tr["rationale"])
        rationale += [_merged_note(k, [x[0] for x in items if x[3] == k], k in groups) for k in moved]
        tier = _tier(score)
        if ia.get("tier") in TIERS and ia["tier"] != tier:
            rationale.append(f"An annotation sets the tier to {ia['tier']}. The score gives {tier}.")
            tier = ia["tier"]
            for _f, r, _a, _k in items:                # exports and SARIF read the finding's tier
                r["tier"] = tier
        paths = sorted({x[0].path for x in own})
        weeks, size = _effort("test-fixtures" if triage == "test_only" else lead.fix_type, len(paths))
        deadline = min(x[1]["deadline"] for x in items)
        dlabel = next(x[1]["deadline_label"] for x in items if x[1]["deadline"] == deadline)
        planned = deadline
        if tier in TIER_DAYS:
            planned = min(deadline, (today + timedelta(days=TIER_DAYS[tier])).isoformat())
        planned = _annotated_target(ia.get("target_date"), planned, deadline, rationale)
        title = lead.title + (f" ({n} locations)" if n > 1 else "")
        role = OWNER_ROLE.get(lead.remediation or "", "Security architecture")
        issues.append(Issue(
            id=iid, rule_id=rule_id, title=title, category=lead.category, algorithm=alg, primitive=lead.primitive,
            function=lead.function, status=status, component=comp, remediation=lead.remediation or "inventory",
            fix_type=lead.fix_type, nsa_action=lead.nsa_action, findings=[x[0] for x in items], score=round(score, 1),
            tier=tier, deadline=deadline, deadline_label=dlabel, target_date=planned,
            owner_role=role, owner=ia.get("owner") or attrs.get("owner") or role, effort_weeks=weeks,
            effort_size=size, rationale=rationale, factors=tr["factors"],
            context={**tr["context"], "owner": ia.get("owner") or attrs.get("owner") or "", "hndl": tr["hndl"]},
            triage=triage, note=ia.get("note", ""), extra_steps=list(ia.get("extra_steps", [])),
            nist_pq_safe=lead.nist_pq_safe, cnsa2_compliant=lead.cnsa2_compliant,
            in_test=all(x[0].in_test for x in items), merged_ids=merged))
    issues.sort(key=lambda i: (TIERS.index(i.tier) if i.tier in TIERS else 9, -i.score, i.id))

    summary = summarize(findings, issues, profile, today, crqc, ctx)
    ctx_out = {k: v for k, v in ctx.items() if not k.startswith("_")}
    return envelope("scored", target_label(target), generated=as_of, payload={
        "profile": profile, "profile_name": PROFILES[profile], "as_of": today.isoformat(),
        "context": ctx_out, "context_file": portable_path(ctx.get("_path"), target), "assets": assets, "narrative": ann.get("narrative", {}),
        "sources": [dict({k: inv.get(k) for k in ("kind", "target", "generated", "stats", "languages", "collector")},
                         findings=len(inv.get("findings", [])), errors=(inv.get("errors") or [])[:20],
                         endpoints=len(inv.get("endpoints") or inv.get("hosts") or []), notes=inv.get("notes") or [])
                    for inv in inventories],
        "summary": summary, "issues": [i.to_dict() for i in issues], "findings": [f.to_dict() for f in findings],
    })


# ------------------------------------------------------------------ summary

def _credit(f: Finding) -> float:
    r = f.extra.get("risk", {})
    if f.status == PQ_SAFE or (not r.get("active") and r.get("triage") not in INACTIVE_TRIAGE):
        return 1.0
    return CREDIT.get(f.status, 0.0)


def summarize(findings: List[Finding], issues: List[Issue], profile: str, today: date, crqc: int,
              ctx: Dict[str, Any]) -> Dict[str, Any]:
    usages = [f for f in findings if f.status != INFO and not f.in_test and f.rule_id not in HYGIENE_RULES
              and f.extra.get("risk", {}).get("triage") not in INACTIVE_TRIAGE | {"test_only"}]
    w = lambda f: FUNC_W.get(f.function, 0.7)  # noqa: E731
    tot = sum(w(f) for f in usages)
    safe = sum(w(f) * _credit(f) for f in usages)
    open_issues = [i for i in issues if i.triage not in INACTIVE_TRIAGE]
    p0 = sum(1 for i in open_issues if i.tier == "P0")
    # nothing to migrate is fully ready (accepted risk still counts against readiness: the crypto has not changed)
    readiness = round(100.0 * (safe / tot if tot else 1.0) * (0.85 if p0 else 1.0), 1)
    # counts, charts, effort, decisions and --fail-on cover the work still to do; accepted risk is tracked in the POA&M
    accepted = [i for i in open_issues if i.triage == "accepted_risk"]
    open_issues = [i for i in open_issues if i.triage not in NO_WORK_TRIAGE]

    by_action: Dict[str, Dict[str, Any]] = {}  # string keys: identical in memory and after a JSON round-trip
    for a in NSA_ACTIONS:
        fs = [f for f in usages if f.nsa_action == a]
        t = sum(w(f) for f in fs)
        s = sum(w(f) * _credit(f) for f in fs)
        by_action[str(a)] = {"name": NSA_ACTIONS[a], "short": NSA_ACTIONS_SHORT[a], "usages": len(fs), "issues": sum(1 for i in open_issues if i.nsa_action == a),
                        "readiness": round(100.0 * s / t, 1) if t else None}
    risky = [f for f in usages if f.extra.get("risk", {}).get("active")]
    known = sum(1 for f in risky if f.extra["risk"]["context"]["exposure"] != "unknown"
                and f.extra["risk"]["context"]["criticality"] != "unknown")
    unknown_status = sum(1 for f in usages if f.status == UNKNOWN)
    ctx_cov = known / len(risky) if risky else 1.0      # no risk finding needs deployment context
    inv_cov = 1 - unknown_status / len(usages) if usages else 1.0
    by_action["1"]["readiness"] = round(100.0 * (0.5 * inv_cov + 0.5 * ctx_cov), 1)
    by_action["1"]["context_coverage"] = round(100.0 * ctx_cov, 1)

    tiers = Counter(i.tier for i in open_issues)
    heat = {e: {c: {"issues": 0, "max": 0.0} for c in CRITICALITY} for e in EXPOSURE}
    for i in open_issues:
        cell = heat[i.context.get("exposure") or "unknown"][i.context.get("criticality") or "unknown"]
        cell["issues"] += 1
        cell["max"] = max(cell["max"], i.score)
    effort_tier: Dict[str, float] = defaultdict(float)
    effort_owner: Dict[str, float] = defaultdict(float)
    for i in open_issues:
        effort_tier[i.tier] += i.effort_weeks
        effort_owner[i.owner or i.owner_role] += i.effort_weeks
    dl: Dict[str, Dict[str, Any]] = {}
    for i in open_issues:
        d = dl.setdefault(i.target_date, {"date": i.target_date, "issues": 0, "by_tier": Counter()})
        d["issues"] += 1
        d["by_tier"][i.tier] += 1
    comps: Dict[str, Counter] = defaultdict(Counter)
    for i in open_issues:
        comps[i.component][i.tier] += 1
    return {
        "readiness": readiness,
        "readiness_by_action": by_action,
        "findings_total": len(findings),
        "findings_risk": sum(1 for f in findings if f.extra.get("risk", {}).get("active")),
        "findings_pq_safe": sum(1 for f in findings if f.status == PQ_SAFE or
                                (profile != "cnsa2" and f.status == PQ_NONCOMPLIANT and f.nist_pq_safe)),
        "findings_info": sum(1 for f in findings if f.status == INFO and not f.extra.get("risk", {}).get("active")),
        "findings_triaged_out": sum(1 for f in findings if f.extra.get("risk", {}).get("triage") in INACTIVE_TRIAGE),
        "findings_test": sum(1 for f in findings if f.in_test),
        "issues_total": len(open_issues),
        "issues_by_tier": {t: tiers.get(t, 0) for t in TIERS},
        "issues_accepted": len(accepted),
        "hndl_issues": sum(1 for i in open_issues if i.context.get("hndl")),
        "by_status": dict(Counter(f.status for f in risky).most_common()),
        "by_category": dict(Counter(f.category for f in risky).most_common()),
        "by_algorithm": dict(Counter(f.algorithm for f in risky).most_common(15)),
        "by_function": dict(Counter(f.function for f in risky).most_common()),
        "by_component": {c: {t: n.get(t, 0) for t in TIERS} for c, n in
                         sorted(comps.items(), key=lambda kv: (-kv[1].get("P0", 0), -sum(kv[1].values())))},
        "heatmap": {"rows": list(EXPOSURE), "cols": list(CRITICALITY), "cells": heat},
        "effort_weeks_total": round(sum(effort_tier.values()), 1),
        "effort_by_tier": {t: round(effort_tier.get(t, 0.0), 1) for t in TIERS},
        "effort_by_owner": {k: round(v, 1) for k, v in sorted(effort_owner.items(), key=lambda kv: -kv[1])},
        "targets": [dict(v, by_tier=dict(v["by_tier"])) for _, v in sorted(dl.items())],
        "milestones": [{"date": d, "label": l} for d, l in MILESTONES[profile]],
        "crqc_planning_year": crqc,
        "top_issues": [i.id for i in open_issues[:10]],
        "tier_labels": TIER_LABEL,
    }


__all__ = ["score_all", "score_finding", "deadline_for", "summarize", "second_secret_in", "handwritten_in", "TIERS",
           "TIER_LABEL",
           "NSA_ACTIONS", "NSA_ACTIONS_SHORT",
           "OWNER_ROLE", "MILESTONES", "STORAGE_RULES", "NO_WORK_TRIAGE", "lead_fix"]
