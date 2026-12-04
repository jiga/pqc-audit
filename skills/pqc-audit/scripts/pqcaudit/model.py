"""Core data model shared by scanners, scoring, planning and reporting.

Everything is plain dataclasses serialised to JSON so the agent (or a human)
can read and edit intermediate files between pipeline stages.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import date
from typing import Any, Dict, List, Optional

TOOL_NAME = "pqc-audit"
TOOL_VERSION = "1.1.0"
BASELINE_AS_OF = "2026-12-03"

# Status vocabulary (ordered worst -> best)
CLASSICALLY_BROKEN = "classically-broken"     # broken today (MD5 sigs, RSA<2048, TLS1.0 ...)
QUANTUM_VULNERABLE = "quantum-vulnerable"     # Shor-breakable (RSA, ECC, DH, EdDSA ...)
PQ_PRESTANDARD = "pq-prestandard"             # Kyber/Dilithium drafts, X25519Kyber768Draft00
PQ_NONCOMPLIANT = "pq-safe-not-cnsa"          # FIPS 203/204/205 but not CNSA 2.0 parameters
WEAK_SYMMETRIC = "below-cnsa-strength"        # AES-128, SHA-256 etc. under CNSA 2.0
UNKNOWN = "unknown"                           # needs human/agent inspection (encrypted keystore...)
PQ_SAFE = "pq-safe"                           # meets the selected profile
INFO = "info"                                 # inventory only (crypto library present ...)

RISK_STATUSES = {CLASSICALLY_BROKEN, QUANTUM_VULNERABLE, PQ_PRESTANDARD,
                 PQ_NONCOMPLIANT, WEAK_SYMMETRIC, UNKNOWN}

CATEGORIES = ("code", "dependency", "config", "certificate", "key", "infra", "endpoint", "asset")


def _h(*parts: str, n: int = 10) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()[:n]


@dataclass
class Finding:
    """One concrete observation of cryptography at one location."""
    rule_id: str
    category: str                 # see CATEGORIES
    title: str
    algorithm: str                # canonical algorithm label, e.g. "RSA", "ECDH", "ML-KEM-1024"
    primitive: str                # signature | kem | key-agreement | pke | hash | symmetric | protocol | library | mac
    function: str                 # key-establishment | authentication | code-signing | firmware-signing | pki-ca |
                                  # certificate | data-at-rest | transport | integrity | capability
    path: str = ""                # repo-relative path, or resource id for infra ("aws:elbv2:listener/...")
    line: int = 0
    snippet: str = ""
    evidence: str = ""            # short human-readable reason / extracted value
    key_size: Optional[int] = None
    curve: Optional[str] = None
    status: str = QUANTUM_VULNERABLE
    nist_pq_safe: bool = False
    cnsa2_compliant: bool = False
    fix_type: str = "code"        # config | code | library-upgrade | cert-reissue | vendor | hardware | process
    remediation: str = ""         # playbook key
    confidence: str = "high"      # high | medium | low
    language: str = ""
    component: str = ""
    in_test: bool = False
    nsa_action: int = 5           # 1..6 per NSA PP-26-4956
    extra: Dict[str, Any] = field(default_factory=dict)
    id: str = ""

    def finalize(self, occurrence: int = 0) -> "Finding":
        if not self.id:
            norm = re.sub(r"\s+", " ", self.snippet.strip())[:160]
            self.id = "F-" + _h(self.rule_id, self.path, norm, str(occurrence))
        self.snippet = self.snippet.strip()[:240]
        return self

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Finding":
        known = {f.name: d[f.name] for f in fields(Finding) if f.name in d}
        return Finding(**known)


@dataclass
class Issue:
    """Findings grouped by (rule, component, algorithm, status), plus the findings other sources report for the same
    resource and problem — the unit of planning and tracking."""
    id: str
    rule_id: str
    title: str
    category: str
    algorithm: str
    primitive: str
    function: str
    status: str
    component: str
    remediation: str
    fix_type: str
    nsa_action: int
    findings: List[Finding] = field(default_factory=list)
    score: float = 0.0
    tier: str = "P3"
    deadline: str = ""            # regulatory deadline under the selected profile
    deadline_label: str = ""
    target_date: str = ""         # planned completion (tier target, never later than deadline)
    owner_role: str = ""
    owner: str = ""  # who does it: annotated owner > component owner > owner_role
    effort_weeks: float = 0.0
    effort_size: str = "S"
    rationale: List[str] = field(default_factory=list)
    factors: Dict[str, float] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    triage: str = "open"          # open | confirmed | false_positive | accepted_risk | test_only | fixed
    note: str = ""
    extra_steps: List[str] = field(default_factory=list)
    nist_pq_safe: bool = False
    cnsa2_compliant: bool = False
    in_test: bool = False
    merged_ids: List[str] = field(default_factory=list)   # issues another source reported, now merged into this one

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> "Issue":
        known = {f.name: d[f.name] for f in fields(Issue) if f.name in d}
        known["findings"] = [Finding.from_dict(f) for f in d.get("findings", [])]
        return Issue(**known)


def issue_id(rule_id: str, component: str) -> str:
    return "PQC-" + _h(rule_id, component, n=6).upper()


# ---------------------------------------------------------------- JSON IO

def write_json(path: str, data: Any) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False, default=str)
        fh.write("\n")
    os.replace(tmp, path)


def read_json(path: str, default: Any = None) -> Any:
    if not path or not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (ValueError, UnicodeDecodeError) as e:   # JSONDecodeError is a ValueError: a clear message, not a traceback
        raise SystemExit(f"{path}: not valid JSON ({e})") from None


def today_iso() -> str:
    return date.today().isoformat()


_GIT_URL = re.compile(r"^(?:[a-z+]+://)?(?:[^@/\s]+@)?([\w.-]+\.[a-z]{2,})(?::\d+)?[:/]+(.+?)(?:\.git)?/?$", re.I)


def target_label(root: str) -> str:
    """Portable name for a scanned repository, used in every output instead of the local path.

    Reports get shared, and the auditor's home directory layout does not belong in them. A git checkout with a
    network remote becomes '<host>/<owner>/<repo> @ <commit12>' (credentials and the scheme are dropped). Anything
    else becomes the directory name.
    """
    root = os.path.abspath(root)
    name = os.path.basename(root.rstrip(os.sep)) or "repository"
    git = os.path.join(root, ".git")
    if not os.path.isdir(git):
        return name
    url = None
    try:
        with open(os.path.join(git, "config"), encoding="utf-8", errors="replace") as fh:
            section = ""
            for line in fh:
                s = line.strip()
                if s.startswith("["):
                    section = s
                elif section == '[remote "origin"]' and s.startswith("url") and "=" in s:
                    url = s.split("=", 1)[1].strip()
    except OSError:
        pass
    m = _GIT_URL.match(url or "")
    label = f"{m.group(1).lower()}/{m.group(2)}" if m else name
    commit = _git_head(git)
    return f"{label} @ {commit[:12]}" if commit else label


def _git_head(git: str) -> str:
    try:
        with open(os.path.join(git, "HEAD"), encoding="utf-8") as fh:
            head = fh.read().strip()
        if not head.startswith("ref: "):
            return head if re.fullmatch(r"[0-9a-f]{40,64}", head) else ""
        ref = head[5:]
        p = os.path.join(git, *ref.split("/"))
        if os.path.isfile(p):
            with open(p, encoding="utf-8") as fh:
                return fh.read().strip()
        with open(os.path.join(git, "packed-refs"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
    except OSError:
        pass
    return ""


def target_name(label: str) -> str:
    """Short repository name from a target label: 'github.com/bitcoin/bitcoin @ 2f3f6397bb92' -> 'bitcoin'."""
    return str(label).split(" @ ")[0].rstrip("/").rsplit("/", 1)[-1] or str(label)


def portable_path(path: Optional[str], root: str) -> Optional[str]:
    """`path` relative to the scanned repository when it is inside it, else just its file name."""
    if not path:
        return path
    ap, ar = os.path.abspath(path), os.path.abspath(root)
    if ap == ar or ap.startswith(ar.rstrip(os.sep) + os.sep):
        return os.path.relpath(ap, ar).replace(os.sep, "/")
    return os.path.basename(ap)


def envelope(kind: str, target: str, payload: Dict[str, Any], generated: Optional[str] = None) -> Dict[str, Any]:
    """`generated` defaults to today; an explicit --as-of date replaces it so a re-run reproduces the same files."""
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "baseline_as_of": BASELINE_AS_OF,
        "kind": kind,
        "generated": generated or today_iso(),
        "target": target,
        **payload,
    }
