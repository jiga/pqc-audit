"""Ciphertext and signing keys committed to the repository.

Ciphertext in git is harvested by design: every clone, fork and CI cache keeps it for ever, so secrets wrapped to a
classical public key (sops/age X25519 or PGP recipients, Sealed Secrets RSA-OAEP, git-crypt GPG key files, PGP or
age messages) are exposed to harvest-now-decrypt-later even after the live secret changes. Rotation, not only
re-encryption, closes the exposure.

Also inventories release-signing keys (OpenPGP, minisign, signify) for NSA PP-26-4956 action 4.
Facts checked against primary sources 2026-12-03: age >= 1.3.0 post-quantum recipients (age1pq1..., stanza
mlkem768x25519; tagged: mlkem768p256tag / p256tag), sops >= 3.12.0 age PQ support, Sealed Secrets RSA-OAEP
(SHA-256, 4096-bit default) wrapping AES-256-GCM, git-crypt .git-crypt/keys/<name>/<version>/<FPR>.gpg,
minisign/signify Ed25519 ("Ed" key prefix).
"""
from __future__ import annotations

import base64
import re
from typing import Any, Dict, List, Optional, Tuple

from ..model import CLASSICALLY_BROKEN, PQ_NONCOMPLIANT, PQ_SAFE, QUANTUM_VULNERABLE, Finding
from ..openpgp import parse_armored, parse_binary
from ..rules.algorithms import classify
from .common import make_finding

SEALED_HINTS = ("ENC[AES256_GCM", "SealedSecret", "BEGIN AGE ENCRYPTED FILE", "-----BEGIN PGP", "untrusted comment:",
                "creation_rules")
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
AGE_X25519_RE = re.compile(rf"\bage1(?!pq1|tag)[{BECH32}]{{58}}\b")
AGE_PQ_RE = re.compile(rf"\bage1pq1[{BECH32}]{{100,}}")
SOPS_PGP_RE = re.compile(r"""(?m)^[ \t]*(?:-[ \t]*)?["']?fp["']?\s*[:=]\s*["']?([0-9A-Fa-f]{40})|sops_pgp__list_\d+__map_fp=([0-9A-Fa-f]{40})""")
SOPS_AZURE_RE = re.compile(r"vault\.azure\.net|azure_kv")
SOPS_SYMMETRIC_RE = re.compile(r"arn:aws[\w-]*:kms:|projects/[^/\s]+/locations/[^/\s]+/keyRings/|hc_vault|"
                               r"huaweicloud_kms")
GIT_CRYPT_RE = re.compile(r"(?:^|/)\.git-crypt/keys/[^/]+/\d+/([0-9A-Fa-f]{16,40})\.gpg$")
MINISIGN_RE = re.compile(r"(?m)^untrusted comment: (.*?)(public key|secret key)\b[^\n]*\n([A-Za-z0-9+/]{40,}={0,2})\s*$")

# age stanza type -> (algorithm, status override or None to classify, note)
AGE_STANZAS: Dict[str, Tuple[str, str]] = {
    "X25519": ("X25519", "age X25519 recipient"),
    "ssh-ed25519": ("X25519", "age ssh-ed25519 recipient (converted to X25519)"),
    "ssh-rsa": ("RSA", "age ssh-rsa recipient (RSA-OAEP)"),
    "p256tag": ("ECDH", "age p256tag recipient (P-256 ECDH)"),
    "mlkem768x25519": ("ML-KEM-768", "age post-quantum recipient (ML-KEM-768 + X25519 hybrid)"),
    "mlkem768p256tag": ("ML-KEM-768", "age post-quantum tagged recipient (ML-KEM-768 + P-256 hybrid)"),
}
RANK = {CLASSICALLY_BROKEN: -1, QUANTUM_VULNERABLE: 0, "unknown": 1}


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _weakest(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The recipient that decides exposure: any classical recipient can unwrap the data key."""
    return sorted(entries, key=lambda e: (RANK.get(e["cls"]["status"], 5), e["order"]))[0]


def _recipient_finding(rule_id: str, title: str, entries: List[Dict[str, Any]], rel: str, line: int, snippet: str,
                       platform: str, extra: Optional[dict] = None, category: str = "key") -> Finding:
    w = _weakest(entries)
    names = ", ".join(sorted({e["label"] for e in entries}))
    pq_only = all(e["cls"]["status"] not in (QUANTUM_VULNERABLE, "unknown") for e in entries)
    ev = (f"recipients: {names}" + ("" if pq_only else
          ". Any classical recipient can unwrap the data key. The ciphertext is already in git history"))
    f = make_finding(rule_id=rule_id, category=category, title=title, algorithm=w["alg"], primitive="pke",
                     function="data-at-rest", path=rel, line=line, snippet=snippet, evidence=ev,
                     key_size=w.get("key_size"), curve=w.get("curve"), fix_type="process",
                     remediation="none" if w["cls"]["status"] == PQ_SAFE else
                     "pq-param-upgrade" if w["cls"]["status"] == PQ_NONCOMPLIANT else "committed-ciphertext",
                     confidence=w.get("confidence", "high"), nsa_action=5, status_override=w["cls"],
                     extra=dict(extra or {}, platform=platform, recipients=sorted({e["label"] for e in entries})))
    return f


def _entry(alg: str, label: str, order: int, **kw: Any) -> Dict[str, Any]:
    cls = kw.pop("cls", None) or classify(alg, kw.get("key_size"), kw.get("curve"))
    return dict(alg=alg, label=label, order=order, cls=cls, **kw)


# ------------------------------------------------------------------ sops
def _sops_entries(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if AGE_X25519_RE.search(text):
        out.append(_entry("X25519", "age X25519", 0))
    if SOPS_PGP_RE.search(text):
        out.append(_entry("OpenPGP (RSA/ECC)", "PGP", 1, confidence="medium",
                          cls={"status": QUANTUM_VULNERABLE, "nist_pq_safe": False, "cnsa2_compliant": False,
                               "note": "OpenPGP recipient. The file does not record the algorithm (check the key)"}))
    if SOPS_AZURE_RE.search(text):
        out.append(_entry("RSA", "Azure Key Vault (RSA key wrap)", 2, confidence="medium"))
    if AGE_PQ_RE.search(text):
        out.append(_entry("ML-KEM-768", "age post-quantum (ML-KEM-768 + X25519)", 3))
    if SOPS_SYMMETRIC_RE.search(text):
        out.append(_entry("AES-256", "cloud KMS or Vault (symmetric)", 4))
    return out


def _scan_sops(text: str, rel: str) -> List[Finding]:
    name = rel.rsplit("/", 1)[-1]
    if name in (".sops.yaml", ".sops.yml") and "creation_rules" in text:
        entries = _sops_entries(text)
        if not entries:
            return []
        m = re.search(r"creation_rules", text)
        return [_recipient_finding("SECRETS-SOPS-CONFIG", "sops creation rules encrypt new secrets to these recipients",
                                   entries, rel, _line(text, m.start() if m else 0), "creation_rules:", "sops",
                                   category="config")]
    if "ENC[AES256_GCM," not in text or not re.search(r"(?m)^[ \t]*\"?sops\"?\s*:|\"sops\"\s*:|^sops_\w+=", text):
        return []
    entries = _sops_entries(text)
    if not entries:
        return []
    m = re.search(r"(?m)^[ \t]*\"?sops\"?\s*:|\"sops\"\s*:|^sops_", text)
    n = text.count("ENC[AES256_GCM,")
    return [_recipient_finding("SECRETS-SOPS", f"sops-encrypted secrets committed ({n} values)", entries, rel,
                               _line(text, m.start() if m else 0), "sops: (metadata)", "sops", extra={"values": n})]


# ------------------------------------------------------------------ Sealed Secrets
def _scan_sealed_secrets(text: str, rel: str) -> List[Finding]:
    out = []
    for m in re.finditer(r"(?m)^kind:\s*SealedSecret\s*$", text):
        out.append(make_finding(
            rule_id="SECRETS-SEALED", category="key", title="Sealed Secret committed (RSA-OAEP wrapped)",
            algorithm="RSA", primitive="pke", function="data-at-rest", path=rel, line=_line(text, m.start()),
            snippet="kind: SealedSecret", key_size=4096, fix_type="process", remediation="committed-ciphertext",
            confidence="medium", nsa_action=5,
            evidence="Sealed Secrets wraps each AES-256-GCM session key with the controller's RSA key (RSA-OAEP, "
                     "4096-bit by default). The ciphertext is already in git history",
            extra={"platform": "k8s"}))
    return out


# ------------------------------------------------------------------ age
def _age_entries(header: str) -> List[Dict[str, Any]]:
    out = []
    for i, m in enumerate(re.finditer(r"(?m)^-> (\S+)", header)):
        st = m.group(1)
        if st == "scrypt":
            out.append(_entry("AES-256", "passphrase (scrypt)", i,
                              cls={"status": PQ_SAFE, "nist_pq_safe": True, "cnsa2_compliant": False,
                                   "note": "Passphrase-wrapped file key, with no public-key exposure"}))
        elif st in AGE_STANZAS:
            alg, label = AGE_STANZAS[st]
            out.append(_entry(alg, label, i, curve="P-256" if st == "p256tag" else None))
        else:
            out.append(_entry(st, f"age plugin stanza {st}", i, confidence="low",
                              cls={"status": "unknown", "nist_pq_safe": False, "cnsa2_compliant": False,
                                   "note": "age plugin recipient. Inspect the algorithm of the plugin"}))
    return out


def _age_finding(header: str, rel: str, line: int, armored: bool) -> List[Finding]:
    entries = _age_entries(header)
    if not entries or all(e["cls"]["status"] == PQ_SAFE and e["alg"] == "AES-256" for e in entries):
        return []
    return [_recipient_finding("CIPHERTEXT-AGE", "age-encrypted file committed", entries, rel, line,
                               "-----BEGIN AGE ENCRYPTED FILE-----" if armored else "age-encryption.org/v1", "age")]


def _scan_age_armored(text: str, rel: str) -> List[Finding]:
    out = []
    for m in re.finditer(r"-----BEGIN AGE ENCRYPTED FILE-----\s*\n(.*?)-----END AGE ENCRYPTED FILE-----", text, re.S):
        try:
            raw = base64.b64decode("".join(m.group(1).split()), validate=False)
        except (ValueError, TypeError):
            continue
        out += _age_finding(_age_header(raw), rel, _line(text, m.start()), True)
    return out


def _age_header(raw: bytes) -> str:
    if not raw.startswith(b"age-encryption.org/v1\n"):
        return ""
    end = raw.find(b"\n--- ")
    return raw[:end if end > 0 else 4096].decode("ascii", "replace")


# ------------------------------------------------------------------ OpenPGP
def _pgp_findings(kind: str, info: Dict[str, Any], rel: str, line: int, git_crypt: Optional[str] = None) -> List[Finding]:
    out: List[Finding] = []
    if kind == "message":
        if not info["recipients"]:
            return []
        entries = [_entry(r["algorithm"], f"OpenPGP {r['name']}", i, confidence="high" if r["algo_id"] != 18 else "medium")
                   for i, r in enumerate(info["recipients"])]
        if git_crypt:
            return [_recipient_finding("SECRETS-GIT-CRYPT", "git-crypt repository key wrapped to an OpenPGP key",
                                       entries, rel, 1, f".git-crypt key for {git_crypt[-16:]}", "git",
                                       extra={"git_crypt_fingerprint": git_crypt})]
        return [_recipient_finding("CIPHERTEXT-PGP", "OpenPGP-encrypted data committed", entries, rel, line,
                                   "-----BEGIN PGP MESSAGE-----", "openpgp")]
    if kind == "signature":
        for s in info["signatures"][:1]:
            out.append(make_finding(
                rule_id="PGP-SIGNATURE", category="key", title=f"OpenPGP signature ({s['name']}, {s['hash']})",
                algorithm=s["algorithm"], primitive="signature", function="code-signing", path=rel, line=line,
                snippet="-----BEGIN PGP SIGNATURE-----", evidence=f"{s['name']} over {s['hash']}",
                fix_type="process", remediation="release-signing", nsa_action=4, extra={"platform": "openpgp"}))
            if s["hash"] in ("MD5", "SHA-1"):
                out.append(make_finding(
                    rule_id="PGP-SIGNATURE-WEAK-HASH", category="key", title=f"OpenPGP signature over {s['hash']}",
                    algorithm=s["hash"], primitive="hash", function="code-signing", path=rel, line=line,
                    snippet="-----BEGIN PGP SIGNATURE-----", fix_type="process", remediation="release-signing",
                    nsa_action=4, extra={"platform": "openpgp"}))
        return out
    secret = kind == "private-key"
    for k in info["keys"][:6]:
        if k["subkey"] and not k["encryption"]:
            continue
        enc = k["encryption"]
        what = "encryption subkey" if enc else "signing key"
        out.append(make_finding(
            rule_id="KEY-PRIVATE-IN-REPO" if secret else ("PGP-KEY-ENCRYPTION" if enc else "PGP-KEY"),
            category="key", title=("OpenPGP private key committed to repository" if secret else f"OpenPGP {what}")
            + f" ({k['name']})", algorithm=k["algorithm"], primitive="pke" if enc else "signature",
            function="data-at-rest" if enc else "code-signing", path=rel, line=line,
            snippet=f"-----BEGIN PGP {'PRIVATE' if secret else 'PUBLIC'} KEY BLOCK-----",
            evidence=f"{k['name']}{'-' + str(k['key_size']) if k.get('key_size') else ''}"
                     f"{' ' + k['curve'] if k.get('curve') else ''} (v{k['version']} {what})",
            key_size=k.get("key_size"), curve=k.get("curve") if k.get("curve") != "unknown curve" else None,
            fix_type="process", remediation="private-key-in-repo" if secret else "release-signing", nsa_action=4,
            extra={"platform": "git" if secret else "openpgp", "private": secret}))
        if secret:
            break
    return out


# ------------------------------------------------------------------ minisign / signify
def _scan_minisign(text: str, rel: str) -> List[Finding]:
    out = []
    for m in MINISIGN_RE.finditer(text):
        try:
            raw = base64.b64decode(m.group(3))
        except (ValueError, TypeError):
            continue
        secret = m.group(2) == "secret key"
        # public keys decode to "Ed" + 8-byte key id + 32-byte key; .minisig comments ("signature from ...") are not keys
        if raw[:2] not in (b"Ed", b"ED") or "signature" in m.group(1) or len(raw) != 42 and not secret:
            continue
        tool = "minisign" if "minisign" in m.group(1).lower() else "signify"
        out.append(make_finding(
            rule_id="KEY-PRIVATE-IN-REPO" if secret else f"SIGN-{tool.upper()}",
            category="key", title=f"{tool} {'secret key committed to repository' if secret else 'public signing key'} (Ed25519)",
            algorithm="EdDSA", primitive="signature", function="code-signing", path=rel, line=_line(text, m.start()),
            snippet=f"untrusted comment: {m.group(1)}{m.group(2)}", evidence=f"{tool} {m.group(2)} (Ed25519)",
            fix_type="process", remediation="private-key-in-repo" if secret else "release-signing", nsa_action=4,
            extra={"platform": "git" if secret else "minisign", "private": secret, "encrypted": secret}))
    return out


# ------------------------------------------------------------------ entry points
def scan_sealed(text: str, rel: str) -> List[Finding]:
    if not any(h in text for h in SEALED_HINTS):
        return []
    out: List[Finding] = _scan_sops(text, rel)
    in_sops = bool(out)  # sops embeds each recipient's wrapped data key (enc: armor) - already reported above
    if "SealedSecret" in text:
        out += _scan_sealed_secrets(text, rel)
    if "BEGIN AGE ENCRYPTED FILE" in text and not in_sops:
        out += _scan_age_armored(text, rel)
    if "-----BEGIN PGP" in text:
        for kind, off, info in parse_armored(text):
            if not (in_sops and kind == "message"):
                out += _pgp_findings(kind, info, rel, _line(text, off))
    if "untrusted comment:" in text:
        out += _scan_minisign(text, rel)
    return out


def scan_sealed_binary(data: bytes, rel: str) -> List[Finding]:
    head = data[:64].lstrip()
    if head.startswith(b"-----BEGIN") or head.startswith(b"untrusted comment:"):
        return scan_sealed(data.decode("utf-8", "replace"), rel)
    if data.startswith(b"age-encryption.org/v1\n"):
        return _age_finding(_age_header(data), rel, 1, False)
    low = rel.lower()
    if low.endswith((".gpg", ".pgp")):
        info = parse_binary(data)
        if not info:
            return []
        gc = GIT_CRYPT_RE.search(rel)
        return _pgp_findings(info["kind"], info, rel, 1, git_crypt=gc.group(1) if gc else None)
    return []


__all__ = ["scan_sealed", "scan_sealed_binary", "SEALED_HINTS"]
