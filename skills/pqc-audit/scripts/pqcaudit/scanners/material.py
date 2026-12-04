"""Certificates, keys, CSRs, SSH keys, JWKs and keystores found in the repository."""
from __future__ import annotations

import base64
import re
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

from ..asn1 import parse_der, parse_pem_blocks, ssh_pubkey_info
from ..model import CLASSICALLY_BROKEN, UNKNOWN, Finding
from .common import make_finding

SSH_PUB_RE = re.compile(r"\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|ssh-ed448|ssh-mldsa44-ed25519|"
                        r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(AAAA[0-9A-Za-z+/]{20,}={0,3})")
JWK_RE = re.compile(r'"kty"\s*:\s*"(RSA|EC|OKP|AKP)"')
_JWK_FIELD = re.compile(r'"(crv|alg)"\s*:\s*"([\w\-]+)"')
# JSON-ish tokens that matter for object nesting: strings (never span lines; the close is optional so an unterminated
# one is consumed, which keeps the scan linear) and braces
_JSON_TOKEN = re.compile(r'"(?:[^"\\\n]|\\.)*"?|[{}]')


def _jwk_keys(text: str) -> List[Tuple[Any, Optional[str], Optional[str]]]:
    """[(kty match, crv, alg)]: each key's crv/alg come from its own JSON object (the innermost braces around "kty"),
    so in a JWKS a key never takes its neighbour's curve. Outside any braces: the old ±300-character window."""
    ktys = list(JWK_RE.finditer(text))
    if not ktys:
        return []
    marks = sorted(ktys + list(_JWK_FIELD.finditer(text)), key=lambda m: m.start())
    owner: Dict[int, int] = {}      # mark start -> offset of the innermost "{" around it (-1: none)
    stack: List[int] = []
    i = 0
    for tok in _JSON_TOKEN.finditer(text):
        while i < len(marks) and marks[i].start() <= tok.start():
            owner[marks[i].start()] = stack[-1] if stack else -1
            i += 1
        if i == len(marks):
            break
        if tok.group() == "{":
            stack.append(tok.start())
        elif tok.group() == "}" and stack:
            stack.pop()
    for m in marks[i:]:
        owner[m.start()] = stack[-1] if stack else -1
    fields: Dict[Tuple[int, str], str] = {}
    for m in marks:
        if m.re is _JWK_FIELD and owner[m.start()] >= 0:
            fields.setdefault((owner[m.start()], m.group(1)), m.group(2))
    out: List[Tuple[Any, Optional[str], Optional[str]]] = []
    for m in ktys:
        obj = owner[m.start()]
        if obj >= 0:
            out.append((m, fields.get((obj, "crv")), fields.get((obj, "alg"))))
            continue
        window = text[max(0, m.start() - 300):m.end() + 300]
        crv = re.search(r'"crv"\s*:\s*"([\w\-]+)"', window)
        alg = re.search(r'"alg"\s*:\s*"([\w\-]+)"', window)
        out.append((m, crv.group(1) if crv else None, alg.group(1) if alg else None))
    return out
K8S_B64_RE = re.compile(r"(?m)^[ \t]*(tls\.crt|ca\.crt|tls\.key|ca\.key)[ \t]*:\s*([A-Za-z0-9+/=]{120,})[ \t]*$")

KEY_ALG_MAP: Dict[str, Tuple[str, str, str]] = {
    "RSA": ("RSA", "signature", "authentication"), "RSA-PSS": ("RSA", "signature", "authentication"),
    "RSA-OAEP": ("RSA", "pke", "key-establishment"),
    "EC": ("ECDSA", "signature", "authentication"), "Ed25519": ("EdDSA", "signature", "authentication"),
    "Ed448": ("EdDSA", "signature", "authentication"), "X25519": ("X25519", "key-agreement", "key-establishment"),
    "X448": ("X448", "key-agreement", "key-establishment"), "DSA": ("DSA", "signature", "authentication"),
    "DH": ("DH", "key-agreement", "key-establishment"), "SM2": ("SM2", "signature", "authentication"),
    "GOST": ("GOST", "signature", "authentication"),
}
WEAK_SIGS = {"md5WithRSA", "sha1WithRSA", "ecdsa-with-SHA1", "dsa-with-SHA1"}


def _alg_triple(key_alg: str) -> Tuple[str, str, str]:
    if key_alg in KEY_ALG_MAP:
        return KEY_ALG_MAP[key_alg]
    if key_alg.startswith(("ML-KEM",)):
        return key_alg, "kem", "key-establishment"
    if key_alg.startswith(("ML-DSA", "SLH-DSA", "HSS", "XMSS", "LMS")):
        return key_alg, "signature", "authentication"
    return key_alg or "unknown", "signature", "authentication"


def _cert_findings(info: Dict[str, Any], rel: str, line: int, label: str,
                   as_of: Optional[str] = None) -> List[Finding]:
    """`as_of` is the day the certificate was seen (a replayed probe's recording date); default today."""
    out: List[Finding] = []
    alg, prim, _func = _alg_triple(str(info.get("key_algorithm", "")))
    is_ca = bool(info.get("is_ca"))
    function = "pki-ca" if is_ca else "certificate"
    subj = info.get("subject_cn") or "(no CN)"
    issuer = info.get("issuer_cn") or "(no CN)"
    exp = info.get("not_after", "")
    expired = bool(exp) and exp < (as_of or date.today().isoformat())
    size = info.get("key_size")
    ev = (f"CN={subj}; issuer={issuer}; key={alg}{'-' + str(size) if size and alg == 'RSA' else ''}"
          f"{' ' + str(info.get('curve')) if info.get('curve') else ''}; sig={info.get('signature_algorithm')}; "
          f"expires={exp}{' (EXPIRED)' if expired else ''}{'; CA' if is_ca else ''}")
    extra = {k: info.get(k) for k in ("subject_cn", "issuer_cn", "not_before", "not_after", "is_ca", "self_signed",
                                      "signature_algorithm", "fingerprint_sha256", "key_oid") if info.get(k) is not None}
    extra["expired"] = expired
    title = ("CA certificate" if is_ca else "Certificate") + f" with {alg} key"
    f = make_finding(rule_id="CERT-CA-KEY" if is_ca else "CERT-KEY", category="certificate", title=title,
                     algorithm=alg, primitive=prim, function=function, path=rel, line=line,
                     snippet=f"-----BEGIN {label}----- ({subj})", evidence=ev, key_size=size, curve=info.get("curve"),
                     fix_type="cert-reissue", remediation="pki-ca" if is_ca else "cert-reissue",
                     nsa_action=3 if is_ca else 4, extra=extra)
    out.append(f)
    sig = str(info.get("signature_algorithm", ""))
    # a self-signed certificate is trusted by its key, not its signature, so a SHA-1/MD5 self-signature is harmless
    if sig in WEAK_SIGS and not info.get("self_signed"):
        out.append(make_finding(
            rule_id="CERT-WEAK-SIGNATURE", category="certificate", title="Certificate signed with MD5/SHA-1",
            algorithm="SHA-1" if "sha1" in sig.lower() else "MD5", primitive="hash", function=function, path=rel,
            line=line, snippet=f"-----BEGIN {label}----- ({subj})", evidence=f"signatureAlgorithm={sig}",
            fix_type="cert-reissue", remediation="cert-reissue", nsa_action=4,
            status_override={"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False,
                             "note": "Collision-prone signature hash"}, extra=extra))
    return out


def _key_findings(info: Dict[str, Any], rel: str, line: int, label: str, function: Optional[str] = None,
                  confidence: str = "high", platform: Optional[str] = None) -> List[Finding]:
    ktype = info.get("type", "key")
    alg, prim, func = _alg_triple(str(info.get("key_algorithm", "")))
    func = function or func
    private = ktype == "private-key"
    enc = bool(info.get("encrypted"))
    size = info.get("key_size")
    title = ("Private key committed to repository" if private else
             "Certificate signing request" if ktype == "csr" else "Public key") + f" ({alg})"
    override = None
    if alg in ("unknown", "", "RSA/ECC"):
        override = {"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False,
                    "note": "Encrypted or unrecognised key - inspect manually"}
    f = make_finding(rule_id="KEY-PRIVATE-IN-REPO" if private else ("CSR-KEY" if ktype == "csr" else "KEY-PUBLIC"),
                     category="key", title=title, algorithm=alg, primitive=prim, function=func, path=rel, line=line,
                     snippet=f"-----BEGIN {label}-----", key_size=size, curve=info.get("curve"),
                     evidence=f"{label}{' (encrypted)' if enc else ''}; {alg}{'-' + str(size) if size else ''}",
                     fix_type="cert-reissue" if ktype == "csr" else "code",
                     remediation="private-key-in-repo" if private else ("cert-reissue" if ktype == "csr" else
                                                                        "release-signing" if platform == "cosign" else None),
                     status_override=override, nsa_action=4 if ktype == "csr" or platform else 5, confidence=confidence,
                     extra=dict({"private": private, "encrypted": enc, "key_type": ktype},
                                **({"platform": "git" if private else platform} if platform else {})))
    return [f]


COSIGN_LABELS = ("ENCRYPTED SIGSTORE PRIVATE KEY", "ENCRYPTED COSIGN PRIVATE KEY")


def scan_material(text: str, rel: str) -> List[Finding]:
    out: List[Finding] = []
    if "-----BEGIN" in text:
        cosign_file = "cosign" in rel.rsplit("/", 1)[-1].lower()
        for label, offset, info in parse_pem_blocks(text):
            line = text.count("\n", 0, offset) + 1
            if label in COSIGN_LABELS:
                # Sigstore/cosign key pair: ECDSA P-256 by default (cosign keys.go), scrypt+secretbox encrypted JSON
                info = {"type": "private-key", "key_algorithm": "EC", "curve": "P-256", "encrypted": True}
                out.extend(_key_findings(info, rel, line, label, function="code-signing", confidence="medium",
                                         platform="cosign"))
            elif info.get("type") == "certificate":
                out.extend(_cert_findings(info, rel, line, label))
            elif info.get("type") in ("private-key", "public-key", "csr", "dh-params", "ec-params"):
                # PGP armor is handled by scanners/sealed.py (OpenPGP packet reader)
                out.extend(_key_findings(info, rel, line, label,
                                         function="code-signing" if cosign_file and info.get("type") == "public-key"
                                         else None, platform="cosign" if cosign_file else None))
    for m in K8S_B64_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(2)).decode("utf-8", "replace")
        except (ValueError, UnicodeDecodeError):
            continue
        if "-----BEGIN" in decoded:
            line = text.count("\n", 0, m.start()) + 1
            for label, _off, info in parse_pem_blocks(decoded):
                if info.get("type") == "certificate":
                    out.extend(_cert_findings(info, rel, line, label))
                elif info.get("type") == "private-key":
                    out.extend(_key_findings(info, rel, line, label))
    for m in SSH_PUB_RE.finditer(text):
        try:
            info = ssh_pubkey_info(base64.b64decode(m.group(2) + "=="))
        except Exception:  # noqa: BLE001
            continue
        if info.get("ssh_key_type") != m.group(1):
            continue  # the blob is not the declared key type: malformed (often a deliberately broken test vector)
        alg, prim, func = _alg_triple(str(info.get("key_algorithm")))
        line = text.count("\n", 0, m.start()) + 1
        broken = m.group(1) == "ssh-dss" or (alg == "RSA" and (info.get("key_size") or 0) < 2048)
        out.append(make_finding(
            rule_id="SSH-PUBKEY", category="key", title=f"SSH public key ({m.group(1)})", algorithm=alg,
            primitive=prim, function="authentication", path=rel, line=line, snippet=f"{m.group(1)} AAAA... ",
            key_size=info.get("key_size"), curve=info.get("curve"),
            evidence=f"{m.group(1)} SHA256:{info.get('fingerprint_sha256', '')[:16]}...", fix_type="config",
            remediation="ssh-keys", nsa_action=5,
            status_override={"status": CLASSICALLY_BROKEN, "nist_pq_safe": False, "cnsa2_compliant": False,
                             "note": "DSA-1024 / RSA < 2048"} if broken else None,
            extra={"fingerprint_sha256": info.get("fingerprint_sha256")}))
    for m, crv, jalg in _jwk_keys(text):
        line = text.count("\n", 0, m.start()) + 1
        kty = m.group(1)
        if kty == "AKP":
            alg = jalg or "ML-DSA"
            prim, func = "signature", "authentication"
        elif kty == "OKP":
            alg = "X25519" if crv and crv.startswith("X") else "EdDSA"
            prim, func = ("key-agreement", "key-establishment") if alg == "X25519" else ("signature", "authentication")
        else:
            alg = "RSA" if kty == "RSA" else "ECDSA"
            prim, func = "signature", "authentication"
        out.append(make_finding(
            rule_id="JWK-KEY", category="key", title=f"JSON Web Key ({kty}{'/' + crv if crv else ''})",
            algorithm=alg, primitive=prim, function=func, path=rel, line=line, snippet=m.group(0),
            curve=crv, evidence=f"kty={kty}" + (f", alg={jalg}" if jalg else ""),
            fix_type="code", remediation="jwt-signing", nsa_action=5))
    return out


def scan_binary_material(data: bytes, rel: str) -> List[Finding]:
    low = rel.lower()
    # PEM anywhere, not only at the start: CA bundles open with comment headers, `openssl x509 -text` output puts
    # the dump first, and editors add a UTF-8 BOM. DER is binary and never contains the armour.
    if b"-----BEGIN" in data:
        return scan_material(data.decode("utf-8", "replace"), rel)
    if low.endswith((".der", ".cer", ".crt")):
        try:
            info = parse_der(data, "CERTIFICATE")
            return _cert_findings(info, rel, 1, "CERTIFICATE (DER)")
        except Exception:  # noqa: BLE001
            return []
    if low.endswith((".p12", ".pfx", ".jks", ".keystore", ".bks", ".p7b", ".p7c")):
        kind = "PKCS#12" if low.endswith((".p12", ".pfx")) else ("PKCS#7" if low.endswith((".p7b", ".p7c")) else "Java keystore")
        return [make_finding(
            rule_id="KEYSTORE-OPAQUE", category="key", title=f"{kind} keystore (contents not inspected)",
            algorithm="unknown", primitive="signature", function="authentication", path=rel, line=1,
            snippet=rel.rsplit("/", 1)[-1], fix_type="cert-reissue", remediation="keystore-inventory", nsa_action=1,
            evidence="Password-protected container - list entries with keytool -list -v / openssl pkcs12 -info",
            status_override={"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False,
                             "note": "Opaque keystore - inventory required"}, confidence="medium")]
    return []
