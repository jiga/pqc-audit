"""Minimal DER reader for X.509 certificates, SPKI, PKCS#1/#8 keys and CSRs.

Extracts only metadata (algorithm OIDs, key size / curve, validity, subject/issuer CN,
CA flag). Private key material is never retained or returned.
"""
from __future__ import annotations

import base64
import bisect
import hashlib
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

OIDS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.113549.1.1.7": "RSA-OAEP",
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.14": "sha224WithRSA",
    "1.2.840.10045.2.1": "EC", "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.3.101.110": "X25519", "1.3.101.111": "X448",
    "1.2.840.10040.4.1": "DSA", "1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256",
    "1.2.840.10046.2.1": "DH", "1.2.840.113549.1.3.1": "DH",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    "1.2.840.113549.1.9.16.3.17": "HSS", "1.3.6.1.5.5.7.6.34": "XMSS", "1.3.6.1.5.5.7.6.35": "XMSS^MT",
    "1.2.156.10197.1.301": "SM2", "1.2.643.7.1.1.1.1": "GOST",
}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = "SLH-DSA"

CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
          "1.3.132.0.10": "secp256k1", "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.1": "P-192",
          "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1"}
CURVE_BITS = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256, "P-224": 224, "P-192": 192,
              "brainpoolP256r1": 256, "brainpoolP384r1": 384}

# PEM armour. A block is "-----BEGIN L-----", a body of base64 / RFC 1421 header characters, then the first
# "-----END L-----" after it. The markers are found with lookaheads (overlapping starts count, as with a regex
# search) and paired in parse_pem_blocks: one linear pass, where a single regex with a lazy body re-scanned the rest
# of the text for every BEGIN that has no END (quadratic on "-----BEGIN X-----" + whitespace, or many open BEGINs).
_PEM_BEGIN = re.compile(r"(?=-----BEGIN ([A-Z0-9 ]+)-----)")
_PEM_END = re.compile(r"(?=-----END ([A-Z0-9 ]+)-----)")
_PEM_NOT_BODY = re.compile(r"[^A-Za-z0-9+/=\s:\-,]")


class DerError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> Tuple[int, int, int, int]:
    """Return (tag, content_start, content_len, next_pos)."""
    if pos + 2 > len(data):
        raise DerError("truncated")
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise DerError("bad length")
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + ln > len(data):
        raise DerError("length overflow")
    return tag, pos, ln, pos + ln


def _children(data: bytes, start: int, length: int) -> List[Tuple[int, int, int]]:
    out, pos, end = [], start, start + length
    while pos < end:
        tag, cs, cl, nxt = _tlv(data, pos)
        out.append((tag, cs, cl))
        pos = nxt
    return out


def _oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def _int_bits(b: bytes) -> int:
    b = b.lstrip(b"\x00")
    return (len(b) - 1) * 8 + b[0].bit_length() if b else 0


def _alg_id(data: bytes, cs: int, cl: int) -> Tuple[str, Optional[str]]:
    kids = _children(data, cs, cl)
    oid = _oid(data[kids[0][1]:kids[0][1] + kids[0][2]]) if kids and kids[0][0] == 0x06 else ""
    param = None
    if len(kids) > 1 and kids[1][0] == 0x06:
        param = _oid(data[kids[1][1]:kids[1][1] + kids[1][2]])
    return oid, param


def parse_spki(data: bytes, cs: int, cl: int) -> Dict[str, Any]:
    kids = _children(data, cs, cl)
    oid, param = _alg_id(data, kids[0][1], kids[0][2])
    alg = OIDS.get(oid, oid)
    info: Dict[str, Any] = {"key_algorithm": alg, "key_oid": oid}
    if alg in ("RSA", "RSA-PSS") and len(kids) > 1:
        bs = data[kids[1][1] + 1: kids[1][1] + kids[1][2]]  # skip unused-bits byte
        try:
            _, rcs, rcl, _ = _tlv(bs, 0)
            nkids = _children(bs, rcs, rcl)
            info["key_size"] = _int_bits(bs[nkids[0][1]:nkids[0][1] + nkids[0][2]])
        except (DerError, IndexError):
            pass
    elif alg == "EC":
        curve = CURVES.get(param or "", param)
        info["curve"] = curve
        info["key_size"] = CURVE_BITS.get(curve or "")
    elif alg == "DSA" or alg == "DH":
        try:
            pk = _children(data, kids[0][1], kids[0][2])
            if len(pk) > 1 and pk[1][0] == 0x30:
                params = _children(data, pk[1][1], pk[1][2])
                info["key_size"] = _int_bits(data[params[0][1]:params[0][1] + params[0][2]])
        except (DerError, IndexError):
            pass
    return info


def _name_cn(data: bytes, cs: int, cl: int) -> str:
    try:
        for _t, rs, rl in _children(data, cs, cl):          # SET
            for _t2, as_, al in _children(data, rs, rl):     # SEQUENCE attr
                kids = _children(data, as_, al)
                if _oid(data[kids[0][1]:kids[0][1] + kids[0][2]]) in ("2.5.4.3",):
                    return data[kids[1][1]:kids[1][1] + kids[1][2]].decode("utf-8", "replace")
    except (DerError, IndexError):
        pass
    return ""


def _time(data: bytes, tag: int, cs: int, cl: int) -> str:
    s = data[cs:cs + cl].decode("ascii", "replace")
    if tag == 0x17 and len(s) >= 6:  # UTCTime YYMMDD
        yy = int(s[:2])
        return f"{1900 + yy if yy >= 50 else 2000 + yy}-{s[2:4]}-{s[4:6]}"
    if tag == 0x18 and len(s) >= 8:
        return f"{s[:4]}-{s[4:6]}-{s[6:8]}"
    return s


def parse_certificate(der: bytes) -> Dict[str, Any]:
    _, cs, cl, _ = _tlv(der, 0)
    top = _children(der, cs, cl)
    _tbs_t, tbs_s, tbs_l = top[0]
    sig_oid, _ = _alg_id(der, top[1][1], top[1][2])
    tbs = _children(der, tbs_s, tbs_l)
    i = 1 if tbs[0][0] == 0xA0 else 0     # optional version
    issuer = tbs[i + 2]
    validity = tbs[i + 3]
    subject = tbs[i + 4]
    spki = tbs[i + 5]
    vkids = _children(der, validity[1], validity[2])
    info = parse_spki(der, spki[1], spki[2])
    info.update({
        "type": "certificate",
        "signature_algorithm": OIDS.get(sig_oid, sig_oid), "signature_oid": sig_oid,
        "issuer_cn": _name_cn(der, issuer[1], issuer[2]), "subject_cn": _name_cn(der, subject[1], subject[2]),
        "not_before": _time(der, vkids[0][0], vkids[0][1], vkids[0][2]),
        "not_after": _time(der, vkids[1][0], vkids[1][1], vkids[1][2]),
        "is_ca": False, "fingerprint_sha256": hashlib.sha256(der).hexdigest(),
    })
    info["self_signed"] = bool(info["issuer_cn"]) and info["issuer_cn"] == info["subject_cn"]
    # extensions [3]
    for tag, es, _el in tbs[i + 6:]:
        if tag != 0xA3:
            continue
        try:
            _, ss, sl, _ = _tlv(der, es)
            for _t, xs, xl in _children(der, ss, sl):
                ext = _children(der, xs, xl)
                if _oid(der[ext[0][1]:ext[0][1] + ext[0][2]]) == "2.5.29.19":   # basicConstraints
                    octet = ext[-1]
                    inner = der[octet[1]:octet[1] + octet[2]]
                    _, bcs, bcl, _ = _tlv(inner, 0)
                    for t3, vs, vl in _children(inner, bcs, bcl):
                        if t3 == 0x01 and vl == 1 and inner[vs] != 0:
                            info["is_ca"] = True
        except (DerError, IndexError):
            pass
    return info


def parse_private_key(der: bytes, label: str) -> Dict[str, Any]:
    """Metadata only: algorithm + size/curve. Never returns key bytes."""
    _, cs, cl, _ = _tlv(der, 0)
    kids = _children(der, cs, cl)
    if label == "RSA PRIVATE KEY":
        return {"type": "private-key", "key_algorithm": "RSA", "key_size": _int_bits(der[kids[1][1]:kids[1][1] + kids[1][2]])}
    if label == "EC PRIVATE KEY":
        curve = None
        for tag, s, _ln in kids:
            if tag == 0xA0:
                _, ocs, ocl, _ = _tlv(der, s)
                curve = CURVES.get(_oid(der[ocs:ocs + ocl]))
        return {"type": "private-key", "key_algorithm": "EC", "curve": curve, "key_size": CURVE_BITS.get(curve or "")}
    if label == "DSA PRIVATE KEY":
        return {"type": "private-key", "key_algorithm": "DSA", "key_size": _int_bits(der[kids[1][1]:kids[1][1] + kids[1][2]])}
    # PKCS#8: version, AlgorithmIdentifier, OCTET STRING
    oid, param = _alg_id(der, kids[1][1], kids[1][2])
    alg = OIDS.get(oid, oid)
    info: Dict[str, Any] = {"type": "private-key", "key_algorithm": alg, "key_oid": oid}
    if alg == "EC":
        info["curve"] = CURVES.get(param or "", param)
        info["key_size"] = CURVE_BITS.get(info["curve"] or "")
    elif alg in ("RSA", "RSA-PSS"):
        try:
            inner = der[kids[2][1]:kids[2][1] + kids[2][2]]
            _, ics, icl, _ = _tlv(inner, 0)
            ik = _children(inner, ics, icl)
            info["key_size"] = _int_bits(inner[ik[1][1]:ik[1][1] + ik[1][2]])
        except (DerError, IndexError):
            pass
    return info


def parse_csr(der: bytes) -> Dict[str, Any]:
    _, cs, cl, _ = _tlv(der, 0)
    top = _children(der, cs, cl)
    sig_oid, _ = _alg_id(der, top[1][1], top[1][2])
    cri = _children(der, top[0][1], top[0][2])
    info = parse_spki(der, cri[2][1], cri[2][2])
    info.update({"type": "csr", "subject_cn": _name_cn(der, cri[1][1], cri[1][2]),
                 "signature_algorithm": OIDS.get(sig_oid, sig_oid)})
    return info


def _pem_spans(text: str) -> List[Tuple[str, int, str]]:
    """[(raw label, offset, body)] for each PEM block, left to right, never overlapping."""
    ends: Dict[str, List[int]] = {}
    for m in _PEM_END.finditer(text):
        ends.setdefault(m.group(1), []).append(m.start())
    out: List[Tuple[str, int, str]] = []
    pos = 0                      # a block resumes the search after its END marker
    bad_from, bad_at = len(text) + 1, -1   # cache: the first non-body character at/after bad_from is at bad_at (-1: none)
    for m in _PEM_BEGIN.finditer(text):
        if m.start() < pos:
            continue
        label = m.group(1)
        body_start = m.start() + len(label) + 16           # len("-----BEGIN ") + len("-----")
        cands = ends.get(label)
        i = bisect.bisect_left(cands, body_start) if cands else 0
        if not cands or i == len(cands):
            continue
        if not bad_from <= body_start <= (bad_at if bad_at >= 0 else len(text)):
            bad = _PEM_NOT_BODY.search(text, body_start)
            bad_from, bad_at = body_start, bad.start() if bad else -1
        end = cands[i]
        if 0 <= bad_at < end:
            continue                                        # a non-PEM character before the END: not a block
        out.append((label, m.start(), text[body_start:end]))
        pos = end + len(label) + 14                         # len("-----END ") + len("-----")
    return out


def parse_pem_blocks(text: str) -> List[Tuple[str, int, Dict[str, Any]]]:
    """Return [(label, offset, info)] for every PEM block in text."""
    out = []
    for raw_label, offset, body in _pem_spans(text):
        label = raw_label.strip()
        if "Proc-Type" in body or "DEK-Info" in body:
            out.append((label, offset, {"type": "private-key", "key_algorithm": label.split()[0], "encrypted": True}))
            continue
        try:
            der = base64.b64decode("".join(l for l in body.split() if ":" not in l), validate=False)
            info = parse_der(der, label)
        except Exception as exc:  # noqa: BLE001 - malformed input must never abort a scan
            info = {"type": "unparsed", "error": str(exc)[:80]}
        out.append((label, offset, info))
    return out


def parse_der(der: bytes, label: str = "") -> Dict[str, Any]:
    if label in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE") or not label:
        return parse_certificate(der)
    if label == "PUBLIC KEY":
        _, cs, cl, _ = _tlv(der, 0)
        d = parse_spki(der, cs, cl)
        d["type"] = "public-key"
        return d
    if label == "RSA PUBLIC KEY":
        _, cs, cl, _ = _tlv(der, 0)
        kids = _children(der, cs, cl)
        return {"type": "public-key", "key_algorithm": "RSA", "key_size": _int_bits(der[kids[0][1]:kids[0][1] + kids[0][2]])}
    if label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
        return parse_csr(der)
    if label == "OPENSSH PRIVATE KEY":
        return parse_openssh_private(der)
    if label == "ENCRYPTED PRIVATE KEY":
        return {"type": "private-key", "key_algorithm": "unknown", "encrypted": True}
    if label.endswith("PRIVATE KEY"):
        return parse_private_key(der, label)
    if label.startswith("PGP"):
        return {"type": "pgp", "key_algorithm": "RSA/ECC"}
    if label in ("DH PARAMETERS", "X9.42 DH PARAMETERS"):
        _, cs, cl, _ = _tlv(der, 0)
        kids = _children(der, cs, cl)
        return {"type": "dh-params", "key_algorithm": "DH", "key_size": _int_bits(der[kids[0][1]:kids[0][1] + kids[0][2]])}
    if label == "EC PARAMETERS":
        return {"type": "ec-params", "key_algorithm": "EC", "curve": CURVES.get(_oid(der[2:]), None)}
    return {"type": label.lower()}


# ------------------------------------------------------------------- SSH

def _ssh_str(b: bytes, pos: int) -> Tuple[bytes, int]:
    (n,) = struct.unpack(">I", b[pos:pos + 4])
    return b[pos + 4:pos + 4 + n], pos + 4 + n


def ssh_pubkey_info(blob: bytes) -> Dict[str, Any]:
    ktype, pos = _ssh_str(blob, 0)
    kt = ktype.decode("ascii", "replace")
    info: Dict[str, Any] = {"ssh_key_type": kt}
    if kt == "ssh-rsa":
        _e, pos = _ssh_str(blob, pos)
        n, _ = _ssh_str(blob, pos)
        info.update(key_algorithm="RSA", key_size=_int_bits(n))
    elif kt.startswith(("ecdsa-sha2-", "sk-ecdsa")):
        curve = {"nistp256": "P-256", "nistp384": "P-384", "nistp521": "P-521"}.get(kt.split("-")[-1].split("@")[0])
        info.update(key_algorithm="EC", curve=curve, key_size=CURVE_BITS.get(curve or ""))
    elif "mldsa" in kt or "ml-dsa" in kt:
        # OpenSSH 10.6: ssh-mldsa44-ed25519 composite (ML-DSA-44 + Ed25519); check before the ed25519 branch
        lvl = re.search(r"(?:mldsa|ml-dsa-?)(44|65|87)", kt)
        info.update(key_algorithm=f"ML-DSA-{lvl.group(1)}" if lvl else "ML-DSA", hybrid_with="Ed25519" if "ed25519" in kt else None)
    elif "ed25519" in kt or "ed448" in kt:
        info.update(key_algorithm="Ed25519")
    elif kt == "ssh-dss":
        info.update(key_algorithm="DSA", key_size=1024)
    else:
        info.update(key_algorithm=kt if re.fullmatch(r"[a-z0-9@.-]{1,64}", kt) else "unknown")
    info["fingerprint_sha256"] = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return info


def parse_openssh_private(raw: bytes) -> Dict[str, Any]:
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        return {"type": "private-key", "key_algorithm": "unknown"}
    pos = len(magic)
    cipher, pos = _ssh_str(raw, pos)
    _kdf, pos = _ssh_str(raw, pos)
    _kdfopts, pos = _ssh_str(raw, pos)
    pos += 4  # nkeys
    pub, _ = _ssh_str(raw, pos)
    info = ssh_pubkey_info(pub)
    info.update(type="private-key", encrypted=cipher != b"none")
    return info
