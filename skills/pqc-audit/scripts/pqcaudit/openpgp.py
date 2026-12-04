"""Minimal OpenPGP packet reader: algorithms of keys, message recipients and signatures.

Public-key algorithm ids per RFC 9580 and RFC 9980 (PQC in OpenPGP, 2026-06): 30 ML-DSA-65+Ed25519,
31 ML-DSA-87+Ed448, 32-34 SLH-DSA, 35 ML-KEM-768+X25519, 36 ML-KEM-1024+X448. Reads headers only: nothing is
decrypted, and no key material is returned.
"""
from __future__ import annotations

import base64
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

ARMOR_RE = re.compile(r"-----BEGIN PGP (PUBLIC KEY BLOCK|PRIVATE KEY BLOCK|MESSAGE|SIGNATURE)-----\s*\n(.*?)"
                      r"-----END PGP \1-----", re.S)
KIND = {"PUBLIC KEY BLOCK": "public-key", "PRIVATE KEY BLOCK": "private-key", "MESSAGE": "message",
        "SIGNATURE": "signature"}

# id -> (algorithm label used for classification, display name)
ALGS: Dict[int, Tuple[str, str]] = {
    1: ("RSA", "RSA"), 2: ("RSA", "RSA (encrypt-only)"), 3: ("RSA", "RSA (sign-only)"), 16: ("ElGamal", "ElGamal"),
    17: ("DSA", "DSA"), 18: ("ECDH", "ECDH"), 19: ("ECDSA", "ECDSA"), 22: ("EdDSA", "EdDSALegacy"),
    25: ("X25519", "X25519"), 26: ("X448", "X448"), 27: ("EdDSA", "Ed25519"), 28: ("EdDSA", "Ed448"),
    30: ("ML-DSA-65", "ML-DSA-65+Ed25519"), 31: ("ML-DSA-87", "ML-DSA-87+Ed448"),
    32: ("SLH-DSA", "SLH-DSA-SHAKE-128s"), 33: ("SLH-DSA", "SLH-DSA-SHAKE-128f"), 34: ("SLH-DSA", "SLH-DSA-SHAKE-256s"),
    35: ("ML-KEM-768", "ML-KEM-768+X25519"), 36: ("ML-KEM-1024", "ML-KEM-1024+X448"),
}
ENCRYPTION_ALGS = {2, 16, 18, 25, 26, 35, 36}
CURVE_OIDS = {
    "2a8648ce3d030107": "P-256", "2b81040022": "P-384", "2b81040023": "P-521", "2b8104000a": "secp256k1",
    "2b2403030208010107": "brainpoolP256r1", "2b240303020801010b": "brainpoolP384r1",
    "2b240303020801010d": "brainpoolP512r1", "2b06010401da470f01": "Curve25519",  # Ed25519Legacy
    "2b060104019755010501": "Curve25519",  # Curve25519Legacy (ECDH)
}
HASHES = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512", 11: "SHA-224",
          12: "SHA3-256", 14: "SHA3-512"}


def packets(data: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield (tag, body) for each packet; stops quietly on anything malformed."""
    pos = 0
    while pos < len(data):
        b = data[pos]
        if not b & 0x80:
            return
        pos += 1
        if b & 0x40:                                   # new format
            tag = b & 0x3F
            if pos >= len(data):
                return
            l1 = data[pos]
            if l1 < 192:
                n, pos = l1, pos + 1
            elif l1 < 224:
                if pos + 1 >= len(data):
                    return
                n, pos = ((l1 - 192) << 8) + data[pos + 1] + 192, pos + 2
            elif l1 == 255:
                n, pos = int.from_bytes(data[pos + 1:pos + 5], "big"), pos + 5
            else:                                      # partial body: the first chunk holds the header fields
                yield tag, data[pos + 1:pos + 1 + (1 << (l1 & 0x1F))]
                return
        else:                                          # legacy format
            tag, lt = (b >> 2) & 0x0F, b & 0x03
            if lt == 3:
                yield tag, data[pos:]
                return
            size = (1, 2, 4)[lt]
            n, pos = int.from_bytes(data[pos:pos + size], "big"), pos + size
        yield tag, data[pos:pos + n]
        pos += n


def _key(body: bytes, subkey: bool) -> Optional[Dict[str, Any]]:
    if not body:
        return None
    ver = body[0]
    if ver in (4, 5, 6) and len(body) > 6:
        algo, mat = body[5], body[6:] if ver == 4 else body[10:]
    elif ver in (2, 3) and len(body) > 8:
        algo, mat = body[7], body[8:]
    else:
        return None
    alg, name = ALGS.get(algo, (f"OpenPGP algorithm {algo}", f"algorithm {algo}"))
    info: Dict[str, Any] = {"algo_id": algo, "algorithm": alg, "name": name, "subkey": subkey,
                            "encryption": algo in ENCRYPTION_ALGS, "version": ver}
    if algo in (1, 2, 3, 16, 17) and len(mat) >= 2:
        info["key_size"] = int.from_bytes(mat[0:2], "big")      # MPI bit count of n (RSA) / p (DSA, ElGamal)
    elif algo in (18, 19, 22) and mat:
        info["curve"] = CURVE_OIDS.get(mat[1:1 + mat[0]].hex(), "unknown curve")
    elif algo in (25, 27):
        info["curve"] = "Curve25519"
    elif algo in (26, 28):
        info["curve"] = "Curve448"
    return info


def _recipient(body: bytes) -> Optional[Dict[str, Any]]:
    if not body:
        return None
    if body[0] == 3 and len(body) >= 10:
        algo = body[9]
    elif body[0] == 6 and len(body) >= 3 and len(body) > 2 + body[1]:
        algo = body[2 + body[1]]
    else:
        return None
    alg, name = ALGS.get(algo, (f"OpenPGP algorithm {algo}", f"algorithm {algo}"))
    return {"algo_id": algo, "algorithm": alg, "name": name}


def _signature(body: bytes) -> Optional[Dict[str, Any]]:
    if not body:
        return None
    if body[0] in (4, 5, 6) and len(body) >= 4:
        algo, h = body[2], body[3]
    elif body[0] in (2, 3) and len(body) >= 17:
        algo, h = body[15], body[16]
    else:
        return None
    alg, name = ALGS.get(algo, (f"OpenPGP algorithm {algo}", f"algorithm {algo}"))
    return {"algo_id": algo, "algorithm": alg, "name": name, "hash": HASHES.get(h, f"hash {h}")}


def parse_packets(data: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {"keys": [], "recipients": [], "symmetric": False, "signatures": []}
    for tag, body in packets(data):
        if tag in (5, 6, 7, 14):
            k = _key(body, subkey=tag in (7, 14))
            if k:
                k["secret"] = tag in (5, 7)
                out["keys"].append(k)
        elif tag == 1:
            r = _recipient(body)
            if r:
                out["recipients"].append(r)
        elif tag == 3:
            out["symmetric"] = True
        elif tag == 2:
            s = _signature(body)
            if s and len(out["signatures"]) < 4:
                out["signatures"].append(s)
        elif tag in (18, 20, 8, 11):                   # encrypted data / compressed / literal: headers are done
            if not out["keys"]:
                break
    return out


def parse_armored(text: str) -> List[Tuple[str, int, Dict[str, Any]]]:
    """[(kind, offset, info)] for every ASCII-armored block."""
    res = []
    for m in ARMOR_RE.finditer(text):
        # drop armor headers ("Version: ...") and the CRC line ("=abcd"); base64 never contains ':' or starts with '='
        lines = [ln.strip() for ln in m.group(2).splitlines()
                 if ln.strip() and ":" not in ln and not ln.strip().startswith("=")]
        try:
            data = base64.b64decode("".join(lines), validate=False)
        except (ValueError, TypeError):
            continue
        info = parse_packets(data)
        info["kind"] = KIND[m.group(1)]
        res.append((info["kind"], m.start(), info))
    return res


def parse_binary(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse a binary .gpg/.pgp file if it starts with a plausible OpenPGP packet, else None."""
    if not data or not data[0] & 0x80:
        return None
    info = parse_packets(data)
    if info["recipients"] or info["symmetric"]:
        info["kind"] = "message"
    elif info["keys"]:
        info["kind"] = "private-key" if info["keys"][0].get("secret") else "public-key"
    elif info["signatures"]:
        info["kind"] = "signature"
    else:
        return None
    return info
