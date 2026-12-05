"""Algorithm catalogue and quantum/CNSA 2.0 classification.

Baseline (as of 2026-12-03) — see references/nsa-cnsa2-baseline.md for sources:
  CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (single-tree, SP 800-208), AES-256, SHA-384/512.
  NSA does not require hybrid; where hybrid TLS is used, SecP384r1MLKEM1024 is the only
  CNSA-parameter group of the RFC 10024 trio. CNSA 1.0 (interim only): P-384, RSA>=3072, DH>=3072.
  NIST FIPS 203/204/205 (+SP 800-208) define "PQ-safe" for the nist / eo14412 profiles.
"""
from __future__ import annotations

import re
from typing import Dict, Optional, Tuple

from ..model import (CLASSICALLY_BROKEN, INFO, PQ_NONCOMPLIANT, PQ_PRESTANDARD, PQ_SAFE,
                     QUANTUM_VULNERABLE, UNKNOWN, WEAK_SYMMETRIC)

PROFILES = {
    "cnsa2": "NSA CNSA 2.0 (National Security Systems; strict parameters)",
    "nist": "NIST FIPS 203/204/205 + NIST IR 8547 transition (commercial / general)",
    "eo14412": "Executive Order 14412 (US federal HVAs & high-impact systems, contractors)",
}

CURVE_ALIASES = {
    "prime256v1": "P-256", "secp256r1": "P-256", "p256": "P-256", "p-256": "P-256", "nistp256": "P-256",
    "x9_62_prime256v1": "P-256", "ecc_nist_p256": "P-256", "ec_prime256v1": "P-256",
    "secp384r1": "P-384", "p384": "P-384", "p-384": "P-384", "nistp384": "P-384", "ecc_nist_p384": "P-384",
    "ec_secp384r1": "P-384",
    "secp521r1": "P-521", "p521": "P-521", "p-521": "P-521", "nistp521": "P-521", "ecc_nist_p521": "P-521",
    "ec_secp521r1": "P-521",
    "secp256k1": "secp256k1", "k256": "secp256k1", "ecc_secg_p256k1": "secp256k1", "p-256k": "secp256k1",
    "nist256p": "P-256", "nist384p": "P-384", "nist521p": "P-521", "nist192p": "P-192", "nist224p": "P-224",
    "secp224r1": "P-224", "p224": "P-224", "p-224": "P-224",
    "secp192r1": "P-192", "prime192v1": "P-192", "x9_62_prime192v1": "P-192",
    "x25519": "Curve25519", "curve25519": "Curve25519", "ed25519": "Curve25519",
    "x448": "Curve448", "ed448": "Curve448",
    "brainpoolp256r1": "brainpoolP256r1", "brainpoolp384r1": "brainpoolP384r1",
}

CURVE_BITS = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521,
              "secp256k1": 256, "Curve25519": 255, "Curve448": 448,
              "brainpoolP256r1": 256, "brainpoolP384r1": 384}

# BBS (selective-disclosure signatures, W3C VC bbs-2023) runs on BLS12-381 pairings
PAIRING_ALGS = {"BN254", "BN256", "BLS12-381", "BLS12-377", "BLS", "BBS"}

CLASSICAL_ASYMMETRIC = {"RSA", "DSA", "DH", "ECDH", "ECDSA", "EDDSA", "ED25519", "ED448",
                        "X25519", "X448", "ECIES", "ELGAMAL", "SM2", "GOST", "ECC", "ECMQV", "RSA-PSS",
                        "RSA-OAEP", "RSA-KEM", "ECDHE", "DHE", "SCHNORR"} | PAIRING_ALGS

# NSA PP-26-4956 (2026-12-01) asks owners to inventory everything outside CNSA 1.0/2.0 and names DSA, elliptic
# curves other than P-384/P-521 for ECDH/ECDSA, EdDSA, deprecated DH groups and pairing-based cryptography, citing
# "Frontier SI" disclosures alongside the quantum threat. Public analysis (Valsorda, 2026-12-02) reads this as
# 256-bit curves (P-256, X25519, Ed25519) possibly weaker than believed; RSA and P-384 are not named. The scorer
# treats these as at risk now (risk.py), not only once a quantum computer exists.
CNSA1_CURVES = {"P-384", "P-521"}
_EC_ALGS = {"ECDH", "ECDSA", "ECDHE", "ECIES", "ECC", "ECMQV", "SM2", "SCHNORR"}
# classical group / curve tokens in TLS and SSH lists; hybrids (X25519MLKEM768, mlkem768x25519-sha256) never match
_CLASSICAL_GROUP_RE = re.compile(
    r"(?<!\w)(x25519|x448|prime256v1|secp256r1|p-?256|curvep256|secp256k1|secp224r1|p-?224|brainpool\w+|"
    r"nistp256|curve25519(?:-sha256)?|curve448(?:-sha512)?|secp384r1|p-?384|curvep384|nistp384|secp521r1|p-?521|"
    r"curvep521|nistp521)(?![\w-])", re.I)
_CNSA1_GROUP = re.compile(r"384|521")


def nsa_flag(algorithm: str, curve: Optional[str] = None) -> Optional[str]:
    """Why NSA PP-26-4956 names this classical primitive for inventory, or None (RSA, P-384/P-521, PQ, unknown)."""
    a = canonical(algorithm).upper()
    c = norm_curve(curve)
    if a in PAIRING_ALGS:
        return f"pairing-based cryptography ({canonical(algorithm)})"
    if a in ("EDDSA", "ED25519", "ED448"):
        return "EdDSA"
    if a in ("X25519", "X448") or c in ("Curve25519", "Curve448"):
        return "X25519 or X448 (a curve other than P-384 and P-521)"
    if a in _EC_ALGS and c in CURVE_BITS and c not in CNSA1_CURVES:
        return f"{c} (a curve other than P-384 and P-521)"
    return None


def nsa_flag_groups(value: Optional[str]) -> Optional[str]:
    """For a classical TLS/SSH group list: the offered groups NSA PP-26-4956 names (e.g. X25519, P-256), or None."""
    named = [g for g in _CLASSICAL_GROUP_RE.findall(value or "") if not _CNSA1_GROUP.search(g)]
    if not named:
        return None
    seen = list(dict.fromkeys(g.lower() for g in named))[:4]
    if len(seen) == 1:
        return f"{seen[0]} (a curve other than P-384 and P-521)"
    return f"{', '.join(seen[:-1])} and {seen[-1]} (curves other than P-384 and P-521)"

# name -> (status, nist_pq_safe, cnsa2_compliant, note)
PQ_TABLE: Dict[str, Tuple[str, bool, bool, str]] = {
    "ML-KEM-1024": (PQ_SAFE, True, True, "FIPS 203, CNSA 2.0 key establishment"),
    "ML-KEM-768": (PQ_NONCOMPLIANT, True, False, "FIPS 203 Category 3. CNSA 2.0 requires ML-KEM-1024"),
    "ML-KEM-512": (PQ_NONCOMPLIANT, True, False, "FIPS 203 Category 1. It is below ML-KEM-768, the default that NIST "
                   "IR 8547 recommends. CNSA 2.0 requires ML-KEM-1024"),
    "ML-KEM": (PQ_NONCOMPLIANT, True, False, "FIPS 203 (parameter set not determined). CNSA 2.0 requires ML-KEM-1024"),
    "ML-DSA-87": (PQ_SAFE, True, True, "FIPS 204, CNSA 2.0 signatures"),
    "ML-DSA-65": (PQ_NONCOMPLIANT, True, False, "FIPS 204 Category 3. CNSA 2.0 requires ML-DSA-87"),
    "ML-DSA-44": (PQ_NONCOMPLIANT, True, False, "FIPS 204 Category 2. CNSA 2.0 requires ML-DSA-87"),
    "ML-DSA": (PQ_NONCOMPLIANT, True, False, "FIPS 204 (parameter set not determined). CNSA 2.0 requires ML-DSA-87"),
    "SLH-DSA": (PQ_NONCOMPLIANT, True, False, "FIPS 205, not part of CNSA 2.0"),
    "LMS": (PQ_SAFE, True, True, "SP 800-208 stateful hash-based signature. CNSA 2.0 uses it for software and "
            "firmware signing"),
    "XMSS": (PQ_SAFE, True, True, "SP 800-208 stateful hash-based signature. CNSA 2.0 uses it for software and "
             "firmware signing"),
    "HSS": (PQ_NONCOMPLIANT, True, False, "SP 800-208 multi-tree variant. CNSA 2.0 excludes it"),
    "XMSS^MT": (PQ_NONCOMPLIANT, True, False, "SP 800-208 multi-tree variant. CNSA 2.0 excludes it"),
    "FN-DSA": (PQ_NONCOMPLIANT, True, False, "FIPS 206 (Falcon), not part of CNSA 2.0"),
    "HQC": (PQ_NONCOMPLIANT, True, False, "NIST backup KEM, not part of CNSA 2.0"),
    "SECP384R1MLKEM1024": (PQ_SAFE, True, True, "RFC 10024 hybrid P-384 + ML-KEM-1024 (CNSA parameters)"),
    "MLKEM1024": (PQ_SAFE, True, True, "Pure ML-KEM-1024 TLS group"),
    "MLKEM768": (PQ_NONCOMPLIANT, True, False, "Pure ML-KEM-768 TLS group, not CNSA parameters"),
    "MLKEM512": (PQ_NONCOMPLIANT, True, False, "Pure ML-KEM-512 TLS group, not CNSA parameters. It is below "
                 "ML-KEM-768, the default that NIST IR 8547 recommends"),
    "X25519MLKEM768": (PQ_NONCOMPLIANT, True, False, "RFC 10024 hybrid. Post-quantum safe (NIST), but not CNSA 2.0 "
                       "parameters"),
    "SECP256R1MLKEM768": (PQ_NONCOMPLIANT, True, False, "RFC 10024 hybrid. Post-quantum safe (NIST), but not CNSA 2.0 "
                          "parameters"),
    "X-WING": (PQ_NONCOMPLIANT, True, False, "X25519+ML-KEM-768 hybrid KEM, not CNSA 2.0 parameters"),
    "MLKEM768X25519-SHA256": (PQ_NONCOMPLIANT, True, False, "OpenSSH hybrid key exchange. Post-quantum safe, but not "
                              "CNSA 2.0 parameters"),
    "MLKEM768NISTP256-SHA256": (PQ_NONCOMPLIANT, True, False, "OpenSSH hybrid key exchange (ML-KEM-768 + P-256). "
                                "Post-quantum safe, but not CNSA 2.0 parameters"),
    "MLKEM1024NISTP384-SHA384": (PQ_SAFE, True, True, "SSH hybrid ML-KEM-1024 + P-384 (CNSA parameters, not in upstream "
                                 "OpenSSH)"),
    "SSH-MLDSA44-ED25519": (PQ_NONCOMPLIANT, True, False, "OpenSSH 10.6 composite ML-DSA-44 + Ed25519 signatures. "
                            "Post-quantum (NIST), but not CNSA 2.0 (ML-DSA-87)"),
    "SNTRUP761X25519-SHA512": (PQ_PRESTANDARD, False, False, "OpenSSH NTRU Prime hybrid. Quantum-resistant, but not a "
                               "NIST or CNSA algorithm"),
    "X25519KYBER768DRAFT00": (PQ_PRESTANDARD, False, False, "Pre-standard Kyber draft group. Migrate to X25519MLKEM768 "
                              "or SecP384r1MLKEM1024"),
    "KYBER": (PQ_PRESTANDARD, False, False, "Pre-standard Kyber. Migrate to ML-KEM (FIPS 203)"),
    "DILITHIUM": (PQ_PRESTANDARD, False, False, "Pre-standard Dilithium. Migrate to ML-DSA (FIPS 204)"),
    "SPHINCS+": (PQ_PRESTANDARD, False, False, "Pre-standard SPHINCS+. Migrate to SLH-DSA (FIPS 205) or ML-DSA-87"),
    "FALCON": (PQ_PRESTANDARD, False, False, "Pre-standard Falcon, not CNSA 2.0. FN-DSA (FIPS 206) is pending"),
    "FRODOKEM": (PQ_PRESTANDARD, False, False, "Not standardized by NIST and not CNSA 2.0"),
    "CLASSIC-MCELIECE": (PQ_PRESTANDARD, False, False, "Not standardized by NIST and not CNSA 2.0"),
}

SYMMETRIC_TABLE: Dict[str, Tuple[str, bool, bool, str]] = {
    "AES-256": (PQ_SAFE, True, True, "CNSA 2.0 symmetric"),
    "AES-192": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 requires AES-256"),
    "AES-128": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 requires AES-256. This is a compliance requirement. Grover's "
                                           "search runs serially and is not a practical threat to AES-128"),
    "AES": (WEAK_SYMMETRIC, True, False, "Key size not determined. CNSA 2.0 requires AES-256"),
    "CHACHA20-POLY1305": (WEAK_SYMMETRIC, True, False, "Not a CNSA 2.0 or FIPS approved algorithm"),
    "CAMELLIA": (WEAK_SYMMETRIC, True, False, "Not CNSA 2.0"),
    "3DES": (CLASSICALLY_BROKEN, False, False, "64-bit block (Sweet32). NIST disallows it"),
    "DES": (CLASSICALLY_BROKEN, False, False, "56-bit key, broken"),
    "RC4": (CLASSICALLY_BROKEN, False, False, "Broken stream cipher"),
    "RC2": (CLASSICALLY_BROKEN, False, False, "Broken"),
    "BLOWFISH": (CLASSICALLY_BROKEN, False, False, "64-bit block"),
    "IDEA": (CLASSICALLY_BROKEN, False, False, "64-bit block"),
    "MD5": (CLASSICALLY_BROKEN, False, False, "Collisions are practical"),
    "MD4": (CLASSICALLY_BROKEN, False, False, "Broken"),
    "SHA-1": (CLASSICALLY_BROKEN, False, False, "Collisions are practical (SHAttered)"),
    "SHA-224": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 requires SHA-384/512"),
    "SHA-256": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 requires SHA-384/512 (SHA-256 allowed inside LMS/XMSS)"),
    "SHA-384": (PQ_SAFE, True, True, "CNSA 2.0 hash"),
    "SHA-512": (PQ_SAFE, True, True, "CNSA 2.0 hash"),
    "SHA3-256": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 restricts SHA-3"),
    "SHA3-384": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 restricts SHA-3 (allowed only in specific internal uses)"),
    "SHA3-512": (WEAK_SYMMETRIC, True, False, "CNSA 2.0 restricts SHA-3 (allowed only in specific internal uses)"),
    "HMAC-MD5": (CLASSICALLY_BROKEN, False, False, "MD5-based MAC. Remove it"),
    "HMAC-SHA1": (WEAK_SYMMETRIC, True, False, "Legacy MAC. CNSA 2.0 requires SHA-384 or SHA-512"),
}

PROTOCOL_TABLE: Dict[str, Tuple[str, bool, bool, str]] = {
    "SSLV2": (CLASSICALLY_BROKEN, False, False, "SSL 2.0, prohibited (RFC 6176)"),
    "SSLV3": (CLASSICALLY_BROKEN, False, False, "SSL 3.0, prohibited (RFC 7568, POODLE)"),
    "TLS1.0": (CLASSICALLY_BROKEN, False, False, "TLS 1.0, deprecated (RFC 8996)"),
    "TLS1.1": (CLASSICALLY_BROKEN, False, False, "TLS 1.1, deprecated (RFC 8996)"),
    "TLS1.2": (QUANTUM_VULNERABLE, False, False,
               "TLS 1.2 has no standard post-quantum key exchange. NSA says to move to TLS 1.3 (TLS 1.2 only under "
               "CNSA 1.0 where 1.3 is impossible)"),
    "TLS1.3": (INFO, False, False, "TLS 1.3. Post-quantum readiness depends on the negotiated key-exchange group"),
}


# Mathematical family of a public-key algorithm: the CBOM property pqc-audit:math-family. A cryptanalytic result
# against one family (the November 2026 quantum algorithm for module lattices, say) is then scoped from the inventory
# by filtering on that property. A hybrid lists each part, joined with "+" in this order.
_FAMILIES = (
    ("elliptic-curve", re.compile(r"X25519|X448|ED25519|ED448|EDDSA|ECDH|ECDSA|ECIES|ECMQV|SECP|NISTP|BRAINPOOL|"
                                  r"CURVE(?:25519|448)|PRIME\d{3}V1|(?:^|\+)P-?(?:192|224|256|384|521)(?=$|\+)|"
                                  r"^ECC?$|^SM2$|^SCHNORR$")),
    ("integer-factorization", re.compile(r"^RSA(?:$|-)")),
    ("discrete-log", re.compile(r"^(?:DH|DHE|DSA|FFDH|ELGAMAL)$")),
    ("module-lattice", re.compile(r"ML-?KEM|ML-?DSA|KYBER|DILITHIUM")),
    ("ntru-lattice", re.compile(r"FN-?DSA|FALCON|NTRU")),
    ("unstructured-lattice", re.compile(r"FRODO")),
    ("hash-based", re.compile(r"SLH-?DSA|SPHINCS|XMSS|^LMS|^HSS$")),
    ("code-based", re.compile(r"HQC|MCELIECE")),
)
_FAMILY_ORDER = [name for name, _ in _FAMILIES] + ["pairing"]
# the algorithm label of a TLS groups setting that offers only classical groups (classify_group_list finds no
# post-quantum or hybrid one): elliptic-curve and finite-field Diffie-Hellman
CLASSICAL_GROUPS = "classical (EC)DHE groups"


def math_family(algorithm: Optional[str]) -> Optional[str]:
    """'module-lattice', 'elliptic-curve+module-lattice' (a hybrid), ... or None for symmetric primitives, hashes,
    protocols and names it does not know. A grouped label ("RSA/ECDSA", "ECDH/DH (SSH)") lists every family in it."""
    if algorithm == CLASSICAL_GROUPS:
        return "elliptic-curve+discrete-log"
    found = set()
    for part in re.split(r"[/,]", algorithm or ""):
        u = canonical(re.sub(r"\([^)]{0,40}\)", "", part).strip()).upper().replace("_", "-")
        if u in PAIRING_ALGS:
            found.add("pairing")
        elif u == "X-WING":                            # X25519 + ML-KEM-768, named for neither
            found.update(("elliptic-curve", "module-lattice"))
        else:
            found.update(name for name, rx in _FAMILIES if rx.search(u))
    return "+".join(name for name in _FAMILY_ORDER if name in found) or None


def norm_curve(curve: Optional[str]) -> Optional[str]:
    if not curve:
        return None
    c = curve.strip().lower().replace(" ", "")
    return CURVE_ALIASES.get(c, curve)


def canonical(alg: str) -> str:
    a = alg.strip()
    u = a.upper().replace("_", "-")
    aliases = {
        "MLKEM-1024": "ML-KEM-1024", "MLKEM-768": "ML-KEM-768", "MLKEM-512": "ML-KEM-512",
        "ML-KEM1024": "ML-KEM-1024", "ML-KEM768": "ML-KEM-768", "ML-KEM512": "ML-KEM-512",
        "MLDSA-87": "ML-DSA-87", "MLDSA-65": "ML-DSA-65", "MLDSA-44": "ML-DSA-44",
        "ML-DSA87": "ML-DSA-87", "ML-DSA65": "ML-DSA-65", "ML-DSA44": "ML-DSA-44",
        "MLDSA87": "ML-DSA-87", "MLDSA65": "ML-DSA-65", "MLDSA44": "ML-DSA-44",
        "ED25519": "EdDSA", "ED448": "EdDSA", "EDDSA": "EdDSA",
        "ECDHE": "ECDH", "DHE": "DH", "DIFFIEHELLMAN": "DH", "DIFFIE-HELLMAN": "DH", "XDH": "X25519",
        "RSA-PSS": "RSA", "RSASSA-PSS": "RSA", "RSA-OAEP": "RSA", "RSASSA-PKCS1-V1-5": "RSA",
        "SHA1": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA224": "SHA-224",
        "TRIPLEDES": "3DES", "DESEDE": "3DES", "TDEA": "3DES", "3-DES": "3DES",
        "TLSV1": "TLS1.0", "TLSV1.0": "TLS1.0", "TLSV1.1": "TLS1.1", "TLSV1.2": "TLS1.2", "TLSV1.3": "TLS1.3",
        "TLS1": "TLS1.0", "TLS-1-0": "TLS1.0", "TLS-1-1": "TLS1.1", "TLS-1-2": "TLS1.2", "TLS-1-3": "TLS1.3",
        "SPHINCSPLUS": "SPHINCS+", "SLHDSA": "SLH-DSA", "XWING": "X-WING",
    }
    return aliases.get(u, a if u not in PQ_TABLE and u not in SYMMETRIC_TABLE else u)


def classify(alg: str, key_size: Optional[int] = None, curve: Optional[str] = None) -> Dict[str, object]:
    """Return status/nist/cnsa flags for an algorithm instance.

    Classical asymmetric -> quantum-vulnerable (or classically-broken if undersized).
    """
    name = canonical(alg)
    u = name.upper()
    curve_n = norm_curve(curve)
    if u in PQ_TABLE:
        st, nist, cnsa, note = PQ_TABLE[u]
        return {"status": st, "nist_pq_safe": nist, "cnsa2_compliant": cnsa, "note": note, "algorithm": name}
    if u in SYMMETRIC_TABLE:
        st, nist, cnsa, note = SYMMETRIC_TABLE[u]
        return {"status": st, "nist_pq_safe": nist, "cnsa2_compliant": cnsa, "note": note, "algorithm": name}
    if u in PROTOCOL_TABLE:
        st, nist, cnsa, note = PROTOCOL_TABLE[u]
        return {"status": st, "nist_pq_safe": nist, "cnsa2_compliant": cnsa, "note": note, "algorithm": name}
    if u in CLASSICAL_ASYMMETRIC or u.startswith(("RSA", "EC", "DH", "DSA")):
        note = "A quantum computer can break this public-key algorithm"
        status = QUANTUM_VULNERABLE
        cnsa1 = False
        if u.startswith("RSA") or u in ("DH",):
            if key_size and key_size < 2048:
                status, note = CLASSICALLY_BROKEN, f"{name}-{key_size} is below 2048 bits, so it is classically weak"
            elif key_size and key_size >= 3072:
                cnsa1 = True
        elif u == "DSA":
            if not key_size or key_size < 2048:
                status, note = CLASSICALLY_BROKEN, "FIPS 186-5 withdraws DSA for signature generation"
        elif curve_n in CURVE_BITS and CURVE_BITS[curve_n] < 224:
            status, note = CLASSICALLY_BROKEN, f"{curve_n} is below the 224-bit security floor"
        if u in ("ECDH", "ECDSA") and curve_n in CNSA1_CURVES:
            cnsa1 = True
        flag = nsa_flag(name, curve_n) if status == QUANTUM_VULNERABLE else None
        if u in ("BN254", "BN256"):
            note = ("BN254 pairing curve with about 100-bit classical security after exTNFS (Go's x/crypto/bn256 is "
                    "deprecated as weakened). A quantum computer can break it. NSA PP-26-4956 names pairing-based "
                    "cryptography")
        elif u == "BBS":
            note = ("BBS signatures (BLS12-381 pairing). A quantum computer can forge credentials, but the privacy of "
                    "proofs already shown holds (RFC 9958 section 4). NSA PP-26-4956 names pairing-based cryptography")
        elif u in PAIRING_ALGS:
            note = ("Pairing-based curve. A quantum computer can break it. NSA PP-26-4956 names pairing-based "
                    "cryptography")
        return {"status": status, "nist_pq_safe": False, "cnsa2_compliant": False, "note": note,
                "algorithm": name, "cnsa1_interim_ok": cnsa1, "nsa_flagged": flag}
    return {"status": UNKNOWN, "nist_pq_safe": False, "cnsa2_compliant": False,
            "note": "Algorithm not recognized. Inspect it manually", "algorithm": name}


def is_risk(status: str, nist_pq_safe: bool, cnsa2_compliant: bool, profile: str) -> bool:
    """Does this finding require remediation under the chosen profile?"""
    if status in (PQ_SAFE, INFO):
        return False
    if profile == "cnsa2":
        return not cnsa2_compliant
    # nist / eo14412: NIST-standard PQ algorithms and AES-128/SHA-256 are acceptable
    if status in (PQ_NONCOMPLIANT, WEAK_SYMMETRIC) and nist_pq_safe:
        return False
    return True


TLS_GROUP_RE = re.compile(
    r"(SecP384r1MLKEM1024|SecP256r1MLKEM768|X25519MLKEM768|MLKEM1024|MLKEM768|MLKEM512|"
    r"X25519Kyber768Draft00|x25519_kyber768|p384_mlkem1024|p256_mlkem768|x25519_mlkem768)", re.I)

_GROUP_NORMAL = {
    "p384_mlkem1024": "SecP384r1MLKEM1024", "p256_mlkem768": "SecP256r1MLKEM768",
    "x25519_mlkem768": "X25519MLKEM768", "x25519_kyber768": "X25519Kyber768Draft00",
}


def classify_group_list(value: str) -> Dict[str, object]:
    """Classify a TLS groups/curves list such as 'X25519MLKEM768:X25519:secp384r1'."""
    found = [_GROUP_NORMAL.get(m.lower(), m) for m in TLS_GROUP_RE.findall(value or "")]
    canon = {g.upper(): g for g in found}
    if "SECP384R1MLKEM1024" in canon or "MLKEM1024" in canon:
        return {"status": PQ_SAFE, "nist_pq_safe": True, "cnsa2_compliant": True, "groups": found,
                "note": "Offers a post-quantum group with CNSA 2.0 parameters"}
    if any(k in canon for k in ("X25519MLKEM768", "SECP256R1MLKEM768", "MLKEM768", "MLKEM512")):
        return {"status": PQ_NONCOMPLIANT, "nist_pq_safe": True, "cnsa2_compliant": False, "groups": found,
                "note": "Offers a post-quantum hybrid, but not ML-KEM-1024 (CNSA 2.0 needs SecP384r1MLKEM1024 or "
                        "MLKEM1024)"}
    if "X25519KYBER768DRAFT00" in canon:
        return {"status": PQ_PRESTANDARD, "nist_pq_safe": False, "cnsa2_compliant": False, "groups": found,
                "note": "Offers only a pre-standard Kyber draft group"}
    return {"status": QUANTUM_VULNERABLE, "nist_pq_safe": False, "cnsa2_compliant": False, "groups": [],
            "note": "Only classical (EC)DH groups (harvest-now-decrypt-later exposure)",
            "nsa_flagged": nsa_flag_groups(value)}
