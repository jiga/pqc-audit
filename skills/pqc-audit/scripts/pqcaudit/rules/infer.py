"""Turn a matched API name / literal into (algorithm, primitive, function)."""
from __future__ import annotations

import re
from typing import Optional, Tuple

Triple = Tuple[str, str, str]

_PQ = [
    (re.compile(r"secp384r1[-_]?mlkem[-_]?1024|p384[-_]mlkem1024"), ("SecP384r1MLKEM1024", "kem", "key-establishment")),
    (re.compile(r"secp256r1[-_]?mlkem[-_]?768|p256[-_]mlkem768"), ("SecP256r1MLKEM768", "kem", "key-establishment")),
    (re.compile(r"x25519[-_]?mlkem[-_]?768"), ("X25519MLKEM768", "kem", "key-establishment")),
    (re.compile(r"mlkem768x25519"), ("mlkem768x25519-sha256", "kem", "key-establishment")),
    (re.compile(r"mlkem768nistp256"), ("mlkem768nistp256-sha256", "kem", "key-establishment")),
    (re.compile(r"mlkem1024nistp384"), ("mlkem1024nistp384-sha384", "kem", "key-establishment")),
    (re.compile(r"x[-_]?wing"), ("X-Wing", "kem", "key-establishment")),
    (re.compile(r"x25519[-_]?kyber768"), ("X25519Kyber768Draft00", "kem", "key-establishment")),
    (re.compile(r"sntrup761"), ("sntrup761x25519-sha512", "kem", "key-establishment")),
    (re.compile(r"ml[-_]?kem[-_]?(512|768|1024)"), None),
    (re.compile(r"ml[-_]?kem"), ("ML-KEM", "kem", "key-establishment")),
    (re.compile(r"ml[-_]?dsa[-_]?(44|65|87)"), None),
    (re.compile(r"ml[-_]?dsa"), ("ML-DSA", "signature", "authentication")),
    (re.compile(r"slh[-_]?dsa"), ("SLH-DSA", "signature", "authentication")),
    (re.compile(r"xmss[-_]?mt|xmssmt"), ("XMSS^MT", "signature", "code-signing")),
    (re.compile(r"xmss"), ("XMSS", "signature", "code-signing")),
    (re.compile(r"\bhss\b|hss[-_]?lms"), ("HSS", "signature", "code-signing")),
    (re.compile(r"\blms\b|lms[-_]?sha256|lmots"), ("LMS", "signature", "code-signing")),
    (re.compile(r"kyber"), ("Kyber", "kem", "key-establishment")),
    (re.compile(r"dilithium"), ("Dilithium", "signature", "authentication")),
    (re.compile(r"sphincs"), ("SPHINCS+", "signature", "authentication")),
    (re.compile(r"falcon"), ("Falcon", "signature", "authentication")),
    (re.compile(r"fn[-_]?dsa"), ("FN-DSA", "signature", "authentication")),
]

_CLASSICAL = [
    (re.compile(r"x448"), ("X448", "key-agreement", "key-establishment")),
    (re.compile(r"ed25519|ed448|eddsa|signingkey|25519\.?signing|crypto_sign|^sign$|nacl\.sign"),
     ("EdDSA", "signature", "authentication")),
    (re.compile(r"x25519|curve25519|\bxdh\b|scalarmult|crypto_box|crypto_kx|\bbox\b|\bkx\b"),
     ("X25519", "key-agreement", "key-establishment")),
    (re.compile(r"ecdh|ecmqv|keyagreement|ecdhe|shared_secret"), ("ECDH", "key-agreement", "key-establishment")),
    (re.compile(r"ecdsa|ecsecprimerandom|\bec\b|\becc\b|^ecc_|\becp\b|\bes(256|384|512|256k)\b|nistp|\bnist\b|secp|prime256|"
                r"p256|p384|p521|k256|\bp-?(256|384|521)\b|_ec_|eckey|ec_key|ec::"),
     ("ECDSA", "signature", "authentication")),
    (re.compile(r"oaep|publicencrypt|privatedecrypt|public_encrypt|private_decrypt|pkcs1_?v1_?5_?encrypt|rsaes|"
                r"encryptpkcs1|pkcs1_(?:en|de)crypt"),
     ("RSA", "pke", "key-establishment")),
    (re.compile(r"rsa|\b(rs|ps)(256|384|512)\b|pkcs1"), ("RSA", "signature", "authentication")),
    (re.compile(r"\bdsa\b|\bdss\b|dsawith|withdsa|dsa_|_dsa|dsa::"), ("DSA", "signature", "authentication")),
    (re.compile(r"\bdh\b|\bdhx\b|diffie|\bdhm\b|dh_|_dh\b|^dh|dh::|ffdh"),
     ("DH", "key-agreement", "key-establishment")),
]

_HASH = [
    (re.compile(r"md5"), ("MD5", "hash", "integrity")),
    (re.compile(r"md4"), ("MD4", "hash", "integrity")),
    (re.compile(r"sha-?1\b|\bsha1|sha$|\bsha\b(?!-?\d)"), ("SHA-1", "hash", "integrity")),     # not SHA-256
    (re.compile(r"des[-_]?ede|3des|tripledes|\bdes3\b"), ("3DES", "symmetric", "data-at-rest")),
    (re.compile(r"\bdes\b|des_|_des\b"), ("DES", "symmetric", "data-at-rest")),
    (re.compile(r"rc4|arcfour"), ("RC4", "symmetric", "transport")),
    (re.compile(r"rc2"), ("RC2", "symmetric", "data-at-rest")),
    (re.compile(r"\bbf\b|blowfish"), ("Blowfish", "symmetric", "data-at-rest")),
]

# symmetric ciphers and hashes that are not broken (asset rows such as "AES-128-GCM"); classify() gives the status
_SYMMETRIC = [
    (re.compile(r"(?<![a-z0-9])aes[-_]?(128|192|256)(?!\d)"), "AES-{}"),
    (re.compile(r"(?<![a-z0-9])aes(?![a-z0-9])"), "AES"),
    (re.compile(r"(?<![a-z0-9])chacha20"), "ChaCha20-Poly1305"),
    (re.compile(r"camellia"), "Camellia"),
    (re.compile(r"(?<![a-z0-9])sha-?(224|256|384|512)(?!\d)"), "SHA-{}"),
    (re.compile(r"(?<![a-z0-9])sha3-?(256|384|512)(?!\d)"), "SHA3-{}"),
]

_PROTO = [
    (re.compile(r"sslv?2"), "SSLv2"),
    (re.compile(r"sslv?3|ssl3|ssl30|^ssl$|ksslprotocol3"), "SSLv3"),
    (re.compile(r"ktlsprotocol1$"), "TLS1.0"),
    (re.compile(r"tls(?:v)?1[._]?1|tls11|tls_1_1|tls1_1"), "TLS1.1"),
    (re.compile(r"tls(?:v)?1[._]?2|tls12|tls_1_2|tls1_2"), "TLS1.2"),
    (re.compile(r"tls(?:v)?1[._]?3|tls13|tls_1_3|tls1_3"), "TLS1.3"),
    (re.compile(r"tls(?:v)?1[._]?0|tls10|tls_1_0|tls1_0|tlsv1$|^tls$|tls1_version|^tlsv1\b|versiontls10"), "TLS1.0"),
]


def infer(label: str) -> Optional[Triple]:
    """Best-effort mapping of an API token / literal to an algorithm triple."""
    s = (label or "").lower()
    for rx, val in _PQ:
        m = rx.search(s)
        if m:
            if val is None:
                n = m.group(1)
                if "kem" in rx.pattern:
                    return (f"ML-KEM-{n}", "kem", "key-establishment")
                return (f"ML-DSA-{n}", "signature", "authentication")
            return val
    for rx, val in _CLASSICAL:
        if rx.search(s):
            return val
    for rx, val in _HASH:
        if rx.search(s):
            return val
    for rx, name in _SYMMETRIC:
        m = rx.search(s)
        if m:
            alg = name.format(*m.groups())
            return (alg, "hash", "integrity") if alg.startswith("SHA") else (alg, "symmetric", "data-at-rest")
    return None


def infer_protocol(label: str) -> Optional[str]:
    s = (label or "").lower().replace("version", "version")
    s = s.replace("ssl3_version", "ssl3").replace("tls1_version", "tls1_0").replace("tls1_1_version", "tls1_1") \
         .replace("tls1_2_version", "tls1_2").replace("tls1_3_version", "tls1_3")
    for rx, val in _PROTO:
        if rx.search(s):
            return val
    return None
