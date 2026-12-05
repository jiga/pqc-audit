"""Dependency / runtime catalogue.

Library entries: ecosystem -> {package-name-or-prefix: (algorithms, kind, note)}
  kind: classical | pq | prestandard | dual (classical + PQ capable)
Runtime minimums are the first versions that ship standard ML-KEM/ML-DSA (or hybrid TLS)
support. Entries marked verify=True should be re-checked against current vendor docs
before quoting them in a plan (the agent is instructed to do so).
"""
from __future__ import annotations

from typing import Dict, Tuple

LibInfo = Tuple[str, str, str]
# BIP-32 hierarchical-deterministic wallets: one seed derives every key, and an extended public key derives every
# non-hardened child (rules/code_rules.py ANY-BIP32-*, playbook hd-wallet)
BIP32 = "BIP-32 HD wallet keys (secp256k1, fixed by the protocol)"
WEBPUSH = "Web Push: RFC 8291 payload encryption (ECDH P-256) and RFC 8292 VAPID (ES256)"
# RFC 9958 section 4: a quantum computer breaks BBS authenticity (forged credentials), not the privacy of its proofs
BBS = "BBS selective-disclosure signatures (BLS12-381 pairing, named in NSA PP-26-4956)"

LIBS: Dict[str, Dict[str, LibInfo]] = {
    "npm": {
        "node-forge": ("RSA/ECDSA", "classical", "RSA/PKI toolkit"),
        "jsrsasign": ("RSA/ECDSA", "classical", "RSA/ECDSA/JWS toolkit"),
        "elliptic": ("ECDSA", "classical", "Elliptic-curve library"),
        "tweetnacl": ("X25519/EdDSA", "classical", "NaCl box/sign"),
        "@mattrglobal/bbs-signatures": ("BBS", "classical", BBS),
        "@digitalbazaar/bbs-signatures": ("BBS", "classical", BBS),
        "@digitalbazaar/bbs-2023-cryptosuite": ("BBS", "classical", BBS + ", W3C VC bbs-2023"),
        "libsodium-wrappers": ("X25519/EdDSA", "classical", "libsodium"),
        "sodium-native": ("X25519/EdDSA", "classical", "libsodium"),
        "@noble/curves": ("ECDSA/EdDSA", "classical", "Classical curves"),
        "@noble/ed25519": ("EdDSA", "classical", "Ed25519"),
        "@noble/secp256k1": ("ECDSA", "classical", "secp256k1"),
        "jsonwebtoken": ("RSA/ECDSA", "classical", "JWT (RS*/ES*/PS* when asymmetric)"),
        "jose": ("RSA/ECDSA", "classical", "JOSE and JWT"),
        "node-jose": ("RSA/ECDSA", "classical", "JOSE"),
        "node-rsa": ("RSA", "classical", "RSA"),
        "openpgp": ("RSA/ECDSA", "classical", "OpenPGP"),
        "ssh2": ("RSA/ECDSA", "classical", "SSH client/server"),
        "secp256k1": ("ECDSA", "classical", "secp256k1"),
        "ethers": ("ECDSA", "classical", "Ethereum (secp256k1 ECDSA, fixed by the protocol)"),
        "web3": ("ECDSA", "classical", "Ethereum (secp256k1 ECDSA, fixed by the protocol)"),
        "bitcoinjs-lib": ("ECDSA", "classical", "Bitcoin (secp256k1, fixed by the protocol)"),
        "@scure/bip32": ("ECDSA", "classical", BIP32), "bip32": ("ECDSA", "classical", BIP32),
        "hdkey": ("ECDSA", "classical", BIP32),
        "@noble/post-quantum": ("ML-KEM/ML-DSA/SLH-DSA", "pq", "FIPS 203/204/205 implementations"),
        "mlkem": ("ML-KEM", "pq", "ML-KEM implementation"),
        "crystals-kyber": ("Kyber", "prestandard", "Pre-standard Kyber. Migrate to ML-KEM"),
        "pqc-kyber": ("Kyber", "prestandard", "Pre-standard Kyber. Migrate to ML-KEM"),
        "web-push": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "pypi": {
        "cryptography": ("RSA/ECDSA", "dual",
                         "pyca/cryptography (check the post-quantum support of the installed version)"),
        "pycryptodome": ("RSA/ECDSA", "classical", "PyCryptodome"),
        "pycryptodomex": ("RSA/ECDSA", "classical", "PyCryptodome"),
        "rsa": ("RSA", "classical", "python-rsa"),
        "ecdsa": ("ECDSA", "classical", "python-ecdsa"),
        "pynacl": ("X25519/EdDSA", "classical", "PyNaCl"),
        "paramiko": ("RSA/ECDSA", "classical", "SSH"),
        "asyncssh": ("RSA/ECDSA", "classical", "SSH"),
        "pyjwt": ("RSA/ECDSA", "classical", "JWT"),
        "python-jose": ("RSA/ECDSA", "classical", "JOSE"),
        "jwcrypto": ("RSA/ECDSA", "classical", "JOSE"),
        "authlib": ("RSA/ECDSA", "classical", "OAuth/JOSE"),
        "pyopenssl": ("RSA/ECDSA", "classical", "OpenSSL bindings"),
        "m2crypto": ("RSA/ECDSA", "classical", "OpenSSL bindings"),
        "pgpy": ("RSA/ECDSA", "classical", "OpenPGP"),
        "coincurve": ("ECDSA", "classical", "secp256k1"),
        "eth-keys": ("ECDSA", "classical", "Ethereum keys"),
        "bip32": ("ECDSA", "classical", BIP32),
        # requirements files normalise "_" to "-", pyproject and lock files do not: both spellings
        "bip-utils": ("ECDSA/EdDSA", "classical", "BIP-32 and SLIP-10 HD wallet keys (secp256k1, Ed25519 and others)"),
        "bip_utils": ("ECDSA/EdDSA", "classical", "BIP-32 and SLIP-10 HD wallet keys (secp256k1, Ed25519 and others)"),
        "liboqs-python": ("ML-KEM/ML-DSA", "pq", "Open Quantum Safe (not FIPS-validated)"),
        "oqs": ("ML-KEM/ML-DSA", "pq", "Open Quantum Safe (not FIPS-validated)"),
        "pqcrypto": ("ML-KEM/ML-DSA", "pq", "PQClean bindings"),
        "kyber-py": ("Kyber", "prestandard", "Educational Kyber and ML-KEM implementation, not for production"),
        "dilithium-py": ("Dilithium", "prestandard",
                         "Educational Dilithium and ML-DSA implementation, not for production"),
        "py-ecc": ("BN254/BLS12-381", "classical", "Pairing curves (alt_bn128, BLS12-381), named in NSA PP-26-4956"),
        "py_ecc": ("BN254/BLS12-381", "classical", "Pairing curves (alt_bn128, BLS12-381), named in NSA PP-26-4956"),
        "pywebpush": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "go": {
        "golang.org/x/crypto": ("RSA/ECDSA/X25519", "classical", "x/crypto (ssh, curve25519, ...)"),
        "github.com/golang-jwt/jwt": ("RSA/ECDSA", "classical", "JWT"),
        "github.com/lestrrat-go/jwx": ("RSA/ECDSA", "classical", "JOSE"),
        "github.com/go-jose/go-jose": ("RSA/ECDSA", "classical", "JOSE"),
        "gopkg.in/square/go-jose": ("RSA/ECDSA", "classical", "JOSE"),
        "github.com/ethereum/go-ethereum": ("ECDSA", "classical", "Ethereum (secp256k1, fixed by the protocol)"),
        # btcd's hdkeychain is a package of the btcutil module, so go.mod never names it: ANY-BIP32-LIB sees the calls
        "github.com/tyler-smith/go-bip32": ("ECDSA", "classical", BIP32),
        "github.com/cloudflare/circl": ("ML-KEM/ML-DSA", "pq", "CIRCL post-quantum primitives"),
        "github.com/open-quantum-safe/liboqs-go": ("ML-KEM/ML-DSA", "pq", "Open Quantum Safe"),
        "filippo.io/mlkem768": ("ML-KEM-768", "pq", "ML-KEM-768 (from before the Go standard library had it). "
                                                    "CNSA 2.0 needs ML-KEM-1024"),
        "github.com/cloudflare/bn256": ("BN254", "classical", "BN254 pairing curve, named in NSA PP-26-4956"),
        "github.com/consensys/gnark-crypto": ("BN254/BLS12-381", "classical",
                                              "Pairing-friendly curves (BN254, BLS12-381), named in NSA PP-26-4956"),
        "github.com/supranational/blst": ("BLS12-381", "classical", "BLS12-381 pairing, named in NSA PP-26-4956"),
        "github.com/SherClockHolmes/webpush-go": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "maven": {
        "org.bouncycastle": ("RSA/ECDSA", "dual", "BouncyCastle (classical and PQC providers)"),
        "io.jsonwebtoken": ("RSA/ECDSA", "classical", "JJWT"),
        "com.nimbusds:nimbus-jose-jwt": ("RSA/ECDSA", "classical", "Nimbus JOSE"),
        "com.auth0:java-jwt": ("RSA/ECDSA", "classical", "Auth0 java-jwt"),
        "org.apache.sshd": ("RSA/ECDSA", "classical", "Apache MINA SSHD"),
        "com.jcraft:jsch": ("RSA/ECDSA", "classical", "JSch (unmaintained)"),
        "com.github.mwiede:jsch": ("RSA/ECDSA", "classical", "JSch fork"),
        "org.web3j": ("ECDSA", "classical", "Ethereum (secp256k1, fixed by the protocol)"),
        "org.openquantumsafe": ("ML-KEM/ML-DSA", "pq", "liboqs-java"),
        "nl.martijndwars:web-push": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "cargo": {
        "rsa": ("RSA", "classical", "RustCrypto RSA"),
        "p256": ("ECDSA", "classical", "RustCrypto P-256"), "p384": ("ECDSA", "classical", "RustCrypto P-384"),
        "p521": ("ECDSA", "classical", "RustCrypto P-521"), "k256": ("ECDSA", "classical", "RustCrypto secp256k1"),
        "ed25519-dalek": ("EdDSA", "classical", "Ed25519"), "x25519-dalek": ("X25519", "classical", "X25519"),
        "curve25519-dalek": ("X25519/EdDSA", "classical",
                             "Curve25519 and Ristretto255 groups (DH, signatures, zero-knowledge credentials)"),
        "hpke": ("X25519/ECDH", "classical",
                 "rust-hpke with classical DHKEM suites. Check the version for post-quantum KEMs"),
        "ring": ("RSA/ECDSA/X25519", "classical", "ring"),
        "openssl": ("RSA/ECDSA", "dual", "rust-openssl (post-quantum support depends on the linked OpenSSL >= 3.5)"),
        "jsonwebtoken": ("RSA/ECDSA", "classical", "JWT"),
        "josekit": ("RSA/ECDSA", "classical", "JOSE"),
        "secp256k1": ("ECDSA", "classical", "secp256k1"),
        "bip32": ("ECDSA", "classical", BIP32),
        "ml-kem": ("ML-KEM", "pq", "RustCrypto ML-KEM"), "ml-dsa": ("ML-DSA", "pq", "RustCrypto ML-DSA"),
        "slh-dsa": ("SLH-DSA", "pq", "RustCrypto SLH-DSA"),
        "pqcrypto": ("ML-KEM/ML-DSA", "pq", "PQClean bindings"), "oqs": ("ML-KEM/ML-DSA", "pq", "liboqs bindings"),
        "aws-lc-rs": ("ML-KEM/RSA/ECDSA", "dual", "AWS-LC (ML-KEM capable)"),
        "rustls-post-quantum": ("X25519MLKEM768", "pq", "rustls post-quantum key exchange"),
        "pqc_kyber": ("Kyber", "prestandard", "Pre-standard Kyber"),
        "bls12_381": ("BLS12-381", "classical", "BLS12-381 pairing (zkcrypto), named in NSA PP-26-4956"),
        "blst": ("BLS12-381", "classical", "BLS12-381 pairing (supranational), named in NSA PP-26-4956"),
        "zkryptium": ("BBS", "classical", BBS + ", also blind and CL signatures"),
        "ark-bn254": ("BN254", "classical", "BN254 pairing (arkworks), named in NSA PP-26-4956"),
        "ark-bls12-381": ("BLS12-381", "classical", "BLS12-381 pairing (arkworks), named in NSA PP-26-4956"),
    },
    "gem": {
        "openssl": ("RSA/ECDSA", "dual", "Ruby OpenSSL (post-quantum support depends on the linked OpenSSL >= 3.5)"),
        "jwt": ("RSA/ECDSA", "classical", "ruby-jwt"), "json-jwt": ("RSA/ECDSA", "classical", "json-jwt"),
        "rbnacl": ("X25519/EdDSA", "classical", "RbNaCl"), "ed25519": ("EdDSA", "classical", "Ed25519"),
        "net-ssh": ("RSA/ECDSA", "classical", "Net::SSH"),
        "webpush": ("ECDH/ECDSA", "classical", WEBPUSH), "web-push": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "composer": {
        "phpseclib/phpseclib": ("RSA/ECDSA", "classical", "phpseclib"),
        "firebase/php-jwt": ("RSA/ECDSA", "classical", "php-jwt"),
        "lcobucci/jwt": ("RSA/ECDSA", "classical", "lcobucci/jwt"),
        "paragonie/sodium_compat": ("X25519/EdDSA", "classical", "sodium_compat"),
        "web-token/jwt-framework": ("RSA/ECDSA", "classical", "JWT framework"),
        "minishlink/web-push": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "nuget": {
        "BouncyCastle.Cryptography": ("RSA/ECDSA", "dual", "BouncyCastle .NET (classical and PQC)"),
        "Portable.BouncyCastle": ("RSA/ECDSA", "classical", "Old BouncyCastle port"),
        "System.IdentityModel.Tokens.Jwt": ("RSA/ECDSA", "classical", "JWT"),
        "Microsoft.IdentityModel.Tokens": ("RSA/ECDSA", "classical", "JWT/JOSE"),
        "jose-jwt": ("RSA/ECDSA", "classical", "JOSE"),
        "SSH.NET": ("RSA/ECDSA", "classical", "SSH"),
        "NSec.Cryptography": ("X25519/EdDSA", "classical", "libsodium .NET"),
        "WebPush": ("ECDH/ECDSA", "classical", WEBPUSH),
    },
    "swift": {
        "swift-crypto": ("P256/Curve25519", "dual", "swift-crypto (check that MLKEM and MLDSA are available)"),
        "OpenSSL-Universal": ("RSA/ECDSA", "dual", "OpenSSL build (post-quantum needs >= 3.5)"),
    },
}

# Runtimes: name -> (minimum version tuple for native PQ, note, verify)
RUNTIME_PQ_MIN = {
    "go": ((1, 24), "Go 1.24 adds crypto/mlkem and enables X25519MLKEM768 by default in crypto/tls", False),
    "java": ((24,), "JDK 24 adds ML-KEM (JEP 496) and ML-DSA (JEP 497) to the JCA", False),
    "dotnet": ((10,), ".NET 10 adds the MLKem, MLDsa and SlhDsa APIs (the platform cryptography must also support "
                      "them)", True),
    "node": ((24,), "The Node.js 24 line ships OpenSSL 3.5 (ML-KEM, ML-DSA, hybrid TLS groups). Check the exact minor "
                    "version", True),
    "openssl": ((3, 5), "OpenSSL 3.5 adds ML-KEM, ML-DSA, SLH-DSA and hybrid TLS groups (X25519MLKEM768 is the "
                        "default)", False),
    "python": ((0,), "CPython has no post-quantum primitives. Post-quantum TLS support comes from the linked OpenSSL "
                     ">= 3.5", True),
}

# Docker base image -> approximate bundled OpenSSL (major, minor). Approximate: verify in-image.
BASE_IMAGE_OPENSSL = [
    (r"debian:(?:buster|10)", (1, 1)), (r"debian:(?:bullseye|11)", (1, 1)), (r"debian:(?:bookworm|12)", (3, 0)),
    (r"debian:(?:trixie|13)", (3, 5)),
    (r"ubuntu:(?:16\.04|18\.04|20\.04|xenial|bionic|focal)", (1, 1)), (r"ubuntu:(?:22\.04|jammy)", (3, 0)),
    (r"ubuntu:(?:24\.04|noble)", (3, 0)),
    (r"alpine:3\.(?:1[0-9]|20|21)\b", (3, 3)), (r"alpine:3\.(?:2[2-9])\b", (3, 5)),
    (r"(?:redhat/)?ubi8|rockylinux:8|almalinux:8|centos:[78]|rhel8", (1, 1)),
    (r"(?:redhat/)?ubi9|rockylinux:9|almalinux:9|rhel9", (3, 0)),
    (r"(?:redhat/)?ubi10|rhel10|almalinux:10", (3, 5)),
    (r"amazonlinux:2\b|amazonlinux:2-", (1, 0)), (r"amazonlinux:2023", (3, 0)),
    (r"-bullseye|-buster", (1, 1)), (r"-bookworm", (3, 0)), (r"-trixie", (3, 5)),
    (r"-alpine3\.(?:1[0-9]|20|21)\b", (3, 3)), (r"-alpine3\.(?:2[2-9])\b", (3, 5)),
]
