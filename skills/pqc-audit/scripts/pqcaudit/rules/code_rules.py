"""Source-code detection rules.

Each rule is a regex over a single line (or the whole file when whole_file=True).
`algorithm="@"` means: infer from the named group `alg` (or `curve`), else from the
matched text, via rules/infer.py.  `kind` controls post-processing:
  algo      -> asymmetric / hash / cipher usage
  protocol  -> TLS/SSL version literal (group `alg` holds the version token)
  groups    -> TLS key-exchange group list (group `groups`) classified as PQ or not
  positive  -> PQ algorithm usage (readiness signal; may still be non-CNSA)
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Pattern, Tuple

LANG_EXT: Dict[str, Tuple[str, ...]] = {
    "python": (".py", ".pyi", ".pyx"),
    "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"),
    "java": (".java", ".kt", ".kts", ".scala", ".groovy", ".clj"),
    "go": (".go",),
    "c": (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".m", ".mm", ".ino"),
    "csharp": (".cs", ".vb", ".fs"),
    "rust": (".rs",),
    "ruby": (".rb", ".rake", ".gemspec"),
    "php": (".php", ".phtml"),
    "swift": (".swift", ".m", ".mm"),
    "elixir": (".ex", ".exs", ".erl"),
    "dart": (".dart",),
}
EXT_LANGS: Dict[str, List[str]] = {}
for _lang, _exts in LANG_EXT.items():
    for _e in _exts:
        EXT_LANGS.setdefault(_e, []).append(_lang)

HASH_COMMENT = {"python", "ruby", "elixir"}
SLASH_COMMENT = {"javascript", "java", "go", "c", "csharp", "rust", "php", "swift", "dart"}

ANY = tuple(LANG_EXT)
PY, JS, JAVA, GO, C, CS, RS, RB, PHP, SWIFT = ("python",), ("javascript",), ("java",), ("go",), ("c",), \
    ("csharp",), ("rust",), ("ruby",), ("php",), ("swift",)


@dataclass(frozen=True)
class CodeRule:
    id: str
    langs: Tuple[str, ...]
    rx: Pattern
    title: str
    algorithm: str = "@"
    primitive: Optional[str] = None
    function: Optional[str] = None
    remediation: Optional[str] = None
    fix_type: str = "code"
    confidence: str = "high"
    guard: Optional[Pattern] = None
    line_guard: Optional[Pattern] = None
    kind: str = "algo"
    whole_file: bool = False
    nsa_action: int = 5
    curve: Optional[str] = None  # fixed by the protocol when the line never names it (Web Push is always P-256)
    # key exchange whose session key the protocol also derives from a secret that someone recording the traffic does
    # not hold: what that secret is and who holds it. Breaking the key exchange alone then reads nothing, so the
    # finding is not harvest-now-decrypt-later exposed (risk.py). Only for secrets the protocol always requires.
    hndl_also_needs: Optional[str] = None


def R(rid: str, langs, pattern: str, title: str, guard: Optional[str] = None,
      line_guard: Optional[str] = None, **kw) -> CodeRule:
    """Build a rule. Use inline flags such as (?i) in the pattern when needed."""
    return CodeRule(
        id=rid, langs=tuple(langs), rx=re.compile(pattern), title=title,
        guard=re.compile(guard, re.M) if guard else None,
        line_guard=re.compile(line_guard) if line_guard else None, **kw)


KEX: Dict[str, Any] = dict(primitive="key-agreement", function="key-establishment")
PKE: Dict[str, Any] = dict(primitive="pke", function="key-establishment")
# libsodium/NaCl in a file: a header, or a self-declared NaCl function (OpenSSH kexc25519.c declares
# crypto_scalarmult_curve25519 itself and includes neither)
_NACL = r"sodium\.h|crypto_api\.h|tweetnacl\.h|\bcrypto_scalarmult_curve25519\b|\bcrypto_sign_ed25519\w*\b"
_DHKEM = r"(?:DhKem|Dhkem|DHKEM|dhkem)"  # HPKE KEM names; case-sensitive so "dhp256x" is not one
SIG: Dict[str, Any] = dict(primitive="signature", function="authentication")
PROTO: Dict[str, Any] = dict(kind="protocol", primitive="protocol", function="transport", remediation="legacy-tls", fix_type="code",
             nsa_action=2)
TLS12: Dict[str, Any] = dict(kind="protocol", primitive="protocol", function="transport", remediation="tls-code",
                             nsa_action=2, confidence="medium")
GROUPS: Dict[str, Any] = dict(kind="groups", primitive="key-agreement", function="key-establishment",
                              remediation="tls-code", nsa_action=2)
HASH: Dict[str, Any] = dict(primitive="hash", function="integrity", remediation="weak-hash", confidence="medium")
CIPHER: Dict[str, Any] = dict(primitive="symmetric", function="data-at-rest", remediation="weak-cipher")
# OpenSSL-style cipher names (Node, Ruby, PHP): des-ede3-cbc, des-cbc, rc4, rc2-cbc, bf-cbc, des3, blowfish
_OSSL_WEAK_CIPHER = r"(?P<alg>(?i:des(?:-ede3?)?|des3|rc4|rc2|bf|blowfish)(?:-[\w-]+)?)"
# RFC 8291 §2.1, §3.2-3.4 (checked 2026-12-03): PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)
_WEBPUSH_AUTH = ("the subscription's 16-byte auth secret, which RFC 8291 section 3.3 mixes into the content key "
                 "(PRK_key = HMAC-SHA-256(auth_secret, ecdh_secret)). The user agent generates it and gives it only "
                 "to the application server over a confidential channel. The push service never sees it")

# BIP-32 (HD wallets). A hardened path level is marked ' (escaped in a single-quoted string), h or H.
_HARD = r"(?:\\?'|[hH])"
# Entry points of secp256k1 BIP-32 libraries, each read in the library's own source on 2026-12-04:
#   JS      @scure/bip32 and hdkey: HDKey.fromMasterSeed / fromExtendedKey; bitcoinjs bip32: BIP32Factory(ecc);
#           ethers v6 HDNodeWallet and v5 HDNode: fromSeed / fromPhrase / fromMnemonic / fromExtendedKey
#   Python  python-bip32: BIP32.from_seed / from_xpub / from_xpriv; bip_utils: Bip32Slip10Secp256k1 (not its
#           Bip44/49/84/86 classes, whose coin argument picks the curve)
#   Go      btcd hdkeychain (btcutil and btcutil/v2): NewMaster / NewKeyFromString; go-bip32 (pkg.go.dev)
#   Rust    rust-bitcoin: Xpriv::new_master, Xpub::from_priv (from_xpriv on master), FromStr; ExtendedPrivKey /
#           ExtendedPubKey are the names before 0.31. bip32 crate: XPrv::new / derive_from_path
#   Java    bitcoinj: HDKeyDerivation, DeterministicKey.deserializeB58; web3j: Bip32ECKeyPair
#   C#      NBitcoin: ExtKey / ExtPubKey Parse, CreateFromSeed, the constructors (with their Bitcoin* wrappers:
#           new BitcoinExtPubKey(text, network)) and Mnemonic.DeriveExtKey; NBXplorer:
#           DerivationStrategyFactory.Parse(xpub scheme). Read at their call sites in BTCPay Server
_BIP32_CALLS = (
    r"\bHDKey\.(?:fromMasterSeed|fromExtendedKey)\s*\(|\bBIP32Factory\s*\(|"
    r"\bHDNode(?:Wallet)?\.from(?:Seed|Phrase|Mnemonic|ExtendedKey)\s*\(|"
    r"\bBIP32\.from_(?:seed|xpub|xpriv)\s*\(|\bBip32Slip10Secp256k1\.From(?:Seed|ExtendedKey)\s*\(|"
    r"\bhdkeychain\.(?:NewMaster|NewKeyFromString)\s*\(|\bbip32\.(?:NewMasterKey|B58Deserialize)\s*\(|"
    r"\b(?:Xpriv|ExtendedPrivKey)::new_master\s*\(|\b(?:Xpub|ExtendedPubKey)::from_x?priv\s*\(|"
    r"\b(?:Xpub|Xpriv|ExtendedPubKey|ExtendedPrivKey)::from_str\s*\(|\bXPrv::(?:new|derive_from_path)\s*\(|"
    r"\bHDKeyDerivation\.(?:createMasterPrivateKey|deriveChildKey)\s*\(|\bDeterministicKey\.deserializeB58\s*\(|"
    r"\bBip32ECKeyPair\.(?:generateKeyPair|deriveKeyPair)\s*\(|"
    r"\bExt(?:Pub)?Key\.Parse\s*\(|\bExtKey\.CreateFromSeed\s*\(|\bnew\s+(?:Bitcoin)?Ext(?:Pub)?Key\s*\(|"
    r"\.DeriveExtKey\s*\(|\bDerivationStrategyFactory\.Parse\s*\(")
# File guard. HDKey, BIP32, bip32. and XPrv are names that libraries for other curves use too (SLIP-10 Ed25519
# packages export HDKey.fromMasterSeed; the ed25519-bip32 crate exports XPrv), so those count only in a file that
# names the secp256k1 library. The second line lists the entry points whose names are their library's own.
_BIP32_LIBS = (r"@scure/bip32|[\"']hdkey[\"']|[\"']bip32[\"']|^[ \t]*(?:from|import)\s+bip32\b|go-bip32\"|\bbip32::|"
               r"\bHDNode(?:Wallet)?\.from|\bBip32Slip10Secp256k1\.|\bhdkeychain\.New|\bHDKeyDerivation\.|"
               r"\bDeterministicKey\.|\bBip32ECKeyPair\.|\bExt(?:Pub)?Key\.|\bnew\s+(?:Bitcoin)?Ext(?:Pub)?Key\b|"
               r"\.DeriveExtKey\b|\bDerivationStrategyFactory\.|\b(?:Xpriv|Xpub|ExtendedPrivKey|ExtendedPubKey)::")

CODE_RULES: List[CodeRule] = [
    # ------------------------------------------------------------------ Python
    R("PY-RSA-KEYGEN", PY, r"\brsa\.generate_private_key\s*\(", "RSA key generation (pyca/cryptography)", algorithm="RSA", **SIG),
    R("PY-RSA-PYCRYPTODOME", PY, r"\bRSA\.(?:generate|import_key|importKey|construct)\s*\(", "RSA key (PyCryptodome)",
      algorithm="RSA", guard=r"^[ \t]*(?:from|import)\s+Crypto(?:dome)?\b", **SIG),
    R("PY-RSA-ENCRYPT", PY, r"\b(?:padding\.OAEP|PKCS1_OAEP|PKCS1_v1_5\.new)\b", "RSA encryption / key transport",
      algorithm="RSA", **PKE),
    R("PY-RSA-PKG", PY, r"\brsa\.(?:newkeys|encrypt|sign|PrivateKey)\b", "RSA (python-rsa)", algorithm="RSA",
      guard=r"^[ \t]*(?:import\s+rsa\b|from\s+rsa\b)", **SIG),
    R("PY-EC-KEYGEN", PY, r"\bec\.generate_private_key\s*\(\s*(?:curve\s*=\s*)?(?:ec\.)?(?P<curve>SECP\d+[RK]1|BrainpoolP\d+R1)?",
      "EC key generation (pyca/cryptography)", algorithm="ECDSA", **SIG),
    R("PY-ECDSA-SIGN", PY, r"\bec\.ECDSA\s*\(", "ECDSA signature (pyca/cryptography)", algorithm="ECDSA", **SIG),
    R("PY-ECDH", PY, r"\bec\.ECDH\s*\(\s*\)", "ECDH key agreement (pyca/cryptography)", algorithm="ECDH", **KEX),
    R("PY-ECC-PYCRYPTODOME", PY, r"\bECC\.(?:generate|import_key|construct)\s*\(", "ECC key (PyCryptodome)",
      algorithm="ECDSA", guard=r"^[ \t]*(?:from|import)\s+Crypto(?:dome)?\b", **SIG),
    R("PY-PAIRING-BN254", PY, r"\bpy_ecc\.(?:optimized_)?bn128\b|\bfrom\s+py_ecc\s+import\s+(?:optimized_)?bn128\b",
      "BN254 (alt_bn128) pairing curve (py_ecc)", algorithm="BN254", confidence="medium", **SIG),
    R("PY-PAIRING-BLS12", PY, r"\bpy_ecc\.(?:optimized_)?bls12_381\b|\bpy_ecc\.bls\b|"
      r"\bfrom\s+py_ecc\s+import\s+(?:optimized_)?bls12_381\b", "BLS12-381 pairing curve (py_ecc)",
      algorithm="BLS12-381", confidence="medium", **SIG),
    R("PY-ELGAMAL", PY, r"\bCrypto\.PublicKey\.ElGamal\b|\bfrom\s+Crypto\.PublicKey\s+import\b[^#\n]*\bElGamal\b",
      "ElGamal key (PyCryptodome)", algorithm="ElGamal", remediation="kex-code", **PKE),
    R("PY-ECDSA-PKG", PY, r"\bSigningKey\.(?:generate|from_pem|from_string)\s*\(\s*(?:curve\s*=\s*)?(?P<curve>NIST\d+p|SECP256k1)?",
      "ECDSA (python-ecdsa)", algorithm="ECDSA", guard=r"^[ \t]*(?:import\s+ecdsa|from\s+ecdsa\b)", **SIG),
    # PyNaCl: `nacl.signing.SigningKey`, or the import (`from nacl.signing import SigningKey`, `from nacl import signing`)
    R("PY-EDDSA", PY, r"\b(?:Ed25519|Ed448)Private[Kk]ey\b|\bnacl\.signing\b|\bfrom[ \t]+nacl[ \t]+import\b[^#\n]*\bsigning\b",
      "EdDSA signing key", algorithm="EdDSA", **SIG),
    R("PY-X25519", PY, r"\b(?:X25519|X448)Private[Kk]ey\b|\bnacl\.public\b|\bfrom[ \t]+nacl[ \t]+import\b[^#\n]*\bpublic\b",
      "X25519/X448 key agreement", algorithm="X25519", **KEX),
    R("PY-DH", PY, r"\bdh\.generate_parameters\s*\(|\bDHParameterNumbers\b", "Finite-field Diffie-Hellman",
      algorithm="DH", **KEX),
    R("PY-DSA", PY, r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\(", "DSA key generation", algorithm="DSA", **SIG),
    R("PY-PARAMIKO-KEY", PY, r"\bparamiko\.(?P<alg>RSA|ECDSA|Ed25519|DSS)Key\b", "SSH key handling (paramiko)",
      remediation="ssh-keys", **SIG),
    R("PY-TLS-LEGACY", PY, r"\b(?:ssl\.PROTOCOL_|TLSVersion\.)(?P<alg>SSLv2|SSLv3|TLSv1_1|TLSv1)\b",
      "Legacy SSL/TLS protocol version", **PROTO),
    R("PY-TLS12-ONLY", PY, r"\bmaximum_version\s*=\s*(?:ssl\.)?TLSVersion\.(?P<alg>TLSv1_2)\b|\bssl\.PROTOCOL_(?P<alg2>TLSv1_2)\b",
      "TLS capped at 1.2 (no PQ key exchange possible)", algorithm="TLS1.2", **TLS12),
    # calls and references (hmac.new(k, m, hashlib.md5), digestmod=hashlib.sha1) and names (hashlib.new("md5"))
    R("PY-WEAK-HASH", PY, r"""\b(?:hashlib\.|hashes\.)(?P<alg>md5|sha1|MD5|SHA1)\b|"""
      r"""\b(?:hashlib\.new|hmac\.new|hmac\.digest)\s*\([^)]*?['"](?P<alg2>(?i:md5|sha1))['"]""",
      "Weak hash (MD5/SHA-1)", **HASH),
    R("PY-WEAK-CIPHER", PY, r"\b(?P<alg>DES3|DES|ARC4|ARC2|Blowfish)\.new\s*\(|\b(?:algorithms\.)?(?P<alg2>TripleDES|ARC4|Blowfish)\s*\(",
      "Weak symmetric cipher", guard=r"^[ \t]*(?:from|import)[ \t]+(?:Crypto(?:dome)?|cryptography)\b", **CIPHER),

    # -------------------------------------------------------------- JS / TS
    R("JS-KEYGEN", JS, r"""\bgenerateKeyPair(?:Sync)?\s*\(\s*['"](?P<alg>rsa|rsa-pss|dsa|ec|ed25519|ed448|x25519|x448|dh)['"]""",
      "Node.js crypto key-pair generation"),
    R("JS-ECDH", JS, r"\bcreateECDH\s*\(", "Node.js ECDH key agreement", algorithm="ECDH", **KEX),
    R("JS-DH", JS, r"\b(?:createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(", "Node.js Diffie-Hellman", algorithm="DH", **KEX),
    R("JS-RSA-ENCRYPT", JS, r"\b(?:publicEncrypt|privateDecrypt)\s*\(", "RSA public-key encryption", algorithm="RSA",
      confidence="medium", **PKE),
    R("JS-SIGN", JS, r"""\bcreate(?:Sign|Verify)\s*\(\s*['"](?P<alg>[^'"]+)['"]""", "Node.js signature (RSA/ECDSA key)",
      algorithm="RSA/ECDSA", confidence="medium", **SIG),
    R("JS-WEBCRYPTO", JS, r"""\bname\s*:\s*['"](?P<alg>RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519|Ed448|X448)['"]""",
      "WebCrypto asymmetric algorithm"),
    R("JS-FORGE", JS, r"\b(?:forge\.)?pki\.rsa\.(?:generateKeyPair|setPublicKey|setPrivateKey)\b|\bforge\.rsa\b",
      "node-forge RSA", algorithm="RSA", **SIG),
    R("JS-ELLIPTIC", JS, r"""\bnew\s+(?:EC|ec|EdDSA|eddsa)\s*\(\s*['"](?P<curve>secp256k1|p256|p384|p521|ed25519|curve25519)['"]""",
      "elliptic library curve"),
    # @noble/curves v2 groups the NIST curves in nist.js: the imported names on the line give the curve
    R("JS-NOBLE", JS, r"""@noble/(?:curves/(?:(?P<curve>secp256k1|p256|p384|p521|ed25519|ed448)|(?P<alg>nist))|ed25519|secp256k1)\b""",
      "@noble classical curve library", confidence="medium"),
    R("JS-PAIRING-BLS12", JS, r"""['"]@noble/curves/bls12-381(?:\.js)?['"]""", "BLS12-381 pairing curve (@noble/curves)",
      algorithm="BLS12-381", **SIG),
    R("JS-PAIRING-BN254", JS, r"""['"]@noble/curves/bn254(?:\.js)?['"]""", "BN254 pairing curve (@noble/curves)",
      algorithm="BN254", **SIG),
    R("JS-NACL-BOX", JS, r"\b(?:nacl\.box|sodium\.crypto_(?:box|kx|scalarmult)\w*)\b", "NaCl box / X25519",
      algorithm="X25519", **KEX),
    R("JS-NACL-SIGN", JS, r"\b(?:nacl\.sign|sodium\.crypto_sign\w*)\b", "NaCl sign / Ed25519", algorithm="EdDSA", **SIG),
    R("JS-JSRSASIGN", JS, r"\bKEYUTIL\.generateKeypair\s*\(|\bKJUR\.crypto\.(?:Signature|ECDSA)\b", "jsrsasign",
      algorithm="RSA/ECDSA", **SIG),
    R("JS-NODE-RSA", JS, r"\bnew\s+NodeRSA\s*\(", "node-rsa", algorithm="RSA", **SIG),
    R("JS-TLS-LEGACY", JS, r"""\b(?:minVersion|maxVersion)\s*:\s*['"](?P<alg>TLSv1(?:\.1)?)['"]""",
      "Legacy TLS version in Node.js TLS options", **PROTO),
    R("JS-TLS-METHOD", JS, r"""\bsecureProtocol\s*:\s*['"](?P<alg>SSLv3|TLSv1|TLSv1_1)_method['"]""",
      "Legacy TLS secureProtocol", **PROTO),
    R("JS-TLS12-ONLY", JS, r"""\bmaxVersion\s*:\s*['"](?P<alg>TLSv1\.2)['"]""", "TLS capped at 1.2", algorithm="TLS1.2", **TLS12),
    R("JS-TLS-GROUPS", JS, r"""\becdhCurve\s*:\s*['"](?P<groups>[^'"]+)['"]""", "TLS key-exchange groups (ecdhCurve)", **GROUPS),
    R("JS-WEAK-HASH", JS, r"""\bcreate(?:Hash|Hmac)\s*\(\s*['"](?P<alg>(?i:md5|sha1))['"]""", "Weak hash (MD5/SHA-1)", **HASH),
    R("JS-WEAK-CIPHER", JS, r"""\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*['"]""" + _OSSL_WEAK_CIPHER + r"""['"]""",
      "Weak symmetric cipher", **CIPHER),

    # ------------------------------------------------------------ Java / JVM
    R("JAVA-KPG", JAVA, r"""\bKeyPairGenerator\.getInstance\s*\(\s*"(?P<alg>RSA|RSASSA-PSS|EC|DSA|DH|DiffieHellman|Ed25519|Ed448|EdDSA|X25519|X448|XDH)\"""",
      "JCA KeyPairGenerator (classical)"),
    R("JAVA-KEYAGREE", JAVA, r"""\bKeyAgreement\.getInstance\s*\(\s*"(?P<alg>ECDH|DH|DiffieHellman|XDH|X25519|X448|ECMQV)\"""",
      "JCA KeyAgreement (classical)", **KEX),
    # JCA algorithm names are case-insensitive: SHA256WithRSA and sha256withrsa are the same algorithm
    R("JAVA-SIG", JAVA, r"""\bSignature\.getInstance\s*\(\s*"(?P<alg>(?i:\w*with(?:RSA|ECDSA|DSA|RSA/PSS|RSAandMGF1)\w*|Ed25519|Ed448|EdDSA|RSASSA-PSS))\"""",
      "JCA Signature (classical)", **SIG),
    R("JAVA-RSA-CIPHER", JAVA, r"""\bCipher\.getInstance\s*\(\s*"RSA""", "RSA encryption (JCA Cipher)", algorithm="RSA", **PKE),
    R("JAVA-ELGAMAL", JAVA, r"""\bnew\s+ElGamal(?:Engine|KeyPairGenerator)\s*\(|\b(?:Cipher|KeyPairGenerator)\.getInstance\s*\(\s*"ElGamal""",
      "ElGamal encryption (Bouncy Castle / JCA)", algorithm="ElGamal", remediation="kex-code", **PKE),
    R("JAVA-KEYFACTORY", JAVA, r"""\bKeyFactory\.getInstance\s*\(\s*"(?P<alg>RSA|EC|DSA|DH|Ed25519|EdDSA|X25519|XDH)\"""",
      "JCA KeyFactory (classical key import)", confidence="medium"),
    R("JAVA-ECGENSPEC", JAVA, r"""\bnew\s+ECGenParameterSpec\s*\(\s*"(?P<curve>[^"]+)\"""", "EC curve parameter spec",
      algorithm="ECDSA", **SIG),
    # getInstance("SSL") is a generic name: SunJSSE returns the same context as "TLS" (TLS 1.3/1.2), so it is not legacy
    R("JAVA-SSLCTX-LEGACY", JAVA, r"""\bSSLContext\.getInstance\s*\(\s*"(?P<alg>SSLv3|TLSv1|TLSv1\.1)\"""",
      "Legacy SSLContext protocol", **PROTO),
    R("JAVA-SSLCTX-TLS12", JAVA, r"""\bSSLContext\.getInstance\s*\(\s*"(?P<alg>TLSv1\.2)\"""", "SSLContext pinned to TLS 1.2",
      algorithm="TLS1.2", **TLS12),
    R("JAVA-ENABLED-PROTOCOLS", JAVA, r"""setEnabledProtocols\s*\([^)]*"(?P<alg>TLSv1|TLSv1\.1|SSLv3)\"""",
      "Legacy protocol enabled on socket/engine", **PROTO),
    R("JAVA-NAMED-GROUPS", JAVA, r"""setNamedGroups\s*\(\s*new\s+String\[\]\s*\{(?P<groups>[^}]*)\}""",
      "TLS named groups (SSLParameters)", **GROUPS),
    R("JAVA-WEAK-HASH", JAVA, r"""\bMessageDigest\.getInstance\s*\(\s*"(?P<alg>MD5|SHA-?1|SHA)\"""", "Weak hash (MD5/SHA-1)", **HASH),
    R("JAVA-WEAK-CIPHER", JAVA, r"""\b(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*"(?P<alg>(?i:DESede|TripleDES|DES|RC4|ARCFOUR|RC2|Blowfish))(?:/[^"]*)?\"""",
      "Weak symmetric cipher", **CIPHER),
    R("JAVA-JWT", JAVA, r"\b(?:SignatureAlgorithm|Jwts\.SIG|JWSAlgorithm)\.(?P<alg>(?:RS|PS|ES)(?:256|384|512))\b|\bAlgorithm\.(?P<alg2>RSA|ECDSA)(?:256|384|512)\s*\(",
      "JWT/JWS classical signature algorithm", remediation="jwt-signing", **SIG),
    R("JAVA-BOUNCYCASTLE", JAVA, r"\b(?P<alg>RSAKeyPairGenerator|ECKeyPairGenerator|ECDSASigner|RSAEngine|X25519Agreement|Ed25519Signer|ECDHBasicAgreement|DHBasicAgreement)\b",
      "BouncyCastle lightweight classical primitive"),

    # ------------------------------------------------------------------- Go
    R("GO-RSA-SIGN", GO, r"\brsa\.(?:GenerateKey|GenerateMultiPrimeKey|SignPKCS1v15|SignPSS)\s*\(", "crypto/rsa key/signature",
      algorithm="RSA", guard=r'"crypto/rsa"', **SIG),
    R("GO-RSA-ENCRYPT", GO, r"\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\s*\(", "crypto/rsa encryption",
      algorithm="RSA", guard=r'"crypto/rsa"', **PKE),
    R("GO-ECDSA", GO, r"\becdsa\.(?:GenerateKey|Sign|SignASN1)\s*\(", "crypto/ecdsa", algorithm="ECDSA",
      guard=r'"crypto/ecdsa"', **SIG),
    R("GO-ECDH", GO, r"\becdh\.(?P<curve>P256|P384|P521|X25519)\s*\(\s*\)", "crypto/ecdh key agreement", algorithm="ECDH",
      guard=r'"crypto/ecdh"', **KEX),
    R("GO-ELLIPTIC", GO, r"\belliptic\.(?P<curve>P224|P256|P384|P521)\s*\(\s*\)", "crypto/elliptic curve", algorithm="ECDSA",
      confidence="medium", **SIG),
    R("GO-ED25519", GO, r"\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\s*\(", "Ed25519 signature", algorithm="EdDSA", **SIG),
    R("GO-CURVE25519", GO, r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(", "X25519 key agreement",
      algorithm="X25519", **KEX),
    R("GO-ELGAMAL", GO, r"\belgamal\.(?:Encrypt|Decrypt)\s*\(", "ElGamal encryption (x/crypto/openpgp/elgamal)",
      guard=r'"golang\.org/x/crypto/openpgp/elgamal"', algorithm="ElGamal", remediation="kex-code", **PKE),
    R("GO-DSA", GO, r"\bdsa\.(?:GenerateKey|GenerateParameters|Sign)\s*\(", "crypto/dsa", algorithm="DSA",
      guard=r'"crypto/dsa"', **SIG),
    # struct literal (MinVersion: tls.X) or assignment (cfg.MinVersion = tls.X); `==` comparisons do not match
    R("GO-TLS-LEGACY", GO, r"\b(?:MinVersion|MaxVersion)\s*[:=]\s*tls\.(?P<alg>VersionTLS10|VersionTLS11|VersionSSL30)\b",
      "Legacy TLS version in tls.Config", **PROTO),
    R("GO-TLS12-ONLY", GO, r"\bMaxVersion\s*[:=]\s*tls\.(?P<alg>VersionTLS12)\b", "tls.Config capped at TLS 1.2",
      algorithm="TLS1.2", **TLS12),
    R("GO-CURVE-PREFS", GO, r"\bCurvePreferences\s*[:=]\s*\[\]tls\.CurveID\s*\{(?P<groups>[^}]*)\}",
      "tls.Config CurvePreferences", whole_file=True, **GROUPS),
    R("GO-WEAK-HASH", GO, r"\b(?P<alg>md5|sha1)\.(?:New|Sum)\s*\(", "Weak hash (MD5/SHA-1)", guard=r'"crypto/(?:md5|sha1)"', **HASH),
    R("GO-WEAK-CIPHER", GO, r"\bdes\.New(?P<alg>TripleDES)Cipher\s*\(|\b(?P<alg2>des|rc4)\.NewCipher\s*\(", "Weak symmetric cipher",
      guard=r'"crypto/(?:des|rc4)"', **CIPHER),
    R("GO-X509-SIGALG", GO, r"\bx509\.(?P<alg>SHA\d+WithRSA(?:PSS)?|ECDSAWithSHA\d+|PureEd25519|MD5WithRSA|SHA1WithRSA|DSAWithSHA\d+)\b",
      "x509 signature algorithm", remediation="pki-ca", **SIG),
    R("GO-JWT", GO, r"\bjwt\.SigningMethod(?P<alg>(?:RS|PS|ES)(?:256|384|512)|EdDSA)\b", "JWT classical signing method",
      remediation="jwt-signing", **SIG),
    R("GO-SSH", GO, r"\bssh\.(?:NewSignerFromKey|NewSignerFromSigner|ParsePrivateKey)\s*\(", "golang.org/x/crypto/ssh signer",
      algorithm="RSA/ECDSA", confidence="low", remediation="ssh-keys", **SIG),
    # crypto/mlkem (Go 1.24+): parameter set lives in the function name, which the generic PQ signal can't see
    R("GO-MLKEM1024", GO, r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)1024\s*\(",
      "ML-KEM-1024 (crypto/mlkem)", algorithm="ML-KEM-1024", primitive="kem", function="key-establishment",
      kind="positive"),
    R("GO-MLKEM768", GO, r"\bmlkem\.(?:GenerateKey|NewDecapsulationKey|NewEncapsulationKey)768\s*\(",
      "ML-KEM-768 (crypto/mlkem)", algorithm="ML-KEM-768", primitive="kem", function="key-establishment",
      kind="positive"),
    # pairing-based curves (NSA PP-26-4956 names pairing-based cryptography; x/crypto/bn256 is deprecated as weakened)
    R("GO-PAIRING-BN254", GO, r'"(?:golang\.org/x/crypto/bn256|github\.com/cloudflare/bn256|'
      r'github\.com/consensys/gnark-crypto/ecc/bn254)(?:/[\w./-]*)?"', "BN254 pairing curve", algorithm="BN254", **SIG),
    R("GO-PAIRING-BLS12", GO, r'"(?:github\.com/consensys/gnark-crypto/ecc/bls12-3(?:81|77)|'
      r'github\.com/supranational/blst/bindings/go)(?:/[\w./-]*)?"', "BLS12 pairing curve", algorithm="BLS12-381", **SIG),

    # ---------------------------------------------------------------- C/C++
    R("C-RSA", C, r"\b(?:RSA_generate_key(?:_ex)?|RSA_new|RSA_sign|EVP_RSA_gen)\s*\(", "OpenSSL RSA", algorithm="RSA", **SIG),
    R("C-RSA-ENCRYPT", C, r"\b(?:RSA_public_encrypt|RSA_private_decrypt)\s*\(", "OpenSSL RSA encryption", algorithm="RSA", **PKE),
    R("C-EVP-RSA", C, r"\bEVP_PKEY_(?:RSA|RSA_PSS)\b", "OpenSSL EVP RSA key type", algorithm="RSA", **SIG),
    R("C-EVP-NAME", C, r"""\bEVP_PKEY_(?:CTX_new_from_name|Q_keygen)\s*\([^"]*"(?P<alg>RSA|RSA-PSS|EC|DSA|DH|DHX|X25519|X448|ED25519|ED448)\"""",
      "OpenSSL 3 EVP classical key"),
    R("C-EC", C, r"\b(?:EC_KEY_new_by_curve_name|EC_GROUP_new_by_curve_name|EC_KEY_generate_key|ECDSA_do_sign|ECDSA_sign|ECDSA_verify|EVP_EC_gen)\s*\(",
      "OpenSSL EC / ECDSA", algorithm="ECDSA", **SIG),
    R("C-EC-NID", C, r"\bNID_(?P<curve>X9_62_prime256v1|secp384r1|secp521r1|secp256k1|secp224r1|X9_62_prime192v1)\b",
      "OpenSSL named curve", algorithm="ECDSA", confidence="medium", **SIG),
    R("C-ECDH", C, r"\bECDH_compute_key\s*\(", "OpenSSL ECDH", algorithm="ECDH", **KEX),
    R("C-EVP-25519", C, r"\bEVP_PKEY_(?P<alg>X25519|X448|ED25519|ED448)\b", "OpenSSL Curve25519/448 key"),
    R("C-DH", C, r"\b(?:DH_new|DH_generate_key|DH_generate_parameters(?:_ex)?|DH_compute_key)\s*\(", "OpenSSL finite-field DH",
      algorithm="DH", **KEX),
    R("C-DSA", C, r"\b(?:DSA_generate_key|DSA_generate_parameters_ex|DSA_sign|DSA_new)\s*\(|\bEVP_PKEY_DSA\b", "OpenSSL DSA",
      algorithm="DSA", **SIG),
    # mbed TLS operations: key generation, sign, verify, encrypt, decrypt and key exchange (rsa.h, ecdsa.h, ecdh.h and
    # dhm.h, 3.6 and 2.x names). Set-up and clean-up calls (_init, _free, _setup, _import) use no key, so they are not
    # uses. The capture is the whole name: rsa_rsaes_oaep_encrypt then infers encryption and not a signature
    R("C-MBEDTLS", C, r"\bmbedtls_(?P<alg>rsa_(?:gen_key|pkcs1_(?:sign|verify|encrypt|decrypt)|"
      r"rsassa_(?:pkcs1_v15|pss)_(?:sign|verify)(?:_ext)?|rsaes_(?:pkcs1_v15|oaep)_(?:encrypt|decrypt))|"
      r"ecdsa_(?:(?:sign|verify|write_signature|read_signature)(?:_\w+)?|genkey)|"
      r"(?:ecdh|dhm)_(?:make_params|read_params|make_public|read_public|calc_secret)|"
      r"ecdh_(?:gen_public|compute_shared))\s*\(", "mbed TLS classical primitive"),
    # an EC key pair serves ECDSA and ECDH alike. scanners/code.py makes it ECDH in a file that derives and never signs
    R("C-MBEDTLS-ECP", C, r"\bmbedtls_ecp_gen_key(?:pair(?:_base)?)?\s*\(", "mbed TLS EC key generation",
      algorithm="ECDSA", **SIG),
    # the generic public-key API (pk.h): the key context holds the algorithm, RSA or EC in mbed TLS 3.6.
    # scanners/code.py reads the key type that the same function names. Only RSA keys encrypt.
    R("C-MBEDTLS-PK", C, r"\bmbedtls_pk_(?:sign|verify)(?:_ext|_restartable)?\s*\(",
      "mbed TLS public-key signature (RSA or EC key)", algorithm="RSA/ECDSA", confidence="medium", **SIG),
    R("C-MBEDTLS-PK-ENCRYPT", C, r"\bmbedtls_pk_(?:en|de)crypt\s*\(", "mbed TLS public-key encryption (RSA key)",
      algorithm="RSA", **PKE),
    # PSA Crypto API (psa/crypto.h): the algorithm is the second argument, the first for psa_raw_key_agreement. A call
    # whose algorithm is a variable, or on the next line, gives no finding: the key could be a post-quantum one
    R("C-PSA-SIGN", C, r"\bpsa_(?:sign|verify)_(?:hash|message)\s*\(\s*[^,;()]*,\s*PSA_ALG_(?P<alg>"
      r"(?:DETERMINISTIC_)?ECDSA|RSA_PKCS1V15_SIGN|RSA_PSS|PURE_EDDSA|ED25519PH|ED448PH)", "PSA asymmetric signature",
      **SIG),
    R("C-PSA-ENCRYPT", C, r"\bpsa_asymmetric_(?:en|de)crypt\s*\(\s*[^,;()]*,\s*PSA_ALG_RSA_(?:OAEP|PKCS1V15_CRYPT)",
      "PSA RSA encryption", algorithm="RSA", **PKE),
    R("C-PSA-KEY-AGREEMENT", C, r"\bpsa_raw_key_agreement\s*\(\s*PSA_ALG_(?P<alg>ECDH|FFDH)\b", "PSA key agreement",
      **KEX),
    R("C-WOLFSSL", C, r"\bwc_(?P<alg>MakeRsaKey|RsaPublicEncrypt|RsaPrivateDecrypt(?:Inline)?|"
      r"Rsa(?:SSL|PSS)_(?:Sign|Verify(?:Inline)?)|ecc_make_key(?:_ex)?|ecc_(?:sign|verify)_hash(?:_ex)?|"
      r"ecc_shared_secret|ed25519_(?:make_key|sign_msg|verify_msg)|curve25519_(?:make_key|shared_secret)|"
      r"DhGenerateKeyPair|DhAgree)\s*\(", "wolfCrypt classical primitive"),
    R("C-SODIUM-KX", C, r"\bcrypto_(?:box|kx|scalarmult)(?:_\w+)?\s*\(", "libsodium X25519 (box/kx)", algorithm="X25519",
      guard=_NACL, **KEX),
    # the Ed25519 API by name: crypto_sign_mldsa44() in the same headers is ML-DSA, not Ed25519
    R("C-SODIUM-SIGN", C, r"\bcrypto_sign(?:_ed25519\w*|_(?:open|detached|verify_detached|keypair|seed_keypair|init|"
      r"update|final_create|final_verify))?\s*\(", "libsodium Ed25519 signature", algorithm="EdDSA",
      guard=_NACL,
      **SIG),
    # libsecp256k1 (Bitcoin Core, Lightning implementations, wallets): the curve is in every function name
    R("C-SECP256K1-ECDSA", C, r"\b(?P<curve>secp256k1)_ecdsa_(?:sign_recoverable|sign|verify|recover)\s*\(",
      "libsecp256k1 ECDSA", algorithm="ECDSA", **SIG),
    R("C-SECP256K1-SCHNORR", C, r"\b(?P<curve>secp256k1)_(?:schnorrsig_(?:sign32|sign_custom|verify)|"
      r"musig_partial_sign|musig_partial_sig_verify)\s*\(", "libsecp256k1 Schnorr (BIP-340 / MuSig2)",
      algorithm="Schnorr", **SIG),
    R("C-SECP256K1-ECDH", C, r"\b(?P<curve>secp256k1)_(?:ecdh|ellswift_xdh)\s*\(", "libsecp256k1 ECDH",
      algorithm="ECDH", **KEX),
    # the primitive under BIP-32 child derivation (child = parent + tweak). Not the x-only tweaks: those are Taproot
    # (BIP-341) and MuSig2, signing-key commitments that the Schnorr rule's call sites already cover. privkey_ is the
    # older name of seckey_, removed in libsecp256k1 0.7.0 and still found in older checkouts
    R("C-SECP256K1-TWEAK", C, r"\b(?P<curve>secp256k1)_ec_(?:pubkey|seckey|privkey)_tweak_add\s*\(",
      "libsecp256k1 additive key tweak (BIP-32 child derivation)", algorithm="ECDSA", remediation="hd-wallet", **SIG),
    # anonymity-network identities: Tor v3 onion services and I2P SAM destinations are Ed25519 keys
    R("TOR-ONION-V3", C + PY + GO + RS, r"(?:NEW:)?ED25519-V3\b", "Tor v3 onion service key (Ed25519)",
      algorithm="EdDSA", confidence="medium", **SIG),
    R("I2P-SAM-ED25519", C + PY + GO + RS, r"\bSIGNATURE_TYPE=(?:7|EdDSA_SHA512_Ed25519)\b",
      "I2P destination key (Ed25519)", algorithm="EdDSA", confidence="medium", **SIG),
    R("C-TLS-LEGACY-METHOD", C, r"\b(?P<alg>SSLv2|SSLv3|TLSv1|TLSv1_1)_(?:client_|server_)?method\s*\(",
      "Legacy SSL/TLS method", **PROTO),
    R("C-TLS-PROTO-VERSION", C, r"\bSSL(?:_CTX)?_set_(?:min|max)_proto_version\s*\([^,]+,\s*(?P<alg>SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\s*\)",
      "Legacy TLS protocol version bound", **PROTO),
    R("C-TLS12-ONLY", C, r"\bSSL(?:_CTX)?_set_max_proto_version\s*\([^,]+,\s*(?P<alg>TLS1_2_VERSION)\s*\)",
      "TLS capped at 1.2", algorithm="TLS1.2", **TLS12),
    R("C-TLS-GROUPS", C, r"""\bSSL(?:_CTX)?_set1_(?:groups|curves)_list\s*\([^,]+,\s*"(?P<groups>[^"]*)\"""",
      "OpenSSL TLS groups list", **GROUPS),
    R("C-WEAK-HASH", C, r"\b(?:EVP_)?(?P<alg>MD5|SHA1|md5|sha1)\s*\(", "Weak hash (MD5/SHA-1)",
      guard=r"openssl/|<md5\.h>|<sha\.h>", **HASH),
    R("C-WEAK-CIPHER", C, r"\bEVP_(?P<alg>des_ede3|des|rc4|rc2|bf)_\w*\s*\(", "Weak symmetric cipher",
      primitive="symmetric", function="data-at-rest", remediation="weak-cipher"),

    # ---------------------------------------------------------------- C#/.NET
    R("CS-RSA", CS, r"\b(?:RSA\.Create|new\s+RSACryptoServiceProvider|new\s+RSACng|RSAOpenSsl)\b", ".NET RSA", algorithm="RSA", **SIG),
    R("CS-RSA-ENCRYPT", CS, r"\bRSAEncryptionPadding\.\w+\b", ".NET RSA encryption", algorithm="RSA", **PKE),
    R("CS-ECDSA", CS, r"\b(?:ECDsa\.Create|new\s+ECDsaCng|ECDsaOpenSsl)\b", ".NET ECDSA", algorithm="ECDSA", **SIG),
    R("CS-ECDH", CS, r"\b(?:ECDiffieHellman\.Create|new\s+ECDiffieHellmanCng)\b", ".NET ECDH", algorithm="ECDH", **KEX),
    R("CS-DSA", CS, r"\b(?:DSA\.Create|new\s+DSACryptoServiceProvider)\b", ".NET DSA", algorithm="DSA", **SIG),
    R("CS-CURVE", CS, r"\bECCurve\.NamedCurves\.(?P<curve>nistP256|nistP384|nistP521|brainpoolP256r1)\b", ".NET named curve",
      algorithm="ECDSA", confidence="medium", **SIG),
    R("CS-TLS-LEGACY", CS, r"\b(?:SslProtocols|SecurityProtocolType)\.(?P<alg>Ssl2|Ssl3|Tls11|Tls)\b", ".NET legacy TLS protocol", **PROTO),
    R("CS-TLS12", CS, r"\b(?:SslProtocols|SecurityProtocolType)\.(?P<alg>Tls12)\b", ".NET TLS 1.2 pinned", algorithm="TLS1.2", **TLS12),
    R("CS-WEAK-HASH", CS, r"\b(?P<alg>MD5|SHA1)(?:\.Create\s*\(|CryptoServiceProvider\b|Managed\b|\.HashData\s*\()|"
      r"\bHashAlgorithmName\.(?P<alg2>MD5|SHA1)\b", "Weak hash (MD5/SHA-1)", **HASH),
    R("CS-WEAK-CIPHER", CS, r"\b(?P<alg>TripleDES|DES|RC2)(?:\.Create\s*\(|CryptoServiceProvider\b|Cng\b)",
      "Weak symmetric cipher", **CIPHER),
    R("CS-JWT", CS, r"\bSecurityAlgorithms\.(?P<alg>RsaSha\d+|EcdsaSha\d+|RsaSsaPssSha\d+)\b", "JWT classical signature (.NET)",
      remediation="jwt-signing", **SIG),

    # ----------------------------------------------------------------- Rust
    R("RS-RSA", RS, r"\b(?:RsaPrivateKey::new|RsaPrivateKey::from_pkcs\w+|Pkcs1v15Sign|Pkcs1v15Encrypt|rsa::Oaep|rsa::pss|Rsa::generate)\b",
      "Rust RSA", algorithm="RSA", **SIG),
    R("RS-EC", RS, r"\b(?P<curve>p256|p384|p521|k256)::(?P<alg>ecdsa|ecdh|SecretKey|PublicKey|NistP\d+)\b", "Rust EC (RustCrypto)"),
    # ring / aws-lc-rs: usually imported (`use ring::{signature::{self, ...}}`) and named as signature::..., agreement::...
    R("RS-ED25519", RS, r"\bed25519_dalek::|\bEd25519KeyPair\b|\bsignature::ED25519\b", "Rust Ed25519", algorithm="EdDSA",
      **SIG),
    R("RS-X25519", RS, r"\bx25519_dalek::|\bagreement::X25519\b", "Rust X25519", algorithm="X25519", **KEX),
    R("RS-PAIRING-BLS12", RS, r"\b(?:use|extern\s+crate)\s+(?:bls12_381|blst|ark_bls12_381)\b", "BLS12-381 pairing curve",
      algorithm="BLS12-381", **SIG),
    R("RS-PAIRING-BN254", RS, r"\b(?:use|extern\s+crate)\s+ark_bn254\b", "BN254 pairing curve (arkworks)",
      algorithm="BN254", confidence="medium", **SIG),
    R("RS-RING", RS, r"\b(?:signature|agreement)::(?P<alg>RSA_\w+|ECDSA_\w+|ECDH_P\d+|RsaKeyPair|EcdsaKeyPair)\b|"
      r"\b(?P<alg2>RsaKeyPair|EcdsaKeyPair)::", "ring classical primitive", guard=r"\b(?:ring|aws_lc_rs)::"),
    # the module path, or a brace import of the module (`use openssl::ec::{EcGroup, EcKey};`)
    R("RS-OPENSSL", RS, r"\bopenssl::(?P<alg>rsa::Rsa|ec::EcKey|dsa::Dsa|dh::Dh)\b|\bopenssl::(?P<alg2>rsa|ec|dsa|dh)::\{",
      "rust-openssl classical key"),
    R("RS-TLS-GROUPS", RS, r"""\.set_(?:groups|curves)_list\s*\(\s*"(?P<groups>[^"]*)\"""",
      "TLS groups list (rust-openssl / boring)", **GROUPS),
    R("RS-TLS12", RS, r"\b(?:rustls::)?version::(?P<alg>TLS12)\b", "rustls TLS 1.2 enabled", algorithm="TLS1.2", **TLS12),

    # ----------------------------------------------------------------- Ruby
    R("RB-RSA", RB, r"\bOpenSSL::PKey::RSA\.(?:new|generate)\b", "Ruby OpenSSL RSA", algorithm="RSA", **SIG),
    R("RB-EC", RB, r"""\bOpenSSL::PKey::EC\.(?:new|generate)\s*\(?\s*['"]?(?P<curve>prime256v1|secp384r1|secp521r1|secp256k1)?""",
      "Ruby OpenSSL EC", algorithm="ECDSA", **SIG),
    R("RB-DSA", RB, r"\bOpenSSL::PKey::DSA\b", "Ruby OpenSSL DSA", algorithm="DSA", **SIG),
    R("RB-DH", RB, r"\bOpenSSL::PKey::DH\b", "Ruby OpenSSL DH", algorithm="DH", **KEX),
    R("RB-ED25519", RB, r"\b(?:Ed25519::SigningKey|RbNaCl::SigningKey)\b", "Ruby Ed25519", algorithm="EdDSA", **SIG),
    R("RB-PKEY-GENERIC", RB, r"""\bOpenSSL::PKey\.(?:generate_key|new_raw_public_key|new_raw_private_key)\s*\(\s*['"](?P<alg>(?i:ed25519|ed448|x25519|x448|rsa|ec|dsa|dh))['"]""",
      "Ruby OpenSSL PKey (generic API)"),
    R("RB-NACL-BOX", RB, r"\bRbNaCl::(?:PrivateKey|Box|SimpleBox)\b", "Ruby NaCl box (X25519)", algorithm="X25519", **KEX),
    R("RB-TLS-LEGACY", RB, r"""\b(?:ssl_version|min_version|max_version)\s*=\s*(?::|['"])?(?:OpenSSL::SSL::)?(?P<alg>TLSv1_1|TLSv1|SSLv3|TLS1_1_VERSION|TLS1_VERSION)\b""",
      "Ruby legacy TLS version", **PROTO),
    R("RB-WEAK-HASH", RB, r"""\b(?:OpenSSL::)?Digest::(?P<alg>MD5|SHA1)\b|"""
      r"""\bOpenSSL::(?:Digest|HMAC)\.\w+\s*\(\s*['"](?P<alg2>(?i:md5|sha1))['"]""", "Weak hash (MD5/SHA-1)", **HASH),
    R("RB-WEAK-CIPHER", RB, r"""\bOpenSSL::Cipher\.new\s*\(\s*['"]""" + _OSSL_WEAK_CIPHER + r"""['"]""",
      "Weak symmetric cipher", **CIPHER),
    R("RB-JWT", RB, r"""\bJWT\.encode\s*\([^)]*['"](?P<alg>(?:RS|PS|ES)(?:256|384|512))['"]""", "Ruby JWT classical signature",
      remediation="jwt-signing", **SIG),

    # ------------------------------------------------------------------ PHP
    R("PHP-KEYTYPE", PHP, r"\bOPENSSL_KEYTYPE_(?P<alg>RSA|EC|DSA|DH)\b", "PHP OpenSSL key type"),
    R("PHP-OPENSSL", PHP, r"\bopenssl_(?:pkey_new|sign|verify|public_encrypt|private_decrypt|seal|open)\s*\(",
      "PHP OpenSSL asymmetric operation", algorithm="RSA/ECDSA", confidence="medium", **SIG),
    R("PHP-PHPSECLIB", PHP, r"\bphpseclib\d?\\Crypt\\(?P<alg>RSA|EC|DSA|DH)\b|\bCrypt_RSA\b", "phpseclib classical primitive"),
    R("PHP-SODIUM", PHP, r"\bsodium_crypto_(?P<alg>box|sign|kx|scalarmult)\w*\s*\(", "PHP sodium X25519/Ed25519"),
    R("PHP-WEAK-HASH", PHP, r"""\b(?P<alg>md5|sha1)\s*\(|\bhash\s*\(\s*['"](?P<alg2>md5|sha1)['"]""", "Weak hash (MD5/SHA-1)",
      primitive="hash", function="integrity", remediation="weak-hash", confidence="low"),
    R("PHP-JWT", PHP, r"""\bJWT::encode\s*\([^)]*['"](?P<alg>(?:RS|PS|ES)(?:256|384|512))['"]""", "PHP JWT classical signature",
      remediation="jwt-signing", **SIG),

    # --------------------------------------------------------- Swift / ObjC
    R("SWIFT-SECKEY", SWIFT, r"\bkSecAttrKeyType(?P<alg>RSA|ECSECPrimeRandom|EC)\b", "Apple Security framework key type"),
    R("SWIFT-CRYPTOKIT-EC", SWIFT, r"\b(?P<curve>P256|P384|P521)\.(?P<alg>Signing|KeyAgreement)\b", "CryptoKit NIST curve",
      algorithm="@"),
    R("SWIFT-CURVE25519", SWIFT, r"\bCurve25519\.(?P<alg>Signing|KeyAgreement)\b", "CryptoKit Curve25519"),
    R("SWIFT-WEAK-HASH", SWIFT, r"\bInsecure\.(?P<alg>MD5|SHA1)\b|\bCC_(?P<alg2>MD5|SHA1)\s*\(", "Weak hash (MD5/SHA-1)", **HASH),
    R("SWIFT-TLS-LEGACY", SWIFT, r"\btls_protocol_version_t\.(?P<alg>TLSv10|TLSv11)\b|\b(?P<alg2>kTLSProtocol1|kSSLProtocol3)\b",
      "Apple legacy TLS protocol", **PROTO),

    # ------------------------------------------------------------- Web Push
    # RFC 8291 payload encryption is ECDH on P-256 by definition, and ciphertexts transit third-party push services
    # (FCM, Mozilla autopush, Apple). The content key also depends on the subscription's auth secret, which the push
    # service never sees, so recorded pushes are not readable by breaking ECDH alone (_WEBPUSH_AUTH). The library does
    # the ECDH, so the call site is the only place an application shows it. RFC 8292 VAPID keys are ES256 signing keys.
    R("WEBPUSH-ECDH", RB + JS + PY + GO + PHP + CS,
      r"\bWeb[Pp]ush(?:::Legacy)?::Encryption\.encrypt\b|\bWeb[Pp]ush\.payload_send\b|"
      r"\bweb[Pp]ush\.(?:sendNotification|generateRequestDetails|encrypt)\s*\(|\bwebpush\s*\(\s*subscription_info\b|"
      r"\bWebPusher\s*\(|\bwebpush\.SendNotification(?:WithContext)?\s*\(|\bnew\s+(?:WebPush|WebPushClient)\s*\(",
      "Web Push payload encryption (RFC 8291, ECDH P-256)", algorithm="ECDH", curve="P-256",
      remediation="web-push", hndl_also_needs=_WEBPUSH_AUTH, **KEX),
    R("JAVA-WEBPUSH-ECDH", JAVA, r"\bnew\s+PushService\s*\(|\bpushService\.send(?:Async)?\s*\(",
      "Web Push payload encryption (RFC 8291, ECDH P-256)", guard=r"nl\.martijndwars\.webpush|com\.interaso\.webpush",
      algorithm="ECDH", curve="P-256", remediation="web-push", hndl_also_needs=_WEBPUSH_AUTH, **KEX),
    R("WEBPUSH-VAPID", RB + JS + PY + GO + PHP + CS,
      r"\bWeb[Pp]ush\.generate_key\b|\bweb[Pp]ush\.(?:generateVAPIDKeys|setVapidDetails)\s*\(|"
      r"\bwebpush\.GenerateVAPIDKeys\s*\(|\bVAPID::createVapidKeys\s*\(|\bVapidHelper\.GenerateVapidKeys\s*\(",
      "Web Push VAPID key (RFC 8292, ES256)", algorithm="ECDSA", curve="P-256", remediation="web-push", **SIG),

    # ------------------------------------------------- protocol names in code
    # SSH key-exchange names in implementations and client/server code (OpenSSH's default lists, x/crypto/ssh, JSch).
    # Not Python/Ruby/JS, where these strings mostly appear in disabled-algorithm lists.
    R("ANY-SSH-KEX-NAME", C + GO + JAVA + RS + CS,
      # lookarounds, not consumed quotes/commas: one string often lists several ("ecdh-sha2-nistp256,curve25519-sha256")
      r"""(?<=["',])(?P<alg>curve25519-sha256(?:@libssh\.org)?|curve448-sha512|ecdh-sha2-nistp(?:256|384|521)|"""
      r"""diffie-hellman-group(?:1|14|15|16|17|18)-sha(?:1|256|512)|diffie-hellman-group-exchange-sha(?:1|256))(?=[,"'])""",
      "SSH key exchange (classical) named in code", remediation="ssh-kex", confidence="medium", nsa_action=5, **KEX),
    # HPKE (RFC 9180) with a classical DHKEM: MLS, OHTTP, ECH and app-level encryption
    # spellings: RFC 9180 DHKEM(X25519, ...), hpke-rs KemAlgorithm::DhKem25519, rust-hpke X25519HkdfSha256 /
    # DhP256HkdfSha256, Go hpke.DHKEM(ecdh.X25519()), BoringSSL EVP_hpke_x25519_hkdf_sha256, OpenSSL OSSL_HPKE_KEM_ID_*
    R("ANY-HPKE-DHKEM-X25519", ANY, r"(?<![A-Za-z0-9])(?:" + _DHKEM + r"_?[Xx]?25519|DHKEM\(\s*(?:ecdh\.)?X25519|"
      r"X25519HkdfSha256|EVP_hpke_x25519|OSSL_HPKE_KEM_ID_X25519)", "HPKE with classical DHKEM (X25519)",
      algorithm="X25519", remediation="kex-code", **KEX),
    R("ANY-HPKE-DHKEM-X448", ANY, r"(?<![A-Za-z0-9])(?:" + _DHKEM + r"_?[Xx]?448|DHKEM\(\s*(?:ecdh\.)?X448|"
      r"X448HkdfSha512|OSSL_HPKE_KEM_ID_X448)", "HPKE with classical DHKEM (X448)", algorithm="X448",
      remediation="kex-code", **KEX),
    R("ANY-HPKE-DHKEM-NIST", ANY, r"(?<![A-Za-z0-9])(?:" + _DHKEM + r"_?|DHKEM\(\s*(?:ecdh\.)?|Dh(?=P\d)|EVP_hpke_|"
      r"OSSL_HPKE_KEM_ID_)(?P<curve>[Pp]-?(?:256|384|521)|[Kk]-?256)(?![0-9])", "HPKE with classical DHKEM (NIST curve)",
      algorithm="ECDH", remediation="kex-code", **KEX),

    # Noise protocol names (WireGuard, libp2p, Lightning BOLT 8, Signal enclaves): DH only. A hybrid names its KEM
    # after a "+" (Noise_NKhfs_25519+Kyber1024_...), so the DH must be followed directly by "_".
    R("ANY-NOISE-25519", ANY, r"(?<![A-Za-z0-9])Noise_[A-Za-z0-9]+_25519_", "Noise protocol with classical DH only (25519)",
      algorithm="X25519", remediation="kex-code", **KEX),
    R("ANY-NOISE-448", ANY, r"(?<![A-Za-z0-9])Noise_[A-Za-z0-9]+_448_", "Noise protocol with classical DH only (448)",
      algorithm="X448", remediation="kex-code", **KEX),
    R("ANY-NOISE-SECP256K1", ANY, r"(?<![A-Za-z0-9])Noise_[A-Za-z0-9]+_secp256k1_",
      "Noise protocol with classical DH only (secp256k1)", algorithm="ECDH", curve="secp256k1", remediation="kex-code",
      **KEX),
    # BBS selective-disclosure signatures (W3C VC cryptosuite bbs-2023; the older BbsBlsSignature2020 suite), on
    # BLS12-381 pairings. RFC 9958 section 4: a quantum computer breaks their authenticity, not the proofs' privacy
    R("ANY-BBS-SIGNATURE", ANY, r"""['"`]bbs-2023['"`]|(?<![A-Za-z0-9])BbsBlsSignature(?:Proof)?2020(?![A-Za-z0-9])""",
      "BBS selective-disclosure signature (BLS12-381 pairing)", algorithm="BBS", remediation="sig-code", **SIG),

    # ------------------------------------------------------- HD wallets (BIP-32)
    # A derivation path in a string: "m/84'/0'/0'/0/0", "44'/60'/0'/0/0" (no "m/"), "m/84h/0h/0h", 'm/44\'/60\'',
    # `m/84'/${coin}'`. A positive list keeps the curve certain: the Bitcoin purposes (BIP-45, 48, 49, 84, 86, 87), or
    # BIP-44 with coin type 0 or 1 (Bitcoin, Bitcoin testnet) or 60 (Ether). The notation is reused with other
    # curves, which must not be reported as secp256k1: Cardano 1852'/1815' (CIP-1852, Ed25519), Stellar 44'/148'
    # (SEP-5, Ed25519), EIP-2334 m/12381/3600 (BLS12-381). Other SLIP-44 coin types are left out until each
    # chain's curve is confirmed from its own specification. The match starts after the quote and runs on over the
    # plain levels that follow, so the evidence shows the path.
    R("ANY-BIP32-PATH", ANY,
      r"""(?<=["'`])(?:[mM]/)?(?:(?:45|48|49|84|86|87)""" + _HARD + r"""/(?=[\d{$%])|"""
      r"""44""" + _HARD + r"""/(?=(?:0|1|60)""" + _HARD + r"""(?![0-9A-Za-z])))(?:\d+""" + _HARD + r"""?|/)*""",
      "BIP-32 derivation path (secp256k1 HD wallet)", algorithm="ECDSA", curve="secp256k1", remediation="hd-wallet",
      confidence="medium", **SIG),
    # Library entry points: a server that derives addresses from an xpub often has no path literal at all. One rule
    # for every language, so a polyglot component gets one issue.
    R("ANY-BIP32-LIB", JS + PY + GO + RS + JAVA + CS, _BIP32_CALLS, "BIP-32 HD key derivation (library call)",
      guard=_BIP32_LIBS, algorithm="ECDSA", curve="secp256k1", remediation="hd-wallet", **SIG),
    # A wallet that implements BIP-32 itself calls no library. Its master key is HMAC-SHA512 keyed with this
    # string (BIP-32, "Master key generation"); SLIP-10 keys the other curves with other strings ("ed25519 seed").
    # Implementations that spell it as a byte array (Bitcoin Core, ethers) are not seen.
    R("ANY-BIP32-MASTER", ANY, r"""["']Bitcoin seed["']""", "BIP-32 master key derivation (own implementation)",
      algorithm="ECDSA", curve="secp256k1", remediation="hd-wallet", **SIG),

    # --------------------------------------------------- language-agnostic
    R("ANY-JWT-ALG", ANY, r"""['"](?P<alg>(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA)['"]""",
      "JWT/JWS/COSE classical signature algorithm", line_guard=r"(?i)\b(?:alg|algorithms?|jwt|jws|jwk|jose|signing|sign|token)\b",
      remediation="jwt-signing", confidence="medium", **SIG),
    R("ANY-PQ-SIGNAL", ANY,
      r"(?i)\b(?:SecP384r1MLKEM1024|SecP256r1MLKEM768|X25519MLKEM768|XWingMLKEM768X25519|"
      r"mlkem768x25519\w*|mlkem768nistp256\w*|mlkem1024nistp384\w*|ml[-_]?kem[-_]?(?:512|768|1024)|mlkem(?:512|768|1024)|ml[-_]?dsa[-_]?(?:44|65|87)|mldsa(?:44|65|87)|slh[-_]?dsa\w*|lms[-_]?sha256\w*|xmss\w*)\b",
      "Post-quantum algorithm in use", kind="positive", confidence="medium"),
    R("ANY-PQ-PRESTANDARD", ANY,
      r"(?i)\b(?:x25519kyber768draft00|kyber(?:512|768|1024)|crystals[-_]?kyber|dilithium[235]|crystals[-_]?dilithium|sphincs(?:plus|\+)?[-_]\w+|falcon[-_]?(?:512|1024)|sntrup761\w*)\b",
      "Pre-standard post-quantum algorithm (Kyber/Dilithium drafts, NTRU Prime)", remediation="pre-standard-pq",
      confidence="medium"),
]


def rules_for(lang: str) -> List[CodeRule]:
    return [r for r in CODE_RULES if lang in r.langs]


# ---------------------------------------------------------- hand-written post-quantum arithmetic
# Code that implements ML-KEM or ML-DSA itself instead of calling a vetted library or a KMS/HSM API. Unvetted
# implementations risk side channels (KyberSlash, 2024: secret-dependent division) and fix the algorithm in application
# code, which breaks crypto agility. The IAB post-quantum authentication workshop (2026) asked reviews to flag them.
# scanners/code.py fires once per file and algorithm when the code (comments blanked) has the modulus q AND at least
# HANDWRITTEN_PQ_MIN_KINDS kinds of lattice arithmetic. The constant alone (a parameter table, an unrelated 3329) and
# one kind alone (a Montgomery ladder in X25519 code, zlib "compress") do not fire.
HANDWRITTEN_PQ_RULE = "ANY-PQ-HANDWRITTEN"
HANDWRITTEN_PQ_MIN_KINDS = 2
_INT_SUFFIX = r"(?:_?[iu](?:8|16|32|64|128|size)|[uUlL]{1,3})?(?![\w.'])"   # 3329u16, 3329_i32, 3329U, not 3329.5


def _modulus(q: str, hex_q: str, names: str) -> Pattern:
    """q in decimal (digit separators 8_380_417 / 8'380'417 allowed) or hex, or a named constant such as KYBER_Q."""
    return re.compile(r"(?<![\w.'])(?:" + "[_']?".join(q) + r"|0[xX]0*(?i:" + hex_q + r"))" + _INT_SUFFIX +
                      r"|(?i:\b(?:" + names + r")_q\b)")


HANDWRITTEN_PQ: Dict[str, Dict[str, Any]] = {
    # FIPS 203: q = 3329 = 0xD01
    "ML-KEM": dict(modulus=_modulus("3329", "d01", "kyber|ml_?kem"), q="3329", primitive="kem",
                   function="key-establishment"),
    # FIPS 204: q = 8380417 = 2^23 - 2^13 + 1 = 0x7FE001
    "ML-DSA": dict(modulus=_modulus("8380417", "7fe001", "dilithium|ml_?dsa"), q="8380417", primitive="signature",
                   function="authentication"),
}
# Identifier words (snake_case and camelCase split, lower case) -> kind of lattice arithmetic. PREFIXES: an identifier
# whose first word is the key and that has more words (poly_ntt, PolyAdd; not a bare `poly` variable).
HANDWRITTEN_PQ_KINDS = ("NTT", "Barrett/Montgomery reduction", "zetas table", "poly_/polyvec_ functions",
                        "compress/decompress or sampling")   # evidence lists them in this order
_NTT, _REDUCE, _ZETAS, _POLY, _CODEC = HANDWRITTEN_PQ_KINDS
HANDWRITTEN_PQ_WORDS: Dict[str, str] = {
    "ntt": _NTT, "invntt": _NTT, "intt": _NTT,
    "barrett": _REDUCE, "montgomery": _REDUCE, "fqmul": _REDUCE, "tomont": _REDUCE, "csubq": _REDUCE,
    "caddq": _REDUCE,
    "zeta": _ZETAS, "zetas": _ZETAS,
    "polyvec": _POLY, "polyveck": _POLY, "polyvecl": _POLY,
    # ML-KEM Compress/Decompress, SampleNTT, CBD; ML-DSA Power2Round, Decompose, RejNTTPoly / rej_uniform, ExpandA
    "compress": _CODEC, "decompress": _CODEC, "samplentt": _CODEC, "cbd": _CODEC, "power2round": _CODEC,
    "decompose": _CODEC, "rej": _CODEC, "expanda": _CODEC,
}
HANDWRITTEN_PQ_PREFIXES: Dict[str, str] = {"poly": _POLY}
# consecutive words: SampleNTT, ExpandA, power2Round (camelCase splits after the digit), MakeHint, UseHint, SampleInBall
HANDWRITTEN_PQ_BIGRAMS: Dict[Tuple[str, str], str] = {
    ("sample", "ntt"): _CODEC, ("expand", "a"): _CODEC, ("power2", "round"): _CODEC, ("make", "hint"): _CODEC,
    ("use", "hint"): _CODEC, ("in", "ball"): _CODEC}
# Vendored copies of vetted implementations, by path: the library owns that code, not the application. A distinctive
# name may start a directory or a file name (OpenSSH vendors libcrux as libcrux_internal.h and libcrux-mlkem-mldsa.c
# in its root); a short or common one must be a whole directory name, with an optional version (Go module cache).
_VETTED_PREFIX = (r"liboqs|oqs-provider|pqclean|ml[-_]?kem[-_]native|ml[-_]?dsa[-_]native|boringssl|aws[-_]lc|"
                  r"rustcrypto|libcrux|bouncycastle|bc-?java|bc-?csharp|bc-?fips|wolfssl|leancrypto|noble-post-quantum")
_VETTED_DIR = r"circl|openssl|botan|nss|ml-(?:kem|dsa)-\d[\w.+-]*"
HANDWRITTEN_PQ_VENDORED = re.compile(
    r"(?i)(?:^|/)(?:(?:" + _VETTED_PREFIX + r")[\w.@+-]*|(?:" + _VETTED_DIR + r")(?:@[\w.+-]+)?)(?:/|$)"
    r"|(?:^|/)(?:org/bouncycastle|@noble/post-quantum)/")
# Test vectors and known-answer harnesses (test directories are excluded as well, scanners/common.py TEST_PATH_RE).
# Plural "vectors" only: vector.rs / vector.c is a SIMD module name in ML-KEM code, not test data.
HANDWRITTEN_PQ_VECTORS = re.compile(r"(?i)(?:^|[/_.-])(?:pqcgenkat|genkat|kats?|test[-_]?vectors?|vectors|acvp|"
                                    r"wycheproof)(?=[/_.-]|$)")


# ---------------------------------------------------------- storage sized for classical keys and signatures
# A database column or fixed-size wire field (nanopb max_size) declared too small for a post-quantum public key or
# signature: the migration fails at the database, not in the crypto code. scanners/storage.py finds the declarations,
# resolves migration history and keeps the ones that cannot hold an ML-DSA-65 key or signature in their encoding. Not
# cryptography in use (status info): risk.py makes it planned work without counting it in readiness or the CBOM.
STORAGE_RULE = "ANY-PQ-STORAGE"
