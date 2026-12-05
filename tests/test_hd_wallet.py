"""BIP-32 HD wallets: extended keys in files, derivation code and library calls (playbook hd-wallet).

A non-hardened child key is its parent plus HMAC-SHA512(chain code, parent public key || index), so breaking the one
public key inside an extended public key gives every non-hardened key under it. The audit reports the extended keys it
finds (one finding per file, kind and network), the code that derives keys, and it never copies a key into an output.

Every extended key here is built when the test runs: no key literal sits in this repository.
"""
import hashlib
import hmac
import json
import os
import shutil
import tempfile
import unittest
from datetime import date

from helpers import AS_OF, cli

from pqcaudit import playbooks
from pqcaudit.model import QUANTUM_VULNERABLE
from pqcaudit.risk import HYGIENE_RULES, OWNER_ROLE, score_finding
from pqcaudit.scanners import scan_repo
from pqcaudit.scanners.code import scan_code
from pqcaudit.scanners.common import BASE58, XKEY_PREFIXES, XKEY_RE, redact_xkeys
from pqcaudit.scanners.material import scan_material, xkey_info

# SLIP-132 version bytes (checked 2026-12-04): BIP-32 x, BIP-49 y / Y (multisig), BIP-84 z / Z; testnet t, u / U, v / V
SLIP132 = {"xpub": "0488b21e", "xprv": "0488ade4", "ypub": "049d7cb2", "yprv": "049d7878", "Ypub": "0295b43f",
           "Yprv": "0295b005", "zpub": "04b24746", "zprv": "04b2430c", "Zpub": "02aa7ed3", "Zprv": "02aa7a99",
           "tpub": "043587cf", "tprv": "04358394", "upub": "044a5262", "uprv": "044a4e28", "Upub": "024289ef",
           "Uprv": "024285b5", "vpub": "045f1cf6", "vprv": "045f18bc", "Vpub": "02575483", "Vprv": "02575048"}
HARD = 0x80000000
P = 2**256 - 2**32 - 977                                                   # field of secp256k1
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141     # order of secp256k1
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798    # x of the generator: a point for sure
FP = b"\x11\x22\x33\x44"
ABANDON = ("abandon " * 11 + "about").encode()                             # the BIP-39 seed of the BIP-49/84/86 vectors


def b58check(payload):
    raw = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = BASE58[r] + out
    return out


def on_curve(x):
    return pow(x**3 + 7, (P - 1) // 2, P) == 1


def xkey(prefix="xpub", depth=3, child=HARD, fp=FP, tag="a", data=None):
    """A well-formed extended key; `tag` picks the key and chain code, `data` overrides the 33 key bytes."""
    if data is None:
        x = int.from_bytes(hashlib.sha256(b"key " + tag.encode()).digest(), "big") % N
        while not on_curve(x):                     # a public key is the x coordinate of a point
            x += 1
        data = (b"\x00" if prefix.endswith("prv") else b"\x02") + x.to_bytes(32, "big")
    chain = hashlib.sha256(b"chain " + tag.encode()).digest()
    return b58check(bytes.fromhex(SLIP132[prefix]) + bytes([depth]) + fp + child.to_bytes(4, "big") + chain + data)


def master(seed, prefix="xprv"):
    """The BIP-32 master private key of a seed (no curve arithmetic needed)."""
    i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return b58check(bytes.fromhex(SLIP132[prefix]) + bytes(9) + i[32:] + b"\x00" + i[:32])


def xkeys(text, path="config/wallet.env"):
    return [f for f in scan_material(text, path) if f.extra.get("key_type") == "bip32-extended-key"]


def code(src, path, lang, rule):
    return [f for f in scan_code(src, path, [lang]) if f.rule_id == rule]


def info(private=False, testnet=False, depth=3, hardened=True, published=False):
    return {"private": private, "testnet": testnet, "depth": depth, "hardened": hardened, "published": published}


class Decoding(unittest.TestCase):
    def test_spec_vector_1_master_key(self):
        # BIP-32 test vector 1: the master key of seed 000102...0f. Compared by digest, so the key is not written here
        key = master(bytes(range(16)))
        self.assertEqual(hashlib.sha256(key.encode()).hexdigest(),
                         "2243ae4c730144699810edff877f309b57c9f62289420157926505582ea6d1f9")
        self.assertEqual(xkey_info(key), info(private=True, depth=0, hardened=False, published=True))

    def test_all_twenty_prefixes(self):
        self.assertEqual(set(SLIP132), set(XKEY_PREFIXES))
        for prefix in SLIP132:
            key = xkey(prefix)
            self.assertEqual((len(key), key[:4]), (111, prefix))
            self.assertTrue(XKEY_RE.fullmatch(key), prefix)
            self.assertEqual(xkey_info(key), info(private=prefix.endswith("prv"), testnet=prefix[0] in "tuvUV"), prefix)

    def test_depth_and_hardening(self):
        self.assertEqual(xkey_info(xkey(depth=4, child=7)), info(depth=4, hardened=False))
        self.assertEqual(xkey_info(xkey("tprv", depth=0, child=0, fp=bytes(4))),
                         info(private=True, testnet=True, depth=0, hardened=False))

    def test_invalid_keys(self):
        good = xkey()
        swapped = good[:-1] + ("2" if good[-1] != "2" else "3")
        key = GX.to_bytes(32, "big")
        bad = {
            "checksum": swapped,
            "public key with prefix 04": xkey("xpub", data=b"\x04" + key),
            "public key with prefix 01": xkey("xpub", data=b"\x01" + key),
            "private key with prefix 01": xkey("xprv", data=b"\x01" + key),
            "public key under a private version": xkey("xprv", data=b"\x02" + key),
            "private key under a public version": xkey("xpub", data=b"\x00" + key),
            "private key 0": xkey("xprv", data=bytes(33)),
            "private key n": xkey("xprv", data=b"\x00" + N.to_bytes(32, "big")),
            "public key off the curve (x = 7, BIP-32 test vector 5)": xkey("xpub", data=b"\x02" + (7).to_bytes(32, "big")),
            "public key x beyond the field": xkey("xpub", data=b"\x03" + (P + 1).to_bytes(32, "big")),
            "master with a parent fingerprint": xkey("xpub", depth=0, child=0),
            "master with a child number": xkey("xprv", depth=0, child=1, fp=bytes(4)),
        }
        for why, k in bad.items():
            self.assertTrue(XKEY_RE.fullmatch(k), why)      # the pattern accepts it: decoding is what rejects it
            self.assertIsNone(xkey_info(k), why)
        for why, k in {"private key n - 1": xkey("xprv", data=b"\x00" + (N - 1).to_bytes(32, "big")),
                       "the generator, even y": xkey("xpub", data=b"\x02" + key),
                       "the generator, odd y": xkey("xpub", data=b"\x03" + key)}.items():
            self.assertIsNotNone(xkey_info(k), why)

    def test_published_test_keys(self):
        seeds = {"BIP-32 vector 1": bytes(range(16)),
                 "BIP-32 vector 4": bytes.fromhex("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678"),
                 "BIP-39 abandon ... about": hashlib.pbkdf2_hmac("sha512", ABANDON, b"mnemonic", 2048)}
        for name, seed in seeds.items():
            for prefix in ("xprv", "zprv", "tprv"):                          # every spelling of the same key
                self.assertEqual(xkey_info(master(seed, prefix)),
                                 info(private=True, testnet=prefix == "tprv", depth=0, hardened=False, published=True),
                                 f"{name} as {prefix}")
        self.assertFalse(must_info(master(b"some other seed, sixteen bytes+"))["published"])
        self.assertFalse(must_info(xkey())["published"])


def must_info(key):
    got = xkey_info(key)
    assert got is not None, "expected a valid extended key"
    return got


class Literals(unittest.TestCase):
    def test_one_public_key(self):
        k = xkey()
        (f,) = xkeys(f"# watch-only\nWALLET_XPUB={k}\n")
        self.assertEqual((f.rule_id, f.category, f.algorithm, f.curve, f.primitive, f.status, f.confidence),
                         ("KEY-XPUB", "key", "ECDSA", "secp256k1", "signature", QUANTUM_VULNERABLE, "high"))
        self.assertEqual((f.line, f.snippet, f.remediation, f.fix_type), (2, k[:8] + "...", "hd-wallet", "process"))
        want = {"private": False, "key_type": "bip32-extended-key", "network": "mainnet", "count": 1, "distinct": 1,
                "depths": [3], "platform": "wallet"}
        self.assertEqual({k: f.extra[k] for k in want}, want)
        self.assertIn("secp256k1", f.extra["nsa_flagged"])
        self.assertEqual(f.evidence, "1 extended public key (1 distinct), mainnet, depth 3, 1 under a hardened step. "
                                     "Line 2")

    def test_keys_collapse_per_kind_and_network(self):
        a, b, master = xkey(tag="a"), xkey(tag="b", depth=4, child=5), xkey(depth=0, child=0, fp=bytes(4))
        text = "\n".join([a, f'"{a}"', f"key = {b}", master, xkey("xprv"), xkey("tprv"), xkey("vpub"), ""])
        got = {f.rule_id + "/" + f.extra["network"]: f for f in xkeys(text)}
        self.assertEqual(sorted(got), ["KEY-XPRV-IN-REPO/mainnet", "KEY-XPRV-TESTNET/testnet", "KEY-XPUB/mainnet",
                                       "KEY-XPUB/testnet"])
        pub = got["KEY-XPUB/mainnet"]
        self.assertEqual((pub.extra["count"], pub.extra["distinct"], pub.extra["depths"], pub.line), (4, 3, [0, 3, 4], 1))
        self.assertEqual(pub.evidence, "4 extended public keys (3 distinct), mainnet, depths 0 (master) to 4, "
                                       "2 under a hardened step. Lines 1, 2, 3 ...")
        prv = got["KEY-XPRV-IN-REPO/mainnet"]
        self.assertEqual((prv.confidence, prv.extra["private"], prv.extra["platform"], prv.line),
                         ("high", True, "git", 5))
        self.assertEqual(prv.title, "Extended private key committed to repository (BIP-32)")
        for rid in ("KEY-XPRV-TESTNET/testnet", "KEY-XPUB/testnet"):
            self.assertEqual(got[rid].confidence, "low", rid)
            self.assertIn("Confirm that the seed is not used on mainnet", got[rid].evidence)

    def test_published_test_keys_are_test_material_wherever_they_sit(self):
        vector, mine = master(bytes(range(16))), xkey("xprv", tag="mine")
        abandon = master(hashlib.pbkdf2_hmac("sha512", ABANDON, b"mnemonic", 2048), "zprv")
        text = f'/// let d = "wpkh({vector}/0/*)";\n/// let e = "wpkh({abandon}/84h/0h/0h/0/*)";\nlet k = "{mine}";\n'
        got = sorted(xkeys(text, "crates/chain/src/spk_iter.rs"), key=lambda f: f.line)
        self.assertEqual([(f.rule_id, f.line, f.in_test, f.extra["count"]) for f in got],
                         [("KEY-XPRV-IN-REPO", 1, True, 2), ("KEY-XPRV-IN-REPO", 3, False, 1)])
        self.assertIn("Published test key", got[0].evidence)
        self.assertTrue(got[0].extra["published_test_key"])
        self.assertNotIn("Published", got[1].evidence)
        self.assertNotIn("published_test_key", got[1].extra)
        (t,) = xkeys(master(bytes(range(16)), "tprv"))
        self.assertEqual((t.rule_id, t.in_test), ("KEY-XPRV-TESTNET", True))
        self.assertNotIn("Confirm that the seed", t.evidence)          # a published seed is shared with everyone

    def test_long_lists_name_the_first_lines(self):
        text = "".join(xkey(tag=str(i)) + "\n" for i in range(40))
        (f,) = xkeys(text, "test/data/vectors.txt")
        self.assertEqual((f.extra["count"], f.extra["distinct"]), (40, 40))
        self.assertTrue(f.evidence.endswith(". Lines 1, 2, 3 ..."), f.evidence)

    def test_evidence_fits_the_report_column(self):
        """The reports show the first 200 characters of evidence: what the key is must fit, line numbers come last."""
        far = "\n" * 9999
        keys = "".join(xkey("vpub", depth=d, tag=str(d)) + "\n" for d in range(1, 200))
        (f,) = xkeys(far + keys, "wallets.txt")
        self.assertIn("Confirm that the seed is not used on mainnet. Lines 10000, 10001, 10002 ...", f.evidence[:200])
        vectors = "".join(master(bytes(range(16)), prefix) + "\n" for prefix in ("xprv", "yprv", "zprv", "Yprv", "Zprv"))
        (f,) = xkeys(far + vectors, "src/keys.md")
        self.assertIn("It protects nothing. Lines 10000, 10001, 10002 ...", f.evidence[:200])

    def test_inside_a_descriptor_or_a_url(self):
        k = xkey("zpub")
        for text in (f"wpkh([d34db33f/84h/0h/0h]{k}/0/*)#qwlqgth7", f"https://explorer.example/xpub/{k}?limit=20",
                     f'{{"xpub":"{k}"}}', f"desc='pkh({k}/1/*)'"):
            (f,) = xkeys(text)
            self.assertEqual(f.rule_id, "KEY-XPUB", text[:20])

    def test_placeholders_and_lookalikes(self):
        k = xkey()
        for text in ("xpub" + "1" * 107,                       # the right shape, no valid checksum
                     k[:-1] + "0",                             # 0 is not a Base58 character
                     k[:110], k[:60] + "...", k + "A", "A" + k, "xpub661MyMwAqRbc...", "tpubD6NzVbkrYhZ4..."):
            self.assertEqual(xkeys(text), [], text[:24])

    def test_keys_are_cut_wherever_a_finding_quotes_them(self):
        pub, prv = xkey(), xkey("xprv")
        self.assertEqual(redact_xkeys(f"a {pub} b {prv} c"), f"a {pub[:8]}... b {prv[:8]}... c")
        self.assertEqual(redact_xkeys("no key here"), "no key here")
        # a code rule's snippet is its whole source line
        src = f'root = HDKey.fromExtendedKey("{prv}").derive("m/84\'/0\'/0\'")\nimport {{ HDKey }} from "@scure/bip32"\n'
        fs = scan_code(src, "src/wallet.ts", ["javascript"])
        self.assertEqual(sorted(f.rule_id for f in fs), ["ANY-BIP32-LIB", "ANY-BIP32-PATH"])
        for f in fs + xkeys(src, "src/wallet.ts"):
            self.assertNotIn(prv[8:], f.snippet + f.evidence, f.rule_id)
            self.assertNotIn(prv[8:], json.dumps(f.to_dict()), f.rule_id)
        self.assertIn(prv[:8] + "...", fs[0].snippet)


class PathRule(unittest.TestCase):
    RULE = "ANY-BIP32-PATH"

    def test_fires(self):
        cases = [
            ("javascript", "src/w.ts", 'const p = "m/44\'/60\'/0\'/0/0";'),
            ("javascript", "src/w.js", "const p = 'm/44\\'/0\\'/0\\'';"),                 # escaped in single quotes
            ("javascript", "src/w.js", "const p = `m/84'/${coin}'/${account}'`;"),        # template literal
            ("javascript", "src/w.js", 'const LEDGER_LIVE = "44\'/60\'/0\'/0/0";'),       # no "m/"
            ("python", "app/w.py", 'path = f"m/84\'/{coin}\'/{account}\'"'),
            ("python", "app/w.py", 'path = "m/49\'/%d\'/%d\'" % (coin, account)'),
            ("python", "app/w.py", "ACCOUNT = 'm/86h/0h/0h'"),
            ("go", "wallet/keys.go", 'path := "M/44H/0H/0H"'),
            ("go", "wallet/keys.go", 'const multisig = "m/48\'/0\'/0\'/2\'"'),
            ("rust", "src/keys.rs", 'let path = DerivationPath::from_str("m/84h/1h/0h")?;'),
            ("java", "src/W.java", 'String path = "m/44\'/1\'/0\'/0";'),
            ("csharp", "src/W.cs", 'var path = new KeyPath("87\'/0\'/0\'");'),
            ("c", "src/rpc.cpp", 'HelpExampleCli("derivehdkey", "\\"m/84h/0h/0h\\"")'),
            ("javascript", "src/w.js", 'const cosigner = "m/45\'/0/0/1";'),
        ]
        for lang, path, line in cases:
            (f,) = code(line + "\n", path, lang, self.RULE)
            self.assertEqual((f.algorithm, f.curve, f.primitive, f.remediation, f.confidence, f.status),
                             ("ECDSA", "secp256k1", "signature", "hd-wallet", "medium", QUANTUM_VULNERABLE), line)

    def test_evidence_is_the_path(self):
        for line, want in [('const p = "m/44\'/60\'/0\'/0/0";', ["m/44'/60'/0'/0/0"]),
                           ("ACCOUNT = 'm/86h/0h/0h'", ["m/86h/0h/0h"]),
                           ("const p = `m/84'/${coin}'/0'`;", ["m/84'/"]),                # up to the placeholder
                           ('Cli("derivehdkey", "m/87h/0h/0h") + Rpc("derivehdkey", "\\"m/87h/0h/0h\\"")',
                            ["m/87h/0h/0h", "m/87h/0h/0h"])]:                              # one finding per literal
            self.assertEqual([f.evidence for f in code(line + "\n", "src/w.js", "javascript", self.RULE)], want, line)

    def test_other_curves_and_lookalikes_stay_quiet(self):
        cases = [
            ("javascript", 'const SOLANA = "m/44\'/501\'/0\'/0\'";'),           # Ed25519
            ("javascript", 'const ADA = "m/1852\'/1815\'/0\'";'),                # Cardano, Ed25519
            ("javascript", 'const STELLAR = "m/44\'/148\'/0\'";'),               # SEP-5, Ed25519
            ("python", 'VALIDATOR = "m/12381/3600/0/0/0"'),                      # EIP-2334, BLS12-381
            ("javascript", 'const COSMOS = "m/44\'/118\'/0\'/0/0";'),            # coin type not on the list
            ("javascript", 'const x = "m/44\'/600\'/0\'";'),                     # 600 is not 60
            ("javascript", 'const y = "m/44\'/1815\'/0\'";'),                    # 1815 is not 1
            ("python", "purpose = d['84']"),
            ("python", "width = cfg['48'] / 100"),
            ("python", 'url = "/api/v1/44/60/0"'),                               # no hardened level
            ("python", 'url = "https://example.com/m/84/0/0"'),
            ("go", 'name := "m/840h/0h"'),
            ("javascript", 'const p = "m/44\'";'),                               # purpose only: curve unknown
            ("javascript", '// e.g. "m/84\'/0\'/0\'"'),                          # a comment
            ("python", '# default account: "m/44\'/60\'/0\'"'),
        ]
        for lang, line in cases:
            self.assertEqual(code(line + "\n", "src/w.x", lang, self.RULE), [], line)

    def test_test_paths_are_marked(self):
        f, = [f for f in scan_repo_one("tests/wallet_test.py", 'P = "m/84\'/0\'/0\'"\n') if f["rule_id"] == self.RULE]
        self.assertTrue(f["in_test"])


class TweakRule(unittest.TestCase):
    RULE = "C-SECP256K1-TWEAK"

    def test_calls(self):
        src = ("bool CKey::Derive(CKey& keyChild) const {\n"
               "    bool ret = secp256k1_ec_seckey_tweak_add(secp256k1_context_sign, child, out.data());\n"
               "    if (!secp256k1_ec_pubkey_tweak_add(secp256k1_context_static, &pubkey, out)) return false;\n"
               "    return secp256k1_ec_privkey_tweak_add (ctx, child, tweak);\n}\n")
        got = code(src, "src/key.cpp", "c", self.RULE)
        self.assertEqual([f.line for f in got], [2, 3, 4])
        for f in got:
            self.assertEqual((f.algorithm, f.curve, f.remediation, f.confidence),
                             ("ECDSA", "secp256k1", "hd-wallet", "high"))

    def test_prototypes_and_taproot_tweaks_stay_quiet(self):
        # libsecp256k1's own header: export and attribute macros stand before the return type
        header = ("SECP256K1_API SECP256K1_WARN_UNUSED_RESULT int secp256k1_ec_seckey_tweak_add(\n"
                  "    const secp256k1_context *ctx,\n    unsigned char *seckey,\n    const unsigned char *tweak32\n"
                  ") SECP256K1_ARG_NONNULL(1);\n"
                  "SECP256K1_API int secp256k1_ec_privkey_tweak_add(const secp256k1_context *ctx, unsigned char *k);\n"
                  "int secp256k1_ec_pubkey_tweak_add(const secp256k1_context *ctx, secp256k1_pubkey *pubkey,\n"
                  "                                  const unsigned char *tweak32);\n")
        self.assertEqual(code(header, "include/secp256k1.h", "c", self.RULE), [])
        inline = ("static inline int derive(unsigned char *k, const unsigned char *t) {\n"
                  "    return secp256k1_ec_seckey_tweak_add(CTX, k, t);\n}\n"
                  "#define DERIVE(k, t) secp256k1_ec_seckey_tweak_add(CTX, k, t)\n")
        self.assertEqual([f.line for f in code(inline, "include/derive.h", "c", self.RULE)], [2, 4],
                         "a call in a header is still a use")
        other = ("ok = secp256k1_xonly_pubkey_tweak_add(ctx, &out, &internal, tweak);\n"
                 "ok = secp256k1_keypair_xonly_tweak_add(ctx, &keypair, tweak);\n"
                 "ok = secp256k1_xonly_pubkey_tweak_add_check(ctx, out32, parity, &internal, tweak);\n"
                 "ok = secp256k1_ec_seckey_tweak_mul(ctx, key, tweak);\n"
                 "ok = secp256k1_musig_pubkey_ec_tweak_add(ctx, NULL, &cache, tweak);\n")
        self.assertEqual(code(other, "src/key.cpp", "c", self.RULE), [])


class LibraryRule(unittest.TestCase):
    RULE = "ANY-BIP32-LIB"
    # (language, path, the line that names the library, the call)
    CASES = [
        ("javascript", "src/w.ts", 'import { HDKey } from "@scure/bip32";', "const root = HDKey.fromMasterSeed(seed);"),
        ("javascript", "src/w.ts", 'import { HDKey } from "@scure/bip32";', "const acct = HDKey.fromExtendedKey(xpub);"),
        ("javascript", "src/w.js", "const HDKey = require('hdkey')", "const root = HDKey.fromMasterSeed(seed)"),
        ("javascript", "src/w.js", "import BIP32Factory from 'bip32';", "const bip32 = BIP32Factory(ecc);"),
        ("javascript", "src/w.ts", 'import { HDNodeWallet } from "ethers";', "const w = HDNodeWallet.fromPhrase(phrase);"),
        ("javascript", "src/w.ts", 'import { ethers } from "ethers";', "const n = ethers.HDNodeWallet.fromSeed(seed);"),
        ("javascript", "src/w.js", "const { utils } = require('ethers')", "const n = utils.HDNode.fromMnemonic(m);"),
        ("javascript", "src/w.ts", "", "const pub = HDNodeWallet.fromExtendedKey(xpub);"),
        ("python", "app/w.py", "from bip32 import BIP32", "root = BIP32.from_seed(seed)"),
        ("python", "app/w.py", "from bip32 import BIP32", "watch = BIP32.from_xpub(xpub)"),
        ("python", "app/w.py", "from bip_utils import Bip32Slip10Secp256k1", "ctx = Bip32Slip10Secp256k1.FromSeed(seed)"),
        ("go", "wallet/w.go", '\t"github.com/btcsuite/btcd/btcutil/hdkeychain"',
         "\tmaster, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)"),
        ("go", "wallet/w.go", '\t"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"',
         "\tkey, err := hdkeychain.NewKeyFromString(xpub)"),
        ("go", "wallet/w.go", '\tbip32 "github.com/tyler-smith/go-bip32"', "\tmaster, _ := bip32.NewMasterKey(seed)"),
        ("go", "wallet/w.go", '\t"github.com/tyler-smith/go-bip32"', "\tkey, _ := bip32.B58Deserialize(s)"),
        ("rust", "src/w.rs", "use bitcoin::bip32::{Xpriv, Xpub};", "let root = Xpriv::new_master(network, &seed)?;"),
        ("rust", "src/w.rs", "use bitcoin::bip32::{Xpriv, Xpub};", "let xpub = Xpub::from_priv(&secp, &account);"),
        ("rust", "src/w.rs", "use bitcoin::bip32::Xpub;", "let xpub = Xpub::from_str(s)?;"),
        ("rust", "src/w.rs", "use bitcoin::util::bip32::ExtendedPrivKey;",
         "let root = ExtendedPrivKey::new_master(network, &seed)?;"),
        ("rust", "src/w.rs", "use bip32::{Mnemonic, XPrv};", "let root = XPrv::new(&seed)?;"),
        ("rust", "src/w.rs", "use bip32::XPrv;", "let child = XPrv::derive_from_path(&seed, &path)?;"),
        ("java", "src/W.java", "import org.bitcoinj.crypto.HDKeyDerivation;",
         "DeterministicKey root = HDKeyDerivation.createMasterPrivateKey(seed);"),
        ("java", "src/W.java", "import org.bitcoinj.crypto.DeterministicKey;",
         "DeterministicKey k = DeterministicKey.deserializeB58(xpub, params);"),
        ("java", "src/W.java", "import org.web3j.crypto.Bip32ECKeyPair;",
         "Bip32ECKeyPair master = Bip32ECKeyPair.generateKeyPair(seed);"),
        ("csharp", "src/W.cs", "using NBitcoin;", "var xpub = ExtPubKey.Parse(s, Network.Main);"),
        ("csharp", "src/W.cs", "using NBitcoin;", "var root = ExtKey.CreateFromSeed(seed);"),
        # the forms BTCPay Server uses: an account xpub from a form field, a seed phrase, an NBXplorer scheme
        ("csharp", "src/W.cs", "using NBitcoin;", "var accountKey = new BitcoinExtPubKey(vm.AccountKey, network);"),
        ("csharp", "src/W.cs", "using NBitcoin;", "var root = new ExtKey();"),
        ("csharp", "src/W.cs", "using NBitcoin;", "extKey = mnemonic.DeriveExtKey(Passphrase);"),
        ("csharp", "src/W.cs", "using NBXplorer.DerivationStrategy;",
         "return network.NBXplorerNetwork.DerivationStrategyFactory.Parse(str);"),
    ]

    def test_one_line_per_library(self):
        for lang, path, names, call in self.CASES:
            (f,) = code(f"{names}\n{call}\n", path, lang, self.RULE)
            self.assertEqual((f.line, f.algorithm, f.curve, f.remediation, f.confidence),
                             (2, "ECDSA", "secp256k1", "hd-wallet", "high"), call)

    def test_same_names_in_other_libraries_stay_quiet(self):
        cases = [
            ("javascript", "import { HDKey } from 'micro-ed25519-hdkey';\nconst k = HDKey.fromMasterSeed(seed);\n"),
            ("javascript", "import { HDKey } from 'ed25519-keygen/hdkey';\nconst k = HDKey.fromMasterSeed(seed);\n"),
            ("rust", "use ed25519_bip32::XPrv;\nlet root = XPrv::new(&bytes);\n"),
            ("go", 'import "example.com/internal/bip32"\n\nfunc f() { bip32.NewMasterKey(seed) }\n'),
            ("python", "from mylib import BIP32\nroot = BIP32.from_seed(seed)\n"),
            ("python", "from bip32 import BIP32\n# root = BIP32.from_seed(seed)\n"),              # a comment
            ("javascript", 'import { HDKey } from "@scure/bip32";\nexport type Root = HDKey;\n'),   # a type, not a call
        ]
        for lang, src in cases:
            self.assertEqual(code(src, "src/w.x", lang, self.RULE), [], src)


class MasterRule(unittest.TestCase):
    """A wallet with its own BIP-32 code calls no library: the master key's HMAC key is what shows it."""
    RULE = "ANY-BIP32-MASTER"

    def test_fires(self):
        for lang, path, line in [
            ("python", "electrum/bip32.py", 'I = hmac_oneshot(b"Bitcoin seed", seed, hashlib.sha512)'),
            ("go", "hd/extendedkey.go", 'var masterKey = []byte("Bitcoin seed")'),
            ("javascript", "src/hd.js", "const I = hmac(sha512, utf8ToBytes('Bitcoin seed'), seed);"),
            ("rust", "src/bip32.rs", 'let mut engine = HmacEngine::<sha512::Hash>::new(b"Bitcoin seed");'),
            ("c", "src/hd.c", 'static const char *MASTER = "Bitcoin seed";'),
        ]:
            (f,) = code(line + "\n", path, lang, self.RULE)
            self.assertEqual((f.algorithm, f.curve, f.remediation, f.confidence),
                             ("ECDSA", "secp256k1", "hd-wallet", "high"), line)

    def test_other_curves_and_comments_stay_quiet(self):
        for lang, line in [
            ("javascript", '// "Bitcoin seed"'),                               # ethers: the bytes follow as an array
            ("python", 'I = hmac.new(b"ed25519 seed", seed, hashlib.sha512)'),   # SLIP-10
            ("python", 'I = hmac.new(b"Nist256p1 seed", seed, hashlib.sha512)'),
            ("python", 'label = "Bitcoin seed phrase"'),
            ("go", 'hint := "enter your Bitcoin seed"'),
        ]:
            self.assertEqual(code(line + "\n", "src/hd.x", lang, self.RULE), [], line)


def scan_repo_one(rel, body):
    tmp = tempfile.mkdtemp(prefix="pqc-test-")
    try:
        p = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(body)
        return scan_repo(tmp)["findings"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class Scoring(unittest.TestCase):
    ATTRS = dict(exposure="unknown", criticality="unknown", data_secrecy_years=25, asset_lifetime_years=5,
                 regulatory=["commercial"])
    TODAY = date.fromisoformat(AS_OF)

    def score(self, prefix, path="config/wallet.env", **kw):
        (f,) = xkeys(f"KEY={xkey(prefix)}\n", path)
        return f, score_finding(f, self.ATTRS, "cnsa2", self.TODAY, 2030, **kw)

    def test_private_key_is_p1_with_a_90_day_deadline(self):
        self.assertIn("KEY-XPRV-IN-REPO", HYGIENE_RULES)
        self.assertNotIn("KEY-XPRV-TESTNET", HYGIENE_RULES)
        for profile in ("cnsa2", "nist", "eo14412"):
            (f,) = xkeys(f"KEY={xkey('zprv')}\n")
            r = score_finding(f, self.ATTRS, profile, self.TODAY, 2030)
            self.assertEqual((f.rule_id, r["active"], r["tier"], r["hndl"]), ("KEY-XPRV-IN-REPO", True, "P1", False))
            self.assertGreaterEqual(r["score"], 75)
            self.assertEqual(r["deadline"], "2027-03-03", profile)      # 90 days after 2026-12-03

    def test_public_key_is_p1_and_never_harvest_now(self):
        f, r = self.score("xpub")
        self.assertEqual((f.rule_id, r["active"], r["tier"], r["hndl"]), ("KEY-XPUB", True, "P1", False))
        self.assertNotEqual(r["deadline"], "2027-03-03", "an xpub is not a hygiene finding")

    def test_test_paths_are_capped(self):
        for prefix in ("xpub", "xprv"):
            f, r = self.score(prefix, "test/functional/data/wallet.json")
            self.assertTrue(f.in_test or r["tier"] == "P3", prefix)
            self.assertEqual(r["tier"], "P3", prefix)

    def test_published_test_keys_are_capped_like_test_paths(self):
        (f,) = xkeys(f'/// let d = "wpkh({master(bytes(range(16)))}/0/*)";\n', "src/lib.rs")
        r = score_finding(f, self.ATTRS, "cnsa2", self.TODAY, 2030)
        self.assertEqual((f.rule_id, f.in_test, r["tier"]), ("KEY-XPRV-IN-REPO", True, "P3"))

    def test_testnet_waits_for_confirmation(self):
        for prefix, rule in (("tprv", "KEY-XPRV-TESTNET"), ("tpub", "KEY-XPUB"), ("vpub", "KEY-XPUB")):
            f, r = self.score(prefix)
            self.assertEqual((f.rule_id, f.confidence, r["tier"], r["hndl"]), (rule, "low", "P2", False))
            _, confirmed = self.score(prefix, triage="confirmed")
            self.assertEqual(confirmed["tier"], "P1", prefix)
            _, dismissed = self.score(prefix, triage="false_positive")
            self.assertFalse(dismissed["active"], prefix)

    def test_derivation_code_scores_as_a_signature(self):
        (f,) = code('const p = "m/84\'/0\'/0\'";\n', "src/w.ts", "javascript", "ANY-BIP32-PATH")
        r = score_finding(f, self.ATTRS, "cnsa2", self.TODAY, 2030)
        self.assertEqual((r["active"], r["hndl"]), (True, False))
        self.assertIn(r["tier"], ("P1", "P2"))

    def test_playbook_and_owner(self):
        pb = playbooks.get("hd-wallet")
        self.assertEqual((pb["action"], pb["short"]), (5, "HD wallet extended keys"))
        self.assertEqual(sorted(pb["snippets"]), ["git", "wallet"])
        self.assertEqual(OWNER_ROLE["hd-wallet"], "Wallet / custody engineering")
        text = json.dumps(pb)
        for needle in ("HMAC-SHA512", "hardened", "FIPS 204", "BIP-360", "move the funds"):
            self.assertIn(needle, text)


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pqc-test-")
        self.repo = os.path.join(self.tmp, "repo")
        self.pub, self.prv = xkey("xpub", tag="pipeline"), xkey("xprv", tag="pipeline")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, rel, body):
        os.makedirs(os.path.join(self.repo, os.path.dirname(rel)), exist_ok=True)
        with open(os.path.join(self.repo, rel), "w", encoding="utf-8") as fh:
            fh.write(body)

    def test_a_file_with_nothing_but_an_extended_key_is_read(self):
        self.write("deploy/payments.env", f"BTCPAY_XPUB={self.pub}\n")
        self.write("deploy/notes.txt", "xpub and tpub are prefixes; nothing here is a key\n")
        got = [(f["rule_id"], f["path"]) for f in scan_repo(self.repo)["findings"]]
        self.assertEqual(got, [("KEY-XPUB", "deploy/payments.env")])

    def test_issues_plan_and_cbom(self):
        self.write("deploy/payments.env", f"BTCPAY_XPUB={self.pub}\n")
        self.write("ops/backup.txt", f"master: {self.prv}\n")
        self.write("src/wallet.ts", 'import { HDKey } from "@scure/bip32";\n'
                                    f'const account = HDKey.fromExtendedKey("{self.pub}");\n'
                                    'export const PATH = "m/84\'/0\'/0\'";\n')
        self.write("package.json", json.dumps({"dependencies": {"@scure/bip32": "^1.4.0"}}))
        out = os.path.join(self.tmp, "out")
        rc, log = cli("all", self.repo, "--as-of", AS_OF, "--out", out)
        self.assertEqual(rc, 0, log)
        with open(os.path.join(out, "scored.json"), encoding="utf-8") as fh:
            scored = json.load(fh)
        by_rule = {}
        for i in scored["issues"]:
            by_rule.setdefault(i["rule_id"], []).append(i)
        # one issue per rule and component: the xpub is in deploy/ (the env file) and in src/ (the code)
        for rule, n in (("KEY-XPRV-IN-REPO", 1), ("KEY-XPUB", 2), ("ANY-BIP32-LIB", 1), ("ANY-BIP32-PATH", 1)):
            self.assertEqual(len(by_rule[rule]), n, rule)
            for i in by_rule[rule]:
                self.assertEqual((i["remediation"], i["context"]["hndl"]), ("hd-wallet", False), rule)
        self.assertEqual(by_rule["KEY-XPRV-IN-REPO"][0]["tier"], "P1")
        self.assertEqual(sorted(i["component"] for i in by_rule["KEY-XPUB"]), ["deploy", "src"])
        deps = [f for f in scored["findings"] if f["rule_id"] == "DEP-CRYPTO-LIB"]
        self.assertEqual([f["extra"]["package"] for f in deps], ["@scure/bip32"])
        with open(os.path.join(out, "cbom.cdx.json"), encoding="utf-8") as fh:
            cbom = fh.read()
        self.assertIn("secp256k1", cbom)
        with open(os.path.join(out, "plan.json"), encoding="utf-8") as fh:
            plan = fh.read()
        self.assertIn("Protect extended keys and plan HD wallet derivation", plan)
        for dp, _, fns in os.walk(out):                     # the keys themselves reach no output
            for fn in fns:
                if fn.endswith(".pdf"):
                    continue
                with open(os.path.join(dp, fn), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                for key in (self.pub, self.prv):
                    self.assertNotIn(key[8:40], text, fn)


if __name__ == "__main__":
    unittest.main()
